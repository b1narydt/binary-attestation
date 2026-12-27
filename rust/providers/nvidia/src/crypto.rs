//! Cryptographic verification primitives for NVIDIA GPU attestation evidence:
//!
//! - Compact JWS (`ES384` / `ES256`) verified strictly against pinned JWKs
//!   (rejecting `alg: "none"` and header-embedded keys `jwk`/`jku`/`x5c`/`x5u`).
//! - X.509 DER certificate-chain verification anchored at pinned NVIDIA RIM /
//!   SPDM root certificates (validity window, CA basic constraints, and ECDSA
//!   signatures across every link).

use std::collections::BTreeMap;

use binary_attestation_core::{B64Url, Denial, constant_time_eq, validate_text};
use der::{Decode, Encode, asn1::ObjectIdentifier};
use ecdsa::signature::Verifier;
use serde::{Deserialize, Serialize};
use x509_cert::{Certificate, ext::pkix::BasicConstraints};

pub const MAX_JWS_HEADER_BYTES: usize = 4_096;
pub const MAX_CERT_DER_BYTES: usize = 16_384;
pub const MAX_CERT_CHAIN_LEN: usize = 8;

const OID_EC_PUBLIC_KEY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
const OID_SECP256R1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
const OID_SECP384R1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.34");
const OID_ECDSA_WITH_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2");
const OID_ECDSA_WITH_SHA384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.3");

/// Allowed asymmetric signature algorithms for NRAS EAT/JWT and SPDM quotes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum JwsAlgorithm {
    #[serde(rename = "ES384")]
    Es384,
    #[serde(rename = "ES256")]
    Es256,
}

impl JwsAlgorithm {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Es384 => "ES384",
            Self::Es256 => "ES256",
        }
    }

    pub fn raw_signature_len(self) -> usize {
        match self {
            Self::Es384 => 96,
            Self::Es256 => 64,
        }
    }

    fn expected_curve(self) -> &'static str {
        match self {
            Self::Es384 => "P-384",
            Self::Es256 => "P-256",
        }
    }

    fn coord_len(self) -> usize {
        match self {
            Self::Es384 => 48,
            Self::Es256 => 32,
        }
    }
}

/// Pinned EC JWK public key committed inside [`crate::NvidiaGpuPolicyArtifactV1`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PinnedJwkV1 {
    pub kid: String,
    pub kty: String,
    pub crv: String,
    pub alg: JwsAlgorithm,
    pub x: B64Url,
    pub y: B64Url,
}

impl PinnedJwkV1 {
    pub(crate) fn parse(&self) -> Result<ParsedJwk, Denial> {
        validate_text(&self.kid).map_err(|_| Denial::VerifierUnavailable)?;
        if self.kty != "EC" || self.crv != self.alg.expected_curve() {
            return Err(Denial::VerifierUnavailable);
        }
        let coord_len = self.alg.coord_len();
        let x = self
            .x
            .decode_with_limit(coord_len)
            .map_err(|_| Denial::VerifierUnavailable)?;
        let y = self
            .y
            .decode_with_limit(coord_len)
            .map_err(|_| Denial::VerifierUnavailable)?;
        if x.len() != coord_len || y.len() != coord_len {
            return Err(Denial::VerifierUnavailable);
        }
        let mut sec1 = Vec::with_capacity(1 + coord_len * 2);
        sec1.push(0x04);
        sec1.extend_from_slice(&x);
        sec1.extend_from_slice(&y);
        let key = match self.alg {
            JwsAlgorithm::Es384 => VerifyingKey::P384(
                p384::ecdsa::VerifyingKey::from_sec1_bytes(&sec1)
                    .map_err(|_| Denial::VerifierUnavailable)?,
            ),
            JwsAlgorithm::Es256 => VerifyingKey::P256(
                p256::ecdsa::VerifyingKey::from_sec1_bytes(&sec1)
                    .map_err(|_| Denial::VerifierUnavailable)?,
            ),
        };
        Ok(ParsedJwk { alg: self.alg, key })
    }
}

#[derive(Debug, Clone)]
pub(crate) enum VerifyingKey {
    P384(p384::ecdsa::VerifyingKey),
    P256(p256::ecdsa::VerifyingKey),
}

impl VerifyingKey {
    pub(crate) fn alg(&self) -> JwsAlgorithm {
        match self {
            Self::P384(_) => JwsAlgorithm::Es384,
            Self::P256(_) => JwsAlgorithm::Es256,
        }
    }

    pub(crate) fn verify_raw(&self, message: &[u8], signature_raw: &[u8]) -> Result<(), Denial> {
        match self {
            Self::P384(key) => {
                if signature_raw.len() != 96 {
                    return Err(Denial::SignatureInvalid);
                }
                let sig = p384::ecdsa::Signature::from_slice(signature_raw)
                    .map_err(|_| Denial::SignatureInvalid)?;
                key.verify(message, &sig)
                    .map_err(|_| Denial::SignatureInvalid)
            }
            Self::P256(key) => {
                if signature_raw.len() != 64 {
                    return Err(Denial::SignatureInvalid);
                }
                let sig = p256::ecdsa::Signature::from_slice(signature_raw)
                    .map_err(|_| Denial::SignatureInvalid)?;
                key.verify(message, &sig)
                    .map_err(|_| Denial::SignatureInvalid)
            }
        }
    }

    fn verify_der(&self, message: &[u8], signature_der: &[u8]) -> Result<(), Denial> {
        match self {
            Self::P384(key) => {
                let sig = p384::ecdsa::Signature::from_der(signature_der)
                    .map_err(|_| Denial::SignatureInvalid)?;
                key.verify(message, &sig)
                    .map_err(|_| Denial::SignatureInvalid)
            }
            Self::P256(key) => {
                let sig = p256::ecdsa::Signature::from_der(signature_der)
                    .map_err(|_| Denial::SignatureInvalid)?;
                key.verify(message, &sig)
                    .map_err(|_| Denial::SignatureInvalid)
            }
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct ParsedJwk {
    pub(crate) alg: JwsAlgorithm,
    pub(crate) key: VerifyingKey,
}

/// Strictly closed JWS protected header. Embedded key parameters (`jwk`, `jku`,
/// `x5c`, `x5u`, `crit`) are rejected by `deny_unknown_fields`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct JwsHeader {
    pub(crate) alg: String,
    #[serde(default)]
    pub(crate) typ: Option<String>,
    pub(crate) kid: String,
}

/// Verifies a compact JWS token against pinned JWKs and returns the parsed
/// protected header plus decoded payload bytes.
pub(crate) fn verify_jws_compact(
    token_bytes: &[u8],
    trusted_keys: &BTreeMap<String, ParsedJwk>,
) -> Result<(JwsHeader, Vec<u8>), Denial> {
    if trusted_keys.is_empty() {
        return Err(Denial::RootUntrusted);
    }
    let token = std::str::from_utf8(token_bytes).map_err(|_| Denial::Malformed)?;
    if token.is_empty() || token.bytes().any(|b| b.is_ascii_whitespace() || b < 0x20) {
        return Err(Denial::Malformed);
    }
    let mut parts = token.split('.');
    let header_b64_str = parts.next().ok_or(Denial::Malformed)?;
    let payload_b64_str = parts.next().ok_or(Denial::Malformed)?;
    let sig_b64_str = parts.next().ok_or(Denial::Malformed)?;
    if parts.next().is_some() {
        return Err(Denial::Malformed);
    }

    let header_b64 = B64Url::new(header_b64_str)?;
    let payload_b64 = B64Url::new(payload_b64_str)?;
    let sig_b64 = B64Url::new(sig_b64_str)?;

    let header_bytes = header_b64.decode_with_limit(MAX_JWS_HEADER_BYTES)?;
    let header: JwsHeader = serde_json::from_slice(&header_bytes).map_err(|_| Denial::Malformed)?;
    validate_text(&header.kid)?;
    if let Some(typ) = &header.typ {
        validate_text(typ)?;
        let lower = typ.to_ascii_lowercase();
        if !matches!(lower.as_str(), "jwt" | "eat+jwt" | "application/eat+jwt") {
            return Err(Denial::Malformed);
        }
    }

    let alg = match header.alg.as_str() {
        "ES384" => JwsAlgorithm::Es384,
        "ES256" => JwsAlgorithm::Es256,
        _ => return Err(Denial::SignatureInvalid),
    };
    let pinned = trusted_keys.get(&header.kid).ok_or(Denial::RootUntrusted)?;
    if pinned.alg != alg {
        return Err(Denial::SignatureInvalid);
    }

    let sig_len = alg.raw_signature_len();
    let sig_bytes = sig_b64
        .decode_with_limit(sig_len)
        .map_err(|_| Denial::SignatureInvalid)?;
    if sig_bytes.len() != sig_len {
        return Err(Denial::SignatureInvalid);
    }

    let signing_input = format!("{header_b64_str}.{payload_b64_str}");
    pinned
        .key
        .verify_raw(signing_input.as_bytes(), &sig_bytes)?;

    let payload_bytes = payload_b64.decode_with_limit(token_bytes.len())?;
    Ok((header, payload_bytes))
}

/// Validates a pinned DER X.509 certificate parseable as an EC P-384/P-256 cert.
pub(crate) fn validate_pinned_root_cert(cert_der: &[u8]) -> Result<(), Denial> {
    if cert_der.is_empty() || cert_der.len() > MAX_CERT_DER_BYTES {
        return Err(Denial::VerifierUnavailable);
    }
    let cert = Certificate::from_der(cert_der).map_err(|_| Denial::VerifierUnavailable)?;
    let _ = extract_ec_verifying_key(&cert).map_err(|_| Denial::VerifierUnavailable)?;
    Ok(())
}

/// Verifies an ordered X.509 DER chain `[leaf, (intermediates...), root]` against
/// pinned root DER certificates, checking validity windows, CA constraints, and
/// ECDSA signatures, then verifies `signature_raw` over `message` with the leaf key.
pub(crate) fn verify_x509_chain_and_signature(
    certs_der: &[Vec<u8>],
    message: &[u8],
    signature_raw: &[u8],
    alg: JwsAlgorithm,
    pinned_roots_der: &[Vec<u8>],
    now_ms: u64,
    max_clock_skew_ms: u64,
) -> Result<(), Denial> {
    if certs_der.is_empty() || pinned_roots_der.is_empty() {
        return Err(Denial::RootUntrusted);
    }
    if certs_der.len() > MAX_CERT_CHAIN_LEN {
        return Err(Denial::ResourceLimit);
    }
    let mut parsed = Vec::with_capacity(certs_der.len());
    for raw in certs_der {
        if raw.is_empty() || raw.len() > MAX_CERT_DER_BYTES {
            return Err(Denial::Malformed);
        }
        let cert = Certificate::from_der(raw).map_err(|_| Denial::Malformed)?;
        parsed.push(cert);
    }

    // Root certificate must match one of the pinned roots verbatim.
    let root_der = certs_der.last().ok_or(Denial::RootUntrusted)?;
    if !pinned_roots_der
        .iter()
        .any(|pinned| constant_time_eq(pinned, root_der))
    {
        return Err(Denial::RootUntrusted);
    }

    // Every certificate in the chain must be temporally valid at `now_ms`.
    for cert in &parsed {
        let not_before_ms = cert_time_to_ms(cert.tbs_certificate.validity.not_before)?;
        let not_after_ms = cert_time_to_ms(cert.tbs_certificate.validity.not_after)?;
        if not_before_ms >= not_after_ms {
            return Err(Denial::Malformed);
        }
        if now_ms.saturating_add(max_clock_skew_ms) < not_before_ms
            || now_ms.saturating_sub(max_clock_skew_ms) >= not_after_ms
        {
            return Err(Denial::EndorsementsStale);
        }
    }

    // Verify CA basic constraint on every issuer cert and verify signatures up the chain.
    for idx in 0..parsed.len() - 1 {
        let child = &parsed[idx];
        let issuer = &parsed[idx + 1];
        if !cert_is_ca(issuer)? {
            return Err(Denial::RootUntrusted);
        }
        let issuer_key = extract_ec_verifying_key(issuer)?;
        check_sig_alg_matches_key(child.signature_algorithm.oid, &issuer_key)?;
        let tbs_der = child
            .tbs_certificate
            .to_der()
            .map_err(|_| Denial::Malformed)?;
        let sig_bytes = child.signature.as_bytes().ok_or(Denial::SignatureInvalid)?;
        issuer_key.verify_der(&tbs_der, sig_bytes)?;
    }

    // Verify the leaf signature over the quote payload.
    let leaf_key = extract_ec_verifying_key(&parsed[0])?;
    if leaf_key.alg() != alg {
        return Err(Denial::SignatureInvalid);
    }
    leaf_key.verify_raw(message, signature_raw)
}

fn cert_time_to_ms(time: x509_cert::time::Time) -> Result<u64, Denial> {
    let millis = time.to_unix_duration().as_millis();
    u64::try_from(millis).map_err(|_| Denial::Malformed)
}

fn cert_is_ca(cert: &Certificate) -> Result<bool, Denial> {
    let Some(exts) = &cert.tbs_certificate.extensions else {
        return Ok(false);
    };
    let bc_oid = ObjectIdentifier::new_unwrap("2.5.29.19");
    for ext in exts {
        if ext.extn_id == bc_oid {
            let bc = BasicConstraints::from_der(ext.extn_value.as_bytes())
                .map_err(|_| Denial::Malformed)?;
            return Ok(bc.ca);
        }
    }
    Ok(false)
}

fn extract_ec_verifying_key(cert: &Certificate) -> Result<VerifyingKey, Denial> {
    let spki = &cert.tbs_certificate.subject_public_key_info;
    if spki.algorithm.oid != OID_EC_PUBLIC_KEY {
        return Err(Denial::RootUntrusted);
    }
    let curve_oid = spki
        .algorithm
        .parameters
        .as_ref()
        .and_then(|any| any.decode_as::<ObjectIdentifier>().ok())
        .ok_or(Denial::RootUntrusted)?;
    let key_bytes = spki
        .subject_public_key
        .as_bytes()
        .ok_or(Denial::RootUntrusted)?;
    match curve_oid {
        OID_SECP384R1 => p384::ecdsa::VerifyingKey::from_sec1_bytes(key_bytes)
            .map(VerifyingKey::P384)
            .map_err(|_| Denial::RootUntrusted),
        OID_SECP256R1 => p256::ecdsa::VerifyingKey::from_sec1_bytes(key_bytes)
            .map(VerifyingKey::P256)
            .map_err(|_| Denial::RootUntrusted),
        _ => Err(Denial::RootUntrusted),
    }
}

fn check_sig_alg_matches_key(sig_oid: ObjectIdentifier, key: &VerifyingKey) -> Result<(), Denial> {
    let ok = match key {
        VerifyingKey::P384(_) => sig_oid == OID_ECDSA_WITH_SHA384,
        VerifyingKey::P256(_) => sig_oid == OID_ECDSA_WITH_SHA256,
    };
    if ok {
        Ok(())
    } else {
        Err(Denial::SignatureInvalid)
    }
}
