//! Cryptographic verification primitives for NVIDIA GPU attestation evidence:
//!
//! - Compact JWS (`ES384` / `ES256`) verified strictly against pinned JWKs
//!   (rejecting `alg: "none"` and header-embedded keys `jwk`/`jku`/`x5c`/`x5u`).
//! - X.509 DER certificate-chain verification anchored at pinned NVIDIA RIM /
//!   SPDM root certificates (validity window, CA basic constraints, and ECDSA
//!   signatures across every link).

use std::collections::{BTreeMap, BTreeSet};

use binary_attestation_core::{B64Url, Denial, constant_time_eq, validate_text};
use der::{Decode, Encode, asn1::ObjectIdentifier};
use ecdsa::signature::Verifier;
use serde::{
    Deserialize, Serialize,
    de::{self, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor},
};
use x509_cert::{
    Certificate,
    ext::pkix::{BasicConstraints, KeyUsage, KeyUsages},
};

pub const MAX_JWS_HEADER_BYTES: usize = 4_096;
pub const MAX_CERT_DER_BYTES: usize = 16_384;
pub const MAX_CERT_CHAIN_LEN: usize = 8;
const MAX_JSON_NESTING_DEPTH: usize = 64;

const OID_EC_PUBLIC_KEY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
const OID_SECP256R1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
const OID_SECP384R1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.34");
const OID_ECDSA_WITH_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2");
const OID_ECDSA_WITH_SHA384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.3");
const OID_BASIC_CONSTRAINTS: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.19");
const OID_KEY_USAGE: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.15");

/// Walks raw JSON bytes in a single streaming pass and fails closed
/// (`Denial::Malformed`) if any JSON object at any nesting depth contains
/// duplicate keys, trailing bytes, or excessive nesting depth.
pub(crate) fn reject_duplicate_json_keys(bytes: &[u8]) -> Result<(), Denial> {
    struct NoDupSeed {
        depth: usize,
    }

    impl<'de> DeserializeSeed<'de> for NoDupSeed {
        type Value = ();

        fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
        where
            D: Deserializer<'de>,
        {
            if self.depth > MAX_JSON_NESTING_DEPTH {
                return Err(de::Error::custom("json nesting limit exceeded"));
            }
            deserializer.deserialize_any(NoDupVisitor { depth: self.depth })
        }
    }

    struct NoDupVisitor {
        depth: usize,
    }

    impl<'de> Visitor<'de> for NoDupVisitor {
        type Value = ();

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("valid JSON without duplicate object keys")
        }

        fn visit_bool<E>(self, _v: bool) -> Result<(), E> {
            Ok(())
        }
        fn visit_i64<E>(self, _v: i64) -> Result<(), E> {
            Ok(())
        }
        fn visit_u64<E>(self, _v: u64) -> Result<(), E> {
            Ok(())
        }
        fn visit_f64<E>(self, _v: f64) -> Result<(), E> {
            Ok(())
        }
        fn visit_str<E>(self, _v: &str) -> Result<(), E> {
            Ok(())
        }
        fn visit_string<E>(self, _v: String) -> Result<(), E> {
            Ok(())
        }
        fn visit_unit<E>(self) -> Result<(), E> {
            Ok(())
        }
        fn visit_none<E>(self) -> Result<(), E> {
            Ok(())
        }

        fn visit_seq<A>(self, mut seq: A) -> Result<(), A::Error>
        where
            A: SeqAccess<'de>,
        {
            while seq
                .next_element_seed(NoDupSeed {
                    depth: self.depth + 1,
                })?
                .is_some()
            {}
            Ok(())
        }

        fn visit_map<A>(self, mut map: A) -> Result<(), A::Error>
        where
            A: MapAccess<'de>,
        {
            let mut seen = BTreeSet::new();
            while let Some(key) = map.next_key::<String>()? {
                if !seen.insert(key) {
                    return Err(de::Error::custom("duplicate JSON object key"));
                }
                map.next_value_seed(NoDupSeed {
                    depth: self.depth + 1,
                })?;
            }
            Ok(())
        }
    }

    let mut de = serde_json::Deserializer::from_slice(bytes);
    NoDupSeed { depth: 0 }
        .deserialize(&mut de)
        .map_err(|_| Denial::Malformed)?;
    de.end().map_err(|_| Denial::Malformed)?;
    Ok(())
}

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
/// `x5c`, `x5u`, `crit`, `b64`) are rejected by `deny_unknown_fields`.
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

    // Parse and validate the protected header before decoding the signature so
    // `alg: "none"` / `HS256` tokens with empty signatures classify cleanly as
    // `SignatureInvalid` and unknown `kid` classifies as `RootUntrusted`.
    let header_bytes = header_b64.decode_with_limit(MAX_JWS_HEADER_BYTES)?;
    reject_duplicate_json_keys(&header_bytes)?;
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

    if sig_b64_str.is_empty() {
        return Err(Denial::SignatureInvalid);
    }
    let sig_b64 = B64Url::new(sig_b64_str)?;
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

struct ParsedCertExtensions {
    basic_constraints: Option<BasicConstraints>,
    key_usage: Option<KeyUsage>,
}

/// Parses and validates X.509 v3 extensions per RFC 5280 §4.2:
/// - rejects duplicate extension OIDs (`Malformed`),
/// - rejects unrecognized critical extensions (`RootUntrusted`),
/// - parses `BasicConstraints` and `KeyUsage` when present.
fn parse_cert_extensions(cert: &Certificate) -> Result<ParsedCertExtensions, Denial> {
    let Some(exts) = &cert.tbs_certificate.extensions else {
        return Ok(ParsedCertExtensions {
            basic_constraints: None,
            key_usage: None,
        });
    };
    let mut seen_oids = BTreeSet::new();
    let mut basic_constraints = None;
    let mut key_usage = None;
    for ext in exts {
        if !seen_oids.insert(ext.extn_id) {
            return Err(Denial::Malformed);
        }
        if ext.extn_id == OID_BASIC_CONSTRAINTS {
            let bc = BasicConstraints::from_der(ext.extn_value.as_bytes())
                .map_err(|_| Denial::Malformed)?;
            basic_constraints = Some(bc);
        } else if ext.extn_id == OID_KEY_USAGE {
            let ku =
                KeyUsage::from_der(ext.extn_value.as_bytes()).map_err(|_| Denial::Malformed)?;
            key_usage = Some(ku);
        } else if ext.critical {
            return Err(Denial::RootUntrusted);
        }
    }
    Ok(ParsedCertExtensions {
        basic_constraints,
        key_usage,
    })
}

/// Verifies an ordered X.509 DER chain `[leaf, (intermediates...), root]` against
/// pinned root DER certificates, checking validity windows, RFC 5280 DN chaining,
/// `BasicConstraints` (`ca` + `pathLenConstraint`), `KeyUsage`, critical extensions,
/// inner/outer signature algorithm parity, and ECDSA signatures across every link,
/// then verifies `signature_raw` over `message` with the leaf key.
///
/// Returns the minimum `not_after_ms` across all certificates in the chain so
/// callers can cap `VerifiedComponent.valid_until_ms` accordingly.
pub(crate) fn verify_x509_chain_and_signature(
    certs_der: &[Vec<u8>],
    message: &[u8],
    signature_raw: &[u8],
    alg: JwsAlgorithm,
    pinned_roots_der: &[Vec<u8>],
    now_ms: u64,
    max_clock_skew_ms: u64,
) -> Result<u64, Denial> {
    if certs_der.is_empty() || pinned_roots_der.is_empty() {
        return Err(Denial::RootUntrusted);
    }
    if certs_der.len() > MAX_CERT_CHAIN_LEN {
        return Err(Denial::ResourceLimit);
    }
    let mut parsed = Vec::with_capacity(certs_der.len());
    let mut parsed_exts = Vec::with_capacity(certs_der.len());
    for raw in certs_der {
        if raw.is_empty() || raw.len() > MAX_CERT_DER_BYTES {
            return Err(Denial::Malformed);
        }
        let cert = Certificate::from_der(raw).map_err(|_| Denial::Malformed)?;
        let exts = parse_cert_extensions(&cert)?;
        parsed.push(cert);
        parsed_exts.push(exts);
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
    // Expiry is enforced strictly (no post-expiry grace period) so the returned
    // `min_not_after_ms` is guaranteed strictly greater than `now_ms`.
    let mut min_not_after_ms = u64::MAX;
    for cert in &parsed {
        let not_before_ms = cert_time_to_ms(cert.tbs_certificate.validity.not_before)?;
        let not_after_ms = cert_time_to_ms(cert.tbs_certificate.validity.not_after)?;
        if not_before_ms >= not_after_ms {
            return Err(Denial::Malformed);
        }
        if now_ms.saturating_add(max_clock_skew_ms) < not_before_ms || now_ms >= not_after_ms {
            return Err(Denial::EndorsementsStale);
        }
        min_not_after_ms = min_not_after_ms.min(not_after_ms);
    }

    // Leaf certificate checks: in a multi-cert chain the leaf must not be a CA,
    // and whenever KeyUsage is present it must authorize `digitalSignature`.
    if parsed.len() > 1
        && parsed_exts[0]
            .basic_constraints
            .as_ref()
            .is_some_and(|bc| bc.ca)
    {
        return Err(Denial::RootUntrusted);
    }
    if let Some(ku) = &parsed_exts[0].key_usage
        && !ku.0.contains(KeyUsages::DigitalSignature)
    {
        return Err(Denial::RootUntrusted);
    }

    // Verify CA constraints (`ca == true` + `pathLenConstraint`), `KeyUsage`,
    // Subject/Issuer DN chaining, inner/outer signature algorithm equality,
    // and ECDSA signatures up the chain.
    for idx in 0..parsed.len() - 1 {
        let child = &parsed[idx];
        let issuer = &parsed[idx + 1];
        let issuer_exts = &parsed_exts[idx + 1];

        let Some(bc) = &issuer_exts.basic_constraints else {
            return Err(Denial::RootUntrusted);
        };
        if !bc.ca {
            return Err(Denial::RootUntrusted);
        }
        // RFC 5280 §6.1.4(m): `idx` equals the number of intermediate CA
        // certificates strictly below `issuer` (`parsed[idx + 1]`).
        if bc
            .path_len_constraint
            .is_some_and(|max_len| idx > usize::from(max_len))
        {
            return Err(Denial::RootUntrusted);
        }
        if let Some(ku) = &issuer_exts.key_usage
            && !ku.0.contains(KeyUsages::KeyCertSign)
        {
            return Err(Denial::RootUntrusted);
        }
        if child.tbs_certificate.issuer != issuer.tbs_certificate.subject {
            return Err(Denial::RootUntrusted);
        }
        if child.tbs_certificate.signature != child.signature_algorithm {
            return Err(Denial::Malformed);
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
    leaf_key.verify_raw(message, signature_raw)?;
    Ok(min_not_after_ms)
}

fn cert_time_to_ms(time: x509_cert::time::Time) -> Result<u64, Denial> {
    let millis = time.to_unix_duration().as_millis();
    u64::try_from(millis).map_err(|_| Denial::Malformed)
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
