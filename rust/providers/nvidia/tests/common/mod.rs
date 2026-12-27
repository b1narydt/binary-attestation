//! Deterministic offline fixture harness for `binary-attestation-nvidia`.
//!
//! All keys, certificates, and tokens created here are synthetic test-only
//! material generated from fixed scalars via deterministic RFC 6979 ECDSA.
//! They must never be trusted in production.
#![allow(dead_code)]

use std::collections::BTreeMap;

use binary_attestation_core::{
    AttestationSubject, B64Url, Challenge, EvidenceComponent, PROTOCOL_VERSION,
    SecuritySnapshotBody, SignedSecuritySnapshot, U64Decimal, jcs_bytes, provider_binding_digest,
};
use binary_attestation_nvidia::{
    JwsAlgorithm, LocalSpdmCcQuoteEnvelopeV1, LocalSpdmCcReportV1, LocalSpdmGpuMeasurementV1,
    LocalSpdmSignerV1, NVIDIA_CC_V0_NRAS_EAT_MEDIA_TYPE, NVIDIA_CC_V0_PROVIDER,
    NVIDIA_CC_V0_SPDM_QUOTE_MEDIA_TYPE, NonceBindingMode, NvidiaGpuPolicyArtifactV1,
    NvidiaTopologyRequirementV1, PinnedJwkV1, SPDM_CC_QUOTE_FORMAT_V1,
};
use der::{
    Any, Encode,
    asn1::{BitString, ObjectIdentifier, OctetString, UtcTime},
};
use ecdsa::signature::Signer;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};
use x509_cert::{
    Certificate,
    certificate::{TbsCertificate, Version},
    ext::{Extension, pkix::BasicConstraints},
    name::Name,
    serial_number::SerialNumber,
    time::{Time, Validity},
};

pub const TEST_ISSUER: &str = "https://nras.attestation.nvidia.example";
pub const TEST_KID_ES384: &str = "nras-test-es384-1";
pub const TEST_KID_ES256: &str = "nras-test-es256-1";
pub const TEST_KID_UNTRUSTED: &str = "nras-untrusted-es384-9";

/// Fixed timestamps (ms and seconds) for deterministic offline tests.
pub const NOW_MS: u64 = 1_792_000_000_000;
pub const IAT_SECS: u64 = 1_791_999_940; // 60s before NOW_MS
pub const EXP_SECS: u64 = 1_792_003_600; // 1h after NOW_MS
pub const MIN_COLLATERAL_ISSUED_MS: u64 = 1_791_900_000_000;
pub const MAX_COLLATERAL_AGE_MS: u64 = 300_000; // 5 minutes

pub const H100_VBIOS_VERSION: &str = "96.00.89.00.01";
pub const H100_DRIVER_VERSION: &str = "550.90.07";
pub const H100_BOARD_PART: &str = "965-2G520-0200-000";
pub const H100_VBIOS_DIGEST: &str = "111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111";
pub const H100_DRIVER_DIGEST: &str = "222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222";
pub const H100_RIM_DIGEST: &str = "333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333";
pub const TAMPERED_DIGEST: &str = "999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999";

pub const SUBJECT_PUBKEY_HEX: &str =
    "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";

pub fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn p384_signing_key(seed: u8) -> p384::ecdsa::SigningKey {
    let bytes = [seed; 48];
    p384::ecdsa::SigningKey::from_slice(&bytes).expect("valid p384 scalar")
}

pub fn p256_signing_key(seed: u8) -> p256::ecdsa::SigningKey {
    let bytes = [seed; 32];
    p256::ecdsa::SigningKey::from_slice(&bytes).expect("valid p256 scalar")
}

pub fn p384_jwk(kid: &str, key: &p384::ecdsa::SigningKey) -> PinnedJwkV1 {
    let point = key.verifying_key().to_encoded_point(false);
    PinnedJwkV1 {
        kid: kid.to_owned(),
        kty: "EC".to_owned(),
        crv: "P-384".to_owned(),
        alg: JwsAlgorithm::Es384,
        x: B64Url::from_bytes(point.x().expect("x")),
        y: B64Url::from_bytes(point.y().expect("y")),
    }
}

pub fn p256_jwk(kid: &str, key: &p256::ecdsa::SigningKey) -> PinnedJwkV1 {
    let point = key.verifying_key().to_encoded_point(false);
    PinnedJwkV1 {
        kid: kid.to_owned(),
        kty: "EC".to_owned(),
        crv: "P-256".to_owned(),
        alg: JwsAlgorithm::Es256,
        x: B64Url::from_bytes(point.x().expect("x")),
        y: B64Url::from_bytes(point.y().expect("y")),
    }
}

pub fn sign_jws_es384(header: &Value, payload: &Value, key: &p384::ecdsa::SigningKey) -> Vec<u8> {
    let header_b64 = B64Url::from_bytes(&serde_json::to_vec(header).expect("header"));
    let payload_b64 = B64Url::from_bytes(&serde_json::to_vec(payload).expect("payload"));
    let signing_input = format!("{}.{}", header_b64.as_str(), payload_b64.as_str());
    let sig: p384::ecdsa::Signature = key.sign(signing_input.as_bytes());
    let sig_b64 = B64Url::from_bytes(&sig.to_bytes());
    format!("{signing_input}.{}", sig_b64.as_str()).into_bytes()
}

pub fn sign_jws_es256(header: &Value, payload: &Value, key: &p256::ecdsa::SigningKey) -> Vec<u8> {
    let header_b64 = B64Url::from_bytes(&serde_json::to_vec(header).expect("header"));
    let payload_b64 = B64Url::from_bytes(&serde_json::to_vec(payload).expect("payload"));
    let signing_input = format!("{}.{}", header_b64.as_str(), payload_b64.as_str());
    let sig: p256::ecdsa::Signature = key.sign(signing_input.as_bytes());
    let sig_b64 = B64Url::from_bytes(&sig.to_bytes());
    format!("{signing_input}.{}", sig_b64.as_str()).into_bytes()
}

pub fn expected_nonce_hex(binding: &[u8; 64], mode: NonceBindingMode) -> String {
    match mode {
        NonceBindingMode::Bcap1ProviderSha256 => {
            hex_encode(&provider_binding_digest(NVIDIA_CC_V0_PROVIDER, binding).expect("derive"))
        }
        NonceBindingMode::Bcap1TranscriptSha512 => hex_encode(binding),
    }
}

pub fn h100_submod(uuid: &str, clique_id: Option<&str>) -> Value {
    let mut obj = json!({
        "x-nvidia-gpu-arch-check": true,
        "x-nvidia-gpu-architecture": "HOPPER",
        "hwmodel": "H100",
        "x-nvidia-gpu-board-part": H100_BOARD_PART,
        "ueid": uuid,
        "x-nvidia-gpu-cc-mode": "ON",
        "dbgstat": "disabled",
        "secboot": true,
        "measres": "success",
        "x-nvidia-gpu-rim-signature-verified": true,
        "x-nvidia-gpu-rim-fetched": true,
        "x-nvidia-gpu-vbios-version": H100_VBIOS_VERSION,
        "x-nvidia-gpu-vbios-rim-digest": H100_VBIOS_DIGEST,
        "x-nvidia-gpu-driver-version": H100_DRIVER_VERSION,
        "x-nvidia-gpu-driver-rim-digest": H100_DRIVER_DIGEST,
        "x-nvidia-gpu-rim-digest": H100_RIM_DIGEST,
        "x-nvidia-gpu-attestation-cert-chain": {
            "x-nvidia-cert-status": "valid",
            "x-nvidia-cert-ocsp-status": "good"
        },
        "x-nvidia-gpu-driver-rim-cert-chain": {
            "x-nvidia-cert-status": "valid",
            "x-nvidia-cert-ocsp-status": "good"
        },
        "x-nvidia-gpu-vbios-rim-cert-chain": {
            "x-nvidia-cert-status": "valid",
            "x-nvidia-cert-ocsp-status": "good"
        }
    });
    if let Some(clique) = clique_id {
        obj["x-nvidia-gpu-nvlink-clique-id"] = json!(clique);
        obj["x-nvidia-gpu-topology-mode"] = json!("NVLINK");
        obj["x-nvidia-gpu-nvswitch-count"] = json!(4);
    }
    obj
}

pub fn nras_eat_payload(nonce_hex: &str, submods: Value) -> Value {
    json!({
        "iss": TEST_ISSUER,
        "iat": IAT_SECS,
        "nbf": IAT_SECS,
        "exp": EXP_SECS,
        "eat_nonce": nonce_hex,
        "x-nvidia-overall-att-result": true,
        "submods": submods
    })
}

pub fn jws_header(alg: &str, kid: &str) -> Value {
    json!({
        "alg": alg,
        "typ": "eat+jwt",
        "kid": kid
    })
}

pub fn base_h100_policy(
    key_es384: &p384::ecdsa::SigningKey,
    rim_root_der: Option<Vec<u8>>,
) -> NvidiaGpuPolicyArtifactV1 {
    NvidiaGpuPolicyArtifactV1 {
        profile: NVIDIA_CC_V0_PROVIDER.to_owned(),
        allowed_architectures: vec!["HOPPER".to_owned(), "BLACKWELL".to_owned()],
        allowed_gpu_models: vec!["H100".to_owned(), "H200".to_owned(), "B200".to_owned()],
        allowed_board_parts: vec![H100_BOARD_PART.to_owned()],
        require_cc_mode: true,
        allow_debug_mode: false,
        require_secboot: true,
        require_rim_matched: true,
        allowed_vbios_versions: vec![H100_VBIOS_VERSION.to_owned()],
        allowed_vbios_digests: vec![H100_VBIOS_DIGEST.to_owned()],
        allowed_driver_versions: vec![H100_DRIVER_VERSION.to_owned()],
        allowed_driver_digests: vec![H100_DRIVER_DIGEST.to_owned()],
        allowed_rim_digests: vec![H100_RIM_DIGEST.to_owned()],
        allowed_evidence_statuses: vec!["PASS".to_owned()],
        min_collateral_issued_ms: U64Decimal::new(&MIN_COLLATERAL_ISSUED_MS.to_string()).unwrap(),
        max_collateral_age_ms: U64Decimal::new(&MAX_COLLATERAL_AGE_MS.to_string()).unwrap(),
        nonce_binding: NonceBindingMode::Bcap1ProviderSha256,
        min_gpu_count: 1,
        max_gpu_count: Some(8),
        expected_gpu_count: None,
        require_nvlink_topology: None,
        allowed_issuers: vec![TEST_ISSUER.to_owned()],
        pinned_jwks: vec![p384_jwk(TEST_KID_ES384, key_es384)],
        pinned_rim_root_certs_der: rim_root_der
            .into_iter()
            .map(|der| B64Url::from_bytes(&der))
            .collect(),
        require_cert_chain_ocsp_valid: true,
        max_clock_skew_ms: Some(5_000),
        allow_nras_verified_rim_without_digest: false,
    }
}

/// Builds a realistic live NVIDIA NRAS v3/v4 detached per-GPU claim set
/// (with `hwmodel: "GH100 A01 GSP BROM"`, `x-nvidia-gpu-attestation-report-cert-chain`,
/// and all split driver/VBIOS RIM verification claims, omitting `x-nvidia-gpu-cc-mode`
/// and raw `x-nvidia-gpu-rim-digest` just like live NRAS v3/v4).
pub fn live_nras_v4_h100_submod(nonce_hex: &str, uuid: &str, clique_id: Option<&str>) -> Value {
    let mut obj = json!({
        "iss": TEST_ISSUER,
        "iat": IAT_SECS,
        "nbf": IAT_SECS,
        "exp": EXP_SECS,
        "eat_nonce": nonce_hex,
        "hwmodel": "GH100 A01 GSP BROM",
        "ueid": uuid,
        "oemid": "5703",
        "secboot": true,
        "dbgstat": "disabled",
        "measres": "success",
        "x-nvidia-gpu-arch-check": true,
        "x-nvidia-gpu-board-part": H100_BOARD_PART,
        "x-nvidia-gpu-attestation-report-parsed": true,
        "x-nvidia-gpu-attestation-report-nonce-match": true,
        "x-nvidia-gpu-attestation-report-signature-verified": true,
        "x-nvidia-gpu-attestation-report-cert-chain-fwid-match": true,
        "x-nvidia-gpu-driver-version": H100_DRIVER_VERSION,
        "x-nvidia-gpu-driver-rim-fetched": true,
        "x-nvidia-gpu-driver-rim-schema-validated": true,
        "x-nvidia-gpu-driver-rim-signature-verified": true,
        "x-nvidia-gpu-driver-rim-version-match": true,
        "x-nvidia-gpu-driver-rim-measurements-available": true,
        "x-nvidia-gpu-vbios-version": H100_VBIOS_VERSION,
        "x-nvidia-gpu-vbios-rim-fetched": true,
        "x-nvidia-gpu-vbios-rim-schema-validated": true,
        "x-nvidia-gpu-vbios-rim-signature-verified": true,
        "x-nvidia-gpu-vbios-rim-version-match": true,
        "x-nvidia-gpu-vbios-rim-measurements-available": true,
        "x-nvidia-gpu-vbios-index-no-conflict": true,
        "x-nvidia-mismatch-opaque-data-records": [],
        "x-nvidia-gpu-attestation-report-cert-chain": {
            "x-nvidia-cert-status": "valid",
            "x-nvidia-cert-ocsp-status": "good",
            "x-nvidia-cert-ocsp-response-valid": true,
            "x-nvidia-cert-ocsp-nonce-matches": true,
            "x-nvidia-cert-revocation-reason": null
        },
        "x-nvidia-gpu-driver-rim-cert-chain": {
            "x-nvidia-cert-status": "valid",
            "x-nvidia-cert-ocsp-status": "good",
            "x-nvidia-cert-ocsp-response-valid": true,
            "x-nvidia-cert-ocsp-nonce-matches": true,
            "x-nvidia-cert-revocation-reason": null
        },
        "x-nvidia-gpu-vbios-rim-cert-chain": {
            "x-nvidia-cert-status": "valid",
            "x-nvidia-cert-ocsp-status": "good",
            "x-nvidia-cert-ocsp-response-valid": true,
            "x-nvidia-cert-ocsp-nonce-matches": true,
            "x-nvidia-cert-revocation-reason": null
        }
    });
    if let Some(clique) = clique_id {
        obj["x-nvidia-gpu-nvlink-clique-id"] = json!(clique);
        obj["x-nvidia-gpu-topology-mode"] = json!("NVLINK");
        obj["x-nvidia-gpu-nvswitch-count"] = json!(4);
    }
    obj
}

/// Builds a policy matching live NVIDIA NRAS v3/v4 detached EAT tokens
/// (`allow_nras_verified_rim_without_digest: true` with pinned driver & VBIOS
/// versions and `GH100 A01 GSP BROM` model).
pub fn live_nras_v4_h100_policy(key_es384: &p384::ecdsa::SigningKey) -> NvidiaGpuPolicyArtifactV1 {
    let mut policy = base_h100_policy(key_es384, None);
    policy.allowed_gpu_models = vec!["GH100 A01 GSP BROM".to_owned()];
    policy.allowed_vbios_digests.clear();
    policy.allowed_driver_digests.clear();
    policy.allowed_rim_digests.clear();
    policy.allow_nras_verified_rim_without_digest = true;
    policy
}

/// Signs an RFC 9711 NVIDIA NRAS detached EAT JSON bundle:
/// `[["JWT", overall_jwt], {"GPU-0": gpu0_jwt, ...}]` with SHA-256 digests
/// over each detached compact JWT string.
pub fn sign_nras_detached_eat_es384(
    nonce_hex: &str,
    submod_payloads: Vec<(&str, Value)>,
    key: &p384::ecdsa::SigningKey,
    kid: &str,
) -> Vec<u8> {
    let header = jws_header("ES384", kid);
    let mut submod_digests = serde_json::Map::new();
    let mut detached_map = serde_json::Map::new();
    for (device_id, payload) in submod_payloads {
        let jwt_bytes = sign_jws_es384(&header, &payload, key);
        let jwt_str = String::from_utf8(jwt_bytes).expect("utf8 jwt");
        let digest_hex = hex_encode(&Sha256::digest(jwt_str.as_bytes()));
        submod_digests.insert(
            device_id.to_owned(),
            json!(["DIGEST", ["SHA-256", digest_hex]]),
        );
        detached_map.insert(device_id.to_owned(), json!(jwt_str));
    }
    let overall_payload = json!({
        "iss": TEST_ISSUER,
        "iat": IAT_SECS,
        "nbf": IAT_SECS,
        "exp": EXP_SECS,
        "eat_nonce": nonce_hex,
        "x-nvidia-overall-att-result": true,
        "submods": Value::Object(submod_digests),
    });
    let overall_jwt =
        String::from_utf8(sign_jws_es384(&header, &overall_payload, key)).expect("overall jwt");
    serde_json::to_vec(&json!([["JWT", overall_jwt], Value::Object(detached_map)])).expect("json")
}

pub fn multi_gpu_topology_req() -> NvidiaTopologyRequirementV1 {
    NvidiaTopologyRequirementV1 {
        require_clique_uniform: true,
        min_nvswitch_count: Some(4),
        allowed_topology_modes: vec!["NVLINK".to_owned()],
    }
}

pub fn sample_snapshot(policy: &NvidiaGpuPolicyArtifactV1) -> SignedSecuritySnapshot {
    let artifact = policy
        .to_provider_artifact("nvidia-policy-1")
        .expect("artifact");
    let body = SecuritySnapshotBody {
        security_epoch: U64Decimal::new("1").unwrap(),
        policy_id: "nvidia-cc-policy-v1".to_owned(),
        policy_digest: B64Url::from_bytes(&[0xaa; 32]),
        provider_artifacts: vec![artifact],
        trust_material: BTreeMap::new().into_iter().collect(),
        valid_from_ms: U64Decimal::new(&(NOW_MS - 600_000).to_string()).unwrap(),
        valid_until_ms: U64Decimal::new(&(NOW_MS + 3_600_000).to_string()).unwrap(),
        signer_key_id: "snapshot-signer-1".to_owned(),
    };
    let trust_digest = B64Url::from_bytes(&Sha256::digest(
        jcs_bytes(&serde_json::to_value(&body).unwrap()).unwrap(),
    ));
    SignedSecuritySnapshot {
        body,
        trust_digest,
        algorithm: "ES384".to_owned(),
        signature: B64Url::from_bytes(&[0x55; 96]),
    }
}

pub fn sample_challenge(snapshot: &SignedSecuritySnapshot) -> Challenge {
    Challenge {
        protocol_version: PROTOCOL_VERSION,
        challenge_id: B64Url::from_bytes(&[0x01; 16]),
        nonce: B64Url::from_bytes(&[0x02; 32]),
        subject: AttestationSubject {
            kind: "brc100-public-key".to_owned(),
            value: SUBJECT_PUBKEY_HEX.to_owned(),
        },
        audience: "atlas.binary.example".to_owned(),
        context: "gpu-model-license-v1".to_owned(),
        context_digest: B64Url::from_bytes(&[0x03; 32]),
        policy_id: snapshot.body.policy_id.clone(),
        policy_digest: snapshot.body.policy_digest.clone(),
        security_epoch: snapshot.body.security_epoch,
        trust_digest: snapshot.trust_digest.clone(),
        issued_at_ms: U64Decimal::new(&(NOW_MS - 10_000).to_string()).unwrap(),
        expires_at_ms: U64Decimal::new(&(NOW_MS + 60_000).to_string()).unwrap(),
    }
}

pub fn nras_component(component_id: &str, token: &[u8]) -> EvidenceComponent {
    EvidenceComponent {
        component_id: component_id.to_owned(),
        provider: NVIDIA_CC_V0_PROVIDER.to_owned(),
        media_type: NVIDIA_CC_V0_NRAS_EAT_MEDIA_TYPE.to_owned(),
        evidence: B64Url::from_bytes(token),
        endorsements: None,
        untrusted_metadata: None,
    }
}

pub fn nras_detached_component(component_id: &str, detached_json: &[u8]) -> EvidenceComponent {
    EvidenceComponent {
        component_id: component_id.to_owned(),
        provider: NVIDIA_CC_V0_PROVIDER.to_owned(),
        media_type: binary_attestation_nvidia::NVIDIA_CC_V0_NRAS_DETACHED_EAT_MEDIA_TYPE.to_owned(),
        evidence: B64Url::from_bytes(detached_json),
        endorsements: None,
        untrusted_metadata: None,
    }
}

pub fn spdm_component(component_id: &str, envelope_json: &[u8]) -> EvidenceComponent {
    EvidenceComponent {
        component_id: component_id.to_owned(),
        provider: NVIDIA_CC_V0_PROVIDER.to_owned(),
        media_type: NVIDIA_CC_V0_SPDM_QUOTE_MEDIA_TYPE.to_owned(),
        evidence: B64Url::from_bytes(envelope_json),
        endorsements: None,
        untrusted_metadata: None,
    }
}

pub fn make_spdm_report(
    nonce_hex: &str,
    gpus: Vec<LocalSpdmGpuMeasurementV1>,
) -> LocalSpdmCcReportV1 {
    LocalSpdmCcReportV1 {
        format: SPDM_CC_QUOTE_FORMAT_V1.to_owned(),
        nonce: nonce_hex.to_owned(),
        issued_at_ms: U64Decimal::new(&(IAT_SECS * 1_000).to_string()).unwrap(),
        expires_at_ms: U64Decimal::new(&(EXP_SECS * 1_000).to_string()).unwrap(),
        overall_result: "PASS".to_owned(),
        ocsp_status: "good".to_owned(),
        ocsp_produced_at_ms: U64Decimal::new(&(IAT_SECS * 1_000).to_string()).unwrap(),
        ocsp_next_update_ms: U64Decimal::new(&(EXP_SECS * 1_000).to_string()).unwrap(),
        gpus,
    }
}

pub fn make_spdm_h100_gpu(device_id: &str, uuid: &str) -> LocalSpdmGpuMeasurementV1 {
    LocalSpdmGpuMeasurementV1 {
        device_id: device_id.to_owned(),
        uuid: Some(uuid.to_owned()),
        architecture: "HOPPER".to_owned(),
        model: "H100".to_owned(),
        board_part: Some(H100_BOARD_PART.to_owned()),
        cc_mode: "ON".to_owned(),
        debug_mode: false,
        secboot: true,
        rim_matched: true,
        vbios_version: Some(H100_VBIOS_VERSION.to_owned()),
        vbios_digest: Some(H100_VBIOS_DIGEST.to_owned()),
        driver_version: Some(H100_DRIVER_VERSION.to_owned()),
        driver_digest: Some(H100_DRIVER_DIGEST.to_owned()),
        rim_digest: H100_RIM_DIGEST.to_owned(),
        nvlink_clique_id: Some("clique-0".to_owned()),
        topology_mode: Some("NVLINK".to_owned()),
        nvswitch_count: Some(4),
        advisories: vec![],
    }
}

pub fn sign_spdm_with_x509_chain(
    report: &LocalSpdmCcReportV1,
    leaf_key: &p384::ecdsa::SigningKey,
    chain_der: Vec<Vec<u8>>,
) -> Vec<u8> {
    let canonical = jcs_bytes(report).expect("jcs");
    let sig: p384::ecdsa::Signature = leaf_key.sign(&canonical);
    let envelope = LocalSpdmCcQuoteEnvelopeV1 {
        report: report.clone(),
        signature_algorithm: JwsAlgorithm::Es384,
        signature: B64Url::from_bytes(&sig.to_bytes()),
        signer: LocalSpdmSignerV1::X509CertChain {
            certs_der: chain_der
                .into_iter()
                .map(|c| B64Url::from_bytes(&c))
                .collect(),
        },
    };
    serde_json::to_vec(&envelope).expect("envelope")
}

/// Builds a deterministic DER X.509 v3 P-384 certificate signed by `issuer_key`.
pub fn make_p384_cert_der(
    subject_cn: &str,
    issuer_cn: &str,
    serial: u8,
    subject_key: &p384::ecdsa::SigningKey,
    issuer_key: &p384::ecdsa::SigningKey,
    is_ca: bool,
    validity_secs: (u64, u64),
) -> Vec<u8> {
    let (not_before_secs, not_after_secs) = validity_secs;
    let oid_ec_pub = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
    let oid_secp384r1 = ObjectIdentifier::new_unwrap("1.3.132.0.34");
    let oid_ecdsa_sha384 = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.3");
    let oid_bc = ObjectIdentifier::new_unwrap("2.5.29.19");

    let sig_alg = AlgorithmIdentifierOwned {
        oid: oid_ecdsa_sha384,
        parameters: None,
    };
    let spki_params = Any::encode_from(&oid_secp384r1).expect("curve oid");
    let point = subject_key.verifying_key().to_encoded_point(false);
    let spki = SubjectPublicKeyInfoOwned {
        algorithm: AlgorithmIdentifierOwned {
            oid: oid_ec_pub,
            parameters: Some(spki_params),
        },
        subject_public_key: BitString::from_bytes(point.as_bytes()).expect("spki bitstring"),
    };

    let bc = BasicConstraints {
        ca: is_ca,
        path_len_constraint: None,
    };
    let bc_der = bc.to_der().expect("bc der");
    let ext = Extension {
        extn_id: oid_bc,
        critical: true,
        extn_value: OctetString::new(bc_der).expect("octet"),
    };

    let subject: Name = format!("CN={subject_cn}").parse().expect("subject");
    let issuer: Name = format!("CN={issuer_cn}").parse().expect("issuer");
    let not_before = Time::UtcTime(
        UtcTime::from_unix_duration(std::time::Duration::from_secs(not_before_secs)).expect("nb"),
    );
    let not_after = Time::UtcTime(
        UtcTime::from_unix_duration(std::time::Duration::from_secs(not_after_secs)).expect("na"),
    );

    let tbs = TbsCertificate {
        version: Version::V3,
        serial_number: SerialNumber::new(&[serial]).expect("serial"),
        signature: sig_alg.clone(),
        issuer,
        validity: Validity {
            not_before,
            not_after,
        },
        subject,
        subject_public_key_info: spki,
        issuer_unique_id: None,
        subject_unique_id: None,
        extensions: Some(vec![ext]),
    };
    let tbs_der = tbs.to_der().expect("tbs der");
    let sig: p384::ecdsa::Signature = issuer_key.sign(&tbs_der);
    let sig_der = sig.to_der();
    let cert = Certificate {
        tbs_certificate: tbs,
        signature_algorithm: sig_alg,
        signature: BitString::from_bytes(sig_der.as_bytes()).expect("sig bitstring"),
    };
    cert.to_der().expect("cert der")
}
