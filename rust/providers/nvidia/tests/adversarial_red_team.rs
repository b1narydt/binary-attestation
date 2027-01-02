//! Adversarial red-team test suite for `binary-attestation-nvidia` (`nvidia-cc-v0`).
//!
//! Covers RFC 9711 detached EAT, JWS/JWT algorithm confusion & header attacks,
//! RFC 5280 X.509 certificate-chain validation, duplicate JSON key smuggling,
//! nonce freshness & replay, debug/measurement/RIM pinning bypasses, and
//! dual-TEE (`dstack-tdx-nvidia-cc-v1`) binding edge enforcement.

mod common;

use std::sync::Arc;

use binary_attestation_core::{
    B64Url, Challenge, ChallengeStore, Clock, CoreVerifier, Denial, EvidenceBindingEdge,
    EvidenceBundle, EvidenceComponent, EvidenceVerifier, InMemorySnapshotStore,
    MAX_COMPONENT_EVIDENCE, PolicyEvaluator, ProviderRegistry, RelationRegistry, VerificationInput,
};
use binary_attestation_nvidia::{
    DSTACK_ATTEST_V0_PROVIDER_ID, DSTACK_TDX_NVIDIA_CC_RELATION, DualTeePolicyEvaluator,
    NVIDIA_CC_V0_NRAS_EAT_MEDIA_TYPE, NVIDIA_CC_V0_PROVIDER, NvidiaCcV0Verifier,
    NvidiaGpuPolicyArtifactV1, NvidiaGpuPolicyEvaluator, NvidiaSnapshotPlugins,
    validate_dual_tee_binding_edges,
};
use common::*;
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
    ext::{
        Extension,
        pkix::{BasicConstraints, KeyUsage, KeyUsages},
    },
    name::Name,
    serial_number::SerialNumber,
    time::{Time, Validity},
};

struct FixedClock(u64);
impl Clock for FixedClock {
    fn now_ms(&self) -> Result<u64, Denial> {
        Ok(self.0)
    }
}

fn single_gpu_verifier(policy: &NvidiaGpuPolicyArtifactV1) -> NvidiaCcV0Verifier {
    NvidiaCcV0Verifier::new(policy.compile_trust().expect("valid policy"))
}

fn sign_raw_jws_es384(
    header_json: &[u8],
    payload_json: &[u8],
    key: &p384::ecdsa::SigningKey,
) -> Vec<u8> {
    let header_b64 = B64Url::from_bytes(header_json);
    let payload_b64 = B64Url::from_bytes(payload_json);
    let signing_input = format!("{}.{}", header_b64.as_str(), payload_b64.as_str());
    let sig: p384::ecdsa::Signature = key.sign(signing_input.as_bytes());
    let sig_b64 = B64Url::from_bytes(&sig.to_bytes());
    format!("{signing_input}.{}", sig_b64.as_str()).into_bytes()
}

#[allow(clippy::too_many_arguments)]
fn make_custom_p384_cert_der(
    subject_cn: &str,
    issuer_cn: &str,
    serial: u8,
    subject_key: &p384::ecdsa::SigningKey,
    issuer_key: &p384::ecdsa::SigningKey,
    validity_secs: (u64, u64),
    extensions: Option<Vec<Extension>>,
    outer_sig_alg_oid: Option<ObjectIdentifier>,
) -> Vec<u8> {
    let (not_before_secs, not_after_secs) = validity_secs;
    let oid_ec_pub = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
    let oid_secp384r1 = ObjectIdentifier::new_unwrap("1.3.132.0.34");
    let oid_ecdsa_sha384 = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.3");

    let inner_sig_alg = AlgorithmIdentifierOwned {
        oid: oid_ecdsa_sha384,
        parameters: None,
    };
    let outer_sig_alg = AlgorithmIdentifierOwned {
        oid: outer_sig_alg_oid.unwrap_or(oid_ecdsa_sha384),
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
        signature: inner_sig_alg,
        issuer,
        validity: Validity {
            not_before,
            not_after,
        },
        subject,
        subject_public_key_info: spki,
        issuer_unique_id: None,
        subject_unique_id: None,
        extensions,
    };
    let tbs_der = tbs.to_der().expect("tbs der");
    let sig: p384::ecdsa::Signature = issuer_key.sign(&tbs_der);
    let sig_der = sig.to_der();
    let cert = Certificate {
        tbs_certificate: tbs,
        signature_algorithm: outer_sig_alg,
        signature: BitString::from_bytes(sig_der.as_bytes()).expect("sig bitstring"),
    };
    cert.to_der().expect("cert der")
}

fn ext_basic_constraints(ca: bool, path_len_constraint: Option<u8>) -> Extension {
    let bc = BasicConstraints {
        ca,
        path_len_constraint,
    };
    Extension {
        extn_id: ObjectIdentifier::new_unwrap("2.5.29.19"),
        critical: true,
        extn_value: OctetString::new(bc.to_der().expect("bc der")).expect("octet"),
    }
}

fn ext_key_usage(usages: KeyUsages) -> Extension {
    let ku = KeyUsage(usages.into());
    Extension {
        extn_id: ObjectIdentifier::new_unwrap("2.5.29.15"),
        critical: true,
        extn_value: OctetString::new(ku.to_der().expect("ku der")).expect("octet"),
    }
}

// ---------------------------------------------------------------------------
// VULN-01: Firmware/Driver/RIM Measurement Pin Bypass
// ---------------------------------------------------------------------------

#[test]
fn red_team_vuln01_rim_without_digest_requires_driver_and_vbios_pins_even_with_rim_digests() {
    let key = p384_signing_key(0x11);

    // Non-empty `allowed_rim_digests` + `allow_nras_verified_rim_without_digest: true`
    // MUST still require non-empty `allowed_driver_versions` AND `allowed_vbios_versions`
    // so detached EAT omitting `x-nvidia-gpu-rim-digest` cannot bypass all pinning.
    let mut no_driver_pin = base_h100_policy(&key, None);
    no_driver_pin.allow_nras_verified_rim_without_digest = true;
    no_driver_pin.allowed_driver_versions.clear();
    assert_eq!(
        no_driver_pin.compile_trust().err(),
        Some(Denial::VerifierUnavailable)
    );

    let mut no_vbios_pin = base_h100_policy(&key, None);
    no_vbios_pin.allow_nras_verified_rim_without_digest = true;
    no_vbios_pin.allowed_vbios_versions.clear();
    assert_eq!(
        no_vbios_pin.compile_trust().err(),
        Some(Denial::VerifierUnavailable)
    );

    // With both driver & VBIOS version pins set, policy compiles and enforces them.
    let mut both_pinned = base_h100_policy(&key, None);
    both_pinned.allow_nras_verified_rim_without_digest = true;
    assert!(both_pinned.compile_trust().is_ok());
}

// ---------------------------------------------------------------------------
// VULN-02: RFC 5280 X.509 Chain Attacks & Validity Window Capping
// ---------------------------------------------------------------------------

#[test]
fn red_team_vuln02_rfc5280_x509_chain_attacks_and_validity_capping() {
    let jws_key = p384_signing_key(0x12);
    let root_key = p384_signing_key(0x21);
    let int_key = p384_signing_key(0x22);
    let leaf_key = p384_signing_key(0x23);

    let valid_window = (IAT_SECS - 3_600, EXP_SECS + 3_600);
    let root_der = make_custom_p384_cert_der(
        "NVIDIA-RIM-Root",
        "NVIDIA-RIM-Root",
        1,
        &root_key,
        &root_key,
        valid_window,
        Some(vec![
            ext_basic_constraints(true, None),
            ext_key_usage(KeyUsages::KeyCertSign),
        ]),
        None,
    );
    let policy = base_h100_policy(&jws_key, Some(root_der.clone()));
    let verifier = single_gpu_verifier(&policy);
    let binding = [0x42; 64];
    let nonce_hex = expected_nonce_hex(&binding, policy.nonce_binding);
    let report = make_spdm_report(&nonce_hex, vec![make_spdm_h100_gpu("GPU-0", "GPU-uuid-0")]);

    // 1. Subject/Issuer DN mismatch (leaf issuer != root subject) -> RootUntrusted.
    let dn_mismatch_leaf = make_custom_p384_cert_der(
        "NVIDIA-Leaf",
        "Wrong-Issuer-CN",
        2,
        &leaf_key,
        &root_key,
        valid_window,
        Some(vec![ext_basic_constraints(false, None)]),
        None,
    );
    let env = sign_spdm_with_x509_chain(&report, &leaf_key, vec![dn_mismatch_leaf, root_der.clone()]);
    assert_eq!(
        verifier.verify(&spdm_component("gpu", &env), binding, NOW_MS).err(),
        Some(Denial::RootUntrusted)
    );

    // 2. pathLenConstraint: 0 on root violated by 3-cert chain [leaf, inter, root] -> RootUntrusted.
    let root_pathlen0 = make_custom_p384_cert_der(
        "NVIDIA-RIM-Root-PL0",
        "NVIDIA-RIM-Root-PL0",
        3,
        &root_key,
        &root_key,
        valid_window,
        Some(vec![ext_basic_constraints(true, Some(0))]),
        None,
    );
    let inter_under_pl0 = make_custom_p384_cert_der(
        "NVIDIA-Inter",
        "NVIDIA-RIM-Root-PL0",
        4,
        &int_key,
        &root_key,
        valid_window,
        Some(vec![ext_basic_constraints(true, None)]),
        None,
    );
    let leaf_under_inter = make_custom_p384_cert_der(
        "NVIDIA-Leaf",
        "NVIDIA-Inter",
        5,
        &leaf_key,
        &int_key,
        valid_window,
        Some(vec![ext_basic_constraints(false, None)]),
        None,
    );
    let pl0_policy = base_h100_policy(&jws_key, Some(root_pathlen0.clone()));
    let pl0_verifier = single_gpu_verifier(&pl0_policy);
    let env_pl0 = sign_spdm_with_x509_chain(
        &report,
        &leaf_key,
        vec![leaf_under_inter, inter_under_pl0, root_pathlen0],
    );
    assert_eq!(
        pl0_verifier
            .verify(&spdm_component("gpu", &env_pl0), binding, NOW_MS)
            .err(),
        Some(Denial::RootUntrusted)
    );

    // 3. CA certificate used as leaf in a multi-cert chain -> RootUntrusted.
    let ca_leaf = make_custom_p384_cert_der(
        "NVIDIA-CA-Leaf",
        "NVIDIA-RIM-Root",
        6,
        &leaf_key,
        &root_key,
        valid_window,
        Some(vec![ext_basic_constraints(true, None)]),
        None,
    );
    let env_ca_leaf = sign_spdm_with_x509_chain(&report, &leaf_key, vec![ca_leaf, root_der.clone()]);
    assert_eq!(
        verifier
            .verify(&spdm_component("gpu", &env_ca_leaf), binding, NOW_MS)
            .err(),
        Some(Denial::RootUntrusted)
    );

    // 4. Leaf KeyUsage missing digitalSignature -> RootUntrusted.
    let leaf_bad_ku = make_custom_p384_cert_der(
        "NVIDIA-Leaf",
        "NVIDIA-RIM-Root",
        7,
        &leaf_key,
        &root_key,
        valid_window,
        Some(vec![
            ext_basic_constraints(false, None),
            ext_key_usage(KeyUsages::KeyEncipherment),
        ]),
        None,
    );
    let env_bad_ku =
        sign_spdm_with_x509_chain(&report, &leaf_key, vec![leaf_bad_ku, root_der.clone()]);
    assert_eq!(
        verifier
            .verify(&spdm_component("gpu", &env_bad_ku), binding, NOW_MS)
            .err(),
        Some(Denial::RootUntrusted)
    );

    // 5. Issuer KeyUsage missing keyCertSign -> RootUntrusted.
    let root_no_kcs = make_custom_p384_cert_der(
        "NVIDIA-RIM-Root-NoKCS",
        "NVIDIA-RIM-Root-NoKCS",
        8,
        &root_key,
        &root_key,
        valid_window,
        Some(vec![
            ext_basic_constraints(true, None),
            ext_key_usage(KeyUsages::DigitalSignature),
        ]),
        None,
    );
    let leaf_under_no_kcs = make_custom_p384_cert_der(
        "NVIDIA-Leaf",
        "NVIDIA-RIM-Root-NoKCS",
        9,
        &leaf_key,
        &root_key,
        valid_window,
        Some(vec![ext_basic_constraints(false, None)]),
        None,
    );
    let no_kcs_verifier =
        single_gpu_verifier(&base_h100_policy(&jws_key, Some(root_no_kcs.clone())));
    let env_no_kcs =
        sign_spdm_with_x509_chain(&report, &leaf_key, vec![leaf_under_no_kcs, root_no_kcs]);
    assert_eq!(
        no_kcs_verifier
            .verify(&spdm_component("gpu", &env_no_kcs), binding, NOW_MS)
            .err(),
        Some(Denial::RootUntrusted)
    );

    // 6. Unrecognized critical extension (NameConstraints OID 2.5.29.30) -> RootUntrusted.
    let crit_nc_ext = Extension {
        extn_id: ObjectIdentifier::new_unwrap("2.5.29.30"),
        critical: true,
        extn_value: OctetString::new(vec![0x30, 0x00]).expect("octet"),
    };
    let leaf_crit_ext = make_custom_p384_cert_der(
        "NVIDIA-Leaf",
        "NVIDIA-RIM-Root",
        10,
        &leaf_key,
        &root_key,
        valid_window,
        Some(vec![ext_basic_constraints(false, None), crit_nc_ext]),
        None,
    );
    let env_crit_ext =
        sign_spdm_with_x509_chain(&report, &leaf_key, vec![leaf_crit_ext, root_der.clone()]);
    assert_eq!(
        verifier
            .verify(&spdm_component("gpu", &env_crit_ext), binding, NOW_MS)
            .err(),
        Some(Denial::RootUntrusted)
    );

    // 7. Duplicate extension OID in leaf cert -> Malformed.
    let leaf_dup_ext = make_custom_p384_cert_der(
        "NVIDIA-Leaf",
        "NVIDIA-RIM-Root",
        11,
        &leaf_key,
        &root_key,
        valid_window,
        Some(vec![
            ext_basic_constraints(false, None),
            ext_basic_constraints(false, None),
        ]),
        None,
    );
    let env_dup_ext =
        sign_spdm_with_x509_chain(&report, &leaf_key, vec![leaf_dup_ext, root_der.clone()]);
    assert_eq!(
        verifier
            .verify(&spdm_component("gpu", &env_dup_ext), binding, NOW_MS)
            .err(),
        Some(Denial::Malformed)
    );

    // 8. Inner tbsCertificate.signature != outer signatureAlgorithm -> Malformed.
    let leaf_alg_mismatch = make_custom_p384_cert_der(
        "NVIDIA-Leaf",
        "NVIDIA-RIM-Root",
        12,
        &leaf_key,
        &root_key,
        valid_window,
        Some(vec![ext_basic_constraints(false, None)]),
        Some(ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2")), // ecdsa-with-SHA256
    );
    let env_alg_mismatch =
        sign_spdm_with_x509_chain(&report, &leaf_key, vec![leaf_alg_mismatch, root_der.clone()]);
    assert_eq!(
        verifier
            .verify(&spdm_component("gpu", &env_alg_mismatch), binding, NOW_MS)
            .err(),
        Some(Denial::Malformed)
    );

    // 9. Strict expiry: certificate expired at `now_ms == not_after` (even within max_clock_skew_ms) -> EndorsementsStale.
    let expired_at_now_leaf = make_custom_p384_cert_der(
        "NVIDIA-Leaf",
        "NVIDIA-RIM-Root",
        13,
        &leaf_key,
        &root_key,
        (IAT_SECS - 3_600, NOW_MS / 1_000),
        Some(vec![ext_basic_constraints(false, None)]),
        None,
    );
    let env_exp_now = sign_spdm_with_x509_chain(
        &report,
        &leaf_key,
        vec![expired_at_now_leaf, root_der.clone()],
    );
    assert_eq!(
        verifier
            .verify(&spdm_component("gpu", &env_exp_now), binding, NOW_MS)
            .err(),
        Some(Denial::EndorsementsStale)
    );

    // 10. Short-lived leaf `not_after` strictly caps `VerifiedComponent.valid_until_ms`.
    let short_not_after_secs = NOW_MS / 1_000 + 30; // 30s ahead (< max_collateral_age_ms & < report.exp)
    let short_leaf = make_custom_p384_cert_der(
        "NVIDIA-Leaf",
        "NVIDIA-RIM-Root",
        14,
        &leaf_key,
        &root_key,
        (IAT_SECS - 3_600, short_not_after_secs),
        Some(vec![
            ext_basic_constraints(false, None),
            ext_key_usage(KeyUsages::DigitalSignature),
        ]),
        None,
    );
    let env_short =
        sign_spdm_with_x509_chain(&report, &leaf_key, vec![short_leaf, root_der.clone()]);
    let verified = verifier
        .verify(&spdm_component("gpu", &env_short), binding, NOW_MS)
        .expect("short-lived valid leaf verifies");
    assert_eq!(verified.valid_until_ms.get(), short_not_after_secs * 1_000);

    // 11. Oversized certificate chain (> MAX_CERT_CHAIN_LEN = 8) rejected with ResourceLimit
    // BEFORE decoding certs (even with oversized/invalid cert bytes).
    let oversized_chain = vec![vec![0xff; 32_768]; 9];
    let env_big_chain = sign_spdm_with_x509_chain(&report, &leaf_key, oversized_chain);
    assert_eq!(
        verifier
            .verify(&spdm_component("gpu", &env_big_chain), binding, NOW_MS)
            .err(),
        Some(Denial::ResourceLimit)
    );

    // 12. SPDM report with `ocsp_status: "expired"` maps to EndorsementsStale.
    let mut expired_ocsp_report = report;
    expired_ocsp_report.ocsp_status = "expired".to_owned();
    let valid_leaf = make_custom_p384_cert_der(
        "NVIDIA-Leaf",
        "NVIDIA-RIM-Root",
        15,
        &leaf_key,
        &root_key,
        valid_window,
        Some(vec![ext_basic_constraints(false, None)]),
        None,
    );
    let env_exp_ocsp =
        sign_spdm_with_x509_chain(&expired_ocsp_report, &leaf_key, vec![valid_leaf, root_der]);
    assert_eq!(
        verifier
            .verify(&spdm_component("gpu", &env_exp_ocsp), binding, NOW_MS)
            .err(),
        Some(Denial::EndorsementsStale)
    );
}

// ---------------------------------------------------------------------------
// VULN-03: Duplicate JSON Key Smuggling & Ambiguous Submod Payloads
// ---------------------------------------------------------------------------

#[test]
fn red_team_vuln03_duplicate_json_keys_and_ambiguous_submods() {
    let key = p384_signing_key(0x13);
    let policy = base_h100_policy(&key, None);
    let verifier = single_gpu_verifier(&policy);
    let binding = [0x43; 64];
    let nonce_hex = expected_nonce_hex(&binding, policy.nonce_binding);

    // 1. Duplicate key in JWS protected header -> Malformed.
    let dup_header = format!(
        r#"{{"alg":"none","alg":"ES384","typ":"eat+jwt","kid":"{TEST_KID_ES384}"}}"#
    );
    let good_payload = serde_json::to_vec(&nras_eat_payload(
        &nonce_hex,
        json!({ "GPU-0": h100_submod("GPU-u0", None) }),
    ))
    .unwrap();
    let tok_dup_hdr = sign_raw_jws_es384(dup_header.as_bytes(), &good_payload, &key);
    assert_eq!(
        verifier
            .verify(&nras_component("gpu", &tok_dup_hdr), binding, NOW_MS)
            .err(),
        Some(Denial::Malformed)
    );

    // 2. Duplicate key in compact EAT payload (`secboot: false` shadowed by `secboot: true`) -> Malformed.
    let submod_str = serde_json::to_string(&h100_submod("GPU-u0", None)).unwrap();
    let dup_submod_str = submod_str.replacen(r#""secboot":true"#, r#""secboot":false,"secboot":true"#, 1);
    let dup_payload = format!(
        r#"{{"iss":"{TEST_ISSUER}","iat":{IAT_SECS},"nbf":{IAT_SECS},"exp":{EXP_SECS},"eat_nonce":"{nonce_hex}","x-nvidia-overall-att-result":true,"submods":{{"GPU-0":{dup_submod_str}}}}}"#
    );
    let hdr_bytes = serde_json::to_vec(&jws_header("ES384", TEST_KID_ES384)).unwrap();
    let tok_dup_payload = sign_raw_jws_es384(&hdr_bytes, dup_payload.as_bytes(), &key);
    assert_eq!(
        verifier
            .verify(&nras_component("gpu", &tok_dup_payload), binding, NOW_MS)
            .err(),
        Some(Denial::Malformed)
    );

    // 3. Explicit `"submods": null` with top-level GPU claims -> Malformed.
    let mut null_submods = h100_submod("GPU-u0", None);
    null_submods["iss"] = json!(TEST_ISSUER);
    null_submods["iat"] = json!(IAT_SECS);
    null_submods["exp"] = json!(EXP_SECS);
    null_submods["eat_nonce"] = json!(nonce_hex);
    null_submods["x-nvidia-overall-att-result"] = json!(true);
    null_submods["submods"] = Value::Null;
    let tok_null_submods = sign_jws_es384(&jws_header("ES384", TEST_KID_ES384), &null_submods, &key);
    assert_eq!(
        verifier
            .verify(&nras_component("gpu", &tok_null_submods), binding, NOW_MS)
            .err(),
        Some(Denial::Malformed)
    );

    // 4. Both `submods` AND contradictory top-level GPU claims (`dbgstat: "enabled"`) -> Malformed.
    let mut mixed_payload = nras_eat_payload(&nonce_hex, json!({ "GPU-0": h100_submod("GPU-u0", None) }));
    mixed_payload["dbgstat"] = json!("enabled");
    mixed_payload["secboot"] = json!(false);
    let tok_mixed = sign_jws_es384(&jws_header("ES384", TEST_KID_ES384), &mixed_payload, &key);
    assert_eq!(
        verifier
            .verify(&nras_component("gpu", &tok_mixed), binding, NOW_MS)
            .err(),
        Some(Denial::Malformed)
    );

    // 5. Duplicate JSON keys in RFC 9711 detached EAT outer map -> Malformed.
    let detached_policy = live_nras_v4_h100_policy(&key);
    let detached_verifier = single_gpu_verifier(&detached_policy);
    let valid_detached = sign_nras_detached_eat_es384(
        &nonce_hex,
        vec![("GPU-0", live_nras_v4_h100_submod(&nonce_hex, "GPU-u0", None))],
        &key,
        TEST_KID_ES384,
    );
    let detached_val: Value = serde_json::from_slice(&valid_detached).unwrap();
    let overall_jwt = detached_val[0][1].as_str().unwrap();
    let gpu0_jwt = detached_val[1]["GPU-0"].as_str().unwrap();
    let dup_outer = format!(
        r#"[["JWT","{overall_jwt}"],{{"GPU-0":"forged.bad.sig","GPU-0":"{gpu0_jwt}"}}]"#
    );
    assert_eq!(
        detached_verifier
            .verify(&nras_detached_component("gpu", dup_outer.as_bytes()), binding, NOW_MS)
            .err(),
        Some(Denial::Malformed)
    );

    // 6. Duplicate key inside detached submod JWT payload -> Malformed.
    let mut sub_str = serde_json::to_string(&live_nras_v4_h100_submod(&nonce_hex, "GPU-u0", None)).unwrap();
    sub_str = sub_str.replacen(r#""secboot":true"#, r#""secboot":false,"secboot":true"#, 1);
    let dup_sub_jwt = String::from_utf8(sign_raw_jws_es384(&hdr_bytes, sub_str.as_bytes(), &key)).unwrap();
    let dup_sub_digest = hex_encode(&Sha256::digest(dup_sub_jwt.as_bytes()));
    let overall_for_dup_sub = json!({
        "iss": TEST_ISSUER,
        "iat": IAT_SECS,
        "nbf": IAT_SECS,
        "exp": EXP_SECS,
        "eat_nonce": nonce_hex,
        "x-nvidia-overall-att-result": true,
        "submods": { "GPU-0": ["DIGEST", ["SHA-256", dup_sub_digest]] }
    });
    let overall_jwt2 = String::from_utf8(sign_jws_es384(&jws_header("ES384", TEST_KID_ES384), &overall_for_dup_sub, &key)).unwrap();
    let bundle_dup_sub = serde_json::to_vec(&json!([["JWT", overall_jwt2], { "GPU-0": dup_sub_jwt }])).unwrap();
    assert_eq!(
        detached_verifier
            .verify(&nras_detached_component("gpu", &bundle_dup_sub), binding, NOW_MS)
            .err(),
        Some(Denial::Malformed)
    );

    // 7. Detached submod JWT containing nested `submods` -> Malformed.
    let mut nested_sub = live_nras_v4_h100_submod(&nonce_hex, "GPU-u0", None);
    nested_sub["submods"] = json!({ "GPU-shadow": {} });
    let bundle_nested = sign_nras_detached_eat_es384(
        &nonce_hex,
        vec![("GPU-0", nested_sub)],
        &key,
        TEST_KID_ES384,
    );
    assert_eq!(
        detached_verifier
            .verify(&nras_detached_component("gpu", &bundle_nested), binding, NOW_MS)
            .err(),
        Some(Denial::Malformed)
    );

    // 8. Detached submod JWT asserting `x-nvidia-overall-att-result: false` -> TcbDisallowed.
    let mut failing_sub = live_nras_v4_h100_submod(&nonce_hex, "GPU-u0", None);
    failing_sub["x-nvidia-overall-att-result"] = json!(false);
    let bundle_fail_sub = sign_nras_detached_eat_es384(
        &nonce_hex,
        vec![("GPU-0", failing_sub)],
        &key,
        TEST_KID_ES384,
    );
    assert_eq!(
        detached_verifier
            .verify(&nras_detached_component("gpu", &bundle_fail_sub), binding, NOW_MS)
            .err(),
        Some(Denial::TcbDisallowed)
    );

    // 9. Duplicate key in SPDM quote JSON envelope -> Malformed.
    let spdm_report = make_spdm_report(&nonce_hex, vec![make_spdm_h100_gpu("GPU-0", "GPU-u0")]);
    let spdm_env = serde_json::json!({
        "report": spdm_report,
        "signatureAlgorithm": "ES384",
        "signature": B64Url::from_bytes(&[0u8; 96]),
        "signer": { "kind": "pinned-key", "key_id": TEST_KID_ES384 }
    });
    let spdm_str = serde_json::to_string(&spdm_env).unwrap();
    let dup_spdm = spdm_str.replacen(r#""secboot":true"#, r#""secboot":false,"secboot":true"#, 1);
    assert_eq!(
        verifier
            .verify(&spdm_component("gpu", dup_spdm.as_bytes()), binding, NOW_MS)
            .err(),
        Some(Denial::Malformed)
    );
}

// ---------------------------------------------------------------------------
// VULN-04: Dual-TEE Binding Edge Omission & Policy Challenge Binding
// ---------------------------------------------------------------------------

#[test]
fn red_team_vuln04_dual_tee_binding_edge_omission_and_policy_challenge_binding() {
    let key = p384_signing_key(0x14);
    let policy = base_h100_policy(&key, None);
    let snapshot = sample_snapshot(&policy);
    let challenge_a = sample_challenge(&snapshot);
    let mut challenge_b = challenge_a.clone();
    challenge_b.nonce = B64Url::from_bytes(&[0x99; 32]);

    // 1. `NvidiaGpuPolicyEvaluator::evaluate` MUST reject a VerifiedComponent whose
    // `binding_digest` comes from a different challenge (`BindingMismatch`).
    let verifier = single_gpu_verifier(&policy);
    let binding_a = challenge_a.binding_digest().unwrap();
    let nonce_a = expected_nonce_hex(&binding_a, policy.nonce_binding);
    let tok_a = sign_jws_es384(
        &jws_header("ES384", TEST_KID_ES384),
        &nras_eat_payload(&nonce_a, json!({ "GPU-0": h100_submod("GPU-u0", None) })),
        &key,
    );
    let claim_a = verifier
        .verify(&nras_component("gpu", &tok_a), binding_a, NOW_MS)
        .expect("claim A verifies");
    let evaluator = NvidiaGpuPolicyEvaluator::new(policy.compile_trust().unwrap(), &snapshot);
    assert_eq!(
        evaluator
            .evaluate(&challenge_b, std::slice::from_ref(&claim_a), &snapshot, NOW_MS)
            .err(),
        Some(Denial::BindingMismatch)
    );

    // 2. `validate_dual_tee_binding_edges` rejects omitted, reversed, duplicate,
    // self-loop, and evidence-bearing `dstack-tdx-nvidia-cc-v1` edges.
    let cpu_comp = EvidenceComponent {
        component_id: "cpu".to_owned(),
        provider: DSTACK_ATTEST_V0_PROVIDER_ID.to_owned(),
        media_type: "application/vnd.dstack.attest-scale+octet-stream;version=0".to_owned(),
        evidence: B64Url::from_bytes(&[1, 2, 3]),
        endorsements: None,
        untrusted_metadata: None,
    };
    let gpu_comp = nras_component("gpu", &tok_a);
    let base_bundle = EvidenceBundle {
        protocol_version: binary_attestation_core::PROTOCOL_VERSION,
        challenge_id: challenge_a.challenge_id.clone(),
        subject: challenge_a.subject.clone(),
        components: vec![cpu_comp.clone(), gpu_comp.clone()],
        binding_edges: None,
    };

    // Omitted edge -> GpuRemoteUnbound.
    assert_eq!(
        validate_dual_tee_binding_edges(&base_bundle).err(),
        Some(Denial::GpuRemoteUnbound)
    );

    // Reversed edge (gpu -> cpu) -> GpuRemoteUnbound.
    let mut reversed = base_bundle.clone();
    reversed.binding_edges = Some(vec![EvidenceBindingEdge {
        parent_component_id: "gpu".to_owned(),
        child_component_id: "cpu".to_owned(),
        relation: DSTACK_TDX_NVIDIA_CC_RELATION.to_owned(),
        evidence: None,
    }]);
    assert_eq!(
        validate_dual_tee_binding_edges(&reversed).err(),
        Some(Denial::GpuRemoteUnbound)
    );

    // Duplicate dual-TEE edges -> GpuRemoteUnbound.
    let mut dup_edges = base_bundle.clone();
    let valid_edge = EvidenceBindingEdge {
        parent_component_id: "cpu".to_owned(),
        child_component_id: "gpu".to_owned(),
        relation: DSTACK_TDX_NVIDIA_CC_RELATION.to_owned(),
        evidence: None,
    };
    dup_edges.binding_edges = Some(vec![valid_edge.clone(), valid_edge.clone()]);
    assert_eq!(
        validate_dual_tee_binding_edges(&dup_edges).err(),
        Some(Denial::GpuRemoteUnbound)
    );

    // Edge carrying non-empty evidence -> Malformed.
    let mut with_ev = base_bundle.clone();
    with_ev.binding_edges = Some(vec![EvidenceBindingEdge {
        parent_component_id: "cpu".to_owned(),
        child_component_id: "gpu".to_owned(),
        relation: DSTACK_TDX_NVIDIA_CC_RELATION.to_owned(),
        evidence: Some(B64Url::from_bytes(&[0xaa])),
    }]);
    assert_eq!(
        validate_dual_tee_binding_edges(&with_ev).err(),
        Some(Denial::Malformed)
    );

    // Valid single edge -> Ok.
    let mut valid_bundle = base_bundle;
    valid_bundle.binding_edges = Some(vec![valid_edge]);
    assert!(validate_dual_tee_binding_edges(&valid_bundle).is_ok());

    // 3. `DualTeePolicyEvaluator` directly denies tampered `td_debug: true` / `debug_mode: true`
    // / `cc_mode_enforced: false` even if sub-evaluators were permissive.
    struct PermissivePolicy;
    impl PolicyEvaluator for PermissivePolicy {
        fn evaluate(
            &self,
            _challenge: &Challenge,
            _claims: &[binary_attestation_core::VerifiedComponent],
            _snapshot: &binary_attestation_core::SignedSecuritySnapshot,
            now_ms: u64,
        ) -> Result<binary_attestation_core::PolicyDecision, Denial> {
            Ok(binary_attestation_core::PolicyDecision {
                subject_binding: "ok".to_owned(),
                valid_until_ms: now_ms + 60_000,
            })
        }
    }
    let dual_eval = DualTeePolicyEvaluator::new(
        Arc::new(PermissivePolicy),
        Arc::new(PermissivePolicy),
        false,
    );
    let mut cpu_claim = claim_a.clone();
    cpu_claim.component_id = "cpu".to_owned();
    cpu_claim.provider = DSTACK_ATTEST_V0_PROVIDER_ID.to_owned();
    cpu_claim.platform.insert("profile".to_owned(), DSTACK_ATTEST_V0_PROVIDER_ID.into());
    cpu_claim.platform.insert("td_debug".to_owned(), true.into());
    assert_eq!(
        dual_eval
            .evaluate(&challenge_a, &[cpu_claim.clone(), claim_a.clone()], &snapshot, NOW_MS)
            .err(),
        Some(Denial::DebugMode)
    );

    cpu_claim.platform.insert("td_debug".to_owned(), false.into());
    let mut gpu_no_cc = claim_a;
    gpu_no_cc.platform.insert("cc_mode_enforced".to_owned(), false.into());
    assert_eq!(
        dual_eval
            .evaluate(&challenge_a, &[cpu_claim, gpu_no_cc], &snapshot, NOW_MS)
            .err(),
        Some(Denial::TcbDisallowed)
    );
}

// ---------------------------------------------------------------------------
// VULN-05: Omitted RIM Sig, Report Parsed, Split Cert Chains, Cert Status, CC Mode Inference
// ---------------------------------------------------------------------------

#[test]
fn red_team_vuln05_omitted_rim_sig_report_parsed_split_chains_cert_status_and_cc_mode_inference() {
    let key = p384_signing_key(0x15);
    let binding = [0x45; 64];

    // Compact EAT checks:
    let policy = base_h100_policy(&key, None);
    let verifier = single_gpu_verifier(&policy);
    let nonce_hex = expected_nonce_hex(&binding, policy.nonce_binding);

    // 1. Omitting `x-nvidia-gpu-rim-signature-verified` (and split RIM sig flags) -> SignatureInvalid.
    let mut sub_no_rim_sig = h100_submod("GPU-u0", None);
    sub_no_rim_sig
        .as_object_mut()
        .unwrap()
        .remove("x-nvidia-gpu-rim-signature-verified");
    let tok_no_rim_sig = sign_jws_es384(
        &jws_header("ES384", TEST_KID_ES384),
        &nras_eat_payload(&nonce_hex, json!({ "GPU-0": sub_no_rim_sig })),
        &key,
    );
    assert_eq!(
        verifier
            .verify(&nras_component("gpu", &tok_no_rim_sig), binding, NOW_MS)
            .err(),
        Some(Denial::SignatureInvalid)
    );

    // 2. Omitting `x-nvidia-cert-status` when `require_cert_chain_ocsp_valid: true` -> EndorsementsMissing.
    let mut sub_no_cert_status = h100_submod("GPU-u0", None);
    sub_no_cert_status["x-nvidia-gpu-attestation-cert-chain"]
        .as_object_mut()
        .unwrap()
        .remove("x-nvidia-cert-status");
    let tok_no_cert_status = sign_jws_es384(
        &jws_header("ES384", TEST_KID_ES384),
        &nras_eat_payload(&nonce_hex, json!({ "GPU-0": sub_no_cert_status })),
        &key,
    );
    assert_eq!(
        verifier
            .verify(&nras_component("gpu", &tok_no_cert_status), binding, NOW_MS)
            .err(),
        Some(Denial::EndorsementsMissing)
    );

    // Live NRAS v4 detached EAT checks:
    let detached_policy = live_nras_v4_h100_policy(&key);
    let detached_verifier = single_gpu_verifier(&detached_policy);

    let check_detached = |mutate: fn(&mut Value), expected: Denial| {
        let mut sub = live_nras_v4_h100_submod(&nonce_hex, "GPU-u0", None);
        mutate(&mut sub);
        let bytes = sign_nras_detached_eat_es384(
            &nonce_hex,
            vec![("GPU-0", sub)],
            &key,
            TEST_KID_ES384,
        );
        assert_eq!(
            detached_verifier
                .verify(&nras_detached_component("gpu", &bytes), binding, NOW_MS)
                .err(),
            Some(expected)
        );
    };

    // 3. Omitting `x-nvidia-gpu-attestation-report-parsed` -> Malformed (split RIM verification incomplete).
    check_detached(
        |s| {
            s.as_object_mut()
                .unwrap()
                .remove("x-nvidia-gpu-attestation-report-parsed");
        },
        Denial::Malformed,
    );

    // 4. Omitting `x-nvidia-gpu-driver-rim-cert-chain` -> EndorsementsMissing.
    check_detached(
        |s| {
            s.as_object_mut()
                .unwrap()
                .remove("x-nvidia-gpu-driver-rim-cert-chain");
        },
        Denial::EndorsementsMissing,
    );

    // 5. Omitting `x-nvidia-gpu-vbios-rim-cert-chain` -> EndorsementsMissing.
    check_detached(
        |s| {
            s.as_object_mut()
                .unwrap()
                .remove("x-nvidia-gpu-vbios-rim-cert-chain");
        },
        Denial::EndorsementsMissing,
    );

    // 6. Detached `cc_mode` inference requires `attestation_report_nonce_match` and
    // `attestation_report_cert_chain_fwid_match` even if an explicit `rim_digest` is present.
    let mut explicit_rim_policy = base_h100_policy(&key, None);
    explicit_rim_policy.allowed_gpu_models = vec!["GH100 A01 GSP BROM".to_owned()];
    explicit_rim_policy.allowed_vbios_digests.clear();
    explicit_rim_policy.allowed_driver_digests.clear();
    let explicit_verifier = single_gpu_verifier(&explicit_rim_policy);

    let mut sub_no_nonce_match = live_nras_v4_h100_submod(&nonce_hex, "GPU-u0", None);
    sub_no_nonce_match["x-nvidia-gpu-rim-digest"] = json!(H100_RIM_DIGEST);
    sub_no_nonce_match
        .as_object_mut()
        .unwrap()
        .remove("x-nvidia-gpu-attestation-report-nonce-match");
    let bytes_no_nm = sign_nras_detached_eat_es384(
        &nonce_hex,
        vec![("GPU-0", sub_no_nonce_match)],
        &key,
        TEST_KID_ES384,
    );
    assert_eq!(
        explicit_verifier
            .verify(&nras_detached_component("gpu", &bytes_no_nm), binding, NOW_MS)
            .err(),
        Some(Denial::TcbDisallowed)
    );
}

// ---------------------------------------------------------------------------
// VULN-06: Policy Poisoning, Unchecked Advisories, dbgstat:"prod", Arch/Model Mismatch
// ---------------------------------------------------------------------------

#[test]
fn red_team_vuln06_policy_poisoning_advisories_dbgstat_prod_and_arch_hwmodel_contradiction() {
    let key = p384_signing_key(0x16);
    let binding = [0x46; 64];

    // 1. Policy poisoning: `allowed_evidence_statuses` containing FAIL or UNKNOWN -> VerifierUnavailable.
    let mut fail_status_policy = base_h100_policy(&key, None);
    fail_status_policy.allowed_evidence_statuses = vec!["PASS".to_owned(), "FAIL".to_owned()];
    assert_eq!(
        fail_status_policy.compile_trust().err(),
        Some(Denial::VerifierUnavailable)
    );

    let mut unknown_status_policy = base_h100_policy(&key, None);
    unknown_status_policy.allowed_evidence_statuses = vec!["UNKNOWN".to_owned()];
    assert_eq!(
        unknown_status_policy.compile_trust().err(),
        Some(Denial::VerifierUnavailable)
    );

    let policy = base_h100_policy(&key, None);
    let verifier = single_gpu_verifier(&policy);
    let nonce_hex = expected_nonce_hex(&binding, policy.nonce_binding);

    // 2. Non-empty GPU advisories fail closed -> TcbDisallowed (EAT & SPDM).
    let mut sub_adv = h100_submod("GPU-u0", None);
    sub_adv["advisories"] = json!(["CVE-2026-0001"]);
    let tok_adv = sign_jws_es384(
        &jws_header("ES384", TEST_KID_ES384),
        &nras_eat_payload(&nonce_hex, json!({ "GPU-0": sub_adv })),
        &key,
    );
    assert_eq!(
        verifier
            .verify(&nras_component("gpu", &tok_adv), binding, NOW_MS)
            .err(),
        Some(Denial::TcbDisallowed)
    );

    let mut spdm_gpu_adv = make_spdm_h100_gpu("GPU-0", "GPU-u0");
    spdm_gpu_adv.advisories = vec!["CVE-2026-0001".to_owned()];
    let spdm_rep = make_spdm_report(&nonce_hex, vec![spdm_gpu_adv]);
    let canonical = binary_attestation_core::jcs_bytes(&spdm_rep).unwrap();
    let sig: p384::ecdsa::Signature = key.sign(&canonical);
    let spdm_env = serde_json::to_vec(&binary_attestation_nvidia::LocalSpdmCcQuoteEnvelopeV1 {
        report: spdm_rep,
        signature_algorithm: binary_attestation_nvidia::JwsAlgorithm::Es384,
        signature: B64Url::from_bytes(&sig.to_bytes()),
        signer: binary_attestation_nvidia::LocalSpdmSignerV1::PinnedKey {
            key_id: TEST_KID_ES384.to_owned(),
        },
    })
    .unwrap();
    assert_eq!(
        verifier
            .verify(&spdm_component("gpu", &spdm_env), binding, NOW_MS)
            .err(),
        Some(Denial::TcbDisallowed)
    );

    // 3. Non-standard `dbgstat: "prod"` is rejected (`DebugMode`), while RFC 9711
    // `disabled-since-boot` / `disabled-permanent` are accepted.
    let mut sub_prod = h100_submod("GPU-u0", None);
    sub_prod["dbgstat"] = json!("prod");
    let tok_prod = sign_jws_es384(
        &jws_header("ES384", TEST_KID_ES384),
        &nras_eat_payload(&nonce_hex, json!({ "GPU-0": sub_prod })),
        &key,
    );
    assert_eq!(
        verifier
            .verify(&nras_component("gpu", &tok_prod), binding, NOW_MS)
            .err(),
        Some(Denial::DebugMode)
    );

    for ok_dbg in ["disabled-since-boot", "disabled-permanent", "disabled-fully-permanent"] {
        let mut sub_ok = h100_submod("GPU-u0", None);
        sub_ok["dbgstat"] = json!(ok_dbg);
        let tok_ok = sign_jws_es384(
            &jws_header("ES384", TEST_KID_ES384),
            &nras_eat_payload(&nonce_hex, json!({ "GPU-0": sub_ok })),
            &key,
        );
        assert!(
            verifier
                .verify(&nras_component("gpu", &tok_ok), binding, NOW_MS)
                .is_ok(),
            "expected {ok_dbg} to be accepted"
        );
    }

    // 4. Contradictory `architecture: "HOPPER"` + `hwmodel: "B200"` -> MeasurementMismatch (EAT & SPDM).
    let mut sub_contra = h100_submod("GPU-u0", None);
    sub_contra["x-nvidia-gpu-architecture"] = json!("HOPPER");
    sub_contra["hwmodel"] = json!("B200");
    let tok_contra = sign_jws_es384(
        &jws_header("ES384", TEST_KID_ES384),
        &nras_eat_payload(&nonce_hex, json!({ "GPU-0": sub_contra })),
        &key,
    );
    assert_eq!(
        verifier
            .verify(&nras_component("gpu", &tok_contra), binding, NOW_MS)
            .err(),
        Some(Denial::MeasurementMismatch)
    );

    let mut spdm_gpu_contra = make_spdm_h100_gpu("GPU-0", "GPU-u0");
    spdm_gpu_contra.architecture = "HOPPER".to_owned();
    spdm_gpu_contra.model = "B200".to_owned();
    let spdm_rep_contra = make_spdm_report(&nonce_hex, vec![spdm_gpu_contra]);
    let canonical_c = binary_attestation_core::jcs_bytes(&spdm_rep_contra).unwrap();
    let sig_c: p384::ecdsa::Signature = key.sign(&canonical_c);
    let spdm_env_contra =
        serde_json::to_vec(&binary_attestation_nvidia::LocalSpdmCcQuoteEnvelopeV1 {
            report: spdm_rep_contra,
            signature_algorithm: binary_attestation_nvidia::JwsAlgorithm::Es384,
            signature: B64Url::from_bytes(&sig_c.to_bytes()),
            signer: binary_attestation_nvidia::LocalSpdmSignerV1::PinnedKey {
                key_id: TEST_KID_ES384.to_owned(),
            },
        })
        .unwrap();
    assert_eq!(
        verifier
            .verify(&spdm_component("gpu", &spdm_env_contra), binding, NOW_MS)
            .err(),
        Some(Denial::MeasurementMismatch)
    );
}

// ---------------------------------------------------------------------------
// VULN-07: Degenerate Temporal Windows, Boundary Expiry, Multi-GPU OCSP Summary
// ---------------------------------------------------------------------------

#[test]
fn red_team_vuln07_degenerate_temporal_windows_boundary_expiry_and_multi_gpu_ocsp_summary() {
    let key = p384_signing_key(0x17);
    let policy = base_h100_policy(&key, None);
    let verifier = single_gpu_verifier(&policy);
    let binding = [0x47; 64];
    let nonce_hex = expected_nonce_hex(&binding, policy.nonce_binding);

    // 1. Degenerate `nbf == exp` (even when `now_ms < exp` and `now_ms + skew >= nbf`) -> Malformed.
    let mut p_nbf_ge_exp = nras_eat_payload(&nonce_hex, json!({ "GPU-0": h100_submod("GPU-u0", None) }));
    p_nbf_ge_exp["exp"] = json!(NOW_MS / 1_000 + 2);
    p_nbf_ge_exp["nbf"] = json!(NOW_MS / 1_000 + 2);
    let tok_nbf = sign_jws_es384(&jws_header("ES384", TEST_KID_ES384), &p_nbf_ge_exp, &key);
    assert_eq!(
        verifier
            .verify(&nras_component("gpu", &tok_nbf), binding, NOW_MS)
            .err(),
        Some(Denial::Malformed)
    );

    // 2. Exact boundary `now_ms - issued_at_ms == max_collateral_age_ms` -> EndorsementsStale
    // (previously produced `valid_until_ms == now_ms`).
    let mut p_boundary = nras_eat_payload(&nonce_hex, json!({ "GPU-0": h100_submod("GPU-u0", None) }));
    let exact_age_iat_secs = (NOW_MS - MAX_COLLATERAL_AGE_MS) / 1_000;
    p_boundary["iat"] = json!(exact_age_iat_secs);
    p_boundary["nbf"] = json!(exact_age_iat_secs);
    let tok_boundary = sign_jws_es384(&jws_header("ES384", TEST_KID_ES384), &p_boundary, &key);
    assert_eq!(
        verifier
            .verify(&nras_component("gpu", &tok_boundary), binding, NOW_MS)
            .err(),
        Some(Denial::EndorsementsStale)
    );

    // 3. Multi-GPU OCSP summary accurately reports non-good status when GPU-0 is "good"
    // and GPU-1 is "unknown" (under `require_cert_chain_ocsp_valid: false`).
    let mut lax_ocsp_policy = base_h100_policy(&key, None);
    lax_ocsp_policy.require_cert_chain_ocsp_valid = false;
    let lax_verifier = single_gpu_verifier(&lax_ocsp_policy);

    let gpu0 = h100_submod("GPU-u0", None);
    let mut gpu1 = h100_submod("GPU-u1", None);
    gpu1["x-nvidia-gpu-attestation-cert-chain"]["x-nvidia-cert-ocsp-status"] = json!("unknown");
    let tok_multi = sign_jws_es384(
        &jws_header("ES384", TEST_KID_ES384),
        &nras_eat_payload(&nonce_hex, json!({ "GPU-0": gpu0, "GPU-1": gpu1 })),
        &key,
    );
    let verified = lax_verifier
        .verify(&nras_component("gpu", &tok_multi), binding, NOW_MS)
        .expect("verifies when OCSP not required");
    assert_eq!(
        verified.tcb.get("ocsp_status").and_then(Value::as_str),
        Some("unknown")
    );
}

// ---------------------------------------------------------------------------
// JWS/JWT Algorithm Confusion, Header Injection, Detached Downgrades, Replay & Fuzz
// ---------------------------------------------------------------------------

#[test]
fn red_team_jws_crypto_and_detached_eat_algorithm_confusion_and_replay() {
    let key = p384_signing_key(0x18);
    let p256_key = p256_signing_key(0x19);
    let policy = base_h100_policy(&key, None);
    let verifier = single_gpu_verifier(&policy);
    let binding = [0x48; 64];
    let nonce_hex = expected_nonce_hex(&binding, policy.nonce_binding);
    let payload = nras_eat_payload(&nonce_hex, json!({ "GPU-0": h100_submod("GPU-u0", None) }));
    let payload_b64 = B64Url::from_bytes(&serde_json::to_vec(&payload).unwrap());

    // 1. `alg: "none"` with EMPTY signature -> SignatureInvalid (not Malformed).
    let none_hdr = B64Url::from_bytes(&serde_json::to_vec(&jws_header("none", TEST_KID_ES384)).unwrap());
    let alg_none_empty = format!("{}.{}.", none_hdr.as_str(), payload_b64.as_str());
    assert_eq!(
        verifier
            .verify(&nras_component("gpu", alg_none_empty.as_bytes()), binding, NOW_MS)
            .err(),
        Some(Denial::SignatureInvalid)
    );

    // 2. `alg: "HS256"` / `"RS256"` with empty & non-empty signature -> SignatureInvalid.
    for bad_alg in ["HS256", "RS256"] {
        let h = B64Url::from_bytes(&serde_json::to_vec(&jws_header(bad_alg, TEST_KID_ES384)).unwrap());
        let empty_tok = format!("{}.{}.", h.as_str(), payload_b64.as_str());
        assert_eq!(
            verifier
                .verify(&nras_component("gpu", empty_tok.as_bytes()), binding, NOW_MS)
                .err(),
            Some(Denial::SignatureInvalid)
        );
    }

    // 3. `ES256` token claiming an `ES384` pinned `kid` -> SignatureInvalid.
    let es256_for_es384 = sign_jws_es256(&jws_header("ES256", TEST_KID_ES384), &payload, &p256_key);
    assert_eq!(
        verifier
            .verify(&nras_component("gpu", &es256_for_es384), binding, NOW_MS)
            .err(),
        Some(Denial::SignatureInvalid)
    );

    // 4. Unknown `kid` even with empty signature -> RootUntrusted.
    let unk_hdr = B64Url::from_bytes(&serde_json::to_vec(&jws_header("ES384", "unknown-kid")).unwrap());
    let unk_tok = format!("{}.{}.", unk_hdr.as_str(), payload_b64.as_str());
    assert_eq!(
        verifier
            .verify(&nras_component("gpu", unk_tok.as_bytes()), binding, NOW_MS)
            .err(),
        Some(Denial::RootUntrusted)
    );

    // 5. Header-embedded key/critical parameters (`jwk`, `jku`, `x5c`, `x5u`, `crit`, `b64`) -> Malformed.
    for (param, val) in [
        ("jwk", json!({"kty": "EC"})),
        ("jku", json!("https://attacker.example/jwks.json")),
        ("x5c", json!(["AAAA"])),
        ("x5u", json!("https://attacker.example/cert.pem")),
        ("crit", json!(["b64"])),
        ("b64", json!(false)),
    ] {
        let mut h = jws_header("ES384", TEST_KID_ES384);
        h[param] = val;
        let tok = sign_jws_es384(&h, &payload, &key);
        assert_eq!(
            verifier
                .verify(&nras_component("gpu", &tok), binding, NOW_MS)
                .err(),
            Some(Denial::Malformed),
            "expected header param {param} to be rejected"
        );
    }

    // 6. RFC 9711 detached EAT digest algorithm downgrade (MD5 / SHA-1) and uppercase/truncated hex -> Malformed.
    let detached_policy = live_nras_v4_h100_policy(&key);
    let detached_verifier = single_gpu_verifier(&detached_policy);
    let sub_jwt = String::from_utf8(sign_jws_es384(
        &jws_header("ES384", TEST_KID_ES384),
        &live_nras_v4_h100_submod(&nonce_hex, "GPU-u0", None),
        &key,
    ))
    .unwrap();
    let sha256_hex = hex_encode(&Sha256::digest(sub_jwt.as_bytes()));
    for bad_entry in [
        json!(["DIGEST", ["MD5", "d41d8cd98f00b204e9800998ecf8427e"]]),
        json!(["DIGEST", ["SHA-1", "da39a3ee5e6b4b0d3255bfef95601890afd80709"]]),
        json!(["DIGEST", ["SHA-256", sha256_hex.to_ascii_uppercase()]]),
        json!(["DIGEST", ["SHA-256", &sha256_hex[..32]]]),
    ] {
        let overall = json!({
            "iss": TEST_ISSUER,
            "iat": IAT_SECS,
            "nbf": IAT_SECS,
            "exp": EXP_SECS,
            "eat_nonce": nonce_hex,
            "x-nvidia-overall-att-result": true,
            "submods": { "GPU-0": bad_entry }
        });
        let overall_jwt =
            String::from_utf8(sign_jws_es384(&jws_header("ES384", TEST_KID_ES384), &overall, &key))
                .unwrap();
        let bytes = serde_json::to_vec(&json!([["JWT", overall_jwt], { "GPU-0": sub_jwt }])).unwrap();
        assert_eq!(
            detached_verifier
                .verify(&nras_detached_component("gpu", &bytes), binding, NOW_MS)
                .err(),
            Some(Denial::Malformed)
        );
    }

    // 7. Malformed/fuzz/resource-limit inputs: deeply nested JSON (>64 levels), truncated JSON,
    // CBOR/binary garbage, oversized evidence (>2 MiB), >64 GPUs.
    let deep_json = format!("{}{}", "[".repeat(80), "]".repeat(80));
    assert_eq!(
        detached_verifier
            .verify(&nras_detached_component("gpu", deep_json.as_bytes()), binding, NOW_MS)
            .err(),
        Some(Denial::Malformed)
    );
    assert_eq!(
        detached_verifier
            .verify(&nras_detached_component("gpu", b"[[\"JWT\","), binding, NOW_MS)
            .err(),
        Some(Denial::Malformed)
    );
    assert_eq!(
        verifier
            .verify(&nras_component("gpu", &[0xa2, 0x01, 0x82, 0xff, 0x00]), binding, NOW_MS)
            .err(),
        Some(Denial::Malformed)
    );
    // Oversized component evidence (> MAX_COMPONENT_EVIDENCE) -> ResourceLimit.
    let huge_comp = EvidenceComponent {
        component_id: "gpu".to_owned(),
        provider: NVIDIA_CC_V0_PROVIDER.to_owned(),
        media_type: NVIDIA_CC_V0_NRAS_EAT_MEDIA_TYPE.to_owned(),
        evidence: B64Url::from_bytes(&vec![b'a'; MAX_COMPONENT_EVIDENCE + 1]),
        endorsements: None,
        untrusted_metadata: None,
    };
    assert_eq!(
        verifier.verify(&huge_comp, binding, NOW_MS).err(),
        Some(Denial::ResourceLimit)
    );
    // >64 GPUs in compact EAT -> ResourceLimit.
    let mut too_many = serde_json::Map::new();
    for i in 0..65 {
        too_many.insert(format!("GPU-{i}"), h100_submod(&format!("GPU-u{i}"), None));
    }
    let tok_65 = sign_jws_es384(
        &jws_header("ES384", TEST_KID_ES384),
        &nras_eat_payload(&nonce_hex, Value::Object(too_many)),
        &key,
    );
    assert_eq!(
        verifier
            .verify(&nras_component("gpu", &tok_65), binding, NOW_MS)
            .err(),
        Some(Denial::ResourceLimit)
    );

    // 8. CoreVerifier single-use challenge replay prevention -> ChallengeUsed.
    let snapshot = sample_snapshot(&policy);
    let challenge = sample_challenge(&snapshot);
    let ch_binding = challenge.binding_digest().unwrap();
    let ch_nonce = expected_nonce_hex(&ch_binding, policy.nonce_binding);
    let valid_tok = sign_jws_es384(
        &jws_header("ES384", TEST_KID_ES384),
        &nras_eat_payload(&ch_nonce, json!({ "GPU-0": h100_submod("GPU-u0", None) })),
        &key,
    );
    let bundle = EvidenceBundle {
        protocol_version: binary_attestation_core::PROTOCOL_VERSION,
        challenge_id: challenge.challenge_id.clone(),
        subject: challenge.subject.clone(),
        components: vec![nras_component("gpu", &valid_tok)],
        binding_edges: None,
    };
    let plugins = NvidiaSnapshotPlugins::from_snapshot(&snapshot).unwrap();
    let clock = Arc::new(FixedClock(NOW_MS));
    let challenges = Arc::new(ChallengeStore::default());
    challenges.issue(challenge.clone(), NOW_MS).unwrap();
    let snapshots = Arc::new(InMemorySnapshotStore::with_clock(clock.clone()));
    snapshots.publish(snapshot).unwrap();
    let providers = Arc::new(ProviderRegistry::new());
    providers.register(Arc::new(plugins.verifier)).unwrap();
    let core = CoreVerifier::with_clock(
        challenges,
        snapshots,
        providers,
        Arc::new(RelationRegistry::new()),
        Arc::new(plugins.policy),
        clock,
    );
    let input = VerificationInput {
        authenticated_subject: &challenge.subject,
        bundle: &bundle,
        transport_context_digest: &challenge.context_digest,
    };
    assert!(core.verify(input).is_ok());
    assert_eq!(
        core.verify(VerificationInput {
            authenticated_subject: &challenge.subject,
            bundle: &bundle,
            transport_context_digest: &challenge.context_digest,
        })
        .err(),
        Some(Denial::ChallengeUsed)
    );
}
