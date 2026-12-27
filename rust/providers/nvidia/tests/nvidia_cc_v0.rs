//! Comprehensive offline tests for `nvidia-cc-v0` (NRAS EAT/JWT, local SPDM
//! GPU-quote envelopes, X.509 RIM chains, policy artifacts, and adversarial cases).

mod common;

use std::sync::Arc;

use binary_attestation_core::{
    B64Url, ChallengeStore, Clock, CoreVerifier, Denial, EvidenceBundle, EvidenceVerifier,
    InMemorySnapshotStore, PROTOCOL_VERSION, ProviderRegistry, RelationRegistry, VerificationInput,
    jcs_bytes,
};
use binary_attestation_nvidia::{
    JwsAlgorithm, NVIDIA_CC_V0_NRAS_EAT_MEDIA_TYPE, NVIDIA_CC_V0_PROVIDER, NonceBindingMode,
    NvidiaCcV0Verifier, NvidiaGpuPolicyArtifactV1, NvidiaSnapshotPlugins, PinnedJwkV1,
};
use common::*;
use serde_json::json;

struct FixedClock(u64);

impl Clock for FixedClock {
    fn now_ms(&self) -> Result<u64, Denial> {
        Ok(self.0)
    }
}

fn single_gpu_verifier(policy: &NvidiaGpuPolicyArtifactV1) -> NvidiaCcV0Verifier {
    NvidiaCcV0Verifier::new(policy.compile_trust().expect("valid policy"))
}

fn verify_end_to_end(
    policy: &NvidiaGpuPolicyArtifactV1,
    component: binary_attestation_core::EvidenceComponent,
    now_ms: u64,
) -> Result<binary_attestation_core::VerifiedClaims, Denial> {
    let snapshot = sample_snapshot(policy);
    let challenge = sample_challenge(&snapshot);
    let plugins = NvidiaSnapshotPlugins::from_snapshot(&snapshot)?;
    let providers = Arc::new(ProviderRegistry::new());
    providers.register(Arc::new(plugins.verifier))?;
    let relations = Arc::new(RelationRegistry::new());
    let policy_eval = Arc::new(plugins.policy);
    let clock = Arc::new(FixedClock(now_ms));
    let challenges = Arc::new(ChallengeStore::default());
    challenges.issue(challenge.clone(), now_ms)?;
    let snapshots = Arc::new(InMemorySnapshotStore::with_clock(clock.clone()));
    snapshots.publish(snapshot)?;
    let bundle = EvidenceBundle {
        protocol_version: PROTOCOL_VERSION,
        challenge_id: challenge.challenge_id.clone(),
        subject: challenge.subject.clone(),
        components: vec![component],
        binding_edges: None,
    };
    let core = CoreVerifier::with_clock(
        challenges,
        snapshots,
        providers,
        relations,
        policy_eval,
        clock,
    );
    core.verify(VerificationInput {
        authenticated_subject: &challenge.subject,
        bundle: &bundle,
        transport_context_digest: &challenge.context_digest,
    })
}

#[test]
fn single_h100_nras_eat_es384_happy_path_and_core_verifier() {
    let key = p384_signing_key(0x11);
    let policy = base_h100_policy(&key, None);
    let snapshot = sample_snapshot(&policy);
    let challenge = sample_challenge(&snapshot);
    let binding = challenge.binding_digest().expect("binding");
    let nonce_hex = expected_nonce_hex(&binding, NonceBindingMode::Bcap1ProviderSha256);

    let payload = nras_eat_payload(
        &nonce_hex,
        json!({ "GPU-0": h100_submod("GPU-uuid-0001", None) }),
    );
    let token = sign_jws_es384(&jws_header("ES384", TEST_KID_ES384), &payload, &key);
    let component = nras_component("nvidia-gpu-0", &token);

    let claims = verify_end_to_end(&policy, component, NOW_MS).expect("valid H100 CC claim");
    assert_eq!(claims.components.len(), 1);
    let gpu = &claims.components[0];
    assert_eq!(gpu.provider, NVIDIA_CC_V0_PROVIDER);
    assert_eq!(gpu.platform.get("tee"), Some(&json!("nvidia-cc")));
    assert_eq!(gpu.platform.get("cc_mode_enforced"), Some(&json!(true)));
    assert_eq!(gpu.platform.get("debug_mode"), Some(&json!(false)));
    assert_eq!(gpu.measurements.get("gpu_count"), Some(&json!(1)));
    assert_eq!(gpu.measurements.get("primary_arch"), Some(&json!("HOPPER")));
    assert_eq!(gpu.measurements.get("primary_model"), Some(&json!("H100")));
    assert_eq!(
        gpu.measurements.get("primary_rim_digest"),
        Some(&json!(H100_RIM_DIGEST))
    );
    assert_eq!(claims.subject_binding, NVIDIA_CC_V0_PROVIDER);
    // Capped to challenge expiry (NOW_MS + 60s), earlier than EAT exp (NOW_MS + 1h).
    assert_eq!(claims.valid_until_ms.get(), challenge.expires_at_ms.get());
}

#[test]
fn es256_and_full_sha512_transcript_nonce_binding_happy_path() {
    let key = p256_signing_key(0x44);
    let mut policy = base_h100_policy(&p384_signing_key(0x11), None);
    policy.pinned_jwks = vec![p256_jwk(TEST_KID_ES256, &key)];
    policy.nonce_binding = NonceBindingMode::Bcap1TranscriptSha512;

    let snapshot = sample_snapshot(&policy);
    let challenge = sample_challenge(&snapshot);
    let binding = challenge.binding_digest().expect("binding");
    let nonce_hex = expected_nonce_hex(&binding, NonceBindingMode::Bcap1TranscriptSha512);
    assert_eq!(nonce_hex.len(), 128);

    // Top-level single-GPU EAT claim (no `submods` wrapper).
    let mut payload = h100_submod("GPU-uuid-es256", None);
    payload["iss"] = json!(TEST_ISSUER);
    payload["iat"] = json!(IAT_SECS);
    payload["exp"] = json!(EXP_SECS);
    payload["eat_nonce"] = json!(nonce_hex);
    payload["x-nvidia-overall-att-result"] = json!(true);

    let token = sign_jws_es256(&jws_header("ES256", TEST_KID_ES256), &payload, &key);
    let verified = single_gpu_verifier(&policy)
        .verify(&nras_component("gpu", &token), binding, NOW_MS)
        .expect("es256 transcript-sha512");
    assert_eq!(
        verified.platform.get("nonce_binding"),
        Some(&json!("bcap1-transcript-sha512"))
    );
}

#[test]
fn multi_gpu_nvlink_clique_happy_path_and_rejections() {
    let key = p384_signing_key(0x11);
    let mut policy = base_h100_policy(&key, None);
    policy.expected_gpu_count = Some(2);
    policy.min_gpu_count = 2;
    policy.max_gpu_count = Some(2);
    policy.require_nvlink_topology = Some(multi_gpu_topology_req());

    let snapshot = sample_snapshot(&policy);
    let binding = sample_challenge(&snapshot)
        .binding_digest()
        .expect("binding");
    let nonce_hex = expected_nonce_hex(&binding, NonceBindingMode::Bcap1ProviderSha256);

    // Happy path: 2 distinct GPUs in the same NVLink clique.
    let submods = json!({
        "GPU-0": h100_submod("GPU-uuid-0", Some("clique-A")),
        "GPU-1": h100_submod("GPU-uuid-1", Some("clique-A"))
    });
    let token = sign_jws_es384(
        &jws_header("ES384", TEST_KID_ES384),
        &nras_eat_payload(&nonce_hex, submods),
        &key,
    );
    let verified = single_gpu_verifier(&policy)
        .verify(&nras_component("gpu-pair", &token), binding, NOW_MS)
        .expect("2x H100 happy path");
    assert_eq!(verified.measurements.get("gpu_count"), Some(&json!(2)));

    // Mismatched clique IDs -> PolicyMismatch.
    let bad_clique = json!({
        "GPU-0": h100_submod("GPU-uuid-0", Some("clique-A")),
        "GPU-1": h100_submod("GPU-uuid-1", Some("clique-B"))
    });
    let token = sign_jws_es384(
        &jws_header("ES384", TEST_KID_ES384),
        &nras_eat_payload(&nonce_hex, bad_clique),
        &key,
    );
    assert_eq!(
        single_gpu_verifier(&policy)
            .verify(&nras_component("gpu-pair", &token), binding, NOW_MS)
            .err(),
        Some(Denial::PolicyMismatch)
    );

    // Duplicate GPU UUID -> Malformed.
    let dup_uuid = json!({
        "GPU-0": h100_submod("GPU-uuid-same", Some("clique-A")),
        "GPU-1": h100_submod("GPU-uuid-same", Some("clique-A"))
    });
    let token = sign_jws_es384(
        &jws_header("ES384", TEST_KID_ES384),
        &nras_eat_payload(&nonce_hex, dup_uuid),
        &key,
    );
    assert_eq!(
        single_gpu_verifier(&policy)
            .verify(&nras_component("gpu-pair", &token), binding, NOW_MS)
            .err(),
        Some(Denial::Malformed)
    );

    // Only 1 GPU when 2 expected -> ComponentMissing.
    let one_gpu = json!({
        "GPU-0": h100_submod("GPU-uuid-0", Some("clique-A"))
    });
    let token = sign_jws_es384(
        &jws_header("ES384", TEST_KID_ES384),
        &nras_eat_payload(&nonce_hex, one_gpu),
        &key,
    );
    assert_eq!(
        single_gpu_verifier(&policy)
            .verify(&nras_component("gpu-pair", &token), binding, NOW_MS)
            .err(),
        Some(Denial::ComponentMissing)
    );

    // 3 GPUs when max is 2 -> PolicyMismatch.
    let three_gpus = json!({
        "GPU-0": h100_submod("GPU-uuid-0", Some("clique-A")),
        "GPU-1": h100_submod("GPU-uuid-1", Some("clique-A")),
        "GPU-2": h100_submod("GPU-uuid-2", Some("clique-A"))
    });
    let token = sign_jws_es384(
        &jws_header("ES384", TEST_KID_ES384),
        &nras_eat_payload(&nonce_hex, three_gpus),
        &key,
    );
    assert_eq!(
        single_gpu_verifier(&policy)
            .verify(&nras_component("gpu-pair", &token), binding, NOW_MS)
            .err(),
        Some(Denial::PolicyMismatch)
    );
}

#[test]
fn adversarial_nras_claim_and_crypto_rejections() {
    let key = p384_signing_key(0x11);
    let untrusted_key = p384_signing_key(0x22);
    let policy = base_h100_policy(&key, None);
    let verifier = single_gpu_verifier(&policy);
    let snapshot = sample_snapshot(&policy);
    let binding = sample_challenge(&snapshot)
        .binding_digest()
        .expect("binding");
    let nonce_hex = expected_nonce_hex(&binding, NonceBindingMode::Bcap1ProviderSha256);

    // Helper to sign mutated GPU-0 submod.
    let check_submod = |mutate: fn(&mut serde_json::Value), expected: Denial| {
        let mut sub = h100_submod("GPU-uuid-0", None);
        mutate(&mut sub);
        let payload = nras_eat_payload(&nonce_hex, json!({ "GPU-0": sub }));
        let token = sign_jws_es384(&jws_header("ES384", TEST_KID_ES384), &payload, &key);
        assert_eq!(
            verifier
                .verify(&nras_component("gpu", &token), binding, NOW_MS)
                .err(),
            Some(expected)
        );
    };

    check_submod(
        |s| s["x-nvidia-gpu-vbios-rim-digest"] = json!(TAMPERED_DIGEST),
        Denial::MeasurementMismatch,
    );
    check_submod(
        |s| s["x-nvidia-gpu-driver-rim-digest"] = json!(TAMPERED_DIGEST),
        Denial::MeasurementMismatch,
    );
    check_submod(
        |s| s["x-nvidia-gpu-rim-digest"] = json!(TAMPERED_DIGEST),
        Denial::MeasurementMismatch,
    );
    check_submod(
        |s| s["measres"] = json!("fail"),
        Denial::MeasurementMismatch,
    );
    check_submod(
        |s| s["x-nvidia-gpu-architecture"] = json!("AMPERE"),
        Denial::MeasurementMismatch,
    );
    check_submod(
        |s| s["hwmodel"] = json!("A100"),
        Denial::MeasurementMismatch,
    );
    check_submod(
        |s| s["x-nvidia-gpu-cc-mode"] = json!("OFF"),
        Denial::TcbDisallowed,
    );
    check_submod(
        |s| s["x-nvidia-gpu-cc-mode"] = json!("DEVTOOLS"),
        Denial::DebugMode,
    );
    check_submod(|s| s["dbgstat"] = json!("enabled"), Denial::DebugMode);
    check_submod(|s| s["secboot"] = json!(false), Denial::TcbDisallowed);
    check_submod(
        |s| {
            s["x-nvidia-gpu-attestation-cert-chain"]["x-nvidia-cert-ocsp-status"] = json!("revoked")
        },
        Denial::Revoked,
    );
    check_submod(
        |s| {
            s.as_object_mut()
                .unwrap()
                .remove("x-nvidia-gpu-attestation-cert-chain");
        },
        Denial::EndorsementsMissing,
    );
    check_submod(
        |s| s["x-nvidia-gpu-rim-signature-verified"] = json!(false),
        Denial::SignatureInvalid,
    );

    // Nonce mismatch -> BindingMismatch.
    let wrong_nonce = "ab".repeat(32);
    let payload = nras_eat_payload(&wrong_nonce, json!({ "GPU-0": h100_submod("GPU-0", None) }));
    let token = sign_jws_es384(&jws_header("ES384", TEST_KID_ES384), &payload, &key);
    assert_eq!(
        verifier
            .verify(&nras_component("gpu", &token), binding, NOW_MS)
            .err(),
        Some(Denial::BindingMismatch)
    );

    // Untrusted signer (unknown kid) -> RootUntrusted.
    let payload = nras_eat_payload(&nonce_hex, json!({ "GPU-0": h100_submod("GPU-0", None) }));
    let token = sign_jws_es384(
        &jws_header("ES384", TEST_KID_UNTRUSTED),
        &payload,
        &untrusted_key,
    );
    assert_eq!(
        verifier
            .verify(&nras_component("gpu", &token), binding, NOW_MS)
            .err(),
        Some(Denial::RootUntrusted)
    );

    // Known kid, wrong signing key -> SignatureInvalid.
    let token = sign_jws_es384(
        &jws_header("ES384", TEST_KID_ES384),
        &payload,
        &untrusted_key,
    );
    assert_eq!(
        verifier
            .verify(&nras_component("gpu", &token), binding, NOW_MS)
            .err(),
        Some(Denial::SignatureInvalid)
    );

    // `alg: "none"` -> SignatureInvalid.
    let token = sign_jws_es384(&jws_header("none", TEST_KID_ES384), &payload, &key);
    assert_eq!(
        verifier
            .verify(&nras_component("gpu", &token), binding, NOW_MS)
            .err(),
        Some(Denial::SignatureInvalid)
    );

    // Algorithm confusion (ES256 header claiming ES384 key) -> SignatureInvalid.
    let token = sign_jws_es384(&jws_header("ES256", TEST_KID_ES384), &payload, &key);
    assert_eq!(
        verifier
            .verify(&nras_component("gpu", &token), binding, NOW_MS)
            .err(),
        Some(Denial::SignatureInvalid)
    );

    // Header-embedded `jwk` injection -> Malformed.
    let injected_header = json!({
        "alg": "ES384",
        "typ": "eat+jwt",
        "kid": TEST_KID_ES384,
        "jwk": p384_jwk(TEST_KID_ES384, &untrusted_key)
    });
    let token = sign_jws_es384(&injected_header, &payload, &untrusted_key);
    assert_eq!(
        verifier
            .verify(&nras_component("gpu", &token), binding, NOW_MS)
            .err(),
        Some(Denial::Malformed)
    );

    // Untrusted issuer -> RootUntrusted.
    let mut bad_iss = payload.clone();
    bad_iss["iss"] = json!("https://evil.example");
    let token = sign_jws_es384(&jws_header("ES384", TEST_KID_ES384), &bad_iss, &key);
    assert_eq!(
        verifier
            .verify(&nras_component("gpu", &token), binding, NOW_MS)
            .err(),
        Some(Denial::RootUntrusted)
    );

    // Expired token -> EndorsementsStale.
    let mut expired = payload.clone();
    expired["exp"] = json!(NOW_MS / 1_000 - 1);
    let token = sign_jws_es384(&jws_header("ES384", TEST_KID_ES384), &expired, &key);
    assert_eq!(
        verifier
            .verify(&nras_component("gpu", &token), binding, NOW_MS)
            .err(),
        Some(Denial::EndorsementsStale)
    );

    // Stale token (older than max_collateral_age_ms) -> EndorsementsStale.
    let mut stale = payload.clone();
    stale["iat"] = json!(NOW_MS / 1_000 - 600);
    stale["nbf"] = json!(NOW_MS / 1_000 - 600);
    let token = sign_jws_es384(&jws_header("ES384", TEST_KID_ES384), &stale, &key);
    assert_eq!(
        verifier
            .verify(&nras_component("gpu", &token), binding, NOW_MS)
            .err(),
        Some(Denial::EndorsementsStale)
    );

    // Future `nbf` -> EndorsementsStale.
    let mut future_nbf = payload.clone();
    future_nbf["nbf"] = json!(NOW_MS / 1_000 + 60);
    let token = sign_jws_es384(&jws_header("ES384", TEST_KID_ES384), &future_nbf, &key);
    assert_eq!(
        verifier
            .verify(&nras_component("gpu", &token), binding, NOW_MS)
            .err(),
        Some(Denial::EndorsementsStale)
    );

    // Malformed & oversized inputs.
    assert_eq!(
        verifier
            .verify(&nras_component("gpu", b"only.two"), binding, NOW_MS)
            .err(),
        Some(Denial::Malformed)
    );
    let huge_header = B64Url::from_bytes(&vec![b'a'; 5_000]);
    let huge_token = format!(
        "{}.e30.{}",
        huge_header.as_str(),
        B64Url::from_bytes(&[0u8; 96]).as_str()
    );
    assert_eq!(
        verifier
            .verify(
                &nras_component("gpu", huge_token.as_bytes()),
                binding,
                NOW_MS
            )
            .err(),
        Some(Denial::ResourceLimit)
    );

    // Wrong media type -> Malformed.
    let mut wrong_media = nras_component("gpu", &token);
    wrong_media.media_type = "application/json".to_owned();
    assert_eq!(
        verifier.verify(&wrong_media, binding, NOW_MS).err(),
        Some(Denial::Malformed)
    );
    assert_eq!(
        NVIDIA_CC_V0_NRAS_EAT_MEDIA_TYPE,
        "application/vnd.nvidia.nras.eat+jwt;version=1"
    );
}

#[test]
fn local_spdm_quote_with_x509_rim_chain_and_adversarial_rejections() {
    let root_key = p384_signing_key(0x31);
    let leaf_key = p384_signing_key(0x32);
    let rogue_key = p384_signing_key(0x33);

    let nb = IAT_SECS - 3_600;
    let na = EXP_SECS + 3_600;
    let root_der = make_p384_cert_der(
        "NVIDIA-Test-RIM-Root",
        "NVIDIA-Test-RIM-Root",
        1,
        &root_key,
        &root_key,
        true,
        (nb, na),
    );
    let leaf_der = make_p384_cert_der(
        "H100-Device-0",
        "NVIDIA-Test-RIM-Root",
        2,
        &leaf_key,
        &root_key,
        false,
        (nb, na),
    );
    let rogue_root_der = make_p384_cert_der(
        "Rogue-Root",
        "Rogue-Root",
        3,
        &rogue_key,
        &rogue_key,
        true,
        (nb, na),
    );
    let expired_leaf_der = make_p384_cert_der(
        "H100-Expired",
        "NVIDIA-Test-RIM-Root",
        4,
        &leaf_key,
        &root_key,
        false,
        (nb, IAT_SECS),
    );
    let non_ca_issuer_der = make_p384_cert_der(
        "Non-CA",
        "NVIDIA-Test-RIM-Root",
        5,
        &root_key,
        &root_key,
        false,
        (nb, na),
    );

    let policy = base_h100_policy(&p384_signing_key(0x11), Some(root_der.clone()));
    let verifier = single_gpu_verifier(&policy);
    let binding = sample_challenge(&sample_snapshot(&policy))
        .binding_digest()
        .expect("binding");
    let nonce_hex = expected_nonce_hex(&binding, NonceBindingMode::Bcap1ProviderSha256);

    let report = make_spdm_report(&nonce_hex, vec![make_spdm_h100_gpu("GPU-0", "GPU-spdm-0")]);
    let envelope =
        sign_spdm_with_x509_chain(&report, &leaf_key, vec![leaf_der.clone(), root_der.clone()]);
    let verified = verifier
        .verify(&spdm_component("gpu-spdm", &envelope), binding, NOW_MS)
        .expect("valid SPDM X.509 quote");
    assert_eq!(
        verified.platform.get("evidence_format"),
        Some(&json!("spdm-cc-quote"))
    );
    assert_eq!(
        verified.platform.get("issuer"),
        Some(&json!("x509-rim-chain"))
    );

    // Untrusted root -> RootUntrusted.
    let rogue_env = sign_spdm_with_x509_chain(&report, &rogue_key, vec![rogue_root_der]);
    assert_eq!(
        verifier
            .verify(&spdm_component("gpu-spdm", &rogue_env), binding, NOW_MS)
            .err(),
        Some(Denial::RootUntrusted)
    );

    // Expired leaf certificate -> EndorsementsStale.
    let exp_env =
        sign_spdm_with_x509_chain(&report, &leaf_key, vec![expired_leaf_der, root_der.clone()]);
    assert_eq!(
        verifier
            .verify(&spdm_component("gpu-spdm", &exp_env), binding, NOW_MS)
            .err(),
        Some(Denial::EndorsementsStale)
    );

    // Non-CA issuer certificate -> RootUntrusted.
    let mut non_ca_policy = policy.clone();
    non_ca_policy.pinned_rim_root_certs_der = vec![B64Url::from_bytes(&non_ca_issuer_der)];
    let non_ca_env = sign_spdm_with_x509_chain(
        &report,
        &leaf_key,
        vec![leaf_der.clone(), non_ca_issuer_der],
    );
    assert_eq!(
        single_gpu_verifier(&non_ca_policy)
            .verify(&spdm_component("gpu-spdm", &non_ca_env), binding, NOW_MS)
            .err(),
        Some(Denial::RootUntrusted)
    );

    // Debug mode enabled -> DebugMode.
    let mut debug_gpu = make_spdm_h100_gpu("GPU-0", "GPU-spdm-0");
    debug_gpu.debug_mode = true;
    let debug_report = make_spdm_report(&nonce_hex, vec![debug_gpu]);
    let debug_env = sign_spdm_with_x509_chain(
        &debug_report,
        &leaf_key,
        vec![leaf_der.clone(), root_der.clone()],
    );
    assert_eq!(
        verifier
            .verify(&spdm_component("gpu-spdm", &debug_env), binding, NOW_MS)
            .err(),
        Some(Denial::DebugMode)
    );

    // Revoked OCSP -> Revoked.
    let mut revoked_report = report.clone();
    revoked_report.ocsp_status = "revoked".to_owned();
    let revoked_env =
        sign_spdm_with_x509_chain(&revoked_report, &leaf_key, vec![leaf_der, root_der]);
    assert_eq!(
        verifier
            .verify(&spdm_component("gpu-spdm", &revoked_env), binding, NOW_MS)
            .err(),
        Some(Denial::Revoked)
    );
}

#[test]
fn policy_artifact_rejects_unsafe_or_malformed_configurations() {
    let key = p384_signing_key(0x11);
    let base = base_h100_policy(&key, None);

    let mut p = base.clone();
    p.require_cc_mode = false;
    assert_eq!(p.compile_trust().err(), Some(Denial::VerifierUnavailable));

    let mut p = base.clone();
    p.allow_debug_mode = true;
    assert_eq!(p.compile_trust().err(), Some(Denial::VerifierUnavailable));

    let mut p = base.clone();
    p.require_secboot = false;
    assert_eq!(p.compile_trust().err(), Some(Denial::VerifierUnavailable));

    let mut p = base.clone();
    p.require_rim_matched = false;
    assert_eq!(p.compile_trust().err(), Some(Denial::VerifierUnavailable));

    let mut p = base.clone();
    p.allowed_architectures.clear();
    assert_eq!(p.compile_trust().err(), Some(Denial::VerifierUnavailable));

    let mut p = base.clone();
    p.allowed_rim_digests.clear();
    assert_eq!(p.compile_trust().err(), Some(Denial::VerifierUnavailable));

    let mut p = base.clone();
    p.allowed_rim_digests = vec!["A".repeat(96)];
    assert_eq!(p.compile_trust().err(), Some(Denial::Malformed));

    let mut p = base.clone();
    p.pinned_jwks.clear();
    p.pinned_rim_root_certs_der.clear();
    assert_eq!(p.compile_trust().err(), Some(Denial::VerifierUnavailable));

    let mut p = base.clone();
    p.pinned_jwks = vec![PinnedJwkV1 {
        kid: "bad-point".to_owned(),
        kty: "EC".to_owned(),
        crv: "P-384".to_owned(),
        alg: JwsAlgorithm::Es384,
        x: B64Url::from_bytes(&[0u8; 48]),
        y: B64Url::from_bytes(&[0u8; 48]),
    }];
    assert_eq!(p.compile_trust().err(), Some(Denial::VerifierUnavailable));

    let mut p = base.clone();
    p.min_gpu_count = 4;
    p.max_gpu_count = Some(2);
    assert_eq!(p.compile_trust().err(), Some(Denial::VerifierUnavailable));

    // Verify canonical JCS round-trip.
    let jcs = jcs_bytes(&base).expect("jcs");
    let decoded: NvidiaGpuPolicyArtifactV1 = serde_json::from_slice(&jcs).expect("decode");
    assert_eq!(decoded, base);
}

#[test]
fn checked_in_offline_fixtures_verify_cleanly() {
    let fixture_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let policy_bytes =
        std::fs::read(fixture_dir.join("nvidia-h100-policy-v1.json")).expect("policy");
    let token_bytes = std::fs::read(fixture_dir.join("nvidia-h100-nras-eat.jwt")).expect("token");
    let bundle_bytes =
        std::fs::read(fixture_dir.join("nvidia-dual-tee-multi-gpu-bundle.json")).expect("bundle");

    let policy: NvidiaGpuPolicyArtifactV1 =
        serde_json::from_slice(&policy_bytes).expect("parse policy fixture");
    let snapshot = sample_snapshot(&policy);
    let challenge = sample_challenge(&snapshot);
    let binding = challenge.binding_digest().expect("binding");
    let verifier = single_gpu_verifier(&policy);

    let verified = verifier
        .verify(
            &nras_component("nvidia-gpu-0", &token_bytes),
            binding,
            NOW_MS,
        )
        .expect("fixture EAT verifies");
    assert_eq!(verified.measurements.get("gpu_count"), Some(&json!(1)));

    let bundle: EvidenceBundle = serde_json::from_slice(&bundle_bytes).expect("parse bundle");
    bundle.validate().expect("bundle validates");
    assert_eq!(bundle.components.len(), 2);
}
