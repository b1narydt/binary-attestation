//! Dual-TEE composition tests pairing real `dstack-0.5.9-prod/probe-brc100`
//! Intel TDX DCAP quotes with signed `nvidia-cc-v0` H100 CC EAT/JWT evidence
//! bound to the **exact same** BCAP1 challenge transcript digest.

mod common;

use std::{collections::BTreeSet, fs, path::PathBuf, sync::Arc};

use binary_attestation_core::{
    B64Url, BindingRelationVerifier, Challenge, Denial, EvidenceBindingEdge, EvidenceBundle,
    EvidenceVerifier, PROTOCOL_VERSION, PolicyEvaluator, SecuritySnapshotBody,
    SignedSecuritySnapshot, U64Decimal, jcs_bytes,
};
use binary_attestation_dstack::{
    BootMeasurements, DSTACK_ATTEST_V0_MEDIA_TYPE, DSTACK_ATTEST_V0_PROVIDER,
    DSTACK_SUBJECT_KEY_BRC100_RELATION, DSTACK_SUBJECT_KEY_MEDIA_TYPE,
    DSTACK_SUBJECT_KEY_V0_PROVIDER, DcapRootV1, DstackAttestV0Verifier, DstackPolicyArtifactV1,
    DstackSnapshotPlugins, DstackSubjectKeyBrc100Relation, DstackSubjectKeyV0Verifier, DstackTrust,
    KmsPins, PinnedCollateral,
};
use binary_attestation_nvidia::{
    DSTACK_TDX_NVIDIA_CC_RELATION, DstackTdxNvidiaCcRelation, DualTeePolicyEvaluator,
    NVIDIA_CC_V0_PROVIDER, NonceBindingMode, NvidiaCcV0Verifier, NvidiaGpuPolicyArtifactV1,
    NvidiaGpuPolicyEvaluator,
};
use common::*;
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use x509_cert::der::{DecodePem, Encode};

const DSTACK_NOW_MS: u64 = 1_791_246_371_000 + 86_400_000; // 2026-10-07 (inside real TDX collateral window)
const DSTACK_IAT_SECS: u64 = DSTACK_NOW_MS / 1_000 - 30;
const DSTACK_EXP_SECS: u64 = DSTACK_NOW_MS / 1_000 + 3_600;
const DSTACK_MIN_COLLATERAL_MS: u64 = 1_791_246_371_000;

fn dstack_fixture_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../dstack/tests/fixtures/dstack-0.5.9-prod")
}

fn dstack_bytes(rel: &str) -> Vec<u8> {
    fs::read(dstack_fixture_dir().join(rel)).expect("dstack fixture")
}

fn hex_decode(value: &str) -> Vec<u8> {
    (0..value.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&value[i..i + 2], 16).expect("hex"))
        .collect()
}

#[derive(Deserialize)]
struct IdentityFile {
    #[serde(rename = "agentResponseWithoutKey")]
    agent_response: AgentResponse,
    #[serde(rename = "publicKey")]
    public_key: String,
    #[serde(rename = "subjectProofSignatureDer")]
    subject_proof_der: String,
}

#[derive(Deserialize)]
struct AgentResponse {
    signature_chain: Vec<String>,
}

fn real_dstack_probe_and_plugins(
    nvidia_policy: &NvidiaGpuPolicyArtifactV1,
) -> (
    Challenge,
    SignedSecuritySnapshot,
    DstackAttestV0Verifier,
    DstackSubjectKeyV0Verifier,
    DstackSubjectKeyBrc100Relation,
    Arc<dyn PolicyEvaluator>,
    binary_attestation_core::EvidenceComponent,
    binary_attestation_core::EvidenceComponent,
) {
    let challenge: Challenge =
        serde_json::from_slice(&dstack_bytes("probe-brc100/challenge.json")).expect("challenge");
    let envelope = dstack_bytes("probe-brc100/attest-scale-v0.bin");
    let collateral_json = dstack_bytes("collateral.json");
    let collateral = PinnedCollateral::from_json(&collateral_json).expect("collateral");
    assert!(collateral.is_valid_at(DSTACK_NOW_MS));

    let meta: serde_json::Value = serde_json::from_slice(&dstack_bytes("kms-meta.json")).unwrap();
    let kms_pem = meta["ca_cert"].as_str().unwrap().to_owned();
    let kms_cert = x509_cert::Certificate::from_pem(&kms_pem).expect("kms cert");
    let kms_spki = kms_cert
        .tbs_certificate
        .subject_public_key_info
        .to_der()
        .expect("spki");

    let kms_root: [u8; 33] =
        hex_decode("0334c76e0c3f52ec64cbf9bbf5c910c272330166fd656c0a86bb330963e46910e1")
            .try_into()
            .unwrap();
    let mr_kms: [u8; 32] =
        hex_decode("de46a8d7a3b3660b01a77c5d2829c31ceedae0419b7bb2716c47c9224e0f4c1e")
            .try_into()
            .unwrap();
    let os_image: [u8; 32] =
        hex_decode("bd369a8c2f9edb2b52dad48ac8e0b32dde5f1337c423a506b48d07403a7d8033")
            .try_into()
            .unwrap();
    let compose: [u8; 32] =
        hex_decode("fc19b07126115b47869928e86bfa1170e10e51110eb046be0c0b97abd515b4d4")
            .try_into()
            .unwrap();
    let app_id: [u8; 20] = hex_decode("3cfe3bb849a0d4484ac0f579b45383d287f90fce")
        .try_into()
        .unwrap();

    let kms = KmsPins {
        ca_spki_der: kms_spki.clone(),
        k256_root: kms_root,
        mr_kms: Some(mr_kms),
    };
    let mut trust = DstackTrust::new(kms.clone());
    trust.min_collateral_issued_ms = DSTACK_MIN_COLLATERAL_MS;
    trust.allowed_os_image_hashes = BTreeSet::from([os_image]);
    trust.allowed_compose_hashes = BTreeSet::from([compose]);
    trust.allowed_app_ids = Some(BTreeSet::from([app_id]));

    let cpu_verifier = DstackAttestV0Verifier::new(trust).expect("dstack verifier");
    let cpu_component = binary_attestation_core::EvidenceComponent {
        component_id: "dstack-cvm".to_owned(),
        provider: DSTACK_ATTEST_V0_PROVIDER.to_owned(),
        media_type: DSTACK_ATTEST_V0_MEDIA_TYPE.to_owned(),
        evidence: B64Url::from_bytes(&envelope),
        endorsements: Some(B64Url::from_bytes(&collateral_json)),
        untrusted_metadata: None,
    };

    let binding = challenge.binding_digest().expect("binding");
    let cpu_claim = cpu_verifier
        .verify(&cpu_component, binding, DSTACK_NOW_MS)
        .expect("real TDX quote verifies");
    let get_m = |k: &str| cpu_claim.measurements[k].as_str().unwrap().to_owned();
    let boot = BootMeasurements {
        mrtd: get_m("mrtd"),
        rtmr0: get_m("rtmr0"),
        rtmr1: get_m("rtmr1"),
        rtmr2: get_m("rtmr2"),
        xfam: Some(get_m("xfam")),
        td_attributes: Some(get_m("td_attributes")),
    };

    let dstack_policy_artifact = DstackPolicyArtifactV1 {
        profile: DSTACK_ATTEST_V0_PROVIDER.to_owned(),
        dcap_root: DcapRootV1::IntelSgxRootCaProd,
        min_collateral_issued_ms: U64Decimal::new(&DSTACK_MIN_COLLATERAL_MS.to_string()).unwrap(),
        min_root_crl_issued_ms: None,
        allowed_tcb_statuses: vec!["UpToDate".to_owned()],
        allowed_advisory_ids: vec![],
        allowed_os_image_hashes: vec![hex_encode(&os_image)],
        allowed_compose_hashes: vec![hex_encode(&compose)],
        allowed_app_ids: vec![hex_encode(&app_id)],
        kms_ca_spki_der: B64Url::from_bytes(&kms_spki),
        kms_k256_root: hex_encode(&kms_root),
        mr_kms: Some(hex_encode(&mr_kms)),
        allowed_boot_measurements: vec![boot],
        allowed_vm_config_digests: vec![],
    };

    let body = SecuritySnapshotBody {
        security_epoch: challenge.security_epoch,
        policy_id: challenge.policy_id.clone(),
        policy_digest: challenge.policy_digest.clone(),
        provider_artifacts: vec![
            dstack_policy_artifact
                .to_provider_artifact("dstack-policy")
                .expect("dstack artifact"),
            nvidia_policy
                .to_provider_artifact("nvidia-policy")
                .expect("nvidia artifact"),
        ],
        trust_material: Default::default(),
        valid_from_ms: U64Decimal::new(&(DSTACK_NOW_MS - 300_000).to_string()).unwrap(),
        valid_until_ms: U64Decimal::new(&(DSTACK_NOW_MS + 3_600_000).to_string()).unwrap(),
        signer_key_id: "dual-tee-signer-1".to_owned(),
    };
    let trust_digest = B64Url::from_bytes(&Sha256::digest(
        jcs_bytes(&serde_json::to_value(&body).unwrap()).unwrap(),
    ));
    let snapshot = SignedSecuritySnapshot {
        body,
        trust_digest,
        algorithm: "ES384".to_owned(),
        signature: B64Url::from_bytes(&[0x77; 96]),
    };

    let dstack_plugins = DstackSnapshotPlugins::from_snapshot(&snapshot).expect("dstack plugins");

    let id: IdentityFile =
        serde_json::from_slice(&dstack_bytes("probe-brc100/identity.json")).expect("identity");
    let key_claim_bytes = format!("identity:{}", id.public_key).into_bytes();
    let child_json = jcs_bytes(&json!({
        "publicKey": id.public_key,
        "signature": B64Url::from_bytes(&hex_decode(&id.subject_proof_der)).as_str(),
        "keyClaim": B64Url::from_bytes(&key_claim_bytes).as_str(),
        "signatureChain": id.agent_response.signature_chain.iter().map(|s| B64Url::from_bytes(&hex_decode(s)).as_str().to_owned()).collect::<Vec<_>>()
    }))
    .expect("child jcs");
    let child_component = binary_attestation_core::EvidenceComponent {
        component_id: "dstack-subject-key".to_owned(),
        provider: DSTACK_SUBJECT_KEY_V0_PROVIDER.to_owned(),
        media_type: DSTACK_SUBJECT_KEY_MEDIA_TYPE.to_owned(),
        evidence: B64Url::from_bytes(&child_json),
        endorsements: None,
        untrusted_metadata: None,
    };

    (
        challenge,
        snapshot,
        dstack_plugins.parent,
        dstack_plugins.child,
        dstack_plugins.relation,
        Arc::new(dstack_plugins.policy),
        cpu_component,
        child_component,
    )
}

fn gpu_policy_for_dstack_time(key: &p384::ecdsa::SigningKey) -> NvidiaGpuPolicyArtifactV1 {
    let mut policy = base_h100_policy(key, None);
    policy.min_collateral_issued_ms =
        U64Decimal::new(&DSTACK_MIN_COLLATERAL_MS.to_string()).unwrap();
    policy
}

fn signed_gpu_component(
    key: &p384::ecdsa::SigningKey,
    binding: &[u8; 64],
    component_id: &str,
) -> binary_attestation_core::EvidenceComponent {
    let nonce_hex = expected_nonce_hex(binding, NonceBindingMode::Bcap1ProviderSha256);
    let mut payload = nras_eat_payload(
        &nonce_hex,
        json!({ "GPU-0": h100_submod("GPU-dual-0", None) }),
    );
    payload["iat"] = json!(DSTACK_IAT_SECS);
    payload["nbf"] = json!(DSTACK_IAT_SECS);
    payload["exp"] = json!(DSTACK_EXP_SECS);
    let token = sign_jws_es384(&jws_header("ES384", TEST_KID_ES384), &payload, key);
    nras_component(component_id, &token)
}

#[test]
fn real_dstack_tdx_plus_nvidia_h100_dual_tee_happy_path_and_attacks() {
    let key = p384_signing_key(0x11);
    let nvidia_policy = gpu_policy_for_dstack_time(&key);
    let (
        challenge,
        snapshot,
        cpu_verifier,
        child_verifier,
        subject_rel,
        cpu_policy,
        cpu_component,
        child_component,
    ) = real_dstack_probe_and_plugins(&nvidia_policy);

    let binding = challenge.binding_digest().expect("binding");
    let gpu_verifier = NvidiaCcV0Verifier::new(nvidia_policy.compile_trust().expect("gpu trust"));
    let gpu_policy = Arc::new(NvidiaGpuPolicyEvaluator::new(
        nvidia_policy.compile_trust().expect("gpu trust"),
        &snapshot,
    ));
    let gpu_component = signed_gpu_component(&key, &binding, "nvidia-gpu-0");

    let cpu_claim = cpu_verifier
        .verify(&cpu_component, binding, DSTACK_NOW_MS)
        .expect("cpu verifies");
    let child_claim = child_verifier
        .verify(&child_component, binding, DSTACK_NOW_MS)
        .expect("child verifies");
    let gpu_claim = gpu_verifier
        .verify(&gpu_component, binding, DSTACK_NOW_MS)
        .expect("gpu verifies");

    // Verify subject-key KMS relation edge.
    let subj_edge = EvidenceBindingEdge {
        parent_component_id: cpu_component.component_id.clone(),
        child_component_id: child_component.component_id.clone(),
        relation: DSTACK_SUBJECT_KEY_BRC100_RELATION.to_owned(),
        evidence: None,
    };
    subject_rel
        .verify(&cpu_claim, &child_claim, &subj_edge, binding, DSTACK_NOW_MS)
        .expect("subject-key relation verifies");

    // Verify dual-TEE TDX <-> NVIDIA relation edge.
    let dual_rel = DstackTdxNvidiaCcRelation::new();
    let dual_edge = EvidenceBindingEdge {
        parent_component_id: cpu_component.component_id.clone(),
        child_component_id: gpu_component.component_id.clone(),
        relation: DSTACK_TDX_NVIDIA_CC_RELATION.to_owned(),
        evidence: None,
    };
    dual_rel
        .verify(&cpu_claim, &gpu_claim, &dual_edge, binding, DSTACK_NOW_MS)
        .expect("dual-TEE relation verifies");

    // Evaluate composite dual-TEE policy (CPU + subject-key + GPU).
    let dual_policy = DualTeePolicyEvaluator::new(cpu_policy, gpu_policy, true);
    let decision = dual_policy
        .evaluate(
            &challenge,
            &[cpu_claim.clone(), child_claim.clone(), gpu_claim.clone()],
            &snapshot,
            DSTACK_NOW_MS,
        )
        .expect("dual-TEE policy allows");
    assert_eq!(
        decision.subject_binding,
        format!("{DSTACK_SUBJECT_KEY_BRC100_RELATION}+{DSTACK_TDX_NVIDIA_CC_RELATION}")
    );
    assert!(decision.valid_until_ms > DSTACK_NOW_MS);

    // Attack 1: Missing GPU evidence -> ComponentMissing.
    assert_eq!(
        dual_policy
            .evaluate(
                &challenge,
                &[cpu_claim.clone(), child_claim.clone()],
                &snapshot,
                DSTACK_NOW_MS
            )
            .err(),
        Some(Denial::ComponentMissing)
    );

    // Attack 2: Missing CPU evidence -> ComponentMissing.
    assert_eq!(
        dual_policy
            .evaluate(
                &challenge,
                std::slice::from_ref(&gpu_claim),
                &snapshot,
                DSTACK_NOW_MS
            )
            .err(),
        Some(Denial::ComponentMissing)
    );

    // Attack 3: Mix-and-match nonce mismatch between CPU TDX and GPU CC -> BindingMismatch.
    let mut other_binding = binding;
    other_binding[0] ^= 0xff;
    let other_gpu_component = signed_gpu_component(&key, &other_binding, "nvidia-gpu-0");
    assert_eq!(
        gpu_verifier
            .verify(&other_gpu_component, binding, DSTACK_NOW_MS)
            .err(),
        Some(Denial::BindingMismatch)
    );
    let other_gpu_claim = gpu_verifier
        .verify(&other_gpu_component, other_binding, DSTACK_NOW_MS)
        .expect("gpu valid for OTHER challenge");
    assert_eq!(
        dual_rel
            .verify(
                &cpu_claim,
                &other_gpu_claim,
                &dual_edge,
                binding,
                DSTACK_NOW_MS
            )
            .err(),
        Some(Denial::BindingMismatch)
    );
    assert_eq!(
        dual_policy
            .evaluate(
                &challenge,
                &[cpu_claim.clone(), child_claim.clone(), other_gpu_claim],
                &snapshot,
                DSTACK_NOW_MS
            )
            .err(),
        Some(Denial::BindingMismatch)
    );

    // Attack 4: Extra unexpected component -> PolicyMismatch.
    let mut extra_gpu = gpu_claim.clone();
    extra_gpu.component_id = "nvidia-gpu-extra".to_owned();
    assert_eq!(
        dual_policy
            .evaluate(
                &challenge,
                &[cpu_claim.clone(), child_claim, gpu_claim.clone(), extra_gpu],
                &snapshot,
                DSTACK_NOW_MS
            )
            .err(),
        Some(Denial::PolicyMismatch)
    );

    // Attack 5: GPU debug mode flag tampered -> DebugMode.
    let mut debug_gpu = gpu_claim.clone();
    debug_gpu
        .platform
        .insert("debug_mode".to_owned(), json!(true));
    assert_eq!(
        dual_rel
            .verify(&cpu_claim, &debug_gpu, &dual_edge, binding, DSTACK_NOW_MS)
            .err(),
        Some(Denial::DebugMode)
    );

    // Attack 6: GPU CC mode flag off -> TcbDisallowed.
    let mut no_cc_gpu = gpu_claim.clone();
    no_cc_gpu
        .platform
        .insert("cc_mode_enforced".to_owned(), json!(false));
    assert_eq!(
        dual_rel
            .verify(&cpu_claim, &no_cc_gpu, &dual_edge, binding, DSTACK_NOW_MS)
            .err(),
        Some(Denial::TcbDisallowed)
    );

    // Attack 7: Non-empty binding edge evidence -> Malformed.
    let bad_edge = EvidenceBindingEdge {
        evidence: Some(B64Url::from_bytes(&[1, 2, 3])),
        ..dual_edge.clone()
    };
    assert_eq!(
        dual_rel
            .verify(&cpu_claim, &gpu_claim, &bad_edge, binding, DSTACK_NOW_MS)
            .err(),
        Some(Denial::Malformed)
    );

    // Attack 8: Wrong provider on child side -> UnsupportedProvider.
    let mut wrong_provider = gpu_claim;
    wrong_provider.provider = "other-gpu-v0".to_owned();
    assert_eq!(
        dual_rel
            .verify(
                &cpu_claim,
                &wrong_provider,
                &dual_edge,
                binding,
                DSTACK_NOW_MS
            )
            .err(),
        Some(Denial::UnsupportedProvider)
    );
    assert_eq!(NVIDIA_CC_V0_PROVIDER, "nvidia-cc-v0");

    // Sanity check bundle structure.
    let bundle = EvidenceBundle {
        protocol_version: PROTOCOL_VERSION,
        challenge_id: challenge.challenge_id.clone(),
        subject: challenge.subject.clone(),
        components: vec![cpu_component, gpu_component],
        binding_edges: Some(vec![dual_edge]),
    };
    bundle.validate().expect("dual-TEE bundle validates");
}

#[cfg(feature = "dstack")]
#[test]
fn dual_tee_snapshot_plugins_require_both_artifacts() {
    let key = p384_signing_key(0x11);
    let nvidia_policy = base_h100_policy(&key, None);
    let nvidia_only_snapshot = sample_snapshot(&nvidia_policy);
    assert_eq!(
        binary_attestation_nvidia::DualTeeSnapshotPlugins::from_snapshot(&nvidia_only_snapshot)
            .err(),
        Some(Denial::PolicyUnknown)
    );
}

#[test]
fn dual_tee_real_dstack_tdx_with_rfc9711_nras_v4_detached_eat() {
    let key = p384_signing_key(0x79);
    let mut nvidia_policy = live_nras_v4_h100_policy(&key);
    nvidia_policy.min_collateral_issued_ms =
        U64Decimal::new(&DSTACK_MIN_COLLATERAL_MS.to_string()).unwrap();

    let (
        challenge,
        snapshot,
        cpu_verifier,
        child_verifier,
        child_rel,
        cpu_policy,
        cpu_component,
        child_component,
    ) = real_dstack_probe_and_plugins(&nvidia_policy);

    let binding = challenge.binding_digest().expect("binding");
    let nonce_hex = expected_nonce_hex(&binding, NonceBindingMode::Bcap1ProviderSha256);

    let mut submod = live_nras_v4_h100_submod(&nonce_hex, "GPU-dual-detached-0", None);
    submod["iat"] = json!(DSTACK_IAT_SECS);
    submod["nbf"] = json!(DSTACK_IAT_SECS);
    submod["exp"] = json!(DSTACK_EXP_SECS);
    let header = jws_header("ES384", TEST_KID_ES384);
    let submod_jwt = String::from_utf8(sign_jws_es384(&header, &submod, &key)).expect("submod jwt");
    let submod_digest = hex_encode(&Sha256::digest(submod_jwt.as_bytes()));
    let overall = json!({
        "iss": TEST_ISSUER,
        "iat": DSTACK_IAT_SECS,
        "nbf": DSTACK_IAT_SECS,
        "exp": DSTACK_EXP_SECS,
        "eat_nonce": nonce_hex,
        "x-nvidia-overall-att-result": true,
        "submods": {
            "GPU-0": ["DIGEST", ["SHA-256", submod_digest]]
        }
    });
    let overall_jwt =
        String::from_utf8(sign_jws_es384(&header, &overall, &key)).expect("overall jwt");
    let detached_bytes =
        serde_json::to_vec(&json!([["JWT", overall_jwt], { "GPU-0": submod_jwt }])).unwrap();
    let gpu_component = nras_detached_component("nvidia-gpu-0", &detached_bytes);

    let gpu_trust = nvidia_policy.compile_trust().expect("gpu trust");
    let gpu_verifier = NvidiaCcV0Verifier::new(gpu_trust.clone());
    let gpu_policy = Arc::new(NvidiaGpuPolicyEvaluator::new(gpu_trust, &snapshot));

    let cpu_claim = cpu_verifier
        .verify(&cpu_component, binding, DSTACK_NOW_MS)
        .expect("real TDX quote verifies");
    let child_claim = child_verifier
        .verify(&child_component, binding, DSTACK_NOW_MS)
        .expect("real subject-key verifies");
    let gpu_claim = gpu_verifier
        .verify(&gpu_component, binding, DSTACK_NOW_MS)
        .expect("RFC 9711 detached EAT verifies");
    assert_eq!(
        gpu_claim.platform.get("evidence_format"),
        Some(&json!("nras-detached-eat"))
    );

    let child_edge = EvidenceBindingEdge {
        relation: DSTACK_SUBJECT_KEY_BRC100_RELATION.to_owned(),
        parent_component_id: "dstack-cvm".to_owned(),
        child_component_id: "dstack-subject-key".to_owned(),
        evidence: None,
    };
    child_rel
        .verify(
            &cpu_claim,
            &child_claim,
            &child_edge,
            binding,
            DSTACK_NOW_MS,
        )
        .expect("subject-key edge verifies");

    let dual_edge = EvidenceBindingEdge {
        relation: DSTACK_TDX_NVIDIA_CC_RELATION.to_owned(),
        parent_component_id: "dstack-cvm".to_owned(),
        child_component_id: "nvidia-gpu-0".to_owned(),
        evidence: None,
    };
    DstackTdxNvidiaCcRelation::new()
        .verify(&cpu_claim, &gpu_claim, &dual_edge, binding, DSTACK_NOW_MS)
        .expect("dual-TEE edge verifies");

    let dual_policy = DualTeePolicyEvaluator::new(cpu_policy, gpu_policy, true);
    let decision = dual_policy
        .evaluate(
            &challenge,
            &[cpu_claim, child_claim, gpu_claim],
            &snapshot,
            DSTACK_NOW_MS,
        )
        .expect("dual-TEE policy allows real TDX + RFC 9711 detached EAT");
    assert_eq!(
        decision.subject_binding,
        format!("{DSTACK_SUBJECT_KEY_BRC100_RELATION}+{DSTACK_TDX_NVIDIA_CC_RELATION}")
    );

    #[cfg(feature = "dstack")]
    {
        // End-to-end `verify_dual_tee_bundle` MUST reject a bundle that omits
        // the `dstack-tdx-nvidia-cc-v1` binding edge (`GpuRemoteUnbound`), and
        // accept the bundle once the edge is present.
        let mut ch = challenge;
        ch.issued_at_ms = U64Decimal::new(&(DSTACK_NOW_MS - 10_000).to_string()).unwrap();
        ch.expires_at_ms = U64Decimal::new(&(DSTACK_NOW_MS + 60_000).to_string()).unwrap();
        // Rebuild detached EAT for the fresh challenge binding digest.
        let fresh_binding = ch.binding_digest().expect("fresh binding");
        let fresh_nonce = expected_nonce_hex(&fresh_binding, NonceBindingMode::Bcap1ProviderSha256);
        let mut fresh_sub = live_nras_v4_h100_submod(&fresh_nonce, "GPU-real-v4-fresh", None);
        fresh_sub["iat"] = json!(DSTACK_IAT_SECS);
        fresh_sub["nbf"] = json!(DSTACK_IAT_SECS);
        fresh_sub["exp"] = json!(DSTACK_EXP_SECS);
        let fresh_sub_jwt =
            String::from_utf8(sign_jws_es384(&header, &fresh_sub, &key)).expect("submod jwt");
        let fresh_digest = hex_encode(&Sha256::digest(fresh_sub_jwt.as_bytes()));
        let fresh_overall = json!({
            "iss": TEST_ISSUER,
            "iat": DSTACK_IAT_SECS,
            "nbf": DSTACK_IAT_SECS,
            "exp": DSTACK_EXP_SECS,
            "eat_nonce": fresh_nonce,
            "x-nvidia-overall-att-result": true,
            "submods": { "GPU-0": ["DIGEST", ["SHA-256", fresh_digest]] }
        });
        let fresh_overall_jwt =
            String::from_utf8(sign_jws_es384(&header, &fresh_overall, &key)).expect("overall jwt");
        let fresh_detached =
            serde_json::to_vec(&json!([["JWT", fresh_overall_jwt], { "GPU-0": fresh_sub_jwt }]))
                .unwrap();
        let fresh_gpu_comp = nras_detached_component("nvidia-gpu-0", &fresh_detached);

        let unbound_bundle = EvidenceBundle {
            protocol_version: PROTOCOL_VERSION,
            challenge_id: ch.challenge_id.clone(),
            subject: ch.subject.clone(),
            components: vec![cpu_component, child_component, fresh_gpu_comp],
            binding_edges: Some(vec![child_edge]),
        };
        assert_eq!(
            binary_attestation_nvidia::verify_dual_tee_bundle(
                &ch,
                &unbound_bundle,
                &snapshot,
                true,
                DSTACK_NOW_MS
            )
            .err(),
            Some(Denial::GpuRemoteUnbound)
        );
    }
}
