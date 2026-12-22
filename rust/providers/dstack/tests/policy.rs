//! `DstackBrc100IdentityPolicy`: one dstack parent, one subject-key child,
//! the challenge subject is the child's key, plus measurement allowlists.

mod common;

use binary_attestation_core::{
    BindingRelationVerifier, Denial, EvidenceVerifier, PolicyEvaluator, SignedSecuritySnapshot,
    VerifiedComponent,
};
use binary_attestation_dstack::{
    BootMeasurements, DSTACK_SUBJECT_KEY_BRC100_RELATION, DstackBrc100IdentityPolicy,
    DstackPolicyArtifactV1, DstackSnapshotPlugins, scale::LegacyAttestationV0,
};
use common::*;
use serde_json::json;

fn verified_claims(probe: &Probe) -> Vec<VerifiedComponent> {
    let parent = attest_verifier()
        .verify(&parent_component(probe), probe.binding, probe.now_ms())
        .expect("parent");
    let child = subject_key_verifier()
        .verify(&child_component(probe), probe.binding, probe.now_ms())
        .expect("child");
    relation()
        .verify(&parent, &child, &edge(), probe.binding, probe.now_ms())
        .expect("relation");
    vec![parent, child]
}

/// Evaluates and flattens the decision so denials compare structurally.
fn evaluate(
    policy: &DstackBrc100IdentityPolicy,
    probe: &Probe,
    claims: &[VerifiedComponent],
) -> Result<(String, u64), Denial> {
    policy
        .evaluate(
            &probe.challenge,
            claims,
            &snapshot(&probe.challenge),
            probe.now_ms(),
        )
        .map(|decision| (decision.subject_binding, decision.valid_until_ms))
}

fn evaluate_at(
    policy: &DstackBrc100IdentityPolicy,
    probe: &Probe,
    claims: &[VerifiedComponent],
    snapshot: &SignedSecuritySnapshot,
) -> Result<(String, u64), Denial> {
    policy
        .evaluate(&probe.challenge, claims, snapshot, probe.now_ms())
        .map(|decision| (decision.subject_binding, decision.valid_until_ms))
}

fn configured_policy(
    probe: &Probe,
    artifact: DstackPolicyArtifactV1,
) -> (DstackBrc100IdentityPolicy, SignedSecuritySnapshot) {
    let snapshot = snapshot_with_artifact(&probe.challenge, artifact);
    let policy = DstackSnapshotPlugins::from_snapshot(&snapshot)
        .expect("snapshot plugins")
        .policy;
    (policy, snapshot)
}

#[test]
fn brc100_probe_is_allowed_with_the_subject_key_relation_as_subject_binding() {
    let probe = probe_brc100();
    let claims = verified_claims(&probe);
    let (subject_binding, valid_until_ms) = evaluate(&policy(), &probe, &claims).expect("allowed");
    assert_eq!(subject_binding, DSTACK_SUBJECT_KEY_BRC100_RELATION);
    assert_eq!(valid_until_ms, COLLATERAL_EARLIEST_EXPIRY_MS);
    let decision = policy()
        .evaluate(
            &probe.challenge,
            &claims,
            &snapshot(&probe.challenge),
            probe.now_ms(),
        )
        .expect("allowed");
    let verified = decision
        .claims(
            &probe.challenge,
            claims,
            probe.now_ms(),
            COLLATERAL_EARLIEST_EXPIRY_MS,
        )
        .expect("claims");
    assert_eq!(verified.subject.value, probe.identity.public_key);
}

#[test]
fn did_probe_subject_is_refused_even_though_evidence_and_relation_verify() {
    // The first live capture's challenge subject is `{type:"did"}`; the policy
    // requires the attested BRC-100 key as subject, so it must refuse without
    // any change to the (verified) evidence.
    let probe = probe_did();
    let claims = verified_claims(&probe);
    assert_eq!(probe.challenge.subject.kind, "did");
    assert_eq!(
        evaluate(&policy(), &probe, &claims),
        Err(Denial::SubjectMismatch)
    );
}

#[test]
fn subject_value_must_equal_the_attested_public_key() {
    let mut probe = probe_brc100();
    let claims = verified_claims(&probe);
    probe.challenge.subject.value = KMS_K256_ROOT.into();
    assert_eq!(
        evaluate(&policy(), &probe, &claims),
        Err(Denial::SubjectMismatch)
    );
}

#[test]
fn exactly_one_parent_and_one_child_are_required() {
    let probe = probe_brc100();
    let claims = verified_claims(&probe);
    assert_eq!(
        evaluate(&policy(), &probe, &claims[..1]),
        Err(Denial::ComponentMissing)
    );
    assert_eq!(
        evaluate(&policy(), &probe, &claims[1..]),
        Err(Denial::ComponentMissing)
    );
    assert_eq!(
        evaluate(&policy(), &probe, &[]),
        Err(Denial::ComponentMissing)
    );
    let mut three = claims.clone();
    let mut extra = claims[1].clone();
    extra.component_id = "second-key".into();
    three.push(extra);
    assert_eq!(
        evaluate(&policy(), &probe, &three),
        Err(Denial::PolicyMismatch)
    );
}

#[test]
fn mock_or_foreign_provider_claims_are_unsupported_provider() {
    let probe = probe_brc100();
    let mut claims = verified_claims(&probe);
    claims[0].provider = "mock-dstack-attest-v0".into();
    assert_eq!(
        evaluate(&policy(), &probe, &claims),
        Err(Denial::UnsupportedProvider)
    );
    let mut claims = verified_claims(&probe);
    claims[0]
        .platform
        .insert("profile".into(), json!("dstack-v1"));
    assert_eq!(
        evaluate(&policy(), &probe, &claims),
        Err(Denial::UnsupportedProvider)
    );
}

#[test]
fn os_image_compose_and_app_id_allowlists_are_enforced() {
    let probe = probe_brc100();
    let claims = verified_claims(&probe);
    let mut artifact = policy_artifact();
    artifact.allowed_os_image_hashes = vec![DEV_OS_IMAGE_HASH.into()];
    let (dev_only, dev_snapshot) = configured_policy(&probe, artifact);
    assert_eq!(
        evaluate_at(&dev_only, &probe, &claims, &dev_snapshot),
        Err(Denial::MeasurementMismatch)
    );
    let mut artifact = policy_artifact();
    artifact.allowed_compose_hashes = vec!["00".repeat(32)];
    let (policy, policy_snapshot) = configured_policy(&probe, artifact);
    assert_eq!(
        evaluate_at(&policy, &probe, &claims, &policy_snapshot),
        Err(Denial::MeasurementMismatch)
    );
    let mut artifact = policy_artifact();
    artifact.allowed_app_ids = vec!["00".repeat(20)];
    let (policy, policy_snapshot) = configured_policy(&probe, artifact);
    assert_eq!(
        evaluate_at(&policy, &probe, &claims, &policy_snapshot),
        Err(Denial::MeasurementMismatch)
    );
    evaluate(&common::policy(), &probe, &claims).expect("matching allowlists");
}

#[test]
fn boot_measurement_pins_are_enforced() {
    let probe = probe_brc100();
    let claims = verified_claims(&probe);
    let live = BootMeasurements {
        mrtd: claims[0].measurements["mrtd"].as_str().unwrap().into(),
        rtmr0: claims[0].measurements["rtmr0"].as_str().unwrap().into(),
        rtmr1: claims[0].measurements["rtmr1"].as_str().unwrap().into(),
        rtmr2: claims[0].measurements["rtmr2"].as_str().unwrap().into(),
        xfam: None,
        td_attributes: None,
    };
    let mut artifact = policy_artifact();
    artifact.allowed_boot_measurements = vec![live.clone()];
    let (policy, policy_snapshot) = configured_policy(&probe, artifact);
    evaluate_at(&policy, &probe, &claims, &policy_snapshot).expect("live boot measurements");
    let mut other = live;
    other.rtmr1 = "00".repeat(48);
    let mut artifact = policy_artifact();
    artifact.allowed_boot_measurements = vec![other];
    let (policy, policy_snapshot) = configured_policy(&probe, artifact);
    assert_eq!(
        evaluate_at(&policy, &probe, &claims, &policy_snapshot),
        Err(Denial::MeasurementMismatch)
    );
}

/// The live tuple including the two TD-level fields the quote authenticates.
fn live_boot_measurements(claims: &[VerifiedComponent]) -> BootMeasurements {
    let text = |key: &str| claims[0].measurements[key].as_str().unwrap().to_owned();
    BootMeasurements {
        mrtd: text("mrtd"),
        rtmr0: text("rtmr0"),
        rtmr1: text("rtmr1"),
        rtmr2: text("rtmr2"),
        xfam: Some(text("xfam")),
        td_attributes: Some(text("td_attributes")),
    }
}

#[test]
fn xfam_and_td_attributes_pins_are_compared_exactly() {
    let probe = probe_brc100();
    let claims = verified_claims(&probe);
    let live = live_boot_measurements(&claims);
    let mut artifact = policy_artifact();
    artifact.allowed_boot_measurements = vec![live.clone()];
    let (policy, policy_snapshot) = configured_policy(&probe, artifact);
    evaluate_at(&policy, &probe, &claims, &policy_snapshot).expect("live TD attributes and XFAM");

    let mut other_xfam = live.clone();
    other_xfam.xfam = Some("00".repeat(8));
    let mut artifact = policy_artifact();
    artifact.allowed_boot_measurements = vec![other_xfam];
    let (policy, policy_snapshot) = configured_policy(&probe, artifact);
    assert_eq!(
        evaluate_at(&policy, &probe, &claims, &policy_snapshot),
        Err(Denial::MeasurementMismatch)
    );

    let mut other_attributes = live.clone();
    // Flip one bit outside DEBUG/SEPT_VE: a PKS/KL/PERFMON-class difference.
    let mut attributes = hex_decode(live.td_attributes.as_deref().unwrap());
    attributes[3] ^= 0x40;
    other_attributes.td_attributes = Some(hex_encode(&attributes));
    let mut artifact = policy_artifact();
    artifact.allowed_boot_measurements = vec![other_attributes];
    let (policy, policy_snapshot) = configured_policy(&probe, artifact);
    assert_eq!(
        evaluate_at(&policy, &probe, &claims, &policy_snapshot),
        Err(Denial::MeasurementMismatch)
    );
}

#[test]
fn boot_tuple_without_td_fields_still_parses_and_pins_the_registers_only() {
    // An older policy JSON (four registers, no `xfam`/`tdAttributes`) must keep
    // working for consumers that pin their own copy of this crate.
    let probe = probe_brc100();
    let claims = verified_claims(&probe);
    let registers_only: BootMeasurements = serde_json::from_value(json!({
        "mrtd": claims[0].measurements["mrtd"],
        "rtmr0": claims[0].measurements["rtmr0"],
        "rtmr1": claims[0].measurements["rtmr1"],
        "rtmr2": claims[0].measurements["rtmr2"],
    }))
    .expect("four-register tuple parses");
    assert!(registers_only.xfam.is_none() && registers_only.td_attributes.is_none());
    let serialized = serde_json::to_value(&registers_only).expect("serialize");
    assert!(serialized.get("xfam").is_none() && serialized.get("tdAttributes").is_none());
    let mut artifact = policy_artifact();
    artifact.allowed_boot_measurements = vec![registers_only];
    let (policy, policy_snapshot) = configured_policy(&probe, artifact);
    evaluate_at(&policy, &probe, &claims, &policy_snapshot).expect("registers-only tuple");

    // Malformed TD fields are refused at plugin construction, like the registers.
    let mut bad = live_boot_measurements(&claims);
    bad.xfam = Some("zz".repeat(8));
    let mut artifact = policy_artifact();
    artifact.allowed_boot_measurements = vec![bad];
    let snapshot = snapshot_with_artifact(&probe.challenge, artifact);
    assert!(matches!(
        DstackSnapshotPlugins::from_snapshot(&snapshot),
        Err(Denial::Malformed)
    ));
}

#[test]
fn vm_config_digest_pin_refuses_an_unmeasured_config_tamper() {
    let probe = probe_brc100();
    let claims = verified_claims(&probe);
    let digest = claims[0].measurements["vm_config_sha256"]
        .as_str()
        .unwrap()
        .to_owned();
    let mut artifact = policy_artifact();
    artifact.allowed_vm_config_digests = vec![digest];
    let (policy, policy_snapshot) = configured_policy(&probe, artifact);
    evaluate_at(&policy, &probe, &claims, &policy_snapshot).expect("live config");

    let mut envelope = LegacyAttestationV0::decode(&probe.envelope).expect("decode");
    envelope.config = envelope
        .config
        .replacen("\"cpu_count\":1", "\"cpu_count\":2", 1);
    let tampered_parent = attest_verifier()
        .verify(
            &parent_component_from(&envelope.encode()),
            probe.binding,
            probe.now_ms(),
        )
        .expect("config is not quote-measured on 0.5.x");
    let claims = vec![tampered_parent, claims[1].clone()];
    assert_eq!(
        evaluate_at(&policy, &probe, &claims, &policy_snapshot),
        Err(Denial::MeasurementMismatch)
    );
}

#[test]
fn snapshot_plugin_construction_refuses_incomplete_or_duplicate_policy() {
    let probe = probe_brc100();
    let mut artifact = policy_artifact();
    artifact.allowed_os_image_hashes.clear();
    let snapshot = snapshot_with_artifact(&probe.challenge, artifact);
    assert!(matches!(
        DstackSnapshotPlugins::from_snapshot(&snapshot),
        Err(Denial::VerifierUnavailable)
    ));

    let mut artifact = policy_artifact();
    artifact.allowed_compose_hashes.push(COMPOSE_HASH.into());
    let snapshot = snapshot_with_artifact(&probe.challenge, artifact);
    assert!(matches!(
        DstackSnapshotPlugins::from_snapshot(&snapshot),
        Err(Denial::Malformed)
    ));
}

#[test]
fn policy_refuses_a_different_valid_snapshot_than_the_one_that_built_it() {
    let probe = probe_brc100();
    let claims = verified_claims(&probe);
    let policy = policy();
    let mut artifact = policy_artifact();
    artifact.allowed_os_image_hashes = vec![DEV_OS_IMAGE_HASH.into()];
    let other = snapshot_with_artifact(&probe.challenge, artifact);
    assert_eq!(
        evaluate_at(&policy, &probe, &claims, &other),
        Err(Denial::SecurityEpochChanged)
    );
}

#[test]
fn min_root_crl_issued_ms_is_optional_and_wired_from_snapshot() {
    let probe = probe_brc100();
    let artifact = policy_artifact();
    assert_eq!(artifact.min_root_crl_issued_ms, None);
    let mut value = serde_json::to_value(&artifact).expect("serialize");
    assert!(
        value.get("minRootCrlIssuedMs").is_none(),
        "None must be omitted to keep existing snapshot digests stable"
    );
    // Older JSON without minRootCrlIssuedMs still deserializes cleanly.
    let parsed: DstackPolicyArtifactV1 = serde_json::from_value(value.clone()).expect("parse");
    assert_eq!(parsed.min_root_crl_issued_ms, None);

    // Unknown fields remain rejected.
    value["unexpectedField"] = json!(true);
    assert!(serde_json::from_value::<DstackPolicyArtifactV1>(value).is_err());

    let mut artifact = policy_artifact();
    artifact.min_root_crl_issued_ms = Some(
        binary_attestation_core::U64Decimal::new(&(ROOT_CRL_ISSUED_MS + 1).to_string())
            .expect("decimal"),
    );
    let json_val = serde_json::to_value(&artifact).expect("serialize");
    assert_eq!(
        json_val["minRootCrlIssuedMs"],
        json!((ROOT_CRL_ISSUED_MS + 1).to_string())
    );
    let snapshot = snapshot_with_artifact(&probe.challenge, artifact);
    let plugins = DstackSnapshotPlugins::from_snapshot(&snapshot).expect("plugins");
    assert_eq!(
        plugins.parent.trust().min_root_crl_issued_ms,
        Some(ROOT_CRL_ISSUED_MS + 1)
    );
}

#[test]
fn production_pin_validation_requires_app_ids_and_td_fields() {
    let probe = probe_brc100();
    let claims = verified_claims(&probe);
    let live = live_boot_measurements(&claims);

    let mut artifact = policy_artifact();
    artifact.allowed_boot_measurements = vec![live.clone()];
    artifact
        .validate_production_pins()
        .expect("strict pins pass");
    let snapshot = snapshot_with_artifact(&probe.challenge, artifact.clone());
    DstackSnapshotPlugins::from_production_snapshot(&snapshot).expect("prod snapshot passes");

    // Empty allowed_app_ids is refused.
    let mut no_apps = artifact.clone();
    no_apps.allowed_app_ids.clear();
    assert_eq!(
        no_apps.validate_production_pins(),
        Err(Denial::VerifierUnavailable)
    );
    let snapshot = snapshot_with_artifact(&probe.challenge, no_apps);
    assert!(matches!(
        DstackSnapshotPlugins::from_production_snapshot(&snapshot),
        Err(Denial::VerifierUnavailable)
    ));

    // Missing xfam is refused.
    let mut no_xfam = artifact.clone();
    no_xfam.allowed_boot_measurements[0].xfam = None;
    assert_eq!(
        no_xfam.validate_production_pins(),
        Err(Denial::VerifierUnavailable)
    );
    let snapshot = snapshot_with_artifact(&probe.challenge, no_xfam);
    assert!(matches!(
        DstackSnapshotPlugins::from_production_snapshot(&snapshot),
        Err(Denial::VerifierUnavailable)
    ));

    // Missing td_attributes is refused.
    let mut no_attrs = artifact.clone();
    no_attrs.allowed_boot_measurements[0].td_attributes = None;
    assert_eq!(
        no_attrs.validate_production_pins(),
        Err(Denial::VerifierUnavailable)
    );
    let snapshot = snapshot_with_artifact(&probe.challenge, no_attrs);
    assert!(matches!(
        DstackSnapshotPlugins::from_production_snapshot(&snapshot),
        Err(Denial::VerifierUnavailable)
    ));

    // Empty allowed_boot_measurements is refused.
    let mut no_boot = artifact;
    no_boot.allowed_boot_measurements.clear();
    assert_eq!(
        no_boot.validate_production_pins(),
        Err(Denial::VerifierUnavailable)
    );
}
