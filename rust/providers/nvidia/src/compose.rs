//! Dual-TEE composition requiring BOTH a verified `dstack-attest-v0` Intel TDX
//! CPU quote AND verified `nvidia-cc-v0` GPU CC evidence bound to the **exact
//! same** BCAP1 challenge transcript binding digest.
//!
//! This defeats mix-and-match and unattested GPU attach attacks where an
//! adversary pairs a valid CPU quote from one challenge with a GPU token from
//! another challenge, a stale host, or a non-CC/debug GPU.

use std::sync::Arc;

use binary_attestation_core::{
    BindingRelationVerifier, Challenge, Denial, EvidenceBindingEdge, EvidenceBundle,
    PolicyDecision, PolicyEvaluator, SignedSecuritySnapshot, VerifiedComponent, constant_time_eq,
};

use crate::NVIDIA_CC_V0_PROVIDER;

/// Expected provider ID for the Intel TDX parent (`binary-attestation-dstack`).
pub const DSTACK_ATTEST_V0_PROVIDER_ID: &str = "dstack-attest-v0";
/// Expected provider ID for the optional dstack subject-key child.
pub const DSTACK_SUBJECT_KEY_V0_PROVIDER_ID: &str = "dstack-subject-key-v0";
/// BCAP1 binding relation tying a `dstack-attest-v0` CPU TDX quote to an
/// `nvidia-cc-v0` GPU CC component over the same challenge transcript digest.
pub const DSTACK_TDX_NVIDIA_CC_RELATION: &str = "dstack-tdx-nvidia-cc-v1";

/// Validates that a dual-TEE [`EvidenceBundle`] contains exactly one
/// `dstack-attest-v0` CPU component, one `nvidia-cc-v0` GPU component, and
/// exactly one evidence-free [`DSTACK_TDX_NVIDIA_CC_RELATION`] binding edge
/// explicitly linking `cpu_component_id -> gpu_component_id`.
///
/// Because both components bind independently to the BCAP1 transcript digest,
/// omitting the binding edge would otherwise bypass [`DstackTdxNvidiaCcRelation`]
/// in `CoreVerifier::validate_composition`. Callers composing dual-TEE bundles
/// should enforce this before verification.
pub fn validate_dual_tee_binding_edges(bundle: &EvidenceBundle) -> Result<(), Denial> {
    let cpus = bundle
        .components
        .iter()
        .filter(|component| component.provider == DSTACK_ATTEST_V0_PROVIDER_ID)
        .collect::<Vec<_>>();
    let gpus = bundle
        .components
        .iter()
        .filter(|component| component.provider == NVIDIA_CC_V0_PROVIDER)
        .collect::<Vec<_>>();
    if cpus.is_empty() || gpus.is_empty() {
        return Err(Denial::ComponentMissing);
    }
    if cpus.len() != 1 || gpus.len() != 1 {
        return Err(Denial::PolicyMismatch);
    }
    let cpu_id = cpus[0].component_id.as_str();
    let gpu_id = gpus[0].component_id.as_str();
    if cpu_id == gpu_id {
        return Err(Denial::Malformed);
    }

    let dual_edges = bundle
        .binding_edges
        .as_deref()
        .unwrap_or(&[])
        .iter()
        .filter(|edge| edge.relation == DSTACK_TDX_NVIDIA_CC_RELATION)
        .collect::<Vec<_>>();
    if dual_edges.len() != 1 {
        return Err(Denial::GpuRemoteUnbound);
    }
    let edge = dual_edges[0];
    if edge.parent_component_id != cpu_id || edge.child_component_id != gpu_id {
        return Err(Denial::GpuRemoteUnbound);
    }
    if edge.evidence.is_some() {
        return Err(Denial::Malformed);
    }
    Ok(())
}

/// Verifies that an edge from `dstack-attest-v0` (parent) to `nvidia-cc-v0`
/// (child) binds BOTH components independently to `expected_binding` with
/// debug mode off and Confidential Computing mode enforced.
#[derive(Debug, Default, Clone, Copy)]
pub struct DstackTdxNvidiaCcRelation;

impl DstackTdxNvidiaCcRelation {
    pub fn new() -> Self {
        Self
    }
}

impl BindingRelationVerifier for DstackTdxNvidiaCcRelation {
    fn relation(&self) -> &'static str {
        DSTACK_TDX_NVIDIA_CC_RELATION
    }

    fn verify(
        &self,
        parent: &VerifiedComponent,
        child: &VerifiedComponent,
        edge: &EvidenceBindingEdge,
        expected_binding: [u8; 64],
        _now_ms: u64,
    ) -> Result<(), Denial> {
        if edge.relation != DSTACK_TDX_NVIDIA_CC_RELATION
            || edge.evidence.is_some()
            || edge.parent_component_id != parent.component_id
            || edge.child_component_id != child.component_id
        {
            return Err(Denial::Malformed);
        }
        if parent.provider != DSTACK_ATTEST_V0_PROVIDER_ID
            || parent
                .platform
                .get("profile")
                .and_then(serde_json::Value::as_str)
                != Some(DSTACK_ATTEST_V0_PROVIDER_ID)
            || child.provider != NVIDIA_CC_V0_PROVIDER
            || child
                .platform
                .get("profile")
                .and_then(serde_json::Value::as_str)
                != Some(NVIDIA_CC_V0_PROVIDER)
        {
            return Err(Denial::UnsupportedProvider);
        }
        let parent_binding = parent.binding_digest.bytes::<64>()?;
        let child_binding = child.binding_digest.bytes::<64>()?;
        if !constant_time_eq(&parent_binding, &expected_binding)
            || !constant_time_eq(&child_binding, &expected_binding)
            || !constant_time_eq(&parent_binding, &child_binding)
        {
            return Err(Denial::BindingMismatch);
        }
        if parent
            .platform
            .get("td_debug")
            .and_then(serde_json::Value::as_bool)
            != Some(false)
            || child
                .platform
                .get("debug_mode")
                .and_then(serde_json::Value::as_bool)
                != Some(false)
        {
            return Err(Denial::DebugMode);
        }
        if child
            .platform
            .get("cc_mode_enforced")
            .and_then(serde_json::Value::as_bool)
            != Some(true)
        {
            return Err(Denial::TcbDisallowed);
        }
        Ok(())
    }
}

/// Composite BCAP1 policy requiring BOTH a verified `dstack-attest-v0` CPU TDX
/// quote AND a verified `nvidia-cc-v0` GPU CC component (plus an optional
/// `dstack-subject-key-v0` child when `require_subject_key` is enabled).
pub struct DualTeePolicyEvaluator {
    cpu_policy: Arc<dyn PolicyEvaluator>,
    gpu_policy: Arc<dyn PolicyEvaluator>,
    require_subject_key: bool,
}

impl DualTeePolicyEvaluator {
    pub fn new(
        cpu_policy: Arc<dyn PolicyEvaluator>,
        gpu_policy: Arc<dyn PolicyEvaluator>,
        require_subject_key: bool,
    ) -> Self {
        Self {
            cpu_policy,
            gpu_policy,
            require_subject_key,
        }
    }
}

impl PolicyEvaluator for DualTeePolicyEvaluator {
    fn evaluate(
        &self,
        challenge: &Challenge,
        claims: &[VerifiedComponent],
        snapshot: &SignedSecuritySnapshot,
        now_ms: u64,
    ) -> Result<PolicyDecision, Denial> {
        let expected_binding = challenge.binding_digest()?;
        let cpus = claims
            .iter()
            .filter(|claim| claim.provider == DSTACK_ATTEST_V0_PROVIDER_ID)
            .collect::<Vec<_>>();
        let gpus = claims
            .iter()
            .filter(|claim| claim.provider == NVIDIA_CC_V0_PROVIDER)
            .collect::<Vec<_>>();
        let keys = claims
            .iter()
            .filter(|claim| claim.provider == DSTACK_SUBJECT_KEY_V0_PROVIDER_ID)
            .collect::<Vec<_>>();

        if cpus.is_empty() || gpus.is_empty() {
            return Err(Denial::ComponentMissing);
        }
        if self.require_subject_key && keys.is_empty() {
            return Err(Denial::ComponentMissing);
        }
        let expected_total = if self.require_subject_key { 3 } else { 2 };
        if cpus.len() != 1
            || gpus.len() != 1
            || keys.len() != usize::from(self.require_subject_key)
            || claims.len() != expected_total
        {
            return Err(Denial::PolicyMismatch);
        }

        let cpu = cpus[0];
        let gpu = gpus[0];

        // Fail closed if CPU and GPU do not independently bind to the exact same
        // BCAP1 challenge transcript digest.
        let cpu_binding = cpu.binding_digest.bytes::<64>()?;
        let gpu_binding = gpu.binding_digest.bytes::<64>()?;
        if !constant_time_eq(&cpu_binding, &expected_binding)
            || !constant_time_eq(&gpu_binding, &expected_binding)
            || !constant_time_eq(&cpu_binding, &gpu_binding)
        {
            return Err(Denial::BindingMismatch);
        }
        if cpu
            .platform
            .get("td_debug")
            .and_then(serde_json::Value::as_bool)
            != Some(false)
            || gpu
                .platform
                .get("debug_mode")
                .and_then(serde_json::Value::as_bool)
                != Some(false)
        {
            return Err(Denial::DebugMode);
        }
        if gpu
            .platform
            .get("cc_mode_enforced")
            .and_then(serde_json::Value::as_bool)
            != Some(true)
        {
            return Err(Denial::TcbDisallowed);
        }

        let cpu_slice = if self.require_subject_key {
            vec![cpu.clone(), keys[0].clone()]
        } else {
            vec![cpu.clone()]
        };
        let cpu_decision = self
            .cpu_policy
            .evaluate(challenge, &cpu_slice, snapshot, now_ms)?;
        let gpu_decision =
            self.gpu_policy
                .evaluate(challenge, std::slice::from_ref(gpu), snapshot, now_ms)?;

        let valid_until_ms = cpu_decision.valid_until_ms.min(gpu_decision.valid_until_ms);
        if valid_until_ms <= now_ms {
            return Err(Denial::EndorsementsStale);
        }

        Ok(PolicyDecision {
            subject_binding: format!(
                "{}+{DSTACK_TDX_NVIDIA_CC_RELATION}",
                cpu_decision.subject_binding
            ),
            valid_until_ms,
        })
    }
}

#[cfg(feature = "dstack")]
pub use dstack_compose::{DualTeeSnapshotPlugins, DualTeeWiring, verify_dual_tee_bundle};

#[cfg(feature = "dstack")]
mod dstack_compose {
    use std::sync::Arc;

    use binary_attestation_core::{
        Challenge, ChallengeStore, CoreVerifier, Denial, EvidenceBundle, InMemorySnapshotStore,
        ProviderRegistry, RelationRegistry, SignedSecuritySnapshot, VerificationInput,
        VerifiedClaims,
    };
    use binary_attestation_dstack::DstackSnapshotPlugins;

    use super::{
        DstackTdxNvidiaCcRelation, DualTeePolicyEvaluator, validate_dual_tee_binding_edges,
    };
    use crate::NvidiaSnapshotPlugins;

    /// Complete snapshot-bound dual-TEE plugin bundle built from a single
    /// [`SignedSecuritySnapshot`] committing BOTH `DstackPolicyArtifactV1` and
    /// `NvidiaGpuPolicyArtifactV1`.
    pub struct DualTeeSnapshotPlugins {
        pub dstack: DstackSnapshotPlugins,
        pub nvidia: NvidiaSnapshotPlugins,
        pub dual_relation: DstackTdxNvidiaCcRelation,
    }

    /// Registered provider registry, relation registry, and composite dual-TEE
    /// policy evaluator ready to pass to [`CoreVerifier`].
    pub struct DualTeeWiring {
        pub providers: Arc<ProviderRegistry>,
        pub relations: Arc<RelationRegistry>,
        pub policy: Arc<DualTeePolicyEvaluator>,
    }

    impl DualTeeSnapshotPlugins {
        pub fn from_snapshot(snapshot: &SignedSecuritySnapshot) -> Result<Self, Denial> {
            let dstack = DstackSnapshotPlugins::from_snapshot(snapshot)?;
            let nvidia = NvidiaSnapshotPlugins::from_snapshot(snapshot)?;
            Ok(Self {
                dstack,
                nvidia,
                dual_relation: DstackTdxNvidiaCcRelation::new(),
            })
        }

        /// Builds a [`DualTeePolicyEvaluator`] over the snapshot-bound CPU and GPU policies.
        pub fn policy_evaluator(self, require_subject_key: bool) -> Result<DualTeeWiring, Denial> {
            let providers = Arc::new(ProviderRegistry::new());
            let relations = Arc::new(RelationRegistry::new());
            let cpu_policy = Arc::new(self.dstack.policy);
            let gpu_policy = Arc::new(self.nvidia.policy);
            providers.register(Arc::new(self.dstack.parent))?;
            providers.register(Arc::new(self.dstack.child))?;
            providers.register(Arc::new(self.nvidia.verifier))?;
            relations.register(Arc::new(self.dstack.relation))?;
            relations.register(Arc::new(self.dual_relation))?;
            let policy = Arc::new(DualTeePolicyEvaluator::new(
                cpu_policy,
                gpu_policy,
                require_subject_key,
            ));
            Ok(DualTeeWiring {
                providers,
                relations,
                policy,
            })
        }
    }

    /// Convenience end-to-end dual-TEE verifier for a single challenge, bundle,
    /// and signed security snapshot using a fixed evaluation timestamp `now_ms`.
    pub fn verify_dual_tee_bundle(
        challenge: &Challenge,
        bundle: &EvidenceBundle,
        snapshot: &SignedSecuritySnapshot,
        require_subject_key: bool,
        now_ms: u64,
    ) -> Result<VerifiedClaims, Denial> {
        struct FixedClock(u64);
        impl binary_attestation_core::Clock for FixedClock {
            fn now_ms(&self) -> Result<u64, Denial> {
                Ok(self.0)
            }
        }

        bundle.validate()?;
        validate_dual_tee_binding_edges(bundle)?;

        let plugins = DualTeeSnapshotPlugins::from_snapshot(snapshot)?;
        let wiring = plugins.policy_evaluator(require_subject_key)?;
        let clock = Arc::new(FixedClock(now_ms));
        let challenges = Arc::new(ChallengeStore::default());
        challenges.issue(challenge.clone(), now_ms)?;
        let snapshots = Arc::new(InMemorySnapshotStore::with_clock(clock.clone()));
        snapshots.publish(snapshot.clone())?;
        let verifier = CoreVerifier::with_clock(
            challenges,
            snapshots,
            wiring.providers,
            wiring.relations,
            wiring.policy,
            clock,
        );
        verifier.verify(VerificationInput {
            authenticated_subject: &challenge.subject,
            bundle,
            transport_context_digest: &challenge.context_digest,
        })
    }
}
