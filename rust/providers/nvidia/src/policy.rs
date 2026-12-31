//! Versioned GPU policy artifact (`NvidiaGpuPolicyArtifactV1`), snapshot-bound
//! trust configuration, and BCAP1 [`PolicyEvaluator`] for `nvidia-cc-v0`.

use std::collections::{BTreeMap, BTreeSet};

use binary_attestation_core::{
    B64Url, Challenge, DEFAULT_MAX_CLOCK_SKEW_MS, Denial, MAX_BUNDLE_BYTES, PolicyDecision,
    PolicyEvaluator, ProviderPolicyArtifact, SignedSecuritySnapshot, U64Decimal, VerifiedComponent,
    constant_time_eq, jcs_bytes, validate_text,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    NVIDIA_CC_V0_PROVIDER,
    crypto::{ParsedJwk, PinnedJwkV1, validate_pinned_root_cert},
    hex,
    verifier::NvidiaCcV0Verifier,
};

pub const NVIDIA_POLICY_ARTIFACT_MEDIA_TYPE: &str =
    "application/vnd.binary.nvidia-gpu-policy+json;version=1";
pub const NVIDIA_POLICY_ARTIFACT_CANONICALIZATION: &str = "rfc8785-jcs";

/// How the GPU evidence nonce commits to the BCAP1 64-byte challenge transcript digest.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum NonceBindingMode {
    /// Domain-separated 32-byte digest `provider_binding_digest("nvidia-cc-v0", binding)`
    /// encoded as 64 lowercase hex characters (matches NVIDIA NRAS `eat_nonce` 32-byte format).
    #[default]
    Bcap1ProviderSha256,
    /// Full 64-byte BCAP1 transcript binding digest encoded as 128 lowercase hex characters.
    Bcap1TranscriptSha512,
}

impl NonceBindingMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Bcap1ProviderSha256 => "bcap1-provider-sha256",
            Self::Bcap1TranscriptSha512 => "bcap1-transcript-sha512",
        }
    }

    pub(crate) fn expected_nonce_hex(self, expected_binding: &[u8; 64]) -> Result<String, Denial> {
        match self {
            Self::Bcap1ProviderSha256 => {
                let derived = binary_attestation_core::provider_binding_digest(
                    NVIDIA_CC_V0_PROVIDER,
                    expected_binding,
                )?;
                Ok(hex::encode(&derived))
            }
            Self::Bcap1TranscriptSha512 => Ok(hex::encode(expected_binding)),
        }
    }
}

/// Optional multi-GPU NVLink / fabric topology requirements.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NvidiaTopologyRequirementV1 {
    /// When true, all GPUs in the evidence must report the same NVLink clique ID.
    pub require_clique_uniform: bool,
    /// Optional minimum NVSwitch count reported across the topology.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_nvswitch_count: Option<u32>,
    /// Optional allowlist of topology mode labels (e.g. `NVLINK`, `PPCIE`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_topology_modes: Vec<String>,
}

/// Complete, canonical provider policy artifact for `nvidia-cc-v0`.
///
/// Safety invariants (enforced fail-closed on validation and verifier construction):
/// - `require_cc_mode` must be `true`.
/// - `allow_debug_mode` must be `false`.
/// - `allowed_architectures`, `allowed_rim_digests`, and `allowed_evidence_statuses`
///   must be non-empty and free of duplicates.
/// - At least one trust root (`pinned_jwks` + `allowed_issuers`, or
///   `pinned_rim_root_certs_der`) must be configured.
/// - `max_collateral_age_ms` must be non-zero.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NvidiaGpuPolicyArtifactV1 {
    pub profile: String,
    /// Allowed GPU architectures (canonical uppercase, e.g. `["HOPPER", "BLACKWELL"]`).
    pub allowed_architectures: Vec<String>,
    /// Optional allowed GPU models (canonical uppercase, e.g. `["H100", "H200", "B200"]`).
    /// Empty means any model within `allowed_architectures`.
    #[serde(default)]
    pub allowed_gpu_models: Vec<String>,
    /// Optional allowed NVIDIA board part numbers. Empty means not separately pinned.
    #[serde(default)]
    pub allowed_board_parts: Vec<String>,
    /// Must be `true`; Confidential Computing mode is required.
    pub require_cc_mode: bool,
    /// Must be `false`; debug / devtools mode is forbidden.
    pub allow_debug_mode: bool,
    /// Must be `true` to require GPU secure boot (`secboot == true`).
    #[serde(default = "default_true")]
    pub require_secboot: bool,
    /// Must be `true` to require RIM measurement match (`measres == "success"`).
    #[serde(default = "default_true")]
    pub require_rim_matched: bool,
    /// Optional allowed VBIOS version strings.
    #[serde(default)]
    pub allowed_vbios_versions: Vec<String>,
    /// Optional allowed VBIOS measurement digests (lowercase hex SHA-256 or SHA-384).
    #[serde(default)]
    pub allowed_vbios_digests: Vec<String>,
    /// Optional allowed driver version strings.
    #[serde(default)]
    pub allowed_driver_versions: Vec<String>,
    /// Optional allowed driver measurement digests (lowercase hex SHA-256 or SHA-384).
    #[serde(default)]
    pub allowed_driver_digests: Vec<String>,
    /// Required, non-empty allowlist of RIM measurement digests (lowercase hex SHA-256 or SHA-384).
    pub allowed_rim_digests: Vec<String>,
    /// Allowed overall attestation result statuses (e.g. `["PASS"]`).
    pub allowed_evidence_statuses: Vec<String>,
    /// Minimum accepted collateral / EAT issue timestamp in Unix ms.
    pub min_collateral_issued_ms: U64Decimal,
    /// Maximum accepted age (`now_ms - iat_ms`) in ms.
    pub max_collateral_age_ms: U64Decimal,
    /// Nonce binding mode linking GPU evidence to the BCAP1 transcript digest.
    #[serde(default)]
    pub nonce_binding: NonceBindingMode,
    /// Minimum required GPU count (must be >= 1).
    pub min_gpu_count: u32,
    /// Optional maximum allowed GPU count (>= `min_gpu_count`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_gpu_count: Option<u32>,
    /// Optional exact required GPU count.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_gpu_count: Option<u32>,
    /// Optional multi-GPU NVLink / fabric topology requirement.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub require_nvlink_topology: Option<NvidiaTopologyRequirementV1>,
    /// Allowed NRAS JWT issuers (e.g. `["https://nras.attestation.nvidia.com"]`).
    #[serde(default)]
    pub allowed_issuers: Vec<String>,
    /// Pinned EC JWKs for NRAS EAT/JWT and pinned-key SPDM quote verification.
    #[serde(default)]
    pub pinned_jwks: Vec<PinnedJwkV1>,
    /// Pinned DER X.509 root certificates for local SPDM/RIM chain verification.
    #[serde(default)]
    pub pinned_rim_root_certs_der: Vec<B64Url>,
    /// When true, require OCSP status to be `"good"` on certificate-chain claims.
    #[serde(default = "default_true")]
    pub require_cert_chain_ocsp_valid: bool,
    /// Optional bounded clock skew tolerance in ms (capped at `DEFAULT_MAX_CLOCK_SKEW_MS`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_clock_skew_ms: Option<u64>,
    /// When true, permits live NRAS RFC 9711 detached EAT submod tokens that
    /// report full split driver/VBIOS RIM verification claims (`measres == "success"`
    /// and all `x-nvidia-gpu-{driver,vbios}-rim-*` and report verification booleans
    /// `true`) without emitting a raw `x-nvidia-gpu-rim-digest` claim. Requires
    /// pinned NRAS JWKs + `allowed_issuers` AND non-empty `allowed_driver_versions`
    /// + `allowed_vbios_versions` (even when `allowed_rim_digests` is also set).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub allow_nras_verified_rim_without_digest: bool,
}

fn default_true() -> bool {
    true
}

impl NvidiaGpuPolicyArtifactV1 {
    /// Wraps the RFC 8785 JCS canonical bytes as a BCAP1 snapshot provider artifact.
    pub fn to_provider_artifact(
        &self,
        artifact_id: impl Into<String>,
    ) -> Result<ProviderPolicyArtifact, Denial> {
        let content = jcs_bytes(self)?;
        Ok(ProviderPolicyArtifact {
            artifact_id: artifact_id.into(),
            provider: NVIDIA_CC_V0_PROVIDER.to_owned(),
            media_type: NVIDIA_POLICY_ARTIFACT_MEDIA_TYPE.to_owned(),
            canonicalization: NVIDIA_POLICY_ARTIFACT_CANONICALIZATION.to_owned(),
            digest: B64Url::from_bytes(&Sha256::digest(&content)),
            content: B64Url::from_bytes(&content),
        })
    }

    /// Compiles and validates this artifact into an immutable [`NvidiaGpuTrust`].
    pub fn compile_trust(&self) -> Result<NvidiaGpuTrust, Denial> {
        if self.profile != NVIDIA_CC_V0_PROVIDER {
            return Err(Denial::Malformed);
        }
        if !self.require_cc_mode
            || self.allow_debug_mode
            || !self.require_secboot
            || !self.require_rim_matched
        {
            return Err(Denial::VerifierUnavailable);
        }
        if self.max_collateral_age_ms.get() == 0 {
            return Err(Denial::VerifierUnavailable);
        }
        if self.min_gpu_count == 0 {
            return Err(Denial::VerifierUnavailable);
        }
        if let Some(max) = self.max_gpu_count
            && max < self.min_gpu_count
        {
            return Err(Denial::VerifierUnavailable);
        }
        if let Some(expected) = self.expected_gpu_count
            && (expected == 0
                || expected < self.min_gpu_count
                || self.max_gpu_count.is_some_and(|max| expected > max))
        {
            return Err(Denial::VerifierUnavailable);
        }
        let max_clock_skew_ms = self.max_clock_skew_ms.unwrap_or(0);
        if max_clock_skew_ms > DEFAULT_MAX_CLOCK_SKEW_MS {
            return Err(Denial::VerifierUnavailable);
        }

        let allowed_architectures = unique_uppercase(&self.allowed_architectures, false)?;
        let allowed_gpu_models = unique_uppercase(&self.allowed_gpu_models, true)?;
        let allowed_board_parts = unique_text(&self.allowed_board_parts, true)?;
        let allowed_vbios_versions = unique_text(&self.allowed_vbios_versions, true)?;
        let allowed_vbios_digests = unique_digest_hex(&self.allowed_vbios_digests, true)?;
        let allowed_driver_versions = unique_text(&self.allowed_driver_versions, true)?;
        let allowed_driver_digests = unique_digest_hex(&self.allowed_driver_digests, true)?;
        let allowed_rim_digests = unique_digest_hex(
            &self.allowed_rim_digests,
            self.allow_nras_verified_rim_without_digest,
        )?;
        let allowed_evidence_statuses = unique_uppercase(&self.allowed_evidence_statuses, false)?;
        if allowed_evidence_statuses.iter().any(|status| status != "PASS") {
            return Err(Denial::VerifierUnavailable);
        }
        let allowed_issuers = unique_text(&self.allowed_issuers, true)?;

        let mut pinned_jwks = BTreeMap::new();
        for jwk in &self.pinned_jwks {
            let parsed = jwk.parse()?;
            if pinned_jwks.insert(jwk.kid.clone(), parsed).is_some() {
                return Err(Denial::Malformed);
            }
        }
        if !pinned_jwks.is_empty() && allowed_issuers.is_empty() {
            return Err(Denial::VerifierUnavailable);
        }
        if self.allow_nras_verified_rim_without_digest {
            if pinned_jwks.is_empty() || allowed_issuers.is_empty() {
                return Err(Denial::VerifierUnavailable);
            }
            if allowed_driver_versions.is_empty() || allowed_vbios_versions.is_empty() {
                return Err(Denial::VerifierUnavailable);
            }
        }

        let mut pinned_rim_root_certs_der =
            Vec::with_capacity(self.pinned_rim_root_certs_der.len());
        for cert in &self.pinned_rim_root_certs_der {
            let der = cert
                .decode_with_limit(crate::crypto::MAX_CERT_DER_BYTES)
                .map_err(|_| Denial::VerifierUnavailable)?;
            validate_pinned_root_cert(&der)?;
            pinned_rim_root_certs_der.push(der);
        }

        if pinned_jwks.is_empty() && pinned_rim_root_certs_der.is_empty() {
            return Err(Denial::VerifierUnavailable);
        }

        let topology = match &self.require_nvlink_topology {
            Some(req) => Some(CompiledTopologyRequirement {
                require_clique_uniform: req.require_clique_uniform,
                min_nvswitch_count: req.min_nvswitch_count,
                allowed_topology_modes: unique_uppercase(&req.allowed_topology_modes, true)?,
            }),
            None => None,
        };

        Ok(NvidiaGpuTrust {
            allowed_architectures,
            allowed_gpu_models,
            allowed_board_parts,
            require_cc_mode: self.require_cc_mode,
            allow_debug_mode: self.allow_debug_mode,
            require_secboot: self.require_secboot,
            require_rim_matched: self.require_rim_matched,
            allowed_vbios_versions,
            allowed_vbios_digests,
            allowed_driver_versions,
            allowed_driver_digests,
            allowed_rim_digests,
            allowed_evidence_statuses,
            min_collateral_issued_ms: self.min_collateral_issued_ms.get(),
            max_collateral_age_ms: self.max_collateral_age_ms.get(),
            nonce_binding: self.nonce_binding,
            min_gpu_count: self.min_gpu_count,
            max_gpu_count: self.max_gpu_count,
            expected_gpu_count: self.expected_gpu_count,
            topology,
            allowed_issuers,
            pinned_jwks,
            pinned_rim_root_certs_der,
            require_cert_chain_ocsp_valid: self.require_cert_chain_ocsp_valid,
            max_clock_skew_ms,
            allow_nras_verified_rim_without_digest: self.allow_nras_verified_rim_without_digest,
        })
    }
}

#[derive(Debug, Clone)]
pub(crate) struct CompiledTopologyRequirement {
    pub(crate) require_clique_uniform: bool,
    pub(crate) min_nvswitch_count: Option<u32>,
    pub(crate) allowed_topology_modes: BTreeSet<String>,
}

/// Validated, immutable runtime trust state for [`NvidiaCcV0Verifier`].
#[derive(Debug, Clone)]
pub struct NvidiaGpuTrust {
    pub(crate) allowed_architectures: BTreeSet<String>,
    pub(crate) allowed_gpu_models: BTreeSet<String>,
    pub(crate) allowed_board_parts: BTreeSet<String>,
    pub(crate) require_cc_mode: bool,
    pub(crate) allow_debug_mode: bool,
    pub(crate) require_secboot: bool,
    pub(crate) require_rim_matched: bool,
    pub(crate) allowed_vbios_versions: BTreeSet<String>,
    pub(crate) allowed_vbios_digests: BTreeSet<String>,
    pub(crate) allowed_driver_versions: BTreeSet<String>,
    pub(crate) allowed_driver_digests: BTreeSet<String>,
    pub(crate) allowed_rim_digests: BTreeSet<String>,
    pub(crate) allowed_evidence_statuses: BTreeSet<String>,
    pub(crate) min_collateral_issued_ms: u64,
    pub(crate) max_collateral_age_ms: u64,
    pub(crate) nonce_binding: NonceBindingMode,
    pub(crate) min_gpu_count: u32,
    pub(crate) max_gpu_count: Option<u32>,
    pub(crate) expected_gpu_count: Option<u32>,
    pub(crate) topology: Option<CompiledTopologyRequirement>,
    pub(crate) allowed_issuers: BTreeSet<String>,
    pub(crate) pinned_jwks: BTreeMap<String, ParsedJwk>,
    pub(crate) pinned_rim_root_certs_der: Vec<Vec<u8>>,
    pub(crate) require_cert_chain_ocsp_valid: bool,
    pub(crate) max_clock_skew_ms: u64,
    pub(crate) allow_nras_verified_rim_without_digest: bool,
}

impl NvidiaGpuTrust {
    pub fn nonce_binding(&self) -> NonceBindingMode {
        self.nonce_binding
    }
}

#[derive(Debug, Clone)]
pub(crate) struct SnapshotBinding {
    security_epoch: U64Decimal,
    policy_id: String,
    policy_digest: B64Url,
    trust_digest: B64Url,
}

impl SnapshotBinding {
    pub(crate) fn new(snapshot: &SignedSecuritySnapshot) -> Self {
        Self {
            security_epoch: snapshot.body.security_epoch,
            policy_id: snapshot.body.policy_id.clone(),
            policy_digest: snapshot.body.policy_digest.clone(),
            trust_digest: snapshot.trust_digest.clone(),
        }
    }

    pub(crate) fn matches(&self, snapshot: &SignedSecuritySnapshot) -> bool {
        self.security_epoch == snapshot.body.security_epoch
            && self.policy_id == snapshot.body.policy_id
            && self.policy_digest == snapshot.body.policy_digest
            && self.trust_digest == snapshot.trust_digest
    }
}

/// Snapshot-bound BCAP1 [`PolicyEvaluator`] for standalone `nvidia-cc-v0` verification.
#[derive(Debug, Clone)]
pub struct NvidiaGpuPolicyEvaluator {
    trust: NvidiaGpuTrust,
    snapshot: SnapshotBinding,
}

impl NvidiaGpuPolicyEvaluator {
    pub fn new(trust: NvidiaGpuTrust, snapshot: &SignedSecuritySnapshot) -> Self {
        Self {
            trust,
            snapshot: SnapshotBinding::new(snapshot),
        }
    }
}

impl PolicyEvaluator for NvidiaGpuPolicyEvaluator {
    fn evaluate(
        &self,
        challenge: &Challenge,
        claims: &[VerifiedComponent],
        snapshot: &SignedSecuritySnapshot,
        now_ms: u64,
    ) -> Result<PolicyDecision, Denial> {
        if !self.snapshot.matches(snapshot) {
            return Err(Denial::SecurityEpochChanged);
        }
        let expected_binding = challenge.binding_digest()?;
        let gpus = claims
            .iter()
            .filter(|claim| claim.provider == NVIDIA_CC_V0_PROVIDER)
            .collect::<Vec<_>>();
        if gpus.is_empty() {
            return Err(Denial::ComponentMissing);
        }
        if gpus.len() != 1 || claims.len() != 1 {
            return Err(Denial::PolicyMismatch);
        }
        let gpu = gpus[0];
        let gpu_binding = gpu.binding_digest.bytes::<64>()?;
        if !constant_time_eq(&gpu_binding, &expected_binding) {
            return Err(Denial::BindingMismatch);
        }
        if gpu
            .platform
            .get("profile")
            .and_then(serde_json::Value::as_str)
            != Some(NVIDIA_CC_V0_PROVIDER)
        {
            return Err(Denial::UnsupportedProvider);
        }
        if gpu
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
        let gpu_count = gpu
            .measurements
            .get("gpu_count")
            .and_then(serde_json::Value::as_u64)
            .and_then(|value| u32::try_from(value).ok())
            .ok_or(Denial::Malformed)?;
        if gpu_count < self.trust.min_gpu_count {
            return Err(Denial::ComponentMissing);
        }
        if self.trust.max_gpu_count.is_some_and(|max| gpu_count > max)
            || self
                .trust
                .expected_gpu_count
                .is_some_and(|expected| gpu_count != expected)
        {
            return Err(Denial::PolicyMismatch);
        }
        let valid_until_ms = gpu.valid_until_ms.get();
        if valid_until_ms <= now_ms {
            return Err(Denial::EndorsementsStale);
        }
        Ok(PolicyDecision {
            subject_binding: NVIDIA_CC_V0_PROVIDER.to_owned(),
            valid_until_ms,
        })
    }
}

/// Snapshot-bound `nvidia-cc-v0` verifier and policy constructed together from
/// one canonical `NvidiaGpuPolicyArtifactV1` committed to `trustDigest`.
pub struct NvidiaSnapshotPlugins {
    pub verifier: NvidiaCcV0Verifier,
    pub policy: NvidiaGpuPolicyEvaluator,
}

impl NvidiaSnapshotPlugins {
    pub fn from_snapshot(snapshot: &SignedSecuritySnapshot) -> Result<Self, Denial> {
        snapshot.validate()?;
        let mut matching = snapshot.body.provider_artifacts.iter().filter(|artifact| {
            artifact.provider == NVIDIA_CC_V0_PROVIDER
                && artifact.media_type == NVIDIA_POLICY_ARTIFACT_MEDIA_TYPE
        });
        let wrapped = matching.next().ok_or(Denial::PolicyUnknown)?;
        if matching.next().is_some()
            || wrapped.canonicalization != NVIDIA_POLICY_ARTIFACT_CANONICALIZATION
        {
            return Err(Denial::Malformed);
        }
        let content = wrapped.content.decode_with_limit(MAX_BUNDLE_BYTES)?;
        let artifact: NvidiaGpuPolicyArtifactV1 =
            serde_json::from_slice(&content).map_err(|_| Denial::Malformed)?;
        if jcs_bytes(&artifact)? != content {
            return Err(Denial::Malformed);
        }
        let trust = artifact.compile_trust()?;
        let policy = NvidiaGpuPolicyEvaluator::new(trust.clone(), snapshot);
        let verifier = NvidiaCcV0Verifier::new(trust);
        Ok(Self { verifier, policy })
    }
}

fn unique_text(values: &[String], allow_empty: bool) -> Result<BTreeSet<String>, Denial> {
    if !allow_empty && values.is_empty() {
        return Err(Denial::VerifierUnavailable);
    }
    let mut set = BTreeSet::new();
    for value in values {
        validate_text(value).map_err(|_| Denial::VerifierUnavailable)?;
        if !set.insert(value.clone()) {
            return Err(Denial::Malformed);
        }
    }
    Ok(set)
}

fn unique_uppercase(values: &[String], allow_empty: bool) -> Result<BTreeSet<String>, Denial> {
    if !allow_empty && values.is_empty() {
        return Err(Denial::VerifierUnavailable);
    }
    let mut set = BTreeSet::new();
    for value in values {
        validate_text(value).map_err(|_| Denial::VerifierUnavailable)?;
        if value != &value.to_ascii_uppercase() {
            return Err(Denial::Malformed);
        }
        if !set.insert(value.clone()) {
            return Err(Denial::Malformed);
        }
    }
    Ok(set)
}

fn unique_digest_hex(values: &[String], allow_empty: bool) -> Result<BTreeSet<String>, Denial> {
    if !allow_empty && values.is_empty() {
        return Err(Denial::VerifierUnavailable);
    }
    let mut set = BTreeSet::new();
    for value in values {
        if !hex::is_valid_digest_hex(value) {
            return Err(Denial::Malformed);
        }
        if !set.insert(value.clone()) {
            return Err(Denial::Malformed);
        }
    }
    Ok(set)
}
