//! BCAP1 provider for NVIDIA Hopper/Blackwell Confidential Computing GPU TEE
//! attestation (`nvidia-cc-v0`).
//!
//! # Components and media types
//!
//! | Role | Provider / relation | Media type |
//! |---|---|---|
//! | GPU CC evidence (NRAS EAT/JWT) | [`NVIDIA_CC_V0_PROVIDER`] | [`NVIDIA_CC_V0_NRAS_EAT_MEDIA_TYPE`] |
//! | GPU CC evidence (RFC 9711 NRAS detached EAT) | [`NVIDIA_CC_V0_PROVIDER`] | [`NVIDIA_CC_V0_NRAS_DETACHED_EAT_MEDIA_TYPE`] |
//! | GPU CC evidence (local SPDM quote) | [`NVIDIA_CC_V0_PROVIDER`] | [`NVIDIA_CC_V0_SPDM_QUOTE_MEDIA_TYPE`] |
//! | Dual-TEE binding edge | [`DSTACK_TDX_NVIDIA_CC_RELATION`] | none (edge evidence must be absent) |
//! | Snapshot policy artifact | [`NVIDIA_CC_V0_PROVIDER`] | [`NVIDIA_POLICY_ARTIFACT_MEDIA_TYPE`] |
//!
//! See `rust/providers/nvidia/README.md` for the threat model, trust
//! boundaries, nonce-binding derivation, and dual-TEE composition notes.

#![forbid(unsafe_code)]

mod compose;
mod crypto;
mod evidence;
mod hex;
mod policy;
mod verifier;

pub use compose::{
    DSTACK_ATTEST_V0_PROVIDER_ID, DSTACK_SUBJECT_KEY_V0_PROVIDER_ID, DSTACK_TDX_NVIDIA_CC_RELATION,
    DstackTdxNvidiaCcRelation, DualTeePolicyEvaluator, validate_dual_tee_binding_edges,
};
#[cfg(feature = "dstack")]
pub use compose::{DualTeeSnapshotPlugins, DualTeeWiring, verify_dual_tee_bundle};
pub use crypto::{JwsAlgorithm, PinnedJwkV1};
pub use evidence::{
    LocalSpdmCcQuoteEnvelopeV1, LocalSpdmCcReportV1, LocalSpdmGpuMeasurementV1, LocalSpdmSignerV1,
    SPDM_CC_QUOTE_FORMAT_V1,
};
pub use policy::{
    NVIDIA_POLICY_ARTIFACT_CANONICALIZATION, NVIDIA_POLICY_ARTIFACT_MEDIA_TYPE, NonceBindingMode,
    NvidiaGpuPolicyArtifactV1, NvidiaGpuPolicyEvaluator, NvidiaGpuTrust, NvidiaSnapshotPlugins,
    NvidiaTopologyRequirementV1,
};
pub use verifier::{
    NVIDIA_CC_V0_NRAS_DETACHED_EAT_MEDIA_TYPE, NVIDIA_CC_V0_NRAS_EAT_MEDIA_TYPE,
    NVIDIA_CC_V0_PROVIDER, NVIDIA_CC_V0_SPDM_QUOTE_MEDIA_TYPE, NvidiaCcV0Verifier,
};
