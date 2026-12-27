//! The `nvidia-cc-v0` BCAP1 [`EvidenceVerifier`].

use binary_attestation_core::{
    Denial, EvidenceComponent, EvidenceVerifier, MAX_COMPONENT_EVIDENCE, VerifiedComponent,
};
use sha2::{Digest, Sha256};

use crate::{
    crypto::verify_jws_compact,
    evidence::{
        parse_nras_eat_payload, verify_and_parse_nras_detached_eat, verify_and_parse_spdm_quote,
        verify_normalized_report,
    },
    policy::NvidiaGpuTrust,
};

pub const NVIDIA_CC_V0_PROVIDER: &str = "nvidia-cc-v0";
/// Compact JWS/JWT NRAS Entity Attestation Token (`ES384` or `ES256`).
pub const NVIDIA_CC_V0_NRAS_EAT_MEDIA_TYPE: &str = "application/vnd.nvidia.nras.eat+jwt;version=1";
/// RFC 9711 NVIDIA NRAS v3/v4 detached EAT JSON bundle (`[["JWT", overall], {"GPU-0": gpu0, ...}]`).
pub const NVIDIA_CC_V0_NRAS_DETACHED_EAT_MEDIA_TYPE: &str =
    "application/vnd.nvidia.nras.detached-eat+json;version=1";
/// Signed local SPDM/GPU-quote JSON envelope anchored to pinned RIM roots or JWKs.
pub const NVIDIA_CC_V0_SPDM_QUOTE_MEDIA_TYPE: &str =
    "application/vnd.nvidia.spdm-cc-quote+json;version=1";

/// Verifies NVIDIA Confidential Computing GPU evidence (`nvidia-cc-v0`)
/// against pinned trust and the BCAP1 challenge transcript binding digest.
#[derive(Debug, Clone)]
pub struct NvidiaCcV0Verifier {
    trust: NvidiaGpuTrust,
}

impl NvidiaCcV0Verifier {
    pub fn new(trust: NvidiaGpuTrust) -> Self {
        Self { trust }
    }

    pub fn trust(&self) -> &NvidiaGpuTrust {
        &self.trust
    }

    fn verify_inner(
        &self,
        component: &EvidenceComponent,
        expected_binding: [u8; 64],
        now_ms: u64,
    ) -> Result<VerifiedComponent, Denial> {
        if component.provider != NVIDIA_CC_V0_PROVIDER {
            return Err(Denial::Malformed);
        }
        let evidence = component
            .evidence
            .decode_with_limit(MAX_COMPONENT_EVIDENCE)?;
        let evidence_digest: [u8; 32] = Sha256::digest(&evidence).into();

        let report = match component.media_type.as_str() {
            NVIDIA_CC_V0_NRAS_EAT_MEDIA_TYPE => {
                let (_header, payload) = verify_jws_compact(&evidence, &self.trust.pinned_jwks)?;
                parse_nras_eat_payload(&payload, self.trust.require_cert_chain_ocsp_valid)?
            }
            NVIDIA_CC_V0_NRAS_DETACHED_EAT_MEDIA_TYPE => {
                verify_and_parse_nras_detached_eat(&evidence, &self.trust, now_ms)?
            }
            NVIDIA_CC_V0_SPDM_QUOTE_MEDIA_TYPE => {
                verify_and_parse_spdm_quote(&evidence, &self.trust, now_ms)?
            }
            _ => return Err(Denial::Malformed),
        };

        verify_normalized_report(
            &component.component_id,
            evidence_digest,
            expected_binding,
            now_ms,
            &self.trust,
            report,
        )
    }
}

impl EvidenceVerifier for NvidiaCcV0Verifier {
    fn provider(&self) -> &'static str {
        NVIDIA_CC_V0_PROVIDER
    }

    fn verify(
        &self,
        component: &EvidenceComponent,
        expected_binding: [u8; 64],
        now_ms: u64,
    ) -> Result<VerifiedComponent, Denial> {
        self.verify_inner(component, expected_binding, now_ms)
    }
}
