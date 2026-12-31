//! Parsing and shared policy verification for:
//!
//! 1. **NRAS EAT/JWT claims** (`application/vnd.nvidia.nras.eat+jwt;version=1`)
//! 2. **RFC 9711 NRAS detached EAT bundles** (`application/vnd.nvidia.nras.detached-eat+json;version=1`)
//! 3. **Local SPDM/GPU-quote envelopes** (`application/vnd.nvidia.spdm-cc-quote+json;version=1`)
//!
//! All formats normalize into [`NormalizedGpuReport`] and flow through the
//! exact same fail-closed validation rules against [`NvidiaGpuTrust`].

use std::collections::{BTreeMap, BTreeSet};

use binary_attestation_core::{
    B64Url, Denial, U64Decimal, VerifiedComponent, constant_time_eq, jcs_bytes, validate_text,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha384};

use crate::{
    NVIDIA_CC_V0_PROVIDER,
    crypto::{
        JwsAlgorithm, MAX_CERT_CHAIN_LEN, reject_duplicate_json_keys, verify_jws_compact,
        verify_x509_chain_and_signature,
    },
    hex,
    policy::NvidiaGpuTrust,
};

pub const MAX_SPDM_GPUS: usize = 64;
const MAX_CLOCK_SECONDS: u64 = u64::MAX / 1_000;

/// Normalized representation of a single attested NVIDIA GPU device.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct NormalizedGpuDevice {
    pub(crate) device_id: String,
    pub(crate) uuid: Option<String>,
    pub(crate) architecture: String,
    pub(crate) model: String,
    pub(crate) board_part: Option<String>,
    pub(crate) cc_mode: String,
    pub(crate) debug_status: String,
    pub(crate) secboot: bool,
    pub(crate) rim_matched: bool,
    pub(crate) rim_signature_verified: bool,
    pub(crate) vbios_version: Option<String>,
    pub(crate) vbios_digest: Option<String>,
    pub(crate) driver_version: Option<String>,
    pub(crate) driver_digest: Option<String>,
    pub(crate) rim_digest: String,
    #[serde(skip_serializing)]
    pub(crate) rim_digest_from_claim: bool,
    pub(crate) ocsp_status: String,
    pub(crate) nvlink_clique_id: Option<String>,
    pub(crate) topology_mode: Option<String>,
    pub(crate) nvswitch_count: Option<u32>,
    pub(crate) advisories: Vec<String>,
}

/// Normalized representation of an authenticated multi-GPU attestation report.
#[derive(Debug, Clone)]
pub(crate) struct NormalizedGpuReport {
    pub(crate) evidence_format: &'static str,
    pub(crate) issuer: String,
    pub(crate) nonce_hex: String,
    pub(crate) issued_at_ms: u64,
    pub(crate) not_before_ms: Option<u64>,
    pub(crate) expires_at_ms: u64,
    pub(crate) overall_result: String,
    pub(crate) ocsp_status: String,
    pub(crate) gpus: Vec<NormalizedGpuDevice>,
}

// ---------------------------------------------------------------------------
// NRAS EAT/JWT & RFC 9711 detached EAT claims
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct NrasCertChainClaim {
    #[serde(rename = "x-nvidia-cert-status", alias = "status")]
    status: Option<String>,
    #[serde(rename = "x-nvidia-cert-ocsp-status", alias = "ocsp-status")]
    ocsp_status: Option<String>,
    #[serde(rename = "x-nvidia-cert-ocsp-response-valid")]
    ocsp_response_valid: Option<bool>,
    #[serde(rename = "x-nvidia-cert-ocsp-nonce-matches")]
    ocsp_nonce_matches: Option<bool>,
    #[serde(rename = "x-nvidia-cert-revocation-reason")]
    revocation_reason: Option<String>,
}

#[derive(Debug, Deserialize)]
struct NrasGpuSubmod {
    #[serde(rename = "x-nvidia-gpu-arch-check")]
    arch_check: Option<bool>,
    #[serde(rename = "x-nvidia-gpu-architecture", alias = "arch")]
    architecture: Option<String>,
    #[serde(rename = "hwmodel", alias = "x-nvidia-gpu-model")]
    model: Option<String>,
    #[serde(rename = "x-nvidia-gpu-board-part", alias = "board_part")]
    board_part: Option<String>,
    #[serde(rename = "ueid", alias = "x-nvidia-gpu-uuid")]
    uuid: Option<String>,
    #[serde(rename = "x-nvidia-gpu-cc-mode", alias = "cc_mode")]
    cc_mode: Option<StringOrBool>,
    #[serde(rename = "dbgstat", alias = "x-nvidia-gpu-dbgstat")]
    dbgstat: Option<String>,
    #[serde(rename = "secboot", alias = "x-nvidia-gpu-secboot")]
    secboot: Option<bool>,
    #[serde(rename = "measres", alias = "x-nvidia-gpu-measres")]
    measres: Option<String>,
    #[serde(rename = "x-nvidia-gpu-rim-signature-verified")]
    rim_signature_verified: Option<bool>,
    #[serde(rename = "x-nvidia-gpu-rim-fetched")]
    rim_fetched: Option<bool>,
    #[serde(rename = "x-nvidia-gpu-attestation-report-parsed")]
    attestation_report_parsed: Option<bool>,
    #[serde(rename = "x-nvidia-gpu-attestation-report-nonce-match")]
    attestation_report_nonce_match: Option<bool>,
    #[serde(rename = "x-nvidia-gpu-attestation-report-signature-verified")]
    attestation_report_signature_verified: Option<bool>,
    #[serde(rename = "x-nvidia-gpu-attestation-report-cert-chain-fwid-match")]
    attestation_report_cert_chain_fwid_match: Option<bool>,
    #[serde(rename = "x-nvidia-gpu-driver-rim-fetched")]
    driver_rim_fetched: Option<bool>,
    #[serde(rename = "x-nvidia-gpu-driver-rim-schema-validated")]
    driver_rim_schema_validated: Option<bool>,
    #[serde(rename = "x-nvidia-gpu-driver-rim-signature-verified")]
    driver_rim_signature_verified: Option<bool>,
    #[serde(rename = "x-nvidia-gpu-driver-rim-version-match")]
    driver_rim_version_match: Option<bool>,
    #[serde(rename = "x-nvidia-gpu-driver-rim-measurements-available")]
    driver_rim_measurements_available: Option<bool>,
    #[serde(rename = "x-nvidia-gpu-vbios-rim-fetched")]
    vbios_rim_fetched: Option<bool>,
    #[serde(rename = "x-nvidia-gpu-vbios-rim-schema-validated")]
    vbios_rim_schema_validated: Option<bool>,
    #[serde(rename = "x-nvidia-gpu-vbios-rim-signature-verified")]
    vbios_rim_signature_verified: Option<bool>,
    #[serde(rename = "x-nvidia-gpu-vbios-rim-version-match")]
    vbios_rim_version_match: Option<bool>,
    #[serde(rename = "x-nvidia-gpu-vbios-rim-measurements-available")]
    vbios_rim_measurements_available: Option<bool>,
    #[serde(rename = "x-nvidia-gpu-vbios-index-no-conflict")]
    vbios_index_no_conflict: Option<bool>,
    #[serde(rename = "x-nvidia-mismatch-opaque-data-records")]
    mismatch_opaque_data_records: Option<Vec<serde_json::Value>>,
    #[serde(rename = "x-nvidia-gpu-vbios-version", alias = "vbios_version")]
    vbios_version: Option<String>,
    #[serde(rename = "x-nvidia-gpu-vbios-rim-digest", alias = "vbios_digest")]
    vbios_digest: Option<String>,
    #[serde(rename = "x-nvidia-gpu-driver-version", alias = "driver_version")]
    driver_version: Option<String>,
    #[serde(rename = "x-nvidia-gpu-driver-rim-digest", alias = "driver_digest")]
    driver_digest: Option<String>,
    #[serde(rename = "x-nvidia-gpu-rim-digest", alias = "rim_digest")]
    rim_digest: Option<String>,
    #[serde(
        rename = "x-nvidia-gpu-attestation-report-cert-chain",
        alias = "x-nvidia-gpu-attestation-cert-chain"
    )]
    attestation_cert_chain: Option<NrasCertChainClaim>,
    #[serde(rename = "x-nvidia-gpu-driver-rim-cert-chain")]
    driver_rim_cert_chain: Option<NrasCertChainClaim>,
    #[serde(rename = "x-nvidia-gpu-vbios-rim-cert-chain")]
    vbios_rim_cert_chain: Option<NrasCertChainClaim>,
    #[serde(rename = "x-nvidia-gpu-nvlink-clique-id", alias = "nvlink_clique_id")]
    nvlink_clique_id: Option<String>,
    #[serde(rename = "x-nvidia-gpu-topology-mode", alias = "topology_mode")]
    topology_mode: Option<String>,
    #[serde(rename = "x-nvidia-gpu-nvswitch-count", alias = "nvswitch_count")]
    nvswitch_count: Option<u32>,
    #[serde(default)]
    advisories: Vec<String>,
}

impl NrasGpuSubmod {
    /// Returns `true` iff no GPU-level claims were populated (used to reject
    /// ambiguous payloads that mix `submods` with top-level GPU claims).
    fn is_empty(&self) -> bool {
        self.arch_check.is_none()
            && self.architecture.is_none()
            && self.model.is_none()
            && self.board_part.is_none()
            && self.uuid.is_none()
            && self.cc_mode.is_none()
            && self.dbgstat.is_none()
            && self.secboot.is_none()
            && self.measres.is_none()
            && self.rim_signature_verified.is_none()
            && self.rim_fetched.is_none()
            && self.attestation_report_parsed.is_none()
            && self.attestation_report_nonce_match.is_none()
            && self.attestation_report_signature_verified.is_none()
            && self.attestation_report_cert_chain_fwid_match.is_none()
            && self.driver_rim_fetched.is_none()
            && self.driver_rim_schema_validated.is_none()
            && self.driver_rim_signature_verified.is_none()
            && self.driver_rim_version_match.is_none()
            && self.driver_rim_measurements_available.is_none()
            && self.vbios_rim_fetched.is_none()
            && self.vbios_rim_schema_validated.is_none()
            && self.vbios_rim_signature_verified.is_none()
            && self.vbios_rim_version_match.is_none()
            && self.vbios_rim_measurements_available.is_none()
            && self.vbios_index_no_conflict.is_none()
            && self.mismatch_opaque_data_records.is_none()
            && self.vbios_version.is_none()
            && self.vbios_digest.is_none()
            && self.driver_version.is_none()
            && self.driver_digest.is_none()
            && self.rim_digest.is_none()
            && self.attestation_cert_chain.is_none()
            && self.driver_rim_cert_chain.is_none()
            && self.vbios_rim_cert_chain.is_none()
            && self.nvlink_clique_id.is_none()
            && self.topology_mode.is_none()
            && self.nvswitch_count.is_none()
            && self.advisories.is_empty()
    }

    /// Checks all live NRAS v3/v4 report and split driver/VBIOS RIM boolean
    /// claims, failing closed whenever any present check is `false` or opaque
    /// measurement mismatches are reported.
    fn check_live_nras_claims(&self) -> Result<(), Denial> {
        if self.arch_check == Some(false) {
            return Err(Denial::MeasurementMismatch);
        }
        if self.rim_fetched == Some(false)
            || self.driver_rim_fetched == Some(false)
            || self.vbios_rim_fetched == Some(false)
        {
            return Err(Denial::EndorsementsMissing);
        }
        if self.attestation_report_parsed == Some(false) {
            return Err(Denial::Malformed);
        }
        if self.attestation_report_nonce_match == Some(false) {
            return Err(Denial::BindingMismatch);
        }
        if self.attestation_report_signature_verified == Some(false)
            || self.driver_rim_signature_verified == Some(false)
            || self.vbios_rim_signature_verified == Some(false)
        {
            return Err(Denial::SignatureInvalid);
        }
        if self.attestation_report_cert_chain_fwid_match == Some(false)
            || self.driver_rim_schema_validated == Some(false)
            || self.driver_rim_version_match == Some(false)
            || self.driver_rim_measurements_available == Some(false)
            || self.vbios_rim_schema_validated == Some(false)
            || self.vbios_rim_version_match == Some(false)
            || self.vbios_rim_measurements_available == Some(false)
            || self.vbios_index_no_conflict == Some(false)
        {
            return Err(Denial::MeasurementMismatch);
        }
        if self
            .mismatch_opaque_data_records
            .as_ref()
            .is_some_and(|records| !records.is_empty())
        {
            return Err(Denial::MeasurementMismatch);
        }
        Ok(())
    }

    /// Returns `true` iff all live NRAS v3/v4 report and split driver/VBIOS RIM
    /// verification claims are affirmatively `true`.
    fn has_full_nras_split_rim_verification(&self) -> bool {
        self.arch_check == Some(true)
            && self.attestation_report_parsed == Some(true)
            && self.attestation_report_nonce_match == Some(true)
            && self.attestation_report_signature_verified == Some(true)
            && self.attestation_report_cert_chain_fwid_match == Some(true)
            && self.driver_rim_fetched == Some(true)
            && self.driver_rim_schema_validated == Some(true)
            && self.driver_rim_signature_verified == Some(true)
            && self.driver_rim_version_match == Some(true)
            && self.driver_rim_measurements_available == Some(true)
            && self.vbios_rim_fetched == Some(true)
            && self.vbios_rim_schema_validated == Some(true)
            && self.vbios_rim_signature_verified == Some(true)
            && self.vbios_rim_version_match == Some(true)
            && self.vbios_rim_measurements_available == Some(true)
            && self.vbios_index_no_conflict == Some(true)
    }
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum StringOrBool {
    Str(String),
    Bool(bool),
}

impl StringOrBool {
    fn as_cc_mode(&self) -> String {
        match self {
            Self::Str(s) => s.to_ascii_uppercase(),
            Self::Bool(true) => "ON".to_owned(),
            Self::Bool(false) => "OFF".to_owned(),
        }
    }
}

fn deserialize_non_null_submods<'de, D>(
    deserializer: D,
) -> Result<Option<BTreeMap<String, NrasGpuSubmod>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    BTreeMap::<String, NrasGpuSubmod>::deserialize(deserializer).map(Some)
}

fn deserialize_forbidden_field<'de, D>(_deserializer: D) -> Result<bool, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Err(serde::de::Error::custom(
        "nested submods are not permitted in detached submod JWTs",
    ))
}

#[derive(Debug, Deserialize)]
struct NrasEatPayload {
    iss: String,
    iat: u64,
    #[serde(default)]
    nbf: Option<u64>,
    exp: u64,
    eat_nonce: String,
    #[serde(rename = "x-nvidia-overall-att-result")]
    overall_att_result: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_non_null_submods")]
    submods: Option<BTreeMap<String, NrasGpuSubmod>>,
    #[serde(flatten)]
    top_level_gpu: NrasGpuSubmod,
}

#[derive(Debug, Deserialize)]
struct NrasDetachedOverallPayload {
    iss: String,
    iat: u64,
    #[serde(default)]
    nbf: Option<u64>,
    exp: u64,
    eat_nonce: String,
    #[serde(rename = "x-nvidia-overall-att-result")]
    overall_att_result: Option<bool>,
    submods: BTreeMap<String, serde_json::Value>,
}

#[derive(Debug, Deserialize)]
struct NrasDetachedSubmodPayload {
    iss: String,
    iat: u64,
    #[serde(default)]
    nbf: Option<u64>,
    exp: u64,
    eat_nonce: String,
    #[serde(rename = "x-nvidia-overall-att-result")]
    overall_att_result: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_forbidden_field")]
    submods: bool,
    #[serde(flatten)]
    gpu: NrasGpuSubmod,
}

fn seconds_to_ms(secs: u64) -> Result<u64, Denial> {
    if secs > MAX_CLOCK_SECONDS {
        return Err(Denial::Malformed);
    }
    secs.checked_mul(1_000).ok_or(Denial::Malformed)
}

fn check_temporal_window(
    issued_at_ms: u64,
    not_before_ms: Option<u64>,
    expires_at_ms: u64,
    now_ms: u64,
    trust: &NvidiaGpuTrust,
) -> Result<(), Denial> {
    if issued_at_ms >= expires_at_ms {
        return Err(Denial::Malformed);
    }
    if let Some(nbf_ms) = not_before_ms
        && nbf_ms >= expires_at_ms
    {
        return Err(Denial::Malformed);
    }
    if issued_at_ms < trust.min_collateral_issued_ms
        || issued_at_ms > now_ms.saturating_add(trust.max_clock_skew_ms)
        || now_ms.saturating_sub(issued_at_ms) >= trust.max_collateral_age_ms
        || now_ms >= expires_at_ms
    {
        return Err(Denial::EndorsementsStale);
    }
    if let Some(nbf_ms) = not_before_ms
        && now_ms.saturating_add(trust.max_clock_skew_ms) < nbf_ms
    {
        return Err(Denial::EndorsementsStale);
    }
    Ok(())
}

fn infer_architecture_from_hwmodel(hwmodel_upper: &str) -> Option<&'static str> {
    if hwmodel_upper.starts_with("GH100")
        || hwmodel_upper.starts_with("H100")
        || hwmodel_upper.starts_with("H200")
    {
        Some("HOPPER")
    } else if hwmodel_upper.starts_with("GB100")
        || hwmodel_upper.starts_with("GB200")
        || hwmodel_upper.starts_with("GB300")
        || hwmodel_upper.starts_with("B100")
        || hwmodel_upper.starts_with("B200")
        || hwmodel_upper.starts_with("B300")
    {
        Some("BLACKWELL")
    } else {
        None
    }
}

fn is_disabled_debug_status(status: &str) -> bool {
    matches!(
        status,
        "disabled"
            | "disabled-by-default"
            | "disabled-since-boot"
            | "disabled-permanent"
            | "disabled-fully-permanent"
    )
}

fn cert_chain_status(chain: &NrasCertChainClaim, require_ocsp: bool) -> Result<String, Denial> {
    if chain
        .revocation_reason
        .as_deref()
        .is_some_and(|r| !r.is_empty())
    {
        return Err(Denial::Revoked);
    }
    if chain.ocsp_nonce_matches == Some(false) {
        return Err(Denial::BindingMismatch);
    }
    if chain.ocsp_response_valid == Some(false) {
        return Err(Denial::RootUntrusted);
    }
    match &chain.status {
        Some(status) => {
            let lower = status.to_ascii_lowercase();
            if lower == "revoked" {
                return Err(Denial::Revoked);
            }
            if lower == "expired" || lower == "stale" {
                return Err(Denial::EndorsementsStale);
            }
            if lower != "valid" {
                return Err(Denial::RootUntrusted);
            }
        }
        None if require_ocsp => return Err(Denial::EndorsementsMissing),
        None => {}
    }
    match chain.ocsp_status.as_deref() {
        Some(ocsp) => {
            let lower = ocsp.to_ascii_lowercase();
            if lower == "revoked" {
                return Err(Denial::Revoked);
            }
            if lower == "expired" || lower == "stale" {
                return Err(Denial::EndorsementsStale);
            }
            if require_ocsp && lower != "good" {
                return Err(Denial::RootUntrusted);
            }
            Ok(lower)
        }
        None => {
            if require_ocsp {
                Err(Denial::EndorsementsMissing)
            } else {
                Ok("unknown".to_owned())
            }
        }
    }
}

struct DetachedNormalizationContext {
    allow_nras_verified_rim_without_digest: bool,
    submod_jwt_sha256: String,
}

fn normalize_nras_submod(
    device_id: String,
    submod: NrasGpuSubmod,
    require_ocsp: bool,
    detached_ctx: Option<DetachedNormalizationContext>,
) -> Result<NormalizedGpuDevice, Denial> {
    validate_text(&device_id)?;
    submod.check_live_nras_claims()?;

    let model_upper = submod.model.as_deref().map(str::to_ascii_uppercase);
    let architecture = match submod.architecture.as_deref() {
        Some(arch) => arch.to_ascii_uppercase(),
        None => model_upper
            .as_deref()
            .and_then(infer_architecture_from_hwmodel)
            .ok_or(Denial::Malformed)?
            .to_owned(),
    };
    validate_text(&architecture)?;
    if let Some(ref model_name) = model_upper
        && let Some(inferred_arch) = infer_architecture_from_hwmodel(model_name)
        && inferred_arch != architecture
    {
        return Err(Denial::MeasurementMismatch);
    }
    let model = model_upper.unwrap_or_else(|| architecture.clone());
    validate_text(&model)?;
    if let Some(bp) = &submod.board_part {
        validate_text(bp)?;
    }
    if let Some(uuid) = &submod.uuid {
        validate_text(uuid)?;
    }

    let debug_status = submod
        .dbgstat
        .as_deref()
        .map_or_else(|| "missing".to_owned(), str::to_ascii_lowercase);
    let secboot = submod.secboot.ok_or(Denial::Malformed)?;
    let rim_matched = match submod.measres.as_deref() {
        Some(res) => matches!(
            res.to_ascii_lowercase().as_str(),
            "success" | "pass" | "matched"
        ),
        None => return Err(Denial::Malformed),
    };
    if submod.rim_signature_verified == Some(false)
        || submod.driver_rim_signature_verified == Some(false)
        || submod.vbios_rim_signature_verified == Some(false)
    {
        return Err(Denial::SignatureInvalid);
    }
    let rim_signature_verified = submod.rim_signature_verified == Some(true)
        || (submod.driver_rim_signature_verified == Some(true)
            && submod.vbios_rim_signature_verified == Some(true));

    // Live NRAS v3/v4 detached EAT tokens only attest CC-enabled Hopper/Blackwell
    // GPUs and commonly omit `x-nvidia-gpu-cc-mode`. Only infer `"ON"` on
    // detached EAT when every required hardware attestation report check
    // affirmatively succeeded; keep strict rejection on single-JWT tokens.
    let cc_mode = match &submod.cc_mode {
        Some(mode) => mode.as_cc_mode(),
        None if detached_ctx.is_some()
            && secboot
            && rim_matched
            && is_disabled_debug_status(&debug_status)
            && submod.arch_check == Some(true)
            && submod.attestation_report_parsed == Some(true)
            && submod.attestation_report_nonce_match == Some(true)
            && submod.attestation_report_signature_verified == Some(true)
            && submod.attestation_report_cert_chain_fwid_match == Some(true) =>
        {
            "ON".to_owned()
        }
        None => "MISSING".to_owned(),
    };

    let explicit_rim_digest = submod
        .rim_digest
        .clone()
        .or_else(|| submod.driver_digest.clone())
        .or_else(|| submod.vbios_digest.clone());
    let require_split_rim_chains = require_ocsp
        && detached_ctx
            .as_ref()
            .is_some_and(|ctx| ctx.allow_nras_verified_rim_without_digest && explicit_rim_digest.is_none());
    let (rim_digest, rim_digest_from_claim) = match explicit_rim_digest {
        Some(digest) => (digest, true),
        None => match detached_ctx {
            Some(ctx)
                if ctx.allow_nras_verified_rim_without_digest
                    && rim_matched
                    && submod.has_full_nras_split_rim_verification() =>
            {
                (ctx.submod_jwt_sha256, false)
            }
            _ => return Err(Denial::Malformed),
        },
    };

    let mut ocsp_status = if require_ocsp {
        "missing".to_owned()
    } else {
        "unknown".to_owned()
    };
    if let Some(chain) = &submod.attestation_cert_chain {
        ocsp_status = cert_chain_status(chain, require_ocsp)?;
    } else if require_ocsp {
        return Err(Denial::EndorsementsMissing);
    }
    if let Some(chain) = &submod.driver_rim_cert_chain {
        let _ = cert_chain_status(chain, require_ocsp)?;
    } else if require_split_rim_chains || (require_ocsp && submod.driver_rim_fetched == Some(true)) {
        return Err(Denial::EndorsementsMissing);
    }
    if let Some(chain) = &submod.vbios_rim_cert_chain {
        let _ = cert_chain_status(chain, require_ocsp)?;
    } else if require_split_rim_chains || (require_ocsp && submod.vbios_rim_fetched == Some(true)) {
        return Err(Denial::EndorsementsMissing);
    }

    if let Some(v) = &submod.vbios_version {
        validate_text(v)?;
    }
    if let Some(d) = &submod.driver_version {
        validate_text(d)?;
    }
    if let Some(c) = &submod.nvlink_clique_id {
        validate_text(c)?;
    }
    if let Some(t) = &submod.topology_mode {
        validate_text(t)?;
    }
    for adv in &submod.advisories {
        validate_text(adv)?;
    }

    Ok(NormalizedGpuDevice {
        device_id,
        uuid: submod.uuid,
        architecture,
        model,
        board_part: submod.board_part,
        cc_mode,
        debug_status,
        secboot,
        rim_matched,
        rim_signature_verified,
        vbios_version: submod.vbios_version,
        vbios_digest: submod.vbios_digest,
        driver_version: submod.driver_version,
        driver_digest: submod.driver_digest,
        rim_digest,
        rim_digest_from_claim,
        ocsp_status,
        nvlink_clique_id: submod.nvlink_clique_id,
        topology_mode: submod.topology_mode.map(|s| s.to_ascii_uppercase()),
        nvswitch_count: submod.nvswitch_count,
        advisories: submod.advisories,
    })
}

pub(crate) fn parse_nras_eat_payload(
    payload_bytes: &[u8],
    require_ocsp: bool,
) -> Result<NormalizedGpuReport, Denial> {
    reject_duplicate_json_keys(payload_bytes)?;
    let payload: NrasEatPayload =
        serde_json::from_slice(payload_bytes).map_err(|_| Denial::Malformed)?;
    validate_text(&payload.iss)?;
    validate_text(&payload.eat_nonce)?;
    let issued_at_ms = seconds_to_ms(payload.iat)?;
    let not_before_ms = payload.nbf.map(seconds_to_ms).transpose()?;
    let expires_at_ms = seconds_to_ms(payload.exp)?;

    let overall_result = match payload.overall_att_result {
        Some(true) => "PASS".to_owned(),
        Some(false) => "FAIL".to_owned(),
        None => "UNKNOWN".to_owned(),
    };

    let mut gpus = Vec::new();
    match payload.submods {
        Some(submods) => {
            if !payload.top_level_gpu.is_empty() {
                return Err(Denial::Malformed);
            }
            if submods.is_empty() {
                return Err(Denial::ComponentMissing);
            }
            if submods.len() > MAX_SPDM_GPUS {
                return Err(Denial::ResourceLimit);
            }
            for (device_id, submod) in submods {
                gpus.push(normalize_nras_submod(
                    device_id,
                    submod,
                    require_ocsp,
                    None,
                )?);
            }
        }
        None => {
            gpus.push(normalize_nras_submod(
                "GPU-0".to_owned(),
                payload.top_level_gpu,
                require_ocsp,
                None,
            )?);
        }
    }

    let ocsp_status = gpus
        .iter()
        .find(|g| g.ocsp_status != "good")
        .map_or_else(|| "good".to_owned(), |g| g.ocsp_status.clone());

    Ok(NormalizedGpuReport {
        evidence_format: "nras-eat-jwt",
        issuer: payload.iss,
        nonce_hex: payload.eat_nonce,
        issued_at_ms,
        not_before_ms,
        expires_at_ms,
        overall_result,
        ocsp_status,
        gpus,
    })
}

/// Verifies an RFC 9711 `["DIGEST", [alg, hex_digest]]` submod entry against
/// the raw UTF-8 bytes of the detached compact JWT string.
fn verify_detached_submod_digest(
    entry: &serde_json::Value,
    raw_submod_jwt: &str,
) -> Result<String, Denial> {
    let outer = entry.as_array().ok_or(Denial::Malformed)?;
    if outer.len() != 2 || outer[0].as_str() != Some("DIGEST") {
        return Err(Denial::Malformed);
    }
    let inner = outer[1].as_array().ok_or(Denial::Malformed)?;
    if inner.len() != 2 {
        return Err(Denial::Malformed);
    }
    let alg = inner[0].as_str().ok_or(Denial::Malformed)?;
    let expected_hex = inner[1].as_str().ok_or(Denial::Malformed)?;
    if !hex::is_valid_digest_hex(expected_hex) {
        return Err(Denial::Malformed);
    }

    let sha256_hex = hex::encode(&Sha256::digest(raw_submod_jwt.as_bytes()));
    let computed_hex = match alg {
        "SHA-256" | "SHA256" => {
            if expected_hex.len() != 64 {
                return Err(Denial::Malformed);
            }
            sha256_hex.clone()
        }
        "SHA-384" | "SHA384" => {
            if expected_hex.len() != 96 {
                return Err(Denial::Malformed);
            }
            hex::encode(&Sha384::digest(raw_submod_jwt.as_bytes()))
        }
        _ => return Err(Denial::Malformed),
    };

    if !constant_time_eq(computed_hex.as_bytes(), expected_hex.as_bytes()) {
        return Err(Denial::BindingMismatch);
    }
    Ok(sha256_hex)
}

/// Verifies and parses an RFC 9711 NVIDIA NRAS v3/v4 detached EAT JSON bundle:
///
/// ```json
/// [
///   ["JWT", "<overall_jwt>"],
///   {
///     "GPU-0": "<gpu_0_jwt>",
///     "GPU-1": "<gpu_1_jwt>"
///   }
/// ]
/// ```
///
/// Both the overall JWT and every detached GPU submod JWT are verified against
/// `trust.pinned_jwks`, every detached token is digest-verified against the
/// overall JWT's `submods` digest map in constant time, and issuer, nonce, and
/// temporal validity are enforced on both the overall token and every submod.
pub(crate) fn verify_and_parse_nras_detached_eat(
    evidence_bytes: &[u8],
    trust: &NvidiaGpuTrust,
    now_ms: u64,
) -> Result<NormalizedGpuReport, Denial> {
    reject_duplicate_json_keys(evidence_bytes)?;
    let root: serde_json::Value =
        serde_json::from_slice(evidence_bytes).map_err(|_| Denial::Malformed)?;
    let root_arr = root.as_array().ok_or(Denial::Malformed)?;
    if root_arr.len() != 2 {
        return Err(Denial::Malformed);
    }

    let overall_entry = root_arr[0].as_array().ok_or(Denial::Malformed)?;
    if overall_entry.len() != 2 || overall_entry[0].as_str() != Some("JWT") {
        return Err(Denial::Malformed);
    }
    let overall_jwt = overall_entry[1].as_str().ok_or(Denial::Malformed)?;

    let detached_obj = root_arr[1].as_object().ok_or(Denial::Malformed)?;
    if detached_obj.is_empty() {
        return Err(Denial::ComponentMissing);
    }
    if detached_obj.len() > MAX_SPDM_GPUS {
        return Err(Denial::ResourceLimit);
    }
    let mut detached_tokens: BTreeMap<String, String> = BTreeMap::new();
    for (device_id, val) in detached_obj {
        validate_text(device_id)?;
        let jwt_str = val.as_str().ok_or(Denial::Malformed)?;
        detached_tokens.insert(device_id.clone(), jwt_str.to_owned());
    }

    let (_overall_header, overall_payload_bytes) =
        verify_jws_compact(overall_jwt.as_bytes(), &trust.pinned_jwks)?;
    reject_duplicate_json_keys(&overall_payload_bytes)?;
    let overall: NrasDetachedOverallPayload =
        serde_json::from_slice(&overall_payload_bytes).map_err(|_| Denial::Malformed)?;
    validate_text(&overall.iss)?;
    validate_text(&overall.eat_nonce)?;
    if !trust.allowed_issuers.contains(&overall.iss) {
        return Err(Denial::RootUntrusted);
    }
    let mut min_issued_at_ms = seconds_to_ms(overall.iat)?;
    let mut max_not_before_ms = overall.nbf.map(seconds_to_ms).transpose()?;
    let mut min_expires_at_ms = seconds_to_ms(overall.exp)?;
    check_temporal_window(
        min_issued_at_ms,
        max_not_before_ms,
        min_expires_at_ms,
        now_ms,
        trust,
    )?;

    if overall.submods.is_empty() {
        return Err(Denial::ComponentMissing);
    }
    if overall.submods.len() > MAX_SPDM_GPUS {
        return Err(Denial::ResourceLimit);
    }
    for device_id in overall.submods.keys() {
        if !detached_tokens.contains_key(device_id) {
            return Err(Denial::ComponentMissing);
        }
    }
    for device_id in detached_tokens.keys() {
        if !overall.submods.contains_key(device_id) {
            return Err(Denial::BindingMismatch);
        }
    }

    let mut gpus = Vec::with_capacity(overall.submods.len());
    for (device_id, digest_entry) in overall.submods {
        let raw_submod_jwt = detached_tokens
            .get(&device_id)
            .ok_or(Denial::ComponentMissing)?;
        let submod_jwt_sha256 = verify_detached_submod_digest(&digest_entry, raw_submod_jwt)?;

        let (_sub_header, sub_payload_bytes) =
            verify_jws_compact(raw_submod_jwt.as_bytes(), &trust.pinned_jwks)?;
        reject_duplicate_json_keys(&sub_payload_bytes)?;
        let sub: NrasDetachedSubmodPayload =
            serde_json::from_slice(&sub_payload_bytes).map_err(|_| Denial::Malformed)?;
        if sub.submods {
            return Err(Denial::Malformed);
        }
        if sub.overall_att_result == Some(false) {
            return Err(Denial::TcbDisallowed);
        }
        validate_text(&sub.iss)?;
        validate_text(&sub.eat_nonce)?;
        if sub.iss != overall.iss || !trust.allowed_issuers.contains(&sub.iss) {
            return Err(Denial::RootUntrusted);
        }
        if sub.eat_nonce.len() != overall.eat_nonce.len()
            || !constant_time_eq(sub.eat_nonce.as_bytes(), overall.eat_nonce.as_bytes())
        {
            return Err(Denial::BindingMismatch);
        }

        let sub_iat_ms = seconds_to_ms(sub.iat)?;
        let sub_nbf_ms = sub.nbf.map(seconds_to_ms).transpose()?;
        let sub_exp_ms = seconds_to_ms(sub.exp)?;
        check_temporal_window(sub_iat_ms, sub_nbf_ms, sub_exp_ms, now_ms, trust)?;

        min_issued_at_ms = min_issued_at_ms.min(sub_iat_ms);
        min_expires_at_ms = min_expires_at_ms.min(sub_exp_ms);
        if let Some(nbf) = sub_nbf_ms {
            max_not_before_ms = Some(max_not_before_ms.map_or(nbf, |cur| cur.max(nbf)));
        }

        gpus.push(normalize_nras_submod(
            device_id,
            sub.gpu,
            trust.require_cert_chain_ocsp_valid,
            Some(DetachedNormalizationContext {
                allow_nras_verified_rim_without_digest: trust
                    .allow_nras_verified_rim_without_digest,
                submod_jwt_sha256,
            }),
        )?);
    }

    let overall_result = match overall.overall_att_result {
        Some(true) => "PASS".to_owned(),
        Some(false) => "FAIL".to_owned(),
        None => "UNKNOWN".to_owned(),
    };
    let ocsp_status = gpus
        .iter()
        .find(|g| g.ocsp_status != "good")
        .map_or_else(|| "good".to_owned(), |g| g.ocsp_status.clone());

    Ok(NormalizedGpuReport {
        evidence_format: "nras-detached-eat",
        issuer: overall.iss,
        nonce_hex: overall.eat_nonce,
        issued_at_ms: min_issued_at_ms,
        not_before_ms: max_not_before_ms,
        expires_at_ms: min_expires_at_ms,
        overall_result,
        ocsp_status,
        gpus,
    })
}

// ---------------------------------------------------------------------------
// Local SPDM / GPU-quote envelope
// ---------------------------------------------------------------------------

pub const SPDM_CC_QUOTE_FORMAT_V1: &str = "nvidia-spdm-cc-quote-v1";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LocalSpdmGpuMeasurementV1 {
    pub device_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uuid: Option<String>,
    pub architecture: String,
    pub model: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub board_part: Option<String>,
    pub cc_mode: String,
    pub debug_mode: bool,
    pub secboot: bool,
    pub rim_matched: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vbios_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vbios_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub driver_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub driver_digest: Option<String>,
    pub rim_digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nvlink_clique_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub topology_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nvswitch_count: Option<u32>,
    #[serde(default)]
    pub advisories: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LocalSpdmCcReportV1 {
    pub format: String,
    pub nonce: String,
    pub issued_at_ms: U64Decimal,
    pub expires_at_ms: U64Decimal,
    pub overall_result: String,
    pub ocsp_status: String,
    pub ocsp_produced_at_ms: U64Decimal,
    pub ocsp_next_update_ms: U64Decimal,
    pub gpus: Vec<LocalSpdmGpuMeasurementV1>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum LocalSpdmSignerV1 {
    PinnedKey { key_id: String },
    X509CertChain { certs_der: Vec<B64Url> },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LocalSpdmCcQuoteEnvelopeV1 {
    pub report: LocalSpdmCcReportV1,
    pub signature_algorithm: JwsAlgorithm,
    pub signature: B64Url,
    pub signer: LocalSpdmSignerV1,
}

pub(crate) fn verify_and_parse_spdm_quote(
    evidence_bytes: &[u8],
    trust: &NvidiaGpuTrust,
    now_ms: u64,
) -> Result<NormalizedGpuReport, Denial> {
    reject_duplicate_json_keys(evidence_bytes)?;
    let envelope: LocalSpdmCcQuoteEnvelopeV1 =
        serde_json::from_slice(evidence_bytes).map_err(|_| Denial::Malformed)?;
    if envelope.report.format != SPDM_CC_QUOTE_FORMAT_V1 {
        return Err(Denial::Malformed);
    }
    let canonical_report = jcs_bytes(&envelope.report)?;
    let expected_sig_len = envelope.signature_algorithm.raw_signature_len();
    let sig_bytes = envelope
        .signature
        .decode_with_limit(expected_sig_len)
        .map_err(|_| Denial::SignatureInvalid)?;
    if sig_bytes.len() != expected_sig_len {
        return Err(Denial::SignatureInvalid);
    }

    let (issuer, cert_chain_not_after_ms) = match &envelope.signer {
        LocalSpdmSignerV1::PinnedKey { key_id } => {
            validate_text(key_id)?;
            let pinned = trust.pinned_jwks.get(key_id).ok_or(Denial::RootUntrusted)?;
            if pinned.alg != envelope.signature_algorithm {
                return Err(Denial::SignatureInvalid);
            }
            pinned.key.verify_raw(&canonical_report, &sig_bytes)?;
            (format!("pinned-key:{key_id}"), None)
        }
        LocalSpdmSignerV1::X509CertChain { certs_der } => {
            if certs_der.len() > MAX_CERT_CHAIN_LEN {
                return Err(Denial::ResourceLimit);
            }
            let mut decoded = Vec::with_capacity(certs_der.len());
            for cert in certs_der {
                decoded.push(cert.decode_with_limit(crate::crypto::MAX_CERT_DER_BYTES)?);
            }
            let min_not_after_ms = verify_x509_chain_and_signature(
                &decoded,
                &canonical_report,
                &sig_bytes,
                envelope.signature_algorithm,
                &trust.pinned_rim_root_certs_der,
                now_ms,
                trust.max_clock_skew_ms,
            )?;
            ("x509-rim-chain".to_owned(), Some(min_not_after_ms))
        }
    };

    let ocsp_lower = envelope.report.ocsp_status.to_ascii_lowercase();
    if ocsp_lower == "revoked" {
        return Err(Denial::Revoked);
    }
    if ocsp_lower == "expired" || ocsp_lower == "stale" {
        return Err(Denial::EndorsementsStale);
    }
    if trust.require_cert_chain_ocsp_valid && ocsp_lower != "good" {
        return Err(Denial::RootUntrusted);
    }
    let ocsp_produced = envelope.report.ocsp_produced_at_ms.get();
    let ocsp_next_update = envelope.report.ocsp_next_update_ms.get();
    if ocsp_produced >= ocsp_next_update {
        return Err(Denial::Malformed);
    }
    if ocsp_produced < trust.min_collateral_issued_ms
        || ocsp_produced > now_ms.saturating_add(trust.max_clock_skew_ms)
        || now_ms.saturating_sub(ocsp_produced) >= trust.max_collateral_age_ms
        || now_ms >= ocsp_next_update
    {
        return Err(Denial::EndorsementsStale);
    }

    if envelope.report.gpus.is_empty() {
        return Err(Denial::ComponentMissing);
    }
    if envelope.report.gpus.len() > MAX_SPDM_GPUS {
        return Err(Denial::ResourceLimit);
    }

    let mut gpus = Vec::with_capacity(envelope.report.gpus.len());
    for g in envelope.report.gpus {
        validate_text(&g.device_id)?;
        if let Some(uuid) = &g.uuid {
            validate_text(uuid)?;
        }
        let architecture = g.architecture.to_ascii_uppercase();
        let model = g.model.to_ascii_uppercase();
        validate_text(&architecture)?;
        validate_text(&model)?;
        if let Some(inferred_arch) = infer_architecture_from_hwmodel(&model)
            && inferred_arch != architecture
        {
            return Err(Denial::MeasurementMismatch);
        }
        if let Some(bp) = &g.board_part {
            validate_text(bp)?;
        }
        if let Some(v) = &g.vbios_version {
            validate_text(v)?;
        }
        if let Some(d) = &g.driver_version {
            validate_text(d)?;
        }
        if let Some(c) = &g.nvlink_clique_id {
            validate_text(c)?;
        }
        if let Some(t) = &g.topology_mode {
            validate_text(t)?;
        }
        for adv in &g.advisories {
            validate_text(adv)?;
        }
        gpus.push(NormalizedGpuDevice {
            device_id: g.device_id,
            uuid: g.uuid,
            architecture,
            model,
            board_part: g.board_part,
            cc_mode: g.cc_mode.to_ascii_uppercase(),
            debug_status: if g.debug_mode {
                "enabled".to_owned()
            } else {
                "disabled".to_owned()
            },
            secboot: g.secboot,
            rim_matched: g.rim_matched,
            rim_signature_verified: true,
            vbios_version: g.vbios_version,
            vbios_digest: g.vbios_digest,
            driver_version: g.driver_version,
            driver_digest: g.driver_digest,
            rim_digest: g.rim_digest,
            rim_digest_from_claim: true,
            ocsp_status: ocsp_lower.clone(),
            nvlink_clique_id: g.nvlink_clique_id,
            topology_mode: g.topology_mode.map(|s| s.to_ascii_uppercase()),
            nvswitch_count: g.nvswitch_count,
            advisories: g.advisories,
        });
    }

    let mut expires_at_ms = envelope
        .report
        .expires_at_ms
        .get()
        .min(ocsp_next_update)
        .min(ocsp_produced.saturating_add(trust.max_collateral_age_ms));
    if let Some(cert_not_after_ms) = cert_chain_not_after_ms {
        expires_at_ms = expires_at_ms.min(cert_not_after_ms);
    }
    Ok(NormalizedGpuReport {
        evidence_format: "spdm-cc-quote",
        issuer,
        nonce_hex: envelope.report.nonce,
        issued_at_ms: envelope.report.issued_at_ms.get(),
        not_before_ms: None,
        expires_at_ms,
        overall_result: envelope.report.overall_result.to_ascii_uppercase(),
        ocsp_status: ocsp_lower,
        gpus,
    })
}

// ---------------------------------------------------------------------------
// Shared fail-closed verification & claim normalization
// ---------------------------------------------------------------------------

pub(crate) fn verify_normalized_report(
    component_id: &str,
    evidence_digest: [u8; 32],
    expected_binding: [u8; 64],
    now_ms: u64,
    trust: &NvidiaGpuTrust,
    mut report: NormalizedGpuReport,
) -> Result<VerifiedComponent, Denial> {
    // 1. Issuer check (for NRAS EAT/JWT and RFC 9711 detached EAT).
    if matches!(report.evidence_format, "nras-eat-jwt" | "nras-detached-eat")
        && !trust.allowed_issuers.contains(&report.issuer)
    {
        return Err(Denial::RootUntrusted);
    }

    // 2. Nonce binding check (constant time).
    let expected_nonce_hex = trust.nonce_binding.expected_nonce_hex(&expected_binding)?;
    if report.nonce_hex.len() != expected_nonce_hex.len()
        || !constant_time_eq(report.nonce_hex.as_bytes(), expected_nonce_hex.as_bytes())
    {
        return Err(Denial::BindingMismatch);
    }

    // 3. Temporal & collateral freshness checks.
    check_temporal_window(
        report.issued_at_ms,
        report.not_before_ms,
        report.expires_at_ms,
        now_ms,
        trust,
    )?;

    // 4. Overall attestation result status.
    if !trust
        .allowed_evidence_statuses
        .contains(&report.overall_result)
    {
        return Err(Denial::TcbDisallowed);
    }

    // 5. GPU count & duplicate check.
    if report.gpus.is_empty() {
        return Err(Denial::ComponentMissing);
    }
    let gpu_count = u32::try_from(report.gpus.len()).map_err(|_| Denial::ResourceLimit)?;
    if gpu_count < trust.min_gpu_count {
        return Err(Denial::ComponentMissing);
    }
    if trust.max_gpu_count.is_some_and(|max| gpu_count > max)
        || trust
            .expected_gpu_count
            .is_some_and(|expected| gpu_count != expected)
    {
        return Err(Denial::PolicyMismatch);
    }

    report.gpus.sort_by(|a, b| a.device_id.cmp(&b.device_id));
    let mut seen_ids = BTreeSet::new();
    let mut seen_uuids = BTreeSet::new();
    let mut advisories = BTreeSet::new();
    let mut arch_set = BTreeSet::new();
    let mut model_set = BTreeSet::new();
    let mut clique_set = BTreeSet::new();

    for gpu in &report.gpus {
        if !seen_ids.insert(&gpu.device_id) {
            return Err(Denial::Malformed);
        }
        if let Some(uuid) = &gpu.uuid
            && !seen_uuids.insert(uuid)
        {
            return Err(Denial::Malformed);
        }

        // CC mode check (fail closed).
        if gpu.cc_mode == "DEVTOOLS" {
            return Err(Denial::DebugMode);
        }
        if trust.require_cc_mode && gpu.cc_mode != "ON" {
            return Err(Denial::TcbDisallowed);
        }

        // Debug / devtools status check (fail closed).
        if !trust.allow_debug_mode && !is_disabled_debug_status(&gpu.debug_status) {
            return Err(Denial::DebugMode);
        }

        // Active security advisories fail closed.
        if !gpu.advisories.is_empty() {
            return Err(Denial::TcbDisallowed);
        }

        // Secure boot and RIM signature/match posture.
        if trust.require_secboot && !gpu.secboot {
            return Err(Denial::TcbDisallowed);
        }
        if !gpu.rim_signature_verified {
            return Err(Denial::SignatureInvalid);
        }
        if trust.require_rim_matched && !gpu.rim_matched {
            return Err(Denial::MeasurementMismatch);
        }

        // Architecture / model / board allowlists.
        if !trust.allowed_architectures.contains(&gpu.architecture) {
            return Err(Denial::MeasurementMismatch);
        }
        if !trust.allowed_gpu_models.is_empty() && !trust.allowed_gpu_models.contains(&gpu.model) {
            return Err(Denial::MeasurementMismatch);
        }
        if !trust.allowed_board_parts.is_empty() {
            match gpu.board_part.as_deref() {
                Some(bp) if trust.allowed_board_parts.contains(bp) => {}
                _ => return Err(Denial::MeasurementMismatch),
            }
        }

        // VBIOS / driver / RIM measurement digest pins.
        if !trust.allowed_vbios_versions.is_empty() {
            match gpu.vbios_version.as_deref() {
                Some(v) if trust.allowed_vbios_versions.contains(v) => {}
                _ => return Err(Denial::MeasurementMismatch),
            }
        }
        if !trust.allowed_vbios_digests.is_empty() {
            match gpu.vbios_digest.as_deref() {
                Some(d)
                    if hex::is_valid_digest_hex(d) && trust.allowed_vbios_digests.contains(d) => {}
                _ => return Err(Denial::MeasurementMismatch),
            }
        } else if let Some(d) = gpu.vbios_digest.as_deref()
            && !hex::is_valid_digest_hex(d)
        {
            return Err(Denial::Malformed);
        }

        if !trust.allowed_driver_versions.is_empty() {
            match gpu.driver_version.as_deref() {
                Some(v) if trust.allowed_driver_versions.contains(v) => {}
                _ => return Err(Denial::MeasurementMismatch),
            }
        }
        if !trust.allowed_driver_digests.is_empty() {
            match gpu.driver_digest.as_deref() {
                Some(d)
                    if hex::is_valid_digest_hex(d) && trust.allowed_driver_digests.contains(d) => {}
                _ => return Err(Denial::MeasurementMismatch),
            }
        } else if let Some(d) = gpu.driver_digest.as_deref()
            && !hex::is_valid_digest_hex(d)
        {
            return Err(Denial::Malformed);
        }

        if !hex::is_valid_digest_hex(&gpu.rim_digest) {
            return Err(Denial::Malformed);
        }
        if !trust.allowed_rim_digests.is_empty() {
            if (gpu.rim_digest_from_claim || !trust.allow_nras_verified_rim_without_digest)
                && !trust.allowed_rim_digests.contains(&gpu.rim_digest)
            {
                return Err(Denial::MeasurementMismatch);
            }
        } else if !(trust.allow_nras_verified_rim_without_digest
            && report.evidence_format == "nras-detached-eat")
        {
            return Err(Denial::MeasurementMismatch);
        }

        // Multi-GPU topology requirements.
        if let Some(topo) = &trust.topology {
            if let Some(clique) = &gpu.nvlink_clique_id {
                clique_set.insert(clique.as_str());
            } else if topo.require_clique_uniform {
                return Err(Denial::PolicyMismatch);
            }
            if let Some(min_sw) = topo.min_nvswitch_count
                && gpu.nvswitch_count.unwrap_or(0) < min_sw
            {
                return Err(Denial::PolicyMismatch);
            }
            if !topo.allowed_topology_modes.is_empty() {
                match gpu.topology_mode.as_deref() {
                    Some(mode) if topo.allowed_topology_modes.contains(mode) => {}
                    _ => return Err(Denial::PolicyMismatch),
                }
            }
        }

        arch_set.insert(gpu.architecture.as_str());
        model_set.insert(gpu.model.as_str());
        for adv in &gpu.advisories {
            advisories.insert(adv.clone());
        }
    }

    if let Some(topo) = &trust.topology
        && topo.require_clique_uniform
        && clique_set.len() != 1
    {
        return Err(Denial::PolicyMismatch);
    }

    // 6. Normalize claims for BCAP1 policy evaluation.
    let devices_jcs = jcs_bytes(&report.gpus)?;
    let devices_digest_sha256 = hex::encode(&Sha256::digest(&devices_jcs));
    let primary = &report.gpus[0];
    let architectures = arch_set.into_iter().collect::<Vec<_>>().join(",");
    let models = model_set.into_iter().collect::<Vec<_>>().join(",");

    let valid_until_ms = report.expires_at_ms.min(
        report
            .issued_at_ms
            .saturating_add(trust.max_collateral_age_ms),
    );
    if valid_until_ms <= now_ms {
        return Err(Denial::EndorsementsStale);
    }

    let mut measurements = BTreeMap::from([
        ("gpu_count".to_owned(), serde_json::json!(gpu_count)),
        (
            "primary_arch".to_owned(),
            primary.architecture.clone().into(),
        ),
        ("primary_model".to_owned(), primary.model.clone().into()),
        (
            "primary_rim_digest".to_owned(),
            primary.rim_digest.clone().into(),
        ),
        (
            "devices_digest_sha256".to_owned(),
            devices_digest_sha256.into(),
        ),
    ]);
    if let Some(v) = &primary.vbios_digest {
        measurements.insert("primary_vbios_digest".to_owned(), v.clone().into());
    }
    if let Some(d) = &primary.driver_digest {
        measurements.insert("primary_driver_digest".to_owned(), d.clone().into());
    }
    if let Some(v) = &primary.vbios_version {
        measurements.insert("primary_vbios_version".to_owned(), v.clone().into());
    }
    if let Some(d) = &primary.driver_version {
        measurements.insert("primary_driver_version".to_owned(), d.clone().into());
    }

    let component = VerifiedComponent {
        component_id: component_id.to_owned(),
        provider: NVIDIA_CC_V0_PROVIDER.to_owned(),
        evidence_digest: B64Url::from_bytes(&evidence_digest),
        binding_digest: B64Url::from_bytes(&expected_binding),
        platform: BTreeMap::from([
            ("tee".to_owned(), "nvidia-cc".into()),
            ("profile".to_owned(), NVIDIA_CC_V0_PROVIDER.into()),
            ("evidence_format".to_owned(), report.evidence_format.into()),
            ("issuer".to_owned(), report.issuer.into()),
            (
                "nonce_binding".to_owned(),
                trust.nonce_binding.as_str().into(),
            ),
            ("gpu_count".to_owned(), serde_json::json!(gpu_count)),
            ("gpu_architectures".to_owned(), architectures.into()),
            ("gpu_models".to_owned(), models.into()),
            ("cc_mode_enforced".to_owned(), true.into()),
            ("debug_mode".to_owned(), false.into()),
        ]),
        measurements,
        tcb: BTreeMap::from([
            ("overall_result".to_owned(), report.overall_result.into()),
            ("cc_mode".to_owned(), "ON".into()),
            ("dbgstat".to_owned(), "disabled".into()),
            ("secboot".to_owned(), true.into()),
            ("ocsp_status".to_owned(), report.ocsp_status.into()),
            ("iat_ms".to_owned(), report.issued_at_ms.to_string().into()),
            ("exp_ms".to_owned(), report.expires_at_ms.to_string().into()),
        ]),
        advisories: advisories.into_iter().collect(),
        valid_until_ms: U64Decimal::new(&valid_until_ms.to_string())?,
    };
    component.validate()?;
    Ok(component)
}
