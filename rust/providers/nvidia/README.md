# BCAP1 NVIDIA GPU Confidential Computing Provider (`nvidia-cc-v0`)

`binary-attestation-nvidia` implements BCAP1 evidence verification, versioned
policy artifacts, and dual-TEE composition for **NVIDIA Hopper / Blackwell
Confidential Computing** GPUs (H100, H200, B200) running alongside Intel TDX
confidential VMs (`binary-attestation-dstack`).

## Scope

This crate owns:

- `NvidiaGpuPolicyArtifactV1` (`application/vnd.binary.nvidia-gpu-policy+json;version=1`):
  canonical RFC 8785 JCS policy artifact committed to a BCAP1
  `SignedSecuritySnapshot`'s `trustDigest`.
- `NvidiaCcV0Verifier` (provider ID `nvidia-cc-v0`): fail-closed BCAP1
  `EvidenceVerifier` supporting two signed evidence profiles:
  - **NRAS EAT/JWT** (`application/vnd.nvidia.nras.eat+jwt;version=1`): compact
    JWS (`ES384` / `ES256`) issued by NVIDIA Remote Attestation Service and
    verified strictly against pinned JWKs.
  - **Local SPDM/GPU-quote envelope** (`application/vnd.nvidia.spdm-cc-quote+json;version=1`):
    canonical RFC 8785 JCS report signed with either a pinned key or an X.509
    DER certificate chain anchored to pinned NVIDIA RIM root certificates.
- **Dual-TEE composition** (`DstackTdxNvidiaCcRelation`,
  `DualTeePolicyEvaluator`, and behind `--features dstack`,
  `DualTeeSnapshotPlugins` / `verify_dual_tee_bundle`): enforces that BOTH a
  verified `dstack-attest-v0` Intel TDX CPU quote AND verified `nvidia-cc-v0`
  GPU evidence bind independently to the **exact same** BCAP1 challenge
  transcript digest.

This crate does **not** fetch live NRAS tokens, invoke NVML/NVAT/SPDM device
sockets, modify `typescript/` (which remains browser-safe), or trust Atlas
Relay as an attestation root.

## Threat Model & Trust Boundaries

| Boundary | Trusted | Untrusted |
|---|---|---|
| Relying-party verifier | Pinned `SignedSecuritySnapshot`, pinned NRAS JWKs, pinned NVIDIA RIM root CAs, pinned VBIOS/driver/RIM digests, trusted clock | Host OS, hypervisor, CVM guest userspace, GPU driver, carrier/relay, `untrustedMetadata` |
| NRAS EAT/JWT mode | NVIDIA NRAS signing keys (`pinnedJwks`) + exact `allowedIssuers` + pinned RIM/VBIOS/driver digests + OCSP `"good"` status | JWS header key parameters (`jwk`, `jku`, `x5c`, `x5u`, `crit` are rejected), `alg: "none"`, unpinned `kid` |
| Local SPDM/RIM mode | Pinned X.509 root CA DER certificates (`pinnedRimRootCertsDer`) or pinned keys + OCSP validity window + RIM measurement digests | Unanchored chains, expired/not-yet-valid certs, non-CA issuers, unpinned measurements |

### Key Risks Mitigated

1. **Unverified or spoofed signer**: JWS verification forbids `alg: "none"`,
   rejects algorithm confusion (`alg` must match the pinned JWK curve), and
   rejects header-embedded key fields (`jwk`/`jku`/`x5c`/`x5u`/`crit`).
2. **Stale / replayed evidence**: Every token must match the fresh BCAP1
   challenge transcript binding digest (constant-time), satisfy
   `iat >= minCollateralIssuedMs`, `now_ms - iat <= maxCollateralAgeMs`,
   `now_ms < exp`, and (when present) `nbf <= now_ms + skew` and OCSP `"good"`.
3. **CC-off or debug/devtools GPU**: `NvidiaGpuPolicyArtifactV1` refuses to
   compile if `requireCcMode` is `false`, `allowDebugMode` is `true`,
   `requireSecboot` is `false`, or `requireRimMatched` is `false`. Evidence
   with `cc_mode != "ON"`, `cc_mode == "DEVTOOLS"`, or non-disabled `dbgstat`
   fails closed (`tcb_disallowed` / `debug_mode`).
4. **Firmware / driver / hardware downgrade**: Architecture, optional GPU model
   and board part, VBIOS/driver versions & digests, and required RIM digests are
   matched strictly against the snapshot-pinned allowlists.
5. **GPU duplication / topology downgrade**: Duplicate `device_id` or GPU `uuid`
   values are rejected as `malformed` so a single H100 cannot be counted twice.
   `minGpuCount`, `maxGpuCount`, `expectedGpuCount`, and optional
   `requireNvlinkTopology` (clique uniformity, min NVSwitch count, allowed
   topology modes) are enforced fail-closed.

## Nonce Binding to the BCAP1 Challenge Transcript

BCAP1 computes a 64-byte challenge transcript digest:

```text
expected_binding = SHA-512("BINARY-BCAP1-CHALLENGE\0" || length_delimited_fields)
```

`NvidiaGpuPolicyArtifactV1.nonceBinding` selects how GPU evidence commits to
`expected_binding`:

- **`bcap1-provider-sha256` (default):**
  `nonce_hex = hex_lower(provider_binding_digest("nvidia-cc-v0", &expected_binding))`
  (64 lowercase hex characters / 32 bytes). This fits NVIDIA NRAS's 32-byte
  `eat_nonce` constraint while remaining domain-separated and collision-bound
  to the complete BCAP1 challenge transcript.
- **`bcap1-transcript-sha512`:**
  `nonce_hex = hex_lower(&expected_binding)` (128 lowercase hex characters / 64
  bytes). Used when an evidence producer or local SPDM quote binds directly to
  the full SHA-512 transcript digest.

In both modes, nonce comparison is constant-time and `VerifiedComponent.binding_digest`
always carries the full 64-byte `expected_binding` so `CoreVerifier`'s
direct-binding reachability rule accepts the component only when it commits to
the exact challenge.

## Dual-TEE Composition (`dstack-tdx` + `nvidia-gpu-cc`)

In a Phala dstack TDX + NVIDIA GPU CVM, a relying party must prevent
**mix-and-match** and **unattested GPU attach** attacks:

- An attacker must not pair a fresh CPU TDX quote with a GPU EAT token from a
  different challenge or host.
- An attacker must not omit GPU evidence when the policy requires GPU CC.
- An attacker must not attach an unattested or non-CC GPU alongside a valid TDX
  CVM.

`DstackTdxNvidiaCcRelation` (`dstack-tdx-nvidia-cc-v1`) and
`DualTeePolicyEvaluator` enforce all of the following:

1. Exact component presence: one `dstack-attest-v0` parent, one `nvidia-cc-v0`
   GPU component, and (when `require_subject_key = true`) one
   `dstack-subject-key-v0` child linked via `dstack-subject-key-brc100-v1`.
2. **Same transcript digest**: both `cpu.binding_digest` AND
   `gpu.binding_digest` must equal `challenge.binding_digest()` (constant-time).
   Unlike the dstack subject-key child (whose own binding digest is zero and
   relies solely on the KMS relation edge), the GPU component must prove
   independent freshness over the same challenge.
3. **Both TEEs hardened**: `td_debug == false` on CPU, `debug_mode == false` and
   `cc_mode_enforced == true` on GPU.
4. **Snapshot coherence**: both the CPU policy and GPU policy must match the
   same `SignedSecuritySnapshot` (`securityEpoch`, `policyId`, `policyDigest`,
   `trustDigest`).
5. **Validity capping**: resulting `VerifiedClaims.valid_until_ms` is capped at
   `min(cpu_valid_until_ms, gpu_valid_until_ms, challenge_expiry, snapshot_expiry)`.

## Denial Code Mapping

| Failure condition | BCAP1 `Denial` |
|---|---|
| Malformed JSON/JWS/DER, trailing bytes, non-canonical hex/base64url, duplicate device IDs/UUIDs, `iat >= exp` | `malformed` |
| Oversized evidence, header, cert chain, or GPU count > 64 | `resource_limit` |
| Missing/unknown `kid`, untrusted issuer, unpinned X.509 root, non-CA issuer | `root_untrusted` |
| `alg: "none"`, alg/curve mismatch, bad ES384/ES256 signature, RIM sig invalid | `signature_invalid` |
| Nonce mismatch, CPU/GPU binding digest mismatch | `binding_mismatch` |
| Missing/expired/future `iat`/`nbf`/`exp`, stale OCSP, expired X.509 cert | `endorsements_stale` |
| Missing required cert-chain / OCSP status / unfetched RIM | `endorsements_missing` |
| OCSP or cert status `"revoked"` | `revoked` |
| `cc_mode != "ON"`, `secboot == false`, `overall_att_result == false` | `tcb_disallowed` |
| `cc_mode == "DEVTOOLS"`, `dbgstat` enabled, `debug_mode == true` | `debug_mode` |
| Wrong arch/model/board/VBIOS/driver/RIM digest, `measres != success` | `measurement_mismatch` |
| Missing GPU/CPU/subject-key component or `gpu_count < minGpuCount` | `component_missing` |
| `gpu_count` mismatch, topology violation, extra unexpected components | `policy_mismatch` |
| Unsafe policy (`requireCcMode: false`, `allowDebugMode: true`, empty pins) | `verifier_unavailable` |

## Open Hardware / Live-NRAS Integration Notes (Follow-Up)

1. **Live NRAS v3/v4 envelope adapter**: NRAS `/v3/attest/gpu` and `/v4/attest/gpu`
   return a JSON array containing an overall JWT plus per-GPU remote JWTs. A
   host-side collector/producer should extract the overall EAT/JWT (or verify
   each detached per-GPU JWT and attach as separate components) and verify
   against NVIDIA's live JWKS (`https://nras.attestation.nvidia.com/.well-known/jwks.json`)
   pinned via a fresh `SignedSecuritySnapshot`.
2. **Real SPDM / NVML evidence capture**: Add checked-in hardware captures from
   a Phala dstack TDX + H100/H200/B200 CC CVM (analogous to
   `rust/providers/dstack/tests/fixtures/dstack-0.5.9-prod/`) once live GPU CC
   hardware access is provisioned.
3. **RTMR3 `gpu-policy-hash` cross-check**: `vectors/bcap1-dstack-gpu-policy-jcs.json`
   already locks the `dstack-tdx-rtmr3-nvidia-boottime-v1` RTMR3 event order
   (`compose-hash`, optional `init-script-hash`, `gpu-policy-hash`,
   `instance-id`, `boot-mr-done`, optional `os-image-hash`, `gpu-attestation`,
   `key-provider`). A future `dstack` release can expose the measured
   `gpu_policy_hash` and `gpu_attestation` digests on `VerifiedComponent.measurements`
   so `DualTeePolicyEvaluator` can cross-check the GPU policy digest directly
   against Intel TDX RTMR3.
4. **Live OCSP response signature verification**: Today `nvidia-cc-v0` validates
   the OCSP status and freshness fields reported inside NRAS EAT claims or the
   signed local SPDM envelope. Verifying raw DER OCSP responses (`BasicOCSPResponse`)
   directly offline belongs in a follow-up once live GPU SPDM captures are added.
5. **Versioned vectors**: Before shipping `nvidia-cc-v0` as a cross-language
   contract with TypeScript/other relying parties, add new versioned JSON
   schemas/vectors (without mutating existing released A0/A1 vectors).
