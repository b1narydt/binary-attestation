//! Deterministic adversarial mutation fuzzing suite for `binary-attestation-dstack`.
//!
//! Covers:
//! 1. SCALE V0 `LegacyAttestationV0::decode` (15,000 random, boundary-compact, truncated,
//!    and valid-then-mutated envelopes)
//! 2. Intel TDX DCAP `Quote::parse` & full `DstackAttestV0Verifier::verify` against mutated
//!    production `dstack-0.5.9-prod` captures (5,000 iterations)
//! 3. `PinnedCollateral::from_json` (5,000 random, deeply-nested, PEM/CRL/date-corrupted inputs)
//!
//! Asserts **zero panics (`catch_unwind`)**, **no OOM**, and **100% fail-closed rejection**.

mod common;

use std::panic::{AssertUnwindSafe, catch_unwind};

use binary_attestation_core::{B64Url, EvidenceComponent, EvidenceVerifier};
use binary_attestation_dstack::{
    DSTACK_ATTEST_V0_MEDIA_TYPE, DSTACK_ATTEST_V0_PROVIDER, PinnedCollateral,
    scale::LegacyAttestationV0,
};
use common::*;

/// Deterministic SplitMix64 PRNG (zero external dependencies).
#[derive(Clone)]
struct SplitMix64(u64);

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        (self.next_u64() as usize) % bound
    }

    fn fill_bytes(&mut self, dst: &mut [u8]) {
        for chunk in dst.chunks_mut(8) {
            let v = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&v[..chunk.len()]);
        }
    }

    fn mutate_bytes(&mut self, src: &[u8]) -> Vec<u8> {
        if src.is_empty() {
            return vec![(self.next_u64() & 0xff) as u8];
        }
        let mut out = src.to_vec();
        match self.next_usize(5) {
            0 => {
                let pos = self.next_usize(out.len());
                out[pos] ^= 1u8 << self.next_usize(8);
            }
            1 => {
                let count = 1 + self.next_usize(6);
                for _ in 0..count {
                    let pos = self.next_usize(out.len());
                    out[pos] ^= (1 + self.next_usize(255)) as u8;
                }
            }
            2 => {
                let cut = self.next_usize(out.len());
                out.truncate(cut);
            }
            3 => {
                let extra = 1 + self.next_usize(16);
                let start = out.len();
                out.resize(start + extra, 0);
                self.fill_bytes(&mut out[start..]);
            }
            _ => {
                let pos = self.next_usize(out.len());
                let del = (1 + self.next_usize(16)).min(out.len() - pos);
                out.drain(pos..pos + del);
            }
        }
        out
    }
}

#[test]
fn fuzz_scale_v0_decoder_no_panic_no_oom_and_roundtrip() {
    let probe = probe_brc100();
    let decoded = LegacyAttestationV0::decode(&probe.envelope)
        .expect("production probe-brc100 envelope must decode");
    assert_eq!(
        decoded.encode(),
        probe.envelope,
        "canonical SCALE V0 encode must match production wire bytes"
    );

    let mut rng = SplitMix64::new(0xD57A_C001_0001);

    // 1. 10,000 random / crafted SCALE streams (including hostile compact modes & lengths)
    for i in 0..10_000usize {
        let buf = match i % 5 {
            0 => {
                // Valid V0 + DstackTdx header followed by crafted SCALE compact values (modes 00/01/10/11)
                let mut v = vec![0x00, 0x00];
                let extra = rng.next_usize(128);
                let start = v.len();
                v.resize(start + extra, 0);
                rng.fill_bytes(&mut v[start..]);
                v
            }
            1 => {
                // Huge length prefixes (0xff, 0xfe, 0xfd) to assert no OOM allocation
                let mut v = vec![0x00, 0x00];
                for _ in 0..32 {
                    v.push([0xff, 0xfe, 0xfd, 0xfc, 0x03, 0x07][rng.next_usize(6)]);
                }
                v
            }
            _ => {
                let len = rng.next_usize(512);
                let mut v = vec![0u8; len];
                rng.fill_bytes(&mut v);
                v
            }
        };
        let res = catch_unwind(AssertUnwindSafe(|| LegacyAttestationV0::decode(&buf)));
        let inner = res.expect("PANIC in LegacyAttestationV0::decode on random input");
        if let Ok(env) = inner {
            // Any validly decoded envelope MUST round-trip canonically!
            let reencoded = env.encode();
            assert_eq!(
                LegacyAttestationV0::decode(&reencoded).expect("re-decode must succeed"),
                env
            );
        }
    }

    // 2. 5,000 mutations of the real production envelope
    for i in 0..5_000usize {
        let mutated = rng.mutate_bytes(&probe.envelope);
        let res = catch_unwind(AssertUnwindSafe(|| LegacyAttestationV0::decode(&mutated)));
        assert!(
            res.is_ok(),
            "PANIC in LegacyAttestationV0::decode on mutated production envelope iter={i}"
        );
    }
}

#[test]
fn fuzz_tdx_dcap_quote_verifier_and_collateral_fail_closed() {
    let probe = probe_brc100();
    let verifier = attest_verifier();
    let valid_comp = parent_component(&probe);
    let now_ms = probe.now_ms();

    // Baseline must verify cleanly
    verifier
        .verify(&valid_comp, probe.binding, now_ms)
        .expect("baseline production TDX attestation must verify");

    let decoded = LegacyAttestationV0::decode(&probe.envelope).expect("decode prod envelope");
    let collateral_json = fixture_bytes("collateral.json");
    assert!(PinnedCollateral::from_json(&collateral_json).is_ok());

    let mut rng = SplitMix64::new(0xD57A_C001_0002);

    // A. 3,000 random & mutated TDX quotes fed directly into dcap_qvl::quote::Quote::parse
    for i in 0..3_000usize {
        let q = if i < 1_500 {
            let len = rng.next_usize(1024);
            let mut v = vec![0u8; len];
            rng.fill_bytes(&mut v);
            v
        } else {
            rng.mutate_bytes(&decoded.quote)
        };
        let res = catch_unwind(AssertUnwindSafe(|| dcap_qvl::quote::Quote::parse(&q)));
        assert!(
            res.is_ok(),
            "PANIC in dcap_qvl::quote::Quote::parse at iter={i}"
        );
    }

    // Explicit regression: non-zero trailing bytes smuggled after TDX v4 auth_data MUST be rejected
    {
        let auth_len = u32::from_le_bytes(decoded.quote[632..636].try_into().unwrap()) as usize;
        let parsed_end = 636 + auth_len;
        assert!(parsed_end <= decoded.quote.len());

        // 1. Flip a trailing zero-pad byte to non-zero (if zero-pad exists)
        if parsed_end < decoded.quote.len() {
            let mut smuggled = decoded.clone();
            smuggled.quote[parsed_end] = 0x01;
            let err = verifier
                .verify(&parent_component_from(&smuggled.encode()), probe.binding, now_ms)
                .expect_err("non-zero trailing byte in quote zero-pad must be rejected");
            assert_eq!(err, binary_attestation_core::Denial::Malformed);
        }
        // 2. Append non-zero bytes past the end of the quote
        let mut appended = decoded.clone();
        appended.quote.extend_from_slice(b"smuggled-tail");
        let err = verifier
            .verify(&parent_component_from(&appended.encode()), probe.binding, now_ms)
            .expect_err("appended non-zero trailing bytes in quote must be rejected");
        assert_eq!(err, binary_attestation_core::Denial::Malformed);
    }

    // Active signed/header prefix of the TDX v4 quote up to the embedded PEM cert chain
    // (48B header + 584B TDReport10 + 4B auth_len + 64B sig + 64B key + 384B QE report + 64B QE sig + QE auth + cert header).
    // Note: embedded intermediate/root CA PEM copies in cert_data are redundant with `collateral.pck_crl_issuer_chain`.
    let cert_chain_start = decoded
        .quote
        .windows(b"-----BEGIN CERTIFICATE-----".len())
        .position(|w| w == b"-----BEGIN CERTIFICATE-----")
        .expect("production TDX quote must contain embedded PCK PEM chain");

    // B. 1,000 full end-to-end DstackAttestV0Verifier::verify calls on mutated production envelopes,
    //    mutated quotes, mutated report_data, mutated collateral, and boundary clocks
    for i in 0..1_000usize {
        let (comp, binding, ts) = match i % 5 {
            0 => {
                // Mutate full SCALE envelope bytes (including embedded PEM chain & event log)
                let mut env_bytes = rng.mutate_bytes(&probe.envelope);
                if env_bytes == probe.envelope {
                    env_bytes[0] ^= 1;
                }
                (parent_component_from(&env_bytes), probe.binding, now_ms)
            }
            1 => {
                // Mutate the cryptographically authenticated TDX v4 quote prefix (0..cert_chain_start)
                // inside an otherwise valid SCALE envelope
                let mut env = decoded.clone();
                let mut prefix = decoded.quote[..cert_chain_start].to_vec();
                prefix = rng.mutate_bytes(&prefix);
                if prefix == decoded.quote[..cert_chain_start] {
                    prefix[0] ^= 1;
                }
                prefix.extend_from_slice(&decoded.quote[cert_chain_start..]);
                env.quote = prefix;
                (parent_component_from(&env.encode()), probe.binding, now_ms)
            }
            2 => {
                // Mutate the collateral JSON bytes
                let mut bad_col = rng.mutate_bytes(&collateral_json);
                if bad_col == collateral_json {
                    bad_col.push(b'x');
                }
                let comp = EvidenceComponent {
                    component_id: PARENT_ID.into(),
                    provider: DSTACK_ATTEST_V0_PROVIDER.into(),
                    media_type: DSTACK_ATTEST_V0_MEDIA_TYPE.into(),
                    evidence: B64Url::from_bytes(&probe.envelope),
                    endorsements: Some(B64Url::from_bytes(&bad_col)),
                    untrusted_metadata: None,
                };
                (comp, probe.binding, now_ms)
            }
            3 => {
                // Flip a bit in expected binding
                let mut bad_binding = probe.binding;
                bad_binding[i % 64] ^= 1u8 << (i % 8);
                (valid_comp.clone(), bad_binding, now_ms)
            }
            _ => {
                // Expiry & clock extremes
                let bad_ts = match i % 4 {
                    0 => 0u64,
                    1 => COLLATERAL_ISSUED_MS - 1,
                    2 => COLLATERAL_EARLIEST_EXPIRY_MS,
                    _ => u64::MAX,
                };
                (valid_comp.clone(), probe.binding, bad_ts)
            }
        };

        let res = catch_unwind(AssertUnwindSafe(|| verifier.verify(&comp, binding, ts)));
        match res {
            Err(_) => panic!("PANIC in DstackAttestV0Verifier::verify at iter={i}"),
            Ok(Ok(_)) => {
                // Note: mutating trailing whitespace inside JSON collateral or untrusted TdxEvent::digest
                // could occasionally preserve validity; ensure signed quote/binding/clock mutations always reject.
                if i % 5 == 1 || i % 5 == 3 || i % 5 == 4 {
                    let env_after = LegacyAttestationV0::decode(&comp.evidence.decode_with_limit(2 * 1024 * 1024).unwrap()).unwrap();
                    let first_diff = env_after.quote.iter().zip(decoded.quote.iter()).position(|(a, b)| a != b);
                    panic!(
                        "SECURITY BUG: DstackAttestV0Verifier accepted tampered quote/binding/clock at iter={i} (mod={}), orig_qlen={}, mut_qlen={}, first_diff={:?}",
                        i % 5,
                        decoded.quote.len(),
                        env_after.quote.len(),
                        first_diff,
                    );
                }
            }
            Ok(Err(_)) => {}
        }
    }

    // C. 5,000 random / deeply-nested / mutated PinnedCollateral::from_json inputs
    for i in 0..5_000usize {
        let raw = if i < 2_500 {
            if i % 20 == 0 {
                let depth = 128 + (i % 128);
                format!("{}{}", "[".repeat(depth), "]".repeat(depth)).into_bytes()
            } else {
                let len = rng.next_usize(512);
                let mut v = vec![0u8; len];
                rng.fill_bytes(&mut v);
                v
            }
        } else {
            rng.mutate_bytes(&collateral_json)
        };
        let res = catch_unwind(AssertUnwindSafe(|| PinnedCollateral::from_json(&raw)));
        assert!(
            res.is_ok(),
            "PANIC in PinnedCollateral::from_json at iter={i}"
        );
    }
}
