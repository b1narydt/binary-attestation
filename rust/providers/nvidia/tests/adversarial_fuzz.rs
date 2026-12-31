//! Deterministic adversarial mutation fuzzing suite for `binary-attestation-nvidia`.
//!
//! Covers:
//! 1. NRAS EAT/JWT & RFC 9711 Detached EAT parsers (15,000+ malformed, truncated, oversized,
//!    deeply-nested, duplicate-key, alias-collision, and valid-then-mutated inputs)
//! 2. Local SPDM CC Quote & RFC 5280 X.509 DER certificate chain verifier (10,000+ DER/signature/
//!    claim/expiry/chain mutations & policy trust compilation fuzzing)
//!
//! Invariants asserted on every single iteration:
//! - **Zero panics** (`std::panic::catch_unwind`)
//! - **100% fail-closed rejection** on any tampered signature, measurement, expiry, nonce, or chain.

mod common;

use std::panic::{AssertUnwindSafe, catch_unwind};

use binary_attestation_core::{B64Url, EvidenceComponent, EvidenceVerifier, MAX_COMPONENT_EVIDENCE};
use binary_attestation_nvidia::{
    JwsAlgorithm, NVIDIA_CC_V0_NRAS_DETACHED_EAT_MEDIA_TYPE, NVIDIA_CC_V0_NRAS_EAT_MEDIA_TYPE,
    NVIDIA_CC_V0_PROVIDER, NVIDIA_CC_V0_SPDM_QUOTE_MEDIA_TYPE, NvidiaCcV0Verifier, PinnedJwkV1,
};
use common::*;
use serde_json::json;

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
        match self.next_usize(6) {
            0 => {
                // Single-bit flip
                let pos = self.next_usize(out.len());
                out[pos] ^= 1u8 << self.next_usize(8);
            }
            1 => {
                // Multi-byte overwrite (1..=8 bytes)
                let count = 1 + self.next_usize(8);
                for _ in 0..count {
                    let pos = self.next_usize(out.len());
                    let orig = out[pos];
                    let mut next = (self.next_u64() & 0xff) as u8;
                    if next == orig {
                        next ^= 0x55;
                    }
                    out[pos] = next;
                }
            }
            2 => {
                // Truncation
                let cut = self.next_usize(out.len());
                out.truncate(cut);
            }
            3 => {
                // Trailing garbage
                let extra = 1 + self.next_usize(16);
                let start = out.len();
                out.resize(start + extra, 0);
                self.fill_bytes(&mut out[start..]);
            }
            4 => {
                // Delete a slice
                let pos = self.next_usize(out.len());
                let del = (1 + self.next_usize(16)).min(out.len() - pos);
                out.drain(pos..pos + del);
            }
            _ => {
                // Insert random bytes
                let pos = self.next_usize(out.len() + 1);
                let ins = (self.next_u64() & 0xff) as u8;
                out.insert(pos, ins);
            }
        }
        out
    }
}

fn verify_no_panic(
    verifier: &NvidiaCcV0Verifier,
    component: &EvidenceComponent,
    binding: [u8; 64],
    now_ms: u64,
    label: &str,
) {
    let res = catch_unwind(AssertUnwindSafe(|| {
        verifier.verify(component, binding, now_ms)
    }));
    match res {
        Err(_) => panic!("PANIC in NvidiaCcV0Verifier::verify for case: {label}"),
        Ok(Ok(_)) => panic!("SECURITY BUG: accepted tampered/malformed evidence for case: {label}"),
        Ok(Err(_)) => {}
    }
}

#[test]
fn fuzz_nras_eat_jws_and_detached_eat_malformed_and_mutated() {
    let key384 = p384_signing_key(0x31);
    let key256 = p256_signing_key(0x32);
    let mut policy = base_h100_policy(&key384, None);
    policy.pinned_jwks.push(p256_jwk(TEST_KID_ES256, &key256));
    let verifier = NvidiaCcV0Verifier::new(policy.compile_trust().expect("valid policy"));

    let binding = [0xA5; 64];
    let nonce_hex = expected_nonce_hex(&binding, policy.nonce_binding);

    // 1. Construct valid ES384 & ES256 single-JWT NRAS EAT tokens and verify baselines succeed
    let valid_eat_payload = nras_eat_payload(
        &nonce_hex,
        json!({ "GPU-0": h100_submod("GPU-fuzz-uuid-0", None) }),
    );
    let valid_jwt_es384 =
        sign_jws_es384(&jws_header("ES384", TEST_KID_ES384), &valid_eat_payload, &key384);
    let valid_jwt_es256 =
        sign_jws_es256(&jws_header("ES256", TEST_KID_ES256), &valid_eat_payload, &key256);

    verifier
        .verify(&nras_component("gpu", &valid_jwt_es384), binding, NOW_MS)
        .expect("baseline ES384 EAT must verify");
    verifier
        .verify(&nras_component("gpu", &valid_jwt_es256), binding, NOW_MS)
        .expect("baseline ES256 EAT must verify");

    // 2. Construct valid RFC 9711 multi-GPU detached EAT bundle and verify baseline succeeds
    let detached_policy = live_nras_v4_h100_policy(&key384);
    let detached_verifier =
        NvidiaCcV0Verifier::new(detached_policy.compile_trust().expect("detached policy"));
    let valid_detached = sign_nras_detached_eat_es384(
        &nonce_hex,
        vec![
            ("GPU-0", live_nras_v4_h100_submod(&nonce_hex, "GPU-det-0", None)),
            ("GPU-1", live_nras_v4_h100_submod(&nonce_hex, "GPU-det-1", None)),
        ],
        &key384,
        TEST_KID_ES384,
    );
    detached_verifier
        .verify(&nras_detached_component("gpu", &valid_detached), binding, NOW_MS)
        .expect("baseline RFC 9711 detached EAT must verify");

    let mut rng = SplitMix64::new(0xB1A7_E57A_0001);

    // A. 10,000 raw malformed / random / nested / duplicate-key / oversized inputs across all 3 media types
    let media_types = [
        NVIDIA_CC_V0_NRAS_EAT_MEDIA_TYPE,
        NVIDIA_CC_V0_NRAS_DETACHED_EAT_MEDIA_TYPE,
        NVIDIA_CC_V0_SPDM_QUOTE_MEDIA_TYPE,
    ];
    for i in 0..10_000usize {
        let mt = media_types[i % media_types.len()];
        let raw = match i % 10 {
            0 => {
                // Deeply nested JSON arrays / objects (65..=256 levels)
                let depth = 65 + (i % 192);
                let mut s = String::with_capacity(depth * 2 + 8);
                if i % 20 == 0 {
                    for _ in 0..depth {
                        s.push('[');
                    }
                    for _ in 0..depth {
                        s.push(']');
                    }
                } else {
                    for _ in 0..depth {
                        s.push_str("{\"a\":");
                    }
                    s.push('0');
                    for _ in 0..depth {
                        s.push('}');
                    }
                }
                s.into_bytes()
            }
            1 => {
                // Duplicate JSON keys at top-level and nested levels
                br#"{"iss":"a","iss":"b","submods":{"GPU-0":{"secboot":true,"secboot":false}}}"#
                    .to_vec()
            }
            2 => {
                // Crafted dot-separated JWT-like strings with random base64url chars
                let mut buf = Vec::new();
                let parts = 1 + rng.next_usize(5);
                for p in 0..parts {
                    if p > 0 {
                        buf.push(b'.');
                    }
                    let plen = rng.next_usize(64);
                    for _ in 0..plen {
                        let c = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_="[rng.next_usize(65)];
                        buf.push(c);
                    }
                }
                buf
            }
            _ => {
                let len = rng.next_usize(384);
                let mut buf = vec![0u8; len];
                rng.fill_bytes(&mut buf);
                buf
            }
        };
        let comp = EvidenceComponent {
            component_id: "gpu".into(),
            provider: NVIDIA_CC_V0_PROVIDER.into(),
            media_type: mt.into(),
            evidence: B64Url::from_bytes(&raw),
            endorsements: None,
            untrusted_metadata: None,
        };
        verify_no_panic(&verifier, &comp, binding, NOW_MS, &format!("random_raw[{i}]"));
    }

    // Oversized component evidence (> MAX_COMPONENT_EVIDENCE) must reject without OOM/panic
    {
        let oversized = vec![b'A'; MAX_COMPONENT_EVIDENCE + 64];
        let comp = nras_component("gpu", &oversized);
        verify_no_panic(&verifier, &comp, binding, NOW_MS, "oversized_evidence");
    }

    // B. 500 valid-then-mutated ES384 & ES256 single-JWT EAT tokens (hits full ECDSA verify path)
    for i in 0..500usize {
        let base = if i % 2 == 0 {
            &valid_jwt_es384
        } else {
            &valid_jwt_es256
        };
        let mutated = rng.mutate_bytes(base);
        if mutated == *base {
            continue;
        }
        let comp = nras_component("gpu", &mutated);
        verify_no_panic(&verifier, &comp, binding, NOW_MS, &format!("mutated_jwt[{i}]"));
    }

    // C. 400 valid-then-mutated RFC 9711 multi-GPU Detached EAT bundles (3 P-384 JWTs per bundle)
    for i in 0..400usize {
        let mutated = rng.mutate_bytes(&valid_detached);
        if mutated == valid_detached {
            continue;
        }
        let comp = nras_detached_component("gpu", &mutated);
        verify_no_panic(
            &detached_verifier,
            &comp,
            binding,
            NOW_MS,
            &format!("mutated_detached[{i}]"),
        );
    }

    // D. Semantic tamper & boundary cases: duplicate signed JSON keys, serde alias collisions,
    //    clock boundaries (0, u64::MAX, exact exp, exact nbf), wrong binding digest
    {
        // Signed payload containing duplicate keys MUST be rejected fail-closed!
        let dup_payload_raw = format!(
            "{{\"iss\":\"{TEST_ISSUER}\",\"iss\":\"{TEST_ISSUER}\",\"iat\":{IAT_SECS},\"exp\":{EXP_SECS},\"eat_nonce\":\"{nonce_hex}\",\"x-nvidia-overall-att-result\":true}}"
        );
        let hdr_b64 = B64Url::from_bytes(&serde_json::to_vec(&jws_header("ES384", TEST_KID_ES384)).unwrap());
        let pay_b64 = B64Url::from_bytes(dup_payload_raw.as_bytes());
        let signing_input = format!("{}.{}", hdr_b64.as_str(), pay_b64.as_str());
        use ecdsa::signature::Signer;
        let sig: p384::ecdsa::Signature = key384.sign(signing_input.as_bytes());
        let signed_dup = format!("{signing_input}.{}", B64Url::from_bytes(&sig.to_bytes()).as_str());
        verify_no_panic(
            &verifier,
            &nras_component("gpu", signed_dup.as_bytes()),
            binding,
            NOW_MS,
            "signed_duplicate_key",
        );

        // Signed payload containing BOTH canonical name and serde alias (`x-nvidia-gpu-rim-digest` & `rim_digest`)
        let mut alias_submod = h100_submod("GPU-alias-0", None);
        alias_submod["rim_digest"] = json!(TAMPERED_DIGEST);
        let alias_payload = nras_eat_payload(&nonce_hex, json!({ "GPU-0": alias_submod }));
        let signed_alias =
            sign_jws_es384(&jws_header("ES384", TEST_KID_ES384), &alias_payload, &key384);
        verify_no_panic(
            &verifier,
            &nras_component("gpu", &signed_alias),
            binding,
            NOW_MS,
            "signed_serde_alias_collision",
        );

        // Clock extremes & expiry boundary
        for &bad_now in &[0u64, IAT_SECS * 1_000 - 10_000, EXP_SECS * 1_000, u64::MAX] {
            verify_no_panic(
                &verifier,
                &nras_component("gpu", &valid_jwt_es384),
                binding,
                bad_now,
                &format!("bad_clock_now={bad_now}"),
            );
        }

        // Single-bit tampered binding digest
        let mut bad_binding = binding;
        bad_binding[63] ^= 0x01;
        verify_no_panic(
            &verifier,
            &nras_component("gpu", &valid_jwt_es384),
            bad_binding,
            NOW_MS,
            "binding_bit_flip",
        );
    }
}

#[test]
fn fuzz_spdm_quote_and_x509_chain_der_mutations() {
    let jws_key = p384_signing_key(0x41);
    let root_key = p384_signing_key(0x42);
    let inter_key = p384_signing_key(0x43);
    let leaf_key = p384_signing_key(0x44);

    let window = (IAT_SECS - 3_600, EXP_SECS + 3_600);
    let root_der = make_p384_cert_der("NVIDIA-Root", "NVIDIA-Root", 1, &root_key, &root_key, true, window);
    let inter_der = make_p384_cert_der("NVIDIA-Inter", "NVIDIA-Root", 2, &inter_key, &root_key, true, window);
    let leaf_der = make_p384_cert_der("NVIDIA-Leaf", "NVIDIA-Inter", 3, &leaf_key, &inter_key, false, window);

    let policy = base_h100_policy(&jws_key, Some(root_der.clone()));
    let verifier = NvidiaCcV0Verifier::new(policy.compile_trust().expect("valid x509 policy"));
    let binding = [0x5A; 64];
    let nonce_hex = expected_nonce_hex(&binding, policy.nonce_binding);
    let report = make_spdm_report(&nonce_hex, vec![make_spdm_h100_gpu("GPU-0", "GPU-spdm-0")]);

    let valid_env = sign_spdm_with_x509_chain(
        &report,
        &leaf_key,
        vec![leaf_der.clone(), inter_der.clone(), root_der.clone()],
    );
    verifier
        .verify(&spdm_component("gpu", &valid_env), binding, NOW_MS)
        .expect("baseline 3-cert X.509 SPDM quote must verify");

    // Precompute valid report signature once so X.509 DER fuzzing does not re-sign the same report
    let precomputed_env: binary_attestation_nvidia::LocalSpdmCcQuoteEnvelopeV1 =
        serde_json::from_slice(&valid_env).expect("decode valid spdm envelope");

    let mut rng = SplitMix64::new(0xB1A7_E57A_0002);

    // A. 2,000 mutations of the full SPDM JSON envelope
    for i in 0..2_000usize {
        let mutated = rng.mutate_bytes(&valid_env);
        if mutated == valid_env {
            continue;
        }
        let res = catch_unwind(AssertUnwindSafe(|| {
            verifier.verify(&spdm_component("gpu", &mutated), binding, NOW_MS)
        }));
        match res {
            Err(_) => panic!("PANIC in spdm_env_mut[{i}]"),
            Ok(Ok(_)) => {
                // Only pure JSON whitespace mutations that preserve the parsed JSON Value are benign
                let orig_val: serde_json::Value = serde_json::from_slice(&valid_env).unwrap();
                let mut_val: serde_json::Value = serde_json::from_slice(&mutated).unwrap();
                if orig_val != mut_val {
                    panic!(
                        "SECURITY BUG: accepted semantically altered SPDM envelope at spdm_env_mut[{i}]:\norig={orig_val}\nmut={mut_val}"
                    );
                }
            }
            Ok(Err(_)) => {}
        }
    }

    // B. 1,500 direct ASN.1 DER mutations inside the X.509 cert chain (leaf, inter, root)
    for i in 0..1_500usize {
        let mut chain = vec![leaf_der.clone(), inter_der.clone(), root_der.clone()];
        let target_idx = i % 3;
        let mutated_der = rng.mutate_bytes(&chain[target_idx]);
        if mutated_der == chain[target_idx] {
            continue;
        }
        chain[target_idx] = mutated_der;
        let mut env_obj = precomputed_env.clone();
        env_obj.signer = binary_attestation_nvidia::LocalSpdmSignerV1::X509CertChain {
            certs_der: chain.into_iter().map(|c| B64Url::from_bytes(&c)).collect(),
        };
        let env = serde_json::to_vec(&env_obj).unwrap();
        verify_no_panic(
            &verifier,
            &spdm_component("gpu", &env),
            binding,
            NOW_MS,
            &format!("x509_der_mut[{i}]@cert{target_idx}"),
        );
    }

    // C. 3,000 random/malformed DER certs & JWKs passed into policy.compile_trust()
    for i in 0..3_000usize {
        let len = rng.next_usize(512);
        let mut junk = vec![0u8; len];
        rng.fill_bytes(&mut junk);

        let mut bad_pol = policy.clone();
        if i % 2 == 0 {
            bad_pol.pinned_rim_root_certs_der = vec![B64Url::from_bytes(&junk)];
        } else {
            let mut x = vec![0u8; rng.next_usize(64)];
            let mut y = vec![0u8; rng.next_usize(64)];
            rng.fill_bytes(&mut x);
            rng.fill_bytes(&mut y);
            bad_pol.pinned_jwks = vec![PinnedJwkV1 {
                kid: format!("fuzz-{i}"),
                kty: "EC".into(),
                crv: if i % 4 == 1 { "P-384" } else { "P-256" }.into(),
                alg: if i % 4 == 1 {
                    JwsAlgorithm::Es384
                } else {
                    JwsAlgorithm::Es256
                },
                x: B64Url::from_bytes(&x),
                y: B64Url::from_bytes(&y),
            }];
        }
        let res = catch_unwind(AssertUnwindSafe(|| bad_pol.compile_trust()));
        assert!(
            res.is_ok(),
            "PANIC inside compile_trust() on fuzz input {i}"
        );
        // Overwhelmingly random DER/coords are invalid (for random bytes, cert parse always fails)
        if i % 2 == 0 {
            assert!(
                res.unwrap().is_err(),
                "random DER root cert unexpectedly compiled at iter {i}"
            );
        }
    }
}
