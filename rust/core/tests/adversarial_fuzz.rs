//! Deterministic adversarial fuzzing suite for `binary-attestation-core` parsers.
//!
//! Fuzzes `B64Url`, `U64Decimal`, `validate_text`, `validate_brc100_key`,
//! `Challenge`, `EvidenceBundle`, `TransportMessage`, and `jcs_bytes` across
//! 10,000+ malformed, deeply-nested, non-canonical, and mutated inputs.

use std::panic::{AssertUnwindSafe, catch_unwind};

use binary_attestation_core::{
    B64Url, Challenge, EvidenceBundle, TransportMessage, U64Decimal, jcs_bytes,
    validate_brc100_key, validate_text,
};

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
}

#[test]
fn fuzz_core_b64url_decimal_text_key_and_json_envelopes() {
    let mut rng = SplitMix64::new(0xC0AE_F022_0001);

    // 1. 5,000 B64Url canonicality & round-trip checks
    for i in 0..5_000usize {
        let len = 1 + rng.next_usize(128);
        let mut raw = vec![0u8; len];
        rng.fill_bytes(&mut raw);
        let encoded = B64Url::from_bytes(&raw);
        let parsed = B64Url::new(encoded.as_str()).expect("canonical b64url must parse");
        assert_eq!(parsed.decoded_len(), raw.len());
        assert_eq!(parsed.decode_with_limit(raw.len()).unwrap(), raw);
        if !raw.is_empty() {
            assert!(parsed.decode_with_limit(raw.len() - 1).is_err());
        }

        // Flip non-canonical unused trailing bits when remainder is 2 or 3
        let rem = encoded.as_str().len() % 4;
        if rem == 2 || rem == 3 {
            let mut bytes = encoded.as_str().as_bytes().to_vec();
            let last = *bytes.last().unwrap();
            // Swap last char to adjacent base64url char that alters unused low bits
            let alt = match last {
                b'A' => b'B',
                b'Q' => b'R',
                b'g' => b'h',
                b'w' => b'x',
                _ => b'B',
            };
            if alt != last {
                *bytes.last_mut().unwrap() = alt;
                let non_canon = String::from_utf8(bytes).unwrap();
                if let Ok(re) = B64Url::new(non_canon.clone()) {
                    // If accepted, re-encoding decoded bytes MUST equal `non_canon` (no alias!)
                    let dec = re.decode_with_limit(len + 4).unwrap();
                    assert_eq!(
                        B64Url::from_bytes(&dec).as_str(),
                        non_canon,
                        "B64Url accepted non-canonical alias at iter={i}"
                    );
                }
            }
        }
    }

    // 2. 5,000 arbitrary string / byte fuzz inputs into U64Decimal, validate_text,
    //    validate_brc100_key, Challenge, EvidenceBundle, TransportMessage, jcs_bytes
    for i in 0..5_000usize {
        let len = rng.next_usize(256);
        let mut raw = vec![0u8; len];
        rng.fill_bytes(&mut raw);
        let lossy = String::from_utf8_lossy(&raw).into_owned();

        assert!(catch_unwind(AssertUnwindSafe(|| B64Url::new(lossy.clone()))).is_ok());
        assert!(catch_unwind(AssertUnwindSafe(|| U64Decimal::new(&lossy))).is_ok());
        assert!(catch_unwind(AssertUnwindSafe(|| validate_text(&lossy))).is_ok());
        assert!(catch_unwind(AssertUnwindSafe(|| validate_brc100_key(&lossy))).is_ok());
        assert!(
            catch_unwind(AssertUnwindSafe(|| {
                serde_json::from_slice::<Challenge>(&raw)
            }))
            .is_ok()
        );
        assert!(
            catch_unwind(AssertUnwindSafe(|| {
                serde_json::from_slice::<EvidenceBundle>(&raw)
            }))
            .is_ok()
        );
        assert!(
            catch_unwind(AssertUnwindSafe(|| {
                serde_json::from_slice::<TransportMessage>(&raw)
            }))
            .is_ok()
        );
        if let Ok(val) = serde_json::from_slice::<serde_json::Value>(&raw) {
            assert!(catch_unwind(AssertUnwindSafe(|| jcs_bytes(&val))).is_ok());
        }

        // Deeply nested JSON objects & arrays into serde_json + JCS
        if i % 100 == 0 {
            let depth = 130 + (i % 64);
            let nested = format!("{}{}", "[".repeat(depth), "]".repeat(depth));
            assert!(
                catch_unwind(AssertUnwindSafe(|| {
                    serde_json::from_str::<EvidenceBundle>(&nested)
                }))
                .is_ok()
            );
            assert!(
                catch_unwind(AssertUnwindSafe(|| {
                    serde_json::from_str::<TransportMessage>(&nested)
                }))
                .is_ok()
            );
        }
    }
}
