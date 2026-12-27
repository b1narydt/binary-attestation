//! Minimal hex helpers (lowercase canonical form on the wire).

pub(crate) fn encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(char::from(nibble(byte >> 4)));
        out.push(char::from(nibble(byte & 0x0f)));
    }
    out
}

fn nibble(value: u8) -> u8 {
    match value {
        0..=9 => b'0' + value,
        _ => b'a' + (value - 10),
    }
}

/// Decodes lowercase hex only (the canonical spelling BCAP1 uses on the wire).
pub(crate) fn decode_lower(value: &str) -> Option<Vec<u8>> {
    if value.is_empty()
        || value.len() % 2 != 0
        || value
            .bytes()
            .any(|byte| !matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    {
        return None;
    }
    let mut out = Vec::with_capacity(value.len() / 2);
    for pair in value.as_bytes().chunks_exact(2) {
        let high = (pair[0] as char).to_digit(16)?;
        let low = (pair[1] as char).to_digit(16)?;
        out.push(((high << 4) | low) as u8);
    }
    Some(out)
}

/// Validates a canonical lowercase SHA-256 (32-byte / 64-hex) or SHA-384
/// (48-byte / 96-hex) digest string.
pub(crate) fn is_valid_digest_hex(value: &str) -> bool {
    matches!(value.len(), 64 | 96) && decode_lower(value).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_and_rejects_non_canonical_hex() {
        assert_eq!(encode(&[0x00, 0xab, 0xff]), "00abff");
        assert_eq!(decode_lower("00abff"), Some(vec![0x00, 0xab, 0xff]));
        assert_eq!(decode_lower("00ABFF"), None);
        assert_eq!(decode_lower("abc"), None);
        assert_eq!(decode_lower(""), None);
        assert!(is_valid_digest_hex(&"a".repeat(64)));
        assert!(is_valid_digest_hex(&"f".repeat(96)));
        assert!(!is_valid_digest_hex(&"A".repeat(64)));
        assert!(!is_valid_digest_hex(&"a".repeat(32)));
    }
}
