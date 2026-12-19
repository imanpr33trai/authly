//! Secure random token generation and constant-time comparison.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use subtle::ConstantTimeEq;

pub use crate::password::CryptoError;

/// Minimum token length in raw bytes.
pub const MIN_TOKEN_BYTES: usize = 16;
/// Maximum token length in raw bytes.
pub const MAX_TOKEN_BYTES: usize = 1024;

/// Generates a cryptographically secure random token of `byte_len` raw
/// bytes of entropy, returned URL-safe base64 encoded without padding.
///
/// The encoded string is longer than `byte_len`; the entropy is exactly
/// `byte_len` bytes drawn from the operating system CSPRNG via `getrandom`.
///
/// # Errors
///
/// Returns [`CryptoError::InvalidLength`] if `byte_len` is outside
/// [`MIN_TOKEN_BYTES`]..=[`MAX_TOKEN_BYTES`] and
/// [`CryptoError::RandomFailure`] if the OS random source fails.
pub fn generate_token(byte_len: usize) -> Result<String, CryptoError> {
    if !(MIN_TOKEN_BYTES..=MAX_TOKEN_BYTES).contains(&byte_len) {
        return Err(CryptoError::InvalidLength(byte_len));
    }
    let mut bytes = vec![0u8; byte_len];
    getrandom::fill(&mut bytes).map_err(|_| CryptoError::RandomFailure)?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

/// Compares two byte strings in constant time.
///
/// Use for secret material such as token hashes. Lengths are compared
/// first; differing lengths return `false` immediately (the length of
/// secret material is not treated as secret here).
#[must_use]
pub fn secure_compare(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    bool::from(a.ct_eq(b))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    #[test]
    fn token_has_requested_entropy_and_url_safe_alphabet() {
        let token = generate_token(32).unwrap();
        // 32 bytes -> ceil(32 * 4 / 3) = 43 base64url chars, unpadded.
        assert_eq!(token.len(), 43);
        assert!(
            token
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'),
            "token must be URL-safe base64: {token}"
        );
        assert!(!token.contains('='), "padding must be omitted: {token}");
    }

    #[test]
    fn tokens_are_unique_across_calls() {
        let unique: HashSet<String> = (0..32).map(|_| generate_token(16).unwrap()).collect();
        assert_eq!(unique.len(), 32, "tokens must not repeat");
    }

    #[test]
    fn token_length_bounds_are_enforced() {
        assert_eq!(generate_token(15), Err(CryptoError::InvalidLength(15)));
        assert_eq!(generate_token(0), Err(CryptoError::InvalidLength(0)));
        assert_eq!(generate_token(1025), Err(CryptoError::InvalidLength(1025)));
        assert!(generate_token(16).is_ok());
        assert!(generate_token(1024).is_ok());
    }

    #[test]
    fn secure_compare_matches_equal_slices() {
        assert!(secure_compare(b"abc", b"abc"));
        assert!(!secure_compare(b"abc", b"abd"));
        assert!(!secure_compare(b"abc", b"abcd"));
        assert!(secure_compare(b"", b""));
    }
}
