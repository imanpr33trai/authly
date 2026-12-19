//! Session token generation and at-rest hashing.
//!
//! Behavior is aligned with Better Auth at pinned commit `52fab016`:
//! tokens are 32 characters drawn from `a-zA-Z0-9` (upstream
//! `packages/core/src/utils/id.ts`, `generateId(32)`).
//!
//! Intentional security divergence: Better Auth stores the raw session
//! token and looks sessions up by it. Authly stores a SHA-256 hash of
//! the token and looks sessions up by the hash, so a database
//! compromise does not yield usable session credentials. The raw token
//! exists only transiently in memory and inside the session cookie.

use sha2::{Digest, Sha256};

use crate::token::CryptoError;

/// Length of a session token in characters, matching upstream
/// `generateId(32)`.
pub const SESSION_TOKEN_LEN: usize = 32;

/// The 62-character alphabet used for session tokens, matching
/// upstream `createRandomStringGenerator("a-z","A-Z","0-9")`.
const SESSION_TOKEN_ALPHABET: &[u8; 62] =
    b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

/// Generates a cryptographically secure session token: exactly
/// [`SESSION_TOKEN_LEN`] characters from `a-zA-Z0-9`.
///
/// Sampling is rejection-based: random bytes are masked to 6 bits and
/// values of 62 or more are rejected, so every character is uniformly
/// distributed (no modulo bias).
///
/// # Errors
///
/// Returns [`CryptoError::RandomFailure`] if the OS random source fails.
pub fn generate_session_token() -> Result<String, CryptoError> {
    let mut out = Vec::with_capacity(SESSION_TOKEN_LEN);
    // Worst case ~3.1% rejection rate; buffer refills keep draws amortized.
    let mut buf = [0u8; 64];
    while out.len() < SESSION_TOKEN_LEN {
        getrandom::fill(&mut buf).map_err(|_| CryptoError::RandomFailure)?;
        for byte in buf {
            let idx = byte & 63;
            if usize::from(idx) < SESSION_TOKEN_ALPHABET.len() {
                out.push(SESSION_TOKEN_ALPHABET[usize::from(idx)]);
                if out.len() == SESSION_TOKEN_LEN {
                    break;
                }
            }
        }
    }
    // Alphabet is pure ASCII, so the bytes are valid UTF-8 by construction.
    String::from_utf8(out).map_err(|_| CryptoError::RandomFailure)
}

/// Hashes a session token for at-rest storage: lowercase hex SHA-256.
///
/// The mapping is deterministic so lookups can hash a presented token
/// and compare hashes; it is not keyed, because the token itself is the
/// secret (128+ bits of entropy) — see the module documentation for the
/// threat model.
#[must_use]
pub fn hash_session_token(token: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = Sha256::digest(token.as_bytes());
    let mut hex = String::with_capacity(2 * digest.len());
    for byte in digest {
        // Each nibble indexes into the 16-char table; cannot go out of bounds.
        hex.push(HEX[usize::from(byte >> 4)] as char);
        hex.push(HEX[usize::from(byte & 0x0f)] as char);
    }
    hex
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::collections::HashSet;

    use super::*;
    use crate::token::secure_compare;

    #[test]
    fn token_matches_upstream_format() {
        for _ in 0..64 {
            let token = generate_session_token().unwrap();
            assert_eq!(token.len(), SESSION_TOKEN_LEN);
            assert!(
                token.chars().all(|c| c.is_ascii_alphanumeric()),
                "token must be a-zA-Z0-9 only: {token}"
            );
        }
    }

    #[test]
    fn tokens_are_unique_and_cover_both_cases_and_digits() {
        let tokens: HashSet<String> = (0..256)
            .map(|_| generate_session_token().unwrap())
            .collect();
        assert_eq!(tokens.len(), 256, "tokens must not repeat");
        let joined: Vec<u8> = tokens.iter().flat_map(|t| t.bytes()).collect();
        assert!(joined.iter().any(u8::is_ascii_uppercase));
        assert!(joined.iter().any(u8::is_ascii_lowercase));
        assert!(joined.iter().any(u8::is_ascii_digit));
    }

    #[test]
    fn hash_is_deterministic_sha256_hex() {
        let token = generate_session_token().unwrap();
        let a = hash_session_token(&token);
        let b = hash_session_token(&token);
        assert_eq!(a, b);
        assert_eq!(a.len(), 64);
        assert!(
            a.chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        );
    }

    #[test]
    fn different_tokens_hash_differently_and_compare_constant_time() {
        let t1 = generate_session_token().unwrap();
        let t2 = generate_session_token().unwrap();
        assert_ne!(hash_session_token(&t1), hash_session_token(&t2));
        // Lookup path compares hashes with constant-time equality.
        assert!(secure_compare(
            hash_session_token(&t1).as_bytes(),
            hash_session_token(&t1).as_bytes()
        ));
    }

    #[test]
    fn known_vector_matches_sha256() {
        // sha256("abc") from FIPS 180-4 test vectors.
        assert_eq!(
            hash_session_token("abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
