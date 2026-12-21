//! Email normalization helpers, ported from upstream behavior at pinned
//! commit `52fab016`.
//!
//! Verified upstream semantics:
//! - Storage and lookup lowercase the email with JavaScript
//!   `toLowerCase()` (Unicode-aware): `sign-up.ts` `email.toLowerCase()`
//!   and `sign-in.ts` `findUserByEmail(email.toLowerCase(), ...)`.
//! - Stored-row comparison additionally applies NFC normalization:
//!   `internal-adapter.ts` `findUserByEmail` uses
//!   `value.normalize("NFC").toLowerCase()` on both the lookup value and
//!   the stored row, returning not-found on look-alike mismatches.
//! - Emails are never trimmed and never NFKC-normalized (unlike
//!   passwords).

use unicode_normalization::UnicodeNormalization;

/// Normalizes an email for storage and lookup: Unicode lowercase.
///
/// Mirrors upstream `email.toLowerCase()`; no trim, no NFC here.
#[must_use]
pub fn normalize_email(email: &str) -> String {
    email.to_lowercase()
}

/// Compares an input email against a stored email the way upstream's
/// `findUserByEmail` does: NFC-normalize then lowercase both sides.
#[must_use]
pub fn email_matches_stored(input: &str, stored: &str) -> bool {
    nfc_lower(input) == nfc_lower(stored)
}

fn nfc_lower(value: &str) -> String {
    value.nfc().collect::<String>().to_lowercase()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn normalize_email_lowercases_ascii_and_unicode() {
        assert_eq!(normalize_email("Ada@Example.COM"), "ada@example.com");
        // Unicode-aware lowercase (Turkish dotted capital I becomes
        // i + combining dot above), matching JS toLowerCase.
        assert_eq!(
            normalize_email("\u{0130}nfo@Example.COM"),
            "i\u{307}nfo@example.com"
        );
    }

    #[test]
    fn normalize_email_does_not_trim_or_strip_dots() {
        assert_eq!(normalize_email("  a@b.com  "), "  a@b.com  ");
        assert_eq!(normalize_email("A.B@C.COM"), "a.b@c.com");
    }

    #[test]
    fn stored_comparison_applies_nfc_then_lowercase() {
        // Decomposed "e + combining acute" must match precomposed "é".
        assert!(email_matches_stored(
            "E\u{301}mil@example.com",
            "émil@example.com"
        ));
        assert!(email_matches_stored(
            "émil@example.com",
            "E\u{301}mil@EXAMPLE.com"
        ));
        // Case-only differences always match.
        assert!(email_matches_stored("A@B.COM", "a@b.com"));
        // Different emails still differ.
        assert!(!email_matches_stored("a@b.com", "a@c.com"));
    }
}
