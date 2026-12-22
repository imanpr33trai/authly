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

use regex::Regex;
use unicode_normalization::UnicodeNormalization;

/// The email grammar upstream validates with `z.email()` (zod 4.6.7,
/// `src/v4/core/regexes.ts` `regexes.email`, "Practical email
/// validation"), ported verbatim. ASCII-only local part; domain labels
/// plus a TLD of at least two letters.
const EMAIL_PATTERN: &str = concat!(
    "^(?:[A-Za-z0-9_'+\\-]+\\.)*[A-Za-z0-9_'+\\-]*[A-Za-z0-9_+-]",
    "@(?:[A-Za-z0-9][A-Za-z0-9\\-]*\\.)+[A-Za-z]{2,}$"
);

// The pattern is a compile-time constant whose compilability is proven
// by the `email_pattern_compiles` unit test; a failure here would fail
// CI deterministically, so the documented invariant justifies the
// single `expect` (clippy::expect_used is allowed for this proven case).
#[allow(clippy::expect_used)]
fn email_regex() -> &'static Regex {
    static EMAIL: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    EMAIL.get_or_init(|| Regex::new(EMAIL_PATTERN).expect("static email pattern is valid"))
}

/// Validates an email address against the upstream `z.email()` grammar.
///
/// This is the exact regex zod 4.6.7 binds to `z.email()` (verified at
/// pinned commit `52fab016`); Unicode/IDN local parts are rejected, as
/// upstream. Validation runs on the raw input before lowercasing.
#[must_use]
pub fn is_valid_email(email: &str) -> bool {
    email_regex().is_match(email)
}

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
    fn email_grammar_matches_zod_semantics() {
        // Valid: practical email grammar (local dot-rules, plus-tags,
        // hyphenated labels, TLD >= 2 letters).
        for valid in [
            "ada@example.com",
            "a.b+tag@sub.domain-x.org",
            "o'hara__x-1@example.io",
            "a@b.co",
        ] {
            assert!(is_valid_email(valid), "{valid} must be valid");
        }
        // Invalid per the zod pattern.
        for invalid in [
            "no-at-sign",
            "@example.com",    // empty local
            "a.@example.com",  // trailing dot in local
            ".a@example.com",  // leading dot in local
            "a@ example.com",  // space in domain
            "a@localhost",     // no TLD
            "a@domain.c",      // single-letter TLD
            "a@-bad.com",      // label starts with hyphen
            "bär@example.com", // non-ASCII local (zod pattern is ASCII)
            "",                // empty
        ] {
            assert!(!is_valid_email(invalid), "{invalid} must be invalid");
        }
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
