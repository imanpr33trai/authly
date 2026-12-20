//! Password length policy, ported from upstream `utils/password.ts` and
//! `context/create-context.ts` at pinned commit `52fab016`.
//!
//! Verified upstream semantics:
//! - Minimum length 8, maximum 128 by default; both overridable.
//! - Length is counted in **UTF-16 code units** (JavaScript
//!   `String.length`), so a surrogate pair counts as 2. The check runs
//!   on the **raw** string, before any normalization or hashing; no
//!   trim, case folding, or NFC/NFKC is applied first.
//! - Boundary: rejects iff `len < min` (exactly-min passes) and
//!   `len > max` (exactly-max passes).
//! - **Asymmetry**: password-*setting* paths (sign-up, change/set/reset
//!   password, admin create) enforce min AND max; password-*verification*
//!   paths (sign-in, verify-password, delete-user, two-factor) enforce
//!   max ONLY, so legacy short passwords still authenticate.
//!
//! Authly divergence: upstream coerces a configured `0` to the default
//! via JavaScript `||`; Authly rejects non-positive or inverted limits
//! as invalid configuration instead.

use crate::error::AuthlyError;

/// Default minimum password length (upstream `minPasswordLength`).
pub const DEFAULT_MIN_PASSWORD_LENGTH: usize = 8;
/// Default maximum password length in UTF-16 code units (upstream
/// `maxPasswordLength`).
pub const DEFAULT_MAX_PASSWORD_LENGTH: usize = 128;

/// Password length policy with the two upstream validation modes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PasswordPolicy {
    min_length: usize,
    max_length: usize,
}

impl Default for PasswordPolicy {
    fn default() -> Self {
        Self {
            min_length: DEFAULT_MIN_PASSWORD_LENGTH,
            max_length: DEFAULT_MAX_PASSWORD_LENGTH,
        }
    }
}

impl PasswordPolicy {
    /// Creates a policy with explicit limits.
    ///
    /// # Errors
    ///
    /// Returns [`AuthlyError::InvalidInput`] when `min_length` is zero or
    /// `max_length` is below `min_length`.
    pub fn with_limits(min_length: usize, max_length: usize) -> Result<Self, AuthlyError> {
        if min_length == 0 {
            return Err(AuthlyError::InvalidInput(
                "min_password_length must be at least 1".to_owned(),
            ));
        }
        if max_length < min_length {
            return Err(AuthlyError::InvalidInput(
                "max_password_length must be at least min_password_length".to_owned(),
            ));
        }
        Ok(Self {
            min_length,
            max_length,
        })
    }

    /// Minimum password length.
    #[must_use]
    pub const fn min_length(&self) -> usize {
        self.min_length
    }

    /// Maximum password length (UTF-16 code units).
    #[must_use]
    pub const fn max_length(&self) -> usize {
        self.max_length
    }

    /// Validates a password on a password-**setting** path: enforces the
    /// minimum AND maximum length, in that order (upstream checks short
    /// before long).
    ///
    /// # Errors
    ///
    /// Returns [`AuthlyError::PasswordTooShort`] or
    /// [`AuthlyError::PasswordTooLong`].
    pub fn validate_for_setting(&self, password: &str) -> Result<(), AuthlyError> {
        let len = utf16_len(password);
        if len < self.min_length {
            return Err(AuthlyError::PasswordTooShort);
        }
        if len > self.max_length {
            return Err(AuthlyError::PasswordTooLong);
        }
        Ok(())
    }

    /// Validates a password on a password-**verification** path: enforces
    /// the maximum length ONLY (upstream sign-in/verify behavior, so
    /// accounts with legacy short passwords can still authenticate).
    ///
    /// # Errors
    ///
    /// Returns [`AuthlyError::PasswordTooLong`].
    pub fn validate_for_verification(&self, password: &str) -> Result<(), AuthlyError> {
        if utf16_len(password) > self.max_length {
            return Err(AuthlyError::PasswordTooLong);
        }
        Ok(())
    }
}

/// Length in UTF-16 code units — exactly JavaScript's `String.length`,
/// which upstream uses (`password.length` in `utils/password.ts`).
#[must_use]
pub fn utf16_len(s: &str) -> usize {
    s.encode_utf16().count()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn defaults_match_upstream() {
        let policy = PasswordPolicy::default();
        assert_eq!(policy.min_length(), 8);
        assert_eq!(policy.max_length(), 128);
    }

    #[test]
    fn setting_boundaries_are_strict() {
        let policy = PasswordPolicy::default();
        assert_eq!(
            policy.validate_for_setting(&"x".repeat(7)),
            Err(AuthlyError::PasswordTooShort)
        );
        assert_eq!(policy.validate_for_setting(&"x".repeat(8)), Ok(()));
        assert_eq!(policy.validate_for_setting(&"x".repeat(128)), Ok(()));
        assert_eq!(
            policy.validate_for_setting(&"x".repeat(129)),
            Err(AuthlyError::PasswordTooLong)
        );
    }

    #[test]
    fn verification_enforces_max_only() {
        // Upstream asymmetry: a short password still authenticates.
        let policy = PasswordPolicy::default();
        assert_eq!(policy.validate_for_verification("x"), Ok(()));
        assert_eq!(policy.validate_for_verification(""), Ok(()));
        assert_eq!(
            policy.validate_for_verification(&"x".repeat(129)),
            Err(AuthlyError::PasswordTooLong)
        );
    }

    #[test]
    fn length_counts_utf16_units_not_chars_or_bytes() {
        // An astral char is 1 char, 4 UTF-8 bytes, but 2 UTF-16 units:
        // exactly JavaScript's String.length behavior.
        let policy = PasswordPolicy::with_limits(3, 4).unwrap();
        let emoji = "\u{1F512}"; // 🔒
        assert_eq!(emoji.chars().count(), 1);
        assert_eq!(emoji.len(), 4);
        assert_eq!(utf16_len(emoji), 2);
        assert_eq!(
            policy.validate_for_setting(emoji),
            Err(AuthlyError::PasswordTooShort)
        );
        assert_eq!(policy.validate_for_setting(&emoji.repeat(2)), Ok(()));
        assert_eq!(
            policy.validate_for_setting(&emoji.repeat(3)),
            Err(AuthlyError::PasswordTooLong)
        );
    }

    #[test]
    fn min_is_checked_before_max() {
        // With min > max impossible by construction; verify the short
        // error wins when both limits would be violated by ordering.
        let policy = PasswordPolicy::with_limits(8, 128).unwrap();
        assert_eq!(
            policy.validate_for_setting(""),
            Err(AuthlyError::PasswordTooShort)
        );
    }

    #[test]
    fn invalid_limits_are_rejected() {
        assert!(PasswordPolicy::with_limits(0, 128).is_err());
        assert!(PasswordPolicy::with_limits(16, 8).is_err());
        assert!(PasswordPolicy::with_limits(8, 8).is_ok());
    }

    #[test]
    fn whitespace_only_passwords_follow_length_rules_only() {
        // Upstream applies no trim: 8 spaces are a valid sign-up password.
        let policy = PasswordPolicy::default();
        assert_eq!(policy.validate_for_setting("        "), Ok(()));
        assert_eq!(
            policy.validate_for_setting("   "),
            Err(AuthlyError::PasswordTooShort)
        );
    }
}
