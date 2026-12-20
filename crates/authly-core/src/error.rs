//! Typed domain errors for Authly core operations.

/// Errors produced by core authentication operations and repositories.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AuthlyError {
    /// Caller-supplied input failed validation.
    #[error("invalid input: {0}")]
    InvalidInput(String),

    /// The requested resource does not exist.
    #[error("resource not found")]
    NotFound,

    /// The resource already exists (e.g. duplicate email or ID).
    #[error("resource already exists")]
    Conflict,

    /// The credential or token has expired.
    #[error("credential or token is expired")]
    Expired,

    /// The presented credentials are invalid.
    #[error("invalid credentials")]
    InvalidCredentials,

    /// The storage backend reported an error.
    #[error("storage error: {0}")]
    Store(String),

    /// A cryptographic operation failed. The message carries no secret
    /// material.
    #[error("cryptographic operation failed: {0}")]
    Crypto(String),

    // ---- Password policy errors; Display strings match upstream
    // BASE_ERROR_CODES (packages/core/src/error/codes.ts) so the future
    // HTTP layer can map them 1:1. ----
    /// Password below the minimum length (upstream `PASSWORD_TOO_SHORT`).
    #[error("Password too short")]
    PasswordTooShort,

    /// Password above the maximum length (upstream `PASSWORD_TOO_LONG`).
    #[error("Password too long")]
    PasswordTooLong,

    /// Password missing or not a usable string (upstream
    /// `INVALID_PASSWORD`).
    #[error("Invalid password")]
    InvalidPassword,

    /// More than one record matched an identity key that must be unique
    /// (upstream throws on ambiguous `(providerId, accountId)` matches).
    #[error("ambiguous match: {0}")]
    Ambiguous(String),
}
