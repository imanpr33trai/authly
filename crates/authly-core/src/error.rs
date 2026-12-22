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

    /// The presented credentials are invalid; unknown email, absent
    /// credential, absent stored hash, and wrong password all map here
    /// (upstream `INVALID_EMAIL_OR_PASSWORD`, 401).
    #[error("Invalid email or password")]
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

    // ---- Email/password flow errors; Display strings match upstream
    // messages (inline objects or BASE_ERROR_CODES in
    // packages/core/src/error/codes.ts) so the future HTTP layer can map
    // code + status 1:1. ----
    /// Sign-up attempted while disabled (upstream
    /// `EMAIL_PASSWORD_SIGN_UP_DISABLED`, 400).
    #[error("Email and password sign up is not enabled")]
    EmailPasswordSignUpDisabled,

    /// Sign-in attempted while disabled (upstream
    /// `EMAIL_PASSWORD_DISABLED`, 400).
    #[error("Email and password is not enabled")]
    EmailPasswordDisabled,

    /// Email failed format validation (upstream `INVALID_EMAIL`, 400).
    #[error("Invalid email")]
    InvalidEmail,

    /// Sign-up hit an existing email in default mode (upstream
    /// `USER_ALREADY_EXISTS_USE_ANOTHER_EMAIL`, 422).
    #[error("User already exists. Use another email.")]
    UserAlreadyExists,

    /// User creation failed (upstream `FAILED_TO_CREATE_USER`, 422).
    #[error("Failed to create user")]
    FailedToCreateUser,

    /// Session creation failed (upstream `FAILED_TO_CREATE_SESSION`,
    /// 400 on sign-up, 401 on sign-in).
    #[error("Failed to create session")]
    FailedToCreateSession,

    /// Credentials verified but the email is not verified (upstream
    /// `EMAIL_NOT_VERIFIED`, 403).
    #[error("Email not verified")]
    EmailNotVerified,
}
