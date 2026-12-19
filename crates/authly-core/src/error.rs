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
}
