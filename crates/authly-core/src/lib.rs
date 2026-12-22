//! Framework-independent authentication domain types and contracts for
//! Authly.
//!
//! This crate owns the core authentication domain model: user and session
//! types, typed identifiers, configuration, domain errors, and the
//! persistence contracts (`UserRepository`, `SessionRepository`) that
//! database adapters implement.
//!
//! It deliberately has no dependency on any web framework or database
//! driver; see `docs/ARCHITECTURE.md` for the crate boundary rules.
#![forbid(unsafe_code)]

pub mod account;
pub mod clock;
pub mod config;
pub mod credential_service;
pub mod email;
pub mod email_password_service;
pub mod error;
pub mod ids;
pub mod password_policy;
pub mod repository;
pub mod session;
pub mod session_service;
pub mod user;

pub use account::{Account, CREDENTIAL_PROVIDER_ID};
pub use clock::{Clock, FixedClock, SystemClock};
pub use config::{AuthConfig, SessionConfig};
pub use credential_service::{CredentialService, CredentialVerification};
pub use email::{email_matches_stored, is_valid_email, normalize_email};
pub use email_password_service::{
    EmailPasswordConfig, EmailPasswordService, SignInInput, SignInSuccess, SignUpInput,
    SignUpOutcome,
};
pub use error::AuthlyError;
pub use ids::{AccountId, SessionId, UserId};
pub use password_policy::{
    DEFAULT_MAX_PASSWORD_LENGTH, DEFAULT_MIN_PASSWORD_LENGTH, PasswordPolicy, utf16_len,
};
pub use repository::{AccountRepository, SessionRepository, UserRepository};
pub use session::Session;
pub use session_service::{
    CreatedSession, DONT_REMEMBER_EXPIRY_SECS, SessionContext, SessionService,
};
pub use user::User;
