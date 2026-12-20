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

pub mod clock;
pub mod config;
pub mod error;
pub mod ids;
pub mod repository;
pub mod session;
pub mod session_service;
pub mod user;

pub use clock::{Clock, FixedClock, SystemClock};
pub use config::{AuthConfig, SessionConfig};
pub use error::AuthlyError;
pub use ids::{SessionId, UserId};
pub use repository::{SessionRepository, UserRepository};
pub use session::Session;
pub use session_service::{
    CreatedSession, DONT_REMEMBER_EXPIRY_SECS, SessionContext, SessionService,
};
pub use user::User;
