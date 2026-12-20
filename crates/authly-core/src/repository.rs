//! Persistence contracts (ports) implemented by storage adapters.
//!
//! Futures are explicitly `Send` so repository calls can be awaited inside
//! multi-threaded async executors (e.g. a web server runtime). The traits
//! are therefore not object-safe; adapters and consumers are generic over
//! the repository types for now. Dynamic dispatch will be revisited when
//! the first executor-facing consumer lands.

use std::future::Future;

use crate::error::AuthlyError;
use crate::ids::{SessionId, UserId};
use crate::session::Session;
use crate::user::User;

/// Persistence contract for [`User`] records.
pub trait UserRepository: Send + Sync {
    /// Stores a new user. Fails with [`AuthlyError::Conflict`] if the ID or
    /// email is already taken.
    ///
    /// # Errors
    ///
    /// Returns [`AuthlyError::Store`] on backend failure and
    /// [`AuthlyError::Conflict`] on duplicate ID or email.
    fn create(&self, user: &User) -> impl Future<Output = Result<(), AuthlyError>> + Send;

    /// Looks up a user by ID.
    ///
    /// # Errors
    ///
    /// Returns [`AuthlyError::Store`] on backend failure.
    fn find_by_id(
        &self,
        id: UserId,
    ) -> impl Future<Output = Result<Option<User>, AuthlyError>> + Send;

    /// Looks up a user by email address.
    ///
    /// # Errors
    ///
    /// Returns [`AuthlyError::Store`] on backend failure.
    fn find_by_email(
        &self,
        email: &str,
    ) -> impl Future<Output = Result<Option<User>, AuthlyError>> + Send;

    /// Replaces an existing user record, matched by ID.
    ///
    /// # Errors
    ///
    /// Returns [`AuthlyError::NotFound`] if the user does not exist and
    /// [`AuthlyError::Store`] on backend failure.
    fn update(&self, user: &User) -> impl Future<Output = Result<(), AuthlyError>> + Send;

    /// Deletes a user record.
    ///
    /// # Errors
    ///
    /// Returns [`AuthlyError::NotFound`] if the user does not exist and
    /// [`AuthlyError::Store`] on backend failure.
    fn delete(&self, id: UserId) -> impl Future<Output = Result<(), AuthlyError>> + Send;
}

/// Persistence contract for [`Session`] records.
pub trait SessionRepository: Send + Sync {
    /// Stores a new session. Fails with [`AuthlyError::Conflict`] if the ID
    /// is already taken.
    ///
    /// # Errors
    ///
    /// Returns [`AuthlyError::Store`] on backend failure and
    /// [`AuthlyError::Conflict`] on duplicate ID.
    fn create(&self, session: &Session) -> impl Future<Output = Result<(), AuthlyError>> + Send;

    /// Looks up a session by ID.
    ///
    /// # Errors
    ///
    /// Returns [`AuthlyError::Store`] on backend failure.
    fn find_by_id(
        &self,
        id: SessionId,
    ) -> impl Future<Output = Result<Option<Session>, AuthlyError>> + Send;

    /// Looks up a session by the hash of its token.
    ///
    /// Authly stores only token hashes at rest (an intentional divergence
    /// from upstream, which stores raw tokens); this is the lookup used by
    /// session validation from a presented cookie token.
    ///
    /// # Errors
    ///
    /// Returns [`AuthlyError::Store`] on backend failure.
    fn find_by_token_hash(
        &self,
        token_hash: &str,
    ) -> impl Future<Output = Result<Option<Session>, AuthlyError>> + Send;

    /// Persists changes to an existing session record (matched by ID),
    /// e.g. after refreshing its expiry.
    ///
    /// # Errors
    ///
    /// Returns [`AuthlyError::NotFound`] if the session does not exist and
    /// [`AuthlyError::Store`] on backend failure.
    fn update(&self, session: &Session) -> impl Future<Output = Result<(), AuthlyError>> + Send;

    /// Lists all sessions belonging to a user.
    ///
    /// # Errors
    ///
    /// Returns [`AuthlyError::Store`] on backend failure.
    fn find_by_user_id(
        &self,
        user_id: UserId,
    ) -> impl Future<Output = Result<Vec<Session>, AuthlyError>> + Send;

    /// Deletes a session record.
    ///
    /// # Errors
    ///
    /// Returns [`AuthlyError::NotFound`] if the session does not exist and
    /// [`AuthlyError::Store`] on backend failure.
    fn delete(&self, id: SessionId) -> impl Future<Output = Result<(), AuthlyError>> + Send;

    /// Deletes every session belonging to a user. Returns the number of
    /// deleted sessions.
    ///
    /// # Errors
    ///
    /// Returns [`AuthlyError::Store`] on backend failure.
    fn delete_by_user_id(
        &self,
        user_id: UserId,
    ) -> impl Future<Output = Result<u64, AuthlyError>> + Send;
}
