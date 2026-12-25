//! Session lifecycle service: creation, validation, refresh, freshness,
//! and revocation with upstream-verified semantics.
//!
//! Semantics ported from Better Auth at pinned commit `52fab016`:
//! - Creation: 7-day default expiry; dont-remember sessions expire in
//!   1 day (`db/internal-adapter.ts` `createSession`).
//! - Validation: expired iff `expires_at < now` (strict); expired
//!   sessions are deleted during validation
//!   (`api/routes/session.ts`).
//! - Refresh: due when `expires_at - expires_in + update_age <= now`
//!   (inclusive); skipped for dont-remember sessions; refresh resets
//!   the full expiry window.
//! - Freshness: stale iff `now - created_at >= fresh_age` (inclusive);
//!   based on `created_at`, so refresh does not reset freshness.
//! - Revocation: deleting an unknown or foreign token is a silent
//!   success (no enumeration signal), matching upstream `revoke-*`
//!   behavior.
//!
//! Intentional divergence (registered in `docs/COMPATIBILITY.md`):
//! tokens are hashed at rest, so lookups go through
//! [`SessionRepository::find_by_token_hash`] and the raw token is
//! returned only to the caller for cookie transport.

use authly_crypto::{generate_session_token, hash_session_token};

use crate::clock::Clock;
use crate::config::SessionConfig;
use crate::error::AuthlyError;
use crate::ids::{SessionId, UserId};
use crate::repository::SessionRepository;
use crate::session::Session;

/// Expiry for dont-remember sessions in seconds, matching upstream's
/// hardcoded 1-day value (`db/internal-adapter.ts`: `getDate(60*60*24,
/// "sec")`).
pub const DONT_REMEMBER_EXPIRY_SECS: i64 = 24 * 60 * 60;

/// Client context captured at session creation.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SessionContext {
    /// IP address the session was created from, if known.
    pub ip_address: Option<String>,
    /// User agent the session was created from, if known.
    pub user_agent: Option<String>,
}

/// The result of creating a session: the persisted record plus the raw
/// token for transport (cookie) use. The raw token is not stored
/// anywhere; only its hash is persisted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreatedSession {
    /// The persisted session record (contains only the token hash).
    pub session: Session,
    /// The raw session token. Hand to the transport layer only; never
    /// log or persist it.
    pub token: String,
}

/// Session lifecycle operations over a session repository.
#[derive(Debug, Clone)]
pub struct SessionService<R: SessionRepository, C: Clock> {
    repo: R,
    clock: C,
    config: SessionConfig,
}

impl<R: SessionRepository, C: Clock> SessionService<R, C> {
    /// Creates a service over the given repository, clock, and
    /// configuration.
    #[must_use]
    pub const fn new(repo: R, clock: C, config: SessionConfig) -> Self {
        Self {
            repo,
            clock,
            config,
        }
    }

    /// Current Unix time from the configured clock. Exposed so composed
    /// flows timestamp records consistently with the session service.
    #[must_use]
    pub fn clock_now(&self) -> i64 {
        self.clock.now_unix()
    }

    /// Creates and persists a new session for `user_id`.
    ///
    /// The expiry is `now + DONT_REMEMBER_EXPIRY_SECS` for
    /// dont-remember sessions and `now + expires_in_secs` otherwise.
    /// Only the token hash is persisted; the raw token is returned in
    /// [`CreatedSession::token`] for cookie transport.
    ///
    /// # Errors
    ///
    /// Returns [`AuthlyError::Store`] on backend failure and
    /// [`AuthlyError::Conflict`] on duplicate session ID.
    pub async fn create(
        &self,
        user_id: UserId,
        remember: bool,
        context: SessionContext,
    ) -> Result<CreatedSession, AuthlyError> {
        let now = self.clock.now_unix();
        let expires_in = if remember {
            self.config.expires_in_secs
        } else {
            DONT_REMEMBER_EXPIRY_SECS
        };
        let token = generate_session_token()
            .map_err(|_| AuthlyError::Store("token generation failed".to_owned()))?;
        let session = Session {
            id: SessionId::generate(),
            user_id,
            token_hash: hash_session_token(&token),
            expires_at: now
                .checked_add(expires_in)
                .ok_or_else(|| AuthlyError::InvalidInput("session expiry overflow".to_owned()))?,
            ip_address: context.ip_address,
            user_agent: context.user_agent,
            created_at: now,
            updated_at: now,
        };
        self.repo.create(&session).await?;
        Ok(CreatedSession { session, token })
    }

    /// Validates a raw session token.
    ///
    /// Returns the session when it exists and is not expired; expired
    /// sessions are deleted from the store (matching upstream cleanup)
    /// and `None` is returned, as for unknown tokens. Does not
    /// distinguish "unknown" from "expired" — callers must not either,
    /// to avoid leaking session state.
    ///
    /// # Errors
    ///
    /// Returns [`AuthlyError::Store`] on backend failure.
    pub async fn validate(&self, token: &str) -> Result<Option<Session>, AuthlyError> {
        let Some(session) = self
            .repo
            .find_by_token_hash(&hash_session_token(token))
            .await?
        else {
            return Ok(None);
        };
        if session.is_expired(self.clock.now_unix()) {
            // Upstream deletes the expired row during validation.
            self.repo.delete(session.id).await?;
            return Ok(None);
        }
        Ok(Some(session))
    }

    /// Returns `true` when the session's expiry should be refreshed.
    ///
    /// Due when `expires_at - expires_in + refresh_interval <= now`
    /// (inclusive), matching upstream's `updateAge` throttle.
    /// Dont-remember sessions are never refreshed (upstream skips
    /// refresh when the dont-remember cookie is present); the caller
    /// conveys that with `remember`.
    #[must_use]
    pub fn is_refresh_due(&self, session: &Session, remember: bool) -> bool {
        if !remember {
            return false;
        }
        let now = self.clock.now_unix();
        session.expires_at - self.config.expires_in_secs + self.config.refresh_interval_secs <= now
    }

    /// Refreshes a session: resets the full expiry window and
    /// `updated_at`, and persists the change. Freshness is unaffected
    /// because it is based on `created_at`.
    ///
    /// # Errors
    ///
    /// Returns [`AuthlyError::NotFound`] if the session no longer exists
    /// and [`AuthlyError::Store`] on backend failure.
    pub async fn refresh(&self, session: &Session) -> Result<Session, AuthlyError> {
        let now = self.clock.now_unix();
        let mut refreshed = session.clone();
        refreshed.expires_at = now
            .checked_add(self.config.expires_in_secs)
            .ok_or_else(|| AuthlyError::InvalidInput("session expiry overflow".to_owned()))?;
        refreshed.updated_at = now;
        self.repo.update(&refreshed).await?;
        Ok(refreshed)
    }

    /// Returns `true` while the session is fresh (not stale).
    ///
    /// A session is stale once `now - created_at >= fresh_age_secs`
    /// (inclusive at the boundary), matching upstream's `freshAge`
    /// check.
    #[must_use]
    pub fn is_fresh(&self, session: &Session) -> bool {
        self.clock.now_unix() - session.created_at < self.config.fresh_age_secs
    }

    /// Revokes the session for a raw token. Unknown tokens are a silent
    /// success — no enumeration signal, matching upstream `revoke-*`.
    ///
    /// # Errors
    ///
    /// Returns [`AuthlyError::Store`] on backend failure.
    pub async fn revoke(&self, token: &str) -> Result<(), AuthlyError> {
        if let Some(session) = self
            .repo
            .find_by_token_hash(&hash_session_token(token))
            .await?
        {
            // Delete by ID; the row may vanish concurrently, which is
            // still a successful revocation.
            let _ = self.repo.delete(session.id).await;
        }
        Ok(())
    }

    /// Deletes the session with the given ID. Used by endpoints that
    /// already located the row (upstream `deleteSession(token)` /
    /// expired-row cleanup under `deferSessionRefresh`).
    ///
    /// # Errors
    ///
    /// Returns [`AuthlyError::NotFound`] when no session has the ID and
    /// [`AuthlyError::Store`] on backend failure.
    pub async fn revoke_by_id(&self, session_id: SessionId) -> Result<(), AuthlyError> {
        self.repo.delete(session_id).await
    }

    /// Looks up a session by raw token WITHOUT expiry filtering or
    /// cleanup. Used by endpoints that must distinguish "unknown token"
    /// from "expired row" (upstream `findSession` + explicit expiry
    /// check + conditional row deletion under `deferSessionRefresh`).
    ///
    /// # Errors
    ///
    /// Returns [`AuthlyError::Store`] on backend failure.
    pub async fn find_by_token(&self, token: &str) -> Result<Option<Session>, AuthlyError> {
        self.repo
            .find_by_token_hash(&hash_session_token(token))
            .await
    }

    /// Lists the ACTIVE sessions for `user_id`: `expires_at > now`
    /// (STRICT, matching upstream's `listSessions` filter — a session
    /// whose expiry equals now is excluded here even though validation
    /// would still accept it at that instant; this boundary asymmetry is
    /// deliberate upstream behavior).
    ///
    /// # Errors
    ///
    /// Returns [`AuthlyError::Store`] on backend failure.
    pub async fn list_active_for_user(&self, user_id: UserId) -> Result<Vec<Session>, AuthlyError> {
        let now = self.clock.now_unix();
        Ok(self
            .repo
            .find_by_user_id(user_id)
            .await?
            .into_iter()
            .filter(|session| session.expires_at > now)
            .collect())
    }

    /// Revokes every ACTIVE session belonging to `user_id` EXCEPT the
    /// one for `current_token` (upstream `revoke-other-sessions`:
    /// active filter `expiresAt > now` strict, exclusion by token).
    /// Returns the number of sessions revoked.
    ///
    /// # Errors
    ///
    /// Returns [`AuthlyError::Store`] on backend failure.
    pub async fn revoke_others(
        &self,
        user_id: UserId,
        current_token: &str,
    ) -> Result<u64, AuthlyError> {
        let now = self.clock.now_unix();
        let current_hash = hash_session_token(current_token);
        let mut revoked = 0u64;
        for session in self.repo.find_by_user_id(user_id).await? {
            if session.expires_at <= now || session.token_hash == current_hash {
                continue;
            }
            self.repo.delete(session.id).await?;
            revoked += 1;
        }
        Ok(revoked)
    }

    /// Revokes every session belonging to `user_id`. Returns the number
    /// of sessions deleted.
    ///
    /// # Errors
    ///
    /// Returns [`AuthlyError::Store`] on backend failure.
    pub async fn revoke_all_for_user(&self, user_id: UserId) -> Result<u64, AuthlyError> {
        self.repo.delete_by_user_id(user_id).await
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::collections::HashMap;
    use std::sync::{Arc, RwLock};

    use authly_crypto::hash_session_token;

    use super::*;
    use crate::clock::FixedClock;

    /// Minimal shared-state session repository for tests. `Arc` inside
    /// lets clones observe each other, so the clock can move forward
    /// across service instances while the data survives.
    #[derive(Debug, Default, Clone)]
    struct SharedSessionRepo {
        sessions: Arc<RwLock<HashMap<SessionId, Session>>>,
        by_user: Arc<RwLock<HashMap<UserId, Vec<SessionId>>>>,
    }

    impl SharedSessionRepo {
        fn new() -> Self {
            Self::default()
        }
    }

    impl SessionRepository for SharedSessionRepo {
        async fn create(&self, session: &Session) -> Result<(), AuthlyError> {
            let mut sessions = self.sessions.write().unwrap();
            if sessions.contains_key(&session.id) {
                return Err(AuthlyError::Conflict);
            }
            sessions.insert(session.id, session.clone());
            self.by_user
                .write()
                .unwrap()
                .entry(session.user_id)
                .or_default()
                .push(session.id);
            Ok(())
        }

        async fn find_by_id(&self, id: SessionId) -> Result<Option<Session>, AuthlyError> {
            Ok(self.sessions.read().unwrap().get(&id).cloned())
        }

        async fn find_by_token_hash(
            &self,
            token_hash: &str,
        ) -> Result<Option<Session>, AuthlyError> {
            Ok(self
                .sessions
                .read()
                .unwrap()
                .values()
                .find(|s| s.token_hash == token_hash)
                .cloned())
        }

        async fn update(&self, session: &Session) -> Result<(), AuthlyError> {
            let mut sessions = self.sessions.write().unwrap();
            if !sessions.contains_key(&session.id) {
                return Err(AuthlyError::NotFound);
            }
            sessions.insert(session.id, session.clone());
            Ok(())
        }

        async fn find_by_user_id(&self, user_id: UserId) -> Result<Vec<Session>, AuthlyError> {
            let sessions = self.sessions.read().unwrap();
            let by_user = self.by_user.read().unwrap();
            Ok(by_user
                .get(&user_id)
                .map(|ids| {
                    ids.iter()
                        .filter_map(|id| sessions.get(id))
                        .cloned()
                        .collect()
                })
                .unwrap_or_default())
        }

        async fn delete(&self, id: SessionId) -> Result<(), AuthlyError> {
            let mut sessions = self.sessions.write().unwrap();
            match sessions.remove(&id) {
                Some(session) => {
                    let mut by_user = self.by_user.write().unwrap();
                    if let Some(ids) = by_user.get_mut(&session.user_id) {
                        ids.retain(|sid| *sid != id);
                        if ids.is_empty() {
                            by_user.remove(&session.user_id);
                        }
                    }
                    Ok(())
                }
                None => Err(AuthlyError::NotFound),
            }
        }

        async fn delete_by_user_id(&self, user_id: UserId) -> Result<u64, AuthlyError> {
            let mut sessions = self.sessions.write().unwrap();
            let mut by_user = self.by_user.write().unwrap();
            let Some(ids) = by_user.remove(&user_id) else {
                return Ok(0);
            };
            let count = ids.len();
            for id in ids {
                sessions.remove(&id);
            }
            Ok(count as u64)
        }
    }

    type Svc = SessionService<SharedSessionRepo, FixedClock>;

    fn service_with(repo: &SharedSessionRepo, now: i64) -> Svc {
        SessionService::new(repo.clone(), FixedClock::at(now), SessionConfig::default())
    }

    #[tokio::test(flavor = "current_thread")]
    async fn create_persists_hash_only_and_matches_upstream_expiry_defaults() {
        let repo = SharedSessionRepo::new();
        let svc = service_with(&repo, 1_000_000);
        let created = svc
            .create(UserId::generate(), true, SessionContext::default())
            .await
            .unwrap();
        assert_eq!(
            created.session.expires_at - created.session.created_at,
            7 * 24 * 60 * 60,
            "remembered sessions use the 7-day default"
        );
        // Only the hash is persisted; the raw token must not appear
        // anywhere in the stored record.
        let stored = repo.find_by_id(created.session.id).await.unwrap().unwrap();
        assert_eq!(stored.token_hash, hash_session_token(&created.token));
        assert_ne!(stored.token_hash, created.token);
        assert!(!format!("{stored:?}").contains(&created.token));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn create_dont_remember_session_expires_in_one_day() {
        let repo = SharedSessionRepo::new();
        let svc = service_with(&repo, 1_000_000);
        let created = svc
            .create(UserId::generate(), false, SessionContext::default())
            .await
            .unwrap();
        assert_eq!(
            created.session.expires_at - created.session.created_at,
            DONT_REMEMBER_EXPIRY_SECS
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn create_keeps_client_context() {
        let repo = SharedSessionRepo::new();
        let svc = service_with(&repo, 1_000_000);
        let created = svc
            .create(
                UserId::generate(),
                true,
                SessionContext {
                    ip_address: Some("203.0.113.7".to_owned()),
                    user_agent: Some("test-agent".to_owned()),
                },
            )
            .await
            .unwrap();
        assert_eq!(created.session.ip_address.as_deref(), Some("203.0.113.7"));
        assert_eq!(created.session.user_agent.as_deref(), Some("test-agent"));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn validate_returns_session_and_is_valid_at_exact_expiry() {
        let repo = SharedSessionRepo::new();
        let svc = service_with(&repo, 1_000_000);
        let created = svc
            .create(UserId::generate(), true, SessionContext::default())
            .await
            .unwrap();
        // At creation time the session validates.
        assert_eq!(
            svc.validate(&created.token).await.unwrap().unwrap().id,
            created.session.id
        );
        // At the exact expiry instant the session is still valid
        // (strict less-than boundary, upstream behavior).
        let at_expiry = repo
            .find_by_id(created.session.id)
            .await
            .unwrap()
            .unwrap()
            .expires_at;
        let svc = service_with(&repo, at_expiry);
        assert!(svc.validate(&created.token).await.unwrap().is_some());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn validate_deletes_expired_sessions_and_reports_none() {
        let repo = SharedSessionRepo::new();
        let svc = service_with(&repo, 1_000_000);
        let created = svc
            .create(UserId::generate(), true, SessionContext::default())
            .await
            .unwrap();
        let expiry = created.session.expires_at;
        let svc = service_with(&repo, expiry + 1);
        assert!(svc.validate(&created.token).await.unwrap().is_none());
        // Expired rows are cleaned up during validation.
        assert!(repo.find_by_id(created.session.id).await.unwrap().is_none());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn validate_unknown_token_is_none_without_error() {
        let repo = SharedSessionRepo::new();
        let svc = service_with(&repo, 1_000_000);
        assert!(svc.validate("no-such-token").await.unwrap().is_none());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn refresh_due_boundary_matches_update_age_throttle() {
        // expires_at = 1_000_000 + 604800; due when
        // expires_at - 604800 + 86400 <= now, i.e. now >= 1_086_400.
        let repo = SharedSessionRepo::new();
        let svc = service_with(&repo, 1_000_000);
        let created = svc
            .create(UserId::generate(), true, SessionContext::default())
            .await
            .unwrap();
        assert!(!svc.is_refresh_due(&created.session, true));
        let svc = service_with(&repo, 1_086_400 - 1);
        assert!(
            !svc.is_refresh_due(&created.session, true),
            "not due one second early"
        );
        let svc = service_with(&repo, 1_086_400);
        assert!(
            svc.is_refresh_due(&created.session, true),
            "due at the inclusive boundary"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn refresh_resets_full_expiry_and_updates_timestamp() {
        let repo = SharedSessionRepo::new();
        let svc = service_with(&repo, 1_086_400);
        let created = svc
            .create(UserId::generate(), true, SessionContext::default())
            .await
            .unwrap();
        let refreshed = svc.refresh(&created.session).await.unwrap();
        assert_eq!(refreshed.expires_at, 1_086_400 + 7 * 24 * 60 * 60);
        assert_eq!(refreshed.updated_at, 1_086_400);
        // Freshness is based on created_at and must not be reset.
        assert_eq!(refreshed.created_at, created.session.created_at);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn dont_remember_sessions_are_never_refresh_due() {
        let repo = SharedSessionRepo::new();
        let svc = service_with(&repo, 10_000_000);
        let created = svc
            .create(UserId::generate(), false, SessionContext::default())
            .await
            .unwrap();
        assert!(!svc.is_refresh_due(&created.session, false));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn freshness_is_stale_at_inclusive_boundary_and_survives_refresh() {
        // created_at = now = 1_000_000; stale when now - created >= 86400.
        let repo = SharedSessionRepo::new();
        let svc = service_with(&repo, 1_000_000);
        let created = svc
            .create(UserId::generate(), true, SessionContext::default())
            .await
            .unwrap();
        assert!(svc.is_fresh(&created.session));
        let svc = service_with(&repo, 1_000_000 + 24 * 60 * 60 - 1);
        assert!(
            svc.is_fresh(&created.session),
            "fresh one second before the boundary"
        );
        let svc = service_with(&repo, 1_000_000 + 24 * 60 * 60);
        assert!(
            !svc.is_fresh(&created.session),
            "stale at the inclusive boundary"
        );
        // Refreshing does not reset freshness.
        let refreshed = svc.refresh(&created.session).await.unwrap();
        assert!(!svc.is_fresh(&refreshed));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn revoke_deletes_own_session_and_succeeds_silently_for_unknown() {
        let repo = SharedSessionRepo::new();
        let svc = service_with(&repo, 1_000_000);
        let created = svc
            .create(UserId::generate(), true, SessionContext::default())
            .await
            .unwrap();
        svc.revoke(&created.token).await.unwrap();
        assert!(repo.find_by_id(created.session.id).await.unwrap().is_none());
        // Unknown token: silent success, no error (anti-enumeration).
        svc.revoke("unknown-token").await.unwrap();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn revoke_all_for_user_counts_deleted_sessions() {
        let repo = SharedSessionRepo::new();
        let svc = service_with(&repo, 1_000_000);
        let uid = UserId::generate();
        svc.create(uid, true, SessionContext::default())
            .await
            .unwrap();
        svc.create(uid, true, SessionContext::default())
            .await
            .unwrap();
        svc.create(UserId::generate(), true, SessionContext::default())
            .await
            .unwrap();
        assert_eq!(svc.revoke_all_for_user(uid).await.unwrap(), 2);
        assert_eq!(svc.revoke_all_for_user(uid).await.unwrap(), 0);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn list_active_filters_strictly_at_the_expiry_boundary() {
        // Upstream list asymmetry: expiresAt > now (STRICT), even though
        // validation treats a session at the exact expiry instant as
        // valid.
        let repo = SharedSessionRepo::new();
        let svc = service_with(&repo, 1_000_000);
        let alive = svc
            .create(UserId::generate(), true, SessionContext::default())
            .await
            .unwrap();
        // A session already expired.
        let expired = svc
            .create(UserId::generate(), true, SessionContext::default())
            .await
            .unwrap();
        repo.update(&Session {
            expires_at: 999_999,
            ..expired.session.clone()
        })
        .await
        .unwrap();
        // A session whose expiry EQUALS now: valid for validation, but
        // excluded from the active list.
        let boundary = svc
            .create(UserId::generate(), true, SessionContext::default())
            .await
            .unwrap();
        repo.update(&Session {
            expires_at: 1_000_000,
            ..boundary.session.clone()
        })
        .await
        .unwrap();

        let active = svc
            .list_active_for_user(alive.session.user_id)
            .await
            .unwrap();
        assert_eq!(active.len(), 1);
        assert_eq!(active[0].id, alive.session.id);
        // The boundary session's owner sees an empty list.
        assert!(
            svc.list_active_for_user(boundary.session.user_id)
                .await
                .unwrap()
                .is_empty()
        );
        // ...but validation still accepts it at the exact instant.
        assert!(svc.validate(&boundary.token).await.unwrap().is_some());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn revoke_others_removes_active_sessions_except_current() {
        let repo = SharedSessionRepo::new();
        let svc = service_with(&repo, 1_000_000);
        let uid = UserId::generate();
        let current = svc
            .create(uid, true, SessionContext::default())
            .await
            .unwrap();
        let other1 = svc
            .create(uid, true, SessionContext::default())
            .await
            .unwrap();
        let other2 = svc
            .create(uid, false, SessionContext::default())
            .await
            .unwrap();
        // An already-expired "other" session must not count (or error).
        let expired_other = svc
            .create(uid, true, SessionContext::default())
            .await
            .unwrap();
        repo.update(&Session {
            expires_at: 999_999,
            ..expired_other.session.clone()
        })
        .await
        .unwrap();

        let revoked = svc.revoke_others(uid, &current.token).await.unwrap();
        assert_eq!(
            revoked, 2,
            "both active others revoked; expired one skipped"
        );
        assert!(repo.find_by_id(other1.session.id).await.unwrap().is_none());
        assert!(repo.find_by_id(other2.session.id).await.unwrap().is_none());
        // The already-expired "other" is NOT touched (upstream filters
        // active sessions before revoking); it remains until expiry
        // cleanup.
        assert!(
            repo.find_by_id(expired_other.session.id)
                .await
                .unwrap()
                .is_some()
        );
        assert!(repo.find_by_id(current.session.id).await.unwrap().is_some());
        // Revoking again is a no-op.
        assert_eq!(svc.revoke_others(uid, &current.token).await.unwrap(), 0);
    }

    /// Compile-time guard: the service is `Send + Sync` when its
    /// repository and clock are, so it can live in shared server state.
    #[test]
    fn service_is_send_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<Svc>();
    }
}
