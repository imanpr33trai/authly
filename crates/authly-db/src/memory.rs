//! Thread-safe in-memory repository implementations.
//!
//! Intended for tests and development only. Uses `std::sync::RwLock` with
//! short, wait-free critical sections that never span an `await` point, so
//! async executors are never blocked for long.

use std::collections::HashMap;
use std::sync::RwLock;

use authly_core::error::AuthlyError;
use authly_core::ids::{SessionId, UserId};
use std::sync::Arc;

use authly_core::repository::{SessionRepository, UserRepository};
use authly_core::session::Session;
use authly_core::user::User;

/// In-memory [`UserRepository`].
///
/// Maintains a secondary email index so `find_by_email` is exact and
/// consistent with the primary store. Cheap to clone: clones share the
/// same backing state, matching how adapters are shared across server
/// tasks.
#[derive(Debug, Default, Clone)]
pub struct InMemoryUserRepository {
    users: Arc<RwLock<HashMap<UserId, User>>>,
    emails: Arc<RwLock<HashMap<String, UserId>>>,
}

impl InMemoryUserRepository {
    /// Creates an empty repository.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl UserRepository for InMemoryUserRepository {
    async fn create(&self, user: &User) -> Result<(), AuthlyError> {
        {
            let emails = self.emails.read().map_err(poisoned)?;
            if emails.contains_key(&user.email) {
                return Err(AuthlyError::Conflict);
            }
        }
        let mut users = self.users.write().map_err(poisoned)?;
        if users.contains_key(&user.id) {
            return Err(AuthlyError::Conflict);
        }
        users.insert(user.id, user.clone());
        // The email index must stay consistent with the primary store.
        self.emails
            .write()
            .map_err(poisoned)?
            .insert(user.email.clone(), user.id);
        Ok(())
    }

    async fn find_by_id(&self, id: UserId) -> Result<Option<User>, AuthlyError> {
        Ok(self.users.read().map_err(poisoned)?.get(&id).cloned())
    }

    async fn find_by_email(&self, email: &str) -> Result<Option<User>, AuthlyError> {
        let emails = self.emails.read().map_err(poisoned)?;
        let users = self.users.read().map_err(poisoned)?;
        Ok(emails.get(email).and_then(|id| users.get(id)).cloned())
    }

    async fn update(&self, user: &User) -> Result<(), AuthlyError> {
        let mut users = self.users.write().map_err(poisoned)?;
        let existing = users.get_mut(&user.id).ok_or(AuthlyError::NotFound)?;
        if existing.email != user.email {
            let mut emails = self.emails.write().map_err(poisoned)?;
            if emails.contains_key(&user.email) {
                return Err(AuthlyError::Conflict);
            }
            emails.remove(&existing.email);
            emails.insert(user.email.clone(), user.id);
        }
        *existing = user.clone();
        Ok(())
    }

    async fn delete(&self, id: UserId) -> Result<(), AuthlyError> {
        let mut users = self.users.write().map_err(poisoned)?;
        let existing = users.remove(&id).ok_or(AuthlyError::NotFound)?;
        self.emails
            .write()
            .map_err(poisoned)?
            .remove(&existing.email);
        Ok(())
    }
}

/// In-memory [`SessionRepository`].
///
/// Cheap to clone: clones share the same backing state.
#[derive(Debug, Default, Clone)]
pub struct InMemorySessionRepository {
    sessions: Arc<RwLock<HashMap<SessionId, Session>>>,
    by_user: Arc<RwLock<HashMap<UserId, Vec<SessionId>>>>,
}

impl InMemorySessionRepository {
    /// Creates an empty repository.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl SessionRepository for InMemorySessionRepository {
    async fn create(&self, session: &Session) -> Result<(), AuthlyError> {
        let mut sessions = self.sessions.write().map_err(poisoned)?;
        if sessions.contains_key(&session.id) {
            return Err(AuthlyError::Conflict);
        }
        sessions.insert(session.id, session.clone());
        self.by_user
            .write()
            .map_err(poisoned)?
            .entry(session.user_id)
            .or_default()
            .push(session.id);
        Ok(())
    }

    async fn find_by_id(&self, id: SessionId) -> Result<Option<Session>, AuthlyError> {
        Ok(self.sessions.read().map_err(poisoned)?.get(&id).cloned())
    }

    async fn find_by_token_hash(&self, token_hash: &str) -> Result<Option<Session>, AuthlyError> {
        // Linear scan is fine for the in-memory test/dev adapter; real
        // adapters should index the token-hash column.
        let sessions = self.sessions.read().map_err(poisoned)?;
        Ok(sessions
            .values()
            .find(|session| session.token_hash == token_hash)
            .cloned())
    }

    async fn update(&self, session: &Session) -> Result<(), AuthlyError> {
        let mut sessions = self.sessions.write().map_err(poisoned)?;
        // Insert only when the key already exists to preserve NotFound
        // semantics without resurrecting deleted rows.
        if !sessions.contains_key(&session.id) {
            return Err(AuthlyError::NotFound);
        }
        sessions.insert(session.id, session.clone());
        Ok(())
    }

    async fn find_by_user_id(&self, user_id: UserId) -> Result<Vec<Session>, AuthlyError> {
        let sessions = self.sessions.read().map_err(poisoned)?;
        let by_user = self.by_user.read().map_err(poisoned)?;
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
        let mut sessions = self.sessions.write().map_err(poisoned)?;
        let session = sessions.remove(&id).ok_or(AuthlyError::NotFound)?;
        let mut by_user = self.by_user.write().map_err(poisoned)?;
        if let Some(ids) = by_user.get_mut(&session.user_id) {
            ids.retain(|sid| *sid != id);
            if ids.is_empty() {
                by_user.remove(&session.user_id);
            }
        }
        Ok(())
    }

    async fn delete_by_user_id(&self, user_id: UserId) -> Result<u64, AuthlyError> {
        let mut sessions = self.sessions.write().map_err(poisoned)?;
        let mut by_user = self.by_user.write().map_err(poisoned)?;
        let Some(ids) = by_user.remove(&user_id) else {
            return Ok(0);
        };
        let count = ids.len();
        for id in ids {
            sessions.remove(&id);
        }
        u64::try_from(count).map_err(|_| AuthlyError::Store("session count overflow".to_owned()))
    }
}

fn poisoned<T>(_: T) -> AuthlyError {
    AuthlyError::Store("in-memory store lock poisoned".to_owned())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use authly_core::error::AuthlyError;

    use super::*;

    fn user(id: UserId, email: &str) -> User {
        User {
            id,
            name: "Test User".to_owned(),
            email: email.to_owned(),
            email_verified: false,
            image: None,
            created_at: 1_000,
            updated_at: 1_000,
        }
    }

    fn session(id: SessionId, user_id: UserId) -> Session {
        Session {
            id,
            user_id,
            token_hash: "hash".to_owned(),
            expires_at: 2_000,
            ip_address: None,
            user_agent: None,
            created_at: 1_000,
            updated_at: 1_000,
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn user_create_find_update_delete_roundtrip() {
        let repo = InMemoryUserRepository::new();
        let u = user(UserId::generate(), "a@example.com");
        repo.create(&u).await.unwrap();
        assert_eq!(repo.find_by_id(u.id).await.unwrap(), Some(u.clone()));
        assert_eq!(
            repo.find_by_email("a@example.com").await.unwrap(),
            Some(u.clone())
        );
        assert_eq!(
            repo.find_by_email("missing@example.com").await.unwrap(),
            None
        );

        let mut updated = u.clone();
        updated.name = "Renamed".to_owned();
        repo.update(&updated).await.unwrap();
        assert_eq!(
            repo.find_by_id(u.id).await.unwrap().unwrap().name,
            "Renamed"
        );

        repo.delete(u.id).await.unwrap();
        assert_eq!(repo.find_by_id(u.id).await.unwrap(), None);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn duplicate_email_conflicts() {
        let repo = InMemoryUserRepository::new();
        let u = user(UserId::generate(), "a@example.com");
        repo.create(&u).await.unwrap();
        let duplicate = user(UserId::generate(), "a@example.com");
        assert_eq!(repo.create(&duplicate).await, Err(AuthlyError::Conflict));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn duplicate_id_conflicts() {
        let repo = InMemoryUserRepository::new();
        let u = user(UserId::generate(), "a@example.com");
        repo.create(&u).await.unwrap();
        assert_eq!(repo.create(&u).await, Err(AuthlyError::Conflict));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn update_and_delete_missing_user_not_found() {
        let repo = InMemoryUserRepository::new();
        let missing = user(UserId::generate(), "gone@example.com");
        assert_eq!(repo.update(&missing).await, Err(AuthlyError::NotFound));
        assert_eq!(repo.delete(missing.id).await, Err(AuthlyError::NotFound));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn update_to_taken_email_conflicts_and_keeps_index_consistent() {
        let repo = InMemoryUserRepository::new();
        let a = user(UserId::generate(), "a@example.com");
        let b = user(UserId::generate(), "b@example.com");
        repo.create(&a).await.unwrap();
        repo.create(&b).await.unwrap();

        let mut moved = a.clone();
        moved.email = "b@example.com".to_owned();
        assert_eq!(repo.update(&moved).await, Err(AuthlyError::Conflict));
        // Original lookup must still work after the failed rename.
        assert_eq!(
            repo.find_by_email("a@example.com")
                .await
                .unwrap()
                .unwrap()
                .id,
            a.id
        );

        let mut renamed = a.clone();
        renamed.email = "c@example.com".to_owned();
        repo.update(&renamed).await.unwrap();
        assert_eq!(repo.find_by_email("a@example.com").await.unwrap(), None);
        assert_eq!(
            repo.find_by_email("c@example.com")
                .await
                .unwrap()
                .unwrap()
                .id,
            a.id
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn delete_removes_email_index_entry() {
        let repo = InMemoryUserRepository::new();
        let u = user(UserId::generate(), "a@example.com");
        repo.create(&u).await.unwrap();
        repo.delete(u.id).await.unwrap();
        assert_eq!(repo.find_by_email("a@example.com").await.unwrap(), None);
        // The email must be reusable after deletion.
        let again = user(UserId::generate(), "a@example.com");
        assert!(repo.create(&again).await.is_ok());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn session_lifecycle_and_user_listing() {
        let repo = InMemorySessionRepository::new();
        let uid = UserId::generate();
        let s1 = session(SessionId::generate(), uid);
        let s2 = session(SessionId::generate(), uid);
        repo.create(&s1).await.unwrap();
        repo.create(&s2).await.unwrap();

        let mut listed = repo.find_by_user_id(uid).await.unwrap();
        listed.sort_by_key(|s| s.id);
        let mut expected = vec![s1.clone(), s2.clone()];
        expected.sort_by_key(|s| s.id);
        assert_eq!(listed, expected);
        assert_eq!(
            repo.find_by_user_id(UserId::generate()).await.unwrap(),
            Vec::<Session>::new()
        );

        repo.delete(s1.id).await.unwrap();
        assert_eq!(repo.find_by_id(s1.id).await.unwrap(), None);
        assert_eq!(repo.find_by_user_id(uid).await.unwrap(), vec![s2.clone()]);

        assert_eq!(repo.delete_by_user_id(uid).await.unwrap(), 1);
        assert_eq!(
            repo.find_by_user_id(uid).await.unwrap(),
            Vec::<Session>::new()
        );
        assert_eq!(repo.delete_by_user_id(uid).await.unwrap(), 0);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn duplicate_session_id_conflicts_and_delete_missing_not_found() {
        let repo = InMemorySessionRepository::new();
        let s = session(SessionId::generate(), UserId::generate());
        repo.create(&s).await.unwrap();
        assert_eq!(repo.create(&s).await, Err(AuthlyError::Conflict));
        assert_eq!(
            repo.delete(SessionId::generate()).await,
            Err(AuthlyError::NotFound)
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn find_by_token_hash_hits_exact_match_only() {
        let repo = InMemorySessionRepository::new();
        let mut s = session(SessionId::generate(), UserId::generate());
        s.token_hash = "abc123".to_owned();
        repo.create(&s).await.unwrap();
        let other = session(SessionId::generate(), UserId::generate());
        repo.create(&other).await.unwrap();

        assert_eq!(
            repo.find_by_token_hash("abc123").await.unwrap().unwrap().id,
            s.id
        );
        assert_eq!(repo.find_by_token_hash("nope").await.unwrap(), None);
        // Exact match: no prefix or substring matching.
        assert_eq!(repo.find_by_token_hash("abc").await.unwrap(), None);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn session_update_persists_changes_and_reports_missing() {
        let repo = InMemorySessionRepository::new();
        let mut s = session(SessionId::generate(), UserId::generate());
        repo.create(&s).await.unwrap();
        s.expires_at = 9_999;
        s.token_hash = "rotated".to_owned();
        repo.update(&s).await.unwrap();
        assert_eq!(repo.find_by_id(s.id).await.unwrap().unwrap(), s);

        let mut ghost = session(SessionId::generate(), UserId::generate());
        ghost.id = SessionId::generate();
        assert_eq!(repo.update(&ghost).await, Err(AuthlyError::NotFound));
    }
}
