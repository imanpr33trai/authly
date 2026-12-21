//! Thread-safe in-memory account repository (test/dev adapter).

use std::collections::HashMap;
use std::sync::{Arc, RwLock};

use authly_core::account::Account;
use authly_core::error::AuthlyError;
use authly_core::ids::{AccountId, UserId};
use authly_core::repository::AccountRepository;

/// In-memory [`AccountRepository`].
///
/// Cheap to clone: clones share the same backing state. Lookups by user
/// and by provider key are linear scans — fine for the test/dev adapter;
/// real adapters should index `userId` (upstream does) and the provider
/// identity key.
#[derive(Debug, Default, Clone)]
pub struct InMemoryAccountRepository {
    accounts: Arc<RwLock<HashMap<AccountId, Account>>>,
}

impl InMemoryAccountRepository {
    /// Creates an empty repository.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl AccountRepository for InMemoryAccountRepository {
    async fn create(&self, account: &Account) -> Result<(), AuthlyError> {
        let mut accounts = self.accounts.write().map_err(poisoned)?;
        if accounts.contains_key(&account.id) {
            return Err(AuthlyError::Conflict);
        }
        accounts.insert(account.id, account.clone());
        Ok(())
    }

    async fn find_by_id(&self, id: AccountId) -> Result<Option<Account>, AuthlyError> {
        Ok(self.accounts.read().map_err(poisoned)?.get(&id).cloned())
    }

    async fn find_by_user_id(&self, user_id: UserId) -> Result<Vec<Account>, AuthlyError> {
        let accounts = self.accounts.read().map_err(poisoned)?;
        let mut found: Vec<Account> = accounts
            .values()
            .filter(|account| account.user_id == user_id)
            .cloned()
            .collect();
        // Deterministic order for tests: sort by primary key.
        found.sort_by_key(|account| account.id);
        Ok(found)
    }

    async fn find_by_provider_key(
        &self,
        provider_id: &str,
        account_id: &str,
    ) -> Result<Option<Account>, AuthlyError> {
        let accounts = self.accounts.read().map_err(poisoned)?;
        let matches: Vec<&Account> = accounts
            .values()
            .filter(|account| {
                account.provider_id == provider_id && account.account_id == account_id
            })
            .collect();
        match matches.len() {
            0 => Ok(None),
            1 => Ok(Some(matches[0].clone())),
            _ => Err(AuthlyError::Ambiguous(format!(
                "multiple accounts match provider '{provider_id}' for the same account id"
            ))),
        }
    }

    async fn update(&self, account: &Account) -> Result<(), AuthlyError> {
        let mut accounts = self.accounts.write().map_err(poisoned)?;
        if !accounts.contains_key(&account.id) {
            return Err(AuthlyError::NotFound);
        }
        accounts.insert(account.id, account.clone());
        Ok(())
    }

    async fn delete(&self, id: AccountId) -> Result<(), AuthlyError> {
        // Upstream deleteWithHooks: deleting a missing row is a silent
        // no-op, not an error.
        self.accounts.write().map_err(poisoned)?.remove(&id);
        Ok(())
    }

    async fn delete_by_user_id(&self, user_id: UserId) -> Result<u64, AuthlyError> {
        let mut accounts = self.accounts.write().map_err(poisoned)?;
        let ids: Vec<AccountId> = accounts
            .values()
            .filter(|account| account.user_id == user_id)
            .map(|account| account.id)
            .collect();
        for id in &ids {
            accounts.remove(id);
        }
        u64::try_from(ids.len())
            .map_err(|_| AuthlyError::Store("account count overflow".to_owned()))
    }
}

fn poisoned<T>(_: T) -> AuthlyError {
    AuthlyError::Store("in-memory store lock poisoned".to_owned())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use authly_core::account::{Account, CREDENTIAL_PROVIDER_ID};
    use authly_core::error::AuthlyError;
    use authly_core::ids::{AccountId, UserId};

    use super::*;

    fn credential_account(user_id: UserId) -> Account {
        Account::new_credential(user_id, Some("$argon2id$hash".to_owned()), 1_000)
    }

    #[tokio::test(flavor = "current_thread")]
    async fn create_find_update_delete_roundtrip() {
        let repo = InMemoryAccountRepository::new();
        let account = credential_account(UserId::generate());
        repo.create(&account).await.unwrap();
        assert_eq!(
            repo.find_by_id(account.id).await.unwrap(),
            Some(account.clone())
        );

        let mut updated = account.clone();
        updated.set_password_hash(Some("rotated".to_owned()));
        repo.update(&updated).await.unwrap();
        assert_eq!(
            repo.find_by_id(account.id)
                .await
                .unwrap()
                .unwrap()
                .password_hash(),
            Some("rotated")
        );

        repo.delete(account.id).await.unwrap();
        assert_eq!(repo.find_by_id(account.id).await.unwrap(), None);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn duplicate_id_conflicts() {
        let repo = InMemoryAccountRepository::new();
        let account = credential_account(UserId::generate());
        repo.create(&account).await.unwrap();
        assert_eq!(repo.create(&account).await, Err(AuthlyError::Conflict));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn update_missing_is_not_found() {
        let repo = InMemoryAccountRepository::new();
        let mut ghost = credential_account(UserId::generate());
        ghost.id = AccountId::generate();
        assert_eq!(repo.update(&ghost).await, Err(AuthlyError::NotFound));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn delete_missing_is_silent_success() {
        // Upstream deleteWithHooks skips the delete when nothing matches.
        let repo = InMemoryAccountRepository::new();
        assert!(repo.delete(AccountId::generate()).await.is_ok());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn find_by_user_id_lists_all_accounts_of_user() {
        let repo = InMemoryAccountRepository::new();
        let uid = UserId::generate();
        let credential = credential_account(uid);
        let mut oauth = credential_account(uid);
        oauth.provider_id = "github".to_owned();
        oauth.account_id = "gh-42".to_owned();
        repo.create(&credential).await.unwrap();
        repo.create(&oauth).await.unwrap();
        let listed = repo.find_by_user_id(uid).await.unwrap();
        assert_eq!(listed.len(), 2);
        assert!(
            repo.find_by_user_id(UserId::generate())
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn find_by_provider_key_matches_exactly_and_flags_ambiguity() {
        let repo = InMemoryAccountRepository::new();
        let uid = UserId::generate();
        let account = credential_account(uid);
        repo.create(&account).await.unwrap();
        assert_eq!(
            repo.find_by_provider_key(CREDENTIAL_PROVIDER_ID, &uid.to_string())
                .await
                .unwrap()
                .unwrap()
                .id,
            account.id
        );
        assert_eq!(
            repo.find_by_provider_key(CREDENTIAL_PROVIDER_ID, "nope")
                .await
                .unwrap(),
            None
        );

        // A second account with the same provider identity is corrupt
        // state: the lookup must fail loudly (upstream throws).
        let mut duplicate = credential_account(uid);
        duplicate.id = AccountId::generate();
        repo.create(&duplicate).await.unwrap();
        let err = repo
            .find_by_provider_key(CREDENTIAL_PROVIDER_ID, &uid.to_string())
            .await
            .expect_err("ambiguous key must error");
        assert!(matches!(err, AuthlyError::Ambiguous(_)));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn delete_by_user_id_counts_and_removes() {
        let repo = InMemoryAccountRepository::new();
        let uid = UserId::generate();
        repo.create(&credential_account(uid)).await.unwrap();
        repo.create(&credential_account(uid)).await.unwrap();
        repo.create(&credential_account(UserId::generate()))
            .await
            .unwrap();
        assert_eq!(repo.delete_by_user_id(uid).await.unwrap(), 2);
        assert_eq!(repo.delete_by_user_id(uid).await.unwrap(), 0);
        assert!(repo.find_by_user_id(uid).await.unwrap().is_empty());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn clones_share_state() {
        let repo = InMemoryAccountRepository::new();
        let clone = repo.clone();
        let account = credential_account(UserId::generate());
        repo.create(&account).await.unwrap();
        assert!(clone.find_by_id(account.id).await.unwrap().is_some());
    }

    #[test]
    fn concurrent_duplicate_create_yields_exactly_one_conflict() {
        // Security regression guard: the PK-conflict contract must hold
        // under concurrent creation of the same identity, not just
        // sequential calls.
        let repo = std::sync::Arc::new(InMemoryAccountRepository::new());
        let dup = credential_account(UserId::generate());
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));

        let handles: Vec<_> = (0..2)
            .map(|_| {
                let repo = std::sync::Arc::clone(&repo);
                let dup = dup.clone();
                let barrier = std::sync::Arc::clone(&barrier);
                std::thread::spawn(move || {
                    barrier.wait();
                    tokio::runtime::Builder::new_current_thread()
                        .build()
                        .unwrap()
                        .block_on(repo.create(&dup))
                })
            })
            .collect();

        let outcomes: Vec<_> = handles
            .into_iter()
            .map(|handle| handle.join().unwrap())
            .collect();
        let conflicts = outcomes
            .iter()
            .filter(|result| **result == Err(AuthlyError::Conflict))
            .count();
        assert_eq!(conflicts, 1, "exactly one create must win: {outcomes:?}");
        assert_eq!(
            outcomes.iter().filter(|r| r.is_ok()).count(),
            1,
            "exactly one create must succeed"
        );
        // The row exists exactly once.
        let stored = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(repo.find_by_id(dup.id));
        assert_eq!(stored.unwrap().unwrap().id, dup.id);
    }
}
