//! Credential service: lookup and verification of password credentials
//! with upstream anti-enumeration semantics.
//!
//! Ported from Better Auth at pinned commit `52fab016`:
//! - Credential lookup uses the exact `findCredentialAccount`
//!   predicates: `userId` AND `providerId="credential"` AND
//!   `accountId=userId` (`db/internal-adapter.ts`).
//! - Verification failure paths are uniform: a missing credential
//!   account, a credential account without a stored hash, and a wrong
//!   password are indistinguishable — every path performs the same
//!   work (a dummy hash of the supplied password, matching upstream's
//!   timing equalization on `sign-in.ts` and `checkPassword`) and
//!   reports the same rejection.
//! - A malformed stored hash is an error, not a rejection: upstream
//!   lets `verifyPassword`'s throw propagate (it becomes a 500); Authly
//!   surfaces [`AuthlyError::Crypto`].
//! - Password updates mirror upstream `updatePassword` `updateMany`
//!   semantics: rows matching the credential predicates are updated;
//!   when no row matches the operation silently succeeds (count 0).

use authly_crypto::PasswordHasher;

use crate::account::{Account, CREDENTIAL_PROVIDER_ID};
use crate::error::AuthlyError;
use crate::ids::UserId;
use crate::password_policy::PasswordPolicy;
use crate::repository::AccountRepository;

/// Outcome of a credential verification. Rejections carry no detail:
/// unknown user, absent credential, absent hash, and wrong password all
/// map to [`CredentialVerification::Rejected`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialVerification {
    /// The password matched the stored credential.
    Verified,
    /// The password did not verify — or no credential exists to verify
    /// against. Deliberately indistinguishable to callers.
    Rejected,
}

/// Credential operations over an account repository and a password
/// hasher.
///
/// The service owns the upstream password-length policy and enforces it
/// before any hashing work: verification paths check the maximum only,
/// password-setting paths check minimum and maximum — mirroring
/// upstream's `assertPasswordNotTooLong` / `assertPasswordNotTooShort`
/// call sites, which run before lookup and before any hash/verify work
/// (proven by upstream tests asserting the hash/verify mocks are never
/// called on rejection).
#[derive(Debug, Clone)]
pub struct CredentialService<A: AccountRepository, H: PasswordHasher> {
    accounts: A,
    hasher: H,
    policy: PasswordPolicy,
}

impl<A: AccountRepository, H: PasswordHasher> CredentialService<A, H> {
    /// Creates a service over the given account repository and hasher,
    /// with the default password policy (min 8 / max 128).
    #[must_use]
    pub fn new(accounts: A, hasher: H) -> Self {
        Self {
            accounts,
            hasher,
            policy: PasswordPolicy::default(),
        }
    }

    /// Creates a service with an explicit password policy.
    #[must_use]
    pub const fn with_policy(accounts: A, hasher: H, policy: PasswordPolicy) -> Self {
        Self {
            accounts,
            hasher,
            policy,
        }
    }

    /// Returns the configured password policy.
    #[must_use]
    pub const fn policy(&self) -> &PasswordPolicy {
        &self.policy
    }

    /// Looks up the credential account for `user_id`.
    ///
    /// Uses the upstream `findCredentialAccount` predicates. If more
    /// than one row matches — corrupt state upstream silently tolerates
    /// via `findOne` — this returns [`AuthlyError::Ambiguous`]; failing
    /// loudly on ambiguous identity is Authly's deliberate hardening.
    ///
    /// # Errors
    ///
    /// Returns [`AuthlyError::Ambiguous`] on duplicate credential rows
    /// and [`AuthlyError::Store`] on backend failure.
    pub async fn find_credential(&self, user_id: UserId) -> Result<Option<Account>, AuthlyError> {
        let matches: Vec<Account> = self
            .accounts
            .find_by_user_id(user_id)
            .await?
            .into_iter()
            .filter(|account| {
                account.provider_id == CREDENTIAL_PROVIDER_ID
                    && account.account_id == user_id.to_string()
            })
            .collect();
        match matches.len() {
            0 => Ok(None),
            1 => Ok(matches.into_iter().next()),
            _ => Err(AuthlyError::Ambiguous(
                "multiple credential accounts match the same user".to_owned(),
            )),
        }
    }

    /// Verifies a password against the user's credential account.
    ///
    /// The maximum-length policy check runs FIRST, before any lookup or
    /// hashing work (upstream rejects over-long passwords with
    /// `PASSWORD_TOO_LONG` before touching the hasher, on known and
    /// unknown accounts alike).
    ///
    /// Past that gate, the same work happens on every rejection path:
    /// when no credential account exists or the account has no stored
    /// hash, a dummy hash of the supplied password is computed and
    /// discarded (upstream timing equalization), and the outcome is
    /// identical to a wrong password.
    ///
    /// # Errors
    ///
    /// Returns [`AuthlyError::PasswordTooLong`] before any hashing when
    /// the raw password exceeds the policy maximum (upstream parity, a
    /// deliberate exception to uniform rejection), [`AuthlyError::Crypto`]
    /// when the stored hash is malformed (propagates like upstream's
    /// uncaught verify error), and [`AuthlyError::Store`] on backend
    /// failure. Credential rejections themselves are
    /// [`CredentialVerification::Rejected`], not errors.
    pub async fn verify(
        &self,
        user_id: UserId,
        password: &str,
    ) -> Result<CredentialVerification, AuthlyError> {
        self.policy.validate_for_verification(password)?;
        let Some(account) = self.find_credential(user_id).await? else {
            self.dummy_hash_public(password).await?;
            return Ok(CredentialVerification::Rejected);
        };
        let Some(stored_hash) = account.password_hash().map(str::to_owned) else {
            self.dummy_hash_public(password).await?;
            return Ok(CredentialVerification::Rejected);
        };
        let matched = self
            .hasher
            .verify_password(password, &stored_hash)
            .map_err(crypto_error)?;
        if matched {
            Ok(CredentialVerification::Verified)
        } else {
            Ok(CredentialVerification::Rejected)
        }
    }

    /// Verifies a password against an explicit stored hash (upstream
    /// `checkPassword` shape, minus its enumeration protections which
    /// live at the HTTP layer).
    ///
    /// The maximum-length policy check runs before verification.
    ///
    /// # Errors
    ///
    /// Returns [`AuthlyError::PasswordTooLong`] when the raw password
    /// exceeds the policy maximum and [`AuthlyError::Crypto`] on
    /// malformed hash or hashing failure.
    pub async fn verify_against(
        &self,
        password: &str,
        stored_hash: &str,
    ) -> Result<CredentialVerification, AuthlyError> {
        self.policy.validate_for_verification(password)?;
        let matched = self
            .hasher
            .verify_password(password, stored_hash)
            .map_err(crypto_error)?;
        Ok(if matched {
            CredentialVerification::Verified
        } else {
            CredentialVerification::Rejected
        })
    }

    /// Replaces the user's password: validates the new password with the
    /// setting-path policy (minimum AND maximum), hashes it, and updates
    /// the stored credential row. Returns the number of updated rows.
    ///
    /// Mirrors the upstream change-password flow: the policy assertions
    /// run before hashing, and the account row's `updated_at` is bumped
    /// to `now_unix` (upstream `onUpdate` semantics on the account
    /// table). Mirrors upstream `updatePassword` (`updateMany`
    /// semantics): zero matching rows is a silent success, not an error.
    ///
    /// # Errors
    ///
    /// Returns [`AuthlyError::PasswordTooShort`] or
    /// [`AuthlyError::PasswordTooLong`] before any hashing,
    /// [`AuthlyError::Ambiguous`] on duplicate credential rows,
    /// [`AuthlyError::Store`] on backend failure, and
    /// [`AuthlyError::Crypto`] if hashing fails.
    pub async fn update_password(
        &self,
        user_id: UserId,
        new_password: &str,
        now_unix: i64,
    ) -> Result<u64, AuthlyError> {
        self.policy.validate_for_setting(new_password)?;
        let credential = self.find_credential(user_id).await?;
        let Some(mut account) = credential else {
            return Ok(0);
        };
        let new_hash = self
            .hasher
            .hash_password(new_password)
            .map_err(crypto_error)?;
        account.set_password_hash(Some(new_hash));
        account.updated_at = now_unix;
        self.accounts.update(&account).await?;
        Ok(1)
    }

    /// Links a new credential account for `user_id`: validates the
    /// password with the setting-path policy, hashes it, and creates the
    /// account row (upstream `linkAccount` with `providerId="credential"`,
    /// `accountId=userId`).
    ///
    /// No duplicate guard exists at the storage layer upstream; callers
    /// (the future sign-up flow) must check for an existing credential
    /// first, exactly like upstream's user-level duplicate check.
    ///
    /// # Errors
    ///
    /// Returns [`AuthlyError::PasswordTooShort`] or
    /// [`AuthlyError::PasswordTooLong`] before any hashing,
    /// [`AuthlyError::Store`] on backend failure, and
    /// [`AuthlyError::Conflict`] on duplicate account ID.
    pub async fn link_credential(
        &self,
        user_id: UserId,
        password: &str,
        now_unix: i64,
    ) -> Result<Account, AuthlyError> {
        self.policy.validate_for_setting(password)?;
        let hash = self.hasher.hash_password(password).map_err(crypto_error)?;
        let account = Account::new_credential(user_id, Some(hash), now_unix);
        self.accounts.create(&account).await?;
        Ok(account)
    }

    /// Hashes a password for storage (the raw password never outlives
    /// the call; NFKC normalization happens inside the hasher).
    ///
    /// # Errors
    ///
    /// Returns [`AuthlyError::Crypto`] if hashing fails.
    pub async fn hash_for_storage(&self, password: &str) -> Result<String, AuthlyError> {
        self.hasher.hash_password(password).map_err(crypto_error)
    }

    /// Persists a pre-built account record (used by composed flows that
    /// control user creation themselves and need transaction-like
    /// compensation on failure).
    ///
    /// # Errors
    ///
    /// Returns [`AuthlyError::Store`] on backend failure and
    /// [`AuthlyError::Conflict`] on duplicate ID.
    pub async fn link_created(&self, account: &Account) -> Result<(), AuthlyError> {
        self.accounts.create(account).await
    }

    /// Deletes every account belonging to `user_id`; compensation
    /// helper for flows that approximate upstream transactions.
    ///
    /// # Errors
    ///
    /// Returns [`AuthlyError::Store`] on backend failure.
    pub async fn delete_for(&self, user_id: UserId) -> Result<u64, AuthlyError> {
        self.accounts.delete_by_user_id(user_id).await
    }

    /// Burns hashing work without using the result, mirroring upstream's
    /// dummy-hash timing equalization. Public so composed flows (the
    /// email/password service) apply the same work on their own
    /// missing-account paths.
    ///
    /// # Errors
    ///
    /// Returns [`AuthlyError::Crypto`] if hashing fails.
    pub async fn dummy_hash_public(&self, password: &str) -> Result<(), AuthlyError> {
        let _ = self.hasher.hash_password(password).map_err(crypto_error)?;
        Ok(())
    }
}

fn crypto_error(error: authly_crypto::CryptoError) -> AuthlyError {
    // CryptoError messages are static strings; they never contain
    // password or hash material.
    AuthlyError::Crypto(error.to_string())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, RwLock};

    use super::*;
    use crate::ids::AccountId;

    /// Counting wrapper around a real Argon2 hasher, to assert the
    /// dummy-hash work happens on the missing-credential paths.
    #[derive(Clone)]
    struct CountingHasher {
        hash_calls: Arc<AtomicUsize>,
        verify_calls: Arc<AtomicUsize>,
    }

    impl CountingHasher {
        fn new() -> Self {
            Self {
                hash_calls: Arc::new(AtomicUsize::new(0)),
                verify_calls: Arc::new(AtomicUsize::new(0)),
            }
        }
    }

    impl PasswordHasher for CountingHasher {
        fn hash_password(&self, password: &str) -> Result<String, authly_crypto::CryptoError> {
            self.hash_calls.fetch_add(1, Ordering::SeqCst);
            authly_crypto::Argon2PasswordHasher::default().hash_password(password)
        }

        fn verify_password(
            &self,
            password: &str,
            hash: &str,
        ) -> Result<bool, authly_crypto::CryptoError> {
            self.verify_calls.fetch_add(1, Ordering::SeqCst);
            authly_crypto::Argon2PasswordHasher::default().verify_password(password, hash)
        }
    }

    /// Shared-state in-memory account repository (test double).
    #[derive(Debug, Default, Clone)]
    struct SharedAccountRepo {
        accounts: Arc<RwLock<HashMap<AccountId, Account>>>,
    }

    impl SharedAccountRepo {
        fn new() -> Self {
            Self::default()
        }
    }

    impl AccountRepository for SharedAccountRepo {
        async fn create(&self, account: &Account) -> Result<(), AuthlyError> {
            let mut accounts = self.accounts.write().unwrap();
            if accounts.contains_key(&account.id) {
                return Err(AuthlyError::Conflict);
            }
            accounts.insert(account.id, account.clone());
            Ok(())
        }

        async fn find_by_id(&self, id: AccountId) -> Result<Option<Account>, AuthlyError> {
            Ok(self.accounts.read().unwrap().get(&id).cloned())
        }

        async fn find_by_user_id(&self, user_id: UserId) -> Result<Vec<Account>, AuthlyError> {
            Ok(self
                .accounts
                .read()
                .unwrap()
                .values()
                .filter(|a| a.user_id == user_id)
                .cloned()
                .collect())
        }

        async fn find_by_provider_key(
            &self,
            provider_id: &str,
            account_id: &str,
        ) -> Result<Option<Account>, AuthlyError> {
            let matches: Vec<Account> = self
                .accounts
                .read()
                .unwrap()
                .values()
                .filter(|a| a.provider_id == provider_id && a.account_id == account_id)
                .cloned()
                .collect();
            match matches.len() {
                0 => Ok(None),
                1 => Ok(matches.into_iter().next()),
                _ => Err(AuthlyError::Ambiguous(format!(
                    "multiple accounts match provider {provider_id}"
                ))),
            }
        }

        async fn update(&self, account: &Account) -> Result<(), AuthlyError> {
            let mut accounts = self.accounts.write().unwrap();
            if !accounts.contains_key(&account.id) {
                return Err(AuthlyError::NotFound);
            }
            accounts.insert(account.id, account.clone());
            Ok(())
        }

        async fn delete(&self, id: AccountId) -> Result<(), AuthlyError> {
            self.accounts.write().unwrap().remove(&id);
            Ok(())
        }

        async fn delete_by_user_id(&self, user_id: UserId) -> Result<u64, AuthlyError> {
            let mut accounts = self.accounts.write().unwrap();
            let ids: Vec<AccountId> = accounts
                .values()
                .filter(|a| a.user_id == user_id)
                .map(|a| a.id)
                .collect();
            for id in &ids {
                accounts.remove(id);
            }
            Ok(ids.len() as u64)
        }
    }

    type Svc = CredentialService<SharedAccountRepo, CountingHasher>;

    fn service() -> (Svc, SharedAccountRepo, CountingHasher) {
        let repo = SharedAccountRepo::new();
        let hasher = CountingHasher::new();
        let svc = CredentialService::new(repo.clone(), hasher.clone());
        (svc, repo, hasher)
    }

    #[tokio::test(flavor = "current_thread")]
    async fn verify_round_trip_with_real_hasher() {
        // link_credential now validates and hashes internally: the raw
        // fullwidth password passes the setting policy (10 UTF-16 units).
        let (svc, _repo, _) = service();
        let uid = UserId::generate();
        svc.link_credential(uid, "비밀번호１２３４５６", 1_000)
            .await
            .unwrap();

        // Raw fullwidth form and its NFKC form both verify (the hasher
        // normalized at link time and normalizes again at verify time).
        assert_eq!(
            svc.verify(uid, "비밀번호１２３４５６").await.unwrap(),
            CredentialVerification::Verified
        );
        assert_eq!(
            svc.verify(uid, "비밀번호123456").await.unwrap(),
            CredentialVerification::Verified
        );
        assert_eq!(
            svc.verify(uid, "wrong-password").await.unwrap(),
            CredentialVerification::Rejected
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn missing_credential_account_performs_dummy_hash_and_rejects_uniformly() {
        let (svc, _repo, hasher) = service();
        let uid = UserId::generate();
        assert_eq!(
            svc.verify(uid, "anything").await.unwrap(),
            CredentialVerification::Rejected
        );
        // The dummy-hash timing equalization must have run.
        assert_eq!(hasher.hash_calls.load(Ordering::SeqCst), 1);
        assert_eq!(hasher.verify_calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn credential_without_hash_performs_dummy_hash_and_rejects_uniformly() {
        let (svc, repo, hasher) = service();
        let uid = UserId::generate();
        svc.link_credential(uid, "valid-password", 1_000)
            .await
            .unwrap();
        hasher.hash_calls.store(0, Ordering::SeqCst); // ignore the link-time hash
        // Clear the stored hash: credential account exists but has no password.
        let mut account = repo.find_by_user_id(uid).await.unwrap().remove(0);
        account.set_password_hash(None);
        repo.update(&account).await.unwrap();

        assert_eq!(
            svc.verify(uid, "anything").await.unwrap(),
            CredentialVerification::Rejected
        );
        assert_eq!(hasher.hash_calls.load(Ordering::SeqCst), 1);
        assert_eq!(hasher.verify_calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn wrong_password_rejects_without_dummy_hash() {
        let (svc, _repo, hasher) = service();
        let uid = UserId::generate();
        let hash = authly_crypto::Argon2PasswordHasher::default()
            .hash_password("correct")
            .unwrap();
        svc.link_credential(uid, &hash, 1_000).await.unwrap();
        hasher.hash_calls.store(0, Ordering::SeqCst);

        assert_eq!(
            svc.verify(uid, "wrong").await.unwrap(),
            CredentialVerification::Rejected
        );
        assert_eq!(
            hasher.hash_calls.load(Ordering::SeqCst),
            0,
            "no dummy hash on plain mismatch"
        );
        assert_eq!(hasher.verify_calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn ambiguous_credential_rows_are_an_error() {
        let (svc, _repo, _) = service();
        let uid = UserId::generate();
        svc.link_credential(uid, "first-password", 1_000)
            .await
            .unwrap();
        svc.link_credential(uid, "second-password", 1_000)
            .await
            .unwrap();
        let err = svc.find_credential(uid).await.expect_err("must fail");
        assert!(matches!(err, AuthlyError::Ambiguous(_)));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn update_password_rotates_hash_verifies_new_and_bumps_updated_at() {
        let (svc, _repo, _) = service();
        let uid = UserId::generate();
        svc.link_credential(uid, "old-password", 1_000)
            .await
            .unwrap();

        assert_eq!(
            svc.update_password(uid, "new-password", 5_000)
                .await
                .unwrap(),
            1
        );
        assert_eq!(
            svc.verify(uid, "new-password").await.unwrap(),
            CredentialVerification::Verified
        );
        assert_eq!(
            svc.verify(uid, "old-password").await.unwrap(),
            CredentialVerification::Rejected
        );
        // Upstream onUpdate semantics: rotation bumps updated_at.
        let account = svc.find_credential(uid).await.unwrap().unwrap();
        assert_eq!(account.updated_at, 5_000);
        assert_eq!(account.created_at, 1_000);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn update_password_with_no_credential_silently_succeeds() {
        // Upstream updatePassword (updateMany) no-ops on zero rows.
        let (svc, _repo, _) = service();
        assert_eq!(
            svc.update_password(UserId::generate(), "some-password", 1_000)
                .await
                .unwrap(),
            0
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn verify_against_hash_directly() {
        let (svc, _repo, _) = service();
        let hash = authly_crypto::Argon2PasswordHasher::default()
            .hash_password("pw")
            .unwrap();
        assert_eq!(
            svc.verify_against("pw", &hash).await.unwrap(),
            CredentialVerification::Verified
        );
        assert_eq!(
            svc.verify_against("no", &hash).await.unwrap(),
            CredentialVerification::Rejected
        );
        let err = svc
            .verify_against("pw", "not-a-phc-string")
            .await
            .expect_err("malformed hash must error");
        assert!(matches!(err, AuthlyError::Crypto(_)));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn oauth_accounts_are_not_credentials() {
        let (svc, repo, _) = service();
        let uid = UserId::generate();
        let mut oauth = Account::new_credential(uid, None, 1_000);
        oauth.provider_id = "github".to_owned();
        oauth.account_id = "gh-subject-42".to_owned();
        repo.create(&oauth).await.unwrap();
        assert_eq!(svc.find_credential(uid).await.unwrap(), None);
        // Verification rejects via the dummy-hash path (OAuth accounts
        // never satisfy the credential predicates).
        let (svc, hasher) = service_with_repo(repo);
        assert_eq!(
            svc.verify(uid, "pw").await.unwrap(),
            CredentialVerification::Rejected
        );
        assert_eq!(hasher.hash_calls.load(Ordering::SeqCst), 1);
        assert_eq!(hasher.verify_calls.load(Ordering::SeqCst), 0);
    }

    fn service_with_repo(repo: SharedAccountRepo) -> (Svc, CountingHasher) {
        let hasher = CountingHasher::new();
        (CredentialService::new(repo, hasher.clone()), hasher)
    }

    /// Compile-time guard: the service is `Send + Sync` when its
    /// repository and hasher are, so it can live in shared server state.
    #[test]
    fn service_is_send_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<Svc>();
    }
}
