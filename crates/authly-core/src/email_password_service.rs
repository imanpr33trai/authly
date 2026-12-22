//! Email/password authentication application services, ported from
//! Better Auth at pinned commit `52fab016`.
//!
//! Execution order and semantics verified in upstream source:
//! - `sign_up` (`api/routes/sign-up.ts` `signUpEmail`): enabled gate →
//!   email grammar → password presence → min+max policy → duplicate
//!   lookup (default mode: 422 `USER_ALREADY_EXISTS…`; enumeration-
//!   protected mode under `requireEmailVerification` or
//!   `autoSignIn === false`: dummy hash + opaque synthetic user) →
//!   hash before create → user with `emailVerified: false` →
//!   credential account link → optional auto-sign-in session.
//! - `sign_in` (`api/routes/sign-in.ts` `signInEmail`): enabled gate →
//!   email grammar → max-only policy → email lookup (lowercase, with
//!   the NFC stored-row guard) → verification with uniform rejection
//!   (dummy hash on missing user/credential/hash paths) →
//!   `EMAIL_NOT_VERIFIED` gate AFTER password verification (403) →
//!   session creation.
//!
//! Deliberate scope reductions (registered in `docs/PORTING_ROADMAP.md`):
//! no HTTP transport (errors carry upstream Display strings; the HTTP
//! layer maps them to codes/statuses later), no email delivery (the
//! send-verification seam is deferred to the email-verification phase;
//! the `require_email_verification` flag and its sign-in gate are
//! modeled), and no transactions (compensating deletes approximate the
//! upstream `runWithTransaction` rollback; a real adapter must provide
//! transactions — see the roadmap dependency notes).

use authly_crypto::PasswordHasher;

use crate::account::Account;
use crate::credential_service::CredentialService;
use crate::email::{email_matches_stored, is_valid_email, normalize_email};
use crate::error::AuthlyError;
use crate::ids::UserId;
use crate::repository::{AccountRepository, SessionRepository, UserRepository};
use crate::session_service::{CreatedSession, SessionContext, SessionService};
use crate::user::User;

/// Configuration for the email/password flows, mirroring upstream
/// `emailAndPassword` options (`packages/core/src/types/init-options.ts`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmailPasswordConfig {
    /// Master gate: both flows fail while disabled. Upstream default is
    /// `false` — instances must explicitly opt in.
    pub enabled: bool,
    /// Disables sign-up only (upstream `disableSignUp`, default `false`).
    pub disable_sign_up: bool,
    /// Require verified email before sign-in (upstream
    /// `requireEmailVerification`, default `false`). Also switches the
    /// sign-up duplicate response to the opaque synthetic-user mode.
    pub require_email_verification: bool,
    /// Create a session at sign-up (upstream `autoSignIn`, default
    /// `true`).
    pub auto_sign_in: bool,
}

impl Default for EmailPasswordConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            disable_sign_up: false,
            require_email_verification: false,
            auto_sign_in: true,
        }
    }
}

/// Input for [`EmailPasswordService::sign_up`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignUpInput {
    /// Display name (required upstream; never trimmed or defaulted).
    pub name: String,
    /// Email address; lowercased before lookup and storage.
    pub email: String,
    /// Plaintext password; NFKC-normalized inside the hasher, length-
    /// checked here on the raw string before any hashing.
    pub password: String,
    /// Optional avatar image URL.
    pub image: Option<String>,
    /// `remember_me = false` creates a 1-day dont-remember session
    /// (upstream `rememberMe`, default `true`).
    pub remember_me: bool,
}

/// Input for [`EmailPasswordService::sign_in`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignInInput {
    /// Email address; lowercased before lookup.
    pub email: String,
    /// Plaintext password; only the maximum length is enforced here
    /// (upstream sign-in checks max only, so legacy short passwords
    /// still authenticate).
    pub password: String,
    /// `remember_me = false` creates a 1-day dont-remember session.
    pub remember_me: bool,
}

/// Successful sign-up outcome.
#[derive(Debug, Clone, PartialEq)]
pub enum SignUpOutcome {
    /// A new user was registered. `session` is `None` when auto-sign-in
    /// is disabled by configuration.
    Created {
        /// The freshly created user (`email_verified` is `false`).
        user: User,
        /// The auto-sign-in session, when one was created. The raw
        /// token lives only in [`CreatedSession::token`] for cookie
        /// transport.
        session: Option<CreatedSession>,
    },
    /// Opaque duplicate response (enumeration-protected mode): an
    /// account with this email already exists, but the response is
    /// indistinguishable from a fresh sign-up with no session. The
    /// `user` is synthetic — a fresh random ID and the submitted
    /// fields — and was NOT persisted.
    OpaqueDuplicate {
        /// The synthetic user (fresh random ID, `email_verified: false`).
        user: User,
    },
}

/// Successful sign-in outcome.
#[derive(Debug, Clone, PartialEq)]
pub struct SignInSuccess {
    /// The authenticated user.
    pub user: User,
    /// The freshly created session; raw token for cookie transport.
    pub session: CreatedSession,
}

/// Email/password authentication flows over user, account, and session
/// repositories plus a password hasher.
#[derive(Debug, Clone)]
pub struct EmailPasswordService<
    U: UserRepository,
    A: AccountRepository,
    S: SessionRepository,
    H: PasswordHasher,
    C: crate::clock::Clock,
> {
    users: U,
    sessions: SessionService<S, C>,
    credentials: CredentialService<A, H>,
    config: EmailPasswordConfig,
    policy: crate::password_policy::PasswordPolicy,
}

impl<
    U: UserRepository,
    A: AccountRepository,
    S: SessionRepository,
    H: PasswordHasher,
    C: crate::clock::Clock,
> EmailPasswordService<U, A, S, H, C>
{
    /// Creates a service with the default password policy (min 8 /
    /// max 128) and the given configuration.
    #[must_use]
    pub fn new(
        users: U,
        accounts: A,
        sessions: SessionService<S, C>,
        hasher: H,
        config: EmailPasswordConfig,
    ) -> Self {
        Self {
            users,
            credentials: CredentialService::new(accounts, hasher),
            sessions,
            config,
            policy: crate::password_policy::PasswordPolicy::default(),
        }
    }

    /// Registers a new user with a password credential.
    ///
    /// # Errors
    ///
    /// Maps 1:1 to the upstream error surface: [`AuthlyError::EmailPasswordSignUpDisabled`]
    /// (gate), [`AuthlyError::InvalidEmail`] (grammar),
    /// [`AuthlyError::InvalidPassword`] (missing password),
    /// [`AuthlyError::PasswordTooShort`] / [`AuthlyError::PasswordTooLong`]
    /// (policy, before any hashing), [`AuthlyError::UserAlreadyExists`]
    /// (duplicate email, default mode), [`AuthlyError::FailedToCreateUser`]
    /// and [`AuthlyError::FailedToCreateSession`] (storage failures),
    /// [`AuthlyError::Store`] (backend failure).
    pub async fn sign_up(&self, input: SignUpInput) -> Result<SignUpOutcome, AuthlyError> {
        if !self.config.enabled || self.config.disable_sign_up {
            return Err(AuthlyError::EmailPasswordSignUpDisabled);
        }
        if !is_valid_email(&input.email) {
            return Err(AuthlyError::InvalidEmail);
        }
        if input.password.is_empty() {
            return Err(AuthlyError::InvalidPassword);
        }
        // Upstream checks short before long, on the raw string, before
        // any hashing.
        self.policy.validate_for_setting(&input.password)?;
        // Enumeration-protected duplicate mode: upstream
        // `requireEmailVerification || autoSignIn === false`.
        let generic_duplicate_mode =
            self.config.require_email_verification || !self.config.auto_sign_in;
        let normalized_email = normalize_email(&input.email);
        let now = self.sessions_now();

        if self.users.find_by_email(&normalized_email).await?.is_some() {
            if generic_duplicate_mode {
                // Timing equalization: upstream hashes the submitted
                // password before returning the opaque response.
                self.credentials.dummy_hash_public(&input.password).await?;
                let synthetic = User {
                    id: UserId::generate(),
                    name: input.name,
                    email: normalized_email,
                    email_verified: false,
                    image: input.image,
                    created_at: now,
                    updated_at: now,
                };
                return Ok(SignUpOutcome::OpaqueDuplicate { user: synthetic });
            }
            return Err(AuthlyError::UserAlreadyExists);
        }

        // Hash BEFORE creating the user (upstream: hashing failures must
        // break before the user exists).
        let password_hash = self.credentials.hash_for_storage(&input.password).await?;
        let user = User {
            id: UserId::generate(),
            name: input.name,
            email: normalized_email,
            email_verified: false,
            image: input.image,
            created_at: now,
            updated_at: now,
        };
        if let Err(error) = self.users.create(&user).await {
            // Upstream maps any user-creation failure (including a
            // unique-email violation under a concurrent duplicate) to
            // FAILED_TO_CREATE_USER.
            let _ = error;
            return Err(AuthlyError::FailedToCreateUser);
        }
        // Link the credential account; upstream does this inside the
        // sign-up transaction, so a link failure also removes the user.
        // Without transactions Authly compensates by deleting the user.
        let account = Account::new_credential(user.id, Some(password_hash), now);
        if let Err(error) = self.credentials.link_created(&account).await {
            let _ = self.users.delete(user.id).await;
            return Err(match error {
                AuthlyError::Conflict | AuthlyError::Store(_) => AuthlyError::FailedToCreateUser,
                other => other,
            });
        }

        if !self.config.auto_sign_in || generic_duplicate_mode {
            return Ok(SignUpOutcome::Created {
                user,
                session: None,
            });
        }
        match self
            .sessions
            .create(user.id, input.remember_me, SessionContext::default())
            .await
        {
            Ok(session) => Ok(SignUpOutcome::Created {
                user,
                session: Some(session),
            }),
            Err(error) => {
                // Upstream: the whole flow is transactional, so a session
                // failure rolls back the user and account. Compensate.
                let _ = self.credentials.delete_for(user.id).await;
                let _ = self.users.delete(user.id).await;
                Err(match error {
                    AuthlyError::Store(_) => AuthlyError::FailedToCreateSession,
                    other => other,
                })
            }
        }
    }

    /// Authenticates an email/password credential and creates a session.
    ///
    /// Rejections are uniform: unknown email, missing credential
    /// account, missing stored hash, and wrong password all yield
    /// [`AuthlyError::InvalidCredentials`] (upstream 401
    /// `INVALID_EMAIL_OR_PASSWORD`), with a dummy hash on the
    /// missing-account and missing-hash paths for timing equalization.
    ///
    /// # Errors
    ///
    /// Returns [`AuthlyError::EmailPasswordDisabled`] (gate),
    /// [`AuthlyError::InvalidEmail`] (grammar),
    /// [`AuthlyError::PasswordTooLong`] (max-only policy, before any
    /// hashing), [`AuthlyError::EmailNotVerified`] AFTER successful
    /// verification when `require_email_verification` is set (upstream
    /// 403 — deliberately distinct from a credential rejection),
    /// [`AuthlyError::FailedToCreateSession`] (session failure),
    /// [`AuthlyError::Crypto`] (malformed stored hash), and
    /// [`AuthlyError::Store`] (backend failure).
    pub async fn sign_in(&self, input: SignInInput) -> Result<SignInSuccess, AuthlyError> {
        if !self.config.enabled {
            return Err(AuthlyError::EmailPasswordDisabled);
        }
        if !is_valid_email(&input.email) {
            return Err(AuthlyError::InvalidEmail);
        }
        // Upstream sign-in checks max length ONLY, before lookup.
        self.policy.validate_for_verification(&input.password)?;
        let normalized_email = normalize_email(&input.email);

        let Some(user) = self.users.find_by_email(&normalized_email).await? else {
            self.credentials.dummy_hash_public(&input.password).await?;
            return Err(AuthlyError::InvalidCredentials);
        };
        // Upstream's post-lookup guard: the stored email must match the
        // lookup under NFC + lowercase, else treated as not found.
        if !email_matches_stored(&normalized_email, &user.email) {
            self.credentials.dummy_hash_public(&input.password).await?;
            return Err(AuthlyError::InvalidCredentials);
        }

        match self.credentials.verify(user.id, &input.password).await? {
            crate::credential_service::CredentialVerification::Verified => {}
            crate::credential_service::CredentialVerification::Rejected => {
                return Err(AuthlyError::InvalidCredentials);
            }
        }

        // The verification gate runs AFTER password verification
        // (upstream 403 EMAIL_NOT_VERIFIED).
        if self.config.require_email_verification && !user.email_verified {
            return Err(AuthlyError::EmailNotVerified);
        }

        let session = self
            .sessions
            .create(user.id, input.remember_me, SessionContext::default())
            .await
            .map_err(|error| match error {
                AuthlyError::Store(_) => AuthlyError::FailedToCreateSession,
                other => other,
            })?;
        Ok(SignInSuccess { user, session })
    }

    fn sessions_now(&self) -> i64 {
        self.sessions.clock_now()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use crate::session::Session;

    use std::collections::HashMap;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, RwLock};

    use super::*;
    use crate::clock::FixedClock;
    use crate::error::AuthlyError;

    // ---- Shared-state in-memory doubles (Arc so clones share state) ----

    #[derive(Debug, Default, Clone)]
    struct SharedUsers {
        users: Arc<RwLock<HashMap<UserId, User>>>,
        emails: Arc<RwLock<HashMap<String, UserId>>>,
    }

    impl UserRepository for SharedUsers {
        async fn create(&self, user: &User) -> Result<(), AuthlyError> {
            {
                let emails = self.emails.read().unwrap();
                if emails.contains_key(&user.email) {
                    return Err(AuthlyError::Conflict);
                }
            }
            let mut users = self.users.write().unwrap();
            if users.contains_key(&user.id) {
                return Err(AuthlyError::Conflict);
            }
            users.insert(user.id, user.clone());
            self.emails
                .write()
                .unwrap()
                .insert(user.email.clone(), user.id);
            Ok(())
        }

        async fn find_by_id(&self, id: UserId) -> Result<Option<User>, AuthlyError> {
            Ok(self.users.read().unwrap().get(&id).cloned())
        }

        async fn find_by_email(&self, email: &str) -> Result<Option<User>, AuthlyError> {
            let emails = self.emails.read().unwrap();
            let users = self.users.read().unwrap();
            Ok(emails.get(email).and_then(|id| users.get(id)).cloned())
        }

        async fn update(&self, user: &User) -> Result<(), AuthlyError> {
            let mut users = self.users.write().unwrap();
            if !users.contains_key(&user.id) {
                return Err(AuthlyError::NotFound);
            }
            users.insert(user.id, user.clone());
            Ok(())
        }

        async fn delete(&self, id: UserId) -> Result<(), AuthlyError> {
            let mut users = self.users.write().unwrap();
            if let Some(existing) = users.remove(&id) {
                self.emails.write().unwrap().remove(&existing.email);
            }
            Ok(())
        }
    }

    #[derive(Debug, Default, Clone)]
    struct SharedAccounts {
        accounts: Arc<RwLock<HashMap<crate::ids::AccountId, Account>>>,
    }

    impl AccountRepository for SharedAccounts {
        async fn create(&self, account: &Account) -> Result<(), AuthlyError> {
            let mut accounts = self.accounts.write().unwrap();
            if accounts.contains_key(&account.id) {
                return Err(AuthlyError::Conflict);
            }
            accounts.insert(account.id, account.clone());
            Ok(())
        }

        async fn find_by_id(
            &self,
            id: crate::ids::AccountId,
        ) -> Result<Option<Account>, AuthlyError> {
            Ok(self.accounts.read().unwrap().get(&id).cloned())
        }

        async fn find_by_user_id(&self, user_id: UserId) -> Result<Vec<Account>, AuthlyError> {
            let mut found: Vec<Account> = self
                .accounts
                .read()
                .unwrap()
                .values()
                .filter(|a| a.user_id == user_id)
                .cloned()
                .collect();
            found.sort_by_key(|a| a.id);
            Ok(found)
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
                _ => Err(AuthlyError::Ambiguous("dup".to_owned())),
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

        async fn delete(&self, id: crate::ids::AccountId) -> Result<(), AuthlyError> {
            self.accounts.write().unwrap().remove(&id);
            Ok(())
        }

        async fn delete_by_user_id(&self, user_id: UserId) -> Result<u64, AuthlyError> {
            let mut accounts = self.accounts.write().unwrap();
            let ids: Vec<_> = accounts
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

    #[derive(Debug, Default, Clone)]
    struct SharedSessions {
        sessions: Arc<RwLock<HashMap<crate::ids::SessionId, Session>>>,
    }

    impl SessionRepository for SharedSessions {
        async fn create(&self, session: &Session) -> Result<(), AuthlyError> {
            let mut sessions = self.sessions.write().unwrap();
            if sessions.contains_key(&session.id) {
                return Err(AuthlyError::Conflict);
            }
            sessions.insert(session.id, session.clone());
            Ok(())
        }

        async fn find_by_id(
            &self,
            id: crate::ids::SessionId,
        ) -> Result<Option<Session>, AuthlyError> {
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
            Ok(self
                .sessions
                .read()
                .unwrap()
                .values()
                .filter(|s| s.user_id == user_id)
                .cloned()
                .collect())
        }

        async fn delete(&self, id: crate::ids::SessionId) -> Result<(), AuthlyError> {
            self.sessions.write().unwrap().remove(&id);
            Ok(())
        }

        async fn delete_by_user_id(&self, user_id: UserId) -> Result<u64, AuthlyError> {
            let mut sessions = self.sessions.write().unwrap();
            let ids: Vec<_> = sessions
                .values()
                .filter(|s| s.user_id == user_id)
                .map(|s| s.id)
                .collect();
            for id in &ids {
                sessions.remove(id);
            }
            Ok(ids.len() as u64)
        }
    }

    /// Counting Argon2 wrapper to prove where hashing work happens.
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

    type Svc = EmailPasswordService<
        SharedUsers,
        SharedAccounts,
        SharedSessions,
        CountingHasher,
        FixedClock,
    >;

    struct Fixture {
        svc: Svc,
        users: SharedUsers,
        accounts: SharedAccounts,
        sessions_repo: SharedSessions,
        hasher: CountingHasher,
    }

    fn fixture(config: EmailPasswordConfig, now: i64) -> Fixture {
        let users = SharedUsers::default();
        let accounts = SharedAccounts::default();
        let sessions_repo = SharedSessions::default();
        let hasher = CountingHasher::new();
        let session_service = SessionService::new(
            sessions_repo.clone(),
            FixedClock::at(now),
            Default::default(),
        );
        let svc = EmailPasswordService::new(
            users.clone(),
            accounts.clone(),
            session_service,
            hasher.clone(),
            config,
        );
        Fixture {
            svc,
            users,
            accounts,
            sessions_repo,
            hasher,
        }
    }

    fn enabled() -> EmailPasswordConfig {
        EmailPasswordConfig {
            enabled: true,
            ..EmailPasswordConfig::default()
        }
    }

    fn sign_up_input(email: &str) -> SignUpInput {
        SignUpInput {
            name: "Ada Lovelace".to_owned(),
            email: email.to_owned(),
            password: "correct-horse-1".to_owned(),
            image: None,
            remember_me: true,
        }
    }

    // ---- sign-up ----

    #[tokio::test(flavor = "current_thread")]
    async fn sign_up_disabled_by_default_fails_the_gate() {
        let f = fixture(EmailPasswordConfig::default(), 1_000_000);
        assert_eq!(
            f.svc.sign_up(sign_up_input("a@b.com")).await,
            Err(AuthlyError::EmailPasswordSignUpDisabled)
        );
        assert_eq!(f.hasher.hash_calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn sign_up_validation_order_runs_before_any_hashing() {
        // Gate -> email grammar -> presence -> min -> max, with zero
        // hashing work on every rejection (upstream: policy errors
        // precede hash calls).
        let mut f = fixture(enabled(), 1_000_000);
        f.svc.config.disable_sign_up = true;
        assert_eq!(
            f.svc.sign_up(sign_up_input("a@b.com")).await,
            Err(AuthlyError::EmailPasswordSignUpDisabled)
        );
        f.svc.config.disable_sign_up = false;
        assert_eq!(
            f.svc.sign_up(sign_up_input("not-an-email")).await,
            Err(AuthlyError::InvalidEmail)
        );
        let mut empty = sign_up_input("a@b.com");
        empty.password = String::new();
        assert_eq!(
            f.svc.sign_up(empty).await,
            Err(AuthlyError::InvalidPassword)
        );
        let mut short = sign_up_input("a@b.com");
        short.password = "short".to_owned();
        assert_eq!(
            f.svc.sign_up(short).await,
            Err(AuthlyError::PasswordTooShort)
        );
        let mut long = sign_up_input("a@b.com");
        long.password = "x".repeat(129);
        assert_eq!(f.svc.sign_up(long).await, Err(AuthlyError::PasswordTooLong));
        assert_eq!(
            f.hasher.hash_calls.load(Ordering::SeqCst),
            0,
            "no hash before policy"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn sign_up_happy_path_creates_user_credential_and_session() {
        let f = fixture(enabled(), 1_000_000);
        let outcome = f
            .svc
            .sign_up(sign_up_input("Ada@Example.COM"))
            .await
            .unwrap();
        let SignUpOutcome::Created { user, session } = outcome else {
            panic!("expected Created");
        };
        // Email normalized to lowercase before storage; not verified yet.
        assert_eq!(user.email, "ada@example.com");
        assert!(!user.email_verified);
        let session = session.expect("auto sign-in default creates a session");
        assert_eq!(session.session.user_id, user.id);
        // 7-day default expiry for remembered sessions.
        assert_eq!(
            session.session.expires_at - session.session.created_at,
            7 * 24 * 60 * 60
        );
        // Credential account linked with the upstream predicates.
        let credential = f
            .svc
            .credentials
            .find_credential(user.id)
            .await
            .unwrap()
            .unwrap();
        assert!(credential.password_hash().is_some());
        // The stored hash verifies the password.
        assert_eq!(
            f.svc
                .sign_in(SignInInput {
                    email: "ada@example.com".to_owned(),
                    password: "correct-horse-1".to_owned(),
                    remember_me: true,
                })
                .await
                .unwrap()
                .user
                .id,
            user.id
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn duplicate_email_default_mode_is_an_error_without_dummy_hash() {
        let f = fixture(enabled(), 1_000_000);
        f.svc.sign_up(sign_up_input("a@b.com")).await.unwrap();
        let before = f.hasher.hash_calls.load(Ordering::SeqCst);
        assert_eq!(
            f.svc.sign_up(sign_up_input("A@B.com")).await,
            Err(AuthlyError::UserAlreadyExists),
            "lookup is case-insensitive"
        );
        assert_eq!(
            f.hasher.hash_calls.load(Ordering::SeqCst),
            before,
            "default duplicate mode does not burn a dummy hash (upstream parity)"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn duplicate_email_protected_mode_returns_opaque_synthetic_user() {
        let config = EmailPasswordConfig {
            enabled: true,
            auto_sign_in: false, // triggers generic duplicate mode
            ..EmailPasswordConfig::default()
        };
        let f = fixture(config, 1_000_000);
        let first = f.svc.sign_up(sign_up_input("a@b.com")).await.unwrap();
        let SignUpOutcome::Created { user: original, .. } = first else {
            panic!("expected Created");
        };
        f.hasher.hash_calls.store(0, Ordering::SeqCst);

        let outcome = f.svc.sign_up(sign_up_input("A@B.com")).await.unwrap();
        let SignUpOutcome::OpaqueDuplicate { user: synthetic } = outcome else {
            panic!("expected OpaqueDuplicate");
        };
        // Synthetic: fresh random ID, normalized email, unverified, not persisted.
        assert_ne!(synthetic.id, original.id);
        assert_eq!(synthetic.email, "a@b.com");
        assert!(!synthetic.email_verified);
        assert!(f.users.find_by_email("a@b.com").await.unwrap().unwrap().id == original.id);
        assert_eq!(
            f.accounts
                .find_by_user_id(synthetic.id)
                .await
                .unwrap()
                .len(),
            0
        );
        // Timing equalization: a dummy hash ran for the existing email.
        assert_eq!(f.hasher.hash_calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn auto_sign_in_false_skips_session_creation() {
        let config = EmailPasswordConfig {
            enabled: true,
            auto_sign_in: false,
            ..EmailPasswordConfig::default()
        };
        let f = fixture(config, 1_000_000);
        let outcome = f.svc.sign_up(sign_up_input("a@b.com")).await.unwrap();
        let SignUpOutcome::Created { user, session } = outcome else {
            panic!("expected Created");
        };
        assert!(session.is_none(), "auto_sign_in=false means no session");
        assert!(
            f.sessions_repo
                .find_by_user_id(user.id)
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn dont_remember_sign_up_session_expires_in_one_day() {
        let f = fixture(enabled(), 1_000_000);
        let mut input = sign_up_input("a@b.com");
        input.remember_me = false;
        let outcome = f.svc.sign_up(input).await.unwrap();
        let SignUpOutcome::Created { session, .. } = outcome else {
            panic!("expected Created");
        };
        let session = session.unwrap();
        assert_eq!(
            session.session.expires_at - session.session.created_at,
            24 * 60 * 60
        );
    }

    // ---- sign-in ----

    #[tokio::test(flavor = "current_thread")]
    async fn sign_in_happy_path_returns_user_and_remembered_session() {
        let f = fixture(enabled(), 1_000_000);
        f.svc
            .sign_up(sign_up_input("ada@example.com"))
            .await
            .unwrap();
        let success = f
            .svc
            .sign_in(SignInInput {
                email: "Ada@Example.COM".to_owned(),
                password: "correct-horse-1".to_owned(),
                remember_me: true,
            })
            .await
            .unwrap();
        assert_eq!(success.user.email, "ada@example.com");
        assert_eq!(
            success.session.session.expires_at - success.session.session.created_at,
            7 * 24 * 60 * 60
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn sign_in_rejections_are_uniform_across_missing_account_and_wrong_password() {
        let f = fixture(enabled(), 1_000_000);
        f.svc
            .sign_up(sign_up_input("known@example.com"))
            .await
            .unwrap();
        f.hasher.hash_calls.store(0, Ordering::SeqCst);
        f.hasher.verify_calls.store(0, Ordering::SeqCst);

        // Unknown email: dummy hash, then uniform rejection.
        assert_eq!(
            f.svc
                .sign_in(SignInInput {
                    email: "unknown@example.com".to_owned(),
                    password: "whatever-pass".to_owned(),
                    remember_me: true,
                })
                .await,
            Err(AuthlyError::InvalidCredentials)
        );
        assert_eq!(
            f.hasher.hash_calls.load(Ordering::SeqCst),
            1,
            "dummy hash on unknown email"
        );
        assert_eq!(f.hasher.verify_calls.load(Ordering::SeqCst), 0);

        // Wrong password: verify runs, then the same error.
        assert_eq!(
            f.svc
                .sign_in(SignInInput {
                    email: "known@example.com".to_owned(),
                    password: "wrong-password".to_owned(),
                    remember_me: true,
                })
                .await,
            Err(AuthlyError::InvalidCredentials)
        );
        assert_eq!(f.hasher.verify_calls.load(Ordering::SeqCst), 1);

        // NFKC-equivalent password form authenticates (hasher parity).
        f.svc
            .sign_up(sign_up_input("nfkc@example.com"))
            .await
            .unwrap();
        // (covered at the hasher level in authly-crypto; here just confirm the plain path works)
        assert!(
            f.svc
                .sign_in(SignInInput {
                    email: "nfkc@example.com".to_owned(),
                    password: "correct-horse-1".to_owned(),
                    remember_me: true,
                })
                .await
                .is_ok()
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn sign_in_user_without_credential_account_rejects_with_dummy_hash() {
        // An externally-created user (no credential account yet) must be
        // indistinguishable from an unknown email: uniform rejection
        // with the dummy-hash equalizer (upstream sign-in path C).
        let f = fixture(enabled(), 1_000_000);
        let now = 1_000_000;
        let external = User {
            id: UserId::generate(),
            name: "External".to_owned(),
            email: "external@example.com".to_owned(),
            email_verified: true,
            image: None,
            created_at: now,
            updated_at: now,
        };
        f.users.create(&external).await.unwrap();
        f.hasher.hash_calls.store(0, Ordering::SeqCst);
        f.hasher.verify_calls.store(0, Ordering::SeqCst);

        assert_eq!(
            f.svc
                .sign_in(SignInInput {
                    email: "external@example.com".to_owned(),
                    password: "whatever-pass".to_owned(),
                    remember_me: true,
                })
                .await,
            Err(AuthlyError::InvalidCredentials)
        );
        assert_eq!(f.hasher.hash_calls.load(Ordering::SeqCst), 1, "dummy hash");
        assert_eq!(
            f.hasher.verify_calls.load(Ordering::SeqCst),
            0,
            "no verify attempted"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn sign_in_enforces_max_length_only_before_any_work() {
        let f = fixture(enabled(), 1_000_000);
        // Short passwords are NOT rejected at sign-in (upstream parity).
        f.svc.sign_up(sign_up_input("a@b.com")).await.unwrap();
        assert_eq!(
            f.svc
                .sign_in(SignInInput {
                    email: "a@b.com".to_owned(),
                    password: "short".to_owned(),
                    remember_me: true,
                })
                .await,
            Err(AuthlyError::InvalidCredentials),
            "short password reaches verification and rejects uniformly"
        );
        // Over-long password: policy error before lookup or hashing.
        f.hasher.hash_calls.store(0, Ordering::SeqCst);
        assert_eq!(
            f.svc
                .sign_in(SignInInput {
                    email: "unknown@example.com".to_owned(),
                    password: "x".repeat(129),
                    remember_me: true,
                })
                .await,
            Err(AuthlyError::PasswordTooLong)
        );
        assert_eq!(
            f.hasher.hash_calls.load(Ordering::SeqCst),
            0,
            "no dummy hash past the gate"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn email_not_verified_gate_runs_after_password_verification() {
        let config = EmailPasswordConfig {
            enabled: true,
            require_email_verification: true,
            ..EmailPasswordConfig::default()
        };
        let f = fixture(config, 1_000_000);
        // In protected mode, duplicate sign-up returns an opaque success;
        // a fresh email sign-up still creates the user with no session.
        let outcome = f.svc.sign_up(sign_up_input("a@b.com")).await.unwrap();
        let SignUpOutcome::Created { user, session } = outcome else {
            panic!("expected Created");
        };
        assert!(
            session.is_none(),
            "require_email_verification implies no auto sign-in"
        );

        // Wrong password: uniform credential rejection, NOT EmailNotVerified
        // (the gate sits after verification).
        assert_eq!(
            f.svc
                .sign_in(SignInInput {
                    email: "a@b.com".to_owned(),
                    password: "wrong-password".to_owned(),
                    remember_me: true,
                })
                .await,
            Err(AuthlyError::InvalidCredentials)
        );
        // Correct password but unverified email: the distinct 403-analog.
        assert_eq!(
            f.svc
                .sign_in(SignInInput {
                    email: "a@b.com".to_owned(),
                    password: "correct-horse-1".to_owned(),
                    remember_me: true,
                })
                .await,
            Err(AuthlyError::EmailNotVerified)
        );
        assert!(
            f.sessions_repo
                .find_by_user_id(user.id)
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn sign_in_disabled_fails_the_gate() {
        let f = fixture(EmailPasswordConfig::default(), 1_000_000);
        assert_eq!(
            f.svc
                .sign_in(SignInInput {
                    email: "a@b.com".to_owned(),
                    password: "whatever-pass".to_owned(),
                    remember_me: true,
                })
                .await,
            Err(AuthlyError::EmailPasswordDisabled)
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn sign_up_rejects_non_ascii_local_parts_like_zod() {
        // The ported zod grammar is ASCII-only: upstream sign-up also
        // rejects non-ASCII local parts with INVALID_EMAIL before any
        // lookup (they can only enter storage via external paths such
        // as OAuth or admin creation).
        let f = fixture(enabled(), 1_000_000);
        assert_eq!(
            f.svc
                .sign_up(sign_up_input("\u{00E9}mil@example.com"))
                .await,
            Err(AuthlyError::InvalidEmail)
        );
        assert_eq!(f.hasher.hash_calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn nfc_unequal_stored_email_yields_uniform_rejection() {
        // Upstream's findUserByEmail guard converts a false collation
        // match into not-found; with exact-match storage an NFC-unequal
        // lookup misses the index outright. Either way the externally
        // observable outcome is the same uniform rejection.
        let f = fixture(enabled(), 1_000_000);
        // Store a user with a decomposed email directly (external path).
        let now = 1_000_000;
        let external = User {
            id: UserId::generate(),
            name: "External".to_owned(),
            email: "e\u{301}mil@example.com".to_owned(), // decomposed é
            email_verified: true,
            image: None,
            created_at: now,
            updated_at: now,
        };
        f.users.create(&external).await.unwrap();
        // A non-ASCII lookup is rejected by the email grammar before any
        // lookup runs (upstream identical: z.email() is ASCII-only on
        // both routes), so non-NFC lookalikes never leak existence.
        assert_eq!(
            f.svc
                .sign_in(SignInInput {
                    email: "\u{00E9}mil@example.com".to_owned(),
                    password: "correct-horse-1".to_owned(),
                    remember_me: true,
                })
                .await,
            Err(AuthlyError::InvalidEmail)
        );
        // The guard primitive itself still treats NFC-equal forms as
        // matching (used by adapters with collating stores).
        assert!(email_matches_stored(
            "\u{00E9}mil@example.com",
            "e\u{301}mil@example.com"
        ));
    }

    /// Compile-time guard: the service is `Send + Sync` when its parts
    /// are, so it can live in shared server state.
    #[test]
    fn service_is_send_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<Svc>();
    }
}
