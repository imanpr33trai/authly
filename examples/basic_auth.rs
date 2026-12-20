//! Basic usage: register a user, verify a password, and run a session
//! through its lifecycle with the in-memory adapters.
//!
//! Run with: `cargo run --example basic_auth`

use std::error::Error;
use std::time::{SystemTime, UNIX_EPOCH};

use authly::core::clock::SystemClock;
use authly::core::config::AuthConfig;
use authly::core::repository::UserRepository;
use authly::core::session_service::{SessionContext, SessionService};
use authly::core::user::User;
use authly::crypto::password::{Argon2PasswordHasher, PasswordHasher};
use authly::db::memory::{InMemorySessionRepository, InMemoryUserRepository};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn Error>> {
    let users = InMemoryUserRepository::new();
    let sessions = InMemorySessionRepository::new();
    let hasher = Argon2PasswordHasher::default();
    let config = AuthConfig::default();
    let lifecycle = SessionService::new(sessions.clone(), SystemClock, config.session.clone());

    // Register: hash the password; the plaintext never leaves this call.
    let password = "correct horse battery staple";
    let password_hash = hasher.hash_password(password)?;

    let now = i64::try_from(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())?;
    let user = User {
        id: authly::core::ids::UserId::generate(),
        name: "Ada Lovelace".to_owned(),
        email: "ada@example.com".to_owned(),
        email_verified: false,
        image: None,
        created_at: now,
        updated_at: now,
    };
    users.create(&user).await?;

    // Sign in: constant work regardless of user existence is a later
    // endpoint-level concern; here we verify directly.
    let stored = users
        .find_by_email("ada@example.com")
        .await?
        .ok_or("user unexpectedly missing after insert")?;
    let password_ok = hasher.verify_password(password, &password_hash)?;
    assert!(password_ok, "freshly hashed password must verify");

    // Create a session. Only the token hash is persisted; the raw token
    // is returned here for cookie transport and never stored or logged.
    let created = lifecycle
        .create(stored.id, true, SessionContext::default())
        .await?;

    // Validate the raw token the way a request handler would.
    let validated = lifecycle
        .validate(&created.token)
        .await?
        .ok_or("fresh session must validate")?;
    println!(
        "Registered {} ({}) with session {} (fresh: {}, refresh due: {}).",
        stored.name,
        stored.email,
        validated.id,
        lifecycle.is_fresh(&validated),
        lifecycle.is_refresh_due(&validated, true),
    );

    // Sign out: revoke by token; unknown tokens revoke silently.
    lifecycle.revoke(&created.token).await?;
    assert!(lifecycle.validate(&created.token).await?.is_none());
    Ok(())
}
