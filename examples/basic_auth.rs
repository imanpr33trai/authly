//! Basic usage: register a user, verify a password, and create a session
//! with the in-memory adapters.
//!
//! Run with: `cargo run --example basic_auth`

use std::error::Error;
use std::time::{SystemTime, UNIX_EPOCH};

use authly::core::config::AuthConfig;
use authly::core::repository::{SessionRepository, UserRepository};
use authly::core::session::Session;
use authly::core::user::User;
use authly::crypto::password::PasswordHasher;
use authly::crypto::token::generate_token;
use authly::db::memory::{InMemorySessionRepository, InMemoryUserRepository};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn Error>> {
    let users = InMemoryUserRepository::new();
    let sessions = InMemorySessionRepository::new();
    let hasher = authly::crypto::password::Argon2PasswordHasher::default();
    let config = AuthConfig::default();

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

    // Create a session with a fresh opaque token. Storing the raw token is
    // wrong, and Authly does not yet implement token-at-rest hashing, so the
    // demo stores an obviously fake placeholder instead of pretending to hash.
    let _raw_token = generate_token(32)?;
    let session = Session {
        id: authly::core::ids::SessionId::generate(),
        user_id: stored.id,
        token_hash: "demo-token-hash-not-for-production".to_owned(),
        expires_at: now + config.session.expires_in_secs,
        ip_address: None,
        user_agent: Some("demo".to_owned()),
        created_at: now,
        updated_at: now,
    };
    sessions.create(&session).await?;

    println!(
        "Registered {} ({}) with session {} expiring at {} ({} s).",
        stored.name, stored.email, session.id, session.expires_at, config.session.expires_in_secs
    );
    Ok(())
}
