//! Basic usage: register and sign in with the email/password service,
//! then run a session through its lifecycle with the in-memory adapters.
//!
//! Run with: `cargo run --example basic_auth`

use std::error::Error;

use authly::core::clock::SystemClock;
use authly::core::config::AuthConfig;
use authly::core::email_password_service::{
    EmailPasswordConfig, EmailPasswordService, SignInInput, SignUpInput, SignUpOutcome,
};
use authly::core::session_service::SessionService;
use authly::crypto::password::Argon2PasswordHasher;
use authly::db::account_memory::InMemoryAccountRepository;
use authly::db::memory::{InMemorySessionRepository, InMemoryUserRepository};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn Error>> {
    // Upstream's `enabled` default is false: instances opt in explicitly.
    let config = EmailPasswordConfig {
        enabled: true,
        ..EmailPasswordConfig::default()
    };
    let sessions = InMemorySessionRepository::new();
    let lifecycle =
        SessionService::new(sessions.clone(), SystemClock, AuthConfig::default().session);
    let auth = EmailPasswordService::new(
        InMemoryUserRepository::new(),
        InMemoryAccountRepository::new(),
        lifecycle.clone(),
        Argon2PasswordHasher::default(),
        config,
    );

    // Register: the password is length-checked, NFKC-normalized, and
    // Argon2id-hashed inside the service; the plaintext never persists.
    let created = auth
        .sign_up(SignUpInput {
            name: "Ada Lovelace".to_owned(),
            email: "Ada@Example.COM".to_owned(),
            password: "correct horse battery staple".to_owned(),
            image: None,
            remember_me: true,
        })
        .await?;
    let SignUpOutcome::Created { user, session } = created else {
        return Err("unexpected opaque duplicate on a fresh store".into());
    };
    let session_id = match session {
        Some(created_session) => created_session.session.id.to_string(),
        None => "none (auto sign-in disabled)".to_owned(),
    };
    println!(
        "Registered {} <{}> (verified: {}) with session {}.",
        user.name, user.email, user.email_verified, session_id
    );

    // Sign in: uniform rejection for unknown accounts and wrong
    // passwords; the session token is returned for cookie transport.
    let signed_in = auth
        .sign_in(SignInInput {
            email: "ada@example.com".to_owned(),
            password: "correct horse battery staple".to_owned(),
            remember_me: true,
        })
        .await?;
    println!(
        "Signed in {} with session {} (fresh: {}, refresh due: {}).",
        signed_in.user.name,
        signed_in.session.session.id,
        lifecycle.is_fresh(&signed_in.session.session),
        lifecycle.is_refresh_due(&signed_in.session.session, true),
    );

    // Wrong password: the same error as an unknown account.
    assert!(
        auth.sign_in(SignInInput {
            email: "ada@example.com".to_owned(),
            password: "wrong-password".to_owned(),
            remember_me: true,
        })
        .await
        .is_err()
    );
    Ok(())
}
