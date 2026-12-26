//! Minimal end-to-end Authly application: constructs the services,
//! mounts the Axum adapter, and serves the session endpoints on a
//! local HTTP server.
//!
//! Run with:
//!
//! ```text
//! cargo run -p authly-axum --example axum_app
//! curl -i http://127.0.0.1:8080/api/auth/get-session
//! ```
//!
//! The secret is generated at startup (never embed production secrets
//! in code); the stores are in-memory, so all data is lost on exit.
//! This example demonstrates wiring only — production deployments
//! need real repositories, a stable secret, and (currently deferred)
//! origin checking and rate limiting.

// Demonstration binary: startup failures (no OS randomness, port in
// use) are fatal by design in a demo. Library code never does this.
#![allow(clippy::expect_used)]

use authly_api::cookie::SessionCookieConfig;
use authly_api::endpoints::AuthEndpoints;
use authly_core::{SessionConfig, SessionService, SystemClock};
use authly_db::{InMemorySessionRepository, InMemoryUserRepository};
use axum::Router;

#[tokio::main(flavor = "current_thread")]
async fn main() {
    // 1. Storage backend (in-memory for the demo).
    let users = InMemoryUserRepository::new();
    let sessions = InMemorySessionRepository::new();

    // 2. Cookie secret: generated at startup with the project's CSPRNG
    //    wrapper; a real deployment would load it from configuration.
    let secret = authly_crypto::generate_token(32).expect("system randomness is available");
    println!("generated an ephemeral signing secret for this run");

    // 3. Session configuration (upstream defaults: 7-day sessions,
    //    1-day refresh interval, 1-day freshness window).
    let session_config = SessionConfig::default();

    // 4. Core services + the framework-neutral dispatcher.
    let session_service = SessionService::new(sessions, SystemClock, session_config.clone());
    let endpoints = AuthEndpoints::new(
        users,
        session_service,
        SessionCookieConfig::default(),
        secret,
        session_config,
        false, // session.deferSessionRefresh (upstream default)
    );

    // 5. Mount the adapter at the upstream default base path and start
    //    the server.
    let app: Router = authly_axum::router(endpoints);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:8080")
        .await
        .expect("bind 127.0.0.1:8080");
    println!("Authly demo listening on http://127.0.0.1:8080/api/auth");
    println!("try: curl -i http://127.0.0.1:8080/api/auth/get-session");

    axum::serve(listener, app).await.expect("server error");
}
