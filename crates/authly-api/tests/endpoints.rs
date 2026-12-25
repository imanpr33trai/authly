//! Integration tests for the framework-neutral session endpoint
//! dispatch: every registered route, its success and failure contracts,
//! cookie behavior, session lifecycle, ownership enforcement, and the
//! security cases (tampered cookies, expired sessions, information
//! leakage).
//!
//! Upstream behavior is pinned at Better Auth commit
//! `52fab016a7663af0c6f312fa9ecabcb91f57e316` (session endpoints in
//! `packages/better-auth/src/api/routes/session.ts` and
//! `sign-out.ts`; transport in better-call@1.4.6).

#![allow(clippy::expect_used, clippy::unwrap_used)] // Tests use expect/unwrap freely by design; lib code stays clean.

use authly_api::cookie::{
    SessionCookieConfig, percent_encode_component, sign_cookie_value, try_decode_component,
};
use authly_api::endpoints::{AuthEndpoints, EndpointRequest, EndpointResponse};
use authly_api::iso::iso8601;
use authly_core::{
    Session, SessionConfig, SessionContext, SessionRepository, SessionService, User, UserId,
    UserRepository, clock::FixedClock,
};
use authly_db::{InMemorySessionRepository, InMemoryUserRepository};

const NOW: i64 = 1_800_000_000;
const SECRET: &str = "test-secret-key-0123456789";
const EXPIRES_IN: i64 = 604_800; // 7 days
const UPDATE_AGE: i64 = 86_400; // 1 day
const FRESH_AGE: i64 = 86_400; // 1 day

/// Shared test rig: endpoints plus direct handles on both stores so
/// tests can arrange and assert rows without going through the API.
struct Fixture {
    endpoints: AuthEndpoints<InMemoryUserRepository, InMemorySessionRepository, FixedClock>,
    users: InMemoryUserRepository,
    session_repo: InMemorySessionRepository,
}

impl Fixture {
    fn new() -> Self {
        Self::with_config(FRESH_AGE, false)
    }

    fn with_config(fresh_age: i64, defer_session_refresh: bool) -> Self {
        let users = InMemoryUserRepository::new();
        let session_repo = InMemorySessionRepository::new();
        let config = SessionConfig {
            expires_in_secs: EXPIRES_IN,
            refresh_interval_secs: UPDATE_AGE,
            fresh_age_secs: fresh_age,
        };
        let sessions =
            SessionService::new(session_repo.clone(), FixedClock::at(NOW), config.clone());
        let endpoints = AuthEndpoints::new(
            users.clone(),
            sessions,
            SessionCookieConfig::default(),
            SECRET.to_owned(),
            config,
            defer_session_refresh,
        );
        Self {
            endpoints,
            users,
            session_repo,
        }
    }

    /// Creates a user and returns it.
    async fn make_user(&self, email: &str) -> User {
        let user = User {
            id: UserId::generate(),
            name: "Test User".to_owned(),
            email: email.to_owned(),
            email_verified: true,
            image: None,
            created_at: NOW,
            updated_at: NOW,
        };
        self.users.create(&user).await.expect("user create");
        user
    }

    /// Creates a session for `user_id` and returns (session, raw token).
    async fn make_session(&self, user_id: UserId, remember: bool) -> (Session, String) {
        let service = SessionService::new(
            self.session_repo.clone(),
            FixedClock::at(NOW),
            SessionConfig {
                expires_in_secs: EXPIRES_IN,
                refresh_interval_secs: UPDATE_AGE,
                fresh_age_secs: FRESH_AGE,
            },
        );
        let created = service
            .create(user_id, remember, SessionContext::default())
            .await
            .expect("session create");
        (created.session, created.token)
    }

    /// Moves a session's expiry so a refresh is due (or not).
    async fn set_expiry(&self, session: &Session, expires_at: i64) {
        let mut moved = session.clone();
        moved.expires_at = expires_at;
        self.session_repo
            .update(&moved)
            .await
            .expect("update session");
    }

    /// A signed session-cookie header value for the raw token. The
    /// header value is the percent-encoded signed value only (not a
    /// full Set-Cookie string).
    fn cookie_for(&self, token: &str) -> String {
        let name = SessionCookieConfig::default().session_cookie_name();
        let value = sign_cookie_value(token, SECRET).expect("sign cookie");
        format!("{name}={value}")
    }

    /// A signed dont_remember cookie header value.
    fn dont_remember_cookie(&self) -> String {
        let name = SessionCookieConfig::default().dont_remember_cookie_name();
        let value = sign_cookie_value("true", SECRET).expect("sign dont_remember");
        format!("{name}={value}")
    }

    /// The session cookie value with its signature's first character
    /// replaced — a deterministically invalid signature.
    fn tampered_cookie_for(&self, token: &str) -> String {
        let name = SessionCookieConfig::default().session_cookie_name();
        let signed = sign_cookie_value(token, SECRET).expect("sign cookie");
        let decoded = try_decode_component(&signed);
        let (payload, signature) = decoded.rsplit_once('.').expect("signed format");
        let mut chars: Vec<char> = signature.chars().collect();
        let replacement = if chars[0] == 'A' { 'B' } else { 'A' };
        chars[0] = replacement;
        let tampered = format!("{payload}.{}", chars.into_iter().collect::<String>());
        format!("{name}={}", percent_encode_component(&tampered))
    }

    async fn dispatch(&self, req: &EndpointRequest<'_>) -> EndpointResponse {
        self.endpoints
            .dispatch(req)
            .await
            .expect("dispatch is infallible")
    }
}

fn get_session_req(cookie: Option<&str>, disable_refresh: bool) -> EndpointRequest<'_> {
    let mut req = EndpointRequest::new("GET", "/get-session");
    if let Some(cookie) = cookie {
        req = req.with_cookie_header(cookie);
    }
    req.with_disable_refresh(disable_refresh)
}

#[tokio::test(flavor = "current_thread")]
async fn unknown_paths_and_methods_dispatch_to_none() {
    let fixture = Fixture::new();
    assert!(
        fixture
            .endpoints
            .dispatch(&EndpointRequest::new("GET", "/nope"))
            .await
            .is_none()
    );
    assert!(
        fixture
            .endpoints
            .dispatch(&EndpointRequest::new("DELETE", "/sign-out"))
            .await
            .is_none()
    );
    assert!(
        fixture
            .endpoints
            .dispatch(&EndpointRequest::new("POST", "/list-sessions"))
            .await
            .is_none()
    );
    assert!(
        fixture
            .endpoints
            .dispatch(&EndpointRequest::new("GET", "/revoke-session"))
            .await
            .is_none()
    );
}

#[tokio::test(flavor = "current_thread")]
async fn get_session_without_cookie_returns_200_null_with_no_store_headers() {
    let fixture = Fixture::new();
    let response = fixture.dispatch(&get_session_req(None, false)).await;
    assert_eq!(response.status.as_u16(), 200);
    assert_eq!(response.body.as_deref(), Some("null"));
    assert_eq!(response.header("cache-control"), Some("no-store"));
    assert_eq!(response.header("pragma"), Some("no-cache"));
    assert!(response.set_cookie_headers().next().is_none());
}

#[tokio::test(flavor = "current_thread")]
async fn get_session_with_tampered_cookie_returns_200_null_without_cleanup() {
    let fixture = Fixture::new();
    let user = fixture.make_user("tamper@example.com").await;
    let (session, token) = fixture.make_session(user.id, true).await;
    let cookie = fixture.tampered_cookie_for(&token);

    let response = fixture
        .dispatch(&get_session_req(Some(&cookie), false))
        .await;
    assert_eq!(response.status.as_u16(), 200);
    assert_eq!(response.body.as_deref(), Some("null"));
    // Upstream's falsy-token path performs NO cookie cleanup and no
    // session deletion.
    assert!(response.set_cookie_headers().next().is_none());
    assert!(
        fixture
            .session_repo
            .find_by_id(session.id)
            .await
            .unwrap()
            .is_some()
    );
}

#[tokio::test(flavor = "current_thread")]
async fn get_session_with_valid_cookie_returns_session_and_user() {
    let fixture = Fixture::new();
    let user = fixture.make_user("valid@example.com").await;
    let (session, token) = fixture.make_session(user.id, true).await;
    let cookie = fixture.cookie_for(&token);

    let response = fixture
        .dispatch(&get_session_req(Some(&cookie), false))
        .await;
    assert_eq!(response.status.as_u16(), 200);
    let body: serde_json::Value = serde_json::from_str(response.body.as_deref().unwrap()).unwrap();
    assert!(
        body.get("needsRefresh").is_none(),
        "needsRefresh only in the deferred branch"
    );
    let session_out = body.get("session").expect("session");
    let user_out = body.get("user").expect("user");
    assert_eq!(session_out["id"], serde_json::json!(session.id.to_string()));
    assert_eq!(
        session_out["userId"],
        serde_json::json!(user.id.to_string())
    );
    assert_eq!(
        session_out["expiresAt"],
        serde_json::json!(iso8601(session.expires_at))
    );
    assert_eq!(user_out["email"], serde_json::json!("valid@example.com"));
    assert_eq!(user_out["emailVerified"], serde_json::json!(true));
    // COMPAT-008: no raw token in the response.
    assert!(session_out.get("token").is_none());
    assert!(!response.body.as_deref().unwrap().contains(&token));
}

#[tokio::test(flavor = "current_thread")]
async fn get_session_with_expired_session_deletes_row_and_expires_cookies() {
    let fixture = Fixture::new();
    let user = fixture.make_user("expired@example.com").await;
    let (session, token) = fixture.make_session(user.id, true).await;
    fixture.set_expiry(&session, NOW - 1).await;
    let cookie = fixture.cookie_for(&token);

    let response = fixture
        .dispatch(&get_session_req(Some(&cookie), false))
        .await;
    assert_eq!(response.status.as_u16(), 200);
    assert_eq!(response.body.as_deref(), Some("null"));
    assert!(
        fixture
            .session_repo
            .find_by_id(session.id)
            .await
            .unwrap()
            .is_none()
    );
    let cookies: Vec<&str> = response.set_cookie_headers().collect();
    assert_eq!(cookies.len(), 2, "session_token + dont_remember expired");
    assert!(cookies.iter().any(|c| c.contains("Max-Age=0")));
    assert!(cookies.iter().any(|c| c.contains("authly.session_token")));
    assert!(cookies.iter().any(|c| c.contains("dont_remember")));
}

#[tokio::test(flavor = "current_thread")]
async fn get_session_expired_row_survives_get_when_deferred() {
    let fixture = Fixture::with_config(FRESH_AGE, true);
    let user = fixture.make_user("defer@example.com").await;
    let (session, token) = fixture.make_session(user.id, true).await;
    fixture.set_expiry(&session, NOW - 1).await;
    let cookie = fixture.cookie_for(&token);

    // GET under defer: cleanup deferred, row kept.
    let response = fixture
        .dispatch(&get_session_req(Some(&cookie), false))
        .await;
    assert_eq!(response.status.as_u16(), 200);
    assert_eq!(response.body.as_deref(), Some("null"));
    assert!(
        fixture
            .session_repo
            .find_by_id(session.id)
            .await
            .unwrap()
            .is_some()
    );

    // POST under defer: cleanup happens.
    let mut post = EndpointRequest::new("POST", "/get-session");
    post = post.with_cookie_header(&cookie);
    let response = fixture.dispatch(&post).await;
    assert_eq!(response.status.as_u16(), 200);
    assert_eq!(response.body.as_deref(), Some("null"));
    assert!(
        fixture
            .session_repo
            .find_by_id(session.id)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test(flavor = "current_thread")]
async fn post_get_session_without_defer_returns_405() {
    let fixture = Fixture::new(); // defer disabled
    let user = fixture.make_user("405@example.com").await;
    let (_session, token) = fixture.make_session(user.id, true).await;
    let cookie = fixture.cookie_for(&token);

    let mut req = EndpointRequest::new("POST", "/get-session");
    req = req.with_cookie_header(&cookie);
    let response = fixture.dispatch(&req).await;
    assert_eq!(response.status.as_u16(), 405);
    let body: serde_json::Value = serde_json::from_str(response.body.as_deref().unwrap()).unwrap();
    assert_eq!(
        body["code"],
        serde_json::json!("METHOD_NOT_ALLOWED_DEFER_SESSION_REQUIRED")
    );
    assert_eq!(
        body["message"],
        serde_json::json!(
            "POST method requires deferSessionRefresh to be enabled in session config"
        )
    );
    // The no-store headers still ride on the 405.
    assert_eq!(response.header("cache-control"), Some("no-store"));
    assert_eq!(response.header("pragma"), Some("no-cache"));
}

#[tokio::test(flavor = "current_thread")]
async fn get_session_refreshes_when_due_and_reemits_cookie() {
    let fixture = Fixture::new();
    let user = fixture.make_user("refresh@example.com").await;
    let (session, token) = fixture.make_session(user.id, true).await;
    // Due when expiresAt - expiresIn + updateAge <= now: place expiry
    // one second inside the update window.
    fixture.set_expiry(&session, NOW + UPDATE_AGE - 1).await;
    let cookie = fixture.cookie_for(&token);

    let response = fixture
        .dispatch(&get_session_req(Some(&cookie), false))
        .await;
    assert_eq!(response.status.as_u16(), 200);
    let body: serde_json::Value = serde_json::from_str(response.body.as_deref().unwrap()).unwrap();
    assert!(
        body.get("needsRefresh").is_none(),
        "refreshed branch has no needsRefresh"
    );
    let refreshed = fixture
        .session_repo
        .find_by_id(session.id)
        .await
        .unwrap()
        .expect("row exists");
    assert_eq!(
        refreshed.expires_at,
        NOW + EXPIRES_IN,
        "expiry reset to now + expiresIn"
    );
    assert_eq!(refreshed.updated_at, NOW, "updatedAt bumped");
    let cookies: Vec<&str> = response.set_cookie_headers().collect();
    assert!(
        cookies
            .iter()
            .any(|c| c.contains(&format!("Max-Age={EXPIRES_IN}"))),
        "session cookie re-set: {cookies:?}"
    );
    assert!(
        cookies
            .iter()
            .any(|c| c.contains("dont_remember") && c.contains("Max-Age=0"))
    );
}

#[tokio::test(flavor = "current_thread")]
async fn deferred_get_reports_needs_refresh_without_writes() {
    let fixture = Fixture::with_config(FRESH_AGE, true);
    let user = fixture.make_user("needsrefresh@example.com").await;
    let (session, token) = fixture.make_session(user.id, true).await;
    fixture.set_expiry(&session, NOW + UPDATE_AGE - 1).await;
    let cookie = fixture.cookie_for(&token);

    let response = fixture
        .dispatch(&get_session_req(Some(&cookie), false))
        .await;
    assert_eq!(response.status.as_u16(), 200);
    let body: serde_json::Value = serde_json::from_str(response.body.as_deref().unwrap()).unwrap();
    assert_eq!(body["needsRefresh"], serde_json::json!(true));
    let stored = fixture
        .session_repo
        .find_by_id(session.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.expires_at, NOW + UPDATE_AGE - 1, "expiry untouched");
    assert!(
        response.set_cookie_headers().next().is_none(),
        "no cookie work on deferred GET"
    );

    // A fresh session reports needsRefresh false.
    let (_fresh, fresh_token) = fixture.make_session(user.id, true).await;
    let fresh_cookie = fixture.cookie_for(&fresh_token);
    let response = fixture
        .dispatch(&get_session_req(Some(&fresh_cookie), false))
        .await;
    let body: serde_json::Value = serde_json::from_str(response.body.as_deref().unwrap()).unwrap();
    assert_eq!(body["needsRefresh"], serde_json::json!(false));
}

#[tokio::test(flavor = "current_thread")]
async fn disable_refresh_query_skips_refresh_and_cookie_work() {
    let fixture = Fixture::new();
    let user = fixture.make_user("noreturn@example.com").await;
    let (session, token) = fixture.make_session(user.id, true).await;
    fixture.set_expiry(&session, NOW + UPDATE_AGE - 1).await;
    let cookie = fixture.cookie_for(&token);

    let response = fixture
        .dispatch(&get_session_req(Some(&cookie), true))
        .await;
    assert_eq!(response.status.as_u16(), 200);
    let stored = fixture
        .session_repo
        .find_by_id(session.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        stored.expires_at,
        NOW + UPDATE_AGE - 1,
        "query flag skipped the refresh"
    );
    assert!(response.set_cookie_headers().next().is_none());
}

#[tokio::test(flavor = "current_thread")]
async fn dont_remember_cookie_skips_refresh_and_cookie_work() {
    let fixture = Fixture::new();
    let user = fixture.make_user("dontremember@example.com").await;
    let (session, token) = fixture.make_session(user.id, false).await;
    fixture.set_expiry(&session, NOW + UPDATE_AGE - 1).await;
    let cookie = format!(
        "{}; {}",
        fixture.cookie_for(&token),
        fixture.dont_remember_cookie()
    );

    let response = fixture
        .dispatch(&get_session_req(Some(&cookie), false))
        .await;
    assert_eq!(response.status.as_u16(), 200);
    let stored = fixture
        .session_repo
        .find_by_id(session.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        stored.expires_at,
        NOW + UPDATE_AGE - 1,
        "dont_remember skipped the refresh"
    );
    assert!(response.set_cookie_headers().next().is_none());
}

#[tokio::test(flavor = "current_thread")]
async fn get_session_with_missing_user_row_cleans_up_and_returns_null() {
    let fixture = Fixture::new();
    // A session whose user row does not exist (upstream's findSession
    // joins the user and answers null when it is missing).
    let (session, token) = fixture.make_session(UserId::generate(), true).await;
    let cookie = fixture.cookie_for(&token);

    let response = fixture
        .dispatch(&get_session_req(Some(&cookie), false))
        .await;
    assert_eq!(response.status.as_u16(), 200);
    assert_eq!(response.body.as_deref(), Some("null"));
    assert!(
        fixture
            .session_repo
            .find_by_id(session.id)
            .await
            .unwrap()
            .is_none()
    );
    assert!(response.set_cookie_headers().next().is_some());
}

#[tokio::test(flavor = "current_thread")]
async fn sign_out_revokes_session_and_expires_cookies() {
    let fixture = Fixture::new();
    let user = fixture.make_user("signout@example.com").await;
    let (session, token) = fixture.make_session(user.id, true).await;
    let cookie = fixture.cookie_for(&token);

    let mut req = EndpointRequest::new("POST", "/sign-out");
    req = req.with_cookie_header(&cookie);
    let response = fixture.dispatch(&req).await;
    assert_eq!(response.status.as_u16(), 200);
    assert_eq!(response.body.as_deref(), Some(r#"{"success":true}"#));
    assert!(
        fixture
            .session_repo
            .find_by_id(session.id)
            .await
            .unwrap()
            .is_none()
    );
    let cookies: Vec<&str> = response.set_cookie_headers().collect();
    assert_eq!(cookies.len(), 2);
    assert!(cookies.iter().all(|c| c.contains("Max-Age=0")));
}

#[tokio::test(flavor = "current_thread")]
async fn sign_out_without_or_with_garbage_cookie_still_succeeds() {
    let fixture = Fixture::new();
    let mut req = EndpointRequest::new("POST", "/sign-out");
    req = req.with_cookie_header("authly.session_token=garbage");
    let response = fixture.dispatch(&req).await;
    assert_eq!(response.status.as_u16(), 200);
    assert_eq!(response.body.as_deref(), Some(r#"{"success":true}"#));
    assert_eq!(response.set_cookie_headers().count(), 2);

    // No cookie header at all.
    let req = EndpointRequest::new("POST", "/sign-out");
    let response = fixture.dispatch(&req).await;
    assert_eq!(response.status.as_u16(), 200);
    assert_eq!(response.body.as_deref(), Some(r#"{"success":true}"#));
}

#[tokio::test(flavor = "current_thread")]
async fn revoke_session_requires_authentication() {
    let fixture = Fixture::new();
    let mut req = EndpointRequest::new("POST", "/revoke-session");
    req = req.with_body(r#"{"token":"whatever"}"#);
    let response = fixture.dispatch(&req).await;
    assert_eq!(response.status.as_u16(), 401);
    let body: serde_json::Value = serde_json::from_str(response.body.as_deref().unwrap()).unwrap();
    assert_eq!(body["message"], serde_json::json!("Unauthorized"));
    assert_eq!(body["code"], serde_json::json!("UNAUTHORIZED"));
}

#[tokio::test(flavor = "current_thread")]
async fn revoke_session_requires_a_string_token_body() {
    let fixture = Fixture::new();
    let user = fixture.make_user("body@example.com").await;
    let (_session, token) = fixture.make_session(user.id, true).await;
    let cookie = fixture.cookie_for(&token);

    // Missing body.
    let mut req = EndpointRequest::new("POST", "/revoke-session");
    req = req.with_cookie_header(&cookie);
    let response = fixture.dispatch(&req).await;
    assert_eq!(response.status.as_u16(), 400);
    let body: serde_json::Value = serde_json::from_str(response.body.as_deref().unwrap()).unwrap();
    assert_eq!(body["code"], serde_json::json!("VALIDATION_ERROR"));
    assert_eq!(body["message"], serde_json::json!("[body.token] Required"));

    // Unparseable body.
    let mut req = EndpointRequest::new("POST", "/revoke-session");
    req = req.with_cookie_header(&cookie).with_body("not json");
    let response = fixture.dispatch(&req).await;
    assert_eq!(response.status.as_u16(), 400);

    // Non-string token.
    let mut req = EndpointRequest::new("POST", "/revoke-session");
    req = req.with_cookie_header(&cookie).with_body(r#"{"token":42}"#);
    let response = fixture.dispatch(&req).await;
    assert_eq!(response.status.as_u16(), 400);
}

#[tokio::test(flavor = "current_thread")]
async fn revoke_session_own_token_deletes_and_expires_cookies() {
    let fixture = Fixture::new();
    let user = fixture.make_user("own@example.com").await;
    let (session, token) = fixture.make_session(user.id, true).await;
    let cookie = fixture.cookie_for(&token);

    let body = format!(r#"{{"token":"{token}"}}"#);
    let mut req = EndpointRequest::new("POST", "/revoke-session");
    req = req.with_cookie_header(&cookie).with_body(&body);
    let response = fixture.dispatch(&req).await;
    assert_eq!(response.status.as_u16(), 200);
    assert_eq!(response.body.as_deref(), Some(r#"{"status":true}"#));
    assert!(
        fixture
            .session_repo
            .find_by_id(session.id)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        response.set_cookie_headers().count(),
        2,
        "own token expires cookies"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn revoke_session_other_own_session_deletes_without_cookie_expiry() {
    let fixture = Fixture::new();
    let user = fixture.make_user("otherown@example.com").await;
    let (current, token) = fixture.make_session(user.id, true).await;
    let (other, other_token) = fixture.make_session(user.id, true).await;
    let cookie = fixture.cookie_for(&token);

    let body = format!(r#"{{"token":"{other_token}"}}"#);
    let mut req = EndpointRequest::new("POST", "/revoke-session");
    req = req.with_cookie_header(&cookie).with_body(&body);
    let response = fixture.dispatch(&req).await;
    assert_eq!(response.status.as_u16(), 200);
    assert_eq!(response.body.as_deref(), Some(r#"{"status":true}"#));
    assert!(
        fixture
            .session_repo
            .find_by_id(other.id)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        fixture
            .session_repo
            .find_by_id(current.id)
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        response.set_cookie_headers().next().is_none(),
        "non-current token keeps cookies"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn revoke_session_foreign_token_is_not_deleted_and_gives_no_oracle() {
    let fixture = Fixture::new();
    let user = fixture.make_user("caller@example.com").await;
    let other = fixture.make_user("victim@example.com").await;
    let (victim_session, victim_token) = fixture.make_session(other.id, true).await;
    let (_session, caller_token) = fixture.make_session(user.id, true).await;
    let cookie = fixture.cookie_for(&caller_token);

    let body = format!(r#"{{"token":"{victim_token}"}}"#);
    let mut req = EndpointRequest::new("POST", "/revoke-session");
    req = req.with_cookie_header(&cookie).with_body(&body);
    let response = fixture.dispatch(&req).await;
    assert_eq!(response.status.as_u16(), 200);
    assert_eq!(response.body.as_deref(), Some(r#"{"status":true}"#));
    assert!(
        fixture
            .session_repo
            .find_by_id(victim_session.id)
            .await
            .unwrap()
            .is_some(),
        "foreign session survives"
    );
    assert!(response.set_cookie_headers().next().is_none());
}

#[tokio::test(flavor = "current_thread")]
async fn revoke_session_unknown_token_answers_status_true_without_delete() {
    let fixture = Fixture::new();
    let user = fixture.make_user("unknown@example.com").await;
    let (_session, token) = fixture.make_session(user.id, true).await;
    let cookie = fixture.cookie_for(&token);

    let mut req = EndpointRequest::new("POST", "/revoke-session");
    req = req
        .with_cookie_header(&cookie)
        .with_body(r#"{"token":"00000000000000000000000000000000"}"#);
    let response = fixture.dispatch(&req).await;
    assert_eq!(response.status.as_u16(), 200);
    assert_eq!(response.body.as_deref(), Some(r#"{"status":true}"#));
    assert!(
        response.set_cookie_headers().next().is_none(),
        "unknown token keeps cookies"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn revoke_sessions_deletes_everything_and_expires_cookies() {
    let fixture = Fixture::new();
    let user = fixture.make_user("allsessions@example.com").await;
    let (current, token) = fixture.make_session(user.id, true).await;
    let other = fixture.make_session(user.id, true).await;
    let cookie = fixture.cookie_for(&token);

    let mut req = EndpointRequest::new("POST", "/revoke-sessions");
    req = req.with_cookie_header(&cookie);
    let response = fixture.dispatch(&req).await;
    assert_eq!(response.status.as_u16(), 200);
    assert_eq!(response.body.as_deref(), Some(r#"{"status":true}"#));
    assert!(
        fixture
            .session_repo
            .find_by_id(current.id)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        fixture
            .session_repo
            .find_by_id(other.0.id)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(response.set_cookie_headers().count(), 2);
}

#[tokio::test(flavor = "current_thread")]
async fn revoke_other_sessions_keeps_current_and_touches_no_cookies() {
    let fixture = Fixture::new();
    let user = fixture.make_user("others@example.com").await;
    let (current, token) = fixture.make_session(user.id, true).await;
    let other1 = fixture.make_session(user.id, true).await;
    let other2 = fixture.make_session(user.id, false).await;
    let expired_other = fixture.make_session(user.id, true).await;
    fixture.set_expiry(&expired_other.0, NOW - 1).await;
    let cookie = fixture.cookie_for(&token);

    let mut req = EndpointRequest::new("POST", "/revoke-other-sessions");
    req = req.with_cookie_header(&cookie);
    let response = fixture.dispatch(&req).await;
    assert_eq!(response.status.as_u16(), 200);
    assert_eq!(response.body.as_deref(), Some(r#"{"status":true}"#));
    assert!(
        fixture
            .session_repo
            .find_by_id(current.id)
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        fixture
            .session_repo
            .find_by_id(other1.0.id)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        fixture
            .session_repo
            .find_by_id(other2.0.id)
            .await
            .unwrap()
            .is_none()
    );
    // The expired "other" is untouched (active filter, strict >).
    assert!(
        fixture
            .session_repo
            .find_by_id(expired_other.0.id)
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        response.set_cookie_headers().next().is_none(),
        "cookie untouched"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn list_sessions_requires_fresh_session() {
    let fixture = Fixture::new();
    let user = fixture.make_user("stale@example.com").await;
    let (session, token) = fixture.make_session(user.id, true).await;
    // Age the session to exactly freshAge old: `now - created >=
    // freshAge` is stale (inclusive boundary).
    let mut stale = session.clone();
    stale.created_at = NOW - FRESH_AGE;
    fixture.session_repo.update(&stale).await.unwrap();
    let cookie = fixture.cookie_for(&token);

    let mut req = EndpointRequest::new("GET", "/list-sessions");
    req = req.with_cookie_header(&cookie);
    let response = fixture.dispatch(&req).await;
    assert_eq!(response.status.as_u16(), 403);
    let body: serde_json::Value = serde_json::from_str(response.body.as_deref().unwrap()).unwrap();
    assert_eq!(body["message"], serde_json::json!("Session is not fresh"));
    assert_eq!(body["code"], serde_json::json!("SESSION_NOT_FRESH"));
}

#[tokio::test(flavor = "current_thread")]
async fn list_sessions_fresh_age_zero_disables_the_gate() {
    let fixture = Fixture::with_config(0, false);
    let user = fixture.make_user("nofreshgate@example.com").await;
    let (session, token) = fixture.make_session(user.id, true).await;
    let mut stale = session.clone();
    stale.created_at = NOW - FRESH_AGE * 10;
    fixture.session_repo.update(&stale).await.unwrap();
    let cookie = fixture.cookie_for(&token);

    let mut req = EndpointRequest::new("GET", "/list-sessions");
    req = req.with_cookie_header(&cookie);
    let response = fixture.dispatch(&req).await;
    assert_eq!(response.status.as_u16(), 200);
}

#[tokio::test(flavor = "current_thread")]
async fn list_sessions_returns_active_array_with_camel_case_and_iso_dates() {
    let fixture = Fixture::new();
    let user = fixture.make_user("list@example.com").await;
    let (current, token) = fixture.make_session(user.id, true).await;
    let other = fixture.make_session(user.id, true).await;
    // A boundary session (expiresAt == now) is excluded by the STRICT
    // list filter even though validation would accept it at that
    // instant (upstream asymmetry, ported deliberately).
    let boundary = fixture.make_session(user.id, true).await;
    fixture.set_expiry(&boundary.0, NOW).await;
    let cookie = fixture.cookie_for(&token);

    let mut req = EndpointRequest::new("GET", "/list-sessions");
    req = req.with_cookie_header(&cookie);
    let response = fixture.dispatch(&req).await;
    assert_eq!(response.status.as_u16(), 200);
    let body: serde_json::Value = serde_json::from_str(response.body.as_deref().unwrap()).unwrap();
    let array = body.as_array().expect("array");
    assert_eq!(array.len(), 2, "current + other; boundary excluded");
    assert!(
        array
            .iter()
            .any(|s| s["id"] == serde_json::json!(current.id.to_string()))
    );
    assert!(
        array
            .iter()
            .any(|s| s["id"] == serde_json::json!(other.0.id.to_string()))
    );
    assert!(
        array.iter().all(|s| s.get("token").is_none()),
        "no raw tokens"
    );
    let first = &array[0];
    assert!(first.get("userId").is_some());
    assert!(first["expiresAt"].as_str().unwrap().ends_with('Z'));
    assert!(first["createdAt"].as_str().unwrap().contains('T'));
}

#[tokio::test(flavor = "current_thread")]
async fn list_sessions_with_deleted_session_cookie_is_401() {
    let fixture = Fixture::new();
    let user = fixture.make_user("deleted@example.com").await;
    let (session, token) = fixture.make_session(user.id, true).await;
    let cookie = fixture.cookie_for(&token);
    fixture.session_repo.delete(session.id).await.unwrap();

    let mut req = EndpointRequest::new("GET", "/list-sessions");
    req = req.with_cookie_header(&cookie);
    let response = fixture.dispatch(&req).await;
    assert_eq!(response.status.as_u16(), 401);
}

#[tokio::test(flavor = "current_thread")]
async fn responses_never_leak_secrets_or_raw_tokens() {
    let fixture = Fixture::new();
    let user = fixture.make_user("leak@example.com").await;
    let (_session, token) = fixture.make_session(user.id, true).await;
    let cookie = fixture.cookie_for(&token);

    let cases = [
        ("GET", "/get-session"),
        ("POST", "/sign-out"),
        ("GET", "/list-sessions"),
    ];
    for (method, path) in cases {
        let mut req = EndpointRequest::new(method, path);
        req = req.with_cookie_header(&cookie);
        let response = fixture.dispatch(&req).await;
        let blob = format!("{response:?}");
        assert!(!blob.contains(SECRET), "secret leaked in {method} {path}");
        assert!(
            !blob.contains(&token),
            "raw token leaked in {method} {path}"
        );
        if let Some(body) = &response.body {
            assert!(
                !body.contains("secret"),
                "word 'secret' in {method} {path} body"
            );
        }
    }
}
