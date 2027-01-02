//! HTTP-level integration tests for the Axum adapter: real requests
//! through `tower::ServiceExt::oneshot`, verifying that the adapter
//! produces behavior consistent with the neutral dispatcher — statuses,
//! bodies, headers (multiple Set-Cookie, cache-control/pragma), empty
//! bodies, 404/405 semantics, and security cases.
//!
//! Upstream behavior is pinned at Better Auth commit
//! `52fab016a7663af0c6f312fa9ecabcb91f57e316` (better-call@1.4.6).

#![allow(clippy::expect_used, clippy::unwrap_used)]

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode, header},
};
use tower::ServiceExt; // oneshot

use authly_api::cookie::{
    SessionCookieConfig, serialize_signed_cookie, session_cookie_options, sign_cookie_value,
};
use authly_api::endpoints::AuthEndpoints;
use authly_axum::mount;
use authly_core::{
    FixedClock, Session, SessionConfig, SessionContext, SessionRepository, SessionService, User,
    UserId, UserRepository,
};
use authly_db::{InMemorySessionRepository, InMemoryUserRepository};

const NOW: i64 = 1_800_000_000;
const SECRET: &str = "test-secret-key-0123456789";
const EXPIRES_IN: i64 = 604_800;
const UPDATE_AGE: i64 = 86_400;
const FRESH_AGE: i64 = 86_400;
const BASE: &str = "/api/auth";

struct Fixture {
    router: Router,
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
            router: mount(Router::new(), endpoints, BASE),
            users,
            session_repo,
        }
    }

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

    async fn set_expiry(&self, session: &Session, expires_at: i64) {
        let mut moved = session.clone();
        moved.expires_at = expires_at;
        self.session_repo
            .update(&moved)
            .await
            .expect("update session");
    }

    fn cookie_for(&self, token: &str) -> String {
        let name = SessionCookieConfig::default().session_cookie_name();
        let value = sign_cookie_value(token, SECRET).expect("sign");
        format!("{name}={value}")
    }
}

/// Sends a real HTTP request through the adapter and returns
/// (status, headers, body).
async fn send(
    router: &Router,
    method: &str,
    path: &str,
    cookie: Option<&str>,
    body: Option<&str>,
) -> (StatusCode, axum::http::HeaderMap, String) {
    let mut builder = Request::builder().method(method).uri(path);
    if let Some(cookie) = cookie {
        builder = builder.header(header::COOKIE, cookie);
    }
    let body = body.unwrap_or_default().to_owned();
    let request = builder.body(Body::from(body)).expect("request build");
    let response = router.clone().oneshot(request).await.expect("service");
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = to_bytes(response.into_body(), 1024 * 1024)
        .await
        .expect("body read");
    (
        status,
        headers,
        String::from_utf8_lossy(&bytes).into_owned(),
    )
}

/// Like [`send`] but also sets an `Origin` header.
async fn send_with_origin(
    router: &Router,
    method: &str,
    path: &str,
    cookie: Option<&str>,
    body: Option<&str>,
    origin: &str,
) -> (StatusCode, axum::http::HeaderMap, String) {
    // Own everything up front: the builder conversions must not hold
    // caller borrows across the await.
    let origin = origin.to_owned();
    let cookie = cookie.map(str::to_owned);
    let body = body.unwrap_or_default().to_owned();
    let mut builder = Request::builder()
        .method(method)
        .uri(path)
        .header(header::ORIGIN, origin);
    if let Some(cookie) = cookie {
        builder = builder.header(header::COOKIE, cookie);
    }
    let request = builder.body(Body::from(body)).expect("request build");
    let response = router.clone().oneshot(request).await.expect("service");
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = to_bytes(response.into_body(), 1024 * 1024)
        .await
        .expect("body read");
    (
        status,
        headers,
        String::from_utf8_lossy(&bytes).into_owned(),
    )
}

// ---------------------------------------------------------------------
// Route coverage: all six endpoints through real HTTP
// ---------------------------------------------------------------------

#[tokio::test(flavor = "current_thread")]
async fn get_session_over_http_without_cookie() {
    let fixture = Fixture::new();
    let (status, headers, body) =
        send(&fixture.router, "GET", "/api/auth/get-session", None, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "null");
    assert_eq!(headers.get("cache-control").unwrap(), "no-store");
    assert_eq!(headers.get("pragma").unwrap(), "no-cache");
    assert_eq!(headers.get("content-type").unwrap(), "application/json");
}

#[tokio::test(flavor = "current_thread")]
async fn get_session_over_http_with_valid_session() {
    let fixture = Fixture::new();
    let user = fixture.make_user("http@example.com").await;
    let (session, token) = fixture.make_session(user.id, true).await;
    let cookie = fixture.cookie_for(&token);

    let (status, headers, body) = send(
        &fixture.router,
        "GET",
        "/api/auth/get-session",
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let parsed: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        parsed["session"]["id"],
        serde_json::json!(session.id.to_string())
    );
    assert_eq!(
        parsed["user"]["email"],
        serde_json::json!("http@example.com")
    );
    assert!(
        parsed["session"].get("token").is_none(),
        "no raw token (COMPAT-008)"
    );
    assert_eq!(headers.get("cache-control").unwrap(), "no-store");
}

#[tokio::test(flavor = "current_thread")]
async fn post_get_session_without_defer_returns_405_over_http() {
    let fixture = Fixture::new();
    let user = fixture.make_user("405http@example.com").await;
    let (_session, token) = fixture.make_session(user.id, true).await;
    let cookie = fixture.cookie_for(&token);

    let (status, headers, body) = send(
        &fixture.router,
        "POST",
        "/api/auth/get-session",
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
    let parsed: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        parsed["code"],
        serde_json::json!("METHOD_NOT_ALLOWED_DEFER_SESSION_REQUIRED")
    );
    assert_eq!(headers.get("cache-control").unwrap(), "no-store");
    assert_eq!(headers.get("pragma").unwrap(), "no-cache");
}

#[tokio::test(flavor = "current_thread")]
async fn sign_out_over_http_revokes_and_expires_both_cookies() {
    let fixture = Fixture::new();
    let user = fixture.make_user("signouthttp@example.com").await;
    let (session, token) = fixture.make_session(user.id, true).await;
    let cookie = fixture.cookie_for(&token);

    let (status, headers, body) = send(
        &fixture.router,
        "POST",
        "/api/auth/sign-out",
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, r#"{"success":true}"#);
    assert!(
        fixture
            .session_repo
            .find_by_id(session.id)
            .await
            .unwrap()
            .is_none()
    );

    // MULTIPLE Set-Cookie headers must survive the adapter: get_all.
    let cookies: Vec<_> = headers.get_all(header::SET_COOKIE).iter().collect();
    assert_eq!(
        cookies.len(),
        2,
        "session_token + dont_remember expiry both present"
    );
    assert!(
        cookies
            .iter()
            .all(|c| c.to_str().unwrap().contains("Max-Age=0"))
    );
}

#[tokio::test(flavor = "current_thread")]
async fn revoke_session_over_http_full_cycle() {
    let fixture = Fixture::new();
    let user = fixture.make_user("revokehttp@example.com").await;
    let (session, token) = fixture.make_session(user.id, true).await;
    let cookie = fixture.cookie_for(&token);
    let body = format!(r#"{{"token":"{token}"}}"#);

    let (status, headers, body) = send(
        &fixture.router,
        "POST",
        "/api/auth/revoke-session",
        Some(&cookie),
        Some(&body),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, r#"{"status":true}"#);
    assert!(
        fixture
            .session_repo
            .find_by_id(session.id)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(headers.get_all(header::SET_COOKIE).iter().count(), 2);

    // A subsequent get-session over HTTP sees the revoked session.
    let (status, _, body) = send(
        &fixture.router,
        "GET",
        "/api/auth/get-session",
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "null");
}

#[tokio::test(flavor = "current_thread")]
async fn revoke_sessions_over_http() {
    let fixture = Fixture::new();
    let user = fixture.make_user("revokeallhttp@example.com").await;
    let (session, token) = fixture.make_session(user.id, true).await;
    let other = fixture.make_session(user.id, true).await;
    let cookie = fixture.cookie_for(&token);

    let (status, _, body) = send(
        &fixture.router,
        "POST",
        "/api/auth/revoke-sessions",
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, r#"{"status":true}"#);
    assert!(
        fixture
            .session_repo
            .find_by_id(session.id)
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
}

#[tokio::test(flavor = "current_thread")]
async fn revoke_other_sessions_over_http_keeps_current() {
    let fixture = Fixture::new();
    let user = fixture.make_user("othershttp@example.com").await;
    let (current, token) = fixture.make_session(user.id, true).await;
    let other = fixture.make_session(user.id, true).await;
    let cookie = fixture.cookie_for(&token);

    let (status, headers, body) = send(
        &fixture.router,
        "POST",
        "/api/auth/revoke-other-sessions",
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, r#"{"status":true}"#);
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
            .find_by_id(other.0.id)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        headers.get_all(header::SET_COOKIE).iter().next().is_none(),
        "cookies untouched"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn list_sessions_over_http_returns_array() {
    let fixture = Fixture::new();
    let user = fixture.make_user("listhttp@example.com").await;
    let (_session, token) = fixture.make_session(user.id, true).await;
    let cookie = fixture.cookie_for(&token);

    let (status, _, body) = send(
        &fixture.router,
        "GET",
        "/api/auth/list-sessions",
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let parsed: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(parsed.as_array().unwrap().len(), 1);
}

// ---------------------------------------------------------------------
// Dispatch and mounting semantics
// ---------------------------------------------------------------------

#[tokio::test(flavor = "current_thread")]
async fn unknown_route_is_bare_404_with_empty_body() {
    let fixture = Fixture::new();
    let (status, headers, body) = send(&fixture.router, "GET", "/api/auth/nope", None, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body, "", "upstream router 404 has an empty body");
    assert!(
        headers.get("content-type").is_none(),
        "bare 404 has no content-type"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn unsupported_method_on_known_path_is_404() {
    let fixture = Fixture::new();
    let (status, _, body) = send(&fixture.router, "DELETE", "/api/auth/sign-out", None, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body, "");
    // And POST on the GET-only list endpoint.
    let (status, _, _) = send(
        &fixture.router,
        "POST",
        "/api/auth/list-sessions",
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test(flavor = "current_thread")]
async fn trailing_slash_is_404_like_upstream_strict_mode() {
    let fixture = Fixture::new();
    let (status, _, body) =
        send(&fixture.router, "GET", "/api/auth/get-session/", None, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body, "");
}

#[tokio::test(flavor = "current_thread")]
async fn paths_outside_the_base_path_are_404() {
    let fixture = Fixture::new();
    for path in ["/get-session", "/other/get-session", "/api/get-session"] {
        let (status, _, _) = send(&fixture.router, "GET", path, None, None).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{path}");
    }
}

#[tokio::test(flavor = "current_thread")]
async fn path_case_is_significant_like_rou3() {
    let fixture = Fixture::new();
    let (status, _, _) = send(&fixture.router, "GET", "/api/auth/Get-Session", None, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test(flavor = "current_thread")]
async fn lowercase_method_is_normalized_like_the_whatwg_request() {
    let fixture = Fixture::new();
    let user = fixture.make_user("lowermethod@example.com").await;
    let (_session, token) = fixture.make_session(user.id, true).await;
    let cookie = fixture.cookie_for(&token);

    // hyper passes the request line through verbatim; the adapter must
    // normalize to uppercase for dispatch to match.
    let (status, _, body) = send(
        &fixture.router,
        "get",
        "/api/auth/get-session",
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        body.contains("\"session\""),
        "lowercase method still dispatched: {body}"
    );
}

// ---------------------------------------------------------------------
// Security cases over real HTTP
// ---------------------------------------------------------------------

#[tokio::test(flavor = "current_thread")]
async fn tampered_cookie_cannot_authenticate_over_http() {
    let fixture = Fixture::new();
    let user = fixture.make_user("tamperhttp@example.com").await;
    let (session, token) = fixture.make_session(user.id, true).await;
    let cookie = fixture.cookie_for(&token);
    // Tamper: swap the last character of the whole header value.
    let tampered = format!("{}x", &cookie[..cookie.len() - 1]);

    let (status, headers, body) = send(
        &fixture.router,
        "GET",
        "/api/auth/get-session",
        Some(&tampered),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "null", "tampered cookie yields the null body");
    assert!(
        headers.get_all(header::SET_COOKIE).iter().next().is_none(),
        "no cleanup on the falsy path"
    );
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
async fn expired_session_over_http_is_cleaned_up() {
    let fixture = Fixture::new();
    let user = fixture.make_user("expiredhttp@example.com").await;
    let (session, token) = fixture.make_session(user.id, true).await;
    fixture.set_expiry(&session, NOW - 1).await;
    let cookie = fixture.cookie_for(&token);

    let (status, headers, body) = send(
        &fixture.router,
        "GET",
        "/api/auth/get-session",
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "null");
    assert!(
        fixture
            .session_repo
            .find_by_id(session.id)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(headers.get_all(header::SET_COOKIE).iter().count(), 2);
    assert!(
        headers
            .get_all(header::SET_COOKIE)
            .iter()
            .all(|c| c.to_str().unwrap().contains("Max-Age=0"))
    );
}

#[tokio::test(flavor = "current_thread")]
async fn sensitive_endpoints_reject_unauthenticated_requests_over_http() {
    let fixture = Fixture::new();
    for (method, path) in [
        ("POST", "/api/auth/revoke-session"),
        ("POST", "/api/auth/revoke-sessions"),
        ("POST", "/api/auth/revoke-other-sessions"),
        ("GET", "/api/auth/list-sessions"),
    ] {
        let (status, _, body) = send(&fixture.router, method, path, None, None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{method} {path}");
        let parsed: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(
            parsed["code"],
            serde_json::json!("UNAUTHORIZED"),
            "{method} {path}"
        );
    }
}

#[tokio::test(flavor = "current_thread")]
async fn malformed_and_missing_bodies_answer_validation_errors_over_http() {
    let fixture = Fixture::new();
    let user = fixture.make_user("badbody@example.com").await;
    let (_session, token) = fixture.make_session(user.id, true).await;
    let cookie = fixture.cookie_for(&token);

    // Missing body.
    let (status, _, body) = send(
        &fixture.router,
        "POST",
        "/api/auth/revoke-session",
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(
        body,
        r#"{"message":"[body.token] Required","code":"VALIDATION_ERROR"}"#
    );

    // Malformed JSON.
    let (status, _, _) = send(
        &fixture.router,
        "POST",
        "/api/auth/revoke-session",
        Some(&cookie),
        Some("nope"),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test(flavor = "current_thread")]
async fn foreign_session_cannot_be_revoked_over_http() {
    let fixture = Fixture::new();
    let caller = fixture.make_user("callerhttp@example.com").await;
    let victim = fixture.make_user("victimhttp@example.com").await;
    let (victim_session, victim_token) = fixture.make_session(victim.id, true).await;
    let (_session, caller_token) = fixture.make_session(caller.id, true).await;
    let cookie = fixture.cookie_for(&caller_token);
    let body = format!(r#"{{"token":"{victim_token}"}}"#);

    let (status, _, body) = send(
        &fixture.router,
        "POST",
        "/api/auth/revoke-session",
        Some(&cookie),
        Some(&body),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, r#"{"status":true}"#);
    assert!(
        fixture
            .session_repo
            .find_by_id(victim_session.id)
            .await
            .unwrap()
            .is_some(),
        "foreign session survives"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn responses_never_leak_the_secret_or_raw_tokens_over_http() {
    let fixture = Fixture::new();
    let user = fixture.make_user("leakhttp@example.com").await;
    let (_session, token) = fixture.make_session(user.id, true).await;
    let cookie = fixture.cookie_for(&token);

    let (status, headers, body) = send(
        &fixture.router,
        "GET",
        "/api/auth/get-session",
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let blob = format!("{body}{headers:?}");
    assert!(!blob.contains(SECRET));
    assert!(!blob.contains(&token));
}

// ---------------------------------------------------------------------
// Query coercion and deferred-refresh over HTTP
// ---------------------------------------------------------------------

#[tokio::test(flavor = "current_thread")]
async fn disable_refresh_query_coercion_matches_zod_over_http() {
    let fixture = Fixture::new();
    let user = fixture.make_user("query@example.com").await;
    let (session, token) = fixture.make_session(user.id, true).await;
    fixture.set_expiry(&session, NOW + UPDATE_AGE - 1).await;
    let cookie = fixture.cookie_for(&token);

    // `?disableRefresh=false` is TRUTHY under z.coerce.boolean(): the
    // refresh is skipped. Confirms the adapter's pre-parse.
    let (status, _, _) = send(
        &fixture.router,
        "GET",
        "/api/auth/get-session?disableRefresh=false",
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let stored = fixture
        .session_repo
        .find_by_id(session.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        stored.expires_at,
        NOW + UPDATE_AGE - 1,
        "coerce made false truthy"
    );

    // Empty value (`?disableRefresh=`) is falsy: the refresh runs.
    let (status, _, _) = send(
        &fixture.router,
        "GET",
        "/api/auth/get-session?disableRefresh=",
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let stored = fixture
        .session_repo
        .find_by_id(session.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        stored.expires_at,
        NOW + EXPIRES_IN,
        "empty value did not disable refresh"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn deferred_get_over_http_reports_needs_refresh() {
    let fixture = Fixture::with_config(FRESH_AGE, true);
    let user = fixture.make_user("deferhttp@example.com").await;
    let (session, token) = fixture.make_session(user.id, true).await;
    fixture.set_expiry(&session, NOW + UPDATE_AGE - 1).await;
    let cookie = fixture.cookie_for(&token);

    let (status, headers, body) = send(
        &fixture.router,
        "GET",
        "/api/auth/get-session",
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let parsed: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(parsed["needsRefresh"], serde_json::json!(true));
    assert!(headers.get_all(header::SET_COOKIE).iter().next().is_none());
    let stored = fixture
        .session_repo
        .find_by_id(session.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        stored.expires_at,
        NOW + UPDATE_AGE - 1,
        "no DB write on deferred GET"
    );
}

// ---------------------------------------------------------------------
// Empty-body semantics
// ---------------------------------------------------------------------

#[tokio::test(flavor = "current_thread")]
async fn sign_out_without_any_cookie_still_succeeds_over_http() {
    let fixture = Fixture::new();
    let (status, headers, body) =
        send(&fixture.router, "POST", "/api/auth/sign-out", None, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, r#"{"success":true}"#);
    assert_eq!(headers.get_all(header::SET_COOKIE).iter().count(), 2);
}

#[tokio::test(flavor = "current_thread")]
async fn router_composition_survives_mounting() {
    // A caller route mounted BEFORE Authly keeps working, and Authly's
    // fallback does not shadow it.
    let fixture = Fixture::new();
    let app = fixture
        .router
        .route("/health", axum::routing::get(|| async { "alive" }));
    let (status, _, body) = send(&app, "GET", "/health", None, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "alive");
}

// ---------------------------------------------------------------------
// Cookie attribute preservation
// ---------------------------------------------------------------------

#[tokio::test(flavor = "current_thread")]
async fn set_cookie_expiry_strings_preserve_attributes_over_http() {
    let fixture = Fixture::new();
    let user = fixture.make_user("attrs@example.com").await;
    let (_session, token) = fixture.make_session(user.id, true).await;
    let cookie = fixture.cookie_for(&token);

    let (_status, headers, _body) = send(
        &fixture.router,
        "POST",
        "/api/auth/sign-out",
        Some(&cookie),
        None,
    )
    .await;
    let cookies: Vec<String> = headers
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|v| v.to_str().unwrap().to_owned())
        .collect();
    // The signed session cookie's attributes are preserved in the
    // expiry string: HttpOnly, SameSite=Lax, Path=/, Max-Age=0.
    let session_expiry = cookies
        .iter()
        .find(|c| c.starts_with("authly.session_token"))
        .expect("session cookie expiry");
    assert!(session_expiry.contains("HttpOnly"));
    assert!(session_expiry.contains("SameSite=Lax"));
    assert!(session_expiry.contains("Path=/"));
    assert!(session_expiry.contains("Max-Age=0"));
}

// Guard: the fixture helpers above use session_cookie_options and
// serialize_signed_cookie indirectly via sign_cookie_value; keep the
// imports honest.
#[test]
fn cookie_helpers_are_exercised() {
    let config = SessionCookieConfig::default();
    let options = session_cookie_options(&config, true, EXPIRES_IN);
    let signed = serialize_signed_cookie("authly.session_token", "t", SECRET, &options).unwrap();
    assert!(signed.starts_with("authly.session_token="));
}

#[tokio::test(flavor = "current_thread")]
async fn percent_encoded_disable_refresh_key_is_decoded_like_urlsearchparams() {
    let fixture = Fixture::new();
    let user = fixture.make_user("enckey@example.com").await;
    let (session, token) = fixture.make_session(user.id, true).await;
    fixture.set_expiry(&session, NOW + UPDATE_AGE - 1).await;
    let cookie = fixture.cookie_for(&token);

    // URLSearchParams decodes `disable%52efresh` to `disableRefresh`;
    // z.coerce.boolean() then makes the non-empty value truthy, so the
    // refresh is SKIPPED.
    let (status, _, _) = send(
        &fixture.router,
        "GET",
        "/api/auth/get-session?disable%52efresh=false",
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let stored = fixture
        .session_repo
        .find_by_id(session.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        stored.expires_at,
        NOW + UPDATE_AGE - 1,
        "encoded key decoded; coercion skipped the refresh"
    );
}

// ---------------------------------------------------------------------
// Router-level guards over real HTTP (Phase 7)
// ---------------------------------------------------------------------

use authly_api::endpoints::EndpointGuards;
use authly_api::origin::OriginConfig as GuardOriginConfig;
use authly_api::rate_limit::{
    IpConfig as GuardIpConfig, MemoryRateLimitStorage as GuardMemoryStorage,
    RateLimitConfig as GuardRateLimitConfig, RateLimitRule as GuardRateLimitRule,
};
use std::sync::Arc as GuardArc;

fn guarded_fixture(origin: GuardOriginConfig, rate_limit: GuardRateLimitConfig) -> Fixture {
    let users = InMemoryUserRepository::new();
    let session_repo = InMemorySessionRepository::new();
    let config = SessionConfig {
        expires_in_secs: EXPIRES_IN,
        refresh_interval_secs: UPDATE_AGE,
        fresh_age_secs: FRESH_AGE,
    };
    let sessions = SessionService::new(session_repo.clone(), FixedClock::at(NOW), config.clone());
    let guards = EndpointGuards {
        origin,
        rate_limit,
        ip: GuardIpConfig::default(),
        rate_limit_storage: GuardArc::new(GuardMemoryStorage::new()),
    };
    let endpoints = AuthEndpoints::with_guards(
        users,
        sessions,
        SessionCookieConfig::default(),
        SECRET.to_owned(),
        config,
        false,
        guards,
    );
    Fixture {
        router: mount(axum::Router::new(), endpoints, BASE),
        users: InMemoryUserRepository::new(),
        session_repo,
    }
}

#[tokio::test(flavor = "current_thread")]
async fn cookie_carrying_post_without_origin_is_403_over_http() {
    let fixture = guarded_fixture(
        GuardOriginConfig::default(),
        GuardRateLimitConfig::default(),
    );
    let user = fixture.make_user("origin403@example.com").await;
    let (_session, token) = fixture.make_session(user.id, true).await;
    let cookie = fixture.cookie_for(&token);

    let (status, headers, body) = send(
        &fixture.router,
        "POST",
        "/api/auth/revoke-session",
        Some(&cookie),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(
        body,
        r#"{"message":"Missing or null Origin","code":"MISSING_OR_NULL_ORIGIN"}"#
    );
    assert_eq!(headers.get("content-type").unwrap(), "application/json");
}

#[tokio::test(flavor = "current_thread")]
async fn trusted_origin_post_succeeds_over_http() {
    let origin = GuardOriginConfig {
        base_url_origin: Some("http://localhost:3000".to_owned()),
        ..GuardOriginConfig::default()
    };
    let fixture = guarded_fixture(origin, GuardRateLimitConfig::default());
    let user = fixture.make_user("originok@example.com").await;
    let (session, token) = fixture.make_session(user.id, true).await;
    let cookie = fixture.cookie_for(&token);
    let body = format!(r#"{{"token":"{token}"}}"#);

    // The gate passes with a trusted Origin; the revocation completes.
    let (status, _headers, body) = send_with_origin(
        &fixture.router,
        "POST",
        "/api/auth/revoke-session",
        Some(&cookie),
        Some(&body),
        "http://localhost:3000",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, r#"{"status":true}"#);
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
async fn four_twenty_nine_over_http_carries_the_retry_header() {
    let rate_limit = GuardRateLimitConfig {
        custom_rules: vec![(
            "/revoke-session".to_owned(),
            Some(GuardRateLimitRule {
                window_secs: 60,
                max: 2,
            }),
        )],
        ..GuardRateLimitConfig::default()
    };
    let fixture = guarded_fixture(GuardOriginConfig::default(), rate_limit);
    for _ in 0..2 {
        let (status, _, _) = send(
            &fixture.router,
            "POST",
            "/api/auth/revoke-session",
            None,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    let (status, headers, body) = send(
        &fixture.router,
        "POST",
        "/api/auth/revoke-session",
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        body,
        r#"{"message":"Too many requests. Please try again later."}"#
    );
    let retry = headers.get("x-retry-after").unwrap().to_str().unwrap();
    assert!(
        retry.parse::<u64>().is_ok(),
        "numeric X-Retry-After: {retry}"
    );
    // And a get-session on another path is unaffected (per-path keys).
    let (status, _, _) = send(&fixture.router, "GET", "/api/auth/get-session", None, None).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test(flavor = "current_thread")]
async fn get_requests_skip_the_origin_gate_over_http() {
    let fixture = guarded_fixture(
        GuardOriginConfig::default(),
        GuardRateLimitConfig::default(),
    );
    // GET /get-session without Origin: no 403 (session 200/null).
    let (status, _, body) = send(&fixture.router, "GET", "/api/auth/get-session", None, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "null");
}
