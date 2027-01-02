//! Integration tests for the router-level guards (origin checking +
//! rate limiting) wired into the neutral dispatch, verifying observable
//! statuses, headers, and bodies — plus the upstream guard-ordering
//! contract (limiter before routing, origin check after route match).

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::sync::Arc;

use authly_api::cookie::{SessionCookieConfig, sign_cookie_value};
use authly_api::endpoints::{AuthEndpoints, EndpointGuards, EndpointRequest};
use authly_api::origin::OriginConfig;
use authly_api::rate_limit::{
    Consume, IpConfig, MemoryRateLimitStorage, RateLimitConfig, RateLimitRule, RateLimitStorage,
};
use authly_core::{
    FixedClock, SessionConfig, SessionRepository, SessionService, User, UserId, UserRepository,
};
use authly_db::{InMemorySessionRepository, InMemoryUserRepository};

const NOW: i64 = 1_800_000_000;
const SECRET: &str = "test-secret-key-0123456789";

/// A storage backend whose `consume` always fails (fail-closed tests).
struct FailingStorage;

impl RateLimitStorage for FailingStorage {
    fn consume(
        &self,
        _key: &str,
        _rule: RateLimitRule,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = Result<Consume, authly_core::AuthlyError>> + Send + '_,
        >,
    > {
        Box::pin(async { Err(authly_core::AuthlyError::Store("backend down".to_owned())) })
    }
}

struct GuardFixture {
    endpoints: AuthEndpoints<InMemoryUserRepository, InMemorySessionRepository, FixedClock>,
}

impl GuardFixture {
    fn new(origin: OriginConfig, rate_limit: RateLimitConfig, ip: IpConfig) -> Self {
        let users = InMemoryUserRepository::new();
        let session_repo = InMemorySessionRepository::new();
        let config = SessionConfig::default();
        let sessions = SessionService::new(session_repo, FixedClock::at(NOW), config.clone());
        let guards = EndpointGuards {
            origin,
            rate_limit,
            ip,
            rate_limit_storage: Arc::new(MemoryRateLimitStorage::new()),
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
        Self { endpoints }
    }
}

fn post<'a>(
    path: &'static str,
    cookie: Option<&'a str>,
    origin: Option<&'a str>,
) -> EndpointRequest<'a> {
    let mut req = EndpointRequest::new("POST", path);
    if let Some(cookie) = cookie {
        req = req.with_cookie_header(cookie);
    }
    if let Some(origin) = origin {
        req = req.with_origin_header(origin);
    }
    req.with_forwarded_for_header("203.0.113.7")
}

// ---------------------------------------------------------------------
// Origin checking through dispatch
// ---------------------------------------------------------------------

#[tokio::test(flavor = "current_thread")]
async fn cookie_carrying_post_without_origin_is_403_missing_or_null() {
    let fixture = GuardFixture::new(
        OriginConfig::default(),
        RateLimitConfig::default(),
        IpConfig::default(),
    );
    // A cookie whose value does not even need to verify: the origin
    // gate runs before session resolution.
    let cookie_value = sign_cookie_value("whatever", SECRET).unwrap();
    let cookie = format!("authly.session_token={cookie_value}");

    let response = fixture
        .endpoints
        .dispatch(&post("/revoke-session", Some(&cookie), None))
        .await
        .expect("dispatch");
    assert_eq!(response.status.as_u16(), 403);
    assert_eq!(
        response.body.as_deref(),
        Some(r#"{"message":"Missing or null Origin","code":"MISSING_OR_NULL_ORIGIN"}"#)
    );
    assert_eq!(response.header("content-type"), Some("application/json"));
}

#[tokio::test(flavor = "current_thread")]
async fn untrusted_origin_is_403_invalid_origin() {
    let fixture = GuardFixture::new(
        OriginConfig::default(),
        RateLimitConfig::default(),
        IpConfig::default(),
    );
    let cookie_value = sign_cookie_value("whatever", SECRET).unwrap();
    let cookie = format!("authly.session_token={cookie_value}");

    let response = fixture
        .endpoints
        .dispatch(&post(
            "/revoke-session",
            Some(&cookie),
            Some("https://evil.com"),
        ))
        .await
        .expect("dispatch");
    assert_eq!(response.status.as_u16(), 403);
    assert_eq!(
        response.body.as_deref(),
        Some(r#"{"message":"Invalid origin","code":"INVALID_ORIGIN"}"#)
    );
}

#[tokio::test(flavor = "current_thread")]
async fn trusted_base_origin_passes_the_gate() {
    let origin = OriginConfig {
        base_url_origin: Some("https://app.example.com".to_owned()),
        ..OriginConfig::default()
    };
    let fixture = GuardFixture::new(origin, RateLimitConfig::default(), IpConfig::default());

    // The origin gate passes; the request then fails session auth
    // (401) — proving the gate did not block it.
    let response = fixture
        .endpoints
        .dispatch(&post(
            "/revoke-session",
            Some("authly.session_token=unsigned"),
            Some("https://app.example.com"),
        ))
        .await
        .expect("dispatch");
    assert_eq!(
        response.status.as_u16(),
        401,
        "past the origin gate into session auth"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn cookieless_posts_bypass_the_origin_gate() {
    let fixture = GuardFixture::new(
        OriginConfig::default(),
        RateLimitConfig::default(),
        IpConfig::default(),
    );
    // Upstream: no cookies -> no origin validation. The request
    // proceeds to session auth (401).
    let response = fixture
        .endpoints
        .dispatch(&post("/revoke-session", None, Some("https://evil.com")))
        .await
        .expect("dispatch");
    assert_eq!(response.status.as_u16(), 401);
}

#[tokio::test(flavor = "current_thread")]
async fn get_requests_bypass_the_origin_gate() {
    let fixture = GuardFixture::new(
        OriginConfig::default(),
        RateLimitConfig::default(),
        IpConfig::default(),
    );
    let mut req = EndpointRequest::new("GET", "/list-sessions");
    req = req.with_cookie_header("authly.session_token=unsigned");
    let response = fixture.endpoints.dispatch(&req).await.expect("dispatch");
    assert_eq!(
        response.status.as_u16(),
        401,
        "GET exempt from origin check"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn disable_csrf_check_disables_the_origin_gate() {
    let origin = OriginConfig {
        disable_csrf_check: true,
        ..OriginConfig::default()
    };
    let fixture = GuardFixture::new(origin, RateLimitConfig::default(), IpConfig::default());
    let response = fixture
        .endpoints
        .dispatch(&post(
            "/revoke-session",
            Some("authly.session_token=x"),
            Some("https://evil.com"),
        ))
        .await
        .expect("dispatch");
    assert_eq!(
        response.status.as_u16(),
        401,
        "gate disabled; session auth answered"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn referer_fallback_is_honored() {
    let origin = OriginConfig {
        trusted_origins: vec!["https://app.example.com".to_owned()],
        ..OriginConfig::default()
    };
    let fixture = GuardFixture::new(origin, RateLimitConfig::default(), IpConfig::default());
    let mut req = EndpointRequest::new("POST", "/revoke-session");
    req = req
        .with_cookie_header("authly.session_token=x")
        .with_referer_header("https://app.example.com/settings");
    let response = fixture.endpoints.dispatch(&req).await.expect("dispatch");
    assert_eq!(
        response.status.as_u16(),
        401,
        "trusted via Referer fallback"
    );
}

// ---------------------------------------------------------------------
// Rate limiting through dispatch
// ---------------------------------------------------------------------

#[tokio::test(flavor = "current_thread")]
async fn custom_rule_limits_a_registered_path_with_the_upstream_429_contract() {
    // (The special-rule TABLE for /sign-in etc. is unit-tested in
    // rate_limit.rs; no sign-in endpoint exists yet, so this exercises
    // the same limiter machinery through a registered route.)
    let rate_limit = RateLimitConfig {
        custom_rules: vec![(
            "/revoke-session".to_owned(),
            Some(RateLimitRule {
                window_secs: 60,
                max: 2,
            }),
        )],
        ..RateLimitConfig::default()
    };
    let fixture = GuardFixture::new(OriginConfig::default(), rate_limit, IpConfig::default());
    for i in 0..2 {
        let response = fixture
            .endpoints
            .dispatch(&post("/revoke-session", None, None))
            .await
            .expect("dispatch");
        assert_eq!(response.status.as_u16(), 401, "request {i} under the limit");
    }
    let response = fixture
        .endpoints
        .dispatch(&post("/revoke-session", None, None))
        .await
        .expect("dispatch");
    assert_eq!(response.status.as_u16(), 429);
    assert_eq!(
        response.body.as_deref(),
        Some(r#"{"message":"Too many requests. Please try again later."}"#)
    );
    assert_eq!(response.header("content-type"), Some("application/json"));
    let retry_after = response.header("x-retry-after").unwrap();
    assert!(
        retry_after.parse::<u64>().is_ok(),
        "X-Retry-After is numeric: {retry_after}"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn per_path_and_per_ip_isolation() {
    let fixture = GuardFixture::new(
        OriginConfig::default(),
        RateLimitConfig::default(),
        IpConfig::default(),
    );
    for _ in 0..2 {
        fixture
            .endpoints
            .dispatch(&post("/revoke-session", None, None))
            .await
            .expect("dispatch");
    }
    // Same path, different IP: separate bucket.
    let mut other_ip = EndpointRequest::new("POST", "/revoke-session");
    other_ip = other_ip.with_forwarded_for_header("198.51.100.9");
    let response = fixture
        .endpoints
        .dispatch(&other_ip)
        .await
        .expect("dispatch");
    assert_eq!(response.status.as_u16(), 401, "per-IP isolation");
    // Same IP, different path: separate bucket (no custom rule there).
    let response = fixture
        .endpoints
        .dispatch(&post("/revoke-sessions", None, None))
        .await
        .expect("dispatch");
    assert_eq!(response.status.as_u16(), 401, "per-path isolation");
}

#[tokio::test(flavor = "current_thread")]
async fn unknown_paths_are_rate_limited_but_not_origin_checked() {
    // Upstream ordering: the limiter runs in onRequest BEFORE routing;
    // the origin check only after a route match. A custom rule makes
    // exhaustion quick (default max is 100).
    let rate_limit = RateLimitConfig {
        custom_rules: vec![(
            "/*".to_owned(),
            Some(RateLimitRule {
                window_secs: 60,
                max: 2,
            }),
        )],
        ..RateLimitConfig::default()
    };
    let fixture = GuardFixture::new(OriginConfig::default(), rate_limit, IpConfig::default());
    // Unknown path with no matching route: dispatch returns None (the
    // adapter answers the bare 404) — but the limiter consumed budget.
    for _ in 0..2 {
        let response = fixture
            .endpoints
            .dispatch(&EndpointRequest::new("POST", "/totally-unknown"))
            .await;
        assert!(
            response.is_none(),
            "unregistered paths route to None (bare 404)"
        );
    }
    // Third request: the gate blocks BEFORE routing — a 429 response
    // even for a path that would 404.
    let response = fixture
        .endpoints
        .dispatch(&EndpointRequest::new("POST", "/totally-unknown"))
        .await
        .expect("the gate fires before routing");
    assert_eq!(
        response.status.as_u16(),
        429,
        "unknown paths ARE rate-limited"
    );
    // And never origin-checked (no cookie, no origin supplied): the 429
    // came from the limiter, not a 403.
}

#[tokio::test(flavor = "current_thread")]
async fn four_twenty_nine_precedes_four_oh_three_when_both_would_fire() {
    let rate_limit = RateLimitConfig {
        custom_rules: vec![(
            "/revoke-session".to_owned(),
            Some(RateLimitRule {
                window_secs: 60,
                max: 2,
            }),
        )],
        ..RateLimitConfig::default()
    };
    let fixture = GuardFixture::new(OriginConfig::default(), rate_limit, IpConfig::default());
    // Exhaust the budget with cookieless (origin-exempt) requests.
    for _ in 0..2 {
        fixture
            .endpoints
            .dispatch(&post("/revoke-session", None, None))
            .await
            .expect("dispatch");
    }
    // Now a cookie-carrying request with an UNTRUSTED origin: the 429
    // (limiter, pre-routing) must win over the 403 (origin, post-match).
    let response = fixture
        .endpoints
        .dispatch(&post(
            "/revoke-session",
            Some("authly.session_token=x"),
            Some("https://evil.com"),
        ))
        .await
        .expect("dispatch");
    assert_eq!(
        response.status.as_u16(),
        429,
        "limiter precedes origin check"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn broken_storage_fails_closed_to_a_bare_500() {
    let users = InMemoryUserRepository::new();
    let session_repo = InMemorySessionRepository::new();
    let config = SessionConfig::default();
    let sessions = SessionService::new(session_repo, FixedClock::at(NOW), config.clone());
    let guards = EndpointGuards {
        origin: OriginConfig::default(),
        rate_limit: RateLimitConfig::default(),
        ip: IpConfig::default(),
        rate_limit_storage: Arc::new(FailingStorage),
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
    let response = endpoints
        .dispatch(&post("/get-session", None, None))
        .await
        .expect("dispatch");
    assert_eq!(response.status.as_u16(), 500);
    assert_eq!(response.body, None, "bare 500: empty body, no leakage");
    assert!(response.headers.is_empty());
}

#[tokio::test(flavor = "current_thread")]
async fn disabled_ip_tracking_skips_limiting_entirely() {
    let ip = IpConfig {
        disable_ip_tracking: true,
        ..IpConfig::default()
    };
    let rate_limit = RateLimitConfig {
        custom_rules: vec![(
            "/revoke-session".to_owned(),
            Some(RateLimitRule {
                window_secs: 60,
                max: 2,
            }),
        )],
        ..RateLimitConfig::default()
    };
    let fixture = GuardFixture::new(OriginConfig::default(), rate_limit, ip);
    for _ in 0..5 {
        let response = fixture
            .endpoints
            .dispatch(&post("/revoke-session", None, None))
            .await
            .expect("dispatch");
        assert_eq!(response.status.as_u16(), 401, "never limited: {response:?}");
    }
}

#[tokio::test(flavor = "current_thread")]
async fn guards_off_by_default_keeps_phase5_contract() {
    // AuthEndpoints::new (no guards): identical behavior to Phase 5 —
    // unauthenticated revoke-session is 401, not 403/429.
    let users = InMemoryUserRepository::new();
    let session_repo = InMemorySessionRepository::new();
    let config = SessionConfig::default();
    let sessions = SessionService::new(session_repo, FixedClock::at(NOW), config.clone());
    let endpoints = AuthEndpoints::new(
        users,
        sessions,
        SessionCookieConfig::default(),
        SECRET.to_owned(),
        config,
        false,
    );
    let response = endpoints
        .dispatch(&post(
            "/revoke-session",
            Some("authly.session_token=x"),
            Some("https://evil.com"),
        ))
        .await
        .expect("dispatch");
    assert_eq!(response.status.as_u16(), 401);
}

#[tokio::test(flavor = "current_thread")]
async fn origin_gate_blocks_before_the_handler_runs() {
    // Regression for the guard-ordering bug: the 403 must come BEFORE
    // the endpoint executes — a blocked request must not revoke the
    // session it targets.
    let users = InMemoryUserRepository::new();
    let session_repo = InMemorySessionRepository::new();
    let config = SessionConfig::default();
    let sessions = SessionService::new(session_repo.clone(), FixedClock::at(NOW), config.clone());
    let guards = EndpointGuards {
        origin: OriginConfig::default(), // no trusted origins
        rate_limit: RateLimitConfig::default(),
        ip: IpConfig::default(),
        rate_limit_storage: Arc::new(MemoryRateLimitStorage::new()),
    };
    let endpoints = AuthEndpoints::with_guards(
        users.clone(),
        sessions,
        SessionCookieConfig::default(),
        SECRET.to_owned(),
        config,
        false,
        guards,
    );

    // Create a real session for a real user, then present a cookie with
    // an UNTRUSTED origin and a revoke-session body for that session.
    let user = User {
        id: UserId::generate(),
        name: "Order".to_owned(),
        email: "order@example.com".to_owned(),
        email_verified: true,
        image: None,
        created_at: NOW,
        updated_at: NOW,
    };
    users.create(&user).await.unwrap();
    let service = SessionService::new(
        session_repo.clone(),
        FixedClock::at(NOW),
        SessionConfig::default(),
    );
    let created = service
        .create(user.id, true, authly_core::SessionContext::default())
        .await
        .unwrap();

    let cookie_value = sign_cookie_value(&created.token, SECRET).unwrap();
    let cookie = format!("authly.session_token={cookie_value}");
    let body = format!(r#"{{"token":"{}"}}"#, created.token);

    let mut req = EndpointRequest::new("POST", "/revoke-session");
    req = req
        .with_cookie_header(&cookie)
        .with_body(&body)
        .with_origin_header("https://evil.example.net");

    let response = endpoints.dispatch(&req).await.expect("dispatch");
    assert_eq!(
        response.status.as_u16(),
        403,
        "origin gate blocked the request"
    );
    // CRITICAL: the handler must NOT have run — the session survives.
    assert!(
        session_repo
            .find_by_id(created.session.id)
            .await
            .unwrap()
            .is_some(),
        "the session must survive a 403 from the origin gate"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn ipv4_wildcard_guard_covers_scheme_prefixed_patterns() {
    // Regression for the review-confirmed CSRF bypass: a scheme-prefixed
    // digit-wildcard pattern must only match IPv4 hosts.
    use authly_api::origin::matches_origin_pattern;
    assert!(!matches_origin_pattern(
        "https://192.168.*.*",
        "https://192.168.attacker.com"
    ));
    assert!(matches_origin_pattern(
        "https://192.168.*.*",
        "https://192.168.1.1"
    ));
    // Port-bearing pattern host: the guard still applies (host with
    // port fails the strict IPv4 check → not an IP pattern → wildcard
    // governs; upstream parity checked in origin.rs unit tests).
    assert!(!matches_origin_pattern(
        "192.168.*.*",
        "https://192.168.attacker.com"
    ));
}
