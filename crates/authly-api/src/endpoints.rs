//! Framework-neutral endpoint registry and dispatch for the session
//! endpoints, ported from Better Auth's `createAuthEndpoint` handlers
//! (pinned commit `52fab016`) on top of the better-call@1.4.6 transport
//! contract.
//!
//! # Design
//!
//! [`AuthEndpoints`] is the single, framework-independent entry point:
//! adapters (none ship in this crate yet) translate their native
//! request into an [`EndpointRequest`], call [`AuthEndpoints::dispatch`],
//! and map the [`EndpointResponse`] back. `dispatch` returns `None` for
//! paths or methods with no registered route — upstream's router
//! answers those with a bare, empty-body 404 (`better-call`
//! `dist/router.mjs:43-51`), so adapters map `None` to 404.
//!
//! No routing framework, middleware chain, or dynamic dispatch is used:
//! the registered route table is a `match`, and the six session handlers
//! are plain `async fn`s. That is deliberate — the upstream contract
//! only needs exact (method, path) matching, and adding infrastructure
//! without a second consumer would be speculative.
//!
//! # Ported endpoint contracts
//!
//! - `GET`/`POST /get-session` — session read with refresh-on-read.
//! - `POST /sign-out` — revokes the presented session; always succeeds.
//! - `POST /revoke-session` — revokes a specific session (body `{token}`);
//!   ownership-checked; no existence oracle.
//! - `POST /revoke-sessions` — revokes every session of the user.
//! - `POST /revoke-other-sessions` — revokes active other sessions.
//! - `GET /list-sessions` — lists active sessions; freshness-gated.
//!
//! # Registered divergences
//!
//! - **COMPAT-008**: upstream response `session` objects include the raw
//!   session `token`; Authly stores only the SHA-256 token hash and
//!   never exposes a raw token, so `session.token` is omitted from
//!   `get-session`/`list-sessions` bodies. Sign-in responses are
//!   unaffected (the token is returned once at creation, as upstream).
//! - Response dates are ISO-8601 UTC strings with millisecond precision
//!   (matching upstream `Date.prototype.toJSON`), derived from Unix
//!   seconds with the same instant semantics.
//! - `session.disableSessionRefresh` (a config flag that forces
//!   `needsRefresh: false`) is not implemented; the `disableRefresh`
//!   query flag and the dont-remember cookie are.
//! - The `cookieCache` (session-data-in-cookie) paths of `get-session`
//!   are not implemented; only the DB path is, so the retired
//!   `session_data` chunk-expiry cleanup has nothing to clean.
//! - Origin checking (`originCheckMiddleware`) and rate limiting are
//!   router-level concerns deferred to the adapter phase; the neutral
//!   dispatch layer does not enforce them.

use std::sync::Arc;

use authly_core::{
    AuthlyError, Clock, Session, SessionConfig, SessionId, SessionRepository, SessionService, User,
    UserRepository,
};
use serde_json::{Value, json};

use crate::cookie::{
    self, CookieOptions, SameSite, SessionCookieConfig, SignedCookieValue, parse_cookie_header,
    serialize_signed_cookie, session_cookie_options, verify_signed_cookie,
};
use crate::error::{ApiError, StatusCode};
use crate::iso::iso8601;
use crate::origin::{OriginConfig, OriginVerdict, validate_origin};
use crate::rate_limit::{
    IpConfig, RateLimitConfig, RateLimitStorage, client_ip_or_sentinel, get_client_ip,
    normalize_pathname, rate_limit_response,
};

/// A framework-neutral endpoint request.
///
/// `method` is the HTTP method (`GET`, `POST`, ...); `path` is the
/// endpoint path RELATIVE to the auth base path (adapters strip their
/// own mount prefix before dispatching). `cookie_header` is the raw
/// `Cookie` header value. `body` is the raw request body text; endpoints
/// with `disableBody` upstream (get-session) ignore it.
#[derive(Debug, Clone)]
pub struct EndpointRequest<'a> {
    /// HTTP method, e.g. `"GET"`.
    pub method: &'a str,
    /// Endpoint path relative to the auth base path, e.g.
    /// `"/get-session"`.
    pub path: &'a str,
    /// Raw `Cookie` header value, when present.
    pub cookie_header: Option<&'a str>,
    /// Raw JSON request body text, when present.
    pub body: Option<&'a str>,
    /// The `disableRefresh` query flag with upstream's
    /// `z.coerce.boolean()` semantics: ANY non-empty value coerces to
    /// `true` (including `"false"` and `"0"`); only an absent or empty
    /// value is `false`. Adapters pre-parse the query string.
    pub query_disable_refresh: bool,
    /// Raw `Origin` header value, when present (guards).
    pub origin_header: Option<&'a str>,
    /// Raw `Referer` header value, when present (guards).
    pub referer_header: Option<&'a str>,
    /// Raw client-IP header value (upstream default:
    /// `x-forwarded-for`), when present (guards). The neutral layer
    /// owns extraction/trust policy via [`crate::rate_limit::IpConfig`].
    pub forwarded_for_header: Option<&'a str>,
}

impl<'a> EndpointRequest<'a> {
    /// Builds a bodyless request for `method` and `path`.
    #[must_use]
    pub fn new(method: &'a str, path: &'a str) -> Self {
        Self {
            method,
            path,
            cookie_header: None,
            body: None,
            query_disable_refresh: false,
            origin_header: None,
            referer_header: None,
            forwarded_for_header: None,
        }
    }

    /// Attaches the raw `Origin` header value.
    #[must_use]
    pub const fn with_origin_header(mut self, origin: &'a str) -> Self {
        self.origin_header = Some(origin);
        self
    }

    /// Attaches the raw `Referer` header value.
    #[must_use]
    pub const fn with_referer_header(mut self, referer: &'a str) -> Self {
        self.referer_header = Some(referer);
        self
    }

    /// Attaches the raw client-IP header value (upstream default
    /// `x-forwarded-for`).
    #[must_use]
    pub const fn with_forwarded_for_header(mut self, forwarded_for: &'a str) -> Self {
        self.forwarded_for_header = Some(forwarded_for);
        self
    }

    /// Attaches a raw `Cookie` header value.
    #[must_use]
    pub const fn with_cookie_header(mut self, cookie_header: &'a str) -> Self {
        self.cookie_header = Some(cookie_header);
        self
    }

    /// Attaches a raw JSON body.
    #[must_use]
    pub const fn with_body(mut self, body: &'a str) -> Self {
        self.body = Some(body);
        self
    }

    /// Sets the `disableRefresh` query flag (upstream `z.coerce.boolean()`
    /// semantics are the adapter's responsibility).
    #[must_use]
    pub const fn with_disable_refresh(mut self, disable: bool) -> Self {
        self.query_disable_refresh = disable;
        self
    }
}

/// A framework-neutral endpoint response.
///
/// `body` is `None` for upstream's empty-body responses (unknown route,
/// the non-`APIError` 500 fallbacks). `headers` carries `content-type`,
/// `cache-control`, `pragma`, and every `Set-Cookie` entry in emission
/// order; adapters append them to their native response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EndpointResponse {
    /// The resolved HTTP status.
    pub status: StatusCode,
    /// The response body, when the upstream contract sends one.
    pub body: Option<String>,
    /// Response headers (`content-type`, `cache-control`, `pragma`, and
    /// `Set-Cookie` entries in emission order).
    pub headers: Vec<(String, String)>,
}

impl EndpointResponse {
    /// A JSON response (upstream `toResponse` sets
    /// `content-type: application/json` on JSON bodies).
    fn json(status: StatusCode, body: Option<String>) -> Self {
        Self {
            status,
            body,
            headers: vec![("content-type".to_owned(), "application/json".to_owned())],
        }
    }

    /// Appends a `Set-Cookie` header.
    fn set_cookie(mut self, cookie: String) -> Self {
        if !cookie.is_empty() {
            self.headers.push(("set-cookie".to_owned(), cookie));
        }
        self
    }

    /// Appends multiple `Set-Cookie` headers in order.
    fn set_cookies(mut self, cookies: impl IntoIterator<Item = String>) -> Self {
        for cookie in cookies {
            self = self.set_cookie(cookie);
        }
        self
    }

    /// Looks up a response header by name (case-insensitive; adapters
    /// and tests read these).
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    /// All `Set-Cookie` headers, in emission order.
    pub fn set_cookie_headers(&self) -> impl Iterator<Item = &str> {
        self.headers
            .iter()
            .filter(|(key, _)| key.eq_ignore_ascii_case("set-cookie"))
            .map(|(_, value)| value.as_str())
    }
}

/// The registered routes, resolved from `(method, path)` so the
/// origin gate can run between matching and execution (upstream runs
/// router middleware after `findRoute` and before the handler).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EndpointRoute {
    GetSession,
    SignOut,
    RevokeSession,
    RevokeSessions,
    RevokeOtherSessions,
    ListSessions,
}

/// Builds the wire body for `{message, code}` error JSON.
fn error_body(message: &str, code: &str) -> String {
    json!({ "message": message, "code": code }).to_string()
}

/// Session endpoints over the framework-neutral transport contract.
///
/// Generic over the user repository (get-session must join the user),
/// the session repository, and the clock; the clock must be the same one
/// the services use so freshness and refresh math stay coherent.
pub struct AuthEndpoints<U: UserRepository, R: SessionRepository, C: Clock> {
    users: U,
    sessions: SessionService<R, C>,
    cookie_config: SessionCookieConfig,
    secret: String,
    session_config: SessionConfig,
    /// `session.deferSessionRefresh` (default `false`): when enabled,
    /// GET is read-only and POST performs the refresh.
    defer_session_refresh: bool,
    /// Router-level guards (origin check + rate limiting) when
    /// configured via [`Self::with_guards`].
    guards: Option<EndpointGuards>,
}

/// Router-level guards, mirroring upstream's `onRequest` rate limiter
/// and the router-middleware origin check. Off by default (`new`);
/// opt in with `with_guards`.
#[derive(Clone)]
pub struct EndpointGuards {
    /// Origin-check configuration (upstream `originCheckMiddleware` +
    /// `trustedOrigins`).
    pub origin: OriginConfig,
    /// Rate-limit configuration (upstream `rateLimit` options).
    pub rate_limit: RateLimitConfig,
    /// Client-IP extraction configuration (upstream
    /// `advanced.ipAddress`).
    pub ip: IpConfig,
    /// The atomic rate-limit storage backend. The in-memory backend is
    /// per-instance and mutex-serialized; multi-instance deployments
    /// must share a distributed implementation.
    pub rate_limit_storage: Arc<dyn RateLimitStorage>,
}

impl std::fmt::Debug for EndpointGuards {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never debug-print storage internals or origin lists.
        f.debug_struct("EndpointGuards")
            .field("origin", &"<config>")
            .field("rate_limit", &self.rate_limit)
            .field("ip", &"<config>")
            .finish_non_exhaustive()
    }
}

impl<U: UserRepository, R: SessionRepository, C: Clock> AuthEndpoints<U, R, C> {
    /// Creates the endpoint set. `defer_session_refresh` maps to
    /// upstream `session.deferSessionRefresh`.
    #[must_use]
    pub fn new(
        users: U,
        sessions: SessionService<R, C>,
        cookie_config: SessionCookieConfig,
        secret: String,
        session_config: SessionConfig,
        defer_session_refresh: bool,
    ) -> Self {
        Self {
            users,
            sessions,
            cookie_config,
            secret,
            session_config,
            defer_session_refresh,
            guards: None,
        }
    }

    /// Creates the endpoint set WITH the router-level guards enabled
    /// (origin checking and rate limiting).
    ///
    /// # Security
    ///
    /// [`Self::new`] leaves the guards off for backward compatibility
    /// with the Phase 5/6 API surface; production deployments should
    /// prefer this constructor (upstream runs both guards by default
    /// in production).
    #[must_use]
    pub fn with_guards(
        users: U,
        sessions: SessionService<R, C>,
        cookie_config: SessionCookieConfig,
        secret: String,
        session_config: SessionConfig,
        defer_session_refresh: bool,
        guards: EndpointGuards,
    ) -> Self {
        Self {
            users,
            sessions,
            cookie_config,
            secret,
            session_config,
            defer_session_refresh,
            guards: Some(guards),
        }
    }

    /// Dispatches a request to the registered endpoint.
    ///
    /// Returns `None` when no route matches (method or path unknown) —
    /// adapters map that to upstream's bare, empty-body 404.
    pub async fn dispatch(&self, req: &EndpointRequest<'_>) -> Option<EndpointResponse> {
        // Upstream stage 1 (onRequest, BEFORE routing): the rate
        // limiter counts unknown paths too; a 429 short-circuits
        // everything.
        if let Some(response) = self.rate_limit_gate(req).await {
            return Some(response);
        }

        // Upstream stage 2: route matching (unknown paths/methods
        // answer the bare 404 and were already rate-limited but are
        // NOT origin-checked). Resolution only — the handler runs in
        // stage 4 so the origin gate can intercept first.
        let route = self.resolve_route(req)?;

        // Upstream stage 3 (router middleware, AFTER matching, BEFORE
        // the handler): origin check on non-GET/OPTIONS/HEAD routes.
        if let Some(blocked) = self.origin_gate(req) {
            return Some(blocked);
        }

        // Upstream stage 4: the endpoint handler.
        Some(self.execute_route(route, req).await)
    }

    /// The routing `match` (resolution only; upstream's
    /// `findRoute`).
    fn resolve_route(&self, req: &EndpointRequest<'_>) -> Option<EndpointRoute> {
        match (req.method, req.path) {
            ("GET" | "POST", "/get-session") => Some(EndpointRoute::GetSession),
            ("POST", "/sign-out") => Some(EndpointRoute::SignOut),
            ("POST", "/revoke-session") => Some(EndpointRoute::RevokeSession),
            ("POST", "/revoke-sessions") => Some(EndpointRoute::RevokeSessions),
            ("POST", "/revoke-other-sessions") => Some(EndpointRoute::RevokeOtherSessions),
            ("GET", "/list-sessions") => Some(EndpointRoute::ListSessions),
            _ => None,
        }
    }

    /// Runs the resolved endpoint handler (the origin gate always runs
    /// before this — upstream's middleware ordering).
    async fn execute_route(
        &self,
        route: EndpointRoute,
        req: &EndpointRequest<'_>,
    ) -> EndpointResponse {
        match route {
            EndpointRoute::GetSession => self.get_session(req).await,
            EndpointRoute::SignOut => self.sign_out(req).await,
            EndpointRoute::RevokeSession => self.revoke_session(req).await,
            EndpointRoute::RevokeSessions => self.revoke_sessions(req).await,
            EndpointRoute::RevokeOtherSessions => self.revoke_other_sessions(req).await,
            EndpointRoute::ListSessions => self.list_sessions(req).await,
        }
    }

    /// The rate-limit gate (upstream `onRequestRateLimit`): resolves
    /// the client IP with the configured trust policy, keys on
    /// `ip|normalized-path`, and answers the upstream 429 contract on
    /// a block. Storage errors FAIL CLOSED (bare 500, empty body).
    async fn rate_limit_gate(&self, req: &EndpointRequest<'_>) -> Option<EndpointResponse> {
        let Some(guards) = &self.guards else {
            return None;
        };
        if !guards.rate_limit.enabled {
            return None;
        }
        let ip = get_client_ip(&guards.ip, |name| {
            if name == "x-forwarded-for" {
                req.forwarded_for_header.map(std::borrow::Cow::Borrowed)
            } else {
                None
            }
        });
        let Some(ip_key) = client_ip_or_sentinel(&guards.ip, ip) else {
            // disableIpTracking with no IP: no rate limiting.
            return None;
        };
        // The neutral layer receives the base-relative path, so the
        // key's path component needs only the trailing-slash
        // normalization (the adapter already stripped the base path;
        // upstream's normalizePathname applies it to the full URL).
        let path = normalize_pathname(req.path, None);
        let key = crate::rate_limit::create_rate_limit_key(&ip_key, &path);
        let rule = crate::rate_limit::resolve_rule(&guards.rate_limit, &path)?;
        match guards.rate_limit_storage.consume(&key, rule).await {
            Ok(consume) if consume.allowed => None,
            Ok(consume) => {
                let retry_after = consume.retry_after.unwrap_or(rule.window_secs);
                Some(rate_limit_response(retry_after))
            }
            // Fail closed: a broken backend is a bare 500, never
            // fail-open.
            Err(_) => Some(EndpointResponse {
                status: StatusCode::InternalServerError,
                body: None,
                headers: vec![],
            }),
        }
    }

    /// The origin gate (upstream `originCheckMiddleware`): runs only
    /// for matched non-GET/OPTIONS/HEAD routes; validates only when
    /// the request carries a cookie header.
    fn origin_gate(&self, req: &EndpointRequest<'_>) -> Option<EndpointResponse> {
        if req.method.eq_ignore_ascii_case("GET")
            || req.method.eq_ignore_ascii_case("OPTIONS")
            || req.method.eq_ignore_ascii_case("HEAD")
        {
            return None;
        }
        let Some(guards) = &self.guards else {
            return None;
        };
        let verdict = validate_origin(
            &guards.origin,
            req.origin_header,
            req.referer_header,
            req.cookie_header.is_some(),
        );
        if matches!(verdict, OriginVerdict::Trusted) {
            return None;
        }
        let error = verdict.error_response()?;
        Some(api_error_to_response(&error))
    }

    /// Reads the verified raw session token from the request's signed
    /// session cookie. A missing or malformed cookie (better-call
    /// `Missing`) and a failed signature (`InvalidSignature`) are the
    /// same "no session" as upstream's falsy `false`/`null` handling.
    fn session_cookie_token(&self, req: &EndpointRequest<'_>) -> Option<String> {
        let header = req.cookie_header?;
        let name = self.cookie_config.session_cookie_name();
        let (_, value) = parse_cookie_header(header)
            .into_iter()
            .find(|(key, _)| *key == name)?;
        match verify_signed_cookie(&value, &self.secret) {
            SignedCookieValue::Verified(token) => Some(token),
            SignedCookieValue::Missing | SignedCookieValue::InvalidSignature => None,
        }
    }

    /// Reads the signed `dont_remember` cookie; `true` when its verified
    /// value is exactly `"true"` (upstream stores the literal string).
    fn dont_remember(&self, req: &EndpointRequest<'_>) -> bool {
        let Some(header) = req.cookie_header else {
            return false;
        };
        let name = self.cookie_config.dont_remember_cookie_name();
        let Some((_, value)) = parse_cookie_header(header)
            .into_iter()
            .find(|(key, _)| *key == name)
        else {
            return false;
        };
        matches!(
            verify_signed_cookie(&value, &self.secret),
            SignedCookieValue::Verified(ref v) if v == "true"
        )
    }

    /// Resolves the authenticated session for the sensitive endpoints
    /// (`sensitiveSessionMiddleware` parity: session required, or 401
    /// `UNAUTHORIZED`). Returns the session and the presented raw token
    /// together so no `expect` is needed on the token. Expired and
    /// unknown cookies both yield `None`.
    async fn authenticated_session(&self, req: &EndpointRequest<'_>) -> Option<(Session, String)> {
        let token = self.session_cookie_token(req)?;
        self.sessions
            .validate(&token)
            .await
            .ok()
            .flatten()
            .map(|session| (session, token))
    }

    /// `GET`/`POST /get-session`.
    async fn get_session(&self, req: &EndpointRequest<'_>) -> EndpointResponse {
        // Upstream sets these BEFORE any branch, so they ride on
        // 200/null, 405, 401, and 500 alike.
        let base = |status: StatusCode, body: Option<String>| EndpointResponse {
            status,
            body,
            headers: vec![
                ("content-type".to_owned(), "application/json".to_owned()),
                ("cache-control".to_owned(), "no-store".to_owned()),
                ("pragma".to_owned(), "no-cache".to_owned()),
            ],
        };

        // POST without deferSessionRefresh → 405 (upstream throws
        // outside the handler's try/catch, so nothing is converted).
        if req.method == "POST" && !self.defer_session_refresh {
            return base(
                StatusCode::MethodNotAllowed,
                Some(error_body(
                    "POST method requires deferSessionRefresh to be enabled in session config",
                    "METHOD_NOT_ALLOWED_DEFER_SESSION_REQUIRED",
                )),
            );
        }

        let Some(token) = self.session_cookie_token(req) else {
            // No (or unverifiable) cookie: 200 + literal `null`. Upstream
            // does NOT expire the tampered cookie on this path.
            return base(StatusCode::Ok, Some("null".to_owned()));
        };

        let session = match self.sessions.find_by_token(&token).await {
            Ok(session) => session,
            // Store failure → 500 FAILED_TO_GET_SESSION.
            Err(_) => {
                return base(
                    StatusCode::InternalServerError,
                    Some(error_body("Failed to get session", "FAILED_TO_GET_SESSION")),
                );
            }
        };

        let Some(session) = session else {
            // Unknown token: 200 + `null` + cookie expiry (upstream
            // expires cookies even for tokens that were never stored).
            return base(StatusCode::Ok, Some("null".to_owned()))
                .set_cookies(cookie::expire_session_cookie_strings(&self.cookie_config));
        };

        if session.is_expired(self.sessions.clock_now()) {
            // Expired: cookie expiry + row deletion, except under
            // deferSessionRefresh on GET where cleanup is deferred to
            // POST.
            if !(self.defer_session_refresh && req.method == "GET")
                && self.delete_row_ignoring_missing(&session.id).await.is_err()
            {
                return base(
                    StatusCode::InternalServerError,
                    Some(error_body("Failed to get session", "FAILED_TO_GET_SESSION")),
                )
                .set_cookies(cookie::expire_session_cookie_strings(&self.cookie_config));
            }
            return base(StatusCode::Ok, Some("null".to_owned()))
                .set_cookies(cookie::expire_session_cookie_strings(&self.cookie_config));
        }

        let Some(user) = self.find_user_for_session(&session).await else {
            // User row missing: upstream `findSession` returns null (it
            // joins the user), so this is the same path as an unknown
            // token — but the session row exists, so clean it up.
            if self.delete_row_ignoring_missing(&session.id).await.is_err() {
                return base(
                    StatusCode::InternalServerError,
                    Some(error_body("Failed to get session", "FAILED_TO_GET_SESSION")),
                )
                .set_cookies(cookie::expire_session_cookie_strings(&self.cookie_config));
            }
            return base(StatusCode::Ok, Some("null".to_owned()))
                .set_cookies(cookie::expire_session_cookie_strings(&self.cookie_config));
        };

        let remember = !self.dont_remember(req);
        if !remember || req.query_disable_refresh {
            // Upstream returns immediately: no refresh, no cookie
            // re-emission.
            return base(StatusCode::Ok, Some(session_user_body(&session, &user)));
        }

        let needs_refresh = self.sessions.is_refresh_due(&session, true);

        if self.defer_session_refresh && req.method == "GET" {
            // Read-only branch: the ONLY body shape carrying
            // `needsRefresh`.
            let body = json!({
                "session": session_output(&session),
                "user": user_output(&user),
                "needsRefresh": needs_refresh,
            });
            return base(StatusCode::Ok, Some(body.to_string()));
        }

        if needs_refresh {
            return match self.sessions.refresh(&session).await {
                Ok(refreshed) => {
                    // Re-emit the session cookie with Max-Age=expiresIn
                    // (remembered) and expire a stale dont_remember
                    // marker if present.
                    let options = session_cookie_options(
                        &self.cookie_config,
                        true,
                        self.session_config.expires_in_secs,
                    );
                    let mut response =
                        base(StatusCode::Ok, Some(session_user_body(&refreshed, &user)));
                    if let Ok(cookie) = serialize_signed_cookie(
                        &self.cookie_config.session_cookie_name(),
                        &token,
                        &self.secret,
                        &options,
                    ) {
                        response = response.set_cookie(cookie);
                    }
                    response.set_cookie(
                        self.expire_cookie(&self.cookie_config.dont_remember_cookie_name()),
                    )
                }
                // Concurrent deletion: upstream re-reads, sees null,
                // expires cookies, and throws 401 FAILED_TO_GET_SESSION.
                Err(AuthlyError::NotFound) => base(
                    StatusCode::Unauthorized,
                    Some(error_body("Failed to get session", "FAILED_TO_GET_SESSION")),
                )
                .set_cookies(cookie::expire_session_cookie_strings(&self.cookie_config)),
                Err(_) => base(
                    StatusCode::InternalServerError,
                    Some(error_body("Failed to get session", "FAILED_TO_GET_SESSION")),
                ),
            };
        }

        base(StatusCode::Ok, Some(session_user_body(&session, &user)))
    }

    /// `POST /sign-out` — no authentication required; revokes the
    /// presented session when there is one and always expires the
    /// cookies. DB failures are swallowed (upstream catches and logs;
    /// sign-out still succeeds).
    async fn sign_out(&self, req: &EndpointRequest<'_>) -> EndpointResponse {
        if let Some(token) = self.session_cookie_token(req) {
            let _ = self.sessions.revoke(&token).await;
        }
        EndpointResponse::json(StatusCode::Ok, Some(r#"{"success":true}"#.to_owned()))
            .set_cookies(cookie::expire_session_cookie_strings(&self.cookie_config))
    }

    /// `POST /revoke-session` — body `{token: string}` (required).
    /// Ownership-checked; unknown and foreign tokens both answer
    /// `{"status": true}` (no existence oracle); only revoking the
    /// caller's own current token expires the cookies.
    async fn revoke_session(&self, req: &EndpointRequest<'_>) -> EndpointResponse {
        let Some((session, current_token)) = self.authenticated_session(req).await else {
            return EndpointResponse::json(
                StatusCode::Unauthorized,
                Some(error_body("Unauthorized", "UNAUTHORIZED")),
            );
        };

        // Body schema: z.object({token: z.string()}) — required.
        // Unparseable JSON and a missing/invalid token field share the
        // same upstream outcome (validation failure → 400).
        let Some(target_token) = body_token(req.body) else {
            return EndpointResponse::json(
                StatusCode::BadRequest,
                Some(error_body("[body.token] Required", "VALIDATION_ERROR")),
            );
        };

        let Ok(target) = self.sessions.find_by_token(&target_token).await else {
            return EndpointResponse::json(
                StatusCode::InternalServerError,
                Some(error_body("Internal Server Error", "INTERNAL_SERVER_ERROR")),
            );
        };

        // Ownership: only the session's own user may revoke it. Foreign
        // and unknown tokens answer identically ({"status": true}) and
        // are never deleted.
        if target.is_some_and(|target| target.user_id == session.user_id) {
            if self.sessions.revoke(&target_token).await.is_err() {
                return EndpointResponse::json(
                    StatusCode::InternalServerError,
                    Some(error_body("Internal Server Error", "INTERNAL_SERVER_ERROR")),
                );
            }
            // Post-delete re-read: a hook veto would leave the row in
            // place, and upstream answers {"status": false} (before
            // cookie deletion). Authly repos have no hooks, but the
            // re-read keeps the contract honest.
            if let Ok(Some(_)) = self.sessions.find_by_token(&target_token).await {
                return EndpointResponse::json(
                    StatusCode::Ok,
                    Some(r#"{"status":false}"#.to_owned()),
                );
            }
            if target_token == current_token {
                // Revoked own current session: expire the cookies.
                return EndpointResponse::json(
                    StatusCode::Ok,
                    Some(r#"{"status":true}"#.to_owned()),
                )
                .set_cookies(cookie::expire_session_cookie_strings(&self.cookie_config));
            }
        }

        EndpointResponse::json(StatusCode::Ok, Some(r#"{"status":true}"#.to_owned()))
    }

    /// `POST /revoke-sessions` — revokes every session of the caller
    /// (expired rows included, matching upstream `deleteUserSessions`),
    /// then expires the cookies.
    async fn revoke_sessions(&self, req: &EndpointRequest<'_>) -> EndpointResponse {
        let Some((session, _token)) = self.authenticated_session(req).await else {
            return EndpointResponse::json(
                StatusCode::Unauthorized,
                Some(error_body("Unauthorized", "UNAUTHORIZED")),
            );
        };
        if self
            .sessions
            .revoke_all_for_user(session.user_id)
            .await
            .is_err()
        {
            return EndpointResponse::json(
                StatusCode::InternalServerError,
                Some(error_body("Internal Server Error", "INTERNAL_SERVER_ERROR")),
            );
        }
        EndpointResponse::json(StatusCode::Ok, Some(r#"{"status":true}"#.to_owned()))
            .set_cookies(cookie::expire_session_cookie_strings(&self.cookie_config))
    }

    /// `POST /revoke-other-sessions` — revokes the caller's ACTIVE
    /// other sessions (strict `expiresAt > now`, current excluded by
    /// token; expired rows untouched). Upstream has NO try/catch here:
    /// failures escape as the bare empty-body 500 (registered
    /// asymmetry).
    async fn revoke_other_sessions(&self, req: &EndpointRequest<'_>) -> EndpointResponse {
        let Some((session, current_token)) = self.authenticated_session(req).await else {
            return EndpointResponse::json(
                StatusCode::Unauthorized,
                Some(error_body("Unauthorized", "UNAUTHORIZED")),
            );
        };
        if self
            .sessions
            .revoke_others(session.user_id, &current_token)
            .await
            .is_err()
        {
            // Non-APIError escape: bare 500, EMPTY body.
            return EndpointResponse {
                status: StatusCode::InternalServerError,
                body: None,
                headers: vec![],
            };
        }
        EndpointResponse::json(StatusCode::Ok, Some(r#"{"status":true}"#.to_owned()))
    }

    /// `GET /list-sessions` — freshness-gated (`freshSessionMiddleware`
    /// parity), strict `expiresAt > now` active filter, always a JSON
    /// array (never null), includes the current session. Upstream lets
    /// store failures escape as the bare empty-body 500; the freshness
    /// gate answers 401/403 with JSON.
    async fn list_sessions(&self, req: &EndpointRequest<'_>) -> EndpointResponse {
        let Some((session, _token)) = self.authenticated_session(req).await else {
            return EndpointResponse::json(
                StatusCode::Unauthorized,
                Some(error_body("Unauthorized", "UNAUTHORIZED")),
            );
        };
        // freshAge == 0 disables the freshness gate upstream.
        if self.session_config.fresh_age_secs != 0 && !self.sessions.is_fresh(&session) {
            return EndpointResponse::json(
                StatusCode::Forbidden,
                Some(error_body("Session is not fresh", "SESSION_NOT_FRESH")),
            );
        }
        let sessions = match self.sessions.list_active_for_user(session.user_id).await {
            Ok(sessions) => sessions,
            Err(_) => {
                return EndpointResponse {
                    status: StatusCode::InternalServerError,
                    body: None,
                    headers: vec![],
                };
            }
        };
        let body = Value::Array(sessions.iter().map(session_output).collect());
        EndpointResponse::json(StatusCode::Ok, Some(body.to_string()))
    }

    /// Deletes a session row, treating an already-vanished row as
    /// success (concurrent revocation is still a successful cleanup).
    async fn delete_row_ignoring_missing(&self, session_id: &SessionId) -> Result<(), AuthlyError> {
        match self.sessions.revoke_by_id(*session_id).await {
            Ok(()) | Err(AuthlyError::NotFound) => Ok(()),
            Err(error) => Err(error),
        }
    }

    /// Loads the user for a session; a missing user or store failure
    /// both yield `None` (callers treat them as "no session").
    async fn find_user_for_session(&self, session: &Session) -> Option<User> {
        self.users.find_by_id(session.user_id).await.ok().flatten()
    }

    /// Builds one expiry (`Max-Age=0`) Set-Cookie string for a single
    /// name, preserving the cookie's resolved attributes.
    fn expire_cookie(&self, name: &str) -> String {
        let options = CookieOptions {
            secure: self.cookie_config.resolved_secure(),
            same_site: Some(SameSite::Lax),
            path: Some("/".to_owned()),
            http_only: true,
            max_age_secs: Some(0),
            ..CookieOptions::default()
        };
        cookie::serialize_cookie(name, "", &options).unwrap_or_default()
    }
}

/// Converts a public [`ApiError`] into its wire response shape.
fn api_error_to_response(error: &ApiError) -> EndpointResponse {
    EndpointResponse {
        status: error.status,
        body: Some(error.wire_body_json()),
        headers: vec![("content-type".to_owned(), "application/json".to_owned())],
    }
}

/// Extracts the required `token` string from a JSON body; `None` when
/// the body is unparseable, not an object, or lacks a string `token`.
fn body_token(body: Option<&str>) -> Option<String> {
    let value: Value = serde_json::from_str(body?).ok()?;
    let token = value.get("token")?.as_str()?;
    Some(token.to_owned())
}

/// Serializes a session for wire output (camelCase, ISO-8601 dates, no
/// raw token — COMPAT-008).
fn session_output(session: &Session) -> Value {
    json!({
        "id": session.id,
        "userId": session.user_id,
        "expiresAt": iso8601(session.expires_at),
        "ipAddress": session.ip_address,
        "userAgent": session.user_agent,
        "createdAt": iso8601(session.created_at),
        "updatedAt": iso8601(session.updated_at),
    })
}

/// Serializes a user for wire output (camelCase, ISO-8601 dates).
fn user_output(user: &User) -> Value {
    json!({
        "id": user.id,
        "name": user.name,
        "email": user.email,
        "emailVerified": user.email_verified,
        "image": user.image,
        "createdAt": iso8601(user.created_at),
        "updatedAt": iso8601(user.updated_at),
    })
}

/// The `{session, user}` success body (get-session's only other shapes
/// are `null` and the deferred `needsRefresh` variant).
fn session_user_body(session: &Session, user: &User) -> String {
    json!({
        "session": session_output(session),
        "user": user_output(user),
    })
    .to_string()
}
