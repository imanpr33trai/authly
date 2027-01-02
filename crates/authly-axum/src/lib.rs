//! Axum HTTP adapter for Authly: a thin translation layer between axum
//! and the framework-neutral [`authly_api`] dispatch.
//!
//! # Design
//!
//! [`mount`] attaches Authly to any [`axum::Router`] at a base path by
//! installing a single fallback handler. The handler converts the axum
//! request into an [`authly_api::endpoints::EndpointRequest`], calls
//! [`authly_api::endpoints::AuthEndpoints::dispatch`], and converts the
//! neutral [`authly_api::endpoints::EndpointResponse`] back. No endpoint
//! business logic, cookie signing, or session management lives here —
//! the adapter is pure request/response translation.
//!
//! # Upstream contract (pinned Better Auth `52fab016`, better-call 1.4.6)
//!
//! - **Base path**: the configured `base_path` (default [`DEFAULT_BASE_PATH`]
//!   = `/api/auth`, upstream's default) is stripped with upstream's exact
//!   algorithm: the base is normalized (trailing `/` removed; `/` disables
//!   the check), the request path must start with `base + "/"` or the
//!   request is answered with a bare 404, and the remainder keeps its
//!   leading `/`.
//! - **Unknown route / unsupported method / trailing-slash mismatch /
//!   case mismatch** all answer the bare router 404: empty body, no
//!   `content-type` (upstream `new Response(null, {status: 404,
//!   statusText: "Not Found"})`). `dispatch` returns `None` for all of
//!   them, and the adapter maps `None` to that 404.
//! - **Multiple `Set-Cookie`**: upstream accumulates cookies with
//!   `headers.append`, so all values survive; the adapter uses
//!   `HeaderMap::append` for `set-cookie` (insert would replace) and
//!   `insert` for the singleton headers.
//! - **Duplicate request `Cookie` headers** are joined with `"; "` to
//!   reproduce Node's parser (and thus upstream's view) before the
//!   neutral parser runs.
//! - **Method case** is uppercased before dispatch (upstream's WHATWG
//!   `Request` normalizes to uppercase; hyper passes the request line
//!   through verbatim).
//! - **`disableRefresh` query coercion** follows upstream's
//!   `z.coerce.boolean()`: any non-empty value of any `disableRefresh`
//!   occurrence is `true` (including the literal `"false"` and `"0"`).
//!
//! # Guards (Phase 7)
//!
//! The router-level guards live in the neutral layer
//! (`AuthEndpoints::with_guards` + `authly_api::origin` /
//! `authly_api::rate_limit`); this adapter only feeds them the raw
//! `Origin`, `Referer`, and `x-forwarded-for` header values (duplicate
//! lines joined with `", "`, Node `Headers.get()` parity). See
//! `docs/SECURITY.md` for the guard contracts.
//!
//! # Still deferred (documented, not silently changed)
//!
//! - **`allowedMediaTypes` / 415 handling** (no implemented endpoint
//!   consumes a typed body).
//! - **Upstream's non-standard `statusText`** (the status enum name as
//!   the HTTP/1.1 reason phrase) is an HTTP/1.1-only artifact that
//!   hyper does not let adapters set; registered as a divergence.
//!
//! # Dependency rationale
//!
//! `axum = "0.8"` resolves 0.8.9 (`rust-version = 1.80`, within
//! Authly's MSRV 1.85); the MSRV-aware resolver caps `matchit` at 0.8.4
//! automatically. Only the adapter crate depends on axum — the
//! framework-neutral crates compile without it. Tests use
//! `tower::ServiceExt::oneshot` (explicit `tower` dev-dependency,
//! `util` feature).

use std::sync::Arc;

use axum::{
    Router,
    body::{Body, to_bytes},
    extract::Request,
    http::{
        HeaderName, HeaderValue, StatusCode as AxumStatusCode,
        header::{COOKIE, ORIGIN, REFERER, SET_COOKIE},
    },
    response::{IntoResponse, Response},
};

use authly_api::cookie::try_decode_component;
use authly_api::endpoints::{AuthEndpoints, EndpointRequest, EndpointResponse};
use authly_core::{Clock, SessionRepository, UserRepository};

/// The upstream default base path (`create-context.ts:201`).
pub const DEFAULT_BASE_PATH: &str = "/api/auth";

/// Maximum request body bytes the adapter will read (1 MiB). The only
/// body-consuming session endpoint (`revoke-session`) needs a few
/// hundred bytes; a conservative cap keeps untrusted input bounded.
const MAX_BODY_BYTES: usize = 1024 * 1024;

/// Mounts Authly onto an axum router at `base_path` by installing a
/// fallback handler. Requests outside the base path, and requests with
/// no matching route, answer the bare upstream 404.
///
/// The returned router remains fully composable — callers can add
/// their own routes before or after mounting.
pub fn mount<U, R, C>(router: Router, endpoints: AuthEndpoints<U, R, C>, base_path: &str) -> Router
where
    U: UserRepository + 'static,
    R: SessionRepository + 'static,
    C: Clock + 'static,
{
    let state = Arc::new(EndpointsState {
        endpoints,
        base: normalize_base(base_path),
    });
    router.fallback(move |request: Request| {
        let state = Arc::clone(&state);
        async move { handle(&state, request).await }
    })
}

/// Shorthand for mounting onto an empty router at [`DEFAULT_BASE_PATH`].
pub fn router<U, R, C>(endpoints: AuthEndpoints<U, R, C>) -> Router
where
    U: UserRepository + 'static,
    R: SessionRepository + 'static,
    C: Clock + 'static,
{
    mount(Router::new(), endpoints, DEFAULT_BASE_PATH)
}

struct EndpointsState<U, R, C>
where
    U: UserRepository,
    R: SessionRepository,
    C: Clock,
{
    endpoints: AuthEndpoints<U, R, C>,
    base: Option<String>,
}

/// Upstream's base-path normalization: strip a trailing `/`; a base of
/// `/` (or empty) disables the prefix check entirely.
fn normalize_base(base_path: &str) -> Option<String> {
    let trimmed = base_path.trim_end_matches('/');
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

/// Converts the axum request, dispatches, and converts back.
async fn handle<U, R, C>(state: &EndpointsState<U, R, C>, request: Request) -> Response
where
    U: UserRepository,
    R: SessionRepository,
    C: Clock,
{
    // Extract everything the neutral request needs BEFORE the body
    // move; all fields are small owned values.
    let method = request.method().as_str().to_ascii_uppercase();
    let full_path = request.uri().path().to_owned();
    let query = request.uri().query().map(str::to_owned);
    let cookie_header = join_cookie_headers(request.headers().get_all(COOKIE).iter());
    // Node's Headers.get() JOINS duplicate header lines with ", ";
    // reproduce that for the guard inputs so chain semantics match
    // upstream exactly.
    let origin_header = join_duplicate_headers(request.headers().get_all(ORIGIN));
    let referer_header = join_duplicate_headers(request.headers().get_all(REFERER));
    // The neutral layer owns the IP trust policy; the adapter supplies
    // the raw header value of the DEFAULT IP header only (upstream's
    // default `ipAddressHeaders` is ["x-forwarded-for"]). Deployments
    // needing a different header list should extract it themselves and
    // configure IpConfig accordingly.
    let forwarded_for_header = join_duplicate_headers(request.headers().get_all("x-forwarded-for"));
    let body = match to_bytes(request.into_body(), MAX_BODY_BYTES).await {
        Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
        // A failed or over-limit body read is treated as empty; the
        // consuming endpoint then answers its normal validation error
        // (400 [body.token] Required) rather than leaking internals.
        Err(_) => String::new(),
    };
    let body = if body.is_empty() { None } else { Some(body) };

    // Upstream strips the base path with starts_with(base + "/") and
    // slices; a violation is the bare router 404.
    let relative_path: &str = match &state.base {
        None => &full_path,
        Some(base) => {
            let prefix = format!("{base}/");
            if !full_path.starts_with(&prefix) {
                return bare_404();
            }
            &full_path[base.len()..]
        }
    };

    let endpoint_request = EndpointRequest {
        method: &method,
        path: relative_path,
        cookie_header: cookie_header.as_deref(),
        body: body.as_deref(),
        query_disable_refresh: parse_disable_refresh(query.as_deref()),
        origin_header: origin_header.as_deref(),
        referer_header: referer_header.as_deref(),
        forwarded_for_header: forwarded_for_header.as_deref(),
    };

    match state.endpoints.dispatch(&endpoint_request).await {
        Some(response) => convert_response(response),
        None => bare_404(),
    }
}

/// Joins all values of a (possibly repeated) header with `", "` after
/// UTF-8 validation — Node `Headers.get()` parity for duplicates.
fn join_duplicate_headers(values: axum::http::header::GetAll<HeaderValue>) -> Option<String> {
    let mut joined: Option<String> = None;
    for value in values {
        let Ok(value) = value.to_str() else {
            continue;
        };
        joined = Some(match joined {
            Some(existing) => format!("{existing}, {value}"),
            None => value.to_owned(),
        });
    }
    joined
}

/// Joins all `Cookie` header values with `"; "` (Node parser parity).
/// Non-UTF-8 cookie headers are skipped; the remaining values still
/// parse.
fn join_cookie_headers<'a>(values: impl Iterator<Item = &'a HeaderValue>) -> Option<String> {
    let mut joined: Option<String> = None;
    for value in values {
        let Ok(value) = value.to_str() else {
            continue;
        };
        joined = Some(match joined {
            Some(existing) => format!("{existing}; {value}"),
            None => value.to_owned(),
        });
    }
    joined
}

/// Upstream `z.coerce.boolean()` semantics for the `disableRefresh`
/// query flag: ANY non-empty value of ANY occurrence is `true`
/// (including `"false"` and `"0"`); a bare key or empty value is
/// `false`.
fn parse_disable_refresh(query: Option<&str>) -> bool {
    let Some(query) = query else {
        return false;
    };
    query.split('&').any(|pair| {
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        // Upstream's URLSearchParams percent-decodes keys, so a key of
        // `disable%52efresh` is still `disableRefresh`; decode before
        // comparing. Any non-empty value (raw) is truthy under
        // z.coerce.boolean().
        crate::decoded_key(name) == "disableRefresh" && !value.is_empty()
    })
}

/// Converts a neutral response into an axum response.
fn convert_response(response: EndpointResponse) -> Response {
    let status = match AxumStatusCode::from_u16(response.status.as_u16()) {
        Ok(status) => status,
        // Unreachable with the ported status table; fail closed to a
        // bare 500 rather than leak anything.
        Err(_) => return empty_response(AxumStatusCode::INTERNAL_SERVER_ERROR),
    };

    // Validate and convert all headers up front; a single invalid
    // header (impossible with Authly's ASCII contract, but never trust
    // it) fails closed to a bare 500.
    let mut headers: Vec<(HeaderName, HeaderValue)> = Vec::with_capacity(response.headers.len());
    for (name, value) in &response.headers {
        let (Ok(name), Ok(value)) = (
            HeaderName::from_bytes(name.as_bytes()),
            HeaderValue::from_str(value),
        ) else {
            return empty_response(AxumStatusCode::INTERNAL_SERVER_ERROR);
        };
        headers.push((name, value));
    }

    let body = match response.body {
        Some(body) => Body::from(body),
        None => Body::empty(),
    };
    let mut out = (status, body).into_response();
    {
        let out_headers = out.headers_mut();
        for (name, value) in headers {
            if name == SET_COOKIE {
                // Multiple cookies must coexist; insert would replace.
                out_headers.append(name, value);
            } else {
                out_headers.insert(name, value);
            }
        }
    }
    out
}

/// Percent-decodes a query key with the cookie module's fail-open
/// semantics (upstream `URLSearchParams` behavior).
fn decoded_key(name: &str) -> String {
    if name.contains('%') {
        try_decode_component(name)
    } else {
        name.to_owned()
    }
}

/// Upstream's bare router 404: empty body, no content-type.
fn bare_404() -> Response {
    empty_response(AxumStatusCode::NOT_FOUND)
}

fn empty_response(status: AxumStatusCode) -> Response {
    (status, Body::empty()).into_response()
}
