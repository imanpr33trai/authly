//! Origin checking: the ported `matchesOriginPattern` algorithm and
//! `validateOrigin` flow from Better Auth's `originCheckMiddleware`
//! (pinned commit `52fab016`).
//!
//! # Upstream references
//!
//! - `packages/better-auth/src/api/middlewares/origin-check.ts` — the
//!   middleware flow (method exemptions, cookie gating, skip flags,
//!   error bodies).
//! - `packages/better-auth/src/auth/trusted-origins.ts:133-210` — the
//!   pattern-matching algorithm.
//! - `packages/better-auth/src/context/helpers.ts:122-174` — the
//!   trusted-origin list resolution.
//!
//! # Registered divergences
//!
//! - **IDNA**: upstream's `new URL` applies IDNA/punycode
//!   normalization; this port parses hosts as ASCII reg-names /
//!   IP literals and treats everything else as untrusted (fail-closed).
//! - **Leading-zero IPv4**: WHATWG normalizes `010.1.1.1` to
//!   `10.1.1.1`; `std::net::Ipv4Addr` rejects leading zeros, so such
//!   hosts fail closed (untrusted).
//! - **Relative-pattern option**: `allowRelativePaths` is not
//!   implemented; relative URLs never match (fail-closed).
//! - **Env configuration** (`BETTER_AUTH_TRUSTED_ORIGINS`) and dynamic
//!   (function) `trustedOrigins` are not implemented; the trusted list
//!   is explicit configuration.

use crate::error::{ApiError, StatusCode};

/// A pattern may contain `*` (any run of characters) and `?` (any
/// single character), matched case-sensitively and anchored, mirroring
/// upstream's vendored wildcard-match (no separator option: `*` also
/// matches dots).
#[must_use]
pub fn wildcard_match(pattern: &str, value: &str) -> bool {
    let mut regex = String::with_capacity(pattern.len() + 8);
    regex.push('^');
    for ch in pattern.chars() {
        match ch {
            '*' => regex.push_str(".*"),
            '?' => regex.push('.'),
            c => {
                let escaped = regex_escape(c);
                regex.push_str(&escaped);
            }
        }
    }
    regex.push('$');
    // Upstream anchors and matches case-sensitively. A literal-only
    // fast path avoids the regex dependency for plain patterns.
    if !pattern.contains('*') && !pattern.contains('?') {
        return pattern == value;
    }
    // Simple backtracking matcher for `*`/`?` (regex-free): sufficient
    // for the short host/origin strings involved and free of
    // catastrophic-repetition risk because `*` runs are merged.
    wildcard_match_impl(pattern.as_bytes(), value.as_bytes())
}

/// Escapes a character for the record of upstream's regex translation.
/// (Kept for documentation symmetry; the matcher above is regex-free.)
fn regex_escape(c: char) -> String {
    if c.is_ascii_alphanumeric() || "_-".contains(c) {
        c.to_string()
    } else {
        format!("\\{c}")
    }
}

fn wildcard_match_impl(pattern: &[u8], value: &[u8]) -> bool {
    let (mut p, mut v) = (0usize, 0usize);
    let (mut star_p, mut star_v) = (usize::MAX, 0usize);
    while v < value.len() {
        if p < pattern.len() && (pattern[p] == b'?' || pattern[p] == value[v]) {
            p += 1;
            v += 1;
        } else if p < pattern.len() && pattern[p] == b'*' {
            star_p = p;
            star_v = v;
            p += 1;
        } else if star_p != usize::MAX {
            p = star_p + 1;
            star_v += 1;
            v = star_v;
        } else {
            return false;
        }
    }
    while p < pattern.len() && pattern[p] == b'*' {
        p += 1;
    }
    p == pattern.len()
}

/// A parsed http/https origin: lowercase scheme and host, with the
/// default port for the scheme removed (WHATWG `URL.origin`
/// normalization).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpOrigin {
    /// Lowercase scheme without the colon (`http` / `https`).
    pub scheme: String,
    /// Lowercase host (reg-name or IP literal, IPv6 without brackets).
    pub host: String,
    /// Port when non-default.
    pub port: Option<u16>,
}

impl HttpOrigin {
    /// The normalized origin string (`https://x.com`), the URL-side
    /// representation upstream compares patterns against.
    #[must_use]
    pub fn as_origin_string(&self) -> String {
        match self.port {
            Some(port) => format!("{}://{}:{}", self.scheme, self.host, port),
            None => format!("{}://{}", self.scheme, self.host),
        }
    }

    /// The URL `host` (includes a non-default port; upstream uses this
    /// for host-only wildcard patterns).
    #[must_use]
    pub fn as_host_string(&self) -> String {
        match self.port {
            Some(port) => format!("{}:{}", self.host, port),
            None => self.host.clone(),
        }
    }
}

/// Parses an http/https URL into its WHATWG-normalized origin.
///
/// Returns `None` for any other scheme, malformed authorities,
/// non-ASCII hosts (IDNA divergence, fail-closed), out-of-range ports,
/// or empty input.
#[must_use]
pub fn parse_http_origin(url: &str) -> Option<HttpOrigin> {
    let (scheme, rest) = split_scheme(url)?;
    let scheme = scheme.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return None;
    }
    // http/https URLs require the "//" authority marker; without it
    // the URL has no host (fail closed rather than approximating the
    // WHATWG special-scheme repair).
    let authority_and_path = rest.strip_prefix("//")?;
    let authority_end = authority_and_path
        .find(['/', '?', '#'])
        .unwrap_or(authority_and_path.len());
    let authority = &authority_and_path[..authority_end];

    // WHATWG strips userinfo from the origin: take the part after the
    // last '@'.
    let hostport = match authority.rfind('@') {
        Some(at) => &authority[at + 1..],
        None => authority,
    };
    if hostport.is_empty() {
        return None;
    }

    let (host, port) = split_host_port(hostport)?;
    // Bracketed IPv6 literals were validated inside split_host_port;
    // reg-names go through the ASCII check (which rejects ':' since a
    // literal IPv6 host arrives here without its brackets).
    let is_ipv6_literal = hostport.starts_with('[');
    if host.is_empty() || (!is_ipv6_literal && !is_ascii_host(&host)) {
        return None;
    }
    let host = host.to_ascii_lowercase();
    let default_port = if scheme == "https" { 443 } else { 80 };
    let port = match port {
        None => None,
        Some(p) if p == default_port => None,
        Some(p) => Some(p),
    };
    Some(HttpOrigin { scheme, host, port })
}

/// Splits `scheme:` from the rest; `None` when there is no scheme.
fn split_scheme(url: &str) -> Option<(&str, &str)> {
    let colon = url.find(':')?;
    let scheme = &url[..colon];
    if scheme.is_empty()
        || !scheme
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '-' || c == '.')
    {
        return None;
    }
    Some((scheme, &url[colon + 1..]))
}

/// Splits host and port; an empty port (`host:`) is treated as absent
/// (WHATWG: empty port = default). Port digits must form a value in
/// 1..=65535.
fn split_host_port(hostport: &str) -> Option<(String, Option<u16>)> {
    if let Some(rest) = hostport.strip_prefix('[') {
        // IPv6 literal: validated (upstream `new URL` rejects malformed
        // IPv6; fail closed).
        let close = rest.find(']')?;
        let host = &rest[..close];
        if host.parse::<std::net::Ipv6Addr>().is_err() {
            return None;
        }
        let after = &rest[close + 1..];
        let port = if let Some(port_str) = after.strip_prefix(':') {
            Some(parse_port(port_str)?)
        } else if after.is_empty() {
            None
        } else {
            return None;
        };
        return Some((host.to_owned(), port));
    }
    match hostport.rfind(':') {
        Some(colon) => {
            let port_str = &hostport[colon + 1..];
            if port_str.is_empty() {
                // `host:` — WHATWG normalizes an empty port away.
                Some((hostport[..colon].to_owned(), None))
            } else {
                Some((hostport[..colon].to_owned(), Some(parse_port(port_str)?)))
            }
        }
        None => Some((hostport.to_owned(), None)),
    }
}

fn parse_port(port_str: &str) -> Option<u16> {
    if !port_str.bytes().all(|b| b.is_ascii_digit()) || port_str.len() > 5 {
        return None;
    }
    // Port 0 is invalid in WHATWG URLs; fail closed.
    port_str.parse::<u16>().ok().filter(|p| *p != 0)
}

/// ASCII reg-name / IP-literal check (IDNA divergence: non-ASCII hosts
/// fail closed).
fn is_ascii_host(host: &str) -> bool {
    // Reg-names cannot contain ':' (split_host_port consumed the port
    // separator; bracketed IPv6 literals are validated separately and
    // never reach this check with brackets).
    !host.is_empty()
        && !host.contains('[')
        && !host.contains(']')
        && !host.contains(':')
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'))
}

/// Upstream's IPv4 wildcard guard: a pattern host consisting only of
/// digits, dots, and wildcards WITH at least one digit admits only
/// valid IPv4 hosts (prevents `192.168.attacker.com` matching
/// `192.168.*.*`).
#[must_use]
pub fn is_allowed_ipv4_pattern_host(pattern_host: &str, host: &str) -> bool {
    let is_wildcard_ip = !pattern_host.is_empty()
        && pattern_host
            .bytes()
            .all(|b| b.is_ascii_digit() || b == b'.' || b == b'*' || b == b'?')
        && pattern_host.bytes().any(|b| b.is_ascii_digit());
    if !is_wildcard_ip {
        return true;
    }
    // zod ipv4 parity: strict dotted-quad, no leading zeros.
    host.parse::<std::net::Ipv4Addr>().is_ok()
}

/// The ported `matchesOriginPattern` for http/https and custom-scheme
/// URLs. `pattern` is a trusted-origin entry; `url` is the request's
/// Origin/Referer-derived candidate.
#[must_use]
pub fn matches_origin_pattern(pattern: &str, url: &str) -> bool {
    // Control characters in the URL fail closed (upstream's custom
    // parser rejects them; `new URL` also rejects most).
    if url
        .chars()
        .any(|c| (c as u32) < 0x20 || c == '\u{7f}' || ('\u{80}'..='\u{9f}').contains(&c))
    {
        return false;
    }

    // Upstream step 1: relative URLs only match with
    // allowRelativePaths (not implemented — fail closed).
    if url.starts_with('/') {
        return false;
    }

    let has_wildcard = pattern.contains('*') || pattern.contains('?');

    // Step 3: wildcard host-only pattern (no "://") matches URL.host.
    if has_wildcard && !pattern.contains("://") {
        let Some(parsed) = parse_http_origin(url) else {
            return false;
        };
        let host = parsed.as_host_string();
        return wildcard_match(pattern, &host) && is_allowed_ipv4_pattern_host(pattern, &host);
    }

    // Steps 2/4: http/https (or protocol-less) via normalized origins.
    match parse_http_origin(url) {
        Some(parsed) => {
            let origin = parsed.as_origin_string();
            if has_wildcard {
                wildcard_match(pattern, &origin) && is_allowed_ipv4_pattern_host(pattern, &origin)
            } else {
                pattern == origin
            }
        }
        None => {
            // Step 5: custom schemes via the string parser.
            let Some(candidate) = parse_custom_scheme_origin(url, false) else {
                return false;
            };
            let Some(expected) = parse_custom_scheme_origin(pattern, has_wildcard) else {
                return false;
            };
            custom_scheme_matches(&expected, &candidate)
        }
    }
}

/// A parsed custom-scheme origin (`myapp://host/path`), from
/// upstream's `parseCustomSchemeOrigin` string parser.
#[derive(Debug, Clone, PartialEq, Eq)]
struct CustomSchemeOrigin {
    scheme: String,
    /// `None` when the URL has no `//` authority at all.
    authority: Option<String>,
    path: String,
}

/// Parses a custom-scheme origin; control chars fail closed. The path
/// is percent-decoded and `.`/`..`-normalized so traversal cannot
/// bypass path-pinned patterns.
fn parse_custom_scheme_origin(value: &str, _wildcard_pattern: bool) -> Option<CustomSchemeOrigin> {
    if value
        .chars()
        .any(|c| (c as u32) < 0x20 || c == '\u{7f}' || ('\u{80}'..='\u{9f}').contains(&c))
    {
        return None;
    }
    let colon = value.find(':')?;
    let scheme = value[..colon].to_ascii_lowercase();
    if scheme.is_empty() {
        return None;
    }
    let rest = &value[colon + 1..];
    if let Some(authority_and_path) = rest.strip_prefix("//") {
        let slash = authority_and_path.find('/');
        let (authority_raw, path_raw) = match slash {
            Some(i) => (&authority_and_path[..i], &authority_and_path[i + 1..]),
            None => (authority_and_path, ""),
        };
        // In wildcard mode '?' is a wildcard, not a query delimiter —
        // keep it in the authority/path as-is (already handled since we
        // never split on '?').
        Some(CustomSchemeOrigin {
            scheme,
            authority: Some(authority_raw.to_ascii_lowercase()),
            path: normalize_dot_segments(&crate::cookie::try_decode_component(path_raw)),
        })
    } else {
        // Host-less scheme (myapp:/path or myapp:).
        Some(CustomSchemeOrigin {
            scheme,
            authority: None,
            path: normalize_dot_segments(&crate::cookie::try_decode_component(rest)),
        })
    }
}

fn normalize_dot_segments(path: &str) -> String {
    if path.is_empty() {
        return String::new();
    }
    let mut segments: Vec<&str> = Vec::new();
    for segment in path.split('/') {
        match segment {
            "." | "%2e" | "%2E" => {}
            ".." | "%2e." | ".%2e" => {
                segments.pop();
            }
            s => segments.push(s),
        }
    }
    segments.join("/")
}

fn custom_scheme_matches(pattern: &CustomSchemeOrigin, url: &CustomSchemeOrigin) -> bool {
    if pattern.scheme != url.scheme {
        return false;
    }
    let pattern_has_wildcard = pattern
        .authority
        .as_deref()
        .is_some_and(|a| a.contains('*') || a.contains('?'));
    match (&pattern.authority, &url.authority) {
        // Host-less pattern trusts every authority of the scheme.
        (None, _) => {}
        (Some(pattern_authority), Some(url_authority)) => {
            if pattern_has_wildcard {
                if url_authority.contains('@') {
                    // Upstream rejects credentials in the authority in
                    // wildcard mode.
                    return false;
                }
                if !wildcard_match(pattern_authority, url_authority)
                    || !is_allowed_ipv4_pattern_host(pattern_authority, url_authority)
                {
                    return false;
                }
            } else if pattern_authority.is_empty() {
                // Empty pattern authority (`myapp://`) trusts every
                // host — the OS-registered scheme is the boundary.
            } else if pattern_authority != url_authority {
                return false;
            }
        }
        (Some(_), None) => return false,
    }
    // Path rules: empty pattern path trusts all paths; otherwise exact
    // or slash-boundary child.
    if pattern.path.is_empty() {
        true
    } else {
        url.path == pattern.path
            || url
                .path
                .strip_prefix(&format!("{}/", pattern.path))
                .is_some()
    }
}

/// Whether origin validation is enabled for a request configuration
/// (upstream `advanced.disableCSRFCheck` / deprecated
/// `disableOriginCheck`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OriginConfig {
    /// The deployment origin when resolvable (upstream: the baseURL
    /// origin, which is ALWAYS trusted).
    pub base_url_origin: Option<String>,
    /// Explicitly trusted origin patterns (upstream
    /// `options.trustedOrigins`, plus plugin/env contributions in
    /// upstream).
    pub trusted_origins: Vec<String>,
    /// Upstream `advanced.disableCSRFCheck`: disables ALL origin
    /// validation.
    pub disable_csrf_check: bool,
    /// Upstream `advanced.disableOriginCheck` (deprecated alias).
    pub disable_origin_check: bool,
}

impl OriginConfig {
    /// The effective trusted list: base origin first, then the
    /// configured patterns (deduplicated, order preserved).
    #[must_use]
    pub fn effective_origins(&self) -> Vec<String> {
        let mut out = Vec::with_capacity(self.trusted_origins.len() + 1);
        if let Some(base) = &self.base_url_origin {
            if !out.contains(base) {
                out.push(base.clone());
            }
        }
        for origin in &self.trusted_origins {
            if !out.contains(origin) {
                out.push(origin.clone());
            }
        }
        out
    }
}

/// The outcome of origin validation for a state-changing request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OriginVerdict {
    /// The origin (or Referer fallback) is a trusted origin.
    Trusted,
    /// No origin could be determined (or it was the literal `null`)
    /// while the request carries cookies: 403
    /// `MISSING_OR_NULL_ORIGIN`.
    MissingOrNull,
    /// An origin was determined but is not trusted: 403
    /// `INVALID_ORIGIN`.
    Untrusted,
}

impl OriginVerdict {
    /// The upstream wire response for a failed verdict (`None` when
    /// trusted).
    #[must_use]
    pub fn error_response(&self) -> Option<ApiError> {
        match self {
            OriginVerdict::Trusted => None,
            OriginVerdict::MissingOrNull => Some(ApiError {
                code: Some("MISSING_OR_NULL_ORIGIN".to_owned()),
                message: "Missing or null Origin".to_owned(),
                status: StatusCode::Forbidden,
                wire_body: true,
            }),
            OriginVerdict::Untrusted => Some(ApiError {
                code: Some("INVALID_ORIGIN".to_owned()),
                message: "Invalid origin".to_owned(),
                status: StatusCode::Forbidden,
                wire_body: true,
            }),
        }
    }
}

/// The ported `validateOrigin`: given the request's raw header values,
/// decide whether a cookie-carrying state-changing request may proceed.
///
/// `origin_header` / `referer_header` are the raw header values (the
/// caller falls back Referer-only when Origin is absent, mirroring
/// upstream `origin || referer || ""`). `has_cookies` mirrors
/// upstream's `headers.has("cookie")` — ANY cookie header presence
/// triggers validation.
#[must_use]
pub fn validate_origin(
    config: &OriginConfig,
    origin_header: Option<&str>,
    referer_header: Option<&str>,
    has_cookies: bool,
) -> OriginVerdict {
    // Upstream skip precedence: disableCSRFCheck disables everything;
    // the deprecated disableOriginCheck is equivalent for the origin
    // portion.
    if config.disable_csrf_check || config.disable_origin_check {
        return OriginVerdict::Trusted;
    }
    // Cookie gating: cookieless requests are not origin-validated.
    if !has_cookies {
        return OriginVerdict::Trusted;
    }

    let candidate = origin_header
        .filter(|v| !v.is_empty())
        .or_else(|| referer_header.filter(|v| !v.is_empty()));

    // Missing, empty, or the literal "null" (custom-scheme / opaque
    // origins) with no inferable origin → MISSING_OR_NULL_ORIGIN.
    let Some(candidate) = candidate else {
        return OriginVerdict::MissingOrNull;
    };
    if candidate.trim().eq_ignore_ascii_case("null") {
        return OriginVerdict::MissingOrNull;
    }

    let trusted = config.effective_origins();
    if trusted
        .iter()
        .any(|pattern| matches_origin_pattern(pattern, candidate))
    {
        OriginVerdict::Trusted
    } else {
        OriginVerdict::Untrusted
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn wildcard_matcher_matches_upstream_semantics() {
        // Vendored wildcard-match: '*' spans ANY chars including dots,
        // '?' is a single char, matching is anchored and case-sensitive.
        assert!(wildcard_match("*.example.com", "sub.example.com"));
        assert!(wildcard_match("*.example.com", "sub.deep.example.com"));
        assert!(!wildcard_match("*.example.com", "example.com"));
        assert!(!wildcard_match("*.example.com", "example.com.evil.com"));
        assert!(wildcard_match("*", "anything"));
        assert!(wildcard_match("https://*", "https://anything"));
        assert!(!wildcard_match("https://*", "http://anything"));
        assert!(wildcard_match(
            "*://*.example.com",
            "http://a.b.example.com"
        ));
        assert!(!wildcard_match(
            "https://*.example.com",
            "http://sub.example.com"
        ));
        assert!(
            !wildcard_match("*.EXAMPLE.com", "sub.example.com"),
            "case-sensitive"
        );
        assert!(wildcard_match("192.168.*.*", "192.168.1.1"));
        assert!(!wildcard_match("sub?.example.com", "sub.example.com"));
        assert!(wildcard_match("sub?.example.com", "subs.example.com"));
        // Regex metacharacters are escaped, not interpreted.
        assert!(!wildcard_match("a.c", "abc"));
        assert!(wildcard_match("a.c", "a.c"));
    }

    #[test]
    fn parse_http_origin_normalizes_like_the_whatwg() {
        let o = parse_http_origin("https://x.com:443/path?q").unwrap();
        assert_eq!(
            o.as_origin_string(),
            "https://x.com",
            "default port stripped"
        );
        let o = parse_http_origin("http://x.com:80").unwrap();
        assert_eq!(o.as_origin_string(), "http://x.com");
        let o = parse_http_origin("https://x.com:8443").unwrap();
        assert_eq!(
            o.as_origin_string(),
            "https://x.com:8443",
            "non-default kept"
        );
        assert_eq!(
            o.as_host_string(),
            "x.com:8443",
            "host keeps non-default port"
        );
        let o = parse_http_origin("HTTPS://X.COM/Path").unwrap();
        assert_eq!(
            o.as_origin_string(),
            "https://x.com",
            "scheme+host lowercased"
        );
        let o = parse_http_origin("https://user@x.com:443/p").unwrap();
        assert_eq!(o.as_origin_string(), "https://x.com", "userinfo stripped");
        let o = parse_http_origin("http://x.com:/p").unwrap();
        assert_eq!(o.as_origin_string(), "http://x.com", "empty port stripped");
        assert!(
            parse_http_origin("https://x.com:0").is_none(),
            "port 0 invalid"
        );
        assert!(parse_http_origin("https://x.com:99999").is_none());
        assert!(parse_http_origin("https://x.com:abc").is_none());
        assert!(
            parse_http_origin("ftp://x.com").is_none(),
            "non-http scheme"
        );
        assert!(
            parse_http_origin("https://éx.com").is_none(),
            "IDNA divergence"
        );
        assert!(parse_http_origin("/relative").is_none());
        let o = parse_http_origin("https://[::1]:8443/p").unwrap();
        assert_eq!(o.as_host_string(), "::1:8443");
    }

    #[test]
    fn origin_pattern_exact_match_uses_normalized_origins() {
        // The URL side is WHATWG-normalized; the pattern side is raw.
        assert!(matches_origin_pattern(
            "https://x.com",
            "https://x.com:443/p"
        ));
        assert!(!matches_origin_pattern(
            "https://x.com:443",
            "https://x.com"
        ));
        assert!(!matches_origin_pattern(
            "https://x.com",
            "https://x.com:8443"
        ));
        assert!(!matches_origin_pattern(
            "https://x.com",
            "https://sub.x.com"
        ));
        assert!(!matches_origin_pattern(
            "https://x.com",
            "https://x.com.evil.com"
        ));
        assert!(!matches_origin_pattern(
            "https://trusted.com",
            "https://trusted.com.malicious.com"
        ));
        assert!(
            !matches_origin_pattern("example.com", "https://example.com"),
            "bare domain never matches"
        );
        // Upstream quirk: the URL side is always lowercased by
        // `new URL`, but the PATTERN side is compared raw — so an
        // uppercase-host pattern is a dead pattern that never matches.
        assert!(!matches_origin_pattern("https://X.COM", "https://X.COM"));
    }

    #[test]
    fn origin_pattern_wildcards() {
        assert!(
            !matches_origin_pattern("*.example.com", "https://sub.example.com:8443"),
            "host wildcards do not match non-default ports"
        );
        assert!(matches_origin_pattern(
            "*.my-site.com",
            "https://sub-domain.my-site.com/anything"
        ));
        assert!(!matches_origin_pattern(
            "*.my-site.com",
            "https://my-site.com"
        ));
        assert!(
            matches_origin_pattern("*", "https://evil.com"),
            "bare '*' trusts any http(s) host"
        );
        assert!(matches_origin_pattern(
            "*://*.example.com",
            "http://a.b.example.com"
        ));
        assert!(!matches_origin_pattern(
            "https://*.example.com",
            "http://sub.example.com"
        ));
        assert!(
            !matches_origin_pattern("*", "myapp://host"),
            "bare '*' does not match custom schemes"
        );
    }

    #[test]
    fn ipv4_wildcard_guard() {
        assert!(matches_origin_pattern("192.168.*.*", "https://192.168.1.1"));
        assert!(
            !matches_origin_pattern("192.168.*.*", "https://192.168.attacker.com"),
            "digit-wildcard patterns admit only IPv4"
        );
        assert!(!matches_origin_pattern("*.168.*.*", "https://a.168.1.1"));
    }

    #[test]
    fn custom_scheme_patterns() {
        assert!(matches_origin_pattern("myapp://", "myapp://anything/path"));
        assert!(matches_origin_pattern("myapp://", "MYAPP://host"));
        assert!(!matches_origin_pattern("myapp://", "otherapp://host"));
        assert!(matches_origin_pattern("myapp://host", "myapp://host"));
        assert!(!matches_origin_pattern("myapp://host", "myapp://other"));
        assert!(matches_origin_pattern("exp://10.0.0.*", "exp://10.0.0.7"));
        assert!(!matches_origin_pattern(
            "exp://10.0.0.*",
            "exp://10.0.0.attacker.com"
        ));
        assert!(matches_origin_pattern(
            "myapp://host/app",
            "myapp://host/app"
        ));
        assert!(matches_origin_pattern(
            "myapp://host/app",
            "myapp://host/app/deep"
        ));
        assert!(!matches_origin_pattern(
            "myapp://host/app",
            "myapp://host/application"
        ));
        assert!(
            !matches_origin_pattern("myapp://host/app", "myapp://host/%2e%2e/secret"),
            "traversal normalized away, path mismatch"
        );
    }

    #[test]
    fn validate_origin_flow() {
        let mut config = OriginConfig {
            base_url_origin: Some("https://app.example.com".to_owned()),
            ..OriginConfig::default()
        };

        // No cookies: never validated.
        assert_eq!(
            validate_origin(&config, Some("https://evil.com"), None, false),
            OriginVerdict::Trusted
        );
        // Missing origin with cookies.
        assert_eq!(
            validate_origin(&config, None, None, true),
            OriginVerdict::MissingOrNull
        );
        // Literal null origin.
        assert_eq!(
            validate_origin(&config, Some("null"), None, true),
            OriginVerdict::MissingOrNull
        );
        // Referer fallback.
        assert_eq!(
            validate_origin(&config, None, Some("https://app.example.com/page"), true),
            OriginVerdict::Trusted
        );
        // Untrusted.
        assert_eq!(
            validate_origin(&config, Some("https://evil.com"), None, true),
            OriginVerdict::Untrusted
        );
        // Trusted via base origin (default port normalization on the
        // URL side).
        assert_eq!(
            validate_origin(&config, Some("https://app.example.com:443/x"), None, true),
            OriginVerdict::Trusted
        );
        // Disable flags.
        config.disable_csrf_check = true;
        assert_eq!(
            validate_origin(&config, Some("https://evil.com"), None, true),
            OriginVerdict::Trusted
        );
        config.disable_csrf_check = false;
        config.disable_origin_check = true;
        assert_eq!(
            validate_origin(&config, Some("https://evil.com"), None, true),
            OriginVerdict::Trusted
        );
    }

    #[test]
    fn error_responses_match_upstream_bodies() {
        let missing = OriginVerdict::MissingOrNull.error_response().unwrap();
        assert_eq!(missing.status.as_u16(), 403);
        assert_eq!(
            missing.wire_body_json(),
            r#"{"message":"Missing or null Origin","code":"MISSING_OR_NULL_ORIGIN"}"#
        );
        let untrusted = OriginVerdict::Untrusted.error_response().unwrap();
        assert_eq!(
            untrusted.wire_body_json(),
            r#"{"message":"Invalid origin","code":"INVALID_ORIGIN"}"#
        );
    }
}
