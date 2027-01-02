//! Rate limiting: the ported Better Auth rate limiter (pinned commit
//! `52fab016`) with an injectable atomic storage contract.
//!
//! # Upstream references
//!
//! - `packages/better-auth/src/api/rate-limiter/index.ts` — config
//!   resolution, key building, `decideConsume` semantics, the memory
//!   backend, and the 429 contract.
//! - `packages/core/src/utils/ip.ts` — client-IP extraction and
//!   normalization (`getIP`, trusted-proxy chain walking, IPv6 subnet
//!   masking).
//! - `packages/core/src/utils/url.ts:17-49` — `normalizePathname` for
//!   the key's path component.
//!
//! # Semantics (verified in source)
//!
//! - Key: `` `{ip}|{path}` `` — the path is `normalizePathname` output
//!   (all trailing slashes stripped, base path removed on an exact or
//!   slash-boundary match; query never included).
//! - Window: sliding-from-last-allowed-request. `now - lastRequest >=
//!   windowMs` resets to `{count: 1, lastRequest: now}`; below the
//!   limit increments `{count + 1, lastRequest: now}`; at/over the
//!   limit blocks WITHOUT mutating state, with
//!   `retryAfter = ceil((lastRequest + windowMs - now) / 1000)`.
//! - Special rules (hardcoded upstream, first match wins): paths
//!   starting `/sign-in`, `/sign-up`, `/change-password`,
//!   `/change-email` → 10s / 3; exact `/request-password-reset`,
//!   `/send-verification-email`, prefix `/forget-password`, exact
//!   `/email-otp/send-verification-otp`, exact
//!   `/email-otp/request-password-reset` → 60s / 3. (Upstream uses a
//!   bare `startsWith` — `/sign-in-evil` is ALSO limited; ported as-is
//!   since over-limiting is harmless.)
//! - 429 contract: status 429, `content-type: application/json`,
//!   `X-Retry-After: <seconds>` (upstream's NON-standard header name),
//!   body `{"message":"Too many requests. Please try again later."}`
//!   (no `code` field). A storage `retry_after` of `None` on a block
//!   falls back to the full window.
//! - Fail-closed: storage errors propagate (the caller answers 500);
//!   a missing client IP uses the shared `no-trusted-ip|{path}` bucket
//!   (upstream replaced an earlier fail-open bypass).
//!
//! # Concurrency and multi-instance implications
//!
//! The memory backend serializes on a mutex; it is per-`AuthEndpoints`
//! instance (upstream's is process-global — a deliberate divergence
//! for testability and isolation). Multi-instance deployments MUST
//! supply a shared [`RateLimitStorage`] implementation (e.g. Redis
//! `INCR`-style with fixed-TTL semantics — note upstream's
//! secondary-storage contract counts rejected requests too, so the
//! counter may exceed `max` under that backend).

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::pin::Pin;
use std::sync::Mutex;

use authly_core::AuthlyError;

use crate::error::StatusCode;

/// One resolved rule: window in seconds, max requests per window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateLimitRule {
    /// Window length in seconds.
    pub window_secs: u64,
    /// Maximum allowed requests per window.
    pub max: u32,
}

/// The result of an atomic [`RateLimitStorage::consume`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Consume {
    /// Whether the request is allowed (and consumed a slot).
    pub allowed: bool,
    /// Seconds until the window frees up, when blocked. `None` means
    /// the backend cannot compute it (the limiter falls back to the
    /// full window).
    pub retry_after: Option<u64>,
}

/// The injectable, atomic storage contract (upstream
/// `customStorage.consume`): a single method that increments-or-blocks.
///
/// Implementations must be internally synchronized; the limiter makes
/// exactly one `consume` call per request.
pub trait RateLimitStorage: Send + Sync {
    /// Atomically consumes one slot for `key` under `rule`.
    ///
    /// The future is boxed so the trait stays object-safe: the guard
    /// holds the backend as `Arc<dyn RateLimitStorage>`. One small
    /// allocation per request.
    ///
    /// # Errors
    ///
    /// Implementations return an error on backend failure; the limiter
    /// is FAIL-CLOSED (the error propagates and the caller answers 500).
    fn consume(
        &self,
        key: &str,
        rule: RateLimitRule,
    ) -> Pin<Box<dyn Future<Output = Result<Consume, AuthlyError>> + Send + '_>>;
}

/// Upstream config resolution (`create-context.ts:361-369`): `window`
/// and `max` use JS `||` semantics (0 falls back to the default).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RateLimitConfig {
    /// Master switch (upstream default: enabled in production only;
    /// Authly makes it explicit configuration).
    pub enabled: bool,
    /// Default window in seconds (upstream default 10; 0 falls back).
    pub window_secs: u64,
    /// Default max per window (upstream default 100; 0 falls back).
    pub max: u32,
    /// Custom rules: `(pattern, Option<Rule>)` — `None` disables rate
    /// limiting for matching paths (upstream `customRules[path] ===
    /// false`). Patterns containing `*`/`?` match with the wildcard
    /// semantics of [`crate::origin::wildcard_match`]; plain patterns
    /// match the normalized path exactly. First matching entry wins,
    /// in list order.
    pub custom_rules: Vec<(String, Option<RateLimitRule>)>,
    /// Upstream `advanced.ipAddress.disableIpTracking`: skip rate
    /// limiting entirely when no IP is available.
    pub disable_ip_tracking: bool,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            window_secs: 10,
            max: 100,
            custom_rules: Vec::new(),
            disable_ip_tracking: false,
        }
    }
}

impl RateLimitConfig {
    /// Resolves the effective default rule with upstream `||`
    /// semantics.
    #[must_use]
    pub fn effective_default(&self) -> RateLimitRule {
        RateLimitRule {
            window_secs: if self.window_secs == 0 {
                10
            } else {
                self.window_secs
            },
            max: if self.max == 0 { 100 } else { self.max },
        }
    }
}

/// Upstream's hardcoded special rules (`index.ts:440-469`), first
/// match wins.
#[must_use]
pub fn special_rule_for(path: &str) -> Option<RateLimitRule> {
    // Rule 1: bare startsWith (upstream parity — over-limiting is
    // harmless).
    const RULE1_PREFIXES: [&str; 4] = ["/sign-in", "/sign-up", "/change-password", "/change-email"];
    if RULE1_PREFIXES.iter().any(|p| path.starts_with(p)) {
        return Some(RateLimitRule {
            window_secs: 10,
            max: 3,
        });
    }
    // Rule 2.
    const RULE2_EXACT: [&str; 4] = [
        "/request-password-reset",
        "/send-verification-email",
        "/email-otp/send-verification-otp",
        "/email-otp/request-password-reset",
    ];
    if RULE2_EXACT.contains(&path) || path.starts_with("/forget-password") {
        return Some(RateLimitRule {
            window_secs: 60,
            max: 3,
        });
    }
    None
}

/// Resolves the rule for a normalized path. Upstream order: default
/// special rules first, then plugin rules (n/a), then `customRules` —
/// a matching custom rule OVERRIDES (or disables, `None`) even a
/// special-rule path; otherwise the special rule, else the default.
#[must_use]
pub fn resolve_rule(config: &RateLimitConfig, path: &str) -> Option<RateLimitRule> {
    for (pattern, rule) in &config.custom_rules {
        if crate::origin::wildcard_match(pattern, path) {
            return *rule;
        }
    }
    special_rule_for(path).or_else(|| Some(config.effective_default()))
}

/// Builds the upstream key: `` `{ip}|{path}` `` (the `|` separator
/// prevents `192.0.2` + `.1/sign-in` collision attacks).
#[must_use]
pub fn create_rate_limit_key(ip: &str, path: &str) -> String {
    format!("{ip}|{path}")
}

/// Upstream `normalizePathname` (url.ts:17-49): strip ALL trailing
/// slashes (empty result falls back to "/"), then strip the base path
/// on an exact or slash-boundary match.
#[must_use]
pub fn normalize_pathname(full_path: &str, base_path: Option<&str>) -> String {
    let mut path = full_path.to_owned();
    while path.ends_with('/') {
        path.pop();
    }
    if path.is_empty() {
        path.push('/');
    }
    if let Some(base) = base_path {
        let base = base.trim_end_matches('/');
        if !base.is_empty() {
            if path == base {
                path = "/".to_owned();
            } else if let Some(rest) = path.strip_prefix(&format!("{base}/")) {
                path = format!("/{rest}");
            }
        }
    }
    path
}

/// The upstream 429 wire contract.
#[must_use]
pub fn rate_limit_response(retry_after_secs: u64) -> crate::endpoints::EndpointResponse {
    crate::endpoints::EndpointResponse {
        status: StatusCode::TooManyRequests,
        body: Some(r#"{"message":"Too many requests. Please try again later."}"#.to_owned()),
        headers: vec![
            ("content-type".to_owned(), "application/json".to_owned()),
            ("x-retry-after".to_owned(), retry_after_secs.to_string()),
        ],
    }
}

/// Upstream `getRetryAfter`: ceil of the remaining seconds measured
/// from the last ALLOWED request.
#[must_use]
pub fn get_retry_after(last_request: u64, now: u64, window_secs: u64) -> u64 {
    let window_ms = window_secs * 1000;
    let remaining_ms = (last_request + window_ms).saturating_sub(now);
    remaining_ms.div_ceil(1000)
}

/// In-memory storage: the port of upstream's memory backend
/// (`decideConsume` + prune + the 100 000-entry cap). State is
/// per-instance and mutex-serialized.
///
/// `Debug` is redacted: the entries hold `ip|path` keys (client
/// IPs + visited paths) which must never reach logs.
#[derive(Default)]
pub struct MemoryRateLimitStorage {
    entries: Mutex<MemoryEntries>,
    /// Upstream `MEMORY_STORE_MAX_ENTRIES` (oldest-inserted evicted).
    max_entries: usize,
}

/// The store map plus an insertion-order index (upstream's JS `Map`
/// iterates in insertion order; `HashMap` does not, so evictions need
/// an explicit order).
#[derive(Debug, Default)]
struct MemoryEntries {
    map: HashMap<String, TrackedEntry>,
    order: VecDeque<String>,
}

/// Per-entry state: upstream stores expiresAt per entry (= last write
/// + that entry's window); each entry carries its own window here.
#[derive(Debug, Clone, Copy)]
struct TrackedEntry {
    count: u32,
    last_request_ms: u64,
    window_ms: u64,
}

impl MemoryRateLimitStorage {
    /// Creates an empty store with upstream's 100 000-entry cap.
    #[must_use]
    pub fn new() -> Self {
        Self {
            entries: Mutex::new(MemoryEntries::default()),
            max_entries: 100_000,
        }
    }

    /// Creates a store with a custom entry cap (tests).
    #[must_use]
    pub fn with_max_entries(max_entries: usize) -> Self {
        Self {
            entries: Mutex::new(MemoryEntries::default()),
            max_entries,
        }
    }
}

impl MemoryRateLimitStorage {
    /// Deterministic variant of [`RateLimitStorage::consume`] taking
    /// the current unix millis (tests inject time here).
    pub fn consume_at(
        &self,
        key: &str,
        rule: RateLimitRule,
        now_ms: u64,
    ) -> Result<Consume, AuthlyError> {
        let window_ms = rule.window_secs * 1000;
        let mut entries = self
            .entries
            .lock()
            .map_err(|_| AuthlyError::Store("rate limit store poisoned".to_owned()))?;
        // Prune with per-entry windows (upstream pruneMemoryStore).
        let expired: Vec<String> = entries
            .map
            .iter()
            .filter(|(_, e)| now_ms >= e.last_request_ms + e.window_ms)
            .map(|(k, _)| k.clone())
            .collect();
        for k in expired {
            entries.map.remove(&k);
        }
        // Evict oldest-inserted beyond the cap.
        while entries.map.len() >= self.max_entries.max(1) && !entries.map.contains_key(key) {
            match entries.order.pop_front() {
                Some(oldest) => {
                    entries.map.remove(&oldest);
                }
                None => break,
            }
        }
        // Drop order entries that no longer map (expired above).
        let stale: Vec<String> = entries
            .order
            .iter()
            .filter(|k| !entries.map.contains_key(*k))
            .cloned()
            .collect();
        for k in stale {
            entries.order.retain(|kept| kept != &k);
        }

        let decision = match entries.map.get(key).copied() {
            None => Some((1u32, now_ms)),
            Some(entry) => {
                if now_ms.saturating_sub(entry.last_request_ms) >= window_ms {
                    Some((1, now_ms))
                } else if entry.count >= rule.max {
                    None
                } else {
                    Some((entry.count + 1, now_ms))
                }
            }
        };
        match decision {
            Some((count, last_request_ms)) => {
                if !entries.map.contains_key(key) {
                    entries.order.push_back(key.to_owned());
                }
                entries.map.insert(
                    key.to_owned(),
                    TrackedEntry {
                        count,
                        last_request_ms,
                        window_ms,
                    },
                );
                Ok(Consume {
                    allowed: true,
                    retry_after: None,
                })
            }
            None => {
                let entry = entries.map[key];
                Ok(Consume {
                    allowed: false,
                    retry_after: Some(get_retry_after(
                        entry.last_request_ms,
                        now_ms,
                        rule.window_secs,
                    )),
                })
            }
        }
    }
}

impl std::fmt::Debug for MemoryRateLimitStorage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemoryRateLimitStorage")
            .field("entries", &"<redacted: contains client IPs>")
            .field("max_entries", &self.max_entries)
            .finish()
    }
}

impl RateLimitStorage for MemoryRateLimitStorage {
    fn consume(
        &self,
        key: &str,
        rule: RateLimitRule,
    ) -> Pin<Box<dyn Future<Output = Result<Consume, AuthlyError>> + Send + '_>> {
        let key = key.to_owned();
        Box::pin(async move { self.consume_at(&key, rule, unix_millis()) })
    }
}

/// Millis clock: upstream uses `Date.now()`. Authly's services take
/// `Clock` for unix SECONDS; the limiter needs millis only for window
/// math, derived from seconds with the process monotonic-ish fallback
/// below. To keep the component injectable and deterministic in tests,
/// `consume` derives millis from `SystemTime`.
fn unix_millis() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Client-IP extraction configuration (upstream
/// `advanced.ipAddress`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpConfig {
    /// Header list walked in order (upstream default:
    /// `["x-forwarded-for"]`).
    pub ip_address_headers: Vec<String>,
    /// Trusted proxy IPs/CIDRs (IPv4 CIDR or exact IP). Upstream:
    /// malformed entries are dropped; empty means NO trusted proxies.
    pub trusted_proxies: Vec<String>,
    /// IPv6 subnet mask length for key normalization (upstream default
    /// 64; 0 masks nothing).
    pub ipv6_subnet: u8,
    /// Upstream `disableIpTracking`.
    pub disable_ip_tracking: bool,
    /// Upstream dev/test fallback: when true, a missing IP resolves to
    /// `127.0.0.1` (mirrors `isTest() || isDevelopment()`).
    pub dev_or_test_environment: bool,
}

impl Default for IpConfig {
    fn default() -> Self {
        Self {
            ip_address_headers: vec!["x-forwarded-for".to_owned()],
            trusted_proxies: Vec::new(),
            ipv6_subnet: 64,
            disable_ip_tracking: false,
            dev_or_test_environment: false,
        }
    }
}

/// Extracts the client IP from the request's IP headers, porting
/// upstream `getIP` + `getIPFromHeader`.
///
/// Returns `None` when no IP can be determined (the caller applies the
/// upstream fallbacks: dev/test → `127.0.0.1`, production → the shared
/// `no-trusted-ip` sentinel bucket or full skip under
/// `disable_ip_tracking`).
#[must_use]
pub fn get_client_ip<'a>(
    config: &IpConfig,
    header_lookup: impl Fn(&str) -> Option<std::borrow::Cow<'a, str>>,
) -> Option<String> {
    if config.disable_ip_tracking {
        return None;
    }
    for header in &config.ip_address_headers {
        let Some(value) = header_lookup(header) else {
            continue;
        };
        if let Some(ip) = ip_from_header(&value, config) {
            return Some(ip);
        }
    }
    if config.dev_or_test_environment {
        return Some("127.0.0.1".to_owned());
    }
    None
}

/// Upstream `getIPFromHeader`: split the chain, walk trusted proxies
/// right-to-left, fail closed on malformed hops.
#[must_use]
pub fn ip_from_header(value: &str, config: &IpConfig) -> Option<String> {
    let hops: Vec<&str> = value
        .split(',')
        .map(str::trim)
        .filter(|h| !h.is_empty())
        .collect();
    if hops.is_empty() {
        return None;
    }

    // Parse trusted proxies: IPs or IPv4 CIDRs; malformed dropped.
    let trusted: Vec<ProxyEntry> = config
        .trusted_proxies
        .iter()
        .filter_map(|entry| parse_proxy_entry(entry, config.ipv6_subnet))
        .collect();

    if !trusted.is_empty() {
        // Walk RIGHT to LEFT, skip trusted hops, first untrusted hop
        // wins. Malformed hop → None (fail closed). All trusted → None.
        for hop in hops.iter().rev() {
            let ip = normalize_ip(hop, config.ipv6_subnet)?;
            let is_trusted = trusted.iter().any(|t| t.matches(&ip));
            if !is_trusted {
                return Some(ip);
            }
        }
        return None;
    }

    // No trusted proxies: a multi-value chain is unresolvable; a
    // single value must be a valid IP.
    if hops.len() > 1 {
        return None;
    }
    normalize_ip(hops[0], config.ipv6_subnet)
}

enum ProxyEntry {
    Exact(String),
    V4Cidr { network: u32, prefix: u8 },
    V6Cidr { network: u128, prefix: u8 },
}

impl ProxyEntry {
    fn matches(&self, ip: &str) -> bool {
        match self {
            ProxyEntry::Exact(exact) => exact == ip,
            ProxyEntry::V4Cidr { network, prefix } => {
                let Ok(parsed) = ip.parse::<std::net::Ipv4Addr>() else {
                    return false;
                };
                let bits = u32::from(parsed);
                let mask = if *prefix == 0 {
                    0
                } else {
                    u32::MAX << (32 - *prefix as u32)
                };
                bits & mask == network & mask
            }
            ProxyEntry::V6Cidr { network, prefix } => {
                // Unwrap IPv4-mapped forms first so v6 CIDRs can cover
                // v4 hops only when genuinely mapped.
                let v6_text = ip.trim_matches(|c| c == '[' || c == ']');
                let Ok(parsed) = v6_text.parse::<std::net::Ipv6Addr>() else {
                    return false;
                };
                if parsed.to_ipv4_mapped().is_some() {
                    return false;
                }
                let bits = u128::from(parsed);
                let mask = if *prefix == 0 {
                    0
                } else {
                    u128::MAX << (128 - *prefix as u32)
                };
                bits & mask == network & mask
            }
        }
    }
}

fn parse_proxy_entry(entry: &str, ipv6_subnet: u8) -> Option<ProxyEntry> {
    if let Some((network, prefix)) = entry.split_once('/') {
        let prefix = prefix.parse::<u8>().ok()?;
        if let Ok(addr) = network.parse::<std::net::Ipv4Addr>() {
            if prefix > 32 {
                return None;
            }
            let mask = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - u32::from(prefix))
            };
            return Some(ProxyEntry::V4Cidr {
                network: u32::from(addr) & mask,
                prefix,
            });
        }
        if let Ok(addr) = network
            .trim_matches(|c| c == '[' || c == ']')
            .parse::<std::net::Ipv6Addr>()
        {
            if addr.to_ipv4_mapped().is_some() || prefix > 128 {
                return None;
            }
            let mask = if prefix == 0 {
                0
            } else {
                u128::MAX << (128 - u32::from(prefix))
            };
            return Some(ProxyEntry::V6Cidr {
                network: u128::from(addr) & mask,
                prefix,
            });
        }
        None
    } else {
        // Exact IP: normalized through the same path AND mask as hops
        // (upstream normalizes both sides with the same ipv6Subnet, so
        // an exact entry must not be masked at /128 while hops are
        // masked at /64).
        let normalized = normalize_ip(entry, ipv6_subnet)?;
        Some(ProxyEntry::Exact(normalized))
    }
}

/// Upstream `normalizeIP`: IPv4 lowercased as-is; IPv4-mapped IPv6
/// unwrapped to IPv4; other IPv6 expanded and masked to the subnet
/// prefix.
#[must_use]
pub fn normalize_ip(value: &str, ipv6_subnet: u8) -> Option<String> {
    let trimmed = value.trim();
    if let Ok(v4) = trimmed.parse::<std::net::Ipv4Addr>() {
        return Some(v4.to_string());
    }
    // Strip IPv6 brackets if present.
    let v6_text = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    let Ok(v6) = v6_text.parse::<std::net::Ipv6Addr>() else {
        return None;
    };
    if let Some(v4) = v6.to_ipv4_mapped() {
        return Some(v4.to_string());
    }
    // Mask to the subnet prefix (prefix clamped to [0, 128]; 0 masks
    // nothing — upstream treats explicit 0 as honored).
    let segments = v6.octets();
    let prefix = (ipv6_subnet as u32).min(128) as u8;
    let mut masked = [0u8; 16];
    let mut remaining = prefix;
    for (i, chunk) in masked.iter_mut().enumerate() {
        if remaining == 0 {
            break;
        }
        if remaining >= 8 {
            *chunk = segments[i];
            remaining -= 8;
        } else {
            let shift = 8 - remaining;
            *chunk = segments[i] & (u8::MAX << shift);
            remaining = 0;
        }
    }
    Some(
        std::net::Ipv6Addr::from(masked)
            .to_string()
            .to_ascii_lowercase(),
    )
}

/// A rate-limit check decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RateLimitDecision {
    /// Allowed (no response needed).
    Allowed,
    /// Blocked; the caller must return this response.
    Blocked(crate::endpoints::EndpointResponse),
}

/// The shared sentinel bucket for requests with no determinable client
/// IP (upstream fail-closed behavior).
pub const NO_TRUSTED_IP: &str = "no-trusted-ip";

/// Resolves the client-IP key component with upstream's fallbacks.
#[must_use]
pub fn client_ip_or_sentinel(ip_config: &IpConfig, extracted: Option<String>) -> Option<String> {
    if ip_config.disable_ip_tracking && extracted.is_none() {
        // Upstream: disableIpTracking with no IP → NO rate limiting.
        return None;
    }
    Some(extracted.unwrap_or_else(|| NO_TRUSTED_IP.to_owned()))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    const RULE: RateLimitRule = RateLimitRule {
        window_secs: 10,
        max: 3,
    };

    #[test]
    fn sliding_window_semantics_match_decide_consume() {
        let store = MemoryRateLimitStorage::new();
        // First request: allowed, count 1.
        assert!(store.consume_at("k", RULE, 10_000).unwrap().allowed);
        // Second and third: allowed (count 2, 3).
        assert!(store.consume_at("k", RULE, 11_000).unwrap().allowed);
        let third = store.consume_at("k", RULE, 12_000).unwrap();
        assert!(third.allowed);
        // Fourth at max: blocked, retryAfter measured from the LAST
        // allowed request (12s) — ceil((12000 + 10000 - 13000)/1000) = 9.
        let blocked = store.consume_at("k", RULE, 13_000).unwrap();
        assert!(!blocked.allowed);
        assert_eq!(blocked.retry_after, Some(9));
        // Blocked requests do not extend the window: at exactly
        // last + window the client is allowed again (>= boundary).
        let again = store.consume_at("k", RULE, 22_000).unwrap();
        assert!(
            again.allowed,
            "window elapsed measured from the last ALLOWED request"
        );
        // After reset the count is 1 again.
        assert!(store.consume_at("k", RULE, 23_000).unwrap().allowed);
    }

    #[test]
    fn blocked_requests_never_extend_the_window() {
        let store = MemoryRateLimitStorage::new();
        assert!(store.consume_at("k", RULE, 0).unwrap().allowed);
        assert!(store.consume_at("k", RULE, 1_000).unwrap().allowed);
        assert!(store.consume_at("k", RULE, 2_000).unwrap().allowed);
        // Hammer the blocked path; the window must still expire at
        // last_allowed (2000) + 10s.
        for t in [3_000, 5_000, 9_000, 11_999] {
            assert!(!store.consume_at("k", RULE, t).unwrap().allowed, "{t}");
        }
        assert!(store.consume_at("k", RULE, 12_000).unwrap().allowed);
    }

    #[test]
    fn keys_are_independent() {
        let store = MemoryRateLimitStorage::new();
        for _ in 0..3 {
            assert!(store.consume_at("a|/sign-in", RULE, 0).unwrap().allowed);
        }
        assert!(!store.consume_at("a|/sign-in", RULE, 1_000).unwrap().allowed);
        assert!(store.consume_at("b|/sign-in", RULE, 1_000).unwrap().allowed);
    }

    #[test]
    fn entry_cap_evicts_oldest_inserted() {
        let store = MemoryRateLimitStorage::with_max_entries(2);
        assert!(store.consume_at("k1", RULE, 0).unwrap().allowed);
        assert!(store.consume_at("k2", RULE, 1_000).unwrap().allowed);
        // k3's insert evicts k1 (oldest-inserted).
        assert!(store.consume_at("k3", RULE, 2_000).unwrap().allowed);
        // k2's entry SURVIVED: it already counted 1, so two more are
        // allowed and the third blocks.
        assert!(store.consume_at("k2", RULE, 3_000).unwrap().allowed);
        assert!(store.consume_at("k2", RULE, 4_000).unwrap().allowed);
        assert!(!store.consume_at("k2", RULE, 5_000).unwrap().allowed);
        // k1 was evicted: it starts fresh (full budget again).
        assert!(store.consume_at("k1", RULE, 3_000).unwrap().allowed);
        assert!(store.consume_at("k1", RULE, 3_500).unwrap().allowed);
        assert!(store.consume_at("k1", RULE, 4_000).unwrap().allowed);
    }

    #[test]
    fn special_rules_match_upstream_table() {
        assert_eq!(
            special_rule_for("/sign-in/email"),
            Some(RateLimitRule {
                window_secs: 10,
                max: 3
            })
        );
        // Upstream bare startsWith: prefix-matching paths are limited
        // too (harmless over-limiting, ported as-is).
        assert_eq!(
            special_rule_for("/sign-in-evil"),
            Some(RateLimitRule {
                window_secs: 10,
                max: 3
            })
        );
        assert_eq!(
            special_rule_for("/request-password-reset"),
            Some(RateLimitRule {
                window_secs: 60,
                max: 3
            })
        );
        assert_eq!(
            special_rule_for("/forget-password/token"),
            Some(RateLimitRule {
                window_secs: 60,
                max: 3
            })
        );
        assert_eq!(special_rule_for("/get-session"), None);
    }

    #[test]
    fn config_zero_values_fall_back_like_js_or() {
        let config = RateLimitConfig {
            window_secs: 0,
            max: 0,
            ..RateLimitConfig::default()
        };
        assert_eq!(
            config.effective_default(),
            RateLimitRule {
                window_secs: 10,
                max: 100
            }
        );
    }

    #[test]
    fn custom_rules_first_match_wins_and_false_disables() {
        let config = RateLimitConfig {
            custom_rules: vec![
                ("/exact/path".to_owned(), None),
                (
                    "/api/*".to_owned(),
                    Some(RateLimitRule {
                        window_secs: 5,
                        max: 7,
                    }),
                ),
            ],
            ..RateLimitConfig::default()
        };
        assert_eq!(resolve_rule(&config, "/exact/path"), None, "false disables");
        // With upstream's separator semantics, '*' does not cross '/',
        // so a multi-segment value needs '**'.
        assert_eq!(
            resolve_rule(&config, "/api/one"),
            Some(RateLimitRule {
                window_secs: 5,
                max: 7
            })
        );
        assert_eq!(
            resolve_rule(&config, "/api/anything/deep"),
            Some(config.effective_default())
        );
        assert_eq!(
            resolve_rule(&config, "/other"),
            Some(config.effective_default())
        );
    }

    #[test]
    fn key_building_and_path_normalization() {
        assert_eq!(
            create_rate_limit_key("1.2.3.4", "/sign-in"),
            "1.2.3.4|/sign-in"
        );
        assert_eq!(
            normalize_pathname("/get-session///", None),
            "/get-session",
            "all trailing slashes stripped"
        );
        assert_eq!(
            normalize_pathname("///", None),
            "/",
            "empty falls back to /"
        );
        assert_eq!(
            normalize_pathname("/api/auth/get-session", Some("/api/auth")),
            "/get-session"
        );
        assert_eq!(normalize_pathname("/api/auth", Some("/api/auth")), "/");
        assert_eq!(
            normalize_pathname("/api/authx/get-session", Some("/api/auth")),
            "/api/authx/get-session",
            "boundary only"
        );
        assert_eq!(
            normalize_pathname("/api/auth/get-session?x=1", Some("/api/auth")),
            "/get-session?x=1",
            "path input; query handled by caller"
        );
    }

    #[test]
    fn four_twenty_nine_contract_matches_upstream() {
        let response = rate_limit_response(7);
        assert_eq!(response.status.as_u16(), 429);
        assert_eq!(
            response.body.as_deref(),
            Some(r#"{"message":"Too many requests. Please try again later."}"#)
        );
        assert_eq!(response.header("content-type"), Some("application/json"));
        assert_eq!(response.header("x-retry-after"), Some("7"));
    }

    #[test]
    fn retry_after_is_ceil_of_remaining_seconds() {
        assert_eq!(get_retry_after(0, 3_000, 10), 7);
        assert_eq!(get_retry_after(0, 3_100, 10), 7, "ceil");
        assert_eq!(get_retry_after(0, 0, 10), 10);
        assert_eq!(get_retry_after(0, 10_000, 10), 0);
    }

    #[test]
    fn ip_extraction_walks_trusted_proxy_chains_right_to_left() {
        let config = IpConfig {
            trusted_proxies: vec!["10.0.0.0/8".to_owned()],
            ..IpConfig::default()
        };
        // Proxy chain: client(1.2.3.4) <- proxy(10.0.0.9) <- proxy(10.0.0.1) <- us
        // x-forwarded-for: "1.2.3.4, 10.0.0.9, 10.0.0.1" (leftmost = client).
        assert_eq!(
            ip_from_header("1.2.3.4, 10.0.0.9, 10.0.0.1", &config),
            Some("1.2.3.4".to_owned())
        );
        // All hops trusted -> None (fail closed).
        assert_eq!(ip_from_header("10.0.0.9, 10.0.0.1", &config), None);
        // Malformed hop in the chain -> None (fail closed).
        assert_eq!(
            ip_from_header("1.2.3.4, not-an-ip, 10.0.0.1", &config),
            None
        );
    }

    #[test]
    fn ip_without_trusted_proxies_requires_single_valid_value() {
        let config = IpConfig::default();
        assert_eq!(
            ip_from_header("1.2.3.4", &config),
            Some("1.2.3.4".to_owned())
        );
        assert_eq!(
            ip_from_header("1.2.3.4, 5.6.7.8", &config),
            None,
            "multi-hop unresolvable"
        );
        assert_eq!(ip_from_header("garbage", &config), None);
    }

    #[test]
    fn ipv6_normalization_unwraps_and_masks() {
        let config = IpConfig::default();
        // IPv4-mapped IPv6 -> IPv4.
        assert_eq!(
            ip_from_header("::ffff:1.2.3.4", &config),
            Some("1.2.3.4".to_owned())
        );
        // IPv6 /64 masking: same /64 -> same key.
        let a = normalize_ip("2001:db8:1234:5678:abcd::1", 64).unwrap();
        let b = normalize_ip("2001:db8:1234:5678:ffff::1", 64).unwrap();
        assert_eq!(a, b);
        assert_eq!(a, "2001:db8:1234:5678::");
        // /128 keeps the full address.
        assert_eq!(normalize_ip("2001:db8::1", 128).unwrap(), "2001:db8::1");
        // Brackets stripped.
        assert_eq!(normalize_ip("[::1]", 128).unwrap(), "::1");
    }

    #[test]
    fn missing_ip_uses_upstream_fallbacks() {
        // Upstream's two-stage flow: getIP() first (dev/test -> 127.0.0.1),
        // then the limiter's sentinel for production no-IP cases.
        let no_headers = |_: &str| None;
        // Production: no IP from headers -> None from getIP -> sentinel.
        let ip_config = IpConfig::default();
        assert_eq!(get_client_ip(&ip_config, no_headers), None);
        assert_eq!(
            client_ip_or_sentinel(&ip_config, None),
            Some(NO_TRUSTED_IP.to_owned())
        );
        // Dev/test: 127.0.0.1 fallback inside getIP.
        let dev_config = IpConfig {
            dev_or_test_environment: true,
            ..IpConfig::default()
        };
        assert_eq!(
            get_client_ip(&dev_config, no_headers),
            Some("127.0.0.1".to_owned())
        );
        // disableIpTracking + no IP: no rate limiting at all.
        let disabled = IpConfig {
            disable_ip_tracking: true,
            ..IpConfig::default()
        };
        assert_eq!(get_client_ip(&disabled, no_headers), None);
        assert_eq!(client_ip_or_sentinel(&disabled, None), None);
        assert_eq!(
            client_ip_or_sentinel(&disabled, Some("1.2.3.4".to_owned())),
            Some("1.2.3.4".to_owned())
        );
    }

    #[test]
    fn get_client_ip_walks_headers_in_order() {
        let config = IpConfig {
            ip_address_headers: vec!["x-real-ip".to_owned(), "x-forwarded-for".to_owned()],
            ..IpConfig::default()
        };
        let headers = [("x-forwarded-for", "9.9.9.9")];
        let lookup = |name: &str| {
            headers
                .iter()
                .find(|(n, _)| *n == name)
                .map(|(_, v)| std::borrow::Cow::Borrowed(*v))
        };
        assert_eq!(get_client_ip(&config, lookup), Some("9.9.9.9".to_owned()));
    }
}
