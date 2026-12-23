//! Ported cookie transport: signed values, `Set-Cookie` serialization,
//! request parsing, and session-cookie resolution.
//!
//! Format verified against the lockfile-pinned `better-call@1.4.6`
//! (`dist/crypto.mjs`, `dist/cookies.mjs`, `dist/context.mjs`,
//! `dist/utils.mjs`) and Better Auth `packages/better-auth/src/cookies/`
//! at pinned commit `52fab016`.
//!
//! Signed-value format (`signCookieValue`):
//! `encodeURIComponent(`${value}.${base64Std(HMAC-SHA256(value, secret))}`)`
//! where the HMAC key is the UTF-8 bytes of the secret string.
//!
//! Verification (`getSignedCookie`) is tri-state:
//! - `Missing` — cookie absent, no dot at position >= 1, or a signature
//!   that is not exactly 44 characters ending in `=` (upstream treats a
//!   wrong-format signature as *not a signed cookie*, not as invalid).
//! - `InvalidSignature` — present and well-formed, but the HMAC does not
//!   verify (including undecodable base64 — upstream's `atob` catch
//!   returns `false` rather than throwing).
//! - `Verified(String)` — the payload.
//!
//! Deviations from upstream (registered in `docs/COMPATIBILITY.md`):
//! HMAC comparison uses `authly_crypto::secure_compare` (constant-time)
//! instead of WebCrypto's verify; upstream secret handling is
//! single-secret (`secrets[0]`) with no rotation fallback at this layer
//! (multi-secret rotation lives at instance construction upstream, out
//! of scope here).

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use hmac::{Hmac, KeyInit, Mac};
use percent_encoding::{AsciiSet, percent_decode_str, utf8_percent_encode};
use sha2::Sha256;

/// Cookie name prefixes (better-call `COOKIE_PREFIXES` /
/// better-auth `SECURE_COOKIE_PREFIX`).
pub const SECURE_COOKIE_PREFIX: &str = "__Secure-";
/// The `__Host-` prefix: forces `Secure`, `Path=/`, and forbids `Domain`
/// (better-call `COOKIE_PREFIXES` / RFC 6266bis).
pub const HOST_COOKIE_PREFIX: &str = "__Host-";
/// Lowercase forms used for name-based enforcement (upstream lowercases
/// the name before `startsWith` checks).
const HOST_COOKIE_PREFIX_LOWER: &str = "__host-";
const SECURE_COOKIE_PREFIX_LOWER: &str = "__secure-";

/// RFC 6266bis 400-day cap, in seconds (better-call throws above it).
pub const MAX_COOKIE_AGE_SECS: i64 = 34_560_000;

/// Cookie `SameSite` values, serialized with a capitalized first letter
/// (better-call: `"lax"` -> `SameSite=Lax`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SameSite {
    /// `SameSite=Strict`.
    Strict,
    /// `SameSite=Lax` (Better Auth session-cookie default).
    Lax,
    /// `SameSite=None` (forces `Secure` per RFC 6266bis and
    /// better-call's `resolveCookie`).
    None,
}

impl SameSite {
    /// The wire casing (capitalized first letter).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Strict => "Strict",
            Self::Lax => "Lax",
            Self::None => "None",
        }
    }
}

/// Cookie attributes for serialization, mirroring better-call's
/// `CookieOptions`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CookieOptions {
    /// `Domain` attribute (omitted when `None`).
    pub domain: Option<String>,
    /// `Path` attribute (omitted when `None`).
    pub path: Option<String>,
    /// `Max-Age` in seconds; omitted when `None` (browser-session
    /// cookie). Negative values are omitted by upstream's `>= 0` guard.
    pub max_age_secs: Option<i64>,
    /// Emit `HttpOnly`.
    pub http_only: bool,
    /// Emit `Secure` (also force-enabled by prefix/SameSite rules).
    pub secure: bool,
    /// `SameSite` attribute (omitted when `None`).
    pub same_site: Option<SameSite>,
    /// Emit `Partitioned` (also force-enables `Secure`).
    pub partitioned: bool,
}

/// Errors from cookie serialization.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CookieError {
    /// `Max-Age` exceeds the RFC 6266bis 400-day cap (upstream throws).
    #[error("cookie Max-Age must not exceed 400 days (34560000 seconds), got {0}")]
    MaxAgeTooLarge(i64),
    /// An empty secret was supplied. Upstream fails closed here too:
    /// WebCrypto `importKey` with a zero-length key throws on BOTH the
    /// sign and verify paths.
    #[error("cookie secret must not be empty")]
    EmptySecret,
}

/// The unescaped set of `encodeURIComponent`: `A-Z a-z 0-9 - _ . ! ~ *
/// ' ( )`.
const URI_COMPONENT_SET: &AsciiSet = &percent_encoding::NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'!')
    .remove(b'~')
    .remove(b'*')
    .remove(b'\'')
    .remove(b'(')
    .remove(b')');

/// Percent-encodes a string with `encodeURIComponent` semantics.
#[must_use]
pub fn percent_encode_component(value: &str) -> String {
    utf8_percent_encode(value, URI_COMPONENT_SET).to_string()
}

/// Decodes percent-encoded input with upstream's fail-open semantics:
/// JS `decodeURIComponent` throws on ANY invalid escape (a `%` not
/// followed by two hex digits) and on invalid UTF-8; better-call's
/// `tryDecode` then returns the RAW string — the whole value, never a
/// partial decode. Only strings containing `%` are decoded at all.
#[must_use]
pub fn try_decode_component(value: &str) -> String {
    if !value.contains('%') {
        return value.to_owned();
    }
    let bytes = value.as_bytes();
    for (i, b) in bytes.iter().enumerate() {
        if *b == b'%'
            && (!bytes.get(i + 1).is_some_and(|h| h.is_ascii_hexdigit())
                || !bytes.get(i + 2).is_some_and(|l| l.is_ascii_hexdigit()))
        {
            // Malformed escape anywhere -> the whole value stays raw.
            return value.to_owned();
        }
    }
    percent_decode_str(value)
        .decode_utf8()
        .map(|s| s.into_owned())
        .unwrap_or_else(|_| value.to_owned())
}

/// The tri-state outcome of verifying a signed cookie value against a
/// secret (upstream `getSignedCookie` returns `null` / `false` / the
/// payload).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignedCookieValue {
    /// Absent or wrong-format: no value, no dot at position >= 1, or a
    /// signature that is not exactly 44 characters ending in `=`.
    Missing,
    /// Present and well-formed, but the signature does not verify
    /// (including undecodable base64 — upstream's `atob` catch).
    InvalidSignature,
    /// Verified payload.
    Verified(String),
}

/// A parsed signed cookie payload and its raw signature string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedSignedCookie<'a> {
    /// The payload before the last dot.
    pub payload: &'a str,
    /// The signature after the last dot (raw, unverified base64).
    pub signature: &'a str,
}

/// Splits a signed value at its LAST dot and applies upstream's format
/// gate: the dot must sit at position >= 1 and the signature must be
/// exactly 44 characters ending in `=`. Anything else is not a signed
/// cookie (`Missing`), never an invalid signature.
#[must_use]
pub fn parse_signed_cookie(encoded_value: &str) -> Option<ParsedSignedCookie<'_>> {
    let dot = match encoded_value.rfind('.') {
        Some(index) if index >= 1 => index,
        _ => return None,
    };
    let (payload, signature) = encoded_value.split_at(dot);
    let signature = &signature[1..];
    if signature.len() != 44 || !signature.ends_with('=') {
        return None;
    }
    Some(ParsedSignedCookie { payload, signature })
}

/// Signs a cookie value: `value` + `.` + standard padded base64 of
/// HMAC-SHA256(`value`, UTF-8 secret), with the whole string
/// percent-encoded (upstream `signCookieValue`).
// `Hmac::new_from_slice` is infallible for HMAC (any key length,
// including empty); the Result exists only for the generic KeyInit
// trait. The invariant is documented here, so the single `expect` is
// allowed (clippy::expect_used).
#[allow(clippy::expect_used)]
pub fn sign_cookie_value(value: &str, secret: &str) -> Result<String, CookieError> {
    // Upstream fails closed on an empty secret (importKey throws on the
    // sign path).
    if secret.is_empty() {
        return Err(CookieError::EmptySecret);
    }
    let mut mac =
        Hmac::<Sha256>::new_from_slice(secret.as_bytes()).expect("HMAC accepts any non-empty key");
    mac.update(value.as_bytes());
    let signature = STANDARD.encode(mac.finalize().into_bytes());
    Ok(percent_encode_component(&format!("{value}.{signature}")))
}

/// Verifies a percent-decoded signed cookie value against a secret:
/// format gate ([`parse_signed_cookie`]), then HMAC-SHA256 compared in
/// constant time via [`authly_crypto::secure_compare`].
///
/// Undecodable base64 is [`SignedCookieValue::InvalidSignature`], not
/// [`SignedCookieValue::Missing`] — upstream's `atob` catch.
// Same `Hmac::new_from_slice` invariant as `sign_cookie_value`.
#[allow(clippy::expect_used)]
#[must_use]
pub fn verify_signed_cookie(encoded_value: &str, secret: &str) -> SignedCookieValue {
    // Upstream fails closed on an empty secret (importKey throws on the
    // verify path, aborting the request); here it can never verify.
    if secret.is_empty() {
        return SignedCookieValue::InvalidSignature;
    }
    let Some(parsed) = parse_signed_cookie(encoded_value) else {
        return SignedCookieValue::Missing;
    };
    let Ok(expected) = STANDARD.decode(parsed.signature) else {
        return SignedCookieValue::InvalidSignature;
    };
    let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes())
        .expect("HMAC accepts any key length, including empty");
    mac.update(parsed.payload.as_bytes());
    if authly_crypto::secure_compare(&mac.finalize().into_bytes(), &expected) {
        SignedCookieValue::Verified(parsed.payload.to_owned())
    } else {
        SignedCookieValue::InvalidSignature
    }
}

/// Applies better-call's `resolveCookie` name-based enforcement:
/// `__Host-` forces secure/path=/ and drops domain; `__Secure-` forces
/// secure; `SameSite=None` or `Partitioned` force secure.
fn resolve_name_rules(name: &str, options: &mut CookieOptions) {
    let lower = name.to_lowercase();
    if lower.starts_with(HOST_COOKIE_PREFIX_LOWER) {
        options.secure = true;
        options.path = Some("/".to_owned());
        options.domain = None;
    } else if lower.starts_with(SECURE_COOKIE_PREFIX_LOWER) {
        options.secure = true;
    }
    if options.partitioned || options.same_site == Some(SameSite::None) {
        options.secure = true;
    }
}

/// Serializes a cookie to a single `Set-Cookie` string with upstream's
/// exact attribute order, casing, and caps:
/// `name=value; Max-Age=N; Domain=…; Path=…; HttpOnly; Secure;
/// SameSite=X; Partitioned`.
///
/// The value is `encodeURIComponent`-encoded. `Max-Age` is emitted only
/// for `Some(max_age)` with `max_age >= 0` (an error above the 400-day
/// cap, matching upstream's throw).
///
/// # Errors
///
/// Returns [`CookieError::MaxAgeTooLarge`] when `max_age_secs` exceeds
/// [`MAX_COOKIE_AGE_SECS`].
pub fn serialize_cookie(
    name: &str,
    value: &str,
    options: &CookieOptions,
) -> Result<String, CookieError> {
    if let Some(max_age) = options.max_age_secs {
        if max_age > MAX_COOKIE_AGE_SECS {
            return Err(CookieError::MaxAgeTooLarge(max_age));
        }
    }
    let mut resolved = options.clone();
    resolve_name_rules(name, &mut resolved);

    let mut out = format!("{}={}", name, percent_encode_component(value));
    if let Some(max_age) = resolved.max_age_secs {
        if max_age >= 0 {
            out.push_str(&format!("; Max-Age={max_age}"));
        }
    }
    if let Some(domain) = &resolved.domain {
        if !domain.is_empty() {
            out.push_str(&format!("; Domain={domain}"));
        }
    }
    if let Some(path) = &resolved.path {
        if !path.is_empty() {
            out.push_str(&format!("; Path={path}"));
        }
    }
    if resolved.http_only {
        out.push_str("; HttpOnly");
    }
    if resolved.secure {
        out.push_str("; Secure");
    }
    if let Some(same_site) = resolved.same_site {
        out.push_str(&format!("; SameSite={}", same_site.as_str()));
    }
    if resolved.partitioned {
        out.push_str("; Partitioned");
    }
    Ok(out)
}

/// Serializes a SIGNED cookie: the value is signed first, then
/// percent-encoded by the serializer (upstream `serializeSignedCookie`).
///
/// # Errors
///
/// Propagates [`serialize_cookie`] errors.
pub fn serialize_signed_cookie(
    name: &str,
    value: &str,
    secret: &str,
    options: &CookieOptions,
) -> Result<String, CookieError> {
    // Upstream `serializeSignedCookie` = signCookieValue (which already
    // percent-encodes) passed straight to serializeCookieValue — NO
    // second encoding. serialize_cookie re-encodes, so inline the
    // attribute rendering here with the already-encoded value.
    let encoded_value = sign_cookie_value(value, secret)?;
    if let Some(max_age) = options.max_age_secs {
        if max_age > MAX_COOKIE_AGE_SECS {
            return Err(CookieError::MaxAgeTooLarge(max_age));
        }
    }
    let mut resolved = options.clone();
    resolve_name_rules(name, &mut resolved);

    let mut out = format!("{name}={encoded_value}");
    if let Some(max_age) = resolved.max_age_secs {
        if max_age >= 0 {
            out.push_str(&format!("; Max-Age={max_age}"));
        }
    }
    if let Some(domain) = &resolved.domain {
        if !domain.is_empty() {
            out.push_str(&format!("; Domain={domain}"));
        }
    }
    if let Some(path) = &resolved.path {
        if !path.is_empty() {
            out.push_str(&format!("; Path={path}"));
        }
    }
    if resolved.http_only {
        out.push_str("; HttpOnly");
    }
    if resolved.secure {
        out.push_str("; Secure");
    }
    if let Some(same_site) = resolved.same_site {
        out.push_str(&format!("; SameSite={}", same_site.as_str()));
    }
    if resolved.partitioned {
        out.push_str("; Partitioned");
    }
    Ok(out)
}

fn find_byte(bytes: &[u8], needle: u8, from: usize) -> Option<usize> {
    bytes[from..]
        .iter()
        .position(|b| *b == needle)
        .map(|pos| pos + from)
}

fn rfind_byte_before(bytes: &[u8], needle: u8, before: usize) -> Option<usize> {
    if before == 0 {
        return None;
    }
    bytes[..before].iter().rposition(|b| *b == needle)
}

/// Parses a request `Cookie` header with better-call's `parseCookies`
/// semantics: scan for `=` then `;`; a `;` before the `=` restarts the
/// scan after that `;`; keys and values are whitespace-trimmed; a
/// leading `"` strips exactly one pair of surrounding quotes; the FIRST
/// occurrence of a name wins; each value is `tryDecode`d.
#[must_use]
pub fn parse_cookie_header(header: &str) -> Vec<(String, String)> {
    let mut cookies: Vec<(String, String)> = Vec::new();
    let bytes = header.as_bytes();
    let mut index = 0usize;
    while index < bytes.len() {
        let Some(eq) = find_byte(bytes, b'=', index) else {
            break;
        };
        let end = match find_byte(bytes, b';', index) {
            Some(semi) if semi >= eq => semi,
            Some(_) => {
                // A ';' before this '=' belongs to a previous cookie;
                // rescan after it.
                index = rfind_byte_before(bytes, b';', eq).map_or(0, |pos| pos + 1);
                continue;
            }
            None => bytes.len(),
        };
        let key = header[index..eq].trim().to_owned();
        if !cookies.iter().any(|(existing, _)| *existing == key) {
            let raw = header[eq + 1..end].trim();
            // Upstream strips the first AND last character of ANY value
            // starting with a quote (JS slice(1, -1)); a lone quote
            // yields the empty string. Verified against better-call
            // cookies.mjs: `if (val.codePointAt(0) === 34) val =
            // val.slice(1, -1)`.
            let value = if raw.starts_with('"') && raw.len() >= 2 {
                // JS slice(1, -1): first and last characters stripped.
                &raw[1..raw.len() - 1]
            } else if raw.starts_with('"') {
                // A lone quote: slice(1, -1) of one char is empty.
                ""
            } else {
                raw
            };
            cookies.push((key, try_decode_component(value)));
        }
        index = end + 1;
    }
    cookies
}

/// Secure-resolution configuration for session cookie names, mirroring
/// the order in upstream `createCookieGetter`: explicit
/// `use_secure_cookies` wins, then the base-URL protocol, then the
/// production fallback.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionCookieConfig {
    /// Cookie-name prefix; upstream default is `better-auth`, Authly
    /// uses `authly` (COMPAT-003).
    pub prefix: String,
    /// Explicit override (`Some(bool)`); wins over protocol detection.
    pub use_secure_cookies: Option<bool>,
    /// Whether the deployment's base URL uses https.
    pub base_url_is_https: Option<bool>,
    /// Production fallback (upstream: `NODE_ENV === "production"`).
    pub is_production: bool,
}

impl Default for SessionCookieConfig {
    fn default() -> Self {
        Self {
            prefix: "authly".to_owned(),
            use_secure_cookies: None,
            base_url_is_https: None,
            is_production: false,
        }
    }
}

impl SessionCookieConfig {
    /// The resolved secure flag (resolution order: explicit override →
    /// https base URL → production).
    #[must_use]
    pub fn resolved_secure(&self) -> bool {
        if let Some(explicit) = self.use_secure_cookies {
            return explicit;
        }
        if let Some(https) = self.base_url_is_https {
            return https;
        }
        self.is_production
    }

    /// The session cookie's wire name, with the `__Secure-` prefix when
    /// secure (upstream: name = prefix + "." + cookieName).
    #[must_use]
    pub fn session_cookie_name(&self) -> String {
        self.prefixed_name("session_token")
    }

    /// The dont-remember cookie's wire name (no maxAge: browser-session
    /// cookie; signed value "true").
    #[must_use]
    pub fn dont_remember_cookie_name(&self) -> String {
        self.prefixed_name("dont_remember")
    }

    fn prefixed_name(&self, cookie_name: &str) -> String {
        let base = format!("{}.{}", self.prefix, cookie_name);
        if self.resolved_secure() {
            format!("{SECURE_COOKIE_PREFIX}{base}")
        } else {
            base
        }
    }
}

/// Session cookie attributes for a fresh session (upstream
/// `setSessionCookie`/`getCookies` defaults): `httpOnly`,
/// `sameSite=Lax`, `path=/`, `secure` per resolution, and
/// `maxAge = expires_in_secs` for remembered sessions or `None`
/// (browser-session cookie) for dont-remember sessions.
#[must_use]
pub fn session_cookie_options(
    config: &SessionCookieConfig,
    remember: bool,
    expires_in_secs: i64,
) -> CookieOptions {
    CookieOptions {
        secure: config.resolved_secure(),
        same_site: Some(SameSite::Lax),
        path: Some("/".to_owned()),
        http_only: true,
        max_age_secs: remember.then_some(expires_in_secs),
        ..CookieOptions::default()
    }
}

/// Builds the deletion (`expireCookie`) Set-Cookie strings for the
/// session cookies: empty value, `Max-Age=0`, and the original
/// attributes preserved so browsers match and remove the cookie.
#[must_use]
pub fn expire_session_cookie_strings(config: &SessionCookieConfig) -> Vec<String> {
    let options = CookieOptions {
        secure: config.resolved_secure(),
        same_site: Some(SameSite::Lax),
        path: Some("/".to_owned()),
        http_only: true,
        max_age_secs: Some(0),
        ..CookieOptions::default()
    };
    [
        config.session_cookie_name(),
        config.dont_remember_cookie_name(),
    ]
    .into_iter()
    .filter_map(|name| serialize_cookie(&name, "", &options).ok())
    .collect()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    const SECRET: &str = "test-secret-key";

    // ---- Signed value format ----

    #[test]
    fn signed_value_round_trip_verifies() {
        let signed = sign_cookie_value("abc123token", SECRET).unwrap();
        // The wire value is percent-encoded: '=' and '+' appear as %XX.
        assert!(signed.contains("%3D") || signed.contains("%2B") || signed.contains("%2F"));
        let decoded = try_decode_component(&signed);
        assert_eq!(
            verify_signed_cookie(&decoded, SECRET),
            SignedCookieValue::Verified("abc123token".to_owned())
        );
    }

    #[test]
    fn tampered_value_invalidates_signature() {
        let signed = sign_cookie_value("abc123token", SECRET).unwrap();
        let decoded = try_decode_component(&signed);
        // Flip a payload byte: same format, wrong signature.
        let (payload, sig) = decoded.rsplit_once('.').unwrap();
        let mut tampered_payload = payload.as_bytes().to_vec();
        tampered_payload[0] = tampered_payload[0].wrapping_add(1);
        let tampered = format!(
            "{}.{sig}",
            String::from_utf8(tampered_payload).unwrap_or_default()
        );
        assert_eq!(
            verify_signed_cookie(&tampered, SECRET),
            SignedCookieValue::InvalidSignature
        );
    }

    #[test]
    fn wrong_secret_invalidates_signature() {
        let signed = sign_cookie_value("abc123token", SECRET).unwrap();
        let decoded = try_decode_component(&signed);
        assert_eq!(
            verify_signed_cookie(&decoded, "wrong-secret"),
            SignedCookieValue::InvalidSignature
        );
    }

    #[test]
    fn missing_and_malformed_shapes_are_missing_not_invalid() {
        // No dot at all.
        assert_eq!(
            verify_signed_cookie("nodot", SECRET),
            SignedCookieValue::Missing
        );
        // Dot at position 0.
        assert_eq!(
            verify_signed_cookie(".sig", SECRET),
            SignedCookieValue::Missing
        );
        // Signature of the wrong length.
        assert_eq!(
            verify_signed_cookie("value.shortsig", SECRET),
            SignedCookieValue::Missing
        );
        // 44 chars but not ending in '='.
        assert_eq!(
            verify_signed_cookie(&format!("value.{}", "A".repeat(44)), SECRET),
            SignedCookieValue::Missing
        );
    }

    #[test]
    fn undecodable_signature_base64_is_invalid_not_missing() {
        // 44 chars ending in '=' but outside the base64 alphabet:
        // upstream's atob throws inside verifySignature and is caught
        // -> false (InvalidSignature).
        let value = format!("value.{}=", "!".repeat(43));
        assert_eq!(
            verify_signed_cookie(&value, SECRET),
            SignedCookieValue::InvalidSignature
        );
    }

    #[test]
    fn signed_value_matches_the_golden_hmac_vector() {
        // Cross-checked against Python: HMAC-SHA256("test-secret-key",
        // "abc123token"), std base64 = "7FG80fO5tlDOy+z/5EwnlblfiE6Aas2MrSDNU2m6lwY="
        // -> '+' '/' '=' percent-encoded.
        assert_eq!(
            sign_cookie_value("abc123token", SECRET).unwrap(),
            "abc123token.7FG80fO5tlDOy%2Bz%2F5EwnlblfiE6Aas2MrSDNU2m6lwY%3D"
        );
    }

    #[test]
    fn empty_secret_fails_closed_like_upstream() {
        // Upstream importKey throws on a zero-length key on BOTH paths.
        assert_eq!(sign_cookie_value("abc", ""), Err(CookieError::EmptySecret));
        let signed = sign_cookie_value("abc", SECRET).unwrap();
        let decoded = try_decode_component(&signed);
        assert_eq!(
            verify_signed_cookie(&decoded, ""),
            SignedCookieValue::InvalidSignature,
            "an empty secret can never verify"
        );
    }

    #[test]
    fn signature_plus_and_slash_survive_the_wire_round_trip() {
        // Find a value whose signature contains '+' and '/'; the golden
        // vector already covers one such signature, but assert the
        // decode path explicitly.
        let signed = sign_cookie_value("abc123token", SECRET).unwrap();
        assert!(signed.contains("%2B") && signed.contains("%2F"), "{signed}");
        let decoded = try_decode_component(&signed);
        assert_eq!(
            verify_signed_cookie(&decoded, SECRET),
            SignedCookieValue::Verified("abc123token".to_owned())
        );
    }

    #[test]
    fn max_age_boundary_exactly_400_days_is_accepted() {
        let cookie = serialize_cookie(
            "c",
            "v",
            &CookieOptions {
                max_age_secs: Some(MAX_COOKIE_AGE_SECS),
                ..CookieOptions::default()
            },
        )
        .unwrap();
        assert!(cookie.contains("; Max-Age=34560000"), "{cookie}");
        // And the signed path also enforces the cap.
        assert!(
            serialize_signed_cookie(
                "c",
                "v",
                SECRET,
                &CookieOptions {
                    max_age_secs: Some(MAX_COOKIE_AGE_SECS + 1),
                    ..CookieOptions::default()
                },
            )
            .is_err()
        );
    }

    #[test]
    fn quote_stripping_matches_upstream_unbalanced_quotes() {
        // Verified against better-call cookies.mjs: any value starting
        // with '"' has its first AND last character stripped.
        let unbalanced = parse_cookie_header("a=\"foo");
        assert_eq!(unbalanced[0].1, "fo");
        let lone = parse_cookie_header("a=\"");
        assert_eq!(lone[0].1, "");
    }

    #[test]
    fn empty_domain_and_path_are_omitted_like_upstream_truthy_checks() {
        let cookie = serialize_cookie(
            "c",
            "v",
            &CookieOptions {
                domain: Some(String::new()),
                path: Some(String::new()),
                ..CookieOptions::default()
            },
        )
        .unwrap();
        assert_eq!(cookie, "c=v");
    }

    #[test]
    fn signature_is_44_std_base64_chars_ending_in_equals() {
        let signed = sign_cookie_value("x", SECRET).unwrap();
        let decoded = try_decode_component(&signed);
        let (_, sig) = decoded.rsplit_once('.').unwrap();
        assert_eq!(sig.len(), 44);
        assert!(sig.ends_with('='));
    }

    // ---- Set-Cookie serialization ----

    #[test]
    fn serialization_uses_upstream_attribute_order_and_casing() {
        let cookie = serialize_cookie(
            "authly.session_token",
            "tok.sig=",
            &CookieOptions {
                max_age_secs: Some(604800),
                path: Some("/".to_owned()),
                http_only: true,
                secure: true,
                same_site: Some(SameSite::Lax),
                ..CookieOptions::default()
            },
        )
        .unwrap();
        assert_eq!(
            cookie,
            "authly.session_token=tok.sig%3D; Max-Age=604800; Path=/; HttpOnly; Secure; SameSite=Lax"
        );
    }

    #[test]
    fn max_age_cap_errors_like_upstream_throw() {
        let error = serialize_cookie(
            "c",
            "v",
            &CookieOptions {
                max_age_secs: Some(MAX_COOKIE_AGE_SECS + 1),
                ..CookieOptions::default()
            },
        )
        .expect_err("over-cap Max-Age must error");
        assert_eq!(error, CookieError::MaxAgeTooLarge(MAX_COOKIE_AGE_SECS + 1));
    }

    #[test]
    fn negative_max_age_is_omitted_and_zero_is_emitted() {
        let negative = serialize_cookie(
            "c",
            "v",
            &CookieOptions {
                max_age_secs: Some(-1),
                ..CookieOptions::default()
            },
        )
        .unwrap();
        assert!(!negative.contains("Max-Age"));
        let zero = serialize_cookie(
            "c",
            "v",
            &CookieOptions {
                max_age_secs: Some(0),
                ..CookieOptions::default()
            },
        )
        .unwrap();
        assert!(zero.ends_with("Max-Age=0"));
    }

    #[test]
    fn host_and_secure_prefix_rules_are_enforced() {
        let host = serialize_cookie(
            "__Host-c",
            "v",
            &CookieOptions {
                path: None,
                domain: Some("example.com".to_owned()),
                same_site: Some(SameSite::None),
                ..CookieOptions::default()
            },
        )
        .unwrap();
        assert!(host.contains("Secure"));
        assert!(host.contains("Path=/"));
        assert!(!host.contains("Domain="));

        let secure = serialize_cookie(
            "__Secure-c",
            "v",
            &CookieOptions {
                secure: false,
                same_site: Some(SameSite::Lax),
                ..CookieOptions::default()
            },
        )
        .unwrap();
        assert!(secure.contains("Secure"));
    }

    #[test]
    fn same_site_none_forces_secure() {
        let cookie = serialize_cookie(
            "c",
            "v",
            &CookieOptions {
                secure: false,
                same_site: Some(SameSite::None),
                ..CookieOptions::default()
            },
        )
        .unwrap();
        assert!(cookie.contains("Secure"));
    }

    #[test]
    fn signed_cookie_serialization_signs_then_encodes() {
        let cookie = serialize_signed_cookie(
            "authly.session_token",
            "abc",
            SECRET,
            &CookieOptions {
                http_only: true,
                path: Some("/".to_owned()),
                max_age_secs: Some(604800),
                ..CookieOptions::default()
            },
        )
        .unwrap();
        assert!(cookie.starts_with("authly.session_token=abc."));
        assert!(cookie.contains("%3D")); // padded base64 '='
    }

    // ---- Request parsing ----

    #[test]
    fn parse_handles_better_call_semantics() {
        let cookies = parse_cookie_header("a=1; b=\"2\"; a=3; c=%41%42");
        let a_count = cookies.iter().filter(|(k, _)| k == "a").count();
        assert_eq!(a_count, 1, "first occurrence of a name wins");
        assert_eq!(cookies[0], ("a".to_owned(), "1".to_owned()));
        assert_eq!(cookies[1], ("b".to_owned(), "2".to_owned()));
        assert_eq!(cookies[2], ("c".to_owned(), "AB".to_owned()));
    }

    #[test]
    fn parse_stops_at_first_equals_and_handles_semicolon_before_equals() {
        let cookies = parse_cookie_header("junk; a=1");
        assert_eq!(cookies, vec![("a".to_owned(), "1".to_owned())]);
        // Upstream's rescan really yields an empty-name entry first:
        // after the ';' rescan the '=' found is the one right after the
        // ';' itself, so key = "" and value = "1" — faithful, not a bug.
        let tricky = parse_cookie_header("x;=1; a=2");
        assert_eq!(
            tricky,
            vec![
                ("".to_owned(), "1".to_owned()),
                ("a".to_owned(), "2".to_owned())
            ]
        );
    }

    #[test]
    fn try_decode_fail_open_matches_upstream() {
        // Invalid escape: decodeURIComponent throws; upstream returns raw.
        assert_eq!(try_decode_component("%ZZ"), "%ZZ");
        // No percent: untouched.
        assert_eq!(try_decode_component("plain"), "plain");
        // Valid: decoded.
        assert_eq!(try_decode_component("a%2Fb"), "a/b");
    }

    // ---- Session cookie resolution ----

    #[test]
    fn secure_resolution_order() {
        let config = SessionCookieConfig {
            use_secure_cookies: Some(false),
            base_url_is_https: Some(true),
            is_production: true,
            ..SessionCookieConfig::default()
        };
        assert!(!config.resolved_secure(), "explicit override wins");
        let config = SessionCookieConfig {
            base_url_is_https: Some(true),
            is_production: false,
            ..SessionCookieConfig::default()
        };
        assert!(config.resolved_secure(), "https beats production fallback");
        let config = SessionCookieConfig {
            is_production: true,
            ..SessionCookieConfig::default()
        };
        assert!(config.resolved_secure(), "production fallback");
        assert!(!SessionCookieConfig::default().resolved_secure());
    }

    #[test]
    fn cookie_names_use_authly_prefix_and_secure_prefix() {
        let insecure = SessionCookieConfig::default();
        assert_eq!(insecure.session_cookie_name(), "authly.session_token");
        assert_eq!(insecure.dont_remember_cookie_name(), "authly.dont_remember");
        let secure = SessionCookieConfig {
            use_secure_cookies: Some(true),
            ..SessionCookieConfig::default()
        };
        assert_eq!(
            secure.session_cookie_name(),
            "__Secure-authly.session_token"
        );
    }

    #[test]
    fn session_cookie_options_match_upstream_defaults() {
        let config = SessionCookieConfig::default();
        let remembered = session_cookie_options(&config, true, 604800);
        assert_eq!(remembered.max_age_secs, Some(604800));
        assert!(remembered.http_only);
        assert_eq!(remembered.same_site, Some(SameSite::Lax));
        assert_eq!(remembered.path.as_deref(), Some("/"));
        assert!(!remembered.secure);

        let dont_remember = session_cookie_options(&config, false, 604800);
        assert_eq!(dont_remember.max_age_secs, None, "browser-session cookie");
    }

    #[test]
    fn expiration_emits_max_age_zero_with_preserved_attributes() {
        let cookies = expire_session_cookie_strings(&SessionCookieConfig::default());
        assert_eq!(cookies.len(), 2);
        for cookie in &cookies {
            assert!(cookie.starts_with("authly."), "{cookie}");
            assert!(cookie.contains("; Max-Age=0"), "{cookie}");
            assert!(cookie.contains("Path=/"), "{cookie}");
            assert!(cookie.contains("HttpOnly"), "{cookie}");
            assert!(cookie.contains("SameSite=Lax"), "{cookie}");
            // Empty value: everything between '=' and the first ';' is empty.
            let value = cookie.split('=').nth(1).unwrap();
            let value = value.split(';').next().unwrap();
            assert!(value.is_empty(), "{cookie}");
        }
    }

    #[test]
    fn signed_cookie_end_to_end_via_parse() {
        // Full wire path: sign -> serialize -> parse header -> verify.
        let config = SessionCookieConfig::default();
        let signed = serialize_signed_cookie(
            &config.session_cookie_name(),
            "session-token-abc",
            SECRET,
            &session_cookie_options(&config, true, 604800),
        )
        .unwrap();
        let wire_value = signed.split('=').nth(1).unwrap().split(';').next().unwrap();
        let header = format!("{}={}", config.session_cookie_name(), wire_value);
        let parsed = parse_cookie_header(&header);
        let value = parsed
            .iter()
            .find(|(k, _)| k == "authly.session_token")
            .unwrap()
            .1
            .clone();
        assert_eq!(
            verify_signed_cookie(&value, SECRET),
            SignedCookieValue::Verified("session-token-abc".to_owned())
        );
        // Tampering the PAYLOAD (format stays valid) fails the signature.
        // (Tampering the signature's shape instead — e.g. appending a
        // byte — yields Missing via the format gate, pinned by the unit
        // tests above.)
        let tampered_payload = format!("X{}", &wire_value[1..]);
        let tampered = format!("{}={}", config.session_cookie_name(), tampered_payload);
        let parsed = parse_cookie_header(&tampered);
        let value = parsed
            .iter()
            .find(|(k, _)| k == "authly.session_token")
            .unwrap()
            .1
            .clone();
        assert_eq!(
            verify_signed_cookie(&value, SECRET),
            SignedCookieValue::InvalidSignature
        );
    }
}
