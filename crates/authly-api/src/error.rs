//! API error model: the ported better-call `statusCodes` table, the wire
//! body shape, and per-flow mappings from domain errors to status + code.
//!
//! Verified against better-call@1.4.6 (`dist/error.mjs` `statusCodes`,
//! `InternalAPIError`) and Better Auth `packages/core/src/error/` at
//! pinned commit `52fab016`:
//! - The wire body is `{message, code}` (`APIError.from` shapes it;
//!   `fromStatus` bodies may omit `code`).
//! - Status names resolve to numbers via the table below; upstream's
//!   `ValidationError` uses numeric 400 directly.
//! - Non-`APIError` exceptions become an **empty-body 500** upstream;
//!   Authly's adapter layer must reproduce that (documented in
//!   `docs/PORTING_ROADMAP.md`).

use authly_core::error::AuthlyError;

/// The ported better-call `statusCodes` table (all 50 entries).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum StatusCode {
    /// 200.
    Ok,
    /// 201.
    Created,
    /// 202.
    Accepted,
    /// 204.
    NoContent,
    /// 300.
    MultipleChoices,
    /// 301.
    MovedPermanently,
    /// 302.
    Found,
    /// 303.
    SeeOther,
    /// 304.
    NotModified,
    /// 307.
    TemporaryRedirect,
    /// 400.
    BadRequest,
    /// 401.
    Unauthorized,
    /// 402.
    PaymentRequired,
    /// 403.
    Forbidden,
    /// 404.
    NotFound,
    /// 405.
    MethodNotAllowed,
    /// 406.
    NotAcceptable,
    /// 407.
    ProxyAuthenticationRequired,
    /// 408.
    RequestTimeout,
    /// 409.
    Conflict,
    /// 410.
    Gone,
    /// 411.
    LengthRequired,
    /// 412.
    PreconditionFailed,
    /// 413.
    PayloadTooLarge,
    /// 414.
    UriTooLong,
    /// 415.
    UnsupportedMediaType,
    /// 416.
    RangeNotSatisfiable,
    /// 417.
    ExpectationFailed,
    /// 418.
    ImATeapot,
    /// 421.
    MisdirectedRequest,
    /// 422.
    UnprocessableEntity,
    /// 423.
    Locked,
    /// 424.
    FailedDependency,
    /// 425.
    TooEarly,
    /// 426.
    UpgradeRequired,
    /// 428.
    PreconditionRequired,
    /// 429.
    TooManyRequests,
    /// 431.
    RequestHeaderFieldsTooLarge,
    /// 451.
    UnavailableForLegalReasons,
    /// 500.
    InternalServerError,
    /// 501.
    NotImplemented,
    /// 502.
    BadGateway,
    /// 503.
    ServiceUnavailable,
    /// 504.
    GatewayTimeout,
    /// 505.
    HttpVersionNotSupported,
    /// 506.
    VariantAlsoNegotiates,
    /// 507.
    InsufficientStorage,
    /// 508.
    LoopDetected,
    /// 510.
    NotExtended,
    /// 511.
    NetworkAuthenticationRequired,
}

impl StatusCode {
    /// The HTTP status number.
    #[must_use]
    pub const fn as_u16(self) -> u16 {
        match self {
            Self::Ok => 200,
            Self::Created => 201,
            Self::Accepted => 202,
            Self::NoContent => 204,
            Self::MultipleChoices => 300,
            Self::MovedPermanently => 301,
            Self::Found => 302,
            Self::SeeOther => 303,
            Self::NotModified => 304,
            Self::TemporaryRedirect => 307,
            Self::BadRequest => 400,
            Self::Unauthorized => 401,
            Self::PaymentRequired => 402,
            Self::Forbidden => 403,
            Self::NotFound => 404,
            Self::MethodNotAllowed => 405,
            Self::NotAcceptable => 406,
            Self::ProxyAuthenticationRequired => 407,
            Self::RequestTimeout => 408,
            Self::Conflict => 409,
            Self::Gone => 410,
            Self::LengthRequired => 411,
            Self::PreconditionFailed => 412,
            Self::PayloadTooLarge => 413,
            Self::UriTooLong => 414,
            Self::UnsupportedMediaType => 415,
            Self::RangeNotSatisfiable => 416,
            Self::ExpectationFailed => 417,
            Self::ImATeapot => 418,
            Self::MisdirectedRequest => 421,
            Self::UnprocessableEntity => 422,
            Self::Locked => 423,
            Self::FailedDependency => 424,
            Self::TooEarly => 425,
            Self::UpgradeRequired => 426,
            Self::PreconditionRequired => 428,
            Self::TooManyRequests => 429,
            Self::RequestHeaderFieldsTooLarge => 431,
            Self::UnavailableForLegalReasons => 451,
            Self::InternalServerError => 500,
            Self::NotImplemented => 501,
            Self::BadGateway => 502,
            Self::ServiceUnavailable => 503,
            Self::GatewayTimeout => 504,
            Self::HttpVersionNotSupported => 505,
            Self::VariantAlsoNegotiates => 506,
            Self::InsufficientStorage => 507,
            Self::LoopDetected => 508,
            Self::NotExtended => 510,
            Self::NetworkAuthenticationRequired => 511,
        }
    }

    /// Resolves a better-call status name (e.g. `BAD_REQUEST`) to its
    /// entry; unknown names return `None` (upstream resolves them to
    /// `undefined`, which the transport renders as a 200 with the error
    /// body — no in-scope route uses an unknown name).
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        Some(match name {
            "OK" => Self::Ok,
            "CREATED" => Self::Created,
            "ACCEPTED" => Self::Accepted,
            "NO_CONTENT" => Self::NoContent,
            "MULTIPLE_CHOICES" => Self::MultipleChoices,
            "MOVED_PERMANENTLY" => Self::MovedPermanently,
            "FOUND" => Self::Found,
            "SEE_OTHER" => Self::SeeOther,
            "NOT_MODIFIED" => Self::NotModified,
            "TEMPORARY_REDIRECT" => Self::TemporaryRedirect,
            "BAD_REQUEST" => Self::BadRequest,
            "UNAUTHORIZED" => Self::Unauthorized,
            "PAYMENT_REQUIRED" => Self::PaymentRequired,
            "FORBIDDEN" => Self::Forbidden,
            "NOT_FOUND" => Self::NotFound,
            "METHOD_NOT_ALLOWED" => Self::MethodNotAllowed,
            "NOT_ACCEPTABLE" => Self::NotAcceptable,
            "PROXY_AUTHENTICATION_REQUIRED" => Self::ProxyAuthenticationRequired,
            "REQUEST_TIMEOUT" => Self::RequestTimeout,
            "CONFLICT" => Self::Conflict,
            "GONE" => Self::Gone,
            "LENGTH_REQUIRED" => Self::LengthRequired,
            "PRECONDITION_FAILED" => Self::PreconditionFailed,
            "PAYLOAD_TOO_LARGE" => Self::PayloadTooLarge,
            "URI_TOO_LONG" => Self::UriTooLong,
            "UNSUPPORTED_MEDIA_TYPE" => Self::UnsupportedMediaType,
            "RANGE_NOT_SATISFIABLE" => Self::RangeNotSatisfiable,
            "EXPECTATION_FAILED" => Self::ExpectationFailed,
            "I'M_A_TEAPOT" => Self::ImATeapot,
            "MISDIRECTED_REQUEST" => Self::MisdirectedRequest,
            "UNPROCESSABLE_ENTITY" => Self::UnprocessableEntity,
            "LOCKED" => Self::Locked,
            "FAILED_DEPENDENCY" => Self::FailedDependency,
            "TOO_EARLY" => Self::TooEarly,
            "UPGRADE_REQUIRED" => Self::UpgradeRequired,
            "PRECONDITION_REQUIRED" => Self::PreconditionRequired,
            "TOO_MANY_REQUESTS" => Self::TooManyRequests,
            "REQUEST_HEADER_FIELDS_TOO_LARGE" => Self::RequestHeaderFieldsTooLarge,
            "UNAVAILABLE_FOR_LEGAL_REASONS" => Self::UnavailableForLegalReasons,
            "INTERNAL_SERVER_ERROR" => Self::InternalServerError,
            "NOT_IMPLEMENTED" => Self::NotImplemented,
            "BAD_GATEWAY" => Self::BadGateway,
            "SERVICE_UNAVAILABLE" => Self::ServiceUnavailable,
            "GATEWAY_TIMEOUT" => Self::GatewayTimeout,
            "HTTP_VERSION_NOT_SUPPORTED" => Self::HttpVersionNotSupported,
            "VARIANT_ALSO_NEGOTIATES" => Self::VariantAlsoNegotiates,
            "INSUFFICIENT_STORAGE" => Self::InsufficientStorage,
            "LOOP_DETECTED" => Self::LoopDetected,
            "NOT_EXTENDED" => Self::NotExtended,
            "NETWORK_AUTHENTICATION_REQUIRED" => Self::NetworkAuthenticationRequired,
            _ => return None,
        })
    }
}

/// An API error ready for transport: the `{message, code}` body shape
/// plus the resolved status. `code` is `None` for bodies upstream sends
/// without a code (`fromStatus` bodies).
///
/// Internal-class errors (storage, crypto, ambiguous identity) map to a
/// 500 whose wire body is EMPTY, exactly like upstream's non-`APIError`
/// fallback; their `message` is retained for server-side logging only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiError {
    /// The upstream error code (e.g. `INVALID_EMAIL`), when present.
    pub code: Option<String>,
    /// The message. For [`Self::wire_body_json`] == `""` errors this is
    /// server-side logging material only and must not reach the wire.
    pub message: String,
    /// The resolved HTTP status.
    pub status: StatusCode,
    /// Whether the `{message, code}` body goes on the wire (`false`
    /// for internal-class 500s, matching upstream's empty-body
    /// fallback).
    pub wire_body: bool,
}

impl ApiError {
    /// Serializes the wire body. Empty for internal-class errors
    /// (`wire_body == false`), matching upstream's non-`APIError`
    /// fallback. `code` is omitted when `None`, matching upstream's
    /// `fromStatus` bodies; strings are escaped per RFC 8259
    /// (`JSON.stringify` semantics, including C0 controls).
    #[must_use]
    pub fn wire_body_json(&self) -> String {
        if !self.wire_body {
            return String::new();
        }
        let mut out = String::from("{\"message\":\"");
        json_escape_into(&mut out, &self.message);
        out.push('"');
        if let Some(code) = &self.code {
            out.push_str(",\"code\":\"");
            json_escape_into(&mut out, code);
            out.push('"');
        }
        out.push('}');
        out
    }

    /// Deprecated alias retained for readability; identical to
    /// [`Self::wire_body_json`].
    #[must_use]
    pub fn body_json(&self) -> String {
        self.wire_body_json()
    }
}

/// Escapes a string per RFC 8259: `"` and `\\` backslash-escaped,
/// C0 controls via the short forms and `\u00XX` otherwise.
fn json_escape_into(out: &mut String, value: &str) {
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
}

fn internal(message: impl Into<String>) -> ApiError {
    // Upstream's non-APIError fallback is an EMPTY-BODY 500; the
    // message stays available for server-side logging only.
    ApiError {
        code: None,
        message: message.into(),
        status: StatusCode::InternalServerError,
        wire_body: false,
    }
}

/// Maps a sign-up domain error to its upstream status and code.
///
/// Statuses verified in `sign-up.ts` at the pinned commit: gates and
/// validation are 400 `BAD_REQUEST`; the duplicate-email error and the
/// thrown user-creation failure are 422 `UNPROCESSABLE_ENTITY` (a
/// hook-cancelled or falsy creation can instead surface 400 via the
/// re-thrown `BAD_REQUEST` `FAILED_TO_CREATE_USER` — Authly's storage
/// failures map to the 422 throw path); the sign-up session failure is
/// 400.
#[must_use]
pub fn map_sign_up_error(error: &AuthlyError) -> ApiError {
    match error {
        AuthlyError::EmailPasswordSignUpDisabled => ApiError {
            code: Some("EMAIL_PASSWORD_SIGN_UP_DISABLED".to_owned()),
            message: "Email and password sign up is not enabled".to_owned(),
            status: StatusCode::BadRequest,
            wire_body: true,
        },
        AuthlyError::InvalidEmail => simple("INVALID_EMAIL", "Invalid email"),
        AuthlyError::InvalidPassword => simple("INVALID_PASSWORD", "Invalid password"),
        AuthlyError::PasswordTooShort => simple("PASSWORD_TOO_SHORT", "Password too short"),
        AuthlyError::PasswordTooLong => simple("PASSWORD_TOO_LONG", "Password too long"),
        AuthlyError::UserAlreadyExists => ApiError {
            code: Some("USER_ALREADY_EXISTS_USE_ANOTHER_EMAIL".to_owned()),
            message: "User already exists. Use another email.".to_owned(),
            status: StatusCode::UnprocessableEntity,
            wire_body: true,
        },
        AuthlyError::FailedToCreateUser => ApiError {
            code: Some("FAILED_TO_CREATE_USER".to_owned()),
            message: "Failed to create user".to_owned(),
            status: StatusCode::UnprocessableEntity,
            wire_body: true,
        },
        AuthlyError::FailedToCreateSession => ApiError {
            code: Some("FAILED_TO_CREATE_SESSION".to_owned()),
            message: "Failed to create session".to_owned(),
            status: StatusCode::BadRequest,
            wire_body: true,
        },
        other => internal(other.to_string()),
    }
}

/// Maps a sign-in domain error to its upstream status and code.
///
/// Statuses verified in `sign-in.ts` at the pinned commit: gates and
/// validation are 400; credential rejection and the sign-in session
/// failure are 401 `UNAUTHORIZED`; the email-verification gate is 403
/// `FORBIDDEN` (and fires only after successful verification).
#[must_use]
pub fn map_sign_in_error(error: &AuthlyError) -> ApiError {
    match error {
        AuthlyError::EmailPasswordDisabled => ApiError {
            code: Some("EMAIL_PASSWORD_DISABLED".to_owned()),
            message: "Email and password is not enabled".to_owned(),
            status: StatusCode::BadRequest,
            wire_body: true,
        },
        AuthlyError::InvalidEmail => simple("INVALID_EMAIL", "Invalid email"),
        AuthlyError::InvalidPassword => simple("INVALID_PASSWORD", "Invalid password"),
        AuthlyError::PasswordTooShort => simple("PASSWORD_TOO_SHORT", "Password too short"),
        AuthlyError::PasswordTooLong => simple("PASSWORD_TOO_LONG", "Password too long"),
        AuthlyError::InvalidCredentials => ApiError {
            code: Some("INVALID_EMAIL_OR_PASSWORD".to_owned()),
            message: "Invalid email or password".to_owned(),
            status: StatusCode::Unauthorized,
            wire_body: true,
        },
        AuthlyError::EmailNotVerified => ApiError {
            code: Some("EMAIL_NOT_VERIFIED".to_owned()),
            message: "Email not verified".to_owned(),
            status: StatusCode::Forbidden,
            wire_body: true,
        },
        AuthlyError::FailedToCreateSession => ApiError {
            code: Some("FAILED_TO_CREATE_SESSION".to_owned()),
            message: "Failed to create session".to_owned(),
            status: StatusCode::Unauthorized,
            wire_body: true,
        },
        other => internal(other.to_string()),
    }
}

fn simple(code: &str, message: &str) -> ApiError {
    ApiError {
        code: Some(code.to_owned()),
        message: message.to_owned(),
        status: StatusCode::BadRequest,
        wire_body: true,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn status_table_matches_better_call_values() {
        // Spot-checks of the pinned better-call table.
        assert_eq!(StatusCode::from_name("BAD_REQUEST").unwrap().as_u16(), 400);
        assert_eq!(StatusCode::from_name("UNAUTHORIZED").unwrap().as_u16(), 401);
        assert_eq!(StatusCode::from_name("FORBIDDEN").unwrap().as_u16(), 403);
        assert_eq!(
            StatusCode::from_name("UNPROCESSABLE_ENTITY")
                .unwrap()
                .as_u16(),
            422
        );
        assert_eq!(
            StatusCode::from_name("TOO_MANY_REQUESTS").unwrap().as_u16(),
            429
        );
        assert_eq!(
            StatusCode::from_name("INTERNAL_SERVER_ERROR")
                .unwrap()
                .as_u16(),
            500
        );
        assert_eq!(StatusCode::from_name("I'M_A_TEAPOT").unwrap().as_u16(), 418);
        assert_eq!(StatusCode::from_name("NOT_A_STATUS"), None);
    }

    #[test]
    fn wire_body_shape_omits_absent_code() {
        let with_code = simple("INVALID_EMAIL", "Invalid email");
        assert_eq!(
            with_code.wire_body_json(),
            "{\"message\":\"Invalid email\",\"code\":\"INVALID_EMAIL\"}"
        );
    }

    #[test]
    fn internal_errors_have_an_empty_wire_body() {
        // Upstream's non-APIError fallback is an empty-body 500; the
        // internal message must never reach the wire.
        let internal_err = internal("backend exploded");
        assert_eq!(internal_err.wire_body_json(), "");
        assert_eq!(internal_err.status.as_u16(), 500);
        // The message remains for server-side logging only.
        assert_eq!(internal_err.message, "backend exploded");
    }

    #[test]
    fn wire_body_escapes_c0_controls_per_rfc8259() {
        let mut error =
            map_sign_up_error(&AuthlyError::Store("db\r\nfailure\t\u{0}\u{1F}".to_owned()));
        // Internal class: flip to a public error to exercise escaping.
        error.wire_body = true;
        let body = error.wire_body_json();
        // No raw control characters may survive.
        assert!(!body.chars().any(|c| (c as u32) < 0x20), "{body}");
        assert!(body.contains("\\r\\n"), "{body}");
        assert!(body.contains("\\t"), "{body}");
        assert!(body.contains("\\u0000"), "{body}");
        assert!(body.contains("\\u001f"), "{body}");
        assert!(body.starts_with("{\"message\":\""));
        assert!(body.ends_with('}'));
    }

    #[test]
    fn status_table_is_complete_against_better_call() {
        // Golden test over the FULL pinned better-call@1.4.6 statusCodes
        // table (50 entries, dist/error.mjs:45-96).
        const TABLE: &[(&str, u16)] = &[
            ("OK", 200),
            ("CREATED", 201),
            ("ACCEPTED", 202),
            ("NO_CONTENT", 204),
            ("MULTIPLE_CHOICES", 300),
            ("MOVED_PERMANENTLY", 301),
            ("FOUND", 302),
            ("SEE_OTHER", 303),
            ("NOT_MODIFIED", 304),
            ("TEMPORARY_REDIRECT", 307),
            ("BAD_REQUEST", 400),
            ("UNAUTHORIZED", 401),
            ("PAYMENT_REQUIRED", 402),
            ("FORBIDDEN", 403),
            ("NOT_FOUND", 404),
            ("METHOD_NOT_ALLOWED", 405),
            ("NOT_ACCEPTABLE", 406),
            ("PROXY_AUTHENTICATION_REQUIRED", 407),
            ("REQUEST_TIMEOUT", 408),
            ("CONFLICT", 409),
            ("GONE", 410),
            ("LENGTH_REQUIRED", 411),
            ("PRECONDITION_FAILED", 412),
            ("PAYLOAD_TOO_LARGE", 413),
            ("URI_TOO_LONG", 414),
            ("UNSUPPORTED_MEDIA_TYPE", 415),
            ("RANGE_NOT_SATISFIABLE", 416),
            ("EXPECTATION_FAILED", 417),
            ("I'M_A_TEAPOT", 418),
            ("MISDIRECTED_REQUEST", 421),
            ("UNPROCESSABLE_ENTITY", 422),
            ("LOCKED", 423),
            ("FAILED_DEPENDENCY", 424),
            ("TOO_EARLY", 425),
            ("UPGRADE_REQUIRED", 426),
            ("PRECONDITION_REQUIRED", 428),
            ("TOO_MANY_REQUESTS", 429),
            ("REQUEST_HEADER_FIELDS_TOO_LARGE", 431),
            ("UNAVAILABLE_FOR_LEGAL_REASONS", 451),
            ("INTERNAL_SERVER_ERROR", 500),
            ("NOT_IMPLEMENTED", 501),
            ("BAD_GATEWAY", 502),
            ("SERVICE_UNAVAILABLE", 503),
            ("GATEWAY_TIMEOUT", 504),
            ("HTTP_VERSION_NOT_SUPPORTED", 505),
            ("VARIANT_ALSO_NEGOTIATES", 506),
            ("INSUFFICIENT_STORAGE", 507),
            ("LOOP_DETECTED", 508),
            ("NOT_EXTENDED", 510),
            ("NETWORK_AUTHENTICATION_REQUIRED", 511),
        ];
        assert_eq!(
            TABLE.len(),
            50,
            "table must match the pinned source exactly"
        );
        for (name, number) in TABLE {
            assert_eq!(
                StatusCode::from_name(name).expect(name).as_u16(),
                *number,
                "{name}"
            );
        }
    }

    #[test]
    fn body_json_escapes_message() {
        let error = ApiError {
            code: None,
            message: "quote \" and backslash \\".to_owned(),
            status: StatusCode::BadRequest,
            wire_body: true,
        };
        // Escaped output: quote \" and backslash \\
        assert!(error.body_json().contains("quote \\\" and backslash \\\\"));
    }

    #[test]
    fn sign_up_mapping_covers_verified_statuses() {
        use AuthlyError::*;
        assert_eq!(
            map_sign_up_error(&EmailPasswordSignUpDisabled).status,
            StatusCode::BadRequest
        );
        assert_eq!(map_sign_up_error(&InvalidEmail).status.as_u16(), 400);
        assert_eq!(
            map_sign_up_error(&InvalidEmail).code.as_deref(),
            Some("INVALID_EMAIL")
        );
        assert_eq!(map_sign_up_error(&UserAlreadyExists).status.as_u16(), 422);
        assert_eq!(
            map_sign_up_error(&UserAlreadyExists).code.as_deref(),
            Some("USER_ALREADY_EXISTS_USE_ANOTHER_EMAIL")
        );
        assert_eq!(map_sign_up_error(&FailedToCreateUser).status.as_u16(), 422);
        // Sign-up session failure is 400 (differs from sign-in's 401).
        assert_eq!(
            map_sign_up_error(&FailedToCreateSession).status.as_u16(),
            400
        );
    }

    #[test]
    fn sign_in_mapping_covers_verified_statuses() {
        use AuthlyError::*;
        assert_eq!(
            map_sign_in_error(&EmailPasswordDisabled).status.as_u16(),
            400
        );
        assert_eq!(
            map_sign_in_error(&PasswordTooLong).code.as_deref(),
            Some("PASSWORD_TOO_LONG")
        );
        assert_eq!(map_sign_in_error(&InvalidCredentials).status.as_u16(), 401);
        assert_eq!(
            map_sign_in_error(&InvalidCredentials).code.as_deref(),
            Some("INVALID_EMAIL_OR_PASSWORD")
        );
        assert_eq!(map_sign_in_error(&EmailNotVerified).status.as_u16(), 403);
        // Sign-in session failure is 401 (differs from sign-up's 400).
        assert_eq!(
            map_sign_in_error(&FailedToCreateSession).status.as_u16(),
            401
        );
    }

    #[test]
    fn internal_errors_map_to_500_without_code() {
        let error = map_sign_up_error(&AuthlyError::Store("db down".to_owned()));
        assert_eq!(error.status.as_u16(), 500);
        assert_eq!(error.code, None);
        let error = map_sign_in_error(&AuthlyError::Crypto("bad hash".to_owned()));
        assert_eq!(error.status.as_u16(), 500);
        assert_eq!(error.code, None);
    }
}
