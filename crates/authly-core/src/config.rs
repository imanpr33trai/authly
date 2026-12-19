//! Authentication configuration types.

/// Configuration for session lifetime and refresh behavior.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionConfig {
    /// Session lifetime in seconds.
    ///
    /// Provisional default of 7 days, matching Better Auth's documented
    /// `session.expiresIn` default; upstream parity is not yet verified.
    pub expires_in_secs: i64,
    /// Minimum interval between session expiry refreshes, in seconds.
    ///
    /// Provisional default of 1 day, matching Better Auth's documented
    /// `session.updateAge` default; upstream parity is not yet verified.
    pub refresh_interval_secs: i64,
    /// Freshness window in seconds.
    ///
    /// A session becomes stale once `now - created_at >= fresh_age_secs`
    /// (inclusive at the boundary), matching Better Auth's
    /// `session.freshAge` default of 1 day
    /// (`context/create-context.ts`). `0` would disable freshness
    /// checks upstream; treat negative values as invalid configuration.
    pub fresh_age_secs: i64,
}

impl Default for SessionConfig {
    fn default() -> Self {
        Self {
            expires_in_secs: 7 * 24 * 60 * 60,
            refresh_interval_secs: 24 * 60 * 60,
            fresh_age_secs: 24 * 60 * 60,
        }
    }
}

/// Top-level authentication configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthConfig {
    /// Name of the session cookie.
    ///
    /// Provisional default `authly.session_token` (renamed from Better
    /// Auth's `better-auth.session_token`); parity is not yet verified.
    pub session_cookie_name: String,
    /// Session lifetime and refresh settings.
    pub session: SessionConfig,
}

impl Default for AuthConfig {
    fn default() -> Self {
        Self {
            session_cookie_name: "authly.session_token".to_owned(),
            session: SessionConfig::default(),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn defaults_match_provisional_documented_values() {
        let config = AuthConfig::default();
        assert_eq!(config.session_cookie_name, "authly.session_token");
        assert_eq!(config.session.expires_in_secs, 7 * 24 * 60 * 60);
        assert_eq!(config.session.refresh_interval_secs, 24 * 60 * 60);
    }

    #[test]
    fn config_is_cloneable_and_comparable() {
        let a = AuthConfig::default();
        let b = a.clone();
        assert_eq!(a, b);
    }
}
