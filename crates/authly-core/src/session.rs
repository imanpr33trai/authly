//! The session domain model.

use serde::{Deserialize, Serialize};

use crate::ids::{SessionId, UserId};

/// An authenticated session.
///
/// Mirrors the Better Auth `session` table fields, except that Authly
/// stores a **hashed** session token (`token_hash`) rather than the raw
/// token value. Storing raw session tokens would violate the project
/// security rules in `docs/SECURITY.md`; the token format itself is not
/// yet verified against upstream behavior.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Session {
    /// Unique identifier of the session.
    pub id: SessionId,
    /// Identifier of the authenticated user.
    pub user_id: UserId,
    /// Hash of the opaque session token; the raw token is never stored.
    pub token_hash: String,
    /// Expiry time as Unix seconds, inclusive.
    pub expires_at: i64,
    /// IP address the session was created from, if known.
    pub ip_address: Option<String>,
    /// User agent the session was created from, if known.
    pub user_agent: Option<String>,
    /// Creation time as Unix seconds.
    pub created_at: i64,
    /// Last update time as Unix seconds.
    pub updated_at: i64,
}

impl Session {
    /// Returns `true` if the session is expired at `now_unix` seconds.
    ///
    /// The boundary is strict: expired iff `expires_at < now`, matching
    /// upstream Better Auth (`api/routes/session.ts`: `session.session
    /// .expiresAt < new Date()`). A session is therefore still valid at
    /// the exact expiry instant.
    #[must_use]
    pub fn is_expired(&self, now_unix: i64) -> bool {
        self.expires_at < now_unix
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn session_with_expiry(expires_at: i64) -> Session {
        Session {
            id: SessionId::generate(),
            user_id: UserId::generate(),
            token_hash: "hash".to_owned(),
            expires_at,
            ip_address: None,
            user_agent: None,
            created_at: 1_000,
            updated_at: 1_000,
        }
    }

    #[test]
    fn session_is_valid_at_exact_expiry_instant_and_expired_after() {
        // Regression: upstream checks `expiresAt < now` (strict), so the
        // session must still be valid when now == expires_at.
        let session = session_with_expiry(1_500);
        assert!(!session.is_expired(1_500), "valid at exact expiry instant");
        assert!(session.is_expired(1_501), "expired one second later");
    }

    #[test]
    fn session_is_active_before_expiry() {
        assert!(!session_with_expiry(1_500).is_expired(1_499));
    }

    #[test]
    fn json_roundtrip_preserves_session() {
        let session = session_with_expiry(1_500);
        let json = serde_json::to_string(&session).unwrap();
        let back: Session = serde_json::from_str(&json).unwrap();
        assert_eq!(back, session);
        assert!(json.contains("\"userId\""));
        assert!(json.contains("\"tokenHash\""));
    }
}
