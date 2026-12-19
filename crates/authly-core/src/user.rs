//! The user domain model.

use serde::{Deserialize, Serialize};

use crate::ids::UserId;

/// A user of the application.
///
/// Field set mirrors the Better Auth `user` table (`id`, `name`, `email`,
/// `emailVerified`, `image`, `createdAt`, `updatedAt`) so that JSON
/// serialization is shape-compatible with upstream; parity is not yet
/// verified against a pinned upstream test suite.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct User {
    /// Unique identifier of the user.
    pub id: UserId,
    /// Display name.
    pub name: String,
    /// Email address, used as a login identifier.
    pub email: String,
    /// Whether the email address has been verified.
    pub email_verified: bool,
    /// Optional avatar image URL.
    pub image: Option<String>,
    /// Creation time as Unix seconds.
    pub created_at: i64,
    /// Last update time as Unix seconds.
    pub updated_at: i64,
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn sample_user() -> User {
        User {
            id: UserId::generate(),
            name: "Test User".to_owned(),
            email: "test@example.com".to_owned(),
            email_verified: false,
            image: None,
            created_at: 1_700_000_000,
            updated_at: 1_700_000_000,
        }
    }

    #[test]
    fn serializes_with_camel_case_keys() {
        let json = serde_json::to_value(sample_user()).unwrap();
        let obj = json.as_object().unwrap();
        for key in [
            "id",
            "name",
            "email",
            "emailVerified",
            "createdAt",
            "updatedAt",
        ] {
            assert!(obj.contains_key(key), "missing key {key}");
        }
        assert!(!obj.contains_key("email_verified"));
    }

    #[test]
    fn json_roundtrip_preserves_user() {
        let user = sample_user();
        let json = serde_json::to_string(&user).unwrap();
        let back: User = serde_json::from_str(&json).unwrap();
        assert_eq!(back, user);
    }
}
