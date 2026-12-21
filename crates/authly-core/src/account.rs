//! The account domain model: a provider-linked authentication identity.
//!
//! Shape mirrors the upstream Better Auth `account` table
//! (`packages/core/src/db/schema/account.ts` at pinned commit
//! `52fab016`): `providerId`, `accountId`, `userId` (indexed, FK cascade
//! upstream), nullish OAuth token fields, and `password`, which upstream
//! documents as "only stored in the credential provider" and marks
//! `returned: false`.
//!
//! Secret fields (`password`, OAuth tokens) are excluded from
//! serialization and redacted from `Debug` output — mirrors of upstream's
//! `returned: false` plus Authly's no-secrets-in-logs rule.
//!
//! Upstream has NO unique constraint on the account table beyond the
//! primary key (and the `userId` foreign key); duplicate-prevention is a
//! flow-level responsibility. Authly keeps that shape.

use serde::{Deserialize, Serialize};

use crate::ids::{AccountId, UserId};

/// The provider identifier used for email/password credential accounts.
pub const CREDENTIAL_PROVIDER_ID: &str = "credential";

/// A provider-linked authentication identity for a user.
///
/// `Debug` is implemented manually to redact secret material; `Clone`,
/// `PartialEq`, `Eq`, `Serialize`, and `Deserialize` are derived.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Account {
    /// Primary key of the account row.
    pub id: AccountId,
    /// Identifier of the owning user.
    pub user_id: UserId,
    /// Provider identifier (e.g. [`CREDENTIAL_PROVIDER_ID`] or an OAuth
    /// provider name).
    pub provider_id: String,
    /// Provider-side subject identifier. For credential accounts this
    /// equals the user ID (upstream `findCredentialAccount` contract).
    pub account_id: String,
    /// Password hash for credential accounts; `None` otherwise. Never
    /// serialized, never deserialized from untrusted JSON (defaults to
    /// `None`), and redacted in `Debug` output.
    #[serde(skip_serializing, skip_deserializing)]
    password: Option<String>,
    /// OAuth access token, when the provider issued one. Never
    /// serialized or deserialized.
    #[serde(skip_serializing, skip_deserializing)]
    access_token: Option<String>,
    /// OAuth refresh token, when the provider issued one. Never
    /// serialized or deserialized.
    #[serde(skip_serializing, skip_deserializing)]
    refresh_token: Option<String>,
    /// OIDC ID token, when the provider issued one. Never serialized or
    /// deserialized.
    #[serde(skip_serializing, skip_deserializing)]
    id_token: Option<String>,
    /// OAuth access-token expiry as Unix seconds.
    pub access_token_expires_at: Option<i64>,
    /// OAuth refresh-token expiry as Unix seconds.
    pub refresh_token_expires_at: Option<i64>,
    /// Accumulated OAuth grant scope (comma-separated upstream).
    pub scope: Option<String>,
    /// Creation time as Unix seconds.
    pub created_at: i64,
    /// Last update time as Unix seconds.
    pub updated_at: i64,
}

impl Account {
    /// Creates a credential account (password carrier) for a user.
    ///
    /// The caller supplies the already-hashed password; plaintext
    /// passwords must never reach this type.
    #[must_use]
    pub fn new_credential(user_id: UserId, password_hash: Option<String>, now_unix: i64) -> Self {
        Self {
            id: AccountId::generate(),
            user_id,
            provider_id: CREDENTIAL_PROVIDER_ID.to_owned(),
            account_id: user_id.to_string(),
            password: password_hash,
            access_token: None,
            refresh_token: None,
            id_token: None,
            access_token_expires_at: None,
            refresh_token_expires_at: None,
            scope: None,
            created_at: now_unix,
            updated_at: now_unix,
        }
    }

    /// Returns the stored password hash, if any. Never log or serialize
    /// the returned value.
    #[must_use]
    pub fn password_hash(&self) -> Option<&str> {
        self.password.as_deref()
    }

    /// Replaces the stored password hash (a rotation or reset).
    pub fn set_password_hash(&mut self, password_hash: Option<String>) {
        self.password = password_hash;
    }

    /// Returns the stored OAuth access token, if any.
    #[must_use]
    pub fn access_token(&self) -> Option<&str> {
        self.access_token.as_deref()
    }

    /// Returns the stored OAuth refresh token, if any.
    #[must_use]
    pub fn refresh_token(&self) -> Option<&str> {
        self.refresh_token.as_deref()
    }

    /// Returns the stored OIDC ID token, if any.
    #[must_use]
    pub fn id_token(&self) -> Option<&str> {
        self.id_token.as_deref()
    }

    /// Stores or clears OAuth token material. Tokens are redacted from
    /// `Debug` and never serialized.
    pub fn set_oauth_tokens(
        &mut self,
        access_token: Option<String>,
        refresh_token: Option<String>,
        id_token: Option<String>,
    ) {
        self.access_token = access_token;
        self.refresh_token = refresh_token;
        self.id_token = id_token;
    }
}

/// Custom `Debug` that redacts secret material (password hash, OAuth
/// tokens) so account records can be logged or dumped safely.
impl std::fmt::Debug for Account {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Account")
            .field("id", &self.id)
            .field("user_id", &self.user_id)
            .field("provider_id", &self.provider_id)
            .field("account_id", &self.account_id)
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .field(
                "access_token",
                &self.access_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "refresh_token",
                &self.refresh_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("id_token", &self.id_token.as_ref().map(|_| "[REDACTED]"))
            .field("access_token_expires_at", &self.access_token_expires_at)
            .field("refresh_token_expires_at", &self.refresh_token_expires_at)
            .field("scope", &self.scope)
            .field("created_at", &self.created_at)
            .field("updated_at", &self.updated_at)
            .finish()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn account_with_password() -> Account {
        Account::new_credential(
            UserId::generate(),
            Some("$argon2id$secret".to_owned()),
            1_000,
        )
    }

    #[test]
    fn serializes_with_camel_case_and_no_secrets() {
        let mut account = account_with_password();
        account.set_oauth_tokens(
            Some("at".to_owned()),
            Some("rt".to_owned()),
            Some("it".to_owned()),
        );
        let json = serde_json::to_string(&account).unwrap();
        for secret_value in ["$argon2id$", "\"at\"", "\"rt\"", "\"it\""] {
            assert!(
                !json.contains(secret_value),
                "serialized output leaked {secret_value}: {json}"
            );
        }
        let obj = serde_json::to_value(&account).unwrap();
        let obj = obj.as_object().unwrap();
        for secret_key in ["password", "accessToken", "refreshToken", "idToken"] {
            assert!(
                !obj.contains_key(secret_key),
                "serialized output leaked key {secret_key}"
            );
        }
        for key in [
            "id",
            "userId",
            "providerId",
            "accountId",
            "scope",
            "createdAt",
            "updatedAt",
        ] {
            assert!(obj.contains_key(key), "missing key {key}");
        }
    }

    #[test]
    fn debug_output_redacts_secrets() {
        let mut account = account_with_password();
        account.set_oauth_tokens(
            Some("at".to_owned()),
            Some("rt".to_owned()),
            Some("it".to_owned()),
        );
        let dbg = format!("{account:?}");
        for secret in ["$argon2id$", "\"at\"", "\"rt\"", "\"it\""] {
            assert!(!dbg.contains(secret), "Debug output leaked {secret}: {dbg}");
        }
        assert!(dbg.contains("[REDACTED]"));
    }

    #[test]
    fn credential_account_uses_upstream_predicates() {
        let user_id = UserId::generate();
        let account = Account::new_credential(user_id, None, 1_000);
        assert_eq!(account.provider_id, CREDENTIAL_PROVIDER_ID);
        assert_eq!(account.account_id, user_id.to_string());
        assert_eq!(account.user_id, user_id);
    }

    #[test]
    fn json_roundtrip_preserves_non_secret_fields_and_drops_password() {
        let account = account_with_password();
        let json = serde_json::to_string(&account).unwrap();
        let back: Account = serde_json::from_str(&json).unwrap();
        assert_eq!(back.id, account.id);
        assert_eq!(back.provider_id, account.provider_id);
        // The hash is skipped on serialize, so it cannot survive a
        // serialization round trip by design.
        assert_eq!(back.password_hash(), None);
    }

    #[test]
    fn deserialization_cannot_inject_secret_fields() {
        let account = account_with_password();
        let json = serde_json::to_string(&account).unwrap();
        // An attacker-supplied payload carrying secret fields must not
        // populate them: skipped fields deserialize to None.
        let injected = json.replace(
            "\"providerId\":\"credential\"",
            "\"providerId\":\"credential\",\"password\":\"attacker-hash\",\"accessToken\":\"stolen\"",
        );
        let parsed: Account = serde_json::from_str(&injected).unwrap();
        assert_eq!(parsed.password_hash(), None);
        assert_eq!(parsed.access_token(), None);
        assert_eq!(parsed.refresh_token(), None);
        assert_eq!(parsed.id_token(), None);
    }
}
