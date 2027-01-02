//! Framework-neutral API foundation for Authly.
//!
//! This crate owns transport-facing contracts that do not belong to any
//! web framework (see `docs/ARCHITECTURE.md` §4.2):
//!
//! - [`cookie`] — the ported signed-cookie transport: the exact
//!   better-call signed-value format (HMAC-SHA256 over the UTF-8 value,
//!   standard padded base64 signature, `value.signature` then
//!   `encodeURIComponent`), `Set-Cookie` serialization with upstream
//!   attribute ordering and caps, request-cookie parsing, and
//!   session-cookie naming/attribute resolution.
//! - [`error`] — the API error model: the ported better-call
//!   `statusCodes` table, the wire body shape `{message, code}`, and
//!   per-flow mappings from domain errors to status + code.
//!
//! Endpoint dispatch and framework adapters are deliberately NOT here
//! yet; this crate is the contract layer they will build on.
#![forbid(unsafe_code)]

pub mod cookie;
pub mod endpoints;
pub mod error;
pub mod iso;
pub mod origin;
pub mod rate_limit;
