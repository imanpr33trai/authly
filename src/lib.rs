//! # Authly
//!
//! Authly is a Rust authentication framework inspired by
//! [Better Auth](https://www.better-auth.com), implemented independently in
//! Rust. This crate is a facade that re-exports the workspace crates under
//! one namespace:
//!
//! - [`api`] — framework-neutral transport contracts: cookie transport
//!   (signed values, Set-Cookie serialization, parsing) and the
//!   error-to-status mapping table.
//! - [`core`] — framework-independent domain types, configuration, errors,
//!   and repository contracts.
//! - [`crypto`] — Argon2id password hashing, secure token generation, and
//!   constant-time comparison.
//! - [`db`] — storage adapters, including an in-memory implementation for
//!   tests and development.
//!
//! The framework is in early development. Public API surface is expected
//! to change; no Better Auth compatibility is claimed yet.
#![forbid(unsafe_code)]

pub use authly_api as api;
pub use authly_core as core;
pub use authly_crypto as crypto;
pub use authly_db as db;
