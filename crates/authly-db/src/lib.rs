//! Storage contracts and adapters for Authly.
//!
//! This crate implements the repository contracts defined in
//! [`authly_core`] and provides adapter conformance test utilities. It
//! currently ships a thread-safe in-memory implementation intended for
//! tests and development; no SQL driver is included by design.
#![forbid(unsafe_code)]

pub mod memory;

pub use memory::{InMemorySessionRepository, InMemoryUserRepository};
