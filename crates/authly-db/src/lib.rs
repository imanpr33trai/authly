//! Storage contracts and adapters for Authly.
//!
//! This crate implements the repository contracts defined in
//! [`authly_core`] and provides adapter conformance test utilities. It
//! currently ships a thread-safe in-memory implementation intended for
//! tests and development; no SQL driver is included by design.
#![forbid(unsafe_code)]

pub mod account_memory;
pub mod memory;

pub use account_memory::InMemoryAccountRepository;
pub use memory::{InMemorySessionRepository, InMemoryUserRepository};
