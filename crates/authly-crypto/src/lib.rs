//! Security-focused cryptographic services for Authly.
//!
//! This crate isolates cryptographic operations behind explicit interfaces:
//! password hashing and verification (Argon2id), secure random token
//! generation, and constant-time comparison of secret material.
//!
//! No primitive is implemented in this repository; all operations delegate
//! to established, reviewed crates (`argon2`, `getrandom`, `subtle`).
#![forbid(unsafe_code)]

pub mod password;
pub mod session_token;
pub mod token;

pub use password::{
    ARGON2ID_M_COST_KIB, ARGON2ID_P_COST, ARGON2ID_T_COST, Argon2PasswordHasher, PasswordHasher,
    normalize_password,
};
pub use session_token::{SESSION_TOKEN_LEN, generate_session_token, hash_session_token};
pub use token::{CryptoError, generate_token, secure_compare};
