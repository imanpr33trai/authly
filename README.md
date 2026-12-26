# Authly

Authly is a Rust authentication framework inspired by
[Better Auth](https://www.better-auth.com), implemented independently in
Rust. The goal is behavioral compatibility with Better Auth where
practical — ported as verified public behavior, not as translated source
code.

**Status: early development.** The workspace, foundational crates, and
CI are in place. No authentication endpoints exist yet, and no Better
Auth compatibility is claimed. See
[docs/FEATURE_MAPPING.md](docs/FEATURE_MAPPING.md) for the feature
inventory and status vocabulary.

## Project goals

- Security and correctness first; see [docs/SECURITY.md](docs/SECURITY.md)
  for the threat model and mandatory controls.
- Core authentication logic independent of web frameworks (Axum, Actix,
  …) and database drivers.
- Explicit repository/storage and cryptographic contracts at real
  boundaries.
- Compatibility claims only with evidence against a pinned upstream
  version ([docs/COMPATIBILITY.md](docs/COMPATIBILITY.md)).

## Workspace structure

```text
authly/
├── crates/
│   ├── authly-core/    # Framework-independent domain types, config, errors, repository contracts
│   ├── authly-crypto/  # Argon2id password hashing, secure token generation, constant-time compare
│   └── authly-db/      # Storage contracts; in-memory adapter for tests and development
├── examples/           # Runnable usage examples
├── docs/               # Architecture, porting workflow, feature mapping, security, compatibility
└── .github/            # CI workflow, issue and PR templates
```

The root `authly` crate is a facade re-exporting the workspace crates.
See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for crate
responsibilities, dependency direction, and the target design.

## Requirements

- Rust stable (edition 2024; MSRV 1.85). The toolchain is declared in
  `rust-toolchain.toml`.

## Build and test

```bash
cargo build --workspace --all-features
cargo test --workspace --all-features
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo fmt --all -- --check
```

## Basic usage

See [`examples/basic_auth.rs`](examples/basic_auth.rs):

```bash
cargo run --example basic_auth
```

It registers a user in the in-memory store, hashes a password with
Argon2id, verifies it, and creates an expiring session record.

## HTTP server (Axum adapter)

The framework-neutral dispatcher can be served over HTTP with the
`authly-axum` adapter (kept out of the core dependency graph):

```bash
cargo run -p authly-axum --example axum_app
curl -i http://127.0.0.1:8080/api/auth/get-session
```

The example builds the in-memory stores, generates an ephemeral
signing secret, mounts the dispatcher at the upstream default base
path (`/api/auth`), and serves the session endpoints (get-session,
sign-out, revoke-session, revoke-sessions, revoke-other-sessions,
list-sessions) with Better Auth-compatible contracts. See
`crates/authly-axum` for details and `docs/PORTING_ROADMAP.md` for
compatibility status.

```rust
use authly::crypto::password::{Argon2PasswordHasher, PasswordHasher};

let hasher = Argon2PasswordHasher::default();
let hash = hasher.hash_password("correct horse battery staple")?;
assert!(hasher.verify_password("correct horse battery staple", &hash)?);
```

## Contributing

Contributions are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) and
[CLAUDE.md](CLAUDE.md) (engineering rules for human and AI contributors
alike) before opening a pull request. Work happens on task branches with
a pull request into the repository's default branch; CI must pass before
review.

## Security reporting

Do not report vulnerabilities in public issues. See
[SECURITY.md](SECURITY.md) for responsible disclosure instructions, and
[docs/SECURITY.md](docs/SECURITY.md) for the project's security
requirements.

## Upstream reference

[Better Auth](https://github.com/better-auth/better-auth) is used as a
behavioral reference; the current reference commit is pinned in
[docs/FEATURE_MAPPING.md](docs/FEATURE_MAPPING.md). Authly is an
independent implementation in Rust and makes no compatibility claim
until verified differentially.
