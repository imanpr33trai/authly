# Contributing to Authly

Thank you for considering a contribution. Authly is an authentication
framework, so changes are held to a high bar: security, correctness, and
verified behavior come first.

## Ground rules

1. Read [CLAUDE.md](CLAUDE.md) — it is the operating contract for all
   contributors — plus the relevant documents in [docs/](docs/),
   especially [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md),
   [docs/SECURITY.md](docs/SECURITY.md), and
   [docs/COMPATIBILITY.md](docs/COMPATIBILITY.md).
2. Never commit secrets, credentials, tokens, or generated build
   artifacts.
3. Keep core logic independent of web frameworks and database drivers.
4. Do not implement cryptographic primitives; use reviewed crates behind
   the `authly-crypto` interfaces.
5. Never weaken a security control to make a test pass. Document any
   intentional security-driven divergence from Better Auth.

## Workflow

1. Check existing issues first; open a new issue for non-trivial work
   describing motivation, scope, acceptance criteria, and testing.
2. Create a dedicated branch from the default branch (for example
   `feat/session-issuance` or `fix/session-expiry-boundary`).
3. Make the smallest coherent change that satisfies the task.
4. Add tests for success, failure, edge cases, and security-sensitive
   behavior. Tests must be deterministic; mock clocks, email, and
   external providers.
5. Run the full quality gate locally:

   ```bash
   cargo fmt --all -- --check
   cargo clippy --workspace --all-targets --all-features -- -D warnings
   cargo test --workspace --all-features
   cargo build --workspace --all-features
   ```

6. Update documentation: feature status in
   [docs/FEATURE_MAPPING.md](docs/FEATURE_MAPPING.md), parity evidence in
   [docs/COMPATIBILITY.md](docs/COMPATIBILITY.md), and architecture or
   security docs when boundaries or threat model change.
7. Open a pull request into the repository's default branch, link the
   issue, and describe implementation notes, tests, compatibility
   status, and remaining limitations. A maintainer reviews and merges;
   PRs are never merged by their author.

## Porting Better Auth behavior

When a change reproduces upstream behavior:

1. Identify the feature ID in
   [docs/FEATURE_MAPPING.md](docs/FEATURE_MAPPING.md) and the pinned
   upstream commit.
2. Capture the externally observable contract (routes, request/response
   shapes, status codes and errors, headers, cookies, persistence
   effects, configuration defaults, hook ordering) from the upstream
   source and tests — not from the feature name.
3. Implement idiomatically in Rust within Authly's architecture.
4. Record compatibility status honestly; unverified parity stays
   `unverified`.

## Code style

- Idiomatic Rust, edition 2024. `forbid(unsafe_code)` everywhere.
- Typed errors via `thiserror`; `Result` for recoverable failures; no
  `unwrap`/`expect` in production paths.
- Public APIs documented; keep surfaces small and stable.
- Conventional-style commit messages (`feat(core): …`, `fix(db): …`).
