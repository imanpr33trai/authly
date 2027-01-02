# ARCHITECTURE.md

## 1. Purpose

This document describes the intended architecture of the Rust
authentication framework being developed with Better Auth as its primary
behavioral and feature reference.

It establishes crate responsibilities, dependency direction, runtime
boundaries, core domain concepts, extension points, and the expected
flow of authentication requests.

This is a living design document. Update it when implementation
decisions materially change. Record significant decisions and their
rationale in Architecture Decision Records (ADRs).

## 2. Architectural Goals

The architecture must:

1.  Keep authentication business logic independent of web frameworks.
2.  Keep domain logic independent of concrete database drivers.
3.  Provide stable interfaces for database adapters, cryptographic
    services, and plugins.
4.  Support multiple HTTP frameworks through thin integration crates.
5.  Make security-sensitive operations explicit and testable.
6.  Support optional features without making the core depend on every
    plugin.
7.  Provide an ergonomic public API for Rust application developers.
8.  Allow compatibility behavior to be tested against Better Auth.
9.  Avoid unnecessary abstraction before there is a real use case.

## 3. High-Level Architecture

```text
Application
    |
    v
Framework Integration
(Axum / Actix / other)
    |
    v
HTTP API and Request Dispatch
    |
    v
Authentication Core
    |
    +-------------------+-------------------+
    |                   |                   |
    v                   v                   v
Database Interface   Crypto Interface    Plugin Runtime
    |                   |                   |
    v                   v                   v
Database Adapter     Crypto Providers    Optional Plugins
    |
    v
PostgreSQL / SQLite / MySQL / other
```

The diagram represents logical boundaries. It does not prescribe a
particular internal call graph or require every request to invoke every
subsystem.

## 4. Workspace and Crate Responsibilities

The workspace should be split into crates only where the boundary
provides independent value. The following is the target direction.
Concrete crate names carry the `authly-` prefix.

### Current implementation status

As of Phase 6 (Axum adapter), six crates exist:

- `authly-core` — domain types (`User`, `Session`, `Account`), IDs,
  config, typed errors, `Clock`, repository contracts, and the session /
  credential / email-password application services.
- `authly-crypto` — Argon2id password hashing (OWASP-recommended
  minimum parameters, NFKC-normalized inputs), CSPRNG token generation,
  session-token hashing, constant-time comparison.
- `authly-db` — in-memory, test-only implementations of the repository
  contracts. No database driver is wired up.
- `authly-api` — framework-neutral transport contracts: the ported
  signed-cookie format, Set-Cookie serialization/parsing, session-cookie
  resolution, the error-to-status mapping table (better-call parity),
  and the endpoint registry + dispatch over the six session endpoints
  (Phases 4-5).
- `authly-axum` — the Axum HTTP adapter (Phase 6): pure request/response
  translation over the neutral dispatcher; no auth logic.
- `authly` (facade) — re-exports the framework-neutral crates.

Not yet implemented: authly-plugin, further framework integrations,
database adapters, cookie-cache strategies, origin checking and rate
limiting (router-level, deferred with documentation), and the
non-session auth endpoints. Features listed below in this section are
target direction, not current state.

### 4.1 `authly-core`

Owns framework-independent authentication domain logic:

- User, account, session, and verification domain types.
- Authentication use cases and orchestration.
- Configuration types that belong to the core.
- Domain errors and validation rules.
- Interfaces to persistence, token, clock, and other required
  services.
- Core authorization checks.

Must not depend on Axum, Actix Web, or a concrete database driver.

### 4.2 `authly-api`

Owns framework-neutral HTTP-facing contracts and dispatch (Phase 5):

- `endpoints`: `EndpointRequest`/`EndpointResponse` neutral transport
  types and `AuthEndpoints::dispatch`, an exact `(method, path)` route
  match over the six session endpoints (get-session, sign-out,
  revoke-session, revoke-sessions, revoke-other-sessions,
  list-sessions), sandwiched by the router-level guards
  (`AuthEndpoints::with_guards`): the rate limiter runs BEFORE routing
  (unknown paths are limited but never origin-checked), the origin
  gate AFTER route matching on non-GET/OPTIONS/HEAD routes. `None`
  means "no route" — adapters map it to upstream's bare empty-body
  404. No router framework or dynamic dispatch: the route table is a
  `match`.
- `origin`: the ported origin-check algorithm and trusted-origin
  configuration (Phase 7).
- `rate_limit`: the ported rate limiter with an injectable atomic
  storage contract (Phase 7).
- `cookie`: signed-cookie format, `Set-Cookie` serialization, request
  parsing, session-cookie resolution (Phase 4).
- `error`: the ported better-call `statusCodes` table and `{message,
  code}` wire bodies with per-flow mappings (Phase 4).
- `iso`: ISO-8601 UTC date formatting for wire output.

Avoid putting authentication business rules here (session lifecycle
stays in `authly-core`). Keep framework-specific request types in
adapter crates; adapters are a separate, later phase.

### 4.3 `authly-db`

Owns persistence contracts and database metadata:

- Repository or storage traits.
- Model and schema metadata.
- Migration abstractions.
- Adapter conformance tests and shared test utilities.

It must not depend on a particular SQL driver. Concrete adapters
implement its contracts.

### 4.4 `authly-crypto`

Owns security-focused cryptographic services and their interfaces:

- Password hashing and verification.
- Secure random token generation.
- Token verifier/hash operations.
- Encryption/decryption only where required.
- Key and algorithm configuration.
- Cryptographic error types.

Prefer established, maintained cryptographic libraries. Do not implement
primitives or protocols from scratch.

### 4.5 `authly-plugin`

Owns extension contracts:

- Plugin trait and metadata.
- Plugin registry.
- Dependency validation.
- Route/schema contribution interfaces.
- Hook definitions and ordering.
- Plugin initialization and lifecycle contracts.

Keep the plugin API small and stable. Avoid exposing private core
implementation details.

### 4.6 Framework integration crates

Examples:

- `authly-axum` (implemented, Phase 6: fallback-handler mounting at a
  configurable base path, upstream base-path strip algorithm, bare-404
  dispatch mapping, `HeaderMap::append` for multiple Set-Cookie,
  Node-parity duplicate-cookie joining, method-case normalization,
  `z.coerce.boolean()`-faithful `disableRefresh` query coercion,
  1 MiB body cap, fail-closed header construction)
- `authly-actix` (not started)

Responsibilities:

- Convert framework requests into framework-neutral API requests.
- Invoke the shared dispatcher.
- Convert framework-neutral responses into framework responses.
- Integrate with framework state, extractors, middleware, and routing.
- Provide framework-specific ergonomics.

Do not implement signup, login, password verification, or session rules
separately in each adapter.

### 4.7 Feature crates

Examples:

- `authly-oauth`
- `authly-passkey`
- `authly-two-factor`
- `authly-organization`
- `authly-admin`
- `authly-api-key`

Feature crates should use stable core and plugin contracts. Keep
optional dependencies optional.

### 4.8 Database adapter crates

Examples:

- `authly-sqlx-postgres`
- `authly-sqlx-sqlite`
- `authly-sqlx-mysql`

An adapter owns driver-specific queries, row mapping, transactions, and
database error translation. It must pass the shared adapter conformance
suite.

### 4.9 Facade crate: `authly`

The facade crate provides a convenient public entry point:

- Re-export commonly used types.
- Provide the builder API.
- Offer feature-gated integrations and plugins where appropriate.
- Keep implementation in the underlying crates.

The facade should not become a second location for authentication
business logic.

## 5. Dependency Direction

Use the following rules:

1.  Domain/core contracts sit toward the center.
2.  Framework adapters depend inward on API/core contracts.
3.  Database adapters implement database contracts.
4.  Crypto providers implement crypto contracts.
5.  Plugins extend stable contracts rather than modifying core
    internals.
6.  The facade depends on and re-exports the public crates.
7.  Core must not depend on optional plugin crates.
8.  Avoid cyclic crate dependencies.

Before adding a dependency, ask:

- Which layer owns this behavior?
- Is this dependency needed by the core or only an adapter?
- Does it introduce a runtime or framework requirement?
- Can it be optional?
- Does it duplicate an existing capability?
- Is it maintained and appropriate for security-sensitive use?

## 6. Core Domain Model

The initial domain should distinguish the following concepts.

### 6.1 User

Represents the person or principal in the application.

Potential fields include:

- Stable user ID.
- Name and email.
- Email verification state.
- Creation and update timestamps.
- Framework-defined additional attributes.

Do not assume email is always the only user identifier. Make identity
and uniqueness policy configurable through explicit contracts.

### 6.2 Account

Represents an authentication identity or provider account associated
with a user.

Potential fields include:

- Stable account ID.
- User ID.
- Provider ID.
- Provider account identifier.
- Credential metadata where applicable.
- Creation and update timestamps.

Do not store provider secrets or access tokens without a defined
encryption, access-control, and retention policy.

### 6.3 Session

Represents an authenticated session.

Potential fields include:

- Stable session ID.
- User ID.
- Token verifier or hash.
- Expiration.
- Creation and update timestamps.
- Optional IP/user-agent metadata subject to privacy policy.

Define token rotation, revocation, expiration, and concurrent-session
behavior explicitly.

### 6.4 Verification

Represents a time-limited verification or recovery operation.

Potential uses:

- Email verification.
- Password reset.
- Email OTP.
- Other one-time challenges.

Each purpose must have explicit expiry, consumption, replay prevention,
and rate-limit behavior. Avoid reusing one token across unrelated
purposes.

### 6.5 Plugin-owned data

Plugins may own additional models and tables. Their schema contributions
must be namespaced or otherwise conflict-checked.

## 7. Request Lifecycle

A typical HTTP authentication request should follow this logical flow:

1.  Framework adapter receives the request.
2.  Adapter normalizes method, path, headers, cookies, query, and body.
3.  Shared dispatcher matches the endpoint.
4.  Request parsing and validation run.
5.  Authentication context is built from trusted server configuration
    and request data.
6.  Applicable middleware and hooks execute in defined order.
7.  Core use case performs domain operations through interfaces.
8.  Database work executes with documented transaction boundaries.
9.  Post-operation hooks execute according to the hook contract.
10. Response is normalized, including headers and cookie changes.
11. Framework adapter converts and returns the response.

Define which steps are skipped for public endpoints. Never trust
user-supplied identity fields as authenticated context.

## 8. Database Architecture

### 8.1 Storage contract

The storage interface should express domain operations and required
atomic operations. Avoid exposing raw driver connections throughout the
core.

Potential contract areas:

- User lookup and creation.
- Account lookup and linking.
- Session creation, lookup, update, and revocation.
- Verification creation, lookup, and consumption.
- Plugin-owned persistence operations.
- Transaction execution.

The exact trait shape should be designed after analyzing upstream
behavior and the needs of the first database adapter. Do not prematurely
create one enormous generic repository trait.

### 8.2 Transactions

Document transaction boundaries for operations such as:

- Registration with initial account/session creation.
- Account linking.
- Session rotation.
- Verification-token consumption.
- Password reset and session invalidation.
- Plugin operations that modify core and plugin-owned records.

Where possible, make one logical operation atomic. Define behavior when
an external side effect, such as sending email, cannot participate in a
database transaction. Prefer an outbox or retryable workflow when
reliability requires it.

### 8.3 Migrations

- Schema metadata must be deterministic.
- Plugin schema contributions must be collected and conflict-checked.
- Generated migrations must be reviewable.
- Never silently run destructive migrations.
- Preserve user data during upgrades.
- Test fresh installation and upgrade paths.

## 9. Cryptographic Services

Keep cryptographic operations behind narrow interfaces where doing so
improves testability and provider choice.

Expected responsibilities:

- Password hash and verify.
- Secure random bytes/token generation.
- Token verifier derivation.
- Signing and verification for features that require signed tokens.
- Encryption for secrets that must be recoverable.

Do not use one generic `Crypto` trait for unrelated operations if
smaller interfaces provide clearer contracts.

Use opaque random sessions by default unless a specific feature requires
signed tokens. Select algorithms and parameters based on security review
and maintained library guidance.

## 10. Plugin Architecture

### 10.1 Registration

Plugins are registered during builder/configuration setup. Validate the
complete plugin set before serving requests.

Validate:

- Unique plugin identifiers.
- Required plugin dependencies.
- Dependency cycles.
- Route collisions.
- Schema/table/index collisions.
- Configuration validity.
- Compatibility constraints.

### 10.2 Contributions

A plugin may contribute:

- Endpoint definitions.
- Schema metadata and migrations.
- Hooks.
- Middleware.
- Configuration validation.
- Additional domain services.
- Public helper APIs.

The core owns critical authentication invariants. Plugin contributions
must not silently bypass them.

### 10.3 Hooks

Define:

- Hook names and types.
- Before/after semantics.
- Deterministic ordering.
- Whether a hook can reject or abort an operation.
- Error propagation.
- Transaction participation.
- Timeout and cancellation behavior.
- Whether hooks may perform external I/O.

Avoid hidden global mutable registries.

## 11. HTTP Framework Integration

Framework adapters should remain thin.

An adapter should:

- Mount the shared endpoint set.
- Convert framework request data to neutral request types.
- Provide trusted application state.
- Return normalized status, headers, cookies, and body.
- Expose framework-idiomatic helpers where useful.

The framework adapter must not become the source of truth for session or
account logic.

## 12. Configuration and Builder API

The public builder should validate configuration before the service
starts.

Conceptual example:

```rust
let auth = Auth::builder()
    .database(database)
    .secret(secret)
    .base_url(base_url)
    .plugin(EmailPassword::new())
    .build()
    .await?;
```

This is illustrative, not a frozen API contract.

Configuration should distinguish:

- Required secrets.
- Public base URL and trusted origins.
- Cookie policy.
- Session policy.
- Password policy.
- Database configuration.
- Enabled plugins and their settings.
- Rate-limit policy.
- Email/notification delivery.

Never provide insecure production defaults for secrets, cookie security,
or trusted origins.

## 13. Error Architecture

Use internal typed errors and deliberate public error mapping.

Distinguish:

- Validation errors.
- Authentication failures.
- Authorization failures.
- Not found.
- Conflict.
- Rate limiting.
- Database failures.
- External provider failures.
- Internal errors.

Do not expose SQL details, secrets, stack traces, or sensitive account
state in public responses.

Keep error codes stable where compatibility requires it. Log diagnostic
context safely.

## 14. Observability

Provide structured tracing and metrics without leaking sensitive data.

Useful events include:

- Authentication attempt outcome.
- Session creation and revocation.
- OAuth callback outcome.
- Rate-limit decisions.
- Database/adapter failures.
- Plugin initialization failures.

Never log raw passwords, bearer tokens, cookies, authorization headers,
reset tokens, OTPs, or cryptographic secrets.

## 15. Compatibility Strategy

Compatibility is defined at public boundaries, not by internal code
similarity.

For each feature, record:

- Upstream behavior.
- Rust behavior.
- Compatibility status.
- Intentional differences.
- Tests proving the behavior.

Use differential tests for equivalent flows. Normalize random values and
timestamps carefully while preserving meaningful differences.

Compatibility categories:

- **Compatible:** documented behavior and tests match.
- **Partially compatible:** supported behavior has known gaps.
- **Intentional divergence:** behavior differs for a documented
  Rust/security/API reason.
- **Not implemented:** feature is not yet available.
- **Unverified:** implementation exists but compatibility evidence is
  insufficient.

## 16. Initial Implementation Order

1.  Inspect the existing Rust repository and preserve working code.
2.  Analyze Better Auth's package architecture and core request
    lifecycle.
3.  Confirm crate boundaries and dependency direction.
4.  Define user, account, session, and verification models.
5.  Define storage and cryptographic contracts.
6.  Implement password hashing and opaque session-token handling.
7.  Implement registration, login, logout, and current-session
    retrieval.
8.  Add database adapter conformance tests.
9.  Design and implement plugin registration and validation.
10. Add email verification and password recovery.
11. Add OAuth/OIDC.
12. Add two-factor and passkeys.
13. Add organizations, administration, and API keys.
14. Add CLI, framework integrations, documentation, and release tooling.

Revisit this sequence after the upstream analysis. Do not implement
every crate or feature before validating the first end-to-end flow.

## 17. Architecture Decision Records

Create an ADR for decisions that affect public APIs, crate boundaries,
security, persistence, or compatibility.

Each ADR should include:

- Title and status.
- Context/problem.
- Decision.
- Alternatives considered.
- Consequences and trade-offs.
- Security and compatibility implications.

Suggested first ADRs:

- ADR-001: Workspace and crate boundaries.
- ADR-002: Session token strategy.
- ADR-003: Database storage abstraction.
- ADR-004: Plugin registration and lifecycle.
- ADR-005: Framework-neutral request/response model.
- ADR-006: Async runtime and trait strategy.
- ADR-007: Schema and migration ownership.

## 18. Architecture Acceptance Criteria

The architecture is ready for the first full feature implementation
when:

- Crate responsibilities and dependency direction are documented.
- The core can be compiled without Axum or Actix dependencies.
- A database adapter can implement the storage contract without core
  changes.
- Crypto operations are isolated and testable.
- Plugin registration can detect duplicate IDs and route/schema
  conflicts.
- A framework adapter can invoke the same core use cases as another
  adapter.
- The first end-to-end registration/login/session flow can be tested.
- Security-sensitive defaults and trust boundaries are documented.

## 19. Guiding Principle

Build a Rust-native architecture around stable behavioral contracts.

Do not reproduce TypeScript implementation details merely because they
exist upstream. Understand the behavior, choose the smallest sound Rust
abstraction, test it against the compatibility contract, and document
every intentional difference.
