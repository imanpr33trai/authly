# PORTING.md

## 1. Purpose

This document defines the engineering process for building a Rust-native
authentication framework based on the behavior, feature set, and
developer experience of [Better
Auth](https://github.com/better-auth/better-auth).

The goal is not to translate TypeScript syntax line by line. The goal is
to understand the original system, preserve its externally observable
behavior where compatibility is intended, and implement equivalent
capabilities using sound Rust abstractions.

This document is the shared contract for maintainers, contributors, and
coding agents working on the port.

## 2. Project Goals

### 2.1 Primary goals

- Provide a comprehensive, extensible authentication framework for
  Rust applications.
- Reproduce the relevant Better Auth feature set incrementally.
- Preserve documented endpoint, request, response, cookie, session,
  and error behavior where practical.
- Offer idiomatic Rust APIs, strong types, explicit error handling,
  and compile-time guarantees where useful.
- Support multiple HTTP frameworks through separate integration
  crates.
- Support multiple database engines through adapters.
- Provide a plugin system for features that extend authentication
  without requiring changes to the core.
- Make security, testing, documentation, and migration compatibility
  first-class concerns.

### 2.2 Non-goals

- Do not mechanically translate TypeScript files into Rust files.
- Do not reproduce undocumented implementation details unless they are
  necessary for compatibility.
- Do not implement cryptographic primitives or security protocols from
  scratch when established, maintained Rust libraries are available.
- Do not couple the authentication core to one HTTP framework,
  database driver, or async runtime unless a documented design
  decision requires it.
- Do not claim full Better Auth compatibility until the relevant
  compatibility tests pass.

## 3. Source of Truth and Research Rules

The upstream Better Auth repository and its official documentation are
the primary behavioral references.

Before implementing a feature:

1.  Identify the relevant upstream package and source files.
2.  Read the public documentation for the feature.
3.  Trace the request path from the public endpoint to core logic and
    persistence.
4.  Identify configuration, hooks, plugin interactions, database schema,
    and error behavior.
5.  Find and read upstream unit, integration, and end-to-end tests.
6.  Record expected behavior in the feature mapping and compatibility
    tests.
7.  Note any ambiguity or undocumented behavior instead of guessing.

Useful upstream locations include:

- Repository: https://github.com/better-auth/better-auth
- Documentation: https://www.better-auth.com/docs
- Packages and modules implementing core authentication.
- Database adapters and schema definitions.
- Plugin packages.
- Unit, integration, and end-to-end tests.

Upstream paths can change. Verify current paths and package boundaries
before relying on them.

### 3.1 Evidence hierarchy

When sources disagree, use this order:

1.  Explicitly documented public behavior.
2.  Upstream tests that establish observable behavior.
3.  Public types and endpoint definitions.
4.  Current implementation details.
5.  Assumptions inferred from names or examples.

Record conflicts in an architecture decision record or feature note. Do
not silently choose an interpretation.

## 4. Porting Principles

### 4.1 Behavior first, implementation second

Preserve public behavior where compatibility is a goal, but use
Rust-native implementation patterns.

For each feature, distinguish:

- **Compatibility contract:** behavior users can observe and rely on.
- **Internal implementation:** details that may be redesigned in Rust.
- **Intentional divergence:** a documented difference from Better
  Auth.

### 4.2 Small, reviewable increments

Port one cohesive feature at a time. Each change should include:

- Source analysis.
- A short implementation plan.
- Rust implementation.
- Unit tests.
- Integration or compatibility tests where applicable.
- Security tests for security-sensitive behavior.
- Documentation updates.
- Updated feature status.

Avoid large, unreviewable rewrites.

### 4.3 Explicit contracts

Use typed structures and traits for stable boundaries. Avoid loosely
typed maps and stringly typed interfaces when a concrete Rust type is
practical.

Use `Result<T, E>` for fallible operations. Errors must be classified
and mapped to public responses deliberately.

### 4.4 Security by design

Authentication behavior must be reviewed as security-sensitive. Do not
weaken security to imitate an unsafe upstream behavior. If a
compatibility requirement conflicts with a security requirement,
document the conflict and choose a safe behavior.

### 4.5 No speculative compatibility

Do not claim an endpoint, plugin, database adapter, or protocol is
compatible until its behavior has been tested. Mark incomplete or
intentionally unsupported behavior clearly.

## 5. Proposed Rust Workspace Boundaries

The exact crate layout may evolve, but dependencies should follow these
boundaries:

- `auth-core`: framework-independent authentication domain and
  orchestration.
- `auth-api`: endpoint definitions, request/response contracts, and
  dispatch abstractions.
- `auth-db`: database traits, schema metadata, and migration
  abstractions.
- `auth-crypto`: password hashing, secure token generation,
  verification, and cryptographic adapters.
- `auth-plugin`: plugin contracts, registry, lifecycle, hooks, and
  extension metadata.
- `auth-axum`: Axum integration.
- `auth-actix`: Actix Web integration.
- `auth-oauth`: OAuth 2.0 and OpenID Connect flows and provider
  support.
- `auth-passkey`: WebAuthn/passkey integration.
- `auth-cli`: schema generation and developer tooling.
- `auth`: convenient public facade and re-exports.
- Database adapter crates: one adapter per supported database/driver
  combination.
- Plugin crates: independently maintained optional features.

### 5.1 Dependency direction

Keep dependencies flowing inward:

- Framework adapters may depend on API and core crates.
- API/dispatch may depend on core contracts.
- Core must not depend on Axum, Actix, or a concrete database driver.
- Core should depend on database and crypto interfaces, not their
  concrete implementations.
- Plugins may depend on stable core/plugin contracts.
- Core must not require optional plugins to compile.

Document any exception before introducing it.

## 6. TypeScript-to-Rust Translation Guidance

These are conceptual mappings, not automatic rewrite rules.

---

TypeScript concept Rust approach

---

`interface` `struct`, `enum`, or trait
depending on purpose

`type` alias Rust type alias or newtype

Union type `enum`

Optional property `Option<T>`

Nullable value `Option<T>` when nullability is the
intended meaning

`Promise<T>` `async fn -> T` or a future

Thrown exception `Result<T, E>`

Generic function Rust generics and trait bounds

Runtime plugin object Trait object or generic extension
point

Callback Closure, function pointer, or boxed
callback

`Record<K, V>` `HashMap<K, V>` or a more specific
map

`undefined` Usually absence; model explicitly
rather than conflating with `null`

Runtime schema validation Typed deserialization plus explicit
validation

Module singleton Explicit shared state with
documented ownership

Middleware Framework adapter middleware or
framework-independent hook
-----------------------------------------------------------------------

### 6.1 Ownership and concurrency

- Prefer owned values at public async boundaries when that simplifies
  lifetimes.
- Use `Arc` for shared immutable or synchronized state where
  appropriate.
- Use `Mutex`/`RwLock` only when required; do not add locks without a
  concurrency model.
- Avoid holding synchronous locks across `.await`.
- Make `Send` and `Sync` requirements explicit for plugin and adapter
  contracts.
- Do not use `'static` bounds indiscriminately to silence lifetime
  errors.

### 6.2 Async design

- Use async traits or boxed futures only where object safety or
  dynamic dispatch requires them.
- Keep runtime-specific types out of core contracts where possible.
- Document cancellation behavior for operations that may be
  interrupted.
- Ensure database transactions and security-sensitive state changes
  have clear atomicity semantics.

## 7. Authentication and Security Requirements

These requirements apply across all features.

### 7.1 Passwords

- Use a maintained password-hashing implementation such as Argon2id
  with reviewed parameters.
- Never store plaintext passwords or reversible password encryption.
- Use unique salts through the password-hashing library.
- Support safe parameter upgrades when appropriate.
- Avoid leaking whether an account exists through error messages or
  timing where practical.
- Test malformed hashes, incorrect passwords, and parameter migration.

### 7.2 Sessions and tokens

- Define session lifetime, expiration, rotation, revocation, and
  concurrent-session behavior.
- Use cryptographically secure randomness for opaque tokens.
- Store only a verifier or cryptographic hash of bearer session
  secrets where the design permits.
- Compare secrets using appropriate constant-time mechanisms.
- Enforce expiration and revocation server-side.
- Treat cookies as credentials and set appropriate `HttpOnly`,
  `Secure`, and `SameSite` attributes.
- Define behavior for proxy/TLS termination and trusted host
  configuration.
- Do not use JWTs for every session by default. Select opaque sessions
  or signed tokens based on explicit requirements.
- If JWTs are supported, validate algorithm, issuer, audience, expiry,
  not-before, key rotation, and permitted token types.

### 7.3 OAuth and OpenID Connect

- Use established protocol libraries.
- Validate `state` and use PKCE where applicable.
- Validate redirect URIs strictly.
- Validate OIDC issuer, audience, signature, nonce, and time claims.
- Prevent account-linking vulnerabilities and unintended identity
  takeover.
- Never trust profile claims without validating the provider response.

### 7.4 WebAuthn and passkeys

- Use a maintained WebAuthn implementation.
- Validate challenge, origin, relying-party ID, credential ownership,
  and signature.
- Define credential lifecycle, counter handling, and recovery
  behavior.
- Test replay and cross-origin scenarios.

### 7.5 General security

- Validate input at trust boundaries.
- Use parameterized database queries.
- Protect state-changing browser requests against CSRF where
  applicable.
- Apply rate limits to login, registration, verification, reset, and
  other abuse-sensitive endpoints.
- Avoid logging passwords, tokens, authorization headers, secrets, or
  sensitive personal data.
- Use generic public errors where detailed errors would expose
  sensitive account state.
- Review dependencies and advisories regularly.
- Document the threat model and trust boundaries.

## 8. Database and Persistence Rules

- Keep domain behavior independent of a specific database engine.
- Define repository/adapter contracts around required operations, not
  around one driver's API.
- Use transactions for operations that must update related records
  atomically.
- Specify unique constraints and indexes as part of the schema
  contract.
- Define deletion, cascading, and retention behavior explicitly.
- Make migrations deterministic and reviewable.
- Do not silently alter user-owned schemas.
- Support custom fields without allowing arbitrary unsafe SQL or
  schema injection.
- Test adapters against the same conformance suite.

For each model or table, document fields, types, nullability, defaults,
indexes, unique constraints, relations, and migration behavior.

## 9. Plugin System Rules

The plugin system is a core architectural boundary and must be designed
before a large number of plugins are ported.

A plugin may contribute, where supported:

- Configuration.
- Routes/endpoints.
- Database schema and migrations.
- Hooks.
- Middleware.
- User/account/session fields.
- Background or lifecycle behavior.
- Public types and helper APIs.

### 9.1 Plugin contract

Every plugin must have:

- A stable unique identifier.
- Explicit configuration.
- Declared dependencies and compatibility requirements.
- Deterministic registration behavior.
- Defined initialization and shutdown behavior if needed.
- Defined error behavior.
- Tests for registration, conflicts, and execution.

### 9.2 Plugin safety

- Reject duplicate plugin IDs.
- Detect missing dependencies and dependency cycles.
- Detect route and schema conflicts at build/initialization time.
- Define hook ordering and whether hooks may abort an operation.
- Define transaction boundaries for hooks.
- Prevent plugins from bypassing core authorization checks
  unintentionally.
- Do not execute arbitrary plugin code from untrusted sources.
- Keep optional plugins optional.

## 10. HTTP and Public API Compatibility

For every endpoint, record:

- HTTP method and path.
- Authentication requirements.
- Required and optional headers.
- Request body and query parameters.
- Validation rules.
- Success status and response body.
- Error statuses and error body.
- Cookie creation, update, and deletion behavior.
- Rate-limit behavior.
- Database side effects.
- Hooks and plugin interactions.

Use framework adapters to translate framework requests into
framework-independent request/context types and translate responses
back.

Do not duplicate authentication business logic in Axum and Actix
adapters.

## 11. Testing Strategy

Testing is required for every ported feature.

### 11.1 Test layers

1.  **Unit tests:** domain logic, validation, token handling, state
    transitions.
2.  **Adapter tests:** database and framework adapter conformance.
3.  **Integration tests:** complete flows through HTTP and persistence.
4.  **Compatibility tests:** compare observable behavior with upstream
    Better Auth.
5.  **Security tests:** abuse cases, invalid inputs, replay, revocation,
    and boundary conditions.
6.  **Regression tests:** every discovered bug gets a focused test.

### 11.2 Differential testing

Where practical, run equivalent scenarios against the upstream
TypeScript implementation and the Rust implementation.

Compare:

- Status codes.
- Response JSON structure and documented values.
- Headers and cookie attributes.
- Database state and relationships.
- Session lifecycle.
- Error behavior.
- Redirect behavior.
- Observable plugin behavior.

Normalize intentionally variable values such as timestamps, random
tokens, generated IDs, and password hashes. Do not normalize away
meaningful security differences.

### 11.3 Test fixtures

- Use isolated databases or uniquely namespaced test data.
- Avoid depending on external OAuth providers in ordinary CI.
- Use deterministic clocks and test randomness only through safe test
  abstractions.
- Keep test secrets separate from production secrets.
- Test concurrent requests and transaction rollback.
- Ensure tests do not print secrets.

### 11.4 Definition of done

A feature is complete only when:

- Its upstream behavior has been analyzed.
- Its compatibility contract is documented.
- The implementation follows workspace boundaries.
- Unit and integration tests pass.
- Relevant security tests pass.
- Public API and configuration are documented.
- Database changes have migration coverage.
- Known divergences are recorded.
- The feature mapping status is updated.

## 12. AI-Assisted Porting Workflow

AI coding agents may help analyze, implement, test, and review features.
They must follow the same repository contracts as human contributors.

For each feature, use this sequence:

1.  **Analyze:** inspect upstream source, documentation, schemas, and
    tests.
2.  **Specify:** write a concise behavior and compatibility
    specification.
3.  **Design:** identify Rust types, traits, crate boundaries, and error
    paths.
4.  **Plan:** list files to change and tests to add.
5.  **Implement:** work on one cohesive feature.
6.  **Test:** run formatting, linting, unit, integration, and
    compatibility tests.
7.  **Review:** use an independent review pass for correctness and
    security.
8.  **Document:** update API docs, feature mapping, and known
    divergences.
9.  **Integrate:** merge only after checks pass.

### 12.1 Agent constraints

- Read `PORTING.md` and `ARCHITECTURE.md` before making architectural
  changes.
- Do not invent upstream behavior. Cite source paths or tests in
  implementation notes.
- Do not change public contracts without documenting the reason.
- Do not introduce a new dependency without explaining why it is
  needed.
- Do not rewrite unrelated modules while implementing a feature.
- Do not suppress compiler, Clippy, or test failures to make a task
  appear complete.
- Do not mark a feature complete based only on successful compilation.
- Do not make security-sensitive design decisions without documenting
  the threat and rationale.

### 12.2 Suggested task prompt

Use a feature-specific task prompt such as:

> Analyze the upstream Better Auth implementation for \[FEATURE\]. Read
> its documentation, source code, schemas, and tests. Do not modify code
> yet. Produce a behavior specification covering endpoints,
> configuration, request/response behavior, persistence, hooks, errors,
> security properties, and edge cases. Identify the exact upstream
> source files and tests supporting each finding. Then propose an
> idiomatic Rust design that follows PORTING.md and the existing
> architecture. List uncertainties and intentional compatibility
> decisions.

After the analysis is reviewed, assign implementation as a separate
task.

## 13. Documentation and Tracking Files

Maintain these project documents:

- `PORTING.md`: this process and its engineering rules.
- `ARCHITECTURE.md`: crate boundaries, dependency direction, and major
  design decisions.
- `FEATURE_MAPPING.md`: upstream-to-Rust feature mapping and status.
- `SECURITY.md`: threat model, security controls, reporting, and
  review process.
- `COMPATIBILITY.md`: supported compatibility contracts and known
  divergences.
- `CHANGELOG.md`: user-visible changes.
- Architecture Decision Records (ADRs): significant decisions and
  their rationale.

Keep documentation synchronized with implementation. A document that no
longer reflects the code is a defect.

## 14. Initial Milestones

Recommended sequence:

1.  Inspect the current Rust repository and preserve useful existing
    work.
2.  Analyze Better Auth's package and runtime architecture.
3.  Establish crate boundaries and dependency direction.
4.  Define user, account, session, and verification domain models.
5.  Define database and crypto interfaces.
6.  Implement password hashing and secure opaque session tokens.
7.  Implement email/password registration, login, logout, and session
    retrieval.
8.  Add database adapter conformance tests.
9.  Design and validate the plugin system.
10. Add account recovery and email verification.
11. Add OAuth/OIDC.
12. Add two-factor authentication and passkeys.
13. Add organizations, administration, and other advanced features.
14. Add CLI, framework integrations, documentation, and release
    automation.

This sequence is a recommended plan, not a claim about upstream
implementation order. Revisit it after source analysis.

## 15. Working Agreement

The project should optimize for:

1.  Security and correctness.
2.  Clear, stable public contracts.
3.  Maintainable Rust architecture.
4.  Compatibility with documented Better Auth behavior.
5.  Extensibility.
6.  Developer experience.
7.  Performance, measured rather than assumed.

When these goals conflict, document the trade-off and prioritize
security and correctness over superficial source-code similarity.

**The central rule: understand the upstream behavior, specify the
contract, implement it idiomatically in Rust, and prove it with tests.**
