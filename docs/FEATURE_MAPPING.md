# FEATURE_MAPPING.md

## 1. Purpose

This file tracks the work required to map Better Auth's public features
and observable behavior to the Rust implementation.

It is a planning and verification document, not a claim that the listed
Rust features already exist. Update statuses only when implementation
and tests meet the acceptance criteria.

## 2. Upstream Baseline

- Upstream repository: https://github.com/better-auth/better-auth
- Main package: `packages/better-auth`
- Core package: `packages/core`
- Documentation: `https://www.better-auth.com/docs`
- Plugin catalog: `https://www.better-auth.com/docs/plugins`

The upstream package layout and feature catalog evolve. The current
package manifest should be inspected before each major mapping update.
At the time this document was prepared, the published package manifest
identified Better Auth version `1.7.30` and exposed core, client, API,
database, adapter, integration, and plugin entry points.

Local upstream reference checkout: `/workspace/projects/better-auth`,
pinned to commit `52fab016a7663af0c6f312fa9ecabcb91f57e316`
(2026-12-19). Until a differential test harness exists, no behavior
is considered verified against upstream; statuses below reflect
implementation progress only.

### 2.1 Important upstream source areas

Treat these as starting locations to verify in the checked-out upstream
repository:

---

Upstream area What to inspect

---

`packages/better-auth/src/auth/` Auth construction and
initialization

`packages/better-auth/src/api/` API exports and endpoint
composition

`packages/better-auth/src/db/` Database abstraction, schema,
migration helpers

`packages/better-auth/src/adapters/` Built-in adapter integrations

`packages/better-auth/src/plugins/` First-party plugin implementations

`packages/better-auth/src/oauth2/` OAuth-related utilities and flows

`packages/better-auth/src/crypto/` Cryptographic helpers

`packages/better-auth/src/cookies/` Cookie behavior and utilities

`packages/better-auth/src/client/` Client API and client plugin
behavior

`packages/better-auth/src/integrations/` Framework/runtime integrations

`packages/core/` Shared core contracts and
implementation

`packages/better-auth/test/` and package Unit, integration, adapter, and
test directories regression tests

`docs/content/docs/` Publicly documented behavior
------------------------------------------------------------------------------

These paths are repository investigation targets, not guaranteed exact
locations for every feature. Locate actual symbols and tests in the
pinned upstream checkout before recording a source mapping as verified.

## 3. Status Definitions

Use exactly these status labels:

- **Not started** --- no meaningful source analysis or Rust
  implementation.
- **Analyzing** --- upstream source, behavior, and tests are being
  studied.
- **Specified** --- behavior contract and Rust design are documented.
- **In progress** --- implementation is underway.
- **Implemented** --- code exists, but acceptance evidence is
  incomplete.
- **Verified** --- required tests pass and behavior is documented.
- **Partially compatible** --- some behavior is implemented with known
  gaps.
- **Intentional divergence** --- a documented Rust/security/product
  decision differs from upstream.
- **Blocked** --- work cannot proceed until a dependency or decision
  is resolved.
- **Out of scope** --- explicitly not planned for this project.

Initial status for all features is **Not started** unless the repository
already contains working code. Inspect the existing Rust repository
before changing a status.

## 4. Core Authentication Feature Map

---

ID Better Auth capability Upstream Rust target Priority Status
investigation  
target

---

CORE-001 Auth instance Main package `auth-core`, P0 Not started
construction/configuration auth entry facade `auth`  
points and  
config types

CORE-002 User model and custom fields Core user `auth-core`, P0 Not started
schema/types `auth-db`  
and database  
schema

CORE-003 Account model and identity Account schema `authly-core`, P0 Implemented
linking and account `authly-db`   (model, repository,
operations   credential service;
   HTTP layer pending)

CORE-004 Email/password signup Signup `authly-core`, P0 Implemented
endpoint, `authly-api`   (application
validation,   service; HTTP
hooks, tests   layer pending)

CORE-005 Email/password signin Signin `authly-core`, P0 Implemented
endpoint, `authly-api`   (application
credential   service; HTTP
verification,   layer pending)
tests

CORE-006 Password hashing and Password `authly-crypto` P0 Intentional
verification utilities and   divergence
configuration (Argon2id vs
upstream scrypt,
COMPAT-001; NFKC
normalization ported
and verified against
@better-auth/utils
0.5.3)

CORE-007 Session creation Session `authly-core`, P0 Implemented
service, `authly-db`   (domain
persistence,   service; HTTP
cookies   layer pending)

CORE-008 Current session retrieval Session lookup `auth-core`, P0 Not started
and request `auth-api`  
context

CORE-009 Session expiration Expiration `authly-core`, P0 Implemented
rules and `authly-db`   (strict `<`
cleanup   boundary,
behavior   verified against
   upstream source)

CORE-010 Session revocation/signout Signout and `authly-core`, P0 Implemented
revoke `authly-db`   (domain
operations   service; HTTP
   layer pending)

CORE-011 Cookie generation and Cookie `authly-api`, P0 Implemented
parsing utilities and framework   (format verified
tests adapters   from pinned
   better-call source;
   HTTP surface pending)

CORE-012 Email verification Verification `auth-core`, P1 Not started
endpoints, `auth-db`,  
token model, notification  
hooks interface

CORE-013 Password reset Reset `auth-core`, P1 Not started
endpoints, `auth-db`  
token  
lifecycle,  
session  
invalidation

CORE-014 Password change Password update `auth-core`, P1 Not started
flow and `auth-db`  
session policy

CORE-015 User update/deletion User management `auth-core`, P1 Not started
endpoints and `auth-db`  
cascades

CORE-016 Multiple active sessions Session policy `auth-core`, P1 Not started
and related optional plugin  
plugin behavior

CORE-017 Rate limiting Rate-limit `auth-api`, P0 Implemented
configuration rate-limit  (`rate_limit` module: sliding
and storage provider  windows, special rules, injectable
behavior   atomic storage, 429 contract;
distributed backends pending)

CORE-018 Trusted origins/CSRF Origin checks, `auth-api`, P0 Implemented
protections cookies, CSRF adapters  (`origin` module: pattern
behavior   matching with wildcards + IPv4
   guard, trusted list, 403 bodies;
   IDNA/leading-zero IPv4 fail
   closed; env/dynamic origins
   unimplemented)

CORE-019 Error codes and response Endpoint errors `auth-api` P0 Not started
contracts and tests

CORE-020 Hooks and lifecycle Core hooks and `auth-plugin`, P1 Not started
callbacks plugin hooks `auth-core`
-------------------------------------------------------------------------------------------------

## 5. Database and Adapter Feature Map

Better Auth exposes database and adapter functionality through its
database package and adapter entry points. The Rust project should map
behavior, not reproduce Kysely or TypeScript adapter internals.

---

ID Capability Upstream investigation target Rust target Priority Status

---

DB-001 Database `packages/better-auth/src/db/`, `auth-db` P0 Not started
abstraction core storage types  
contract

DB-002 Schema/model Schema definitions and model `auth-db` P0 Not started
metadata customization

DB-003 PostgreSQL support SQL adapter behavior and tests `auth-sqlx-postgres` P0 Not started

DB-004 SQLite support SQL adapter behavior and tests `auth-sqlx-sqlite` P1 Not started

DB-005 MySQL support SQL adapter behavior and tests `auth-sqlx-mysql` P1 Not started

DB-006 Prisma integration Prisma adapter contract and Optional Prisma-related P2 Not started
parity schema generation tooling/integration

DB-007 Drizzle integration Drizzle adapter contract and Optional schema/tooling P2 Not started
parity schema generation integration

DB-008 MongoDB support Mongo adapter behavior and tests Future Mongo adapter crate P2 Not started

DB-009 In-memory/test Memory adapter behavior Test adapter P0 Not started
adapter

DB-010 Migrations/schema Migration helpers and CLI `auth-cli`, `auth-db` P1 Not started
generation behavior

DB-011 Transactions Transaction use in core `auth-db` P0 Not started
operations and adapters

DB-012 Custom table/field Schema customization behavior `auth-db` P1 Not started
names

DB-013 Adapter conformance Upstream adapter tests and shared `tests/adapter-conformance` P0 Not started
tests semantics
-----------------------------------------------------------------------------------------------------------------------

## 6. Social Login, OAuth, and Identity Providers

Separate generic protocol behavior from provider-specific configuration.
OAuth 2.0 and OpenID Connect must use established Rust libraries and
have protocol-specific security tests.

---

ID Capability Upstream Rust target Priority Status
investigation  
target

---

OAUTH-001 OAuth 2.0 OAuth `auth-oauth` P1 Not started
authorization flow utilities,  
state, PKCE,  
callbacks

OAUTH-002 OpenID Connect OIDC discovery, `auth-oauth` P1 Not started
ID token  
validation,  
nonce

OAUTH-003 Google provider Provider Provider P1 Not started
config, scopes, module/plugin  
profile  
mapping, tests

OAUTH-004 GitHub provider Provider Provider P1 Not started
config, profile module/plugin  
mapping, tests

OAUTH-005 Discord provider Provider config Provider P2 Not started
and profile module/plugin  
mapping

OAUTH-006 Other social Current Provider P2 Not started
providers upstream social modules  
provider  
catalog

OAUTH-007 Generic OAuth Generic OAuth `auth-oauth` / P1 Not started
provider plugin and docs plugin

OAUTH-008 Account linking Existing `auth-core`, P1 Not started
account `auth-oauth`  
matching and  
linking rules

OAUTH-009 Token refresh and Provider token `auth-oauth` P1 Not started
revocation lifecycle

OAUTH-010 OAuth OAuth proxy Optional plugin P3 Not started
proxy/development plugin behavior  
callback support
---------------------------------------------------------------------------------------

## 7. First-Party Plugin Feature Map

The upstream plugin catalog contains many optional capabilities and
changes over time. This table is a planning baseline, not an exhaustive
or permanent list. Re-check the current official plugin catalog and
package exports before each release.

### 7.1 Authentication plugins

---

ID Upstream Rust target Priority Status
plugin/capability

---

PLUG-AUTH-001 Two-factor `auth-two-factor` P1 Not started
authentication

PLUG-AUTH-002 Passkey/WebAuthn `auth-passkey` P1 Not started

PLUG-AUTH-003 Magic link `auth-magic-link` P1 Not started

PLUG-AUTH-004 Email OTP `auth-email-otp` P1 Not started

PLUG-AUTH-005 Phone number `auth-phone` P2 Not started
authentication

PLUG-AUTH-006 Anonymous `auth-anonymous` P2 Not started
authentication

PLUG-AUTH-007 Username `auth-username` P1 Not started
authentication

PLUG-AUTH-008 Google One Tap `auth-one-tap` P3 Not started

PLUG-AUTH-009 Generic OAuth `auth-oauth` P1 Not started

PLUG-AUTH-010 Multi-session `auth-multi-session` P2 Not started

PLUG-AUTH-011 Device `auth-device-authorization` P2 Not started
authorization

PLUG-AUTH-012 Sign in with Optional `auth-siwe` P3 Not started
Ethereum (SIWE)

PLUG-AUTH-013 Last login method `auth-last-login` P3 Not started
-----------------------------------------------------------------------------------------------

### 7.2 Authorization and organization plugins

---

ID Upstream Rust target Priority Status
plugin/capability

---

PLUG-AUTHZ-001 Admin `auth-admin` P1 Not started

PLUG-AUTHZ-002 Access `auth-access` P1 Not started
control/permissions

PLUG-AUTHZ-003 Organizations `auth-organization` P1 Not started

PLUG-AUTHZ-004 Teams and memberships `auth-organization` P2 Not started

PLUG-AUTHZ-005 Invitations `auth-organization` P2 Not started
------------------------------------------------------------------------------------------

### 7.3 API, token, and security plugins

---

ID Upstream Rust target Priority Status
plugin/capability

---

PLUG-API-001 API keys `auth-api-key` P1 Not started

PLUG-API-002 JWT `auth-jwt` P2 Not started

PLUG-API-003 Bearer token `auth-bearer` P2 Not started

PLUG-API-004 One-time token `auth-one-time-token` P2 Not started

PLUG-API-005 CAPTCHA integration `auth-captcha` P2 Not started

PLUG-API-006 Password breach `auth-password-check` P3 Not started
checking

PLUG-API-007 OpenAPI generation `auth-openapi` P2 Not started

PLUG-API-008 Custom session Core extension/plugin P2 Not started
----------------------------------------------------------------------------------------

### 7.4 Additional upstream plugins to review

The upstream plugin catalog may also include payments, billing, AI-agent
authentication, and other integrations. Do not automatically include
every upstream plugin in the initial Rust scope. Evaluate demand,
maintenance cost, security impact, and ecosystem fit before adding it.

## 8. Client SDK and Framework Integrations

Better Auth includes client-side packages and framework integrations. A
Rust server framework may not need to reproduce every JavaScript client
SDK, but the server-side contracts and developer experience should be
considered.

---

ID Capability Rust direction Priority Status

---

SDK-001 Framework-neutral HTTP `auth-api` P0 Not started
handler

SDK-002 Axum integration `auth-axum` P0 Not started

SDK-003 Actix Web integration `auth-actix` P1 Not started

SDK-004 Poem integration Future adapter P2 Not started

SDK-005 Tower `auth-axum` or P1 Not started
middleware/extractors separate  
integration

SDK-006 Typed session Framework P0 Not started
extraction adapters

SDK-007 Rust client SDK Evaluate after P3 Not started
server API  
stabilizes

SDK-008 OpenAPI/client `auth-openapi` / P2 Not started
generation CLI

SDK-009 Examples and starter `examples/` P1 Not started
templates
-------------------------------------------------------------------------------------

## 9. CLI and Developer Experience

---

ID Capability Rust target Priority Status

---

DX-001 CLI command `auth-cli` P2 Not started
structure

DX-002 Generate database `auth-cli` P1 Not started
schema

DX-003 Generate migrations `auth-cli` P1 Not started

DX-004 Validate `auth-cli` / P1 Not started
configuration builder

DX-005 Generate `auth-cli` P2 Not started
secret/config  
templates

DX-006 Plugin `auth-cli` P3 Not started
discovery/listing

DX-007 Upgrade/migration Docs and CLI P2 Not started
guidance
-------------------------------------------------------------------------------

## 10. Compatibility and Test Mapping

For every feature ID, add links or paths to the exact upstream tests and
Rust tests once identified.

---

Test area Required coverage Rust location

---

Registration Valid, invalid, `tests/compatibility/registration/`
duplicate identity,  
validation, hooks

Login Valid/invalid `tests/compatibility/login/`
credentials, locked or  
limited attempts

Sessions Create, retrieve, `tests/compatibility/session/`
expire, rotate, revoke,
concurrent use

Cookies Attributes, `tests/compatibility/cookies/`
domain/path, secure  
policy, clearing

Password recovery Expiry, replay, `tests/compatibility/recovery/`
one-time use, session  
invalidation

Email verification Token expiry, replay, `tests/compatibility/verification/`
resend and rate limits

OAuth/OIDC State, PKCE, nonce, `tests/security/oauth/`
issuer/audience,  
callback errors

Plugins Registration, `tests/plugins/`
dependencies,  
conflicts, hooks,  
schema

Database adapters CRUD, unique `tests/adapters/`
constraints,  
transactions,  
migrations

Framework adapters Same behavior across `tests/frameworks/`
supported frameworks
-------------------------------------------------------------------------------------

A compatibility test should identify the Better Auth version/commit and
the upstream test or documentation that defines the expected behavior.

## 11. Initial Release Scope

Do not attempt to port the entire upstream plugin catalog before
publishing a reliable foundation.

### Minimum useful release (0.x)

- Core configuration and initialization.
- User/account/session domain model.
- Email/password signup and signin.
- Password hashing and verification.
- Opaque session tokens and server-side revocation.
- Cookie handling.
- Current session retrieval.
- Logout.
- PostgreSQL adapter.
- SQLite adapter if practical.
- Axum integration.
- Basic rate limiting and origin/CSRF protections.
- Integration and security tests.

### Follow-up release

- Email verification.
- Password reset/change.
- OAuth 2.0 and OIDC.
- Google and GitHub providers.
- Plugin system.
- Actix integration.
- Migration/schema tooling.

### Later releases

- Two-factor authentication.
- Passkeys.
- Organizations and administration.
- API keys.
- Additional providers and database adapters.
- CLI and ecosystem integrations.

Release scope is a proposal. Validate it against project resources and
user needs.

## 12. Feature Record Template

For each feature, maintain a detailed record using this template:

```markdown
### FEATURE-ID: Feature name

- Status: Not started
- Upstream version/commit:
- Upstream package:
- Upstream source paths:
- Upstream documentation:
- Upstream test paths:
- Rust crate/module:
- Public API:
- Endpoints:
- Request/response contract:
- Database tables and fields:
- Configuration:
- Hooks/plugin interactions:
- Security requirements:
- Compatibility tests:
- Known differences:
- Open questions:

#### Acceptance criteria

- [ ] Upstream behavior analyzed.
- [ ] Public contract documented.
- [ ] Rust design reviewed.
- [ ] Implementation complete.
- [ ] Unit tests pass.
- [ ] Integration tests pass.
- [ ] Security tests pass.
- [ ] Compatibility tests pass or divergence documented.
- [ ] Documentation updated.
```

## 13. Rules for Updating This File

- Update status in the same change that implements the feature.
- Link exact upstream files and tests after verifying them in the
  checked-out repository.
- Record the upstream version or commit used for compatibility claims.
- Split large features into smaller IDs when their behavior can be
  implemented independently.
- Do not mark a feature Verified merely because it compiles.
- Record unsupported options and intentional divergences.
- Revisit the plugin catalog periodically because upstream changes.
- Keep this file aligned with `PORTING.md`, `ARCHITECTURE.md`,
  `SECURITY.md`, and `COMPATIBILITY.md`.

## 14. Immediate Next Work

Before implementing feature code:

1.  Pin an upstream Better Auth commit for the first analysis pass.
2.  Inspect the current Rust repository and mark any existing
    capabilities accurately.
3.  Trace the signup, signin, session retrieval, and signout flows end
    to end upstream.
4.  Record exact source files, endpoint definitions, schemas, and tests
    for CORE-004 through CORE-011.
5.  Produce a Rust implementation plan for the first vertical slice.
6.  Only then begin implementation.

The first vertical slice should be a complete, tested email/password
authentication flow---not a large collection of disconnected models or
placeholder modules.
