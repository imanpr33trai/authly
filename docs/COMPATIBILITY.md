# Compatibility Contract

## 1. Purpose

This document defines how the Rust authentication framework measures and
maintains compatibility with its upstream reference implementation
(Better Auth).

The goal is behavioral compatibility at public boundaries while allowing
idiomatic Rust internals. Compatibility is not a claim that the Rust
implementation shares the upstream architecture, dependencies, or
implementation details.

**Do not claim full Better Auth compatibility until the framework has
been tested against a pinned upstream release or commit using the
procedures in this document.**

## 2. Pin the Reference

Every compatibility result must identify the exact reference being
tested.

Record these values in the repository:

---

Field Value

---

Upstream project Better Auth

Upstream version Set explicitly for each
compatibility cycle

Upstream commit Immutable commit SHA

Rust framework version Current release or commit

Rust toolchain Minimum supported and CI toolchain

Test date ISO-8601 date

Test environment Database, runtime, adapters, and
relevant configuration
-----------------------------------------------------------------------

Do not use a moving branch such as `main` as the sole compatibility
reference. A newer upstream release may change behavior; treat that as a
new compatibility target and record it separately.

Current recorded reference values (no differential tests exist yet, so
nothing is verified against this reference):

---

Field Value

---

Upstream project Better Auth

Upstream version `1.7.30` (per published package manifest)

Upstream commit `52fab016a7663af0c6f312fa9ecabcb91f57e316`
(local checkout at `/workspace/projects/better-auth`,
2026-12-19)

Rust framework version `0.1.0` (workspace, initial bootstrap)

Rust toolchain Stable 1.100.1; MSRV 1.85

Test date None yet (no differential harness)

Test environment None yet (no endpoints or adapters)

-----------------------------------------------------------------------

## 3. What Compatibility Means

Evaluate compatibility across these public contracts:

1.  **HTTP surface** --- routes, methods, query parameters, request
    bodies, content types, and response bodies.
2.  **Status and errors** --- HTTP status codes, stable error codes,
    error payload shape, and validation behavior.
3.  **Headers and cookies** --- cookie names and attributes,
    authorization headers, cache directives, redirects, and CORS
    behavior where applicable.
4.  **Authentication lifecycle** --- registration, login, logout,
    session refresh, session expiry, account linking, and revocation.
5.  **Persistence behavior** --- required tables and fields,
    relationships, migrations, transaction boundaries, and externally
    observable side effects.
6.  **Configuration semantics** --- defaults, accepted values,
    precedence, validation, and behavior when options are omitted.
7.  **Extension contracts** --- hooks, plugin registration, event
    ordering, callback inputs/outputs, and failure handling.
8.  **Provider integrations** --- OAuth/OIDC flows, callback behavior,
    scopes, state handling, and account mapping.
9.  **Client-facing behavior** --- response types and any documented SDK
    or framework-adapter contracts.
10. **Security properties** --- CSRF protections, cookie policy,
    password handling, token validation, rate limiting, and safe failure
    behavior.

Internal crate names, algorithms, and data structures do not need to
match upstream unless they are observable or explicitly part of a
supported extension contract.

## 4. Compatibility Status Vocabulary

Use one status per feature or contract, and explain the evidence behind
it.

---

Status Meaning

---

`compatible` Verified against the pinned
upstream reference for the
documented scenarios.

`partial` Core behavior matches, but one or
more documented cases are missing
or differ.

`intentional-divergence` Behavior differs deliberately, with
a documented reason and migration
guidance.

`unsupported` The feature is explicitly outside
the current support scope.

`not-implemented` The feature is in scope but has not
been implemented.

`unverified` Implementation exists, but parity
has not been established by tests.
-----------------------------------------------------------------------

Do not mark a feature `compatible` based only on matching names, types,
or documentation. Require executable evidence.

## 5. Source-of-Truth Hierarchy

When upstream behavior is unclear, investigate in this order:

1.  Tests in the pinned upstream release or commit.
2.  Public documentation and API reference for that same release.
3.  Public types and schemas exposed by the upstream package.
4.  Upstream implementation, used to resolve gaps in public
    documentation.
5.  Reproducible observations from a controlled test environment.

Record ambiguous behavior as an open compatibility question rather than
silently guessing. If sources conflict, document the conflict and the
chosen interpretation.

## 6. Contract Inventory

Every feature tracked in `FEATURE_MAPPING.md` should have a
compatibility record. Use this template:

```yaml
feature_id: CORE-LOGIN
name: Email and password login
upstream_ref: "<version-or-commit>"
status: unverified
contracts:
    - method: POST
      path: /api/auth/sign-in/email
      request_fixture: fixtures/login/request.json
      response_fixture: fixtures/login/response.json
      expected_status: 200
observable_behavior:
    - session cookie is issued
    - invalid credentials return the documented error contract
intentional_divergences: []
tests:
    - login_success
    - login_invalid_password
    - login_unknown_account
owner: "<team-or-person>"
last_verified: null
```

The example route and fixture names are illustrative. Confirm exact
upstream routes and payloads against the pinned reference before
adopting them.

For each contract, record:

- Exact method, path, and relevant headers.
- Request schema, defaults, and validation constraints.
- Success and failure response schemas.
- Cookie and header behavior.
- Persistence changes and emitted events.
- Configuration required to reproduce the behavior.
- Upstream and Rust test identifiers.
- Known divergences and their rationale.

## 7. Differential Testing

### 7.1 Test topology

Run the same scenario against two isolated systems:

- The pinned upstream implementation.
- The Rust implementation.

Use separate databases or isolated schemas. Give both systems equivalent
configuration, seeded data, provider mocks, and clock behavior wherever
practical.

A differential test should:

1.  Arrange equivalent initial state.
2.  Submit the same logical request.
3.  Capture status, headers, cookies, response body, and relevant
    database effects.
4.  Normalize only known nondeterministic values.
5.  Compare the remaining observable behavior.
6.  Report mismatches with enough context to reproduce them.

Never let one implementation read or mutate the other implementation's
database.

### 7.2 Normalize carefully

Values that may need normalization include:

- Random session identifiers and tokens.
- Timestamps generated during the test.
- Random salts and cryptographic nonces.
- Database-generated identifiers.
- Provider-specific values supplied by mocks.

Normalization must preserve meaningful semantics. For example, compare
whether a token is present, correctly scoped, and accepted by the
verifier rather than comparing two independently generated token
strings.

Do not normalize away:

- Missing security attributes on cookies.
- Different status codes or stable error codes.
- Different expiration durations.
- Missing database side effects.
- Different authorization outcomes.
- Different redirect destinations.
- Differences in validation or account state transitions.

### 7.3 JSON comparison

Compare JSON structurally rather than by whitespace or object-key order.
Preserve distinctions that are part of the contract:

- Missing property versus explicit `null`.
- String versus number.
- Empty array versus missing array.
- Boolean values.
- Array ordering, unless the contract explicitly defines the
  collection as unordered.

Keep raw captures alongside normalized comparison output to aid
debugging.

### 7.4 Cookie comparison

Parse `Set-Cookie` headers into their component attributes. Compare
cookie name, value semantics, path, domain, expiry or max-age,
`HttpOnly`, `Secure`, and `SameSite` independently. Do not treat a
cookie as compatible merely because its name matches.

## 8. Required Scenario Matrix

Build a scenario suite appropriate to the features implemented. At
minimum, plan coverage for the following areas:

---

Area Scenarios

---

Registration Valid signup, duplicate email,
invalid input, disabled
registration

Login Valid credentials, wrong password,
unknown account, locked or
rate-limited account

Session Create, retrieve, refresh, expire,
revoke, logout, multiple sessions

Password Hash/verify, change password, reset
request, reset completion, invalid
reset token

Verification Send verification, valid token,
expired token, reused token

OAuth/OIDC Start authorization, state
validation, callback
success/failure, account linking

Cookies Attributes, expiry, secure
transport, cross-site behavior

CSRF Valid request, missing token,
invalid token, origin/referrer
checks where supported

Database Fresh migration, upgrade migration,
constraints, transaction rollback

Plugins Registration, hook order, hook
failure, configuration, route
contribution

Rate limiting Threshold, reset window, shared
storage, rejected request

Adapters Request extraction, response
conversion, error propagation,
async behavior
-----------------------------------------------------------------------

Add passkey, multi-factor authentication, organizations, teams,
invitations, API keys, and other modules when they enter the supported
feature set.

## 9. Semantic Compatibility Versus Byte Equality

The framework targets semantic compatibility unless a public contract
requires exact bytes.

Examples:

- JSON object key order is generally not meaningful.
- Independently generated password hashes should not be equal; verify
  that both systems enforce equivalent password verification behavior
  and parameters where relevant.
- Random tokens should not be equal; verify their format constraints,
  lifetime, storage, and acceptance behavior.
- Timestamps may differ slightly; compare the documented time
  semantics and allowed tolerance.
- Error codes, cookie attributes, redirect targets, and documented
  response fields are usually meaningful and should be compared
  directly.

Document the comparison rule for each normalized field. Avoid broad
normalization rules that could hide regressions.

## 10. Security-Driven Divergence

Compatibility never overrides security.

If upstream behavior is unsafe, ambiguous, or incompatible with a
stronger security requirement, the Rust framework may intentionally
diverge. Examples include rejecting weak configuration, using safer
cookie defaults, enforcing stricter token validation, or preventing
insecure algorithm choices.

For every security-driven divergence:

1.  Identify the upstream behavior and pinned reference.
2.  Explain the security concern.
3.  Describe the Rust behavior.
4.  State the user-visible impact.
5.  Provide migration guidance or a safe compatibility option if
    appropriate.
6.  Add regression tests proving the safer behavior.

Never add a switch that disables a critical security control merely to
pass a parity test. Any compatibility mode must be reviewed as a
security-sensitive feature.

## 11. CI Requirements

Run compatibility checks in CI at appropriate levels:

- **Per change:** unit tests and focused contract tests for changed
  features.
- **Pull request:** relevant integration tests and fixture
  comparisons.
- **Scheduled:** broader differential suite against the pinned
  upstream reference.
- **Release candidate:** full supported scenario matrix, migration
  tests, and security regression suite.

CI output should identify:

- Pinned upstream version and commit.
- Rust commit and toolchain.
- Failed scenario and feature ID.
- Expected and actual status, headers, and normalized body.
- Database-side-effect differences where captured.
- Whether the failure is a regression, an upstream change, or an
  approved divergence.

A failing parity test must not be silenced by changing fixtures without
reviewing the upstream behavior and the contract.

## 12. Upstream Upgrade Procedure

When updating the compatibility target:

1.  Select and pin the new upstream release or commit.
2.  Review release notes and changes to public APIs, schemas, defaults,
    and security behavior.
3.  Run the existing differential suite before changing Rust code.
4.  Classify each mismatch as upstream change, Rust regression,
    previously undocumented behavior, or intentional divergence.
5.  Update contract records and fixtures with review.
6.  Implement required changes in small feature-scoped patches.
7.  Run security and migration tests.
8.  Publish the new compatibility target and known limitations.

Do not combine an upstream version bump with unrelated refactoring
unless there is a compelling reason.

## 13. Feature Acceptance Criteria

A feature may be marked `compatible` only when all applicable conditions
are met:

- [ ] Its upstream reference is pinned.
- [ ] Public request and response contracts are documented.
- [ ] Success and failure scenarios are tested.
- [ ] Cookie and header behavior is covered where relevant.
- [ ] Persistence effects and migrations are tested where relevant.
- [ ] Configuration defaults and edge cases are covered.
- [ ] Differential tests pass or approved divergences are recorded.
- [ ] Security tests pass.
- [ ] Documentation describes any user-visible limitations.
- [ ] `FEATURE_MAPPING.md` status and evidence are updated.

A feature with no differential evidence remains `unverified`, even if
its local unit tests pass.

## 14. Known Divergences Register

Maintain a table in the repository and link each entry to an issue or
design decision.

---

ID Feature Upstream Rust Reason User Status
behavior behavior impact

---

COMPAT-001 Password scrypt (N=16384, Argon2id `docs/SECURITY.md` §4 Stronger Open Verified at
hashing r=16, p=1, (m=19 MiB, mandates a memory- source level; `implemented`
dkLen=64, hex t=2, p=1, PHC password- designed KDF; no differential
`salt:key`) format) designed KDF; PHC strings tests yet
embed parameters for upgrades

COMPAT-002 Session token Raw token stored; SHA-256 hash at A database Positive Closed, `implemented` (domain
storage at rest lookups by raw token rest; lookups by compromise (session layer, Phase 1);
token hash; raw must not enable differential
token only in session replay tests pending
signed cookie

COMPAT-003 Session cookie `better-auth.session_token` `authly.session_token` Product identity; None (name is Open, provisional; to
name (with `__Secure-` (provisional) parity question not a security be revisited with cookie
prefix when secure) open control) transport (Phase 4)

COMPAT-004 Duplicate credential Duplicate rows for Duplicate credential Positive: corrupt Closed, `implemented`
rows / ambiguous (providerId, accountId) rows fail loudly state fails (domain layer,
keys are silently tolerated (AuthlyError::Ambiguous) instead of silently instead of silently Phase 2); differential
by findOne; findAccountByKey by first-match; ambiguous ambiguous tests pending
throws on >1 match keys throw (same intent
as upstream findAccountByKey)

COMPAT-005 Sign-up wraps the Compensating deletes Negative: not Negative Open, `implemented` (Phase 3);
whole flow in approximate atomic; two accepted until a must be replaced by
runWithTransaction upstream's rollback operations can persistent adapter real transactions in
(delete of user/account interleave (e.g. a with conformance Phase 6; compensation
on session failure) concurrent duplicate suite verifies tests the failure
email) between user atomicity paths
create and compensation

COMPAT-006 Signed-cookie HMAC WebCrypto subtle.verify authly_crypto::secure_compare Positive: strictly Closed, `implemented` (Phase 4)
comparison verify (timing profile constant-time compare constant-time; differential
unspecified) over WebCrypto tests pending

COMPAT-007 Cookie name prefix `better-auth.session_token` `authly.session_token` Product identity; None Open, provisional (same as
(+ `__Secure-` when (+ `__Secure-` when secure) (name is not a COMPAT-003; revisit with
secure) security control) deployment)

COMPAT-008 `get-session`/`list-sessions` `session.token` present Raw session `token` omitted Positive: raw Open, provisional (Phase 5)
response session objects from response session tokens never stored; (tokens are never persisted;
(verified: get-tables.ts only its SHA-256 hash is stored); consumers sign-in still returns the
default session schema has that read tokens from responses must token once at creation, as
no `returned: false`). change to the sign-in response. upstream)

COMPAT-009 HTTP `statusText` on error better-call sets the status Adapters cannot set Intentional, Closed, `implemented` (Phase 6)
responses (e.g. "FORBIDDEN" enum name as the reason arbitrary reason phrases (bounded, HTTP/1.1-only
as the HTTP/1.1 reason phrase; artifact; hyper/h2 normalize or
phrase). Verified in drop it; upstream's own Node
better-call to-response.mjs:127- adapter also discards it and
131; Node adapter discards it writes default phrases). on the wire). JSON bodies carry
the code; clients must not rely
on reason phrases.

COMPAT-010 WHATWG URL URL.origin applies Non-ASCII hosts and Positive and Closed, `implemented` (Phase 7)
origin normalization IDNA/punycode + leading-zero IPv4 fail closed (untrusted) (fail-closed; never
in origin matching leading-zero IPv4 fail closed rather than permissive)
normalizing (verified: new normalizing as upstream URL("010.1.1.1").host does; hosts
URL semantics; === "10.1.1.1"). would be rejected by
uppercase-host patterns upstream's zod ipv4 on the
are dead patterns (URL IPv4 path too)
side is always lowercase)

COMPAT-011 trustedOrigins env BETTER_AUTH_TRUSTED_ORIGINS Not implemented; the Positive: fewer Closed, `provisional` (Phase 7)
sources and dynamic (comma-split, NO trim) trusted list is explicit silent-trust (env; function form is a
(function) and function forms are configuration only; configurations paths follow config not env, reviewed
trustedOrigins available upstream nothing is loaded before follow-up)
from env or callbacks from the environment

COMPAT-012 rate-limit memory A process-global Map with Per-instance state mutex- Positive: no Closed, `provisional` (Phase 7)
backend scope insertion-order eviction; serialized per instance; cross-instance
100k-entry cap multi-instance deployments amplification; multi-instance MUST supply a shared requires a shared backend backend (RateLimitStorage
contract is injectable)

COMPAT-013a Wildcard separator vendored wildcard-match `*`/`?` do not cross Positive: stricter Closed, `implemented` (Phase 7)
semantics default separator=true `/` or `\\`; `**` crosses (over-limiting/over-
(`*` compiles to as segments; required rejection) ported deliberately,
[^/\\]) separators match 1+; pinned by tests against
trailing separators the executed upstream
optional transform

COMPAT-014 Fetch-Metadata and `Origin: null` + Not ported: such requests Positive: fail- Closed, `provisional` (Phase 7)
related origin-check Sec-Fetch-Site: answer 403 instead of closing (missing review before
compat shims same-origin inference, inferring the origin; inferring needs porting formCsrf cross-site the base-URL request context request-context plumbing)
navigation block, into the neutral layer)
skipOriginCheck array
form, deprecation shims

COMPAT-013 special-rule path bare startsWith over ported as-is (parity; Positive: over- Closed, `implemented` (Phase 7)
matching prefixes matching (e.g. /sign-in-evil over-limiting is harmless) limiting only ported deliberately)
is ALSO limited at 10s/3)

-----------------------------------------------------------------------

The example-only row was removed once real entries replaced it.

## 15. Relationship to Other Project Documents

- `PORTING.md` defines the porting workflow and engineering
  principles.
- `ARCHITECTURE.md` defines the Rust system boundaries and crate
  responsibilities.
- `FEATURE_MAPPING.md` tracks feature scope and implementation status.
- `SECURITY.md` defines security requirements that take precedence
  over behavioral parity.
- `COMPATIBILITY.md` defines how externally observable parity is
  specified, tested, and reported.

Update these documents together when a change affects architecture,
feature scope, security policy, or compatibility status.

## 16. Coding-Agent Task Template

Use this template when assigning a compatibility-focused implementation
task:

```text
Feature ID:
Pinned upstream version/commit:
Upstream contract evidence:
Required Rust behavior:
Relevant routes/types/database effects:
Success scenarios:
Failure and edge scenarios:
Security requirements:
Allowed divergences:
Tests to add or update:
Documentation to update:
Acceptance criteria:
```

The implementer must inspect the pinned upstream contract before coding,
add tests for observable behavior, and report any ambiguity or security
conflict. Do not infer compatibility from a feature name or from a
superficially similar implementation.

---

**Compatibility policy:** Be explicit about what has been verified,
honest about what remains unverified, and unwilling to trade security
for superficial parity.
