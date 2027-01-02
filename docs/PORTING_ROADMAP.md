# PORTING_ROADMAP.md

## 1. Purpose

This document is the living plan for porting Better Auth functionality
into Authly. It records the feature inventory, the dependency graph
discovered from upstream source, and the phase sequence used to deliver
testable increments.

Rules of this roadmap:

- Statuses reflect verified working behavior in the Rust workspace, not
  intentions. A type or placeholder is not `implemented`.
- Every upstream behavior claim cites files inspected at the pinned
  upstream commit. See section 2.
- Phases are re-selected dynamically from the dependency graph; the
  numbering records order of execution, not a rigid queue.
- Compatibility vocabulary and evidence rules live in
  [COMPATIBILITY.md](COMPATIBILITY.md); nothing is `verified` until
  differentially tested.

## 2. Upstream reference

- Repository: `/workspace/projects/better-auth`
- Pinned commit: `52fab016a7663af0c6f312fa9ecabcb91f57e316`
  (Better Auth `1.7.30`, checked out 2026-12-19)
- Source investigations recorded in this document were performed at this
  commit. Do not change the pin without explicit approval; see
  [COMPATIBILITY.md](COMPATIBILITY.md) §2.

Key upstream source areas inspected so far:

- `packages/better-auth/src/cookies/index.ts` — cookie names,
  attributes, signed cookie values.
- `packages/better-auth/src/api/routes/session.ts` — get-session,
  list-sessions, revoke-* endpoints, refresh/freshness middleware.
- `packages/better-auth/src/api/routes/sign-in.ts`,
  `sign-up.ts` — credential flows and anti-enumeration behavior.
- `packages/better-auth/src/db/internal-adapter.ts` — session/account
  creation, token generation call sites.
- `packages/core/src/db/schema/{user,session,account}.ts` — models.
- `packages/core/src/utils/id.ts` — ID/token generation.
- `packages/better-auth/src/utils/password.ts`,
  `packages/better-auth/src/crypto/password.ts` — password policy and
  hashing delegation.

## 3. Verified upstream behavior (session and credentials)

Facts below were verified in source at the pinned commit; they drive the
dependency graph and phase definitions.

### 3.1 Sessions and tokens

- Session token: 32 characters drawn from `a-z A-Z 0-9`
  (`packages/core/src/utils/id.ts`, `generateId(32)`), CSPRNG-backed
  (~190 bits of entropy).
- The database stores the **raw** token; lookups use the raw token
  (`db/internal-adapter.ts` `createSession`, `api/routes/session.ts`
  `findSession`). No token hashing exists upstream.
- Cookie: `better-auth.session_token` (with `__Secure-` prefix when
  secure), value is the token wrapped in a signed-cookie format
  (`token.hmac` keyed by the instance secret; format lives in the
  non-vendored `better-call` dependency), attributes `httpOnly`,
  `sameSite=lax`, `path=/`, `maxAge=expiresIn` (604800 s default).
- Defaults (`context/create-context.ts` `sessionConfig`): `expiresIn`
  604800 s (7 days), `updateAge` 86400 s (1 day), `freshAge` 86400 s
  (1 day).
- Creation (`db/internal-adapter.ts` `createSession`): dont-remember
  sessions expire in 1 day; `ipAddress`/`userAgent` default to empty
  strings; `createdAt`/`updatedAt` = now.
- Validation (`api/routes/session.ts`): expired iff
  `expiresAt < now` — **strict less-than**; a session is valid at the
  exact expiry instant. On expiry the session row is deleted and the
  cookie cleared.
- Refresh: due when `expiresAt - expiresIn + updateAge <= now`
  (inclusive); refresh resets full expiry (`expiresAt = now + expiresIn`)
  and re-sets the cookie. Skipped for dont-remember sessions.
- Freshness: stale iff `now - createdAt >= freshAge` (inclusive at the
  boundary); based on `createdAt`, so refresh does **not** reset
  freshness.
- Revocation: sign-out deletes only the current session;
  `revoke-session` deletes only if the token belongs to the current user
  and reports success even for unknown tokens (no enumeration signal).

### 3.2 Credentials (email/password)

- Password hashing: scrypt via `@better-auth/utils/password`
  (N=16384, r=16, p=1, dkLen=64, maxmem=128·N·r·2, 16 random salt
  bytes, hex `salt:key` storage format). VERIFIED against the
  production implementation: the lockfile-pinned
  `@better-auth/utils@0.5.3` tarball was read from the npm registry —
  both the node:crypto variant (`password.node.mjs`) and the
  @noble/hashes fallback (`password.mjs`) normalize the password with
  `String.prototype.normalize("NFKC")` before scrypt, on hash AND
  verify, with identical parameters.
- KDF salt detail (port-correcting): the salt passed to scrypt is the
  32-character ASCII hex STRING's UTF-8 bytes, not the decoded 16
  salt bytes.
- Normalization scope: the framework layer never pre-normalizes;
  custom `password.hash`/`password.verify` overrides receive the raw
  string. Length limits are checked on the raw string (UTF-16 code
  units) BEFORE normalization; nothing re-validates length after
  normalization.
- Credential storage: `account` row with `providerId="credential"`,
  `accountId = user.id`, `password` = hash (`returned: false`), plus
  nullish OAuth token fields. NO unique constraints exist on the
  account table beyond the primary key and the `userId` FK
  (ON DELETE CASCADE, non-unique index).
- Credential lookup: `findCredentialAccount` matches
  `userId AND providerId="credential" AND accountId=userId`;
  `(providerId, accountId)` lookups throw on more than one match
  (`findAccountByKey` limit 2).
- `updatePassword` is `updateMany` over those predicates: zero
  matching rows silently succeeds; `updatedAt` is force-bumped.
- `deleteAccount` of a missing row is a silent no-op
  (`deleteWithHooks` skips the delete).
- Email normalization: `toLowerCase()` on ingest and lookup
  (Unicode-aware); stored-row comparison applies NFC + lowercase
  (`internal-adapter.ts` `findUserByEmail`). Emails are never trimmed
  and never NFKC-normalized.
- Password policy: min 8 / max 128 by default (strict `<` and `>`
  boundaries); password-setting paths enforce min AND max (sign-up,
  change/set/reset password, admin set-user-password), while admin
  create-user enforces max ONLY (`plugins/admin/routes.ts:435`, no
  minimum check); password-verification paths enforce max ONLY
  (sign-in, verify, delete-user, two-factor) — legacy short passwords
  still authenticate. Upstream coerces a configured `0` to the default via
  `||`; Authly rejects inverted/zero limits as invalid config.
- Anti-enumeration: unknown email, missing credential account, and
  wrong password all return the same 401 `INVALID_EMAIL_OR_PASSWORD`;
  a dummy hash is computed on the no-account and no-hash paths.
  `checkPassword` (two-factor) dummy-hashes then 400
  `INVALID_PASSWORD`. Request-password-reset does NOT dummy-hash —
  it burns a discarded `generateId(24)` + token lookup instead.
- Sign-up duplicate email: default 422 `USER_ALREADY_EXISTS…`; with
  email verification required, an opaque success with a synthetic user
  is returned instead (password hashed for timing).

### 3.3 Cookie transport (verified against better-call@1.4.6 + upstream)

Ground truth: the lockfile-pinned `better-call@1.4.6` tarball was read
from the npm registry (`dist/crypto.mjs`, `cookies.mjs`, `context.mjs`,
`utils.mjs`) and upstream `packages/better-auth/src/cookies/` at the
pinned commit.

- **Signed-value format**: `encodeURIComponent(value + "." +
  base64std(HMAC-SHA256(value, UTF-8 secret)))` — standard padded
  base64 (44 chars ending `=` for a 32-byte tag); `.` is not encoded;
  `+ / =` become `%2B %2F %3D`.
- **Verification tri-state** (`getSignedCookie`): `null` when absent,
  when there is no dot at position >= 1, or when the signature is not
  exactly 44 chars ending `=` (wrong-format signatures are treated as
  *not a signed cookie*); `false` when the HMAC fails or the signature
  is undecodable base64 (`atob` catch); the payload when verified.
  The wire value is percent-DECODED before splitting (parse-time
  `tryDecode` fails open to the raw string).
- **Set-Cookie serialization order**: `name=value; Max-Age=N;
  Domain=…; Path=…; HttpOnly; Secure; SameSite=X; Partitioned`
  (capitalized SameSite, `Max-Age` floored, only for values >= 0,
  throws above the 400-day cap of 34,560,000 s; no `Expires` is ever
  emitted by auth paths).
- **Name enforcement** (`resolveCookie`): `__Host-` forces
  `Secure` + `Path=/` and drops `Domain`; `__Secure-` forces `Secure`;
  `SameSite=None` or `Partitioned` force `Secure`.
- **Request parsing** (`parseCookies`): first occurrence of a name
  wins; keys/values trimmed; one pair of surrounding quotes stripped;
  `tryDecode` per value.
- **Secure resolution order** (`createCookieGetter`): explicit
  `advanced.useSecureCookies` → base-URL protocol → production
  fallback. The `__Secure-` prefix is applied to the name iff secure.
- **Deletion** (`expireCookie`): empty value + `Max-Age=0` with the
  original attributes preserved; no `Expires`.
- **Legacy fallback**: reads accept `${prefix}-${name}` (hyphen) when
  `${prefix}.${name}` is absent; an EMPTY `__Secure-` value shadows a
  non-empty dot-name value (upstream `??` semantics, pinned by tests).
- Signed-cookie HMAC is single-secret upstream (`secrets[0]`); secret
  rotation exists at instance construction, not at this layer.
- Cookie-cache (`session_data`), chunking, and the compact/JWT/JWE
  cache strategies are deferred (Phase 7+); they require byte-exact
  JSON re-serialization for the compact strategy.
- Sign-up execution order (verified, `sign-up.ts`): gate →
  `z.email()` grammar (ASCII-only local parts) → password presence →
  min-then-max policy → duplicate lookup → hash → create user
  (`emailVerified: false`, name never trimmed/defaulted, image
  `?? null`) → `linkAccount` → queued verification-email hook →
  auto-sign-in session (`rememberMe === false` → 1-day dont-remember).
  All inside `runWithTransaction`: a session failure rolls back user
  and account.
- Synthetic duplicate response (`buildGenericDuplicateResponse`): fresh
  random ID, submitted name, normalized email, `emailVerified: false`,
  `token: null`; a dummy hash runs first for timing; both the
  existing-email path AND gate rejections under the same mode return
  it (closing the enumeration channel).
- Sign-in response: `{ redirect: !!callbackURL, token: session.token,
  url, user }`; `EMAIL_NOT_VERIFIED` (403) fires only AFTER successful
  password verification. Sign-in is NOT wrapped in a transaction.
- Email-verification seam: sign-up sends when
  `sendOnSignUp ?? requireEmailVerification` (and a send callback is
  configured); tokens are stateless HMAC HS256 JWTs (1-hour default
  expiry), no DB record; send failures are logged and swallowed — they
  never fail the flow.
- Malformed stored hash: `@better-auth/utils` throws
  ('Invalid password hash'); the framework does not catch it — it
  becomes a 500. Authly surfaces it as `AuthlyError::Crypto`.

## 4. Feature inventory

Statuses: `not_started`, `researching`, `blocked`, `ready`,
`in_progress`, `implemented`, `verified`, `deferred`, `not_applicable`.
"Implemented" requires working behavior plus tests. Upstream feature IDs
reference [FEATURE_MAPPING.md](FEATURE_MAPPING.md).

| ID | Feature | Upstream source (pinned commit) | Authly target | Dependencies | Security | Tests required | Status | Phase/Issue |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| CORE-006 | Password hashing/verification | `crypto/password.ts`, `utils/password.ts`, `@better-auth/utils@0.5.3` dist | `authly-crypto` | none | high | roundtrip, wrong-password, malformed, params, unique salts, NFKC equivalence | `implemented` (Argon2id — intentional divergence, COMPAT-001; NFKC normalization ported and verified against the vendored implementation) | PR #3, Phase 2 |
| CORE-002 | User model | `packages/core/src/db/schema/user.ts` | `authly-core` | none | medium | serde shape, roundtrip | `implemented` (camelCase shape; email normalization pending) | foundation PR #3 |
| CORE-007 | Session creation + persistence | `db/internal-adapter.ts` `createSession` | `authly-core`, `authly-db` | token generation, token-at-rest hashing, clock, session repo | high | creation defaults, dont-remember expiry, hashed lookup | `implemented` | Phase 1, #4 |
| CORE-009 | Session expiration rules | `api/routes/session.ts` expiry check | `authly-core`, `authly-db` | clock | high | strict `<` boundary regression, expired-cleanup | `implemented` (strict `<` boundary fixed with regression test) | Phase 1, #4 |
| CORE-010 | Session revocation/sign-out semantics | `api/routes/sign-out.ts`, `revoke-*` | `authly-core`, `authly-db` | session repo, ownership check | high | revoke own only, unknown-token success, revoke-all | `implemented` (domain service; HTTP surface later) | Phase 1, #4 |
| CORE-011 | Cookie generation/parsing (domain-level) | `cookies/index.ts` + better-call@1.4.6 dist | `authly-api` (+ adapters later) | signed-cookie format, config | high | attributes, signed value roundtrip, prefix rules, tamper | `implemented` (format verified from the pinned dependency source; HTTP surface pending) | Phase 4 |
| CORE-003 | Account model + identity linking | `packages/core/src/db/schema/account.ts`, `internal-adapter.ts` `linkAccount` | `authly-core`, `authly-db` | user model | medium | providerId="credential" semantics, duplicate rules | `implemented` (model, repository, credential service) | Phase 2, #6 |
| CORE-004 | Email/password sign-up | `api/routes/sign-up.ts` | `authly-core` service + `authly-api` | account model, password policy, session issuance, email normalization | high | validation order, duplicate modes incl. synthetic-user, error codes | `implemented` (application service; HTTP layer pending) | Phase 3 |
| CORE-005 | Email/password sign-in | `api/routes/sign-in.ts` | `authly-core` service + `authly-api` | account lookup, password verify, session issuance | high | uniform error incl. dummy-hash timing path, max-only policy | `implemented` (application service; HTTP layer pending) | Phase 3 |
| CORE-008 | Current session retrieval | `api/routes/session.ts` `getSession` | `authly-core` + `authly-api` | session validation, refresh policy | medium | null-on-invalid, refresh throttle, cache-control, needsRefresh | `implemented` (endpoint dispatch; cookie-cache paths pending) | Phase 5 |
| CORE-001 | Auth instance construction/config | `auth/`, `context/create-context.ts` | `authly` facade | most core services | low | config defaults, builder | `not_started` | Phase 3+ |
| — | Application services layer (use cases over repos) | internal adapters | `authly-core` | Phase 1 services | medium | per service | `in_progress` (SessionService done; credential services in Phase 2/3) | Phase 1+ |
| — | HTTP API contracts + dispatch | `api/`, better-call | `authly-api` | services, cookie handling | high | route registry, error mapping | `partially compatible` (registry + dispatch + six session endpoints + guards; cookie-cache and remaining endpoints pending) | Phase 4/5/7 |
| — | Framework adapter (Axum first) | `integrations/`, node adapter | `authly-axum` | `authly-api` | medium | request/response translation | `implemented` (fallback mounting, upstream base-path strip + bare-404 mapping, multi-Set-Cookie append, Node-parity cookie joining, method-case normalization, query coercion; origin check + rate limiting deferred) | Phase 6 |
| CORE-012 | Email verification | `api/routes/email-verification.ts` | `authly-core`/`db` | token model (HMAC secret-derived), mail hooks | high | token sign/verify, expiry, replay | `not_started` | Phase 5+ |
| CORE-013 | Password reset | reset routes | `authly-core`/`db` | token lifecycle, session invalidation | high | single-use tokens, invalidation | `not_started` | Phase 5+ |
| CORE-014 | Password change | change-password routes | `authly-core`/`db` | credential verify, session policy | high | current-password check, dummy hash | `not_started` | Phase 5+ |
| — | Persistent database adapter (SQLite first) | `adapters/` | `authly-db-*` | repository contracts + conformance suite | high | conformance suite parity with in-memory | `not_started` | Phase 6 |
| — | OAuth | `oauth2/`, social providers | future crate | account linking, state/nonce | high | full OAuth flow | `deferred` (large; after API layer) | — |
| — | Rate limiting | rate-limit middleware | `authly-core`/api | request context | high | per-endpoint limits, storage | `not_started` | Phase 7 |
| — | Plugins (2FA, organization, admin, …) | `plugins/` | `authly-plugin` | stable extension contracts | varies | per plugin | `deferred` | — |

## 5. Dependency graph

Discovered from upstream source (section 3), not assumed:

```text
Password hashing/verification (DONE, Argon2id)
        |
        v
Password policy (min/max) ----+
        |                     |
        v                     v
Account model (credential) -> Email/password sign-up
        |                          |
        |                          v
        +-------------------> Email/password sign-in
                                   |
   Token generation (32-char)      |
   + token-at-rest hashing         v
        |                     Session creation/persistence
        v                          |
   Session lookup by token hash    v
        |                     Session validation (strict <) + expiry cleanup
        |                          |
        |                          v
        |                     Refresh policy (updateAge) + freshness (freshAge)
        |                          |
        |                          v
        +--------------------> Cookie transport (signed value) -> HTTP API layer
                                       |
                                       v
                              get-session / sign-out / revoke-* endpoints
                                       |
                                       v
                    Email verification, password reset/change (HMAC tokens)
                                       |
                                       v
                             OAuth, rate limiting, plugins
```

Authly-specific ordering constraints:

- The HTTP API layer (`authly-api`) is deliberately **after** the domain
  services: core logic must stay framework-independent, and services are
  testable without HTTP.
- Cookie transport is blocked pending research into the signed-cookie
  value format (it lives in the non-vendored `better-call` dependency);
  the domain layer is designed so the raw token is available to the
  transport layer, which can adopt upstream's format or a documented
  divergence.
- Token-at-rest hashing is an Authly security decision (upstream stores
  raw tokens); it changes the lookup contract (`find_by_token_hash`) and
  therefore must land before any cookie/session-retrieval work.

## 6. Intentional divergences (registered)

| Area | Upstream behavior | Authly behavior | Reason | Security impact | Type |
| --- | --- | --- | --- | --- | --- |
| Password hashing | scrypt (N=16384, r=16, p=1, dkLen=64, hex `salt:key`) | Argon2id (m=19 MiB, t=2, p=1), PHC format | `docs/SECURITY.md` §4 mandates a password-designed KDF with Argon2id preference; Argon2id is memory-hard and PHC strings embed parameters for upgrades | Positive: stronger memory hardness; negative: cannot verify hashes produced by a Better Auth instance (acceptable — Authly does not read foreign databases) | intentional, permanent unless evidence says otherwise |
| Session token at rest | Raw token stored; lookups by raw token | Token hashed (SHA-256) at rest; lookups by token hash; raw token exists only transiently and in the signed cookie | Database read of any kind (dump, SQLi, log leak) must not yield usable session credentials | Positive: at-rest compromise does not enable session replay | intentional, permanent |
| Cookie name | `better-auth.session_token` | `authly.session_token` (provisional) | Product identity; parity question open | None (name is not a security control) | intentional, revisit on demand |

## 7. Phase plan

Phases produce useful, testable increments; each fits one focused PR and
leaves the default branch buildable.

| Phase | Name | Outcome | Scope | Non-goals |
| --- | --- | --- | --- | --- |
| 1 (current) | Session lifecycle & token security | Domain-level session services with upstream-verified semantics | 32-char token generation; SHA-256 token-at-rest hashing + lookup contract; strict-`<` expiry fix; create/validate/refresh/freshness/revoke services; config (`fresh_age_secs`, remember-me); tests; roadmap + divergence docs | HTTP, cookies, account model, password policy |
| 2 | Accounts & credential storage | Account model + credential repository behavior | Account domain model, `providerId="credential"` linking rules, in-memory account repo, email normalization helper, password policy (min/max) domain validation | sign-up/sign-in orchestration, HTTP |
| 3 | Email/password authentication services | Sign-up/sign-in/change-password application services with upstream error contracts | Anti-enumeration dummy-hash path, uniform errors, validation order, synthetic-user duplicate mode | HTTP endpoints, cookies |
| 4 | API contracts & cookie transport | Framework-neutral API layer + cookie domain utilities | Signed-cookie research/decision, route registry, error mapping | Axum adapter (follows immediately after) |
| 5 | HTTP adapter + endpoints | Runnable Axum example with get-session/sign-out/revoke-* | Request/response translation, integration tests | OAuth, plugins |
| 6 | Persistent storage adapter | SQLite adapter passing the shared conformance suite | Migrations, transactions | Other engines |
| 7 | Email verification / reset / change | Token-based flows with HMAC signing | Verification + reset lifecycle | Mail delivery (interface only) |
| 8 | Hardening | Rate limiting, audit pass | Per-endpoint limits | Plugins, OAuth |

Dynamic selection rule: at each phase start, refresh statuses from the
actual code, verify prior phases are merged, check open issues/PRs, and
pick the highest-value phase whose dependencies are all `implemented`.
Record blocked/deferred rationale in section 4.

## 8. Phase log

- **Phase 7 — Origin checking & rate limiting (implemented, awaiting
  review).** Delivered: the two router-level security guards as
  framework-neutral `authly-api` components with upstream-verified
  contracts. `origin`: the `matchesOriginPattern` algorithm (WHATWG
  origin normalization vs raw patterns, wildcard `*`/`?`, host-only
  wildcards vs `URL.host`, IPv4-range guard, custom-scheme string
  parser with path traversal normalization), trustedOrigins resolution
  (base origin always trusted), and the `validateOrigin` flow (method
  exemptions, cookie gating, Origin→Referer fallback, disable flags,
  403 `MISSING_OR_NULL_ORIGIN`/`INVALID_ORIGIN`). `rate_limit`: the
  atomic injectable `RateLimitStorage` contract, the memory backend
  (sliding-from-last-allowed windows, blocked requests never extend
  the window, `>=` reset boundary, ceil retry-after, per-entry
  pruning, 100k cap with insertion-order eviction), the 429 contract
  (non-standard `X-Retry-After`), the hardcoded special rules (10s/3
  auth paths, 60s/3 recovery paths, bare-startsWith parity), custom
  rules (exact/wildcard, disable), `ip|path` keys, and client-IP
  extraction (trusted-proxy CIDR chains walked right-to-left,
  fail-closed malformed hops, IPv4-mapped unwrap, IPv6 /64 masking,
  dev fallback, production no-IP sentinel bucket). Dispatch wiring
  with upstream ordering (limiter pre-routing, origin post-match, 429
  before 403, storage failures fail closed); `AuthEndpoints::with_guards`
  opts in. 37 new tests (242 total). Registered COMPAT-010..013.
  Deferred: env/dynamic trusted-origin sources, callbackURL body
  validation (no implemented endpoint uses those fields yet),
  distributed rate-limit backends.
- **Phase 6 — Axum HTTP adapter (implemented, awaiting review).**
  Delivered: the `authly-axum` crate — a pure translation layer over
  the neutral dispatcher, with upstream-verified HTTP behavior
  (fallback mounting at a configurable base path, the exact
  base-path-strip algorithm, bare empty-body 404 for unknown
  routes/methods/trailing-slash/case mismatches, `HeaderMap::append`
  so multiple Set-Cookie survive, Node-parity `"; "` joining of
  duplicate Cookie headers, method-case normalization,
  `z.coerce.boolean()`-faithful `disableRefresh` coercion, 1 MiB body
  cap, fail-closed header construction). Dependency: `axum 0.8.9`
  (`rust-version` 1.80 ≤ MSRV 1.85; the MSRV-aware resolver caps
  `matchit` at 0.8.4); `serde_json` gains `preserve_order` so wire
  bytes match upstream's `JSON.stringify` insertion order (error
  bodies previously emitted `{code, message}` alphabetically). 26
  HTTP-level integration tests via `tower::ServiceExt::oneshot` (all
  six endpoints, dispatch semantics, tamper/expiry/foreign-revocation/
  leakage security cases, header preservation); live smoke test of the
  example server. Explicitly deferred and documented: origin checking
  (`originCheckMiddleware` needs trusted-origin configuration in the
  neutral layer — separate phase), rate limiting, `allowedMediaTypes`/
  415 handling, and upstream's non-standard `statusText` reason phrase
  (HTTP/1.1-only artifact, registered divergence COMPAT-009).
- **Phase 5 — Endpoint registry & session endpoints (implemented,
  awaiting review).** Delivered: the framework-neutral endpoint
  registry and dispatch in `authly-api` (`EndpointRequest`/
  `EndpointResponse`, exact `(method, path)` matching, `None` →
  upstream bare empty-body 404) and the six session endpoints with
  upstream-verified contracts: get-session (no-store/pragma headers on
  every branch, 405 without `deferSessionRefresh`, falsy-cookie → 200
  `null` with no cleanup, expired-row cleanup incl. the defer/GET
  deferral, refresh-on-read with cookie re-emission, `needsRefresh`
  only in the deferred GET branch, dont-remember/disableRefresh skips,
  401 on concurrent-deletion refresh), sign-out (unauthenticated-safe,
  failure-swallowing, always `{"success":true}`), revoke-session
  (ownership-checked, no existence oracle, `[body.token] Required`
  validation, own-token cookie expiry, hook-veto `{"status":false}`
  re-read), revoke-sessions, revoke-other-sessions (active-only
  strict filter, bare-500 asymmetry), list-sessions (freshness gate
  with `freshAge: 0` bypass, strict `>` active filter, always an
  array). New core methods: `find_by_token`, `revoke_by_id`,
  `list_active_for_user`, `revoke_others`. New dep: `serde_json`
  (real dependency of `authly-api` for untrusted body parsing).
  Registered divergence COMPAT-008 (raw session `token` omitted from
  responses). 27 endpoint integration tests; 174 workspace tests.
  Deferred: Axum adapter (own justified phase — the neutral layer is
  fully testable without it), cookie-cache strategies + chunking,
  origin check and rate limiting (router-level, adapter phase),
  `update-session` and the remaining auth endpoints.
- **Phase 4 — Cookie transport & error mapping (implemented, awaiting
  review).** Delivered: the `authly-api` crate with the exact ported
  signed-cookie format (HMAC-SHA256, std base64, tri-state verification
  incl. the 44-char format gate), `Set-Cookie` serialization with
  upstream attribute order/casing/caps, request parsing, session-cookie
  naming (`authly.session_token`, `__Secure-` prefix rules) and
  attribute resolution (secure resolution order, dont-remember
  browser-session cookies), deletion semantics, and the API error
  model (full better-call `statusCodes` table, `{message, code}` body
  shape, per-flow status mappings incl. the sign-up 400 vs sign-in 401
  session-failure asymmetry). New deps: `hmac` 0.13, `percent-encoding`
  2.3.2. Deferred: endpoint registry/dispatch (Phase 5), cookie-cache
  strategies + chunking (Phase 7), framework adapters.
- **Phase 3 — Email/password authentication services (implemented,
  awaiting review).** Delivered: `EmailPasswordService` with the
  verified upstream execution order for sign-up and sign-in,
  `EmailPasswordConfig` (upstream option surface incl. the `enabled:
  false` opt-in default), the ported zod email grammar (`regex` crate,
  ASCII-only local parts), opaque synthetic-user duplicate mode with
  dummy-hash timing equalization, uniform sign-in rejections, the
  post-verification `EMAIL_NOT_VERIFIED` gate, and dont-remember
  session wiring through `SessionService`. Transaction approximation:
  compensating deletes replace `runWithTransaction` (registered
  limitation; a real adapter must provide transactions). Deferred:
  HTTP transport (Phase 4-5), verification-email send seam (Phase 7).

- **Phase 2 — Accounts & credential storage (implemented, awaiting
  review).** Issue #6. Delivered: `Account` model with the verified
  upstream field set (secrets never serialized, redacted Debug),
  `AccountRepository` contract + in-memory adapter, password NFKC
  normalization inside the default hasher (verified against the
  lockfile-pinned `@better-auth/utils@0.5.3` source, not just tests),
  `PasswordPolicy` with upstream's UTF-16/raw-string/min-max asymmetry
  semantics, email normalization helpers (lowercase; NFC+lowercase
  comparison), and `CredentialService` with anti-enumeration dummy-hash
  verification and `updateMany`-faithful password updates. New
  dependency: `unicode-normalization` 0.1.26. Deferred to Phase 3:
  sign-up/sign-in orchestration, duplicate-email synthetic-user mode,
  HTTP error mapping. Registered divergence: duplicate credential rows
  fail loudly in Authly (upstream `findOne` silently tolerates them).

- **Phase 1 — Session lifecycle & token security (implemented, awaiting
  review).** Issue #4. Delivered: upstream-format session token
  generation (32 × `a-zA-Z0-9`, rejection-sampled), SHA-256 token-at-rest
  hashing with `find_by_token_hash` lookup contract (COMPAT-002), strict-`<`
  expiry boundary fix with regression test, `SessionService` with
  create/validate/refresh-due/freshness/revoke/revoke-all semantics
  verified against upstream source, `fresh_age_secs` config, in-memory
  adapter support (`Arc`-shared state, `update`), and divergence register
  entries. Deferred to later phases: HTTP surface (Phase 3–5), cookie
  transport (Phase 4), refresh-side dont-remember detection via cookie
  (transport concern).
- Selected because: token generation, token-at-rest hashing, and the
  session lookup contract gate every later session-retrieval and cookie
  feature; the strict-`<` expiry boundary is a verified upstream
  behavior the previous code got wrong; all dependencies (clock,
  session repository, CSPRNG, constant-time compare) were already
  `implemented`. Blocked features and rationale are recorded in
  sections 4–5.
