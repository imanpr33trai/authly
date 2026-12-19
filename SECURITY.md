# Security Policy

## Supported versions

Authly is in early development (`0.1.x`) and does not yet ship releases.
Security fixes will land on the default branch; no long-term-support
versions exist yet.

## Reporting a vulnerability

**Do not open a public issue for a security vulnerability.**

Report vulnerabilities privately to the repository owner via GitHub's
[private vulnerability reporting](https://github.com/imanpr33trai/authly/security/advisories/new)
if enabled, or by contacting the repository owner directly.

Please include:

- A description of the vulnerability and its impact.
- Steps or a minimal reproduction.
- Affected crates and versions/commit.
- Any suggested mitigation.

You will receive an acknowledgement; please allow reasonable time for a
fix and coordinated disclosure before publishing details.

## Scope notes

- Authly reimplements authentication behavior in Rust; upstream Better
  Auth vulnerabilities may or may not apply, but are worth reporting if
  they translate.
- The project's mandatory security controls are defined in
  [docs/SECURITY.md](docs/SECURITY.md); deviations from those controls
  are treated as vulnerabilities.
- Cryptographic primitives are never implemented in this repository;
  concerns about dependencies (`argon2`, `getrandom`, `subtle`, …)
  should be reported here as well as upstream.
