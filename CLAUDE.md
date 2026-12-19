# CLAUDE.md — Authly Engineering and Repository Rules

This file is the primary operating contract for Claude Code and other AI coding agents working in Authly. Follow it together with the project documents in `docs/`.

## 1. Project identity and workspace

- Product: **Authly**, an idiomatic, security-focused Rust authentication framework.
- Rust repository: `/workspace/projects/authly`
- Upstream reference: `/workspace/projects/better-auth`
- GitHub repository: `https://github.com/imanpr33trai/authly`
- Default/base branch: inspect the repository; currently expected to be `Singh`.

Treat Authly as the only implementation target. Use Better Auth as a behavioral and feature reference. Do not modify the upstream checkout unless the user explicitly asks.

Never assume a file, crate, workflow, branch, test, or feature exists. Inspect the actual repository first.

## 2. Mission and principles

Build a secure, modular Rust authentication framework that reproduces Better Auth's externally observable behavior where practical. Port behavior and contracts, not source code or internal architecture.

Priorities, in order:
1. Security and correctness.
2. Verified public behavior and compatibility.
3. Maintainable, idiomatic Rust architecture.
4. Testability and good developer experience.
5. Feature breadth.

Do not claim feature parity without evidence against a pinned upstream version or commit.

## 3. Documentation is the project contract

Before substantial work, read the relevant documents:
- `docs/PORTING.md`
- `docs/ARCHITECTURE.md`
- `docs/FEATURE_MAPPING.md`
- `docs/SECURITY.md`
- `docs/COMPATIBILITY.md`

Security requirements override compatibility when upstream behavior is unsafe. Keep documentation synchronized with implementation. Do not silently resolve contradictions; investigate, explain, and update the affected docs.

## 4. Repository safety

- Run commands from `/workspace/projects/authly` unless clearly targeting the upstream checkout.
- Check `git status --short --branch` before edits; preserve pre-existing changes.
- Never use destructive commands such as `git reset --hard`, `git clean -fdx`, force checkout, or broad deletion to make a task easier.
- Never overwrite or discard user changes.
- Do not commit directly to the default/base branch.
- Do not force-push, rewrite published history, push tags, publish crates, or create releases unless explicitly requested.
- Keep changes focused and reviewable.
- Never commit secrets, tokens, private keys, credentials, local environment files, or generated build artifacts.
- Do not alter repository settings, branch protection, secrets, environments, or permissions unless explicitly requested.

## 5. Better Auth reference workflow

For a compatibility task:
1. Find the feature ID in `docs/FEATURE_MAPPING.md`.
2. Inspect upstream docs, tests, public types, schemas, and implementation in `/workspace/projects/better-auth`.
3. Identify and record the exact upstream version/commit. If not pinned, state that limitation.
4. Capture observable behavior: routes, methods, request/response schemas, status/errors, headers/cookies, redirects, persistence effects, config defaults, hook ordering, and security behavior.
5. Implement idiomatically in Rust within Authly's architecture.
6. Add success, failure, edge-case, regression, and security tests.
7. Update feature mapping and compatibility records.

Do not copy large portions of upstream source. Do not guess at undocumented behavior. Record unresolved questions explicitly.

## 6. Rust engineering

Follow the actual edition, MSRV, feature policy, and CI conventions discovered in the repository.

- Prefer explicit domain types and narrow public APIs.
- Use `Result` for recoverable failures; avoid panics in library/runtime paths.
- Avoid `.unwrap()` and `.expect()` in production code unless a proven invariant is documented.
- Keep core authentication logic independent of web frameworks and database drivers.
- Use traits at real boundaries, not speculatively.
- Avoid circular crate dependencies, hidden I/O, unnecessary cloning, global mutable state, and blocking async executors.
- Document public APIs and non-obvious security decisions.
- Keep unsafe Rust out of the project unless essential, justified, documented, and reviewed.
- Do not add a dependency before checking existing dependencies, standard-library options, maintenance, license, MSRV, features, and security posture.

## 7. Security requirements

Follow `docs/SECURITY.md` for every relevant change. At minimum:
- Never store plaintext passwords or reversible password equivalents.
- Use a password hashing algorithm designed for passwords and an intentional parameter/upgrade policy.
- Use cryptographically secure randomness for secrets, tokens, salts, and nonces.
- Validate token algorithm, signature, issuer, audience, expiry, and required claims.
- Enforce authorization server-side; never trust client-supplied identity or role claims.
- Prevent session fixation and implement correct expiry and revocation.
- Apply secure cookie attributes appropriate to deployment.
- Protect browser state-changing requests against CSRF where applicable.
- Rate-limit sensitive authentication and recovery flows.
- Avoid account enumeration where relevant.
- Never log credentials, raw tokens, cookies, authorization headers, or reset links.
- Do not weaken security controls to pass parity tests.

## 8. Testing and quality gates

Every behavior change must have proportionate tests. Prefer deterministic tests and mock external providers, clocks, email delivery, and other nondeterministic systems.

Use the repository's actual tooling. When supported, run:
```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace
```

Also run relevant integration, migration, adapter, compatibility, and security tests. Do not claim a check passed unless it actually ran and passed. Do not delete or weaken a test simply to obtain a green run. Explain skipped checks and environment blockers.

## 9. GitHub Issues: use them as the work queue

For substantial work, inspect existing issues before creating a new one. Avoid duplicates.

Create a GitHub issue when work:
- spans multiple steps or files,
- introduces a feature or architectural change,
- fixes a meaningful bug or security concern,
- requires follow-up, acceptance criteria, or review.

An issue should include:
- concise problem statement and context,
- expected behavior / motivation,
- scope and non-goals,
- acceptance criteria as checkboxes,
- testing requirements,
- relevant feature IDs and docs,
- security/compatibility considerations,
- dependencies or blockers.

Use labels only if they already exist, unless asked to create repository labels. Link the issue in branch names, commits, and PR descriptions where possible. Do not create noisy issues for trivial edits.

## 10. Branch and commit workflow

For each independent task:
1. Identify the correct base branch from repository metadata and current Git state.
2. Create a dedicated branch from the latest base branch, e.g. `feat/<short-name>`, `fix/<short-name>`, `docs/<short-name>`, or `chore/<short-name>`.
3. Never work directly on the default/base branch.
4. Keep commits small and logically grouped.
5. Use clear conventional-style commit messages, e.g. `feat(core): add session model`, `fix(session): reject expired tokens`, `docs: clarify compatibility process`.
6. Before pushing, inspect the full diff and run tests.
7. Push only the task branch to `origin`; never force-push by default.

If the branch already exists, inspect it and its relationship to the base before reusing it. Never overwrite another person's branch.

## 11. Pull requests: always propose, never merge

For completed non-trivial work:
- Open a pull request from the task branch into the repository's actual default branch.
- Link the related issue using GitHub's closing syntax when appropriate (e.g. `Closes #123`).
- Use a descriptive title and a useful body with summary, motivation, implementation notes, tests, compatibility status, security considerations, and remaining limitations.
- Include screenshots or examples only when they materially help.
- Mark as draft when implementation or validation is incomplete; otherwise open for review.
- Keep PR scope aligned with the issue. Split unrelated changes.
- Do not self-approve.
- Do not merge the PR, enable auto-merge, close it, or mark it ready solely to force progress. The repository owner will review and merge.

**Human review is mandatory for merge.** The user explicitly wants to inspect PRs and merge them personally. An agent must stop after opening/updating the PR and reporting its status.

## 12. GitHub Actions and CI: inspect the full result

After pushing a branch or opening/updating a PR:
1. Confirm the intended workflow runs were triggered for the exact commit/PR.
2. Inspect every relevant workflow run, not just the overall green/red badge.
3. Inspect all jobs and steps, including skipped, cancelled, timed-out, and neutral outcomes.
4. For every failure, inspect the failing step and logs; identify whether it is a code defect, flaky test, environment issue, permissions issue, or workflow configuration problem.
5. Fix genuine failures on the same task branch, commit, push, and re-check the new run.
6. Re-run failed jobs only when the failure is plausibly transient and safe to retry. Do not repeatedly rerun deterministic failures.
7. Verify required checks are completed and successful before describing a PR as ready.
8. Report the workflow URL, run/commit identity, check names, outcomes, and any skipped or unavailable checks.

Never say "CI passed" based on one job if other relevant jobs are pending or failed. Never hide or silently dismiss CI failures. If Actions did not run, investigate event triggers, workflow configuration, and repository permissions; report the precise limitation.

## 13. PR review and issue feedback loop

When a human leaves issue or PR feedback:
1. Read the full discussion and inline review threads.
2. Classify each point as actionable, question, suggestion, or disagreement.
3. Address valid requests in a follow-up commit on the same PR branch.
4. Reply with what changed and which tests prove it.
5. Resolve a review thread only after the requested change is implemented and verified.
6. If you disagree, explain the technical reason respectfully and provide evidence; do not dismiss the comment silently.
7. Re-run and inspect relevant Actions after every update.

Do not mark a PR approved, merge it, or resolve unresolved human concerns merely to clear the review state.

## 14. GitHub workflow permissions and human checkpoints

Agents may create issues, branches, commits, and PRs when repository permissions allow and the task warrants them. They may inspect Actions, fetch logs, and rerun clearly transient failed jobs.

Human approval is required before:
- merging any PR,
- deleting branches or repository content,
- force-pushing or rewriting history,
- changing branch protection or repository settings,
- publishing releases or crates,
- changing secrets, credentials, deployment environments, or production configuration,
- making destructive migrations or irreversible data changes.

If GitHub permissions prevent an operation, do not work around the restriction. Explain what permission or user action is needed.

## 15. Definition of done

A task is complete only when:
- implementation matches the agreed scope,
- tests and quality checks have been run and results recorded,
- security implications have been reviewed,
- relevant documentation and feature statuses are updated,
- the diff contains no unrelated or secret material,
- a PR is opened when the change warrants one,
- relevant Actions runs and jobs have been inspected,
- known failures, skipped checks, limitations, and compatibility status are stated.

A task is **not merge-complete** until the human repository owner reviews and merges the PR.

## 16. Final report format

At the end of work, report:

```text
Issue:
- #number and URL, or why no issue was needed

Branch and commits:
- branch name
- commit summaries

Pull request:
- PR number and URL
- base and head branches
- draft / ready-for-review state
- explicitly state: not merged; awaiting human review

Implementation:
- concise summary and important files

Validation:
- commands run and results
- Actions workflows, jobs, and check outcomes
- logs inspected for failures
- skipped/unavailable checks and reasons

Compatibility and security:
- compatibility status and pinned upstream reference
- security review and intentional divergences

Remaining work:
- blockers, known limitations, and follow-ups
```

Be precise. Distinguish verified facts from assumptions. Never claim work, tests, commits, pushes, issues, PRs, or CI results that were not actually completed.
