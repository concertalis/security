# Changelog

All notable changes to Security are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project adheres
to [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.2.0] - 2026-12-30

### Changed

- **Upgrade:** `httpguard` requires `github.com/concertalis/http` v0.5.0 or later. Upgrade both together, because `httpguard` v0.1.0 does not build with that version. Read its upgrade notes about request bodies and responses.
- Use `Sessions.Renew` or `Guard.Renew` to refresh a live session after a permission change. Sign-in still creates a fresh session after revocation.
- **Custom `SessionStore` upgrade:** implement atomic `Replace(ctx, oldKey, newKey, session)` and persist `Session.IdleExpiresAt`. Clean up at either expiry deadline and use a fresh store with at least three live slots for conformance checks.
- `SessionID` and `CSRFToken` no longer support `==`, `!=` or use as map keys. Compare them with `Equal`.

### Fixed

- Session operations within one request share the latest session and leave only one guard cookie. Credential bytes stay hidden in nested log values.
- Idle sessions release capacity when the memory store fills. Failed rotation attempts cleanup even if the request was cancelled.
- The guard rejects a missing stored CSRF token and accepts `math.MaxInt64` as a form size limit. JWT verification reports invalid configured keys as server errors.

## [0.1.0] - 2026-12-24

### Added

- Repository skeleton: README, LICENSE (BSD-3-Clause), AGENTS.md, SCAFFOLDING.md.
- Phillarmonic project foundation: Drun tasks, Zensical documentation, linter
  configuration, shared ignore rules and the Linux, macOS and Windows CI matrix.
- ADR 0001: the public contract for principals, authenticators,
  sessions, passwords, bearer tokens, voters, CSRF tokens, rate limits, the HTTP
  guard, conformance checks and permission descriptors.
- Principals and authenticators: immutable `Principal`, explicit anonymous
  value, three-outcome `AuthResult`, `Chain` that stops on bad credentials or
  an error, and `Challenger` for `WWW-Authenticate`.
- Sessions: opaque `SessionID` and `CSRFToken` values with redacted formatting,
  SHA-256 `SessionKey` hashes stored instead of raw IDs, idle and absolute
  timeouts, rotation on sign-in or privilege change, revocation that wins over a
  concurrent save, bounded `MemorySessionStore` and `Sessions`.
- Optional `github.com/concertalis/security/password` module: Argon2id hashing
  and PHC parsing with strict bounds before allocation, a context-aware
  concurrency semaphore, password length limit, dummy hash check for unknown
  users, uniform `ErrInvalidCredentials`, and `NeedsRehash` detection.
- Optional `github.com/concertalis/security/jwt` module: verification for all
  13 JWS algorithms, refusal of `none` and mixed key types, explicit issuer,
  audience and allowed algorithms, required expiry with bounded clock skew,
  token length limit, `FixedKeySet`, strict claim validation and
  `Bearer`-only `Authenticate`.
- Voters and decisions: default-deny strategy, every voter asked in
  configuration order, voter errors and panics converted to deny with a
  `*VoterError`, redacted `Trace` values, synchronous `AuditFunc`, and
  `DecideAll` requiring every permission.
- CSRF tokens and fixed-window rate limits with bounded, fail-closed
  `MemoryRateLimitStore`, plus the `testprincipals` helper package.
- Optional `github.com/concertalis/security/httpguard` module: named middleware,
  own `*http.ServeMux` sealed from router descriptors, all-problems `SealError`,
  fail-closed 503 before sealing, router-independent 404/405, cross-origin
  protection, bearer-wins-over-cookie authentication, session CSRF header or
  bounded body-preserving form field, rate-limit policy mapping, stable problem
  codes, and an `OnError` hook for internal errors.
- `SignIn`, `SignOut`, `IdentifyVisitor` and `CSRFFormField` work from the
  handler's context, so typed `http` handlers can use them.
- Guard sealing that refuses requests when the guard's middleware is missing,
  when routes or middleware changed after `Seal`, and when later middleware
  changed the method or path the guard checked.
- `PermissionVoter`, a ready-made voter for permissions a principal holds.
- `conformance` package checking custom session stores and rate-limit stores,
  and runnable examples for the root module, `password`, `jwt`, `httpguard` and
  `descriptor`.
- `descriptor` package projecting declared permission names onto
  `permission:<name>` graph nodes with schema version, sorted nodes, canonical
  SHA-256 revision, deterministic JSON and a golden fixture.
- README, this changelog, the guide and the documentation home describing what
  v0.1.0 does and does not do.
