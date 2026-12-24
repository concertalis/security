# Security

Authentication and authorization for Concertalis applications: who is asking,
and may they do this?

> **Status: v0.1.0.** The root module and its `testprincipals`, `conformance`
> and `descriptor` packages, plus the optional `password`, `jwt` and
> `httpguard` modules, work today. The public contract is in
> [ADR 0001](adr/0001-public-contract.md). Until v1.0.0 a
> minor version may change the API; the
> [changelog](https://github.com/concertalis/security/blob/master/CHANGELOG.md)
> records every change.

Security is a Go library, not a command-line application. It keeps two
questions apart: who is asking, through principals, authenticators, sessions,
password checks and bearer tokens; and whether they may do something, through
default-deny voters, redacted traces and an audit hook. It also provides
session-bound CSRF tokens, fixed-window rate limits, an `httpguard` middleware
package for `http` routes, store conformance checks and a permission descriptor
package.

## Modules

```text
github.com/concertalis/security
github.com/concertalis/security/password
github.com/concertalis/security/jwt
github.com/concertalis/security/httpguard
```

Requires Go 1.27 or later. The root module has no dependencies; the
optional modules live separately so an application that needs only voters does
not download a password library, a JWT library or the HTTP adapter.

## What works

Principals and the three-outcome authenticator chain, hashed-key sessions with
rotation and revocation, strict Argon2id password verification with uniform
invalid credentials, JWT verification with explicit issuer, audience and
algorithms, default-deny voter decisions with synchronous audit, CSRF tokens,
fixed-window rate limits, the fail-closed HTTP guard, conformance checks for
custom stores and deterministic permission descriptors. The [guide](guide.md)
covers each part; runnable examples live alongside the packages.

The [glossary](glossary.md) defines the terms used by the project.

## Development

Use Drun as the project entrypoint:

```bash
xdrun --list
xdrun ci
```

The CI task checks formatting, static analysis, linting, tests, builds,
security, vulnerabilities, and this documentation site.
