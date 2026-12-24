# Security

Authentication and authorization for Concertalis applications: who is asking,
and may they do this?

> **Status: v0.1.0.** The root module, its `testprincipals`, `conformance` and
> `descriptor` packages, and the optional `password`, `jwt` and `httpguard`
> modules work today. The public contract is recorded in
> [ADR 0001](docs/adr/0001-public-contract.md). Until
> v1.0.0 a minor version may change the API; the [changelog](CHANGELOG.md)
> records every change.

## Install

The root module has no dependencies:

```text
go get github.com/concertalis/security@v0.1.0
```

The optional modules are installed on their own:

```text
go get github.com/concertalis/security/password@v0.1.0
go get github.com/concertalis/security/jwt@v0.1.0
go get github.com/concertalis/security/httpguard@v0.1.0
```

Go 1.27 or later is required. An application that uses only voters or sessions
downloads no password or token library and no HTTP adapter.

## Modules

```text
github.com/concertalis/security
github.com/concertalis/security/password
github.com/concertalis/security/jwt
github.com/concertalis/security/httpguard
```

The root module imports only the standard library; the
`testprincipals`, `conformance` and `descriptor` packages live in the root
module. The `password` module requires `golang.org/x/crypto` v0.62.0, `jwt`
requires the root module and `github.com/golang-jwt/jwt/v5` v5.4.0, and
`httpguard` requires the root module and `http` v0.3.0. `jwt` and `httpguard`
have a `replace` for local builds; `password` does not import the root module
and has none. A `replace` has no effect for people who install it.

## What works today

- **Principals and authenticators.** `security.Principal` is immutable and
  anonymous is an explicit value. An authenticator answers authenticated, no
  credentials of its kind, or bad credentials; only the second lets the next
  authenticator try. `Chain` enforces that order, and an optional `Challenger`
  supplies the `WWW-Authenticate` value for a 401.
- **Sessions.** Session IDs and CSRF tokens are 32 random bytes. The store
  receives only the SHA-256 key of a session ID, never the raw value. Sessions
  have idle and absolute timeouts, rotate on every sign-in or privilege change,
  and revoking wins over a concurrent save. `MemorySessionStore` is bounded and
  serves one process.
- **Passwords.** `github.com/concertalis/security/password` hashes with
  Argon2id in standard PHC text form. Stored parameters are parsed strictly
  with upper limits before `argon2.IDKey` runs, concurrent hashes are bounded by
  a semaphore that respects the context, passwords are never cut, and `Verify`
  reports when a hash needs rehashing. `SignIn` runs one check for an unknown
  user against a dummy hash and returns the same `ErrInvalidCredentials` as a
  wrong password.
- **Bearer tokens.** `github.com/concertalis/security/jwt` verifies, never
  issues, tokens. It supports HS256/384/512, RS256/384/512, PS256/384/512,
  ES256/384/512 and EdDSA, refuses `none`, requires issuer, audience, allowed
  algorithms and a key set, and checks expiry before accepting a token.
  `FixedKeySet` is in-memory and `Authenticate` reads only the `Authorization`
  header with the `Bearer` scheme.
- **Decisions.** Voters answer allow, deny or abstain. Any deny wins, at least
  one allow is needed and all abstaining or no voters is deny. Every voter is
  asked in order; an error, panic or invalid vote is a deny and a
  `*security.VoterError`. `security.PermissionVoter` (built with
  `security.NewPermissionVoter`) allows a permission the principal already has
  and abstains otherwise. `DecideAll` requires every permission. Traces and the
  synchronous audit hook carry voter names and votes, never tokens, cookies,
  passwords or objects.
- **CSRF tokens and rate limits.** A CSRF token is bound to a session and
  checked in constant time. Rate limits are fixed windows in a bounded memory
  store that serves one process and refuses new keys when full.
- **HTTP guard.** `github.com/concertalis/security/httpguard` is middleware for
  `http` v0.3.0. After `Seal` it builds its own `*http.ServeMux` snapshot from
  the router descriptors, refuses unsealed requests, keeps routes added after
  sealing closed, applies cross-origin protection, authentication, rate limits,
  CSRF tokens and permission decisions, and answers with `httpx.Problem` and
  stable codes. Before `Seal` every request gets 503 `GUARD_NOT_SEALED`;
  `Seal` reports every route problem at once. Typed handlers get an unexported
  request context enabling `SignIn(ctx, principal)`, `SignOut(ctx)`,
  `IdentifyVisitor(ctx)` and `CSRFFormField(ctx)`; outside this guard's
  middleware the operations return `httpguard.ErrNoRequestContext` (and the
  field value is empty). Call them during the request, not after the handler
  returned or from another goroutine. Cookies are set before the response
  starts; once it has started a cookie can no longer be set. A public page can
  call `IdentifyVisitor` to show the signed-in visitor without requiring
  sign-in.
- **Helpers and descriptors.** `testprincipals` builds test principals,
  `conformance` checks custom session and rate-limit stores, and
  `github.com/concertalis/security/descriptor` projects declared permission
  names onto `permission:<name>` graph nodes with a deterministic revision and
  golden JSON.
- **Examples.** Runnable examples live in `example_test.go`, `password/`,
  `jwt/`, `httpguard/` and `descriptor/`.

## One short example

```go
store, err := security.NewMemorySessionStore(1024)
if err != nil {
	return err
}
sessions, err := security.NewSessions(security.SessionConfig{Store: store})
if err != nil {
	return err
}
principal, err := security.NewPrincipal("alice", "password", "records.read")
if err != nil {
	return err
}
id, session, err := sessions.Create(ctx, principal)
if err != nil {
	return err
}
// Send id.Encode() in the __Host-session cookie and session.CSRFToken to the page.
```

A decider can use the ready-made permission voter:

```go
decider, err := security.NewDecider(security.DeciderConfig{
	Voters: []security.Voter{security.NewPermissionVoter("permissions")},
})
```

The [guide](docs/guide.md) covers authenticators, sessions, passwords, bearer
tokens, voters, CSRF, rate limits, the HTTP guard, conformance checks and
descriptors.

## What it does not do

- No OAuth or OpenID Connect, passkeys, two-factor login, password reset, token
  issuance or signing, key download, JWKS fetch or key rotation daemon.
- No SQL or Redis store and no distributed session or rate-limit coordination;
  the memory stores count one process only. The guard fails closed on a store
  error.
- No TLS, HSTS or transport protection, and no protection against XSS, DNS
  rebinding, same-site attacks, open redirects or template injection. Handlers
  must not change state on `GET`, `HEAD`, `OPTIONS` or `TRACE`.
- No logging, metrics or telemetry and no global mutable state. The audit hook
  is the only outbound decision path.
- The route check does not protect an object on its own: a handler that loads a
  record must call `Decider.Decide` or `DecideAll` for that object.

## Verify

Run `xdrun ci` for formatting, vet, lint, tests, build, security checks and the
documentation build across all modules. The root and nested module tests need
no database, network or running service.

## Place in the ecosystem

| | |
|---|---|
| Layer | web |
| Umbrella milestone | M4 |
| Ecosystem dependencies | `contracts` (allowed; not used in v0.1.0) |
| Optional modules | `password` (`x/crypto`), `jwt` (`golang-jwt/jwt/v5`), `httpguard` (`http`) |
| Used by | `forms` |

Every Concertalis component works without the framework distribution, an LLM,
MCP, a network connection or telemetry.

## License

BSD-3-Clause. See [LICENSE](LICENSE).

---

Part of the Concertalis ecosystem. A Phillarmonic Software project.
