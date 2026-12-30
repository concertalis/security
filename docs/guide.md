# Guide

This guide covers the packages of `github.com/concertalis/security`: who is
asking, may they do this, and how the HTTP guard puts both together. The full
public contract is in [ADR 0001](adr/0001-public-contract.md).

## Modules and imports

| Module | Packages | Direct dependencies |
|---|---|---|
| `github.com/concertalis/security` | `security`, `testprincipals`, `conformance`, `descriptor` | none |
| `github.com/concertalis/security/password` | `password` | `golang.org/x/crypto` v0.62.0 |
| `github.com/concertalis/security/jwt` | `jwt` | root module, `github.com/golang-jwt/jwt/v5` v5.4.0 |
| `github.com/concertalis/security/httpguard` | `httpguard` | root module, `http` v0.5.0 |

The root module imports only the standard library. The three
optional modules are separate Go modules with their own `go.mod` and `go.sum`.
`jwt` and `httpguard` use a local `replace` to `../` for development because
they import the root module; that has no effect for a consumer who installs the
module. `password` does not import the root module, needs no replace and can be
used for hashing alone.

Go 1.27 or later is required. Nothing is logged, and no package carries global
mutable state; every constructor takes its configuration explicitly.

## Principals and authenticators

A `security.Principal` is immutable. It has an ID, the method it signed in
with, and a set of granted permissions. Its fields are unexported, its
permission slice is copied on construction and on every read, and an anonymous
principal is an explicit value rather than `nil`.

```go
alice, err := security.NewPrincipal("alice", "password", "records.read", "records.write")
// alice.Permissions() returns a copy; duplicates are removed.
```

`NewPrincipal` refuses an empty or whitespace-surrounded ID or method with
`ErrInvalidPrincipal`. `Anonymous()` has an empty ID and method `"anonymous"`;
the zero `Principal` is anonymous too. `security.WithPrincipal` stores a
principal in a context and `security.PrincipalFromContext` returns
`(Anonymous(), false)` when nothing is stored.

An authenticator has exactly three outcomes:

| Result | Meaning |
|---|---|
| `security.Authenticated(principal, mechanism)` | The request is signed in |
| `security.NoCredentials()` | No credentials of this authenticator's kind |
| `security.BadCredentials()` | Credentials of this kind were presented and are bad |

Only `AuthNoCredentials` lets the next authenticator try. `AuthBadCredentials`
and an error stop the chain, and an error never becomes anonymous.
`security.NewChain(authenticators...)` asks them in order. `NewChain` refuses a
nil authenticator; an authenticated result must carry a non-anonymous
principal, and an invalid result is `ErrInvalidAuthResult`.

An authenticator that also implements `security.Challenger` supplies a value
such as `"Bearer"` for the `WWW-Authenticate` header on a 401. The cookie
session authenticator in `httpguard` does not implement it.

`github.com/concertalis/security/jwt`'s verifier is an authenticator; the
guard's session cookie is another. `httpguard` asks configured authenticators
in order and runs its cookie-session authenticator after them.

!!! warning "Custom authenticators and CSRF"
    If a browser sends your credential automatically, as it does with HTTP Basic authentication or an application cookie, enforce CSRF protection for state-changing requests yourself. The guard's session-bound token check covers its own cookie sessions. Cross-origin protection alone does not provide the session-bound check for a custom authenticator.

## Sessions

A raw session ID is 32 bytes from `crypto/rand`, encoded as 43 unpadded base64url characters. `SessionID` and `CSRFToken` are opaque and non-comparable: use `Equal` rather than `==` or `!=`. String formatting and text/JSON marshaling hide the credential bytes, including when a credential is formatted through an unexported field. To obtain the wire text, call `Encode` explicitly. The store receives only the SHA-256 digest of the ID as a `SessionKey`; its hex form is a store diagnostic, not a credential.

A `security.Session` record contains the `Principal`, the session `CSRFToken`, `CreatedAt`, `LastUsedAt`, the absolute `ExpiresAt` and `IdleExpiresAt`. The idle deadline is `LastUsedAt` plus the configured idle timeout. Zero means the deadline is unknown, for example on a record written before the field was added.

```go
store, err := security.NewMemorySessionStore(1024)
sessions, err := security.NewSessions(security.SessionConfig{
	Store:           store,
	IdleTimeout:     30 * time.Minute, // defaults when zero
	AbsoluteTimeout: 12 * time.Hour,
})
id, session, err := sessions.Create(ctx, alice)
```

`NewSessions` requires a non-nil store. Zero timeouts default to 30 minutes idle and 12 hours absolute. Negative or inconsistent timeouts return `ErrInvalidConfig`. `Create` refuses an anonymous principal with `ErrAnonymousPrincipal`. `Rotate` is for a fresh sign-in: it creates a record and deletes the old one, even if the old ID is already absent. If the delete fails, it attempts to remove the new record with a separate one-second deadline and returns the delete error along with any cleanup error.

`Authenticate` deletes an expired record and returns `ErrSessionExpired`. Otherwise it updates `LastUsedAt` and `IdleExpiresAt`. For a legacy record with no idle deadline, it calculates one from `LastUsedAt` and the configured timeout. A missing key returns `ErrSessionNotFound`; a concurrent revoke that wins before the save returns `ErrSessionRevoked`. `Revoke` and `RevokeAll` delete one session or every session of a principal. Revoking an absent session is safe.

A session keeps the permissions copied into its `Principal` at sign-in. When privileges change, call `guard.Renew(ctx, updatedPrincipal)` in an HTTP handler or `Sessions.Renew(ctx, oldID, updatedPrincipal)` if you manage the ID yourself. Renewal replaces the old ID and CSRF token atomically and requires a live session for the same principal ID. If the old session has been revoked, it returns `ErrSessionRevoked` and issues nothing. After an explicit password change and `RevokeAll`, use `guard.SignIn` for a fresh sign-in.

A `SessionStore` implementation follows this contract:

- `Create` refuses a duplicate key with `ErrSessionExists`.
- `Get` reports `found=false` for a missing key.
- `Update` replaces an existing record only. A concurrent revoke cannot be undone by a request saving its session.
- `Replace(ctx, oldKey, newKey, session)` changes the key and record in one atomic operation, including with respect to revocation. A missing old key returns `false, nil`. If the old key exists but the destination is taken, return `ErrSessionExists` and leave both records unchanged.
- `Delete` and `DeleteByPrincipal` are idempotent.
- `Create`, `Update` and `Replace` save the full `Session` record, including `IdleExpiresAt`, and `Get` rebuilds it. Do not persist `Session` as JSON: `CSRFToken` marshals as `[REDACTED]` and the principal's unexported fields are dropped.
- When full, `Create` uses the incoming record's `CreatedAt` as the clock and removes records at or past `ExpiresAt` or a nonzero `IdleExpiresAt`.

`MemorySessionStore` is mutex-protected, copies values in and out, refuses a
new record above its `maxSessions` limit with `ErrSessionStoreFull`, serves one
process only and starts no background goroutine. Expired records are removed
when `Authenticate` or `RevokeAll` meets them, and `Create` clears expired
records before reporting a full store. Other people will write custom stores;
check them with [the conformance package](#conformance-checks).

## Passwords

`github.com/concertalis/security/password` hashes with Argon2id through
`golang.org/x/crypto/argon2` in the standard PHC text form:

```text
$argon2id$v=19$m=19456,t=2,p=1$<salt>$<hash>
```

The defaults are 19 MiB, 2 iterations, 1 thread, a 16-byte salt and a 32-byte
key. Salt and key use unpadded standard base64.

```go
hasher, err := password.New(password.Options{})
hash, err := hasher.Hash(ctx, "correct horse battery staple")
result, err := hasher.Verify(ctx, "correct horse battery staple", hash)
// result.Match == true; result.NeedsRehash is true for older settings.
```

`New` fills zero parameters from the defaults and bounds concurrency and
password length. It refuses invalid configuration with `ErrInvalidConfig`.
Stored parameters are parsed strictly into bounded integers **before**
`argon2.IDKey` runs, so damaged or huge values are `ErrMalformedHash`, never a
panic or a memory bomb. `Hash`, `Verify` and `SignIn` share a semaphore of
`MaxConcurrent` hashes; waiting respects the context, though an Argon2id call
that has started cannot be cancelled. A password over `MaxPasswordLength`
returns `ErrPasswordTooLong` and is never cut. `Verify` reports `NeedsRehash`
when salt, key, memory, time or thread settings differ from the current ones.

`SignIn` takes a `Lookup` implemented by the application. An unknown user still
runs one hash check against a prepared dummy hash with the supplied password, so
an unknown user and a wrong password both do one check and return the same
`ErrInvalidCredentials`. A lookup error is a server error, not invalid
credentials; a malformed stored hash is also a server error. On success,
`SignInResult` carries the `User` and `NeedsRehash`; the application builds the
`Principal` from its own data. Use it with `Sessions.Create` or `Rotate` so
sign-in always issues a fresh session ID.

After a cost change, the dummy check uses the current settings while existing hashes keep their own settings until rehashed. The two paths may take different amounts of time during the transition.

## Bearer tokens

`github.com/concertalis/security/jwt` verifies tokens and never issues them.
All 13 algorithms are supported: HS256, HS384, HS512, RS256, RS384, RS512,
PS256, PS384, PS512, ES256, ES384, ES512 and EdDSA. `New` requires an issuer,
an audience, at least one allowed algorithm and a key set. It refuses an empty
value, an unknown algorithm, `none`, duplicates and a mix of shared-secret and
public-key algorithms.

```go
keys, err := jwt.NewFixedKeySet(map[string]jwt.Key{
	"key-1": {Algorithm: jwt.HS256, Material: signingKey},
})
verifier, err := jwt.New(jwt.Config{
	Issuer:     "https://issuer.example",
	Audience:   "api",
	Algorithms: []jwt.Algorithm{jwt.HS256},
	Keys:       keys,
})
principal, err := verifier.Verify(ctx, token)
```

`Key` belongs to one algorithm. `FixedKeySet` accepts `[]byte` for `HS*`,
`*rsa.PublicKey` for `RS*` and `PS*`, an `*ecdsa.PublicKey` on the matching
curve for `ES*`, and `ed25519.PublicKey` for `EdDSA`. The verifier reads the
token's `kid`, requires a non-empty key ID and asks the key set. It refuses a
token whose algorithm is not allowed, does not match the key's algorithm or
uses a public-key value as an HMAC secret. HMAC secrets must be at least the
hash length (32 bytes for HS256, 48 for HS384, 64 for HS512) and RSA keys at
least 2048 bits; both `FixedKeySet` and custom key sets returning a key are
checked. A token carrying any `crit` header is refused.
If a custom key set returns invalid key material, the verifier reports a server error instead of classifying the token as bad credentials.

`MaxTokenLength` defaults to 4096 bytes and is checked before parsing.
`ClockSkew` defaults to zero and may not exceed two minutes. Expiry (`exp`) is
required; issuer, audience and expiry are verified, and `nbf` is checked when
present. `Verify` returns `ErrInvalidToken` (or a more specific sentinel such
as `ErrTokenTooLong`, `ErrUnknownKeyID` or an unsupported-algorithm error) for
the application. `Authenticate` accepts only an `Authorization` header in the
form `Bearer <token>`: missing or another scheme is `NoCredentials`, while a
malformed or invalid Bearer token becomes `BadCredentials` with no error and
never anonymous. An unknown key ID is also `BadCredentials`; a key lookup
failure for another reason and a cancelled or timed-out context return an
error, so a key-server outage does not look like a wrong token. `Challenge`
returns `"Bearer"`.

The resulting principal has ID from the required non-empty `sub` claim, method
`"jwt"`, and permissions from the claim named by `PermissionsClaim` (default
`"permissions"`), which must be absent or an array of strings.

## Voters, traces and audit

A `security.Voter` answers `VoteAllow`, `VoteDeny` or `VoteAbstain` for one
principal, one permission and an optional object. The only strategy is:

- any deny wins;
- otherwise at least one allow is required;
- all abstaining, and no voters, are deny.

`NewDecider` refuses a nil voter, an empty name, a duplicate name or a nil vote
function in `VoterFunc` with `ErrInvalidVoter`. `Decide` checks one permission;
`DecideAll` requires every permission and is allowed only when every trace is
allowed. Every voter is asked in configuration order for every permission, even
after a deny, so the trace is deterministic and complete. Any `Vote` value other
than allow, deny or abstain is an error (`ErrInvalidVote`) and a deny; it is
never treated as abstaining.

`PermissionVoter` is a ready-made voter for the permissions a principal already
holds: it allows when the principal has the permission and abstains otherwise,
letting another voter's allow win when appropriate. Build it with
`security.NewPermissionVoter("permissions")`; an empty name defaults to
`"permissions"`.

A voter error or panic is a deny for that permission and returns a
`*security.VoterError` while still returning the denied decision. The error
unwraps to the voter's error; a panic is reported with `Panicked=true` and no
panic value. Empty permission text is denied with `ErrEmptyPermission`; an
empty list passed to `DecideAll` is denied with no error. Anonymous principals
are evaluated like any other principal by the decider; the HTTP guard requires
sign-in before it calls the decider for a protected route.

A trace names each voter, its answer (`allow`, `deny`, `abstain`) and whether
it errored. It never contains a token, cookie, session ID, password, principal
method or object. `Decision` and `AuditRecord` carry copies. `AuditFunc` is
called synchronously once per decision with the principal ID, traces and
outcome, for allowed and denied decisions alike. The library writes no logs.

The route check is only the first line of authorization. A handler that loads a
record must call `Decider.Decide` (or `DecideAll`) for that object so one user
cannot read another user's record.

## CSRF tokens, cookies and form bodies

For a request authenticated by a session cookie and using a state-changing
method, the request must carry that session's CSRF token in the configured
header (default `X-CSRF-Token`) or form field (default `_csrf`). Tokens are
compared in constant time after strict parsing.

A request authenticated by a bearer token needs no CSRF token. If it carries
both a valid bearer token and a session cookie, the bearer token wins: the
bearer principal is used, the cookie is ignored and no CSRF token is required.
If the `Authorization` header carries an invalid bearer token, the request is
refused with 401 and the cookie does not rescue it, because the bearer
authenticator runs first and bad credentials stop the chain.

Before the token layer, every state-changing request, including login, passes
through the standard `http.CrossOriginProtection` configured with any trusted
origins from `httpguard.Config.TrustedOrigins`. The token layer skips safe
methods (`GET`, `HEAD`, `OPTIONS`, `TRACE`) and applies to cookie-session
requests only. A public state-changing route such as login has the cross-origin
layer and creates the session in its handler.

A browser app on another origin needs its origin in both `http`'s CORS
`AllowedOrigins` setting and `httpguard.Config.TrustedOrigins`: CORS answers
the preflight and exposes the response, while `TrustedOrigins` lets
`CrossOriginProtection` accept the state-changing request.

The cookie is `__Host-session` with `Secure`, `HttpOnly`, `SameSite=Lax`,
`Path=/` and no `Domain`. Local development without HTTPS requires the
explicitly named `AllowInsecureCookiesForLocalDevelopmentOnly` option; it
names the cookie `session`, keeps `HttpOnly`, `SameSite=Lax` and `Path=/`,
drops `Secure` and still sets no `Domain`. Signing out expires the cookie with
an empty value and `MaxAge=-1`.

Reading a form token must not consume the body. The guard checks the encoded or multipart body against `MaxFormBytes` (default 1 MiB), restores the body and `ContentLength`, and extracts only the configured field. A larger body returns 413 with code `REQUEST_ENTITY_TOO_LARGE` before any handler runs.

## Rate limits

A `security.RateLimit` is a fixed window anchored when a key is first seen: the
first request starts the window, `Requests` requests are allowed, and the next
is denied until the window ends. `Validate` requires positive `Requests` and
`Window`, otherwise `ErrInvalidConfig`. A `RateResult` reports `Allowed`,
`Remaining` and `RetryAfter`.

A `RateLimitStore` implements:

```go
Allow(ctx context.Context, key string, limit security.RateLimit, now time.Time) (security.RateResult, error)
```

`MemoryRateLimitStore` is thread-safe, bounded by `maxKeys` and serves one
process without a background goroutine. Entries are kept in an index ordered
by window end, so adding a new key removes ended windows without scanning the
whole table; limits may have different windows. If it is still full, a new key
gets `ErrRateLimitStoreFull` and the store does not grow. In the
HTTP guard, a route's `RatePolicy` name is looked up in `Config.RateLimits`.
The store key combines the policy name with a client key from `Config.RateKey`,
or by default `principal:<ID>` for an authenticated principal and
`remote:<host>` from `req.RemoteAddr` otherwise. The guard never reads
`X-Forwarded-For`; `http`'s explicit `TrustedProxies` setting rewrites
`RemoteAddr` before global middleware runs. For IPv6 the remote host is reduced
to its first 64 bits as a `/64` prefix (for example `2001:db8:1:2::/64`), and
an IPv4-mapped IPv6 address is treated as IPv4. A 429 response carries
`Retry-After` in whole seconds, at least 1. A store error or full store returns
503 `RATE_LIMIT_UNAVAILABLE`, so a full store never lets everyone through.

## The HTTP guard

`github.com/concertalis/security/httpguard` is middleware for `http` v0.5.0:

```go
guard, err := httpguard.New(httpguard.Config{
	Authenticators: []security.Authenticator{verifier},
	Decider:        decider,
	Sessions:       sessions,
	RateStore:      rateStore,
	RateLimits:     map[string]security.RateLimit{"api": {Requests: 60, Window: time.Minute}},
})
router.Use(guard.Middleware())
// ... register routes with .Name("...").RequirePermission("...") ...
guard.Public("users.login", "health")
guard.SignedIn("account.home")
err = guard.Seal(router)
```

`New` requires a non-nil decider, validates every rate limit and requires a
rate store when limits are configured, validates trusted origins and refuses a
nil authenticator. `Sessions` may be nil, in which case there is no cookie
session authenticator and `SignIn`, `Renew` and `SignOut` return
`ErrSessionsNotConfigured`; otherwise the cookie authenticator runs after every
configured authenticator. `MaxFormBytes` defaults to 1 MiB and negative is
`ErrInvalidConfig`. `Now` defaults to `time.Now`. `OnError` is an optional
`func(ctx context.Context, route string, err error)` or `httpguard.ErrorFunc`
that receives sign-in/authenticator, session store, rate store, voter, CSRF
form read and late-route or route mismatch errors. The response to the client
does not change, a refused request is not an error, and the errors from the
library carry no secret. The guard still writes no logs of its own.

`Middleware()` returns an `httpx.MiddlewareSpec` named `httpguard`, so it appears
in route descriptors. Before `Seal` succeeds, every request is refused with 503
and code `GUARD_NOT_SEALED`; the router is never called. The named middleware
must be added with `router.Use(guard.Middleware())` before routes are sealed;
`Seal` reports a problem for every route whose descriptor does not include it.

`Public(names...)` marks routes public and `SignedIn(names...)` marks routes as
requiring any signed-in principal. A named route may carry permissions, or be
`Public`, or be `SignedIn`, but only one of the three. `Seal` reads
`router.Descriptors()`, builds the guard's own `*http.ServeMux` snapshot and
collects every problem in one `*httpguard.SealError`: unnamed route, undeclared
route, missing `httpguard` middleware, both public and signed-in, permission
combined with public or signed-in, an unknown declaration name, a rate policy
without a limit, and an empty or whitespace-surrounded permission. On any
problem nothing is sealed. `Seal` still installs its second middleware when it
fails, that middleware refuses every request, and calling `Seal` again after a
repair does not install it twice. A successful second `Seal` returns
`ErrAlreadySealed`.

`Seal` adds a second named middleware with `router.Use` at the end of the
global chain. The first guard middleware stores the matched pattern in the
request context; the second matches the request again and refuses with 500
`GUARD_ROUTE_MISMATCH` if there is no decision or the pattern differs, so
middleware added after the guard cannot change the method or path into another
route. The second middleware also lets the guard refuse every request when
`Seal` failed.

On the first request after `Seal`, the guard compares the router's current
descriptors with its sealed snapshot once, safely for parallel requests. If a
route or middleware was added in between, every request is refused with 503
`GUARD_ROUTES_CHANGED`. Adding routes or middleware while the server is running
is not supported; register everything before `Seal`.

For each sealed request the guard finds the route with its own `ServeMux`.
When no route matches it writes its own 404 or 405 `httpx.Problem` (keeping the
mux's `Allow` header for 405) and never calls the router. When a route matches,
the guard applies, in order:
cross-origin protection; configured authenticators then the session cookie
authenticator; the rate limit if configured; the authentication outcome; the
session CSRF check for unsafe methods when signed in by session; the permission
decision for routes with permissions; then the router with the principal and
any session in the request context. A public route skips authentication, CSRF
and permission checks; a signed-in route checks authentication and CSRF.

The guard's typed-handler helpers take the `context.Context` that `httpx`
passes to a typed handler:

```go
session, err := guard.SignIn(ctx, principal)
err = guard.SignOut(ctx)
visitor, err := guard.IdentifyVisitor(ctx)
name, value := guard.CSRFFormField(ctx)
```

The guard middleware puts the request and the response writer in the request's
context under a private key; applications get no access to it. Without that
middleware, or with a context from another `Guard`, `SignIn`, `Renew`, `SignOut` and
`IdentifyVisitor` return `httpguard.ErrNoRequestContext` and `CSRFFormField`
returns the configured field name with an empty value. Use these helpers during
the request only: not after the handler has returned and not from another
goroutine.

`SignIn` creates a fresh session even if the old one no longer exists. `Renew` only replaces a live session for the same principal. Both set the guard cookie and return the new `Session`. Subsequent helper calls use that session rather than the incoming cookie. `SignOut` revokes the current session and expires the cookie; a later helper call does not fall back to the signed-out cookie. These helpers replace the guard's `Set-Cookie` line without changing application cookies. Call them before the response starts.

`CSRFFormField(ctx)` returns the configured field name and the current session's token value. After `SignIn` or `Renew`, it returns the new token. After `SignOut` it returns an empty value.

A public route handler that wants to show who is visiting can call
`visitor, err := guard.IdentifyVisitor(ctx)`. It returns a context holding the
principal and, for a cookie session, the session, so
`security.PrincipalFromContext`, `httpguard.SessionFromContext` and
`guard.CSRFFormField` work with it. Missing, bad or expired credentials give an
anonymous visitor with no error; an authenticator or session store outage
returns an error. Public routes themselves still never require sign-in and
never touch the session store unless the handler calls it. The examples in
`httpguard/example_test.go` show a typed login route, a typed logout route and
a typed public page that shows the visitor's name through a real
`httpx.Router` with the guard.

Responses use `httpx.NewProblem` with `application/problem+json`:

| Status | Code | Meaning |
|---|---|---|
| 401 | `UNAUTHENTICATED` | No credentials, bad credentials, or expired or revoked session |
| 403 | `FORBIDDEN` | Signed in but not allowed |
| 403 | `CSRF_FAILED` | Cross-origin refusal or missing or wrong CSRF token |
| 404 | `NOT_FOUND` | No sealed route matched |
| 405 | `METHOD_NOT_ALLOWED` | A sealed route exists for another method; `Allow` is set |
| 413 | `REQUEST_ENTITY_TOO_LARGE` | Form body exceeded the CSRF read limit |
| 429 | `RATE_LIMITED` | Rate limit refused; `Retry-After` is set |
| 500 | `INTERNAL_ERROR` | Authenticator, session store or internal failure |
| 500 | `GUARD_ROUTE_MISMATCH` | Middleware changed the matched route after the guard checked it |
| 503 | `GUARD_NOT_SEALED` | The guard has not been sealed |
| 503 | `GUARD_ROUTES_CHANGED` | Routes or middleware changed after `Seal` |
| 503 | `RATE_LIMIT_UNAVAILABLE` | Rate-limit store error or full store |

A 401 includes `WWW-Authenticate` for each distinct `Challenge()` of the
configured authenticators that implement `security.Challenger`, in order. The
problem body never names the voter, permission, principal or internal error. A
preflight request answered by the `http` CORS configuration layer never reaches
the guard; an unallowed origin gets no route access. The guard writes no logs;
the decider's audit hook receives decisions.

Handlers read the principal with
`security.PrincipalFromContext(req.Context())` and the session with
`httpguard.SessionFromContext(req.Context())`. `httpguard/example_test.go` shows
a route check plus an object-level `Decider.Decide` call in the handler that
refuses another user's record.

## Conformance checks

Other people will write custom `SessionStore` and `RateLimitStore`
implementations. The public `github.com/concertalis/security/conformance`
package checks them:

```go
conformance.SessionStore(t, store)    // fresh store with at least three session slots
conformance.RateLimitStore(t, store)  // fresh store with at least three key slots
```

`SessionStore` checks create, get, update, replace and deletion, including principal isolation and the final record state after concurrent calls to `Delete` and `Update`. For stores that fill within the probe limit, it also checks cleanup at both expiry deadlines. `RateLimitStore` checks the fixed window, limit enforcement, reopening at the boundary, separate keys, invalid-limit refusal and concurrent requests against one key.

`github.com/concertalis/security/testprincipals` provides `New` and `WithMethod`
for tests. They panic on invalid input and are intended for test code only.

## Descriptors

`github.com/concertalis/security/descriptor` projects declared permission names
onto an intelligence graph document:

```go
graph, err := descriptor.Export([]string{"users.write", "users.read"})
data, err := graph.JSON()
```

Every distinct permission becomes one node of kind `permission` with ID
`permission:<name>` and name `<name>`, schema version 1, confidence `declared`,
evidence `declared` and an empty source span. Nodes stay sorted by ID and
duplicates collapse; an empty or whitespace-surrounded permission is an error.
Edges are empty because a permission name declares no relationship on its own.
`Revision` is a canonical SHA-256 of the node and edge fields, and `JSON` is
byte-stable with the same field names as the `migration` descriptor JSON. The
ID spelling matches the permission nodes `http` routes already produce; the
golden shape is pinned in `descriptor/testdata/permissions.golden.json`.

## What the library does not protect against

- TLS, HSTS, certificate handling and secure cookie transport are the server's
  job; the insecure cookie option is for local development only.
- `GET`, `HEAD`, `OPTIONS` and `TRACE` are treated as safe; a handler must not
  change state on them. Middleware order, `httpx` configuration and server
  limits remain the application's responsibility.
- Requests with neither `Sec-Fetch-Site` nor `Origin` are assumed not to be a
  browser by the first CSRF layer. The session-bound token protects cookie
  session state changes; bearer requests are not ambient browser credentials.
- DNS rebinding, XSS, subdomain takeover, malicious same-origin code, open
  redirects and template injection are outside the library. XSS in the
  application's origin can read the CSRF token and act as the user.
- No authentication factors or token issuance: no OAuth, OpenID, passkeys, 2FA,
  password reset, token signing, key download, JWKS fetch or key rotation.
- No SQL or Redis store; memory stores count per process. Revocation across
  processes depends on the application's store. The guard fails closed on store
  errors but cannot guarantee availability.
- Policy correctness belongs to the voters the application configures, and a
  route's declared permissions cannot protect an object the handler never
  checks. Route visibility, templates and links are not authorization
  boundaries.
- Unknown users and wrong passwords each run one Argon2id check. Lookup timing, malformed hashes and older hash costs can still distinguish the paths. Argon2id cannot be cancelled once it starts.
- The library redacts its own types and messages and writes no logs, but an
  application or audit hook can still log what it chooses. `VoterError`
  unwraps to the voter's error, so a voter must not put secrets in its error
  text; traces and audit records never include that text.

## Verify

Run `xdrun ci` for formatting, vet, lint, tests, build, security checks and the
documentation build across all modules. The tests need no database, network or
running service.
