# ADR 0001: The Security public contract

- **Status:** Accepted
- **Date:** 2026-12-24
- **Deciders:** Phillarmonic Software (acceptance by the maintainer, Andy)
- **Scope:** the public API of `github.com/concertalis/security` and its
  `password`, `jwt` and `httpguard` modules for v0.1.0, the sessions, voters,
  CSRF tokens, rate limits, test helper, conformance package and descriptor
  package, plus the limits and non-goals
- **Sources:** Concertalis ecosystem specification §5 (Security); threat model
  T1 (HTTP inputs) and T5 (secret leakage); probes on Go 1.27.5, `http` v0.3.0
  and `x/crypto` v0.62.0

## Amendment: Session lifecycle and store contract

**Status:** Accepted

This amendment distinguishes fresh sign-in from atomic renewal, adds `SessionStore.Replace` and `Session.IdleExpiresAt`, and makes `SessionID` and `CSRFToken` non-comparable. It specifies how the guard tracks session operations within a request, handles missing CSRF tokens and form limits, and reports invalid JWT key material. The updated sections below also clarify store test fixtures, descriptor snapshots and password timing after a cost change. The original decision remains Accepted.

## Context

Security answers two separate questions for an application: who is asking, and
may they do this? It must do so without writing cryptography, without hidden
global state or logging, and without making the safe choice harder than the
unsafe one.

The probes and the sibling packages establish the behaviour the design must
respect:

- `http.RequirePermission` only records a requirement. A route requiring a
  permission is still served, so enforcement has to come from this component.
- Middleware added with `Router.Use` runs before the route is known, so
  `req.Pattern` is empty there. The route has to be found another way.
- A second `http.ServeMux` built from `Router.Descriptors()` matches the same
  paths as the router for `HEAD` on a `GET` pattern, static paths beside
  wildcard patterns, percent-encoded segments and paths containing `..` or
  `//`. The standard mux owns those semantics; a hand-written matcher would
  disagree eventually.
- `http.CrossOriginProtection` refuses a state-changing request marked
  `cross-site` or `same-site`, but allows one without `Sec-Fetch-Site` or
  `Origin` because it cannot tell it is a browser.
- `golang.org/x/crypto/argon2.IDKey` panics on zero rounds and allocates
  `memory` KiB. A damaged stored hash must be rejected before it reaches the
  function.
- The same `argon2id` settings as the default table (19 MiB, 2 rounds, 1
  thread) take about 21 ms and 19 MiB per check on the development machine.

## Decision

### 1. Modules, packages and dependencies

| Module | Package | Contains | Direct dependencies |
|---|---|---|---|
| `github.com/concertalis/security` | `security` | Principals, authenticators, sessions, voters, traces, CSRF tokens, rate limits | none |
| `github.com/concertalis/security` | `security/testprincipals` | Test principals | root module |
| `github.com/concertalis/security` | `security/conformance` | Store conformance checks | root module |
| `github.com/concertalis/security` | `security/descriptor` | Permission graph projection | root module |
| `github.com/concertalis/security/password` | `password` | Argon2id hashing and sign-in helper | `golang.org/x/crypto` |
| `github.com/concertalis/security/jwt` | `jwt` | Bearer token verification | root module, `github.com/golang-jwt/jwt/v5` |
| `github.com/concertalis/security/httpguard` | `httpguard` | Guard, cookies, CSRF HTTP layer, rate-limit mapping | root module, `github.com/concertalis/http v0.3.0` |

The root module records `go 1.27` and imports only the standard library. The
plan allows `contracts` as a dependency, but v0.1.0 does not need it. The `testprincipals`, `conformance`
and `descriptor` packages live in the root module. The three optional modules
are separate modules with their own `go.mod` and `go.sum`. `jwt` and
`httpguard` use `replace github.com/concertalis/security => ../` for local
builds because they import the root module; `password` does not import the
root module and has no replace. A replace has no effect for a consumer who
installs the module. Nested modules are not imported by the root module.

The planned design says `security` has no optional modules. ADR 0001 adds
`password`, `jwt` and `httpguard` as optional modules, so an application that
only needs voters does not download a password hashing library, a JWT library
or the HTTP adapter. The maintainer accepted this difference.

`password` does not import the root module, so it stays usable by a program
that wants only hashing and needs no replace directive. `jwt` imports the root module for `Principal`,
`Authenticator` and `AuthResult`. `httpguard` imports the root module and
`http`.

No module imports `github.com/concertalis/concertalis` or the private
`documentation` repository. Nothing is logged, and no package carries global
mutable state. Every constructor takes its configuration explicitly.

### 2. Principals and authenticators

A principal is immutable. Its fields are unexported, its slice of permissions
is copied on construction and on every read, and an anonymous principal is an
explicit value rather than `nil`.

```go
package security

type Principal struct{ /* unexported */ }

func Anonymous() Principal
func NewPrincipal(id, method string, permissions ...string) (Principal, error)
func (p Principal) ID() string
func (p Principal) Method() string
func (p Principal) IsAnonymous() bool
func (p Principal) HasPermission(permission string) bool
func (p Principal) Permissions() []string

func WithPrincipal(ctx context.Context, p Principal) context.Context
func PrincipalFromContext(ctx context.Context) (Principal, bool)
```

`NewPrincipal` refuses an empty or whitespace-surrounded `id` or `method` with
`ErrInvalidPrincipal`, copies the permissions and removes duplicates while
preserving order. `Anonymous()` has an empty ID and method `"anonymous"`; the
zero `Principal` is also anonymous and `IsAnonymous` reports true for it. The
library never treats a missing context value as an error: `PrincipalFromContext`
returns `(Anonymous(), false)` when nothing was stored. No principal field is a
secret.

An authenticator has exactly three outcomes. `AuthNoCredentials` is the only
one that lets the next authenticator try. `AuthBadCredentials` stops the chain,
and a returned error stops it too; an error is never treated as anonymous.

```go
type AuthOutcome uint8

const (
	AuthAuthenticated AuthOutcome = iota + 1
	AuthNoCredentials
	AuthBadCredentials
)

func (o AuthOutcome) String() string

type AuthMechanism string

const (
	MechanismSession AuthMechanism = "session"
	MechanismBearer  AuthMechanism = "bearer"
)

type AuthResult struct {
	Outcome   AuthOutcome
	Principal Principal
	Mechanism AuthMechanism
}

func Authenticated(p Principal, mechanism AuthMechanism) AuthResult
func NoCredentials() AuthResult
func BadCredentials() AuthResult

type Authenticator interface {
	Authenticate(ctx context.Context, req *http.Request) (AuthResult, error)
}

type AuthenticatorFunc func(ctx context.Context, req *http.Request) (AuthResult, error)

func (f AuthenticatorFunc) Authenticate(ctx context.Context, req *http.Request) (AuthResult, error)

type Challenger interface {
	Challenge() string
}

type Chain struct{ /* unexported */ }

func NewChain(authenticators ...Authenticator) (*Chain, error)
func (c *Chain) Authenticate(ctx context.Context, req *http.Request) (AuthResult, error)
```

`Chain` asks authenticators in order. An authenticated result must carry a
non-anonymous principal; an `AuthNoCredentials` or `AuthBadCredentials` result
must not carry a principal; anything else is `ErrInvalidAuthResult` wrapped in
an error and never becomes anonymous. If every authenticator answers
`AuthNoCredentials`, the chain returns `NoCredentials()`. `NewChain` refuses a
nil authenticator.

`Challenger` is an optional interface on an authenticator. Its `Challenge`
value, such as `"Bearer"`, becomes the `WWW-Authenticate` response header on a
401 when that authenticator is configured. The cookie session authenticator
does not implement it.

### 3. Sessions

The raw session ID is 32 bytes from `crypto/rand`, encoded as 43 unpadded base64url characters. `SessionID` is opaque. `Encode` returns its cookie text; formatting and text/JSON marshaling hide the credential bytes. The store receives `SessionKey`, the SHA-256 digest of the raw bytes, rather than a usable session ID.

```go
const (
	DefaultIdleTimeout     = 30 * time.Minute
	DefaultAbsoluteTimeout = 12 * time.Hour
)

type SessionID struct{ /* unexported */ }

func ParseSessionID(encoded string) (SessionID, error)
func (id SessionID) Encode() string
func (id SessionID) IsZero() bool
func (id SessionID) Equal(other SessionID) bool
func (id SessionID) String() string
func (id SessionID) GoString() string
func (id SessionID) Format(state fmt.State, verb rune)
func (id SessionID) MarshalJSON() ([]byte, error)
func (id SessionID) MarshalText() ([]byte, error)

type SessionKey [32]byte

func (k SessionKey) String() string

type CSRFToken struct{ /* unexported */ }

func ParseCSRFToken(encoded string) (CSRFToken, error)
func (t CSRFToken) Encode() string
func (t CSRFToken) IsZero() bool
func (t CSRFToken) Equal(other CSRFToken) bool
func (t CSRFToken) String() string
func (t CSRFToken) GoString() string
func (t CSRFToken) Format(state fmt.State, verb rune)
func (t CSRFToken) MarshalJSON() ([]byte, error)
func (t CSRFToken) MarshalText() ([]byte, error)

type Session struct {
	Principal     Principal
	CSRFToken     CSRFToken
	CreatedAt     time.Time
	LastUsedAt    time.Time
	ExpiresAt     time.Time
	IdleExpiresAt time.Time
}
```

`SessionID` and `CSRFToken` both use 32 random bytes. Neither supports Go's `==` or `!=`; `Equal` compares their bytes in constant time. Formatting through unexported fields may omit the redaction marker but does not print the credential bytes. `SessionKey.String` is lowercase hex of the digest for store diagnostics. `Session` contains the CSRF token but never the raw ID. `ExpiresAt` is the absolute deadline; `IdleExpiresAt` is `LastUsedAt` plus the idle timeout, or zero when unknown.

```go
type SessionStore interface {
	Create(ctx context.Context, key SessionKey, session Session) error
	Get(ctx context.Context, key SessionKey) (Session, bool, error)
	Update(ctx context.Context, key SessionKey, session Session) (bool, error)
	Replace(ctx context.Context, oldKey, newKey SessionKey, session Session) (bool, error)
	Delete(ctx context.Context, key SessionKey) error
	DeleteByPrincipal(ctx context.Context, principalID string) error
}

type MemorySessionStore struct{ /* unexported */ }

func NewMemorySessionStore(maxSessions int) (*MemorySessionStore, error)
func (s *MemorySessionStore) Create(ctx context.Context, key SessionKey, session Session) error
func (s *MemorySessionStore) Get(ctx context.Context, key SessionKey) (Session, bool, error)
func (s *MemorySessionStore) Update(ctx context.Context, key SessionKey, session Session) (bool, error)
func (s *MemorySessionStore) Replace(ctx context.Context, oldKey, newKey SessionKey, session Session) (bool, error)
func (s *MemorySessionStore) Delete(ctx context.Context, key SessionKey) error
func (s *MemorySessionStore) DeleteByPrincipal(ctx context.Context, principalID string) error

type SessionConfig struct {
	Store           SessionStore
	IdleTimeout     time.Duration
	AbsoluteTimeout time.Duration
	Now             func() time.Time
}

type Sessions struct{ /* unexported */ }

func NewSessions(cfg SessionConfig) (*Sessions, error)
func (s *Sessions) Create(ctx context.Context, principal Principal) (SessionID, Session, error)
func (s *Sessions) Rotate(ctx context.Context, old SessionID, principal Principal) (SessionID, Session, error)
func (s *Sessions) Renew(ctx context.Context, old SessionID, principal Principal) (SessionID, Session, error)
func (s *Sessions) Authenticate(ctx context.Context, id SessionID) (Session, error)
func (s *Sessions) Revoke(ctx context.Context, id SessionID) error
func (s *Sessions) RevokeAll(ctx context.Context, principalID string) error
```

`SessionStore` semantics are part of the contract:

- `Create` stores a new record and returns `ErrSessionExists` if the key is
  already present.
- `Get` returns `found=false` when the key is absent.
- `Update` replaces only an existing record and reports `found=false` when the
  key is absent. It never creates a record, so a session revoked while a
  request was authenticating cannot be resurrected by the request's save.
- `Replace` exchanges the old key and record for a new key and record atomically with respect to other operations, including `DeleteByPrincipal`. When the old key is absent it returns `false, nil`. If the old key exists but the destination is occupied, it returns `ErrSessionExists`. On failure neither record changes.
- `Delete` is idempotent and removes one key. `DeleteByPrincipal` is idempotent
  and removes every session whose principal has that ID.
- When full, `Create` uses the incoming record's `CreatedAt` as the clock and removes records at or past `ExpiresAt` or a nonzero `IdleExpiresAt`.

The memory store is protected by a mutex, keeps copies so callers cannot mutate
stored records, and refuses a new session with `ErrSessionStoreFull` when it
holds `maxSessions` records after removing expired ones on `Create`. It serves
one process only. It does not start a background goroutine; expired records are
removed by `Sessions.Authenticate` when it meets them, by `RevokeAll`, and by
`Create` when the store is full.

Stores must save the full record in `Create`, `Update` and `Replace` and rebuild it in `Get`, including `IdleExpiresAt`. Do not use the JSON encoding of `Session` as a persistence format: it redacts the token and omits the principal's unexported fields. Permissions are copied into the session's `Principal` and are not re-read from the application's user store.

`NewSessions` requires a non-nil `Store`. A zero timeout takes its default, a
negative timeout is `ErrInvalidConfig`, and an idle timeout greater than the
absolute timeout is `ErrInvalidConfig`. A nil `Now` uses `time.Now`.

`Create` refuses anonymous principals with `ErrAnonymousPrincipal`. A fresh record gets a new session ID and CSRF token, `CreatedAt` and `LastUsedAt` set to now, and the two deadlines computed from now. `Rotate` creates a fresh session and then deletes the old key. A zero or absent old ID does not prevent sign-in. If the delete fails, cleanup attempts to delete the new record with a separate one-second deadline. `Rotate` returns the delete error and any cleanup error.

Use `Renew` after privilege changes. It returns `ErrSessionRevoked` when the old record is missing, `ErrSessionExpired` when it is past a deadline, and `ErrInvalidConfig` if the new principal has a different ID. It issues fresh credentials only if `Replace` succeeds. If revocation wins before replacement, no new record is created. If replacement wins, `RevokeAll` still removes the new record because it belongs to the same principal.

`Authenticate` returns `ErrSessionNotFound` when the record is missing. It deletes expired records and returns `ErrSessionExpired`. If `IdleExpiresAt` is zero it uses `LastUsedAt` plus the configured timeout. It refreshes `LastUsedAt` and `IdleExpiresAt` and saves them with `Update`; a concurrent revoke that wins before the save returns `ErrSessionRevoked`. `Revoke` and `RevokeAll` delete one session or every session of a principal, respectively. Both are idempotent.

### 4. Passwords

Passwords are hashed with Argon2id through `golang.org/x/crypto/argon2` in the
standard PHC text form:

```text
$argon2id$v=19$m=19456,t=2,p=1$<salt>$<hash>
```

The defaults are 19 MiB (`19456` KiB), 2 iterations, 1 thread, a 16-byte salt
and a 32-byte key. Salt and key are unpadded standard base64. Parameters are
read strictly into bounded integers *before* `argon2.IDKey` is called, so a
damaged or huge stored value is an error, never a panic or a memory bomb.

```go
package password

const (
	DefaultMemoryKiB         = 19 * 1024 // 19 MiB, in KiB
	DefaultTime              = 2
	DefaultThreads           = 1
	DefaultSaltLength        = 16
	DefaultKeyLength         = 32
	DefaultMaxConcurrent     = 4
	DefaultMaxPasswordLength = 1024

	MaxMemoryKiB     = 256 * 1024 // 256 MiB, in KiB
	MaxTime          = 16
	MaxThreads       = 16
	MinSaltLength    = 8
	MaxSaltLength    = 64
	MinKeyLength     = 16
	MaxKeyLength     = 64
	MaxEncodedLength = 512
)

type Params struct {
	Memory     uint32
	Time       uint32
	Threads    uint8
	SaltLength uint32
	KeyLength  uint32
}

func DefaultParams() Params
func (p Params) Validate() error

type Options struct {
	Params            Params
	MaxConcurrent     int
	MaxPasswordLength int
}

type Hasher struct{ /* unexported */ }

func New(opts Options) (*Hasher, error)

type VerifyResult struct {
	Match       bool
	NeedsRehash bool
}

func (h *Hasher) Hash(ctx context.Context, password string) (string, error)
func (h *Hasher) Verify(ctx context.Context, password, encoded string) (VerifyResult, error)

type User struct {
	ID   string
	Hash string
}

type Lookup interface {
	Lookup(ctx context.Context, username string) (User, bool, error)
}

type SignInResult struct {
	User        User
	NeedsRehash bool
}

func (h *Hasher) SignIn(ctx context.Context, lookup Lookup, username, password string) (SignInResult, error)
```

`New` fills a zero `Params` or zero `Options` from `DefaultParams`, applies
`DefaultMaxConcurrent` when `MaxConcurrent` is zero and
`DefaultMaxPasswordLength` when `MaxPasswordLength` is zero, and refuses a
negative option, an out-of-range parameter (including memory below
`8*threads`), or a `MaxConcurrent` that is not positive. It also prepares one
dummy hash with the configured parameters for the unknown-user path.

The parser accepts only the exact `$argon2id$v=19$m=...,t=...,p=...$salt$hash`
shape: parameter order `m`, `t`, `p`, base-10 numbers without signs or
surrounding space, no extra fields, bounded lengths, bounded salt and key sizes,
and the bounds above. Any failure is `ErrMalformedHash`. `Verify` checks the
password length before hashing; a password over the limit is
`ErrPasswordTooLong`, never cut. A well-formed hash whose password differs
returns `Match=false` and no error. `NeedsRehash` is true when the stored
salt, key, memory, time or thread settings differ from the configured
parameters. `argon2.IDKey` is only reached after every bound has passed.

`Hash`, `Verify` and `SignIn` share a semaphore of `MaxConcurrent` hashes.
Waiting for a slot selects on the context, and a cancelled context returns its
error before any hash starts; the Argon2id call itself cannot be cancelled.
`Hash` and `Verify` never include the password or the encoded hash in an error.

`SignIn` looks up the username through `Lookup`. An unknown user still runs one
password check against the dummy hash with the supplied password, so unknown
user and wrong password both do one hash check and return the same
`ErrInvalidCredentials`. A lookup error is returned as a server error, not as
invalid credentials. A stored hash that fails to parse is a server error.
Success returns `SignInResult{User, NeedsRehash}`; the application builds the
`Principal` from its own user data.

### 5. Bearer tokens

The JWT module verifies tokens and never issues them. `New` requires an issuer,
an audience, at least one allowed algorithm and a key set. It refuses an empty
one, an unknown algorithm, `none`, duplicates, and a mix of shared-secret and
public-key algorithms.

```go
package jwt

type Algorithm string

const (
	HS256 Algorithm = "HS256"
	HS384 Algorithm = "HS384"
	HS512 Algorithm = "HS512"
	RS256 Algorithm = "RS256"
	RS384 Algorithm = "RS384"
	RS512 Algorithm = "RS512"
	PS256 Algorithm = "PS256"
	PS384 Algorithm = "PS384"
	PS512 Algorithm = "PS512"
	ES256 Algorithm = "ES256"
	ES384 Algorithm = "ES384"
	ES512 Algorithm = "ES512"
	EdDSA Algorithm = "EdDSA"
)

type Key struct {
	Algorithm Algorithm
	Material  any
}

type KeySet interface {
	Key(ctx context.Context, keyID string) (Key, error)
}

type FixedKeySet struct{ /* unexported */ }

func NewFixedKeySet(keys map[string]Key) (*FixedKeySet, error)
func (s *FixedKeySet) Key(ctx context.Context, keyID string) (Key, error)

const (
	DefaultMaxTokenLength = 4096
	MaxClockSkew          = 2 * time.Minute
)

type Config struct {
	Issuer           string
	Audience         string
	Algorithms       []Algorithm
	Keys             KeySet
	ClockSkew        time.Duration
	MaxTokenLength   int
	PermissionsClaim string
	Now              func() time.Time
}

type Verifier struct{ /* unexported */ }

func New(cfg Config) (*Verifier, error)
func (v *Verifier) Verify(ctx context.Context, token string) (security.Principal, error)
func (v *Verifier) Authenticate(ctx context.Context, req *http.Request) (security.AuthResult, error)
func (v *Verifier) Challenge() string
```

`Key` belongs to one algorithm. `NewFixedKeySet` requires a non-empty key ID
and material of the matching type: `[]byte` for `HS*`, `*rsa.PublicKey` for
`RS*` and `PS*`, `*ecdsa.PublicKey` on the matching curve for `ES*`, and
`ed25519.PublicKey` for `EdDSA`. HMAC secrets must be at least the hash length:
32 bytes for HS256, 48 for HS384 and 64 for HS512. RSA keys must be at least
2048 bits. These minimums are checked in `NewFixedKeySet` and again when a
custom `KeySet` returns a key. A key ID absent from the set is
`ErrUnknownKeyID`. The verifier reads the token header's `kid`, requires it to
be a non-empty string, asks the key set, and refuses a token whose algorithm is
not in `Config.Algorithms`, not equal to the key's algorithm, or not in the
supported public-key/shared-secret group. A public-key value therefore cannot
be used as an HMAC secret. Any token carrying a `crit` header is refused,
because the library understands no JWS extensions (RFC 7515 section 4.1.11).
`KeySet` errors make `Verify` fail.

`MaxTokenLength` defaults to `DefaultMaxTokenLength` and is checked before any
parse; an over-length token is `ErrTokenTooLong`. `ClockSkew` defaults to zero
and may not exceed `MaxClockSkew`; larger or negative values are
`ErrInvalidConfig`. Expiry is required (`exp`); `iss`, `aud` and `exp` are
verified, and `nbf` is checked when present, all with the configured skew.
`Verify` returns `ErrInvalidToken` for any parse, signature or claim failure,
including a wrong issuer, wrong audience, expired token, missing expiry, token
not yet valid, `none` algorithm, a disallowed algorithm, an unknown key ID and a
changed signature.

The principal from a valid token has ID from the required non-empty `sub`
claim, method `"jwt"`, and permissions from the claim named by
`PermissionsClaim` (default `"permissions"`), which is either absent or an
array of strings. `Authenticate` accepts the token only from one
`Authorization` header in the form `Bearer <token>`: a missing header or a
different scheme is `NoCredentials`, a malformed or invalid Bearer token is
`BadCredentials` and never an error that becomes anonymous, and a valid token
returns `Authenticated(principal, MechanismBearer)`. `Challenge` returns
`"Bearer"`.

`Verify` returns detailed sentinel errors for the application. `Authenticate` returns `BadCredentials` with a nil error for invalid or over-long tokens and unknown key IDs. Other key lookup failures, invalid key material returned by a custom key set, and cancelled or timed-out contexts are server errors. Invalid key material is no longer wrapped in `ErrInvalidToken`.

### 6. Voters, traces and the audit hook

A voter answers allow, deny or abstain for one principal, one permission and an
optional object. The only strategy shipped is the default: any deny wins;
otherwise at least one allow is required; all abstaining, and no voters, are
deny. No other strategy is offered because no concrete use is named; adding one
would need its own record and tests.

```go
type Vote uint8

const (
	VoteAbstain Vote = iota
	VoteAllow
	VoteDeny
)

func (v Vote) String() string

type AccessRequest struct {
	Principal  Principal
	Permission string
	Object     any
}

type Voter interface {
	Name() string
	Vote(ctx context.Context, request AccessRequest) (Vote, error)
}

type VoterFunc struct{ /* unexported */ }

func NewVoterFunc(name string, fn func(ctx context.Context, request AccessRequest) (Vote, error)) VoterFunc
func (v VoterFunc) Name() string
func (v VoterFunc) Vote(ctx context.Context, request AccessRequest) (Vote, error)

type PermissionVoter struct{ /* unexported */ }

func NewPermissionVoter(name string) PermissionVoter
func (v PermissionVoter) Name() string
func (v PermissionVoter) Vote(ctx context.Context, request AccessRequest) (Vote, error)

type VoteResult struct {
	Voter   string
	Vote    Vote
	Errored bool
}

type Trace struct {
	Permission string
	Votes      []VoteResult
}

type Decision struct {
	Allowed bool
	Traces  []Trace
}

type AuditRecord struct {
	PrincipalID string
	Traces      []Trace
	Allowed     bool
}

type AuditFunc func(ctx context.Context, record AuditRecord)

type DeciderConfig struct {
	Voters []Voter
	Audit  AuditFunc
}

type Decider struct{ /* unexported */ }

func NewDecider(cfg DeciderConfig) (*Decider, error)
func (d *Decider) Decide(ctx context.Context, principal Principal, permission string, object any) (Decision, error)
func (d *Decider) DecideAll(ctx context.Context, principal Principal, permissions []string, object any) (Decision, error)

type VoterError struct {
	Voter      string
	Permission string
	Panicked   bool
	Err        error
}

func (e *VoterError) Error() string
func (e *VoterError) Unwrap() error
```

`NewDecider` refuses a nil voter, an empty name, a duplicate name and a nil
vote function in `VoterFunc`, with `ErrInvalidVoter`.

`Decide` checks one permission. `DecideAll` requires every permission in the
order given; it is allowed only when every permission's trace is allowed. The
decision list is evaluated in configuration order for every permission, even
after a deny, so the trace is deterministic and complete. Every voter is asked
even after one denies; each `VoteResult` records its name, its vote and whether
it errored. A `Vote` value other than allow, deny or abstain is an error and a
deny for that permission, with `ErrInvalidVote` wrapped by the `*VoterError`;
it never counts as abstaining. A voter error or panic is likewise a deny and
yields a `*VoterError` from `Decide` or `DecideAll`; the decision is still
returned and remains denied. `VoterError` unwraps to the voter's error. A panic
is reported as `Panicked=true` with no panic value, so request data cannot leak
into the error.

`PermissionVoter` is the ready-made voter for the permissions a principal
already holds: it allows when `request.Principal.HasPermission(request.Permission)`
and otherwise abstains. `NewPermissionVoter(name)` sets its voter name, and an
empty name (including the zero value) uses `"permissions"`. Applications that
need different behaviour can still write their own voter or use `VoterFunc`.

Empty permission text is denied and returns `ErrEmptyPermission`. An empty list
passed to `DecideAll` is denied with no error. Anonymous principals are
evaluated like any other principal; the guard requires sign-in before calling
the decider for a protected route.

The trace names only each voter and its answer (`allow`, `deny`, `abstain`) and
whether it errored. It never contains a token, cookie, session ID, password,
principal method or the object. `Decision` and `AuditRecord` carry copies of
the trace. `AuditFunc` is called synchronously once per `Decide` or `DecideAll`
with the principal ID, the trace and the outcome; it is called for allowed and
denied decisions alike. The library writes no logs; an audit hook is the only
outbound decision path.

### 7. CSRF tokens, cookies and the form body

The CSRF token is bound to a session through the session record. A request
authenticated by a cookie session and using a state-changing method must carry
that session's token, either in the configured header (default `X-CSRF-Token`)
or in the configured form field (default `_csrf`). Tokens are compared in
constant time after strict parsing. A missing stored token never matches. A request authenticated by bearer token
does not need a token. If a request carries both a valid bearer token and a
session cookie, the bearer token wins: the cookie is ignored for this request,
the bearer principal is used, and no CSRF token is required. If the
`Authorization` header carries an invalid bearer token, the request is refused
with 401 and the cookie does not rescue it. This follows from the bearer
authenticator running first and `AuthBadCredentials` stopping the chain; a
browser cannot attach a `Bearer` header cross-site without a CORS preflight.

The cookie is named `__Host-session`, with `Secure`, `HttpOnly`,
`SameSite=Lax`, `Path=/` and no `Domain`. Local development without HTTPS needs
the explicitly alarming option
`AllowInsecureCookiesForLocalDevelopmentOnly`; when set, the cookie is named
`session` (the `__Host-` prefix requires `Secure` in browsers), keeps
`HttpOnly`, `SameSite=Lax` and `Path=/`, has no `Domain`, and drops `Secure`.
The library never sets a `Domain`. Signing out expires the cookie with an
empty value and `MaxAge=-1`; signing in sets an absolute `Expires` from the
session record.

Before the token layer, every state-changing request passes through the
standard `http.CrossOriginProtection`, configured with any trusted origins the
application supplies. This includes the login route. The token layer skips
safe methods (`GET`, `HEAD`, `OPTIONS`, `TRACE`) and applies to cookie-session
requests only; a public state-changing route such as login has the
cross-origin layer, and its handler creates the session itself.

A browser application on another origin needs that origin in both `http`'s
CORS `AllowedOrigins` and `httpguard.Config.TrustedOrigins`: the first lets
the request's CORS preflight and response through, while the second lets
`CrossOriginProtection` accept the state-changing request.

Reading the form token must not consume the body. The guard reads up to `MaxFormBytes` plus one byte to detect an oversized body (without adding one at `math.MaxInt64`). It restores the body and `ContentLength` before returning and extracts only the configured field. A body over the limit answers 413 with code `REQUEST_ENTITY_TOO_LARGE` before any handler runs. The default limit is 1 MiB.

### 8. Rate limits

A rate limit is a fixed window anchored when a key is first seen in the window:
the first request starts the window; `Requests` requests are allowed; the next
one is denied until `windowEnd`.

```go
type RateLimit struct {
	Requests int
	Window   time.Duration
}

func (l RateLimit) Validate() error

type RateResult struct {
	Allowed    bool
	Remaining  int
	RetryAfter time.Duration
}

type RateLimitStore interface {
	Allow(ctx context.Context, key string, limit RateLimit, now time.Time) (RateResult, error)
}

type MemoryRateLimitStore struct{ /* unexported */ }

func NewMemoryRateLimitStore(maxKeys int) (*MemoryRateLimitStore, error)
func (s *MemoryRateLimitStore) Allow(ctx context.Context, key string, limit RateLimit, now time.Time) (RateResult, error)
```

`Validate` requires `Requests > 0` and `Window > 0`, otherwise
`ErrInvalidConfig`. `Allow` rejects an invalid limit with `ErrInvalidConfig`.
`Remaining` is the count left after this request; a denied result has
`Allowed=false`, `Remaining=0` and `RetryAfter` until the window ends. A request
at or after `windowEnd` starts a new window and is allowed. The memory store is
thread-safe, serves one process only, and has a maximum number of keys. Before
adding a new key it removes entries whose window has ended from a heap ordered
by window end, so it does not scan every entry; if the store is still at
`maxKeys`, a new key gets `ErrRateLimitStoreFull` and the store does not grow.
Limits may have different windows. Existing keys continue to be counted and no
background goroutine runs. The HTTP guard fails closed on a store error with
503, so a full store never lets everyone through.

In the guard, an `http` route's `RatePolicy` name is looked up in
`Config.RateLimits`. The store key combines the policy name with a client key
from `Config.RateKey`, or the default: `principal:<ID>` for an authenticated
principal, otherwise `remote:<host>` from `req.RemoteAddr` with the port
removed. The guard never reads `X-Forwarded-For` itself; `http`'s explicit
`TrustedProxies` setting already rewrites `RemoteAddr` before global middleware
runs. An IPv6 remote address is reduced to its first 64 bits (a `/64` prefix),
and an IPv4-mapped IPv6 address is treated as IPv4, so one home connection does
not get a different key for every address. A 429 response carries
`Retry-After` in whole seconds, at least 1.

### 9. The HTTP guard

```go
package httpguard

const (
	SecureCookieName                    = "__Host-session"
	InsecureLocalDevelopmentCookieName  = "session"
	DefaultCSRFHeader                   = "X-CSRF-Token"
	DefaultCSRFFormField                = "_csrf"
	DefaultMaxFormBytes                 = 1 << 20
	MiddlewareName                      = "httpguard"
)

type Config struct {
	Authenticators                              []security.Authenticator
	Decider                                     *security.Decider
	Sessions                                    *security.Sessions
	RateStore                                   security.RateLimitStore
	RateLimits                                  map[string]security.RateLimit
	RateKey                                     func(ctx context.Context, req *http.Request, principal security.Principal) string
	TrustedOrigins                              []string
	AllowInsecureCookiesForLocalDevelopmentOnly bool
	CSRFHeader                                  string
	CSRFFormField                               string
	MaxFormBytes                                int64
	Now                                         func() time.Time
	OnError                                     ErrorFunc
}

type ErrorFunc func(ctx context.Context, route string, err error)

type Guard struct{ /* unexported */ }

func New(cfg Config) (*Guard, error)
func (g *Guard) Middleware() httpx.MiddlewareSpec
func (g *Guard) Public(names ...string)
func (g *Guard) SignedIn(names ...string)
func (g *Guard) Seal(router *httpx.Router) error
func (g *Guard) SignIn(ctx context.Context, p security.Principal) (security.Session, error)
func (g *Guard) Renew(ctx context.Context, p security.Principal) (security.Session, error)
func (g *Guard) SignOut(ctx context.Context) error
func (g *Guard) CSRFFormField(ctx context.Context) (name, value string)
func (g *Guard) IdentifyVisitor(ctx context.Context) (context.Context, error)
func SessionFromContext(ctx context.Context) (security.Session, bool)

type SealProblem struct {
	Route   string
	Method  string
	Pattern string
	Problem string
}

type SealError struct {
	Problems []SealProblem
}

func (e *SealError) Error() string
```

`New` requires a non-nil `Decider`, validates each configured `RateLimit`, and
requires a `RateStore` when any limit is configured. `MaxFormBytes` defaults to
`DefaultMaxFormBytes` when zero; negative is `ErrInvalidConfig`. `Now` defaults
to `time.Now`. `TrustedOrigins` are added to `http.CrossOriginProtection`; an
invalid origin is `ErrInvalidConfig`. A nil authenticator is refused. `Sessions`
may be nil, in which case there is no cookie-session authenticator and `SignIn`,
`Renew` and `SignOut` return `ErrSessionsNotConfigured`; when it is non-nil its
authenticator runs after every configured authenticator.

`OnError` is optional. When set, it receives the request context, the route
name and the error for sign-in/authenticator errors, session store errors,
rate store errors, voter errors, CSRF form read errors and late-route or route
mismatch errors. The answer to the client does not change, a refused request
is not an error, and the library never puts a token, cookie, session ID, CSRF
token or password into the error it passes. Errors from the application's own
authenticator, store or voter are passed through as that code returned them.

`Middleware` returns an `httpx.MiddlewareSpec` named `MiddlewareName` so it
appears in route descriptors. Before `Seal` succeeds, every request is refused
with 503 and code `GUARD_NOT_SEALED`; the router is never called. The guard
does not trust a route that was not sealed.

`Seal` installs a second middleware of its own with `router.Use`, named
`MiddlewareName`, at the end of the global chain. The first middleware records
the matched pattern in the request context. The second matches the request
again and refuses with 500 `GUARD_ROUTE_MISMATCH` when there is no decision or
the pattern differs, so middleware between the two cannot change the method
or path into another route. A failed `Seal` still installs this second
middleware, which refuses every request, and calling `Seal` again after a
repair does not install it twice.

`Public(names ...string)` marks named routes as public; `SignedIn(names ...string)`
marks named routes as requiring any signed-in principal. A named route may
carry permissions from `RequirePermission`, or be `Public`, or be `SignedIn`,
but only one of the three. Declarations are made before `Seal`.

`Seal` reads `router.Descriptors()` and builds the guard's own `*http.ServeMux`
from the snapshot. It collects every problem in one `*SealError`, sorted
deterministically:

- a route with no name;
- a route whose descriptors do not include the `httpguard` middleware;
- a route with no permission and no `Public` or `SignedIn` declaration;
- a route declared both `Public` and `SignedIn`;
- a route with a permission and also `Public` or `SignedIn`;
- a `Public` or `SignedIn` name that matches no route;
- a non-empty `RatePolicy` with no entry in `Config.RateLimits`;
- an empty or whitespace-surrounded permission.

On any problem nothing is sealed and the guard keeps refusing. A successful
second `Seal` returns `ErrAlreadySealed`.

On the first request after `Seal`, the guard compares the router's current
descriptors with the sealed snapshot once, safely for parallel requests. When a
route or middleware was added in between, every request is refused with 503
`GUARD_ROUTES_CHANGED` and `OnError` receives `ErrRoutesChanged`. Adding routes
or middleware while the server is running is not supported.

For each sealed request the guard finds the route with its own `ServeMux`.
`ServeMux.Handler` returns the matched pattern string, for example
`"GET /users/me"` for `HEAD /users/me`, an encoded segment or a path the mux
redirects to clean it. The guard maps that pattern to the sealed route,
applies the route's policy and then calls the router, which repeats the same
mux decision including any redirect. When the mux returns an empty pattern,
the guard returns its own 404 or 405 `httpx.Problem` and does not call the
router; for 405 it keeps the `Allow` header the standard mux computed. The
guard copies the standard mux's 404/405 status and headers for matching but
writes its own problem body, so a route added to the router after `Seal` stays
closed and never reaches its handler. When the mux matches, the guard applies,
in order:

1. the cross-origin check;
2. credential evaluation (the configured authenticators in order, then the
   session cookie authenticator), with bad credentials stopping the chain;
3. the rate limit when the route has a policy, using the principal if one
   authenticated and the remote-host key otherwise;
4. the authentication outcome: no credentials or bad credentials 401, an
   authenticator error 500;
5. the session-bound CSRF token check for unsafe methods when the mechanism is
   `MechanismSession`;
6. the permission decision when the route has permissions; any voter error,
   panic or deny, or any missing permission, is 403;
7. the router, with the principal and any session placed in the request
   context.

A public route performs steps 1, 3 and 7 (with no principal) and skips
authentication, CSRF token and permission checks. A `SignedIn` route performs
authentication and CSRF but no permission decision. A permission route performs every step.

`SignIn` creates a fresh session and `Renew` atomically replaces a live one for the same principal. Both return the new `Session` and set its cookie. Session helpers use the ID issued during the request before consulting the request's cookie. `SignOut` revokes the current session and expires the cookie, even on a store error. After sign-out the guard does not fall back to the incoming cookie. The cookie-changing helpers replace the guard's `Set-Cookie` line without modifying application cookies. `CSRFFormField(ctx)` returns the configured name and the current token, or an empty value when there is no session.

`IdentifyVisitor(ctx)` identifies a public route's visitor and returns a context holding the principal and, for cookie sessions, the session. It checks a session issued during the request first; otherwise it runs the ordinary authenticator chain. Missing, bad or expired credentials return an anonymous visitor with no error. Authenticator and store errors are returned. The public route itself never requires sign-in or touches the session store unless its handler asks.

The helpers take the context that `httpx` passes to the handler. `SignIn`, `Renew`, `SignOut` and `IdentifyVisitor` return `ErrNoRequestContext` if the context lacks this guard's middleware; `CSRFFormField` returns the configured name with an empty value. Use the helpers only on the handler goroutine during the request. Set cookies before the response starts so `httpx` keeps them for a normal value, an `httpx.Response` or an `httpx.Problem`.

Responses use `httpx.NewProblem` with `application/problem+json`. The stable
codes are:

| Status | Code | Meaning |
|---|---|---|
| 401 | `UNAUTHENTICATED` | No credentials, bad credentials, or expired/revoked session |
| 403 | `FORBIDDEN` | Signed in but not allowed |
| 403 | `CSRF_FAILED` | Cross-origin refusal or missing/wrong CSRF token |
| 404 | `NOT_FOUND` | No sealed route matched |
| 405 | `METHOD_NOT_ALLOWED` | A sealed route exists for another method; `Allow` is set |
| 413 | `REQUEST_ENTITY_TOO_LARGE` | Form body exceeded the CSRF read limit |
| 429 | `RATE_LIMITED` | Rate limit refused; `Retry-After` is set |
| 500 | `INTERNAL_ERROR` | Authenticator, session store or internal failure |
| 500 | `GUARD_ROUTE_MISMATCH` | Middleware changed the matched route after the guard checked it |
| 503 | `GUARD_NOT_SEALED` | The guard has not been sealed |
| 503 | `GUARD_ROUTES_CHANGED` | Routes or middleware changed after `Seal` |
| 503 | `RATE_LIMIT_UNAVAILABLE` | Rate-limit store error or a full store |

A 401 includes `WWW-Authenticate` for each distinct `Challenge()` of the
configured authenticators that implement `security.Challenger`, in order. The
problem body never names the voter, the permission, the principal or the
internal error. A preflight request that the `http` CORS configuration layer
answers never reaches the guard; an unallowed origin falls through the normal
rules and gets no route access. The guard writes no logs; the decider's audit
hook receives decisions.

Handlers read the principal with `security.PrincipalFromContext(req.Context())`
and the session with `httpguard.SessionFromContext(req.Context())`. The route
check is only the first line: an object-level check calls
`decider.Decide(ctx, principal, permission, object)` (or `DecideAll`) inside the
handler. The example shows refusing another user's record this way.

### 10. Test principals, conformance and descriptors

```go
package testprincipals

func New(id string, permissions ...string) security.Principal
func WithMethod(id, method string, permissions ...string) security.Principal
```

`New` builds a principal with method `"test"`. Both helpers panic on invalid
input; they are for tests only.

```go
package conformance

func SessionStore(t testing.TB, store security.SessionStore)
func RateLimitStore(t testing.TB, store security.RateLimitStore)
```

`SessionStore` checks create, get, update, replace and deletion, including principal isolation and the final record state after concurrent calls to `Delete` and `Update`. For stores that fill within the probe limit, it checks absolute and idle expiry on valid chronological records. `RateLimitStore` checks the fixed window, limit enforcement, reopening at the boundary, separate keys, invalid-limit refusal and concurrent requests against one key. Each check needs a fresh store with at least three live slots.

```go
package descriptor

const SchemaVersion = 1

type SourceSpan struct {
	File        string
	StartLine   uint32
	StartColumn uint32
	EndLine     uint32
	EndColumn   uint32
}

type Node struct {
	ID            string
	Kind          string
	Name          string
	SourceSpan    SourceSpan
	SchemaVersion int
	Confidence    string
	Evidence      string
}

type Edge struct {
	From       string
	Kind       string
	To         string
	Confidence string
	Evidence   string
}

type Graph struct {
	Revision      string
	Nodes         []Node
	Edges         []Edge
	SchemaVersion int
}

func Export(permissions []string) (Graph, error)
func (g Graph) JSON() ([]byte, error)
```

`Export` projects declared permission names onto the intelligence graph in the
style of `migration/descriptor`. Each distinct permission becomes one node of
kind `permission` with ID `permission:<name>` and name `<name>`, schema version
1, confidence `declared`, evidence `declared` and an empty source span, sorted
by ID. Duplicates collapse; an empty permission or one with surrounding
whitespace is an error. That ID spelling is the one `http`'s route graph
already produces (`permission:users.write`), so the two producers name the same
node. Edges are empty because a permission name declares no relationship on its
own. `Revision` is the SHA-256 of the canonical node and edge fields, and
`JSON` renders the deterministic document with the same field names as the
`migration` descriptor JSON. A returned `Graph` is a read-only snapshot; editing its fields does not refresh its revision.

### 11. Errors

```go
package security

var (
	ErrInvalidPrincipal   = errors.New("security: invalid principal")
	ErrInvalidAuthResult  = errors.New("security: invalid authenticator result")
	ErrInvalidConfig      = errors.New("security: invalid configuration")
	ErrAnonymousPrincipal = errors.New("security: anonymous principal cannot own a session")
	ErrInvalidSessionID   = errors.New("security: invalid session ID")
	ErrInvalidCSRFToken   = errors.New("security: invalid CSRF token")
	ErrSessionNotFound    = errors.New("security: session not found")
	ErrSessionExpired     = errors.New("security: session expired")
	ErrSessionRevoked     = errors.New("security: session revoked")
	ErrSessionExists      = errors.New("security: session already exists")
	ErrSessionStoreFull   = errors.New("security: session store is full")
	ErrRateLimitStoreFull = errors.New("security: rate limit store is full")
	ErrEmptyPermission    = errors.New("security: permission must not be empty")
	ErrInvalidVoter       = errors.New("security: invalid voter")
	ErrInvalidVote        = errors.New("security: invalid vote")
)

package password

var (
	ErrInvalidConfig      = errors.New("password: invalid configuration")
	ErrMalformedHash      = errors.New("password: malformed hash")
	ErrPasswordTooLong    = errors.New("password: password is too long")
	ErrInvalidCredentials = errors.New("password: invalid credentials")
)

package jwt

var (
	ErrInvalidConfig        = errors.New("jwt: invalid configuration")
	ErrUnsupportedAlgorithm = errors.New("jwt: unsupported algorithm")
	ErrMixedKeyTypes        = errors.New("jwt: shared-secret and public-key algorithms cannot be mixed")
	ErrInvalidKey           = errors.New("jwt: invalid verification key")
	ErrUnknownKeyID         = errors.New("jwt: unknown key ID")
	ErrTokenTooLong         = errors.New("jwt: token is too long")
	ErrInvalidToken         = errors.New("jwt: invalid token")
)

package httpguard

var (
	ErrInvalidConfig         = errors.New("httpguard: invalid configuration")
	ErrAlreadySealed         = errors.New("httpguard: guard is already sealed")
	ErrSessionsNotConfigured = errors.New("httpguard: sessions are not configured")
	ErrNoRequestContext      = errors.New("httpguard: guard middleware request context is missing or belongs to another guard")
	ErrRoutesChanged         = errors.New("httpguard: router routes or middleware changed after Seal")
	ErrRouteMismatch         = errors.New("httpguard: request route changed after the guard checked it")
)

type ErrorFunc func(ctx context.Context, route string, err error)
```

Errors never carry a password, token, cookie, session ID, CSRF token, object
value or panic value. Error messages may name a config field, a permission, a
voter name or a route name; none of those is a secret.

### 12. Defaults and limits

| Item | Default | Hard limit |
|---|---|---|
| Session ID | 32 random bytes, 43 base64url chars | exact length only |
| CSRF token | 32 random bytes, 43 base64url chars | exact length only |
| Session idle timeout | 30 minutes | positive, not above absolute |
| Session absolute timeout | 12 hours | positive |
| Memory session store | caller sets `maxSessions` | refuses above it |
| Password memory | 19456 KiB (19 MiB) | 262144 KiB (256 MiB) |
| Password iterations | 2 | 16 |
| Password threads | 1 | 16 |
| Password salt | 16 bytes | 8 to 64 bytes |
| Password key | 32 bytes | 16 to 64 bytes |
| Password encoded text | under 512 bytes | 512 bytes |
| Password length | 1024 bytes | 1024 bytes, never truncated |
| Concurrent hashes | 4 | caller option, positive |
| JWT token length | 4096 bytes | caller option, positive |
| JWT clock skew | 0 | 2 minutes |
| JWT HMAC secret | algorithm key size | at least 32, 48 or 64 bytes for HS256, HS384, HS512 |
| JWT RSA key | 2048 bits | at least 2048 bits |
| CSRF form read | 1 MiB | caller option, positive |
| Memory rate-limit store | caller sets `maxKeys` | refuses above it, prunes ended windows |

### 13. What the library does not protect against

- **TLS and transport.** HTTPS, HSTS, certificate handling and secure cookie
  transport are the server's job. The insecure cookie option is for local
  development only.
- **Safe methods that change state.** `CrossOriginProtection` treats `GET`,
  `HEAD`, `OPTIONS` and `TRACE` as safe; a handler must not change state on
  them. Middleware order, `httpx` configuration and server limits are the
  application's responsibility.
- **Requests without browser metadata.** The first CSRF layer follows
  `net/http`: a request with neither `Sec-Fetch-Site` nor `Origin` is assumed
  not to be a browser. The session-bound token in the second layer protects
  cookie-session state changes; bearer requests are not ambient browser
  credentials.
- **Non-browser and same-site risks.** DNS rebinding, XSS, subdomain takeover,
  malicious same-origin code, open redirects and template injection are outside
  this library. XSS in the application's origin can read the CSRF token and
  act as the user.
- **Authentication factors and issuance.** No OAuth, OpenID, passkeys, 2FA,
  password reset, token issuance or signing helper, key download, JWKS fetch or
  key rotation daemon. `jwt` verifies with caller-supplied keys only.
- **Storage.** No SQL, Redis or other distributed store ships here. Memory
  stores count per process; distributed consistency, locking, failover and
  session revocation across processes depend on the store the application
  supplies. The guard fails closed on a store error, but cannot guarantee
  availability.
- **Policy correctness.** The decider enforces the voters the application
  configures. The guard protects a route's declared permissions; it cannot
  protect an object the handler never checks. Route visibility, templates and
  links are not authorization boundaries.
- **User enumeration through timing.** Unknown users and wrong passwords each run one Argon2id check. Lookup time and malformed stored hashes can still distinguish the paths. After a password cost change, the dummy check uses the current settings; existing hashes use the parameters stored with them until rehashed, so their cost can differ.
- **Resource exhaustion beyond the named bounds.** Rate limits, maximum request
  body size for handlers, timeouts, upload limits and connection limits belong
  to `http` or the server. Argon2id cannot be cancelled once it starts.
- **Secret handling in application code.** The library redacts its own types
  and messages, and writes no logs, but an application or an audit hook can
  still log what it chooses. Go cannot guarantee zeroed memory for slices or
  strings after use.
- **Error values from voters.** `VoterError` unwraps to the caller-visible
  voter error; the voter must not put secrets in its error text. Traces and
  audit records never include that text.

## Specification examples

Specification §5 has no Go code block, so there is no code example to amend.
The guard sketch in the design is the call shape the contract keeps:

```go
guard, err := httpguard.New(httpguard.Config{ /* authenticators, decider, sessions, limits */ })
router.Use(guard.Middleware())
// ... register routes ...
guard.Public("users.login", "health")
err = guard.Seal(router)
```

The module split, the cookie+bearer rule and the single voter strategy are
recorded differences from the planned design, named in §1, §7 and §6. The
maintainer accepted them.

## Validation

The maintainer accepted ADR 0001 on 2026-12-24. Before the real code landed,
`internal/probe` compiled and used every signature in this record once
under Go 1.27.5 with `http` v0.3.0, `golang-jwt/jwt/v5` and `x/crypto` v0.62.0;
it was removed when the real packages replaced it. The probe corrected the ADR
where a signature or assumption did not work.

The test suite required for this contract covers:

- sign-in: bad credentials stop the chain; every listed JWT refusal reason;
  damaged and huge Argon2 parameters without panic or large allocation, plus a
  parser fuzz test; one dummy hash check for an unknown user, counted by call;
  session ID rotation; both time limits on a test clock; revoke against save
  with `-race`; the store never receiving a raw session ID;
- decisions: no voters, all abstain, one deny among allows, error, panic and
  two permissions with one granted all denied; fake secrets absent from errors,
  traces, audit records, `%+v` and JSON;
- CSRF and limits: missing, wrong and other-session tokens refused; cross-site
  login refused; form body preserved after checking; 50 parallel requests,
  window reopening and full-store behaviour;
- the guard with a real `httpx.Router`: pre-Seal refusal, all `Seal` problems at
  once, a route added after `Seal` answered 503 and never run, path parity with the
  router for every probed path, protected `HEAD`, 401/403/404/405/429 status,
  headers and problem code, working preflight and wrong origin denied.

## Consequences

- An application that uses only voters imports neither JWT nor `x/crypto` nor
  the HTTP adapter; the root module has no dependencies.
- Sessions are safe at rest by construction: a store leak yields hashes, not
  usable IDs. Rotating on every sign-in and privilege change closes session
  fixation.
- Every route is denied until `Seal` succeeds and unsealed routes are refused,
  so forgetting `Seal` fails closed. Register every route and middleware before
  `Seal`: a change found on the first request makes the guard refuse all
  requests, and a sealed guard cannot be sealed again.
- Voter errors and panics fail closed and remain visible to the caller while
  traces and audit records stay deterministic and redacted.
- The guard's 404/405/401/403/429 answers are stable problem codes; the
  `http` configuration layer still owns preflight and trusted proxies.
- The differences from the planned design are explicit: three optional
  modules, one default voter strategy, bearer-wins over cookie when both are
  present, a bounded body-preserving CSRF form reader, fail-closed full stores,
  and a permission-name descriptor without file parsing.
