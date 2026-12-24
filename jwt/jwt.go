// Package jwt verifies bearer JSON Web Tokens and never issues them.
package jwt

import (
	"context"
	"errors"
	"time"
)

// Algorithm names the supported JWS signing algorithms. The "none" algorithm
// is deliberately absent.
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

// Errors returned by the jwt package. They never contain tokens or keys.
var (
	ErrInvalidConfig        = errors.New("jwt: invalid configuration")
	ErrUnsupportedAlgorithm = errors.New("jwt: unsupported algorithm")
	ErrMixedKeyTypes        = errors.New("jwt: shared-secret and public-key algorithms cannot be mixed")
	ErrInvalidKey           = errors.New("jwt: invalid verification key")
	ErrUnknownKeyID         = errors.New("jwt: unknown key ID")
	ErrTokenTooLong         = errors.New("jwt: token is too long")
	ErrInvalidToken         = errors.New("jwt: invalid token")
)

// Key belongs to exactly one algorithm.
type Key struct { //nolint:govet // fieldalignment: documented field order.
	Algorithm Algorithm
	Material  any
}

// KeySet resolves a key ID to its verification key.
type KeySet interface {
	Key(ctx context.Context, keyID string) (Key, error)
}

const (
	DefaultMaxTokenLength = 4096
	MaxClockSkew          = 2 * time.Minute
)

// Config configures a Verifier. Issuer, Audience, Algorithms and Keys are
// required.
type Config struct { //nolint:govet // fieldalignment: documented field order.
	Issuer           string
	Audience         string
	Algorithms       []Algorithm
	Keys             KeySet
	ClockSkew        time.Duration
	MaxTokenLength   int
	PermissionsClaim string
	Now              func() time.Time
}
