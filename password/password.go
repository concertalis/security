// Package password hashes and verifies passwords with Argon2id in PHC text
// form and provides a sign-in helper with timing-safe unknown-user checks.
package password

import (
	"context"
	"errors"
	"fmt"
)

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

// Errors returned by the password package. They never contain a password.
var (
	ErrInvalidConfig      = errors.New("password: invalid configuration")
	ErrMalformedHash      = errors.New("password: malformed hash")
	ErrPasswordTooLong    = errors.New("password: password is too long")
	ErrInvalidCredentials = errors.New("password: invalid credentials")
)

// Params are the Argon2id parameters in a stored hash.
type Params struct {
	Memory     uint32
	Time       uint32
	Threads    uint8
	SaltLength uint32
	KeyLength  uint32
}

// DefaultParams returns the recommended Argon2id parameters.
func DefaultParams() Params {
	return Params{
		Memory:     DefaultMemoryKiB,
		Time:       DefaultTime,
		Threads:    DefaultThreads,
		SaltLength: DefaultSaltLength,
		KeyLength:  DefaultKeyLength,
	}
}

// Validate enforces the documented bounds.
func (p Params) Validate() error {
	switch {
	case p.Memory == 0 || p.Memory > MaxMemoryKiB:
		return fmt.Errorf("%w: memory must be between 1 and %d KiB", ErrInvalidConfig, MaxMemoryKiB)
	case p.Time == 0 || p.Time > MaxTime:
		return fmt.Errorf("%w: time must be between 1 and %d", ErrInvalidConfig, MaxTime)
	case p.Threads == 0 || p.Threads > MaxThreads:
		return fmt.Errorf("%w: threads must be between 1 and %d", ErrInvalidConfig, MaxThreads)
	case p.Memory < 8*uint32(p.Threads):
		return fmt.Errorf("%w: memory must be at least 8 KiB per thread", ErrInvalidConfig)
	case p.SaltLength < MinSaltLength || p.SaltLength > MaxSaltLength:
		return fmt.Errorf("%w: salt length must be between %d and %d bytes", ErrInvalidConfig, MinSaltLength, MaxSaltLength)
	case p.KeyLength < MinKeyLength || p.KeyLength > MaxKeyLength:
		return fmt.Errorf("%w: key length must be between %d and %d bytes", ErrInvalidConfig, MinKeyLength, MaxKeyLength)
	default:
		return nil
	}
}

// Options configures a Hasher. Zero values take defaults.
type Options struct {
	Params            Params
	MaxConcurrent     int
	MaxPasswordLength int
}

// VerifyResult reports whether a password matched and whether its hash uses
// older parameters.
type VerifyResult struct {
	Match       bool
	NeedsRehash bool
}

// User is the stored account record returned by a Lookup.
type User struct {
	ID   string
	Hash string
}

// Lookup finds an account by username. The application implements it.
type Lookup interface {
	Lookup(ctx context.Context, username string) (User, bool, error)
}

// SignInResult is returned when SignIn succeeds.
type SignInResult struct {
	User        User
	NeedsRehash bool
}
