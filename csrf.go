package security

import (
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"io"
)

// CSRFToken is an opaque, non-comparable CSRF token bound to one session.
// Use Equal to compare tokens.
type CSRFToken struct {
	_   [0]func()
	raw *[32]byte
}

// ParseCSRFToken strictly parses a 43 character unpadded base64url token.
func ParseCSRFToken(encoded string) (CSRFToken, error) {
	raw, ok := parseOpaque(encoded)
	if !ok {
		return CSRFToken{}, ErrInvalidCSRFToken
	}
	return CSRFToken{raw: &raw}, nil
}

// Encode returns the token text.
func (t CSRFToken) Encode() string {
	raw := opaqueBytes(t.raw)
	return base64.RawURLEncoding.EncodeToString(raw[:])
}

// IsZero reports whether the token is the uninitialized zero value.
func (t CSRFToken) IsZero() bool {
	return opaqueBytes(t.raw) == [32]byte{}
}

// Equal compares two CSRF tokens in constant time.
func (t CSRFToken) Equal(other CSRFToken) bool {
	a, b := opaqueBytes(t.raw), opaqueBytes(other.raw)
	return subtle.ConstantTimeCompare(a[:], b[:]) == 1
}

// String redacts the token.
func (t CSRFToken) String() string {
	return redactedValue
}

// GoString redacts the token.
func (t CSRFToken) GoString() string {
	return redactedValue
}

// Format redacts the token for every formatting verb.
func (t CSRFToken) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, redactedValue)
}

// MarshalJSON redacts the token.
func (t CSRFToken) MarshalJSON() ([]byte, error) {
	return []byte(`"[REDACTED]"`), nil
}

// MarshalText redacts the token.
func (t CSRFToken) MarshalText() ([]byte, error) {
	return []byte(redactedValue), nil
}

func newCSRFToken() (CSRFToken, error) {
	raw, err := newOpaque()
	if err != nil {
		return CSRFToken{}, err
	}
	return CSRFToken{raw: &raw}, nil
}

var (
	_ fmt.Stringer   = CSRFToken{}
	_ fmt.GoStringer = CSRFToken{}
)
