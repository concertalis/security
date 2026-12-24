package security

import (
	"context"
	"fmt"
	"net/http"
)

// AuthOutcome is the answer an authenticator gives about a request.
type AuthOutcome uint8

const (
	// AuthAuthenticated means the authenticator recognized valid credentials.
	AuthAuthenticated AuthOutcome = iota + 1
	// AuthNoCredentials means this authenticator found no credentials of its kind.
	AuthNoCredentials
	// AuthBadCredentials means credentials of this kind were present and invalid.
	AuthBadCredentials
)

// String names the outcome.
func (o AuthOutcome) String() string {
	switch o {
	case AuthAuthenticated:
		return "authenticated"
	case AuthNoCredentials:
		return "no_credentials"
	case AuthBadCredentials:
		return "bad_credentials"
	default:
		return "unknown"
	}
}

// AuthMechanism names how a principal authenticated.
type AuthMechanism string

const (
	MechanismSession AuthMechanism = "session"
	MechanismBearer  AuthMechanism = "bearer"
)

// AuthResult is the result of one authenticator or a chain.
type AuthResult struct { //nolint:govet // fieldalignment: documented field order.
	Outcome   AuthOutcome
	Principal Principal
	Mechanism AuthMechanism
}

// Authenticated builds a successful result.
func Authenticated(p Principal, mechanism AuthMechanism) AuthResult {
	return AuthResult{Outcome: AuthAuthenticated, Principal: p, Mechanism: mechanism}
}

// NoCredentials reports that no credentials of this kind were presented.
func NoCredentials() AuthResult {
	return AuthResult{Outcome: AuthNoCredentials}
}

// BadCredentials reports that credentials were presented and rejected.
func BadCredentials() AuthResult {
	return AuthResult{Outcome: AuthBadCredentials}
}

// Authenticator evaluates request credentials.
type Authenticator interface {
	Authenticate(ctx context.Context, req *http.Request) (AuthResult, error)
}

// AuthenticatorFunc adapts a function into an Authenticator.
type AuthenticatorFunc func(ctx context.Context, req *http.Request) (AuthResult, error)

// Authenticate calls the underlying function.
func (f AuthenticatorFunc) Authenticate(ctx context.Context, req *http.Request) (AuthResult, error) {
	return f(ctx, req)
}

// Challenger is implemented by authenticators that name a WWW-Authenticate
// challenge.
type Challenger interface {
	Challenge() string
}

// Chain asks authenticators in order.
type Chain struct {
	authenticators []Authenticator
}

// NewChain builds a chain and refuses a nil authenticator.
func NewChain(authenticators ...Authenticator) (*Chain, error) {
	copied := make([]Authenticator, len(authenticators))
	for i, authenticator := range authenticators {
		if authenticator == nil {
			return nil, fmt.Errorf("%w: authenticator %d is nil", ErrInvalidConfig, i)
		}
		copied[i] = authenticator
	}
	return &Chain{authenticators: copied}, nil
}

// Authenticate asks each authenticator until one answers something other than
// no credentials. Invalid results and errors stop the chain.
func (c *Chain) Authenticate(ctx context.Context, req *http.Request) (AuthResult, error) {
	for i, authenticator := range c.authenticators {
		result, err := authenticator.Authenticate(ctx, req)
		if err != nil {
			return AuthResult{}, err
		}
		switch result.Outcome {
		case AuthAuthenticated:
			if result.Principal.IsAnonymous() {
				return AuthResult{}, fmt.Errorf("%w: authenticator %d authenticated an anonymous principal", ErrInvalidAuthResult, i)
			}
			return result, nil
		case AuthNoCredentials:
			if !result.Principal.IsAnonymous() {
				return AuthResult{}, fmt.Errorf("%w: authenticator %d returned principal with no credentials", ErrInvalidAuthResult, i)
			}
		case AuthBadCredentials:
			if !result.Principal.IsAnonymous() {
				return AuthResult{}, fmt.Errorf("%w: authenticator %d returned principal with bad credentials", ErrInvalidAuthResult, i)
			}
			return result, nil
		default:
			return AuthResult{}, fmt.Errorf("%w: authenticator %d returned unknown outcome", ErrInvalidAuthResult, i)
		}
	}
	return NoCredentials(), nil
}
