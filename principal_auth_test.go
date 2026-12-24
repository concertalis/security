package security_test

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/concertalis/security"
)

func TestPrincipalConstructionAndImmutability(t *testing.T) {
	if p := security.Anonymous(); p.ID() != "" || p.Method() != "anonymous" || !p.IsAnonymous() {
		t.Fatalf("Anonymous() = id %q method %q anonymous %v", p.ID(), p.Method(), p.IsAnonymous())
	}
	var zero security.Principal
	if !zero.IsAnonymous() {
		t.Fatal("zero Principal is not anonymous")
	}

	source := []string{"users.read", "users.write", "users.read"}
	p, err := security.NewPrincipal("user-1", "password", source...)
	if err != nil {
		t.Fatalf("NewPrincipal: %v", err)
	}
	source[0] = "changed"
	if got := p.Permissions(); len(got) != 2 || got[0] != "users.read" || got[1] != "users.write" {
		t.Fatalf("permissions = %v, want deduplicated order", got)
	}
	got := p.Permissions()
	got[0] = "mutated"
	if !p.HasPermission("users.read") || p.HasPermission("mutated") {
		t.Fatal("Permissions returned a mutable slice")
	}
	if !p.HasPermission("users.write") || p.HasPermission("admin") {
		t.Fatal("HasPermission is wrong")
	}
	if p.ID() != "user-1" || p.Method() != "password" || p.IsAnonymous() {
		t.Fatalf("principal fields = id %q method %q anonymous %v", p.ID(), p.Method(), p.IsAnonymous())
	}

	for _, tc := range []struct{ id, method string }{
		{"", "password"},
		{"user-1", ""},
		{" ", "password"},
		{"user-1", " password"},
		{"user-1 ", "password"},
		{"\tuser-1", "password"},
	} {
		if _, err := security.NewPrincipal(tc.id, tc.method); !errors.Is(err, security.ErrInvalidPrincipal) {
			t.Errorf("NewPrincipal(%q, %q) error = %v, want ErrInvalidPrincipal", tc.id, tc.method, err)
		}
	}
}

func TestPrincipalContext(t *testing.T) {
	if p, ok := security.PrincipalFromContext(context.Background()); ok || !p.IsAnonymous() {
		t.Fatalf("missing context principal = %+v, %v", p, ok)
	}
	p, err := security.NewPrincipal("user-1", "password", "users.read")
	if err != nil {
		t.Fatal(err)
	}
	ctx := security.WithPrincipal(context.Background(), p)
	got, ok := security.PrincipalFromContext(ctx)
	if !ok || got.ID() != "user-1" || !got.HasPermission("users.read") {
		t.Fatalf("round trip = %+v, %v", got, ok)
	}
}

func TestAuthOutcomeStrings(t *testing.T) {
	if security.AuthAuthenticated.String() == "" || security.AuthNoCredentials.String() == "" ||
		security.AuthBadCredentials.String() == "" {
		t.Fatal("outcome String is empty")
	}
	if security.AuthAuthenticated.String() == security.AuthNoCredentials.String() ||
		security.AuthNoCredentials.String() == security.AuthBadCredentials.String() {
		t.Fatal("outcome strings collide")
	}
	var zero security.AuthOutcome
	if zero.String() == "" {
		t.Fatal("zero outcome String is empty")
	}
}

func TestChainOutcomesAndValidation(t *testing.T) {
	p, err := security.NewPrincipal("user-1", "password")
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest(http.MethodGet, "/", nil)
	failing := security.AuthenticatorFunc(func(context.Context, *http.Request) (security.AuthResult, error) {
		return security.BadCredentials(), nil
	})
	called := false
	later := security.AuthenticatorFunc(func(context.Context, *http.Request) (security.AuthResult, error) {
		called = true
		return security.Authenticated(p, security.MechanismBearer), nil
	})
	chain, err := security.NewChain(failing, later)
	if err != nil {
		t.Fatal(err)
	}
	got, err := chain.Authenticate(context.Background(), req)
	if err != nil {
		t.Fatalf("Authenticate: %v", err)
	}
	if got.Outcome != security.AuthBadCredentials || called {
		t.Fatalf("outcome = %v, later called = %v", got.Outcome, called)
	}

	// No credentials lets the next authenticator answer.
	none := security.AuthenticatorFunc(func(context.Context, *http.Request) (security.AuthResult, error) {
		return security.NoCredentials(), nil
	})
	chain, err = security.NewChain(none, later)
	if err != nil {
		t.Fatal(err)
	}
	called = false
	got, err = chain.Authenticate(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if got.Outcome != security.AuthAuthenticated || got.Principal.ID() != "user-1" ||
		got.Mechanism != security.MechanismBearer || !called {
		t.Fatalf("result = %+v, called = %v", got, called)
	}

	// All abstaining returns no credentials.
	chain, err = security.NewChain(none, none)
	if err != nil {
		t.Fatal(err)
	}
	got, err = chain.Authenticate(context.Background(), req)
	if err != nil || got.Outcome != security.AuthNoCredentials {
		t.Fatalf("all none = %+v, %v", got, err)
	}

	// An error stops the chain and is not anonymous.
	boom := errors.New("boom")
	returningErr := security.AuthenticatorFunc(func(context.Context, *http.Request) (security.AuthResult, error) {
		return security.NoCredentials(), boom
	})
	chain, err = security.NewChain(returningErr, later)
	if err != nil {
		t.Fatal(err)
	}
	called = false
	if _, err := chain.Authenticate(context.Background(), req); !errors.Is(err, boom) || called {
		t.Fatalf("error chain err = %v, later called = %v", err, called)
	}

	// Invalid results are never treated as anonymous.
	invalid := []struct {
		name   string
		result security.AuthResult
	}{
		{"authenticated anonymous", security.Authenticated(security.Anonymous(), security.MechanismBearer)},
		{"no credentials with principal", security.AuthResult{Outcome: security.AuthNoCredentials, Principal: p}},
		{"bad credentials with principal", security.AuthResult{Outcome: security.AuthBadCredentials, Principal: p}},
		{"unknown outcome", security.AuthResult{Outcome: security.AuthOutcome(99)}},
	}
	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			auth := security.AuthenticatorFunc(func(context.Context, *http.Request) (security.AuthResult, error) {
				return tc.result, nil
			})
			chain, err := security.NewChain(auth)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := chain.Authenticate(context.Background(), req); !errors.Is(err, security.ErrInvalidAuthResult) {
				t.Fatalf("error = %v, want ErrInvalidAuthResult", err)
			}
		})
	}

	if _, err := security.NewChain(nil); !errors.Is(err, security.ErrInvalidConfig) {
		t.Fatalf("nil authenticator error = %v, want ErrInvalidConfig", err)
	}
	if _, err := security.NewChain(); err != nil {
		t.Fatalf("empty chain error = %v", err)
	}
}
