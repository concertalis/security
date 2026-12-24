package security_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"time"

	"github.com/concertalis/security"
)

func ExampleNewPrincipal() {
	principal, err := security.NewPrincipal("alice", "password", "records.read", "records.write", "records.read")
	if err != nil {
		panic(err)
	}
	fmt.Println(principal.ID(), principal.Method())
	fmt.Println(principal.Permissions())
	fmt.Println(principal.HasPermission("records.write"), principal.HasPermission("records.delete"))
	// Output:
	// alice password
	// [records.read records.write]
	// true false
}

func ExampleNewChain() {
	first := security.AuthenticatorFunc(func(context.Context, *http.Request) (security.AuthResult, error) {
		return security.NoCredentials(), nil
	})
	second := security.AuthenticatorFunc(func(context.Context, *http.Request) (security.AuthResult, error) {
		return security.BadCredentials(), nil
	})
	asked := false
	third := security.AuthenticatorFunc(func(context.Context, *http.Request) (security.AuthResult, error) {
		asked = true
		return security.NoCredentials(), nil
	})
	chain, err := security.NewChain(first, second, third)
	if err != nil {
		panic(err)
	}
	result, err := chain.Authenticate(context.Background(), httptest.NewRequest(http.MethodGet, "/", nil))
	if err != nil {
		panic(err)
	}
	fmt.Println(result.Outcome)
	fmt.Println(asked)
	// Output:
	// bad_credentials
	// false
}

func ExampleNewSessions() {
	store, err := security.NewMemorySessionStore(16)
	if err != nil {
		panic(err)
	}
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	sessions, err := security.NewSessions(security.SessionConfig{
		Store: store,
		Now:   func() time.Time { return now },
	})
	if err != nil {
		panic(err)
	}
	principal, err := security.NewPrincipal("alice", "password", "records.read")
	if err != nil {
		panic(err)
	}
	ctx := context.Background()
	id, session, err := sessions.Create(ctx, principal)
	if err != nil {
		panic(err)
	}
	fmt.Println(id)
	fmt.Println(session.Principal.ID(), session.CSRFToken)
	restored, err := sessions.Authenticate(ctx, id)
	if err != nil {
		panic(err)
	}
	fmt.Println(restored.Principal.ID())
	rotated, _, err := sessions.Rotate(ctx, id, principal)
	if err != nil {
		panic(err)
	}
	_, err = sessions.Authenticate(ctx, id)
	fmt.Println(errors.Is(err, security.ErrSessionNotFound))
	if revokeErr := sessions.Revoke(ctx, rotated); revokeErr != nil {
		panic(revokeErr)
	}
	_, err = sessions.Authenticate(ctx, rotated)
	fmt.Println(errors.Is(err, security.ErrSessionNotFound))
	// Output:
	// [REDACTED]
	// alice [REDACTED]
	// alice
	// true
	// true
}

func ExampleNewDecider() {
	voter := security.NewVoterFunc("owner", func(_ context.Context, request security.AccessRequest) (security.Vote, error) {
		owner, ok := request.Object.(string)
		if !ok {
			return security.VoteAbstain, nil
		}
		if owner == request.Principal.ID() {
			return security.VoteAllow, nil
		}
		return security.VoteDeny, nil
	})
	decider, err := security.NewDecider(security.DeciderConfig{
		Voters: []security.Voter{voter},
		Audit: func(_ context.Context, record security.AuditRecord) {
			fmt.Println("audit", record.PrincipalID, record.Allowed)
		},
	})
	if err != nil {
		panic(err)
	}
	alice, err := security.NewPrincipal("alice", "password", "records.read")
	if err != nil {
		panic(err)
	}
	ctx := context.Background()
	own, err := decider.Decide(ctx, alice, "records.read", "alice")
	if err != nil {
		panic(err)
	}
	fmt.Println("own", own.Allowed)
	other, err := decider.Decide(ctx, alice, "records.read", "bob")
	if err != nil {
		panic(err)
	}
	vote := other.Traces[0].Votes[0]
	fmt.Println("other", other.Allowed, vote.Voter, vote.Vote)
	// Output:
	// audit alice true
	// own true
	// audit alice false
	// other false owner deny
}

func ExampleNewMemoryRateLimitStore() {
	store, err := security.NewMemoryRateLimitStore(100)
	if err != nil {
		panic(err)
	}
	now := time.Date(2026, 2, 3, 4, 5, 6, 0, time.UTC)
	limit := security.RateLimit{Requests: 2, Window: time.Minute}
	for i := range 3 {
		result, err := store.Allow(context.Background(), "client", limit, now.Add(time.Duration(i)*time.Second))
		if err != nil {
			panic(err)
		}
		fmt.Println(result.Allowed, result.Remaining, result.RetryAfter)
	}
	// Output:
	// true 1 0s
	// true 0 0s
	// false 0 58s
}
