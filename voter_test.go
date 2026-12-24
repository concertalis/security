package security_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/concertalis/security"
)

func TestVoteString(t *testing.T) {
	if security.VoteAllow.String() != "allow" || security.VoteDeny.String() != "deny" ||
		security.VoteAbstain.String() != "abstain" {
		t.Fatalf("vote strings = %q %q %q", security.VoteAllow, security.VoteDeny, security.VoteAbstain)
	}
	if got := security.Vote(99).String(); got == "" {
		t.Fatal("unknown vote String is empty")
	}
}

type nilVoter struct{}

func (*nilVoter) Name() string { return "nil" }
func (*nilVoter) Vote(context.Context, security.AccessRequest) (security.Vote, error) {
	return security.VoteAbstain, nil
}

func TestNewDeciderRejectsInvalidVoters(t *testing.T) {
	allow := func(context.Context, security.AccessRequest) (security.Vote, error) {
		return security.VoteAllow, nil
	}
	var typedNil *nilVoter
	cases := []struct {
		name   string
		voters []security.Voter
	}{
		{"nil interface", []security.Voter{nil}},
		{"typed nil pointer", []security.Voter{typedNil}},
		{"empty name", []security.Voter{security.NewVoterFunc("", allow)}},
		{"whitespace name", []security.Voter{security.NewVoterFunc(" \t", allow)}},
		{"nil vote function", []security.Voter{security.NewVoterFunc("v", nil)}},
		{"duplicate name", []security.Voter{
			security.NewVoterFunc("same", allow),
			security.NewVoterFunc("same", allow),
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := security.NewDecider(security.DeciderConfig{Voters: tc.voters}); !errors.Is(err, security.ErrInvalidVoter) {
				t.Fatalf("NewDecider error = %v, want ErrInvalidVoter", err)
			}
		})
	}

	// A typed nil stored in an interface must be refused, not called.
	if _, err := security.NewDecider(security.DeciderConfig{Voters: []security.Voter{typedNil}}); !errors.Is(err, security.ErrInvalidVoter) {
		t.Fatalf("typed nil error = %v", err)
	}
	if name := security.NewVoterFunc("v", allow).Name(); name != "v" {
		t.Fatalf("VoterFunc.Name = %q", name)
	}
	if _, err := (security.VoterFunc{}).Vote(context.Background(), security.AccessRequest{}); !errors.Is(err, security.ErrInvalidVoter) {
		t.Fatalf("zero VoterFunc.Vote error = %v", err)
	}
}

//nolint:govet // fieldalignment: test helper.
type recordedAudit struct {
	mu      sync.Mutex
	calls   int
	records []security.AuditRecord
	ctxs    []context.Context
}

func (a *recordedAudit) record(ctx context.Context, record security.AuditRecord) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.calls++
	a.records = append(a.records, cloneAuditRecord(record))
	a.ctxs = append(a.ctxs, ctx)
}

func (a *recordedAudit) count() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.calls
}

func cloneAuditRecord(record security.AuditRecord) security.AuditRecord {
	out := security.AuditRecord{PrincipalID: record.PrincipalID, Allowed: record.Allowed}
	if record.Traces != nil {
		out.Traces = make([]security.Trace, len(record.Traces))
		for i, trace := range record.Traces {
			out.Traces[i] = security.Trace{Permission: trace.Permission}
			if trace.Votes != nil {
				out.Traces[i].Votes = make([]security.VoteResult, len(trace.Votes))
				copy(out.Traces[i].Votes, trace.Votes)
			}
		}
	}
	return out
}

func TestDeciderDefaultStrategy(t *testing.T) {
	ctx := context.Background()
	principal := mustPrincipal(t, "user-1", "users.read")
	object := map[string]string{"id": "record-1"}

	var calls []string
	voter := func(name string, vote security.Vote) security.Voter {
		return security.NewVoterFunc(name, func(_ context.Context, request security.AccessRequest) (security.Vote, error) {
			calls = append(calls, name)
			if request.Principal.ID() != principal.ID() || request.Permission != "users.read" || request.Object == nil {
				t.Errorf("voter %s got request %+v", name, request)
			}
			return vote, nil
		})
	}

	//nolint:govet // fieldalignment: test table.
	cases := []struct {
		name      string
		voters    []security.Voter
		wantAllow bool
		wantVotes []security.VoteResult
	}{
		{
			name:      "no voters",
			voters:    nil,
			wantAllow: false,
			wantVotes: []security.VoteResult{},
		},
		{
			name: "all abstain",
			voters: []security.Voter{
				security.NewVoterFunc("one", func(context.Context, security.AccessRequest) (security.Vote, error) {
					calls = append(calls, "one")
					return security.VoteAbstain, nil
				}),
				security.NewVoterFunc("two", func(context.Context, security.AccessRequest) (security.Vote, error) {
					calls = append(calls, "two")
					return security.VoteAbstain, nil
				}),
			},
			wantAllow: false,
			wantVotes: []security.VoteResult{
				{Voter: "one", Vote: security.VoteAbstain},
				{Voter: "two", Vote: security.VoteAbstain},
			},
		},
		{
			name: "one deny among allows",
			voters: []security.Voter{
				voter("allow-1", security.VoteAllow),
				voter("deny", security.VoteDeny),
				voter("allow-2", security.VoteAllow),
			},
			wantAllow: false,
			wantVotes: []security.VoteResult{
				{Voter: "allow-1", Vote: security.VoteAllow},
				{Voter: "deny", Vote: security.VoteDeny},
				{Voter: "allow-2", Vote: security.VoteAllow},
			},
		},
		{
			name: "one allow among abstains",
			voters: []security.Voter{
				voter("abstain", security.VoteAbstain),
				voter("allow", security.VoteAllow),
			},
			wantAllow: true,
			wantVotes: []security.VoteResult{
				{Voter: "abstain", Vote: security.VoteAbstain},
				{Voter: "allow", Vote: security.VoteAllow},
			},
		},
		{
			name: "one allow among abstains",
			voters: []security.Voter{
				voter("abstain", security.VoteAbstain),
				voter("allow", security.VoteAllow),
			},
			wantAllow: true,
			wantVotes: []security.VoteResult{
				{Voter: "abstain", Vote: security.VoteAbstain},
				{Voter: "allow", Vote: security.VoteAllow},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			calls = nil
			audit := &recordedAudit{}
			decider, err := security.NewDecider(security.DeciderConfig{Voters: tc.voters, Audit: audit.record})
			if err != nil {
				t.Fatal(err)
			}
			decision, err := decider.Decide(ctx, principal, "users.read", object)
			if err != nil {
				t.Fatalf("Decide error = %v", err)
			}
			if decision.Allowed != tc.wantAllow {
				t.Fatalf("Allowed = %v, want %v", decision.Allowed, tc.wantAllow)
			}
			if len(decision.Traces) != 1 || decision.Traces[0].Permission != "users.read" {
				t.Fatalf("Traces = %+v", decision.Traces)
			}
			if !reflect.DeepEqual(decision.Traces[0].Votes, tc.wantVotes) {
				t.Fatalf("Votes = %+v, want %+v", decision.Traces[0].Votes, tc.wantVotes)
			}
			if audit.count() != 1 {
				t.Fatalf("audit calls = %d, want 1", audit.count())
			}
			record := audit.records[0]
			if record.PrincipalID != "user-1" || record.Allowed != tc.wantAllow ||
				!reflect.DeepEqual(record.Traces, decision.Traces) {
				t.Fatalf("audit record = %+v, want traces %+v", record, decision.Traces)
			}
			wantCalls := len(tc.wantVotes)
			if len(calls) != wantCalls {
				t.Fatalf("voter calls = %v, want %d calls in order", calls, wantCalls)
			}
		})
	}
}

func TestDeciderInvalidVoteIsErrorAndDenies(t *testing.T) {
	ctx := context.Background()
	principal := mustPrincipal(t, "user-1")
	audit := &recordedAudit{}
	decider, err := security.NewDecider(security.DeciderConfig{
		Voters: []security.Voter{
			security.NewVoterFunc("odd", func(context.Context, security.AccessRequest) (security.Vote, error) {
				return security.Vote(9), nil
			}),
			security.NewVoterFunc("allow", func(context.Context, security.AccessRequest) (security.Vote, error) {
				return security.VoteAllow, nil
			}),
		},
		Audit: audit.record,
	})
	if err != nil {
		t.Fatal(err)
	}
	decision, err := decider.Decide(ctx, principal, "users.read", nil)
	if decision.Allowed {
		t.Fatal("invalid vote allowed the decision")
	}
	if !errors.Is(err, security.ErrInvalidVote) {
		t.Fatalf("Decide error = %v, want ErrInvalidVote", err)
	}
	var voterErr *security.VoterError
	if !errors.As(err, &voterErr) {
		t.Fatalf("error = %v, want *VoterError", err)
	}
	if voterErr.Voter != "odd" || voterErr.Permission != "users.read" || voterErr.Panicked {
		t.Fatalf("VoterError = %+v", voterErr)
	}
	wantVotes := []security.VoteResult{
		{Voter: "odd", Vote: security.VoteDeny, Errored: true},
		{Voter: "allow", Vote: security.VoteAllow},
	}
	if !reflect.DeepEqual(decision.Traces[0].Votes, wantVotes) {
		t.Fatalf("votes = %+v, want %+v", decision.Traces[0].Votes, wantVotes)
	}
	if audit.count() != 1 || audit.records[0].Allowed {
		t.Fatalf("audit = %+v", audit.records)
	}
}

func TestPermissionVoterAllowsGrantedPermissionAndAbstainsOtherwise(t *testing.T) {
	ctx := context.Background()
	voter := security.NewPermissionVoter("permissions")
	if voter.Name() != "permissions" {
		t.Fatalf("Name() = %q, want permissions", voter.Name())
	}
	if name := (security.PermissionVoter{}).Name(); name == "" {
		t.Fatal("zero PermissionVoter has an empty name")
	}
	decider, err := security.NewDecider(security.DeciderConfig{Voters: []security.Voter{voter}})
	if err != nil {
		t.Fatal(err)
	}
	granted := mustPrincipal(t, "user-1", "users.read")

	decision, err := decider.Decide(ctx, granted, "users.read", nil)
	if err != nil || !decision.Allowed {
		t.Fatalf("Decide granted = %+v, %v", decision, err)
	}
	if got := decision.Traces[0].Votes; len(got) != 1 || got[0].Vote != security.VoteAllow || got[0].Errored {
		t.Fatalf("granted vote = %+v", got)
	}

	decision, err = decider.Decide(ctx, granted, "users.delete", nil)
	if err != nil || decision.Allowed {
		t.Fatalf("Decide ungranted = %+v, %v", decision, err)
	}
	if got := decision.Traces[0].Votes; len(got) != 1 || got[0].Vote != security.VoteAbstain || got[0].Errored {
		t.Fatalf("ungranted vote = %+v", got)
	}

	// Abstaining lets another voter's allow win.
	combined, err := security.NewDecider(security.DeciderConfig{
		Voters: []security.Voter{
			voter,
			security.NewVoterFunc("owner", func(context.Context, security.AccessRequest) (security.Vote, error) {
				return security.VoteAllow, nil
			}),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	decision, err = combined.Decide(ctx, mustPrincipal(t, "user-2"), "users.delete", nil)
	if err != nil || !decision.Allowed {
		t.Fatalf("Decide combined = %+v, %v", decision, err)
	}
	wantVotes := []security.VoteResult{
		{Voter: "permissions", Vote: security.VoteAbstain},
		{Voter: "owner", Vote: security.VoteAllow},
	}
	if !reflect.DeepEqual(decision.Traces[0].Votes, wantVotes) {
		t.Fatalf("combined votes = %+v, want %+v", decision.Traces[0].Votes, wantVotes)
	}
}

func TestDeciderVoterErrorDeniesAndKeepsError(t *testing.T) {
	ctx := context.Background()
	principal := mustPrincipal(t, "user-1")
	sentinel := errors.New("backend failed with fake-secret-password")

	var order []string
	voters := []security.Voter{
		security.NewVoterFunc("first", func(context.Context, security.AccessRequest) (security.Vote, error) {
			order = append(order, "first")
			return security.VoteAllow, nil
		}),
		security.NewVoterFunc("broken", func(context.Context, security.AccessRequest) (security.Vote, error) {
			order = append(order, "broken")
			return security.VoteAllow, sentinel
		}),
		security.NewVoterFunc("last", func(context.Context, security.AccessRequest) (security.Vote, error) {
			order = append(order, "last")
			return security.VoteAllow, nil
		}),
	}
	audit := &recordedAudit{}
	decider, err := security.NewDecider(security.DeciderConfig{Voters: voters, Audit: audit.record})
	if err != nil {
		t.Fatal(err)
	}
	decision, err := decider.Decide(ctx, principal, "users.write", nil)
	if decision.Allowed {
		t.Fatal("a voter error allowed the decision")
	}
	if err == nil || !errors.Is(err, sentinel) {
		t.Fatalf("error = %v, want wrapping sentinel", err)
	}
	var voterErr *security.VoterError
	if !errors.As(err, &voterErr) {
		t.Fatalf("error type = %T, want *VoterError", err)
	}
	if voterErr.Voter != "broken" || voterErr.Permission != "users.write" || voterErr.Panicked ||
		!errors.Is(voterErr.Unwrap(), sentinel) {
		t.Fatalf("VoterError = %+v, unwrap = %v", voterErr, voterErr.Unwrap())
	}
	if strings.Contains(err.Error(), "fake-secret-password") {
		t.Fatalf("error leaks voter error text: %v", err)
	}
	if !reflect.DeepEqual(order, []string{"first", "broken", "last"}) {
		t.Fatalf("voter order = %v, want every voter in order", order)
	}
	wantVotes := []security.VoteResult{
		{Voter: "first", Vote: security.VoteAllow},
		{Voter: "broken", Vote: security.VoteDeny, Errored: true},
		{Voter: "last", Vote: security.VoteAllow},
	}
	if !reflect.DeepEqual(decision.Traces[0].Votes, wantVotes) {
		t.Fatalf("votes = %+v, want %+v", decision.Traces[0].Votes, wantVotes)
	}
	if audit.count() != 1 || audit.records[0].Allowed {
		t.Fatalf("audit = %+v", audit.records)
	}
}

func TestDeciderVoterPanicDeniesWithoutPanicValue(t *testing.T) {
	ctx := context.Background()
	principal := mustPrincipal(t, "user-1")

	var order []string
	voters := []security.Voter{
		security.NewVoterFunc("panicker", func(context.Context, security.AccessRequest) (security.Vote, error) {
			order = append(order, "panicker")
			panic("fake-secret-panic-value")
		}),
		security.NewVoterFunc("after", func(context.Context, security.AccessRequest) (security.Vote, error) {
			order = append(order, "after")
			return security.VoteAllow, nil
		}),
	}
	decider, err := security.NewDecider(security.DeciderConfig{Voters: voters})
	if err != nil {
		t.Fatal(err)
	}
	decision, err := decider.Decide(ctx, principal, "users.read", nil)
	if decision.Allowed {
		t.Fatal("a voter panic allowed the decision")
	}
	var voterErr *security.VoterError
	if !errors.As(err, &voterErr) {
		t.Fatalf("error = %v, want *VoterError", err)
	}
	if voterErr.Voter != "panicker" || voterErr.Permission != "users.read" || !voterErr.Panicked || voterErr.Err != nil {
		t.Fatalf("VoterError = %+v", voterErr)
	}
	if strings.Contains(err.Error(), "fake-secret-panic-value") {
		t.Fatalf("error leaks panic value: %v", err)
	}
	if !reflect.DeepEqual(order, []string{"panicker", "after"}) {
		t.Fatalf("voter order = %v", order)
	}
	wantVotes := []security.VoteResult{
		{Voter: "panicker", Vote: security.VoteDeny, Errored: true},
		{Voter: "after", Vote: security.VoteAllow},
	}
	if !reflect.DeepEqual(decision.Traces[0].Votes, wantVotes) {
		t.Fatalf("votes = %+v, want %+v", decision.Traces[0].Votes, wantVotes)
	}
}

func TestDeciderDecideAll(t *testing.T) {
	ctx := context.Background()
	principal := mustPrincipal(t, "user-1", "users.read", "users.write")

	byPermission := security.NewVoterFunc("by-permission", func(_ context.Context, request security.AccessRequest) (security.Vote, error) {
		if request.Permission == "users.read" {
			return security.VoteAllow, nil
		}
		return security.VoteAbstain, nil
	})
	audit := &recordedAudit{}
	decider, err := security.NewDecider(security.DeciderConfig{Voters: []security.Voter{byPermission}, Audit: audit.record})
	if err != nil {
		t.Fatal(err)
	}
	decision, err := decider.DecideAll(ctx, principal, []string{"users.read", "users.write"}, nil)
	if err != nil {
		t.Fatalf("DecideAll error = %v", err)
	}
	if decision.Allowed {
		t.Fatal("DecideAll allowed when only one of two permissions was granted")
	}
	if len(decision.Traces) != 2 || decision.Traces[0].Permission != "users.read" ||
		decision.Traces[1].Permission != "users.write" {
		t.Fatalf("traces order = %+v", decision.Traces)
	}
	if decision.Traces[0].Votes[0].Vote != security.VoteAllow ||
		decision.Traces[1].Votes[0].Vote != security.VoteAbstain {
		t.Fatalf("trace votes = %+v", decision.Traces)
	}
	if audit.count() != 1 || audit.records[0].Allowed ||
		!reflect.DeepEqual(audit.records[0].Traces, decision.Traces) {
		t.Fatalf("audit = %+v", audit.records)
	}

	both, err := security.NewDecider(security.DeciderConfig{
		Voters: []security.Voter{
			security.NewVoterFunc("all", func(context.Context, security.AccessRequest) (security.Vote, error) {
				return security.VoteAllow, nil
			}),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	decision, err = both.DecideAll(ctx, principal, []string{"users.read", "users.write"}, nil)
	if err != nil || !decision.Allowed || len(decision.Traces) != 2 {
		t.Fatalf("all granted decision = %+v, %v", decision, err)
	}

	// An empty permission list is denied without error and still audited once.
	emptyAudit := &recordedAudit{}
	withAudit, err := security.NewDecider(security.DeciderConfig{
		Voters: []security.Voter{byPermission},
		Audit:  emptyAudit.record,
	})
	if err != nil {
		t.Fatal(err)
	}
	decision, err = withAudit.DecideAll(ctx, principal, nil, nil)
	if err != nil || decision.Allowed || len(decision.Traces) != 0 {
		t.Fatalf("empty DecideAll = %+v, %v", decision, err)
	}
	if emptyAudit.count() != 1 || emptyAudit.records[0].Allowed || len(emptyAudit.records[0].Traces) != 0 {
		t.Fatalf("empty audit = %+v", emptyAudit.records)
	}
}

func TestDeciderEmptyPermission(t *testing.T) {
	ctx := context.Background()
	calls := 0
	audit := &recordedAudit{}
	decider, err := security.NewDecider(security.DeciderConfig{
		Voters: []security.Voter{
			security.NewVoterFunc("v", func(context.Context, security.AccessRequest) (security.Vote, error) {
				calls++
				return security.VoteAllow, nil
			}),
		},
		Audit: audit.record,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, permission := range []string{"", "   "} {
		calls = 0
		decision, decisionErr := decider.Decide(ctx, mustPrincipal(t, "user-1"), permission, nil)
		if decision.Allowed || !errors.Is(decisionErr, security.ErrEmptyPermission) {
			t.Fatalf("Decide(%q) = %+v, %v", permission, decision, decisionErr)
		}
		if calls != 0 {
			t.Fatalf("voters called %d times for empty permission", calls)
		}
		if len(decision.Traces) != 1 || len(decision.Traces[0].Votes) != 0 {
			t.Fatalf("empty permission trace = %+v", decision.Traces)
		}
	}

	calls = 0
	decision, err := decider.DecideAll(ctx, mustPrincipal(t, "user-1"), []string{"users.read", ""}, nil)
	if decision.Allowed || !errors.Is(err, security.ErrEmptyPermission) {
		t.Fatalf("DecideAll with empty = %+v, %v", decision, err)
	}
	if calls != 1 {
		t.Fatalf("valid permission voter calls = %d, want 1", calls)
	}
	if len(decision.Traces) != 2 || len(decision.Traces[0].Votes) != 1 || len(decision.Traces[1].Votes) != 0 {
		t.Fatalf("DecideAll traces = %+v", decision.Traces)
	}
}

func TestDeciderDecideAllReportsEveryVoterError(t *testing.T) {
	ctx := context.Background()
	first := errors.New("first failure")
	decider, err := security.NewDecider(security.DeciderConfig{
		Voters: []security.Voter{
			security.NewVoterFunc("first", func(context.Context, security.AccessRequest) (security.Vote, error) {
				return security.VoteAbstain, first
			}),
			security.NewVoterFunc("second", func(context.Context, security.AccessRequest) (security.Vote, error) {
				panic("boom")
			}),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	decision, err := decider.DecideAll(ctx, mustPrincipal(t, "user-1"), []string{"a", "b"}, nil)
	if decision.Allowed || len(decision.Traces) != 2 {
		t.Fatalf("decision = %+v", decision)
	}
	if !errors.Is(err, first) {
		t.Fatalf("error = %v, want first failure wrapped", err)
	}
	var panicked *security.VoterError
	foundPanic := false
	for _, voterErr := range collectVoterErrors(err) {
		if voterErr.Voter == "second" && voterErr.Panicked && voterErr.Err == nil {
			panicked = voterErr
			foundPanic = true
		}
	}
	if !foundPanic || panicked == nil {
		t.Fatalf("panic VoterError missing: %v", err)
	}
	// Both permissions were evaluated and every voter is present in each trace.
	for i, trace := range decision.Traces {
		if len(trace.Votes) != 2 || !trace.Votes[0].Errored || !trace.Votes[1].Errored {
			t.Fatalf("trace %d = %+v", i, trace)
		}
	}
}

func collectVoterErrors(err error) []*security.VoterError {
	if err == nil {
		return nil
	}
	if joined, ok := err.(interface{ Unwrap() []error }); ok {
		var out []*security.VoterError
		for _, child := range joined.Unwrap() {
			out = append(out, collectVoterErrors(child)...)
		}
		return out
	}
	if voterErr, ok := errors.AsType[*security.VoterError](err); ok {
		return []*security.VoterError{voterErr}
	}
	return nil
}

func TestDeciderAuditIsSynchronousAndCopiesTraces(t *testing.T) {
	ctx := context.WithValue(context.Background(), auditContextKey{}, "marker")
	var captured []security.AuditRecord
	order := []string{}
	decider, err := security.NewDecider(security.DeciderConfig{
		Voters: []security.Voter{
			security.NewVoterFunc("v", func(context.Context, security.AccessRequest) (security.Vote, error) {
				order = append(order, "vote")
				return security.VoteAllow, nil
			}),
		},
		Audit: func(auditCtx context.Context, record security.AuditRecord) {
			order = append(order, "audit")
			if auditCtx.Value(auditContextKey{}) != "marker" {
				t.Errorf("audit context value = %v", auditCtx.Value(auditContextKey{}))
			}
			captured = append(captured, cloneAuditRecord(record))
			// Mutating the hook's copy must not change the returned decision.
			record.Traces[0].Permission = "tampered"
			record.Traces[0].Votes[0].Voter = "tampered"
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	decision, err := decider.Decide(ctx, mustPrincipal(t, "user-1"), "users.read", nil)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(order, []string{"vote", "audit"}) {
		t.Fatalf("order = %v, want audit after vote and before return", order)
	}
	if decision.Traces[0].Permission != "users.read" || decision.Traces[0].Votes[0].Voter != "v" {
		t.Fatalf("decision mutated through audit record: %+v", decision)
	}
	// Mutating the returned decision must not change the captured audit record.
	decision.Traces[0].Permission = "changed"
	decision.Traces[0].Votes[0].Vote = security.VoteDeny
	if captured[0].Traces[0].Permission != "users.read" || captured[0].Traces[0].Votes[0].Vote != security.VoteAllow {
		t.Fatalf("audit record shared trace slices: %+v", captured[0])
	}
}

type auditContextKey struct{}

func TestDeciderDeterministicAndConcurrent(t *testing.T) {
	ctx := context.Background()
	principal := mustPrincipal(t, "user-1")
	audit := &recordedAudit{}
	decider, err := security.NewDecider(security.DeciderConfig{
		Voters: []security.Voter{
			security.NewVoterFunc("a", func(context.Context, security.AccessRequest) (security.Vote, error) {
				return security.VoteAllow, nil
			}),
			security.NewVoterFunc("b", func(context.Context, security.AccessRequest) (security.Vote, error) {
				return security.VoteDeny, nil
			}),
			security.NewVoterFunc("c", func(context.Context, security.AccessRequest) (security.Vote, error) {
				return security.VoteAllow, nil
			}),
		},
		Audit: audit.record,
	})
	if err != nil {
		t.Fatal(err)
	}
	first, err := decider.Decide(ctx, principal, "users.read", map[string]int{"n": 1})
	if err != nil {
		t.Fatal(err)
	}
	for i := range 20 {
		got, err := decider.Decide(ctx, principal, "users.read", map[string]int{"n": 1})
		if err != nil || !reflect.DeepEqual(got, first) {
			t.Fatalf("decision %d = %+v, %v; want %+v", i, got, err, first)
		}
	}

	const workers = 30
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			decision, err := decider.Decide(ctx, principal, "users.read", nil)
			if err != nil || decision.Allowed || len(decision.Traces) != 1 {
				t.Errorf("concurrent Decide = %+v, %v", decision, err)
			}
		})
	}
	wg.Wait()
	if audit.count() != 21+workers {
		t.Fatalf("audit calls = %d, want %d", audit.count(), 21+workers)
	}
}

type fakeSecretObject struct {
	Password string
	Token    string
	Cookie   string
	Session  string
	CSRF     string
}

func TestDeciderDoesNotLeakSecrets(t *testing.T) {
	secrets := []string{
		"fake-secret-password-9f8e7d",
		"fake-secret-token-6c5b4a",
		"fake-secret-cookie-3b2a19",
		"fake-secret-session-8a7b6c",
		"fake-secret-csrf-4d5e6f",
	}
	object := fakeSecretObject{
		Password: secrets[0],
		Token:    secrets[1],
		Cookie:   secrets[2],
		Session:  secrets[3],
		CSRF:     secrets[4],
	}
	principal := mustPrincipal(t, "user-1")

	assertClean := func(t *testing.T, label string, value any) {
		t.Helper()
		encoded, err := json.Marshal(value)
		if err != nil {
			t.Fatalf("json.Marshal(%s): %v", label, err)
		}
		texts := []string{
			fmt.Sprintf("%v", value),
			fmt.Sprintf("%+v", value),
			string(encoded),
		}
		for _, text := range texts {
			for _, secret := range secrets {
				if strings.Contains(text, secret) {
					t.Fatalf("%s leaks %q in %q", label, secret, text)
				}
			}
		}
	}

	//nolint:govet // fieldalignment: test table.
	modes := []struct {
		name string
		fn   func(context.Context, security.AccessRequest) (security.Vote, error)
	}{
		{"allow", func(_ context.Context, request security.AccessRequest) (security.Vote, error) {
			got, ok := request.Object.(fakeSecretObject)
			if !ok || got.Password != secrets[0] {
				return security.VoteAbstain, errors.New("object missing")
			}
			return security.VoteAllow, nil
		}},
		{"deny", func(_ context.Context, request security.AccessRequest) (security.Vote, error) {
			got, ok := request.Object.(fakeSecretObject)
			if !ok || got.Token != secrets[1] {
				return security.VoteAbstain, errors.New("object missing")
			}
			return security.VoteDeny, nil
		}},
		{"error", func(_ context.Context, request security.AccessRequest) (security.Vote, error) {
			got, ok := request.Object.(fakeSecretObject)
			if !ok || got.Cookie != secrets[2] {
				return security.VoteAbstain, errors.New("object missing")
			}
			return security.VoteAllow, errors.New("failed with " + secrets[3])
		}},
		{"panic", func(_ context.Context, request security.AccessRequest) (security.Vote, error) {
			got, ok := request.Object.(fakeSecretObject)
			if !ok || got.Session != secrets[3] {
				panic("missing")
			}
			panic("panicked with " + secrets[4])
		}},
	}
	for _, mode := range modes {
		t.Run(mode.name, func(t *testing.T) {
			audit := &recordedAudit{}
			decider, err := security.NewDecider(security.DeciderConfig{
				Voters: []security.Voter{security.NewVoterFunc("secret-voter", mode.fn)},
				Audit:  audit.record,
			})
			if err != nil {
				t.Fatal(err)
			}
			decision, decisionErr := decider.Decide(context.Background(), principal, "records.read", object)
			assertClean(t, "decision", decision)
			if audit.count() != 1 {
				t.Fatalf("audit calls = %d", audit.count())
			}
			assertClean(t, "audit record", audit.records[0])
			if decisionErr != nil {
				assertClean(t, "error", decisionErr)
				if text := fmt.Sprintf("%+v", decisionErr); strings.Contains(text, "fake-secret") {
					t.Fatalf("formatted error leaks: %s", text)
				}
				if voterErr, ok := errors.AsType[*security.VoterError](decisionErr); ok {
					assertClean(t, "VoterError", voterErr)
				}
			}
		})
	}
}
