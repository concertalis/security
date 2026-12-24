package security

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
)

// Vote is a voter's answer for one access request.
type Vote uint8

const (
	// VoteAbstain leaves the decision to other voters.
	VoteAbstain Vote = iota
	// VoteAllow grants the permission if no voter denies.
	VoteAllow
	// VoteDeny refuses the permission regardless of other votes.
	VoteDeny
)

// String returns the trace spelling of a vote.
func (v Vote) String() string {
	switch v {
	case VoteAllow:
		return "allow"
	case VoteDeny:
		return "deny"
	case VoteAbstain:
		return "abstain"
	default:
		return "unknown"
	}
}

// AccessRequest is the data a voter may inspect. The object is optional.
//
//nolint:govet // fieldalignment: documented field order.
type AccessRequest struct {
	Principal  Principal
	Permission string
	Object     any
}

// Voter answers allow, deny or abstain for one access request.
type Voter interface {
	Name() string
	Vote(ctx context.Context, request AccessRequest) (Vote, error)
}

// VoterFunc adapts a function into a Voter.
//
//nolint:govet // fieldalignment: internal layout is not part of the contract.
type VoterFunc struct {
	name string
	fn   func(ctx context.Context, request AccessRequest) (Vote, error)
}

// NewVoterFunc builds a Voter with the given name and vote function. The
// decider validates the name and refuses a nil function.
func NewVoterFunc(name string, fn func(ctx context.Context, request AccessRequest) (Vote, error)) VoterFunc {
	return VoterFunc{name: name, fn: fn}
}

// Name returns the configured voter name.
func (v VoterFunc) Name() string {
	return v.name
}

// Vote calls the configured function. A zero VoterFunc is invalid.
func (v VoterFunc) Vote(ctx context.Context, request AccessRequest) (Vote, error) {
	if v.fn == nil {
		return VoteAbstain, ErrInvalidVoter
	}
	return v.fn(ctx, request)
}

// PermissionVoter allows when the principal already holds the requested
// permission and abstains otherwise.
type PermissionVoter struct {
	name string
}

// NewPermissionVoter builds a PermissionVoter with the given voter name.
// An empty name defaults to "permissions".
func NewPermissionVoter(name string) PermissionVoter {
	return PermissionVoter{name: name}
}

// Name returns the configured voter name, or "permissions" for the zero value.
func (v PermissionVoter) Name() string {
	if v.name == "" {
		return "permissions"
	}
	return v.name
}

// Vote allows when request.Principal has request.Permission and abstains
// otherwise.
func (v PermissionVoter) Vote(_ context.Context, request AccessRequest) (Vote, error) {
	if request.Principal.HasPermission(request.Permission) {
		return VoteAllow, nil
	}
	return VoteAbstain, nil
}

// DeciderConfig configures a Decider.
//
//nolint:govet // fieldalignment: documented field order.
type DeciderConfig struct {
	Voters []Voter
	Audit  AuditFunc
}

//nolint:govet // fieldalignment: internal layout is not part of the contract.
type voterEntry struct {
	name  string
	voter Voter
}

// Decider evaluates permissions with the default strategy: any deny wins,
// at least one allow is required, and no voters or all abstaining are deny.
//
//nolint:govet // fieldalignment: internal layout is not part of the contract.
type Decider struct {
	voters []voterEntry
	audit  AuditFunc
}

// NewDecider validates the voters and builds an immutable decider.
func NewDecider(cfg DeciderConfig) (*Decider, error) {
	entries := make([]voterEntry, 0, len(cfg.Voters))
	seen := make(map[string]struct{}, len(cfg.Voters))
	for i, voter := range cfg.Voters {
		if isNilVoter(voter) {
			return nil, fmt.Errorf("%w: voter %d is nil", ErrInvalidVoter, i)
		}
		if hasNilVoteFunc(voter) {
			return nil, fmt.Errorf("%w: voter %d has a nil vote function", ErrInvalidVoter, i)
		}
		name := voter.Name()
		if strings.TrimSpace(name) == "" {
			return nil, fmt.Errorf("%w: voter %d has an empty name", ErrInvalidVoter, i)
		}
		if _, duplicate := seen[name]; duplicate {
			return nil, fmt.Errorf("%w: duplicate voter name %q", ErrInvalidVoter, name)
		}
		seen[name] = struct{}{}
		entries = append(entries, voterEntry{name: name, voter: voter})
	}
	return &Decider{voters: entries, audit: cfg.Audit}, nil
}

func isNilVoter(voter Voter) bool {
	if voter == nil {
		return true
	}
	value := reflect.ValueOf(voter)
	switch value.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return value.IsNil()
	default:
		return false
	}
}

func hasNilVoteFunc(voter Voter) bool {
	switch typed := voter.(type) {
	case VoterFunc:
		return typed.fn == nil
	case *VoterFunc:
		return typed == nil || typed.fn == nil
	default:
		return false
	}
}

// Decide checks one permission and returns the decision and its trace. Every
// configured voter is asked in order, even after a deny.
func (d *Decider) Decide(ctx context.Context, principal Principal, permission string, object any) (Decision, error) {
	trace, allowed, err := d.decidePermission(ctx, principal, permission, object)
	decision := Decision{Allowed: allowed, Traces: []Trace{trace}}
	d.emitAudit(ctx, principal, decision)
	return decision, err
}

// DecideAll checks every permission in the order given. It is allowed only
// when every permission is allowed. An empty list is denied without error.
func (d *Decider) DecideAll(ctx context.Context, principal Principal, permissions []string, object any) (Decision, error) {
	traces := make([]Trace, 0, len(permissions))
	allowed := len(permissions) > 0
	var errs []error
	for _, permission := range permissions {
		trace, traceAllowed, err := d.decidePermission(ctx, principal, permission, object)
		traces = append(traces, trace)
		allowed = allowed && traceAllowed
		if err != nil {
			errs = append(errs, err)
		}
	}
	decision := Decision{Allowed: allowed, Traces: traces}
	d.emitAudit(ctx, principal, decision)
	return decision, joinVoterErrors(errs)
}

func (d *Decider) decidePermission(ctx context.Context, principal Principal, permission string, object any) (Trace, bool, error) {
	trace := Trace{Permission: permission, Votes: make([]VoteResult, 0, len(d.voters))}
	if strings.TrimSpace(permission) == "" {
		return trace, false, ErrEmptyPermission
	}
	request := AccessRequest{Principal: principal, Permission: permission, Object: object}
	denied := false
	allowed := false
	var errs []error
	for _, entry := range d.voters {
		vote, err, panicked := callVoter(ctx, entry.voter, request)
		result := VoteResult{Voter: entry.name}
		switch {
		case panicked || err != nil:
			// An error or panic counts as a deny and the trace records the
			// effective answer, never the error text or panic value.
			result.Vote = VoteDeny
			result.Errored = true
			denied = true
			errs = append(errs, &VoterError{
				Voter:      entry.name,
				Permission: permission,
				Panicked:   panicked,
				Err:        err,
			})
		case vote != VoteAllow && vote != VoteDeny && vote != VoteAbstain:
			result.Vote = VoteDeny
			result.Errored = true
			denied = true
			errs = append(errs, &VoterError{
				Voter:      entry.name,
				Permission: permission,
				Err:        ErrInvalidVote,
			})
		default:
			result.Vote = vote
			switch vote {
			case VoteDeny:
				denied = true
			case VoteAllow:
				allowed = true
			}
		}
		trace.Votes = append(trace.Votes, result)
	}
	return trace, !denied && allowed, joinVoterErrors(errs)
}

func callVoter(ctx context.Context, voter Voter, request AccessRequest) (Vote, error, bool) {
	var (
		vote     Vote
		err      error
		panicked bool
	)
	func() {
		defer func() {
			if recover() != nil {
				vote = VoteAbstain
				err = nil
				panicked = true
			}
		}()
		vote, err = voter.Vote(ctx, request)
	}()
	return vote, err, panicked
}

func joinVoterErrors(errs []error) error {
	switch len(errs) {
	case 0:
		return nil
	case 1:
		return errs[0]
	default:
		return errors.Join(errs...)
	}
}

func (d *Decider) emitAudit(ctx context.Context, principal Principal, decision Decision) {
	if d.audit == nil {
		return
	}
	d.audit(ctx, AuditRecord{
		PrincipalID: principal.ID(),
		Traces:      cloneTraces(decision.Traces),
		Allowed:     decision.Allowed,
	})
}

// VoterError reports a voter that returned an error or panicked. The message
// names the voter and permission only; Err is available through Unwrap.
//
//nolint:govet // fieldalignment: documented field order.
type VoterError struct {
	Voter      string
	Permission string
	Panicked   bool
	Err        error
}

// Error returns a redacted description of the voter failure.
func (e *VoterError) Error() string {
	if e == nil {
		return "security: voter failed"
	}
	if e.Panicked {
		return fmt.Sprintf("security: voter %q panicked for permission %q", e.Voter, e.Permission)
	}
	return fmt.Sprintf("security: voter %q failed for permission %q", e.Voter, e.Permission)
}

// Unwrap returns the voter's error, or nil after a panic.
func (e *VoterError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}
