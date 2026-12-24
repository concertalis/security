package security

import "context"

// VoteResult records one voter's answer in a trace.
type VoteResult struct {
	Voter   string
	Vote    Vote
	Errored bool
}

// Trace is the redacted explanation of a decision for one permission. It
// carries only voter names, their answers and whether they errored.
type Trace struct {
	Permission string
	Votes      []VoteResult
}

// Decision is the outcome for one or more permissions and its traces.
//
//nolint:govet // fieldalignment: documented field order.
type Decision struct {
	Allowed bool
	Traces  []Trace
}

// AuditRecord is the redacted data passed to an audit hook.
type AuditRecord struct {
	PrincipalID string
	Traces      []Trace
	Allowed     bool
}

// AuditFunc receives every completed decision synchronously.
type AuditFunc func(ctx context.Context, record AuditRecord)

func cloneTraces(traces []Trace) []Trace {
	if traces == nil {
		return nil
	}
	copied := make([]Trace, len(traces))
	for i, trace := range traces {
		copied[i].Permission = trace.Permission
		if trace.Votes != nil {
			copied[i].Votes = make([]VoteResult, len(trace.Votes))
			copy(copied[i].Votes, trace.Votes)
		}
	}
	return copied
}
