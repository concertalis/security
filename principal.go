package security

import (
	"context"
	"fmt"
	"slices"
	"strings"
)

// Principal is an immutable identity and its granted permissions.
type Principal struct {
	id          string
	method      string
	permissions []string
}

// Anonymous returns an explicit anonymous principal.
func Anonymous() Principal {
	return Principal{method: "anonymous"}
}

// NewPrincipal validates and builds an immutable principal.
func NewPrincipal(id, method string, permissions ...string) (Principal, error) {
	if err := validatePrincipalField("id", id); err != nil {
		return Principal{}, err
	}
	if err := validatePrincipalField("method", method); err != nil {
		return Principal{}, err
	}
	seen := make(map[string]struct{}, len(permissions))
	copied := make([]string, 0, len(permissions))
	for _, permission := range permissions {
		if _, ok := seen[permission]; ok {
			continue
		}
		seen[permission] = struct{}{}
		copied = append(copied, permission)
	}
	return Principal{id: id, method: method, permissions: copied}, nil
}

func validatePrincipalField(name, value string) error {
	if value == "" || strings.TrimSpace(value) != value {
		return fmt.Errorf("%w: %s must be non-empty without surrounding whitespace", ErrInvalidPrincipal, name)
	}
	return nil
}

// ID returns the principal identifier.
func (p Principal) ID() string {
	return p.id
}

// Method returns how the principal signed in.
func (p Principal) Method() string {
	return p.method
}

// IsAnonymous reports whether the principal has no identity.
func (p Principal) IsAnonymous() bool {
	return p.id == ""
}

// HasPermission reports whether the principal holds permission exactly.
func (p Principal) HasPermission(permission string) bool {
	return slices.Contains(p.permissions, permission)
}

// Permissions returns a copy of the granted permissions.
func (p Principal) Permissions() []string {
	return append([]string(nil), p.permissions...)
}

func clonePrincipal(p Principal) Principal {
	return Principal{id: p.id, method: p.method, permissions: append([]string(nil), p.permissions...)}
}

type principalContextKey struct{}

// WithPrincipal stores the principal in the context.
func WithPrincipal(ctx context.Context, p Principal) context.Context {
	return context.WithValue(ctx, principalContextKey{}, clonePrincipal(p))
}

// PrincipalFromContext returns the stored principal, or an anonymous
// principal and false when none was stored.
func PrincipalFromContext(ctx context.Context) (Principal, bool) {
	if ctx == nil {
		return Anonymous(), false
	}
	p, ok := ctx.Value(principalContextKey{}).(Principal)
	if !ok {
		return Anonymous(), false
	}
	return clonePrincipal(p), true
}
