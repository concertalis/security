// Package testprincipals builds principals for tests. Invalid input panics
// because callers are tests, not request paths.
package testprincipals

import "github.com/concertalis/security"

// New builds a principal with method "test".
func New(id string, permissions ...string) security.Principal {
	return WithMethod(id, "test", permissions...)
}

// WithMethod builds a principal with the given sign-in method.
func WithMethod(id, method string, permissions ...string) security.Principal {
	principal, err := security.NewPrincipal(id, method, permissions...)
	if err != nil {
		panic(err)
	}
	return principal
}
