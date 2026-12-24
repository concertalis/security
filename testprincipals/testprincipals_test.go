package testprincipals_test

import (
	"reflect"
	"testing"

	"github.com/concertalis/security/testprincipals"
)

func TestNew(t *testing.T) {
	principal := testprincipals.New("user-1", "users.read", "users.write", "users.read")
	if principal.ID() != "user-1" || principal.Method() != "test" || principal.IsAnonymous() {
		t.Fatalf("New principal = ID %q, method %q, anonymous %v", principal.ID(), principal.Method(), principal.IsAnonymous())
	}
	want := []string{"users.read", "users.write"}
	if got := principal.Permissions(); !reflect.DeepEqual(got, want) {
		t.Fatalf("permissions = %v, want %v", got, want)
	}
	if !principal.HasPermission("users.read") || principal.HasPermission("users.delete") {
		t.Fatalf("HasPermission wrong for %v", principal.Permissions())
	}
	// The helper copies permissions and returns immutable values.
	got := principal.Permissions()
	got[0] = "changed"
	if !principal.HasPermission("users.read") {
		t.Fatal("mutating returned permissions changed the principal")
	}
}

func TestWithMethod(t *testing.T) {
	principal := testprincipals.WithMethod("user-2", "password", "orders.read")
	if principal.ID() != "user-2" || principal.Method() != "password" || principal.IsAnonymous() {
		t.Fatalf("WithMethod principal = ID %q, method %q", principal.ID(), principal.Method())
	}
	if !principal.HasPermission("orders.read") || len(principal.Permissions()) != 1 {
		t.Fatalf("WithMethod permissions = %v", principal.Permissions())
	}
}

func TestHelpersPanicOnInvalidInput(t *testing.T) {
	//nolint:govet // fieldalignment: test table.
	cases := []struct {
		name string
		call func()
	}{
		{name: "empty id", call: func() { testprincipals.New("") }},
		{name: "padded id", call: func() { testprincipals.New(" user-1 ") }},
		{name: "whitespace id", call: func() { testprincipals.New("   ") }},
		{name: "empty method", call: func() { testprincipals.WithMethod("user-1", "") }},
		{name: "padded method", call: func() { testprincipals.WithMethod("user-1", " test ") }},
		{name: "empty id with method", call: func() { testprincipals.WithMethod("", "test") }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			defer func() {
				if recover() == nil {
					t.Fatal("expected a panic")
				}
			}()
			tc.call()
		})
	}
}
