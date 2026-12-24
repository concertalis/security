package security_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/concertalis/security"
)

func TestCSRFTokenStrictParseAndGeneration(t *testing.T) {
	var zero security.CSRFToken
	if !zero.IsZero() || !zero.Equal(security.CSRFToken{}) {
		t.Fatal("zero CSRF token checks are wrong")
	}
	nonCanonical := strings.Repeat("A", 42) + "B"
	for _, encoded := range []string{
		"",
		"short",
		strings.Repeat("A", 42),
		strings.Repeat("A", 44),
		strings.Repeat("A", 43) + "=",
		strings.Repeat("!", 43),
		strings.Repeat("+", 43),
		strings.Repeat("/", 43),
		nonCanonical,
		" " + strings.Repeat("A", 43),
	} {
		if _, err := security.ParseCSRFToken(encoded); !errors.Is(err, security.ErrInvalidCSRFToken) {
			t.Errorf("ParseCSRFToken(%q) error = %v, want ErrInvalidCSRFToken", encoded, err)
		}
	}

	sessions, err := security.NewSessions(security.SessionConfig{Store: mustMemoryStore(t, 32)})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	seen := make(map[string]struct{})
	for range 20 {
		_, session, createErr := sessions.Create(ctx, mustPrincipal(t, "user-1"))
		if createErr != nil {
			t.Fatal(createErr)
		}
		encoded := session.CSRFToken.Encode()
		if len(encoded) != 43 || strings.ContainsAny(encoded, "=+/ ") {
			t.Fatalf("encoded CSRF token %q is not 43 unpadded base64url chars", encoded)
		}
		if _, duplicate := seen[encoded]; duplicate {
			t.Fatalf("generated duplicate CSRF token %q", encoded)
		}
		seen[encoded] = struct{}{}
		parsed, parseErr := security.ParseCSRFToken(encoded)
		if parseErr != nil || !parsed.Equal(session.CSRFToken) || parsed.IsZero() {
			t.Fatalf("CSRF round trip = %v, %v", parsed, parseErr)
		}
	}
}

func TestCSRFTokenVerificationRejectsMissingWrongAndOtherSession(t *testing.T) {
	sessions, err := security.NewSessions(security.SessionConfig{Store: mustMemoryStore(t, 8)})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	_, first, err := sessions.Create(ctx, mustPrincipal(t, "first-user"))
	if err != nil {
		t.Fatal(err)
	}
	_, second, err := sessions.Create(ctx, mustPrincipal(t, "second-user"))
	if err != nil {
		t.Fatal(err)
	}
	verify := func(stored security.CSRFToken, candidate string) bool {
		parsed, parseErr := security.ParseCSRFToken(candidate)
		return parseErr == nil && parsed.Equal(stored)
	}
	if !verify(first.CSRFToken, first.CSRFToken.Encode()) {
		t.Fatal("valid token was refused")
	}
	if verify(first.CSRFToken, "") {
		t.Fatal("missing token was accepted")
	}
	wrong := []byte(first.CSRFToken.Encode())
	if wrong[len(wrong)-1] == 'A' {
		wrong[len(wrong)-1] = 'B'
	} else {
		wrong[len(wrong)-1] = 'A'
	}
	if verify(first.CSRFToken, string(wrong)) {
		t.Fatal("wrong token was accepted")
	}
	if verify(first.CSRFToken, second.CSRFToken.Encode()) {
		t.Fatal("another session's token was accepted")
	}
	if first.CSRFToken.Equal(second.CSRFToken) {
		t.Fatal("two sessions share a CSRF token")
	}
}

func TestCSRFTokenErrorsDoNotEchoCandidates(t *testing.T) {
	fake := "recognisable-fake-csrf-secret"
	_, err := security.ParseCSRFToken(fake)
	if !errors.Is(err, security.ErrInvalidCSRFToken) {
		t.Fatalf("ParseCSRFToken error = %v, want ErrInvalidCSRFToken", err)
	}
	if strings.Contains(err.Error(), fake) {
		t.Fatalf("ParseCSRFToken error echoes the candidate: %q", err.Error())
	}
}
