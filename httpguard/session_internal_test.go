package httpguard

import (
	"testing"

	"github.com/concertalis/security"
)

func TestTokenMatchingRequiresNonzeroStoredToken(t *testing.T) {
	var session security.Session
	if tokenMatchesSession(session, session.CSRFToken.Encode()) {
		t.Fatal("a missing stored token must not match")
	}
}
