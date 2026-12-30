//nolint:govet // shadow: scoped test errors are intentional in this test file.
package security_test

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/concertalis/security"
)

func mustPrincipal(t *testing.T, id string, permissions ...string) security.Principal {
	t.Helper()
	p, err := security.NewPrincipal(id, "password", permissions...)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestSessionIDAndCSRFTokenRoundTripAndRedaction(t *testing.T) {
	var zeroSession security.SessionID
	if !zeroSession.IsZero() || zeroSession.Equal(security.SessionID{}) != true {
		t.Fatal("zero session ID checks are wrong")
	}
	for _, encoded := range []string{"", "short", strings.Repeat("A", 42), strings.Repeat("A", 44), strings.Repeat("A", 43) + "=", "!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!"} {
		if _, err := security.ParseSessionID(encoded); !errors.Is(err, security.ErrInvalidSessionID) {
			t.Errorf("ParseSessionID(%q) error = %v, want ErrInvalidSessionID", encoded, err)
		}
	}
	sessions, err := security.NewSessions(security.SessionConfig{Store: &recordingStore{inner: mustMemoryStore(t, 8)}})
	if err != nil {
		t.Fatal(err)
	}
	id, session, err := sessions.Create(context.Background(), mustPrincipal(t, "user-1"))
	if err != nil {
		t.Fatal(err)
	}
	if id.IsZero() {
		t.Fatal("created session ID is zero")
	}
	encoded := id.Encode()
	if len(encoded) != 43 || strings.ContainsAny(encoded, "=+/ ") {
		t.Fatalf("encoded session ID %q is not 43 unpadded base64url chars", encoded)
	}
	parsed, err := security.ParseSessionID(encoded)
	if err != nil || !parsed.Equal(id) || parsed.Equal(security.SessionID{}) {
		t.Fatalf("round trip = %v, %v", parsed, err)
	}
	if id.Equal(security.SessionID{}) {
		t.Fatal("zero compares equal to a real ID")
	}
	if !id.Equal(parsed) || subtle.ConstantTimeCompare([]byte(id.Encode()), []byte(parsed.Encode())) != 1 {
		t.Fatal("Equal disagreed with the encoding")
	}

	csrf := session.CSRFToken
	if csrf.IsZero() || len(csrf.Encode()) != 43 {
		t.Fatalf("created CSRF token is invalid: %q", csrf.Encode())
	}
	if _, err := security.ParseCSRFToken(""); !errors.Is(err, security.ErrInvalidCSRFToken) {
		t.Errorf("ParseCSRFToken(\"\") error = %v", err)
	}
	if _, err := security.ParseCSRFToken(strings.Repeat("A", 43) + "="); !errors.Is(err, security.ErrInvalidCSRFToken) {
		t.Errorf("ParseCSRFToken padded error = %v", err)
	}
	parsedCSRF, err := security.ParseCSRFToken(csrf.Encode())
	if err != nil || !parsedCSRF.Equal(csrf) || parsedCSRF.Equal(security.CSRFToken{}) {
		t.Fatalf("CSRF round trip = %v, %v", parsedCSRF, err)
	}

	rawSecret := encoded
	rawCSRF := csrf.Encode()
	redactedSession := []string{
		id.String(),
		id.GoString(),
		fmt.Sprintf("%s|%v|%+v|%#v|%q", id, id, id, id, id),
		fmt.Sprintf("%+v", struct{ ID security.SessionID }{ID: id}),
	}
	redactedCSRF := []string{
		csrf.String(),
		csrf.GoString(),
		fmt.Sprintf("%s|%v|%+v|%#v|%q", csrf, csrf, csrf, csrf, csrf),
		fmt.Sprintf("%+v", struct{ Token security.CSRFToken }{Token: csrf}),
	}
	jsonID, err := json.Marshal(id)
	if err != nil {
		t.Fatal(err)
	}
	jsonCSRF, err := json.Marshal(csrf)
	if err != nil {
		t.Fatal(err)
	}
	textID, err := id.MarshalText()
	if err != nil {
		t.Fatal(err)
	}
	textCSRF, err := csrf.MarshalText()
	if err != nil {
		t.Fatal(err)
	}
	redactedSession = append(redactedSession, string(jsonID), string(textID))
	redactedCSRF = append(redactedCSRF, string(jsonCSRF), string(textCSRF))

	for _, out := range redactedSession {
		if strings.Contains(out, rawSecret) || !strings.Contains(out, "REDACTED") {
			t.Errorf("session ID leaked or not redacted: %q", out)
		}
	}
	for _, out := range redactedCSRF {
		if strings.Contains(out, rawCSRF) || !strings.Contains(out, "REDACTED") {
			t.Errorf("CSRF token leaked or not redacted: %q", out)
		}
	}
	// The session record contains no raw ID either.
	recordJSON, err := json.Marshal(session)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(recordJSON), rawSecret) || strings.Contains(string(recordJSON), rawCSRF) {
		t.Fatalf("session JSON leaks secrets: %s", recordJSON)
	}

	var key security.SessionKey
	for i := range key {
		key[i] = byte(i)
	}
	hexKey := hex.EncodeToString(key[:])
	if key.String() != hexKey || len(key.String()) != 64 {
		t.Fatalf("SessionKey.String() = %q, want %q", key.String(), hexKey)
	}
}

func TestMemorySessionStoreContract(t *testing.T) {
	if _, err := security.NewMemorySessionStore(0); !errors.Is(err, security.ErrInvalidConfig) {
		t.Fatalf("NewMemorySessionStore(0) error = %v", err)
	}
	if _, err := security.NewMemorySessionStore(-1); !errors.Is(err, security.ErrInvalidConfig) {
		t.Fatalf("NewMemorySessionStore(-1) error = %v", err)
	}
	store, err := security.NewMemorySessionStore(2)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	key1, key2, key3 := security.SessionKey{1}, security.SessionKey{2}, security.SessionKey{3}
	session := func(id string) security.Session {
		return security.Session{
			Principal:  mustPrincipal(t, id),
			CreatedAt:  now,
			LastUsedAt: now,
			ExpiresAt:  now.Add(time.Hour),
		}
	}
	if err := store.Create(ctx, key1, session("user-1")); err != nil {
		t.Fatal(err)
	}
	if err := store.Create(ctx, key1, session("user-1")); !errors.Is(err, security.ErrSessionExists) {
		t.Fatalf("duplicate Create error = %v", err)
	}
	if err := store.Create(ctx, key2, session("user-2")); err != nil {
		t.Fatal(err)
	}
	if err := store.Create(ctx, key3, session("user-3")); !errors.Is(err, security.ErrSessionStoreFull) {
		t.Fatalf("full Create error = %v", err)
	}
	got, found, err := store.Get(ctx, key1)
	if err != nil || !found || got.Principal.ID() != "user-1" {
		t.Fatalf("Get = %+v, %v, %v", got, found, err)
	}
	got.LastUsedAt = now.Add(time.Minute)
	again, _, err := store.Get(ctx, key1)
	if err != nil || !again.LastUsedAt.Equal(now) {
		t.Fatalf("store record was mutated through Get: %+v", again)
	}
	updated := session("user-1")
	updated.LastUsedAt = now.Add(2 * time.Minute)
	if ok, err := store.Update(ctx, key1, updated); err != nil || !ok {
		t.Fatalf("Update existing = %v, %v", ok, err)
	}
	if ok, err := store.Update(ctx, key3, updated); err != nil || ok {
		t.Fatalf("Update missing = %v, %v, want false", ok, err)
	}
	if _, found, _ := store.Get(ctx, key3); found {
		t.Fatal("Update created a missing record")
	}
	if err := store.Delete(ctx, key2); err != nil {
		t.Fatal(err)
	}
	if err := store.Delete(ctx, key2); err != nil {
		t.Fatal(err)
	}
	if err := store.Create(ctx, key3, session("user-3")); err != nil {
		t.Fatalf("Create after Delete = %v", err)
	}
	if err := store.DeleteByPrincipal(ctx, "user-1"); err != nil {
		t.Fatal(err)
	}
	if err := store.DeleteByPrincipal(ctx, "user-1"); err != nil {
		t.Fatal(err)
	}
	if _, found, _ := store.Get(ctx, key1); found {
		t.Fatal("DeleteByPrincipal left the matching session")
	}
	if _, found, _ := store.Get(ctx, key3); !found {
		t.Fatal("DeleteByPrincipal removed another principal's session")
	}
}

func TestSessionsCreateAuthenticateRevoke(t *testing.T) {
	store := mustMemoryStore(t, 8)
	sessions, err := security.NewSessions(security.SessionConfig{Store: store})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, _, err := sessions.Create(ctx, security.Anonymous()); !errors.Is(err, security.ErrAnonymousPrincipal) {
		t.Fatalf("anonymous Create error = %v", err)
	}
	if _, _, err := sessions.Rotate(ctx, security.SessionID{}, security.Anonymous()); !errors.Is(err, security.ErrAnonymousPrincipal) {
		t.Fatalf("anonymous Rotate error = %v", err)
	}
	id, created, err := sessions.Create(ctx, mustPrincipal(t, "user-1"))
	if err != nil {
		t.Fatal(err)
	}
	if created.Principal.ID() != "user-1" || created.CreatedAt.IsZero() || !created.CreatedAt.Equal(created.LastUsedAt) ||
		!created.ExpiresAt.Equal(created.CreatedAt.Add(security.DefaultAbsoluteTimeout)) {
		t.Fatalf("created record = %+v", created)
	}
	loaded, err := sessions.Authenticate(ctx, id)
	if err != nil || loaded.Principal.ID() != "user-1" {
		t.Fatalf("Authenticate = %+v, %v", loaded, err)
	}
	if err := sessions.Revoke(ctx, id); err != nil {
		t.Fatal(err)
	}
	if _, err := sessions.Authenticate(ctx, id); !errors.Is(err, security.ErrSessionNotFound) {
		t.Fatalf("Authenticate after Revoke error = %v", err)
	}
	if err := sessions.Revoke(ctx, id); err != nil {
		t.Fatalf("idempotent Revoke error = %v", err)
	}
	if _, err := sessions.Authenticate(ctx, security.SessionID{}); !errors.Is(err, security.ErrSessionNotFound) {
		t.Fatalf("zero ID Authenticate error = %v", err)
	}

	id1, _, err := sessions.Create(ctx, mustPrincipal(t, "user-1"))
	if err != nil {
		t.Fatal(err)
	}
	id2, _, err := sessions.Create(ctx, mustPrincipal(t, "user-1"))
	if err != nil {
		t.Fatal(err)
	}
	id3, _, err := sessions.Create(ctx, mustPrincipal(t, "user-2"))
	if err != nil {
		t.Fatal(err)
	}
	if err := sessions.RevokeAll(ctx, "user-1"); err != nil {
		t.Fatal(err)
	}
	for _, id := range []security.SessionID{id1, id2} {
		if _, err := sessions.Authenticate(ctx, id); !errors.Is(err, security.ErrSessionNotFound) {
			t.Fatalf("Authenticate after RevokeAll error = %v", err)
		}
	}
	if _, err := sessions.Authenticate(ctx, id3); err != nil {
		t.Fatalf("other principal's session failed: %v", err)
	}
	if err := sessions.RevokeAll(ctx, "nobody"); err != nil {
		t.Fatalf("idempotent RevokeAll error = %v", err)
	}
}

func TestMemorySessionStoreCreateClearsExpiredWhenFull(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	store := mustMemoryStore(t, 3)
	sessions, err := security.NewSessions(security.SessionConfig{
		Store: store,
		Now:   func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for range 3 {
		if _, _, err := sessions.Create(ctx, mustPrincipal(t, "user-1")); err != nil {
			t.Fatalf("Create filling store: %v", err)
		}
	}
	if _, _, err := sessions.Create(ctx, mustPrincipal(t, "user-2")); !errors.Is(err, security.ErrSessionStoreFull) {
		t.Fatalf("full store Create error = %v, want ErrSessionStoreFull", err)
	}
	now = now.Add(security.DefaultIdleTimeout)
	id, created, err := sessions.Create(ctx, mustPrincipal(t, "user-2"))
	if err != nil {
		t.Fatalf("Create after expired sessions = %v", err)
	}
	if created.Principal.ID() != "user-2" || !created.CreatedAt.Equal(now) {
		t.Fatalf("created session = %+v", created)
	}
	if _, err := sessions.Authenticate(ctx, id); err != nil {
		t.Fatalf("Authenticate new session: %v", err)
	}
}

func TestSessionsRotation(t *testing.T) {
	store := mustMemoryStore(t, 8)
	sessions, err := security.NewSessions(security.SessionConfig{Store: store})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	oldID, oldSession, err := sessions.Create(ctx, mustPrincipal(t, "user-1", "users.read"))
	if err != nil {
		t.Fatal(err)
	}
	newPrincipal := mustPrincipal(t, "user-1", "users.read", "users.write")
	newID, newSession, err := sessions.Rotate(ctx, oldID, newPrincipal)
	if err != nil {
		t.Fatal(err)
	}
	if newID.Equal(oldID) || newID.IsZero() {
		t.Fatal("Rotate did not change the session ID")
	}
	if newSession.Principal.HasPermission("users.write") != true || newSession.Principal.HasPermission("users.read") != true {
		t.Fatalf("rotated principal = %+v", newSession.Principal)
	}
	if _, err := sessions.Authenticate(ctx, oldID); !errors.Is(err, security.ErrSessionNotFound) {
		t.Fatalf("old ID still works: %v", err)
	}
	if _, err := sessions.Authenticate(ctx, newID); err != nil {
		t.Fatalf("new ID does not work: %v", err)
	}
	if newSession.CSRFToken.Equal(oldSession.CSRFToken) {
		t.Fatal("Rotate reused the CSRF token")
	}

	// A zero old ID behaves like Create.
	createdID, _, err := sessions.Rotate(ctx, security.SessionID{}, mustPrincipal(t, "user-2"))
	if err != nil || createdID.IsZero() {
		t.Fatalf("Rotate zero = %v, %v", createdID, err)
	}
	if _, err := sessions.Authenticate(ctx, createdID); err != nil {
		t.Fatalf("zero Rotate result: %v", err)
	}
}

type failingDeleteStore struct {
	*security.MemorySessionStore
	failDelete bool
	failKey    security.SessionKey
	cancel     context.CancelFunc
	created    []security.SessionKey
	mu         sync.Mutex
}

func (s *failingDeleteStore) Create(ctx context.Context, key security.SessionKey, session security.Session) error {
	err := s.MemorySessionStore.Create(ctx, key, session)
	if err == nil {
		s.mu.Lock()
		s.created = append(s.created, key)
		s.mu.Unlock()
	}
	return err
}

func (s *failingDeleteStore) Delete(ctx context.Context, key security.SessionKey) error {
	if s.failDelete && key == s.failKey {
		if s.cancel != nil {
			s.cancel()
			return ctx.Err()
		}
		return errors.New("delete failed")
	}
	return s.MemorySessionStore.Delete(ctx, key)
}

func TestSessionsRotateDeleteFailureRemovesNewSession(t *testing.T) {
	inner := mustMemoryStore(t, 8)
	store := &failingDeleteStore{MemorySessionStore: inner}
	sessions, err := security.NewSessions(security.SessionConfig{Store: store})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	oldID, _, err := sessions.Create(ctx, mustPrincipal(t, "user-1"))
	if err != nil {
		t.Fatal(err)
	}
	store.failDelete = true
	store.failKey = sessionKeyOf(t, oldID)
	store.cancel = cancel
	if _, _, err := sessions.Rotate(ctx, oldID, mustPrincipal(t, "user-2")); !errors.Is(err, context.Canceled) {
		t.Fatalf("Rotate with cancelled Delete = %v, want context.Canceled", err)
	}
	store.mu.Lock()
	created := append([]security.SessionKey(nil), store.created...)
	store.mu.Unlock()
	if len(created) != 2 {
		t.Fatalf("created keys = %d, want 2", len(created))
	}
	if _, found, err := inner.Get(t.Context(), created[1]); err != nil || found {
		t.Fatalf("new record after failed Rotate: found = %t, error = %v", found, err)
	}
	if _, found, err := inner.Get(t.Context(), created[0]); err != nil || !found {
		t.Fatalf("old record after failed Rotate: found = %t, error = %v", found, err)
	}
}

func TestSessionsConfigValidation(t *testing.T) {
	store := mustMemoryStore(t, 4)
	for _, cfg := range []security.SessionConfig{
		{IdleTimeout: time.Second, AbsoluteTimeout: time.Hour},
		{Store: store, IdleTimeout: -time.Second},
		{Store: store, AbsoluteTimeout: -time.Second},
		{Store: store, IdleTimeout: 2 * time.Hour, AbsoluteTimeout: time.Hour},
	} {
		if _, err := security.NewSessions(cfg); !errors.Is(err, security.ErrInvalidConfig) {
			t.Errorf("NewSessions(%+v) error = %v, want ErrInvalidConfig", cfg, err)
		}
	}
	// Zero timeouts take defaults and idle expiry uses DefaultIdleTimeout.
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	sessions, err := security.NewSessions(security.SessionConfig{Store: store, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	id, session, err := sessions.Create(context.Background(), mustPrincipal(t, "user-1"))
	if err != nil {
		t.Fatal(err)
	}
	if !session.ExpiresAt.Equal(now.Add(security.DefaultAbsoluteTimeout)) {
		t.Fatalf("ExpiresAt = %v", session.ExpiresAt)
	}
	now = session.LastUsedAt.Add(security.DefaultIdleTimeout + time.Second)
	if _, err := sessions.Authenticate(context.Background(), id); !errors.Is(err, security.ErrSessionExpired) {
		t.Fatalf("idle expiry error = %v", err)
	}
}

func TestSessionsIdleAndAbsoluteTimeouts(t *testing.T) {
	store := mustMemoryStore(t, 8)
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	sessions, err := security.NewSessions(security.SessionConfig{
		Store:           store,
		IdleTimeout:     10 * time.Minute,
		AbsoluteTimeout: time.Hour,
		Now:             func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	idleID, _, err := sessions.Create(ctx, mustPrincipal(t, "idle"))
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(9 * time.Minute)
	loaded, err := sessions.Authenticate(ctx, idleID)
	if err != nil || !loaded.LastUsedAt.Equal(now) || !loaded.IdleExpiresAt.Equal(now.Add(10*time.Minute)) {
		t.Fatalf("Authenticate before idle expiry = %+v, %v", loaded, err)
	}
	now = now.Add(9 * time.Minute)
	if _, err := sessions.Authenticate(ctx, idleID); err != nil {
		t.Fatalf("idle clock was not refreshed: %v", err)
	}
	now = now.Add(11 * time.Minute)
	if _, err := sessions.Authenticate(ctx, idleID); !errors.Is(err, security.ErrSessionExpired) {
		t.Fatalf("idle expiry error = %v, want ErrSessionExpired", err)
	}
	if _, found, _ := store.Get(ctx, sessionKeyOf(t, idleID)); found {
		t.Fatal("expired session was not deleted")
	}

	now = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	absID, _, err := sessions.Create(ctx, mustPrincipal(t, "absolute"))
	if err != nil {
		t.Fatal(err)
	}
	for range 5 {
		now = now.Add(9 * time.Minute)
		if _, err := sessions.Authenticate(ctx, absID); err != nil {
			t.Fatalf("Authenticate before absolute expiry: %v", err)
		}
	}
	// Now is 45m in; jump to just past the absolute hour while idle stays short.
	now = time.Date(2026, 1, 2, 4, 4, 6, 0, time.UTC) // 1h0m1s after creation
	if _, err := sessions.Authenticate(ctx, absID); !errors.Is(err, security.ErrSessionExpired) {
		t.Fatalf("absolute expiry error = %v, want ErrSessionExpired", err)
	}
	if _, found, _ := store.Get(ctx, sessionKeyOf(t, absID)); found {
		t.Fatal("absolute-expired session was not deleted")
	}

	// Isolate the absolute limit: a long idle timeout cannot explain this expiry.
	now = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	absOnly, err := security.NewSessions(security.SessionConfig{
		Store:           store,
		IdleTimeout:     55 * time.Minute,
		AbsoluteTimeout: time.Hour,
		Now:             func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	absID, _, err = absOnly.Create(ctx, mustPrincipal(t, "absolute-only"))
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(50 * time.Minute)
	if _, err := absOnly.Authenticate(ctx, absID); err != nil {
		t.Fatalf("Authenticate before absolute-only expiry: %v", err)
	}
	now = time.Date(2026, 1, 2, 4, 4, 6, 0, time.UTC) // 1h0m1s after creation, 10m1s since last use
	if _, err := absOnly.Authenticate(ctx, absID); !errors.Is(err, security.ErrSessionExpired) {
		t.Fatalf("absolute-only expiry error = %v, want ErrSessionExpired", err)
	}
}

// revokeOnUpdateStore simulates a revoke winning before a save.
type revokeOnUpdateStore struct {
	*security.MemorySessionStore
}

func (s *revokeOnUpdateStore) Update(ctx context.Context, key security.SessionKey, session security.Session) (bool, error) {
	if err := s.Delete(ctx, key); err != nil {
		return false, err
	}
	return s.MemorySessionStore.Update(ctx, key, session)
}

func TestSessionsRevokeWinsOverSave(t *testing.T) {
	store := &revokeOnUpdateStore{MemorySessionStore: mustMemoryStore(t, 8)}
	sessions, err := security.NewSessions(security.SessionConfig{Store: store})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	id, _, err := sessions.Create(ctx, mustPrincipal(t, "user-1"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sessions.Authenticate(ctx, id); !errors.Is(err, security.ErrSessionRevoked) {
		t.Fatalf("Authenticate after revoke won error = %v, want ErrSessionRevoked", err)
	}
	if _, found, _ := store.Get(ctx, sessionKeyOf(t, id)); found {
		t.Fatal("revoked session was resurrected")
	}

	// Concurrent revoke and authenticate must never resurrect the session.
	inner := mustMemoryStore(t, 8)
	concurrent, err := security.NewSessions(security.SessionConfig{Store: inner})
	if err != nil {
		t.Fatal(err)
	}
	for range 20 {
		id, _, err := concurrent.Create(ctx, mustPrincipal(t, "race"))
		if err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		var revokeErr, authErr error
		start := make(chan struct{})
		wg.Go(func() {
			<-start
			_, authErr = concurrent.Authenticate(ctx, id)
		})
		wg.Go(func() {
			<-start
			revokeErr = concurrent.Revoke(ctx, id)
		})
		close(start)
		wg.Wait()
		if revokeErr != nil {
			t.Fatal(revokeErr)
		}
		if authErr != nil && !errors.Is(authErr, security.ErrSessionRevoked) && !errors.Is(authErr, security.ErrSessionNotFound) {
			t.Fatal(authErr)
		}
		if _, found, err := inner.Get(ctx, sessionKeyOf(t, id)); err != nil || found {
			t.Fatalf("record after concurrent revoke: found = %t, error = %v", found, err)
		}
	}
}

type recordingStore struct {
	inner  *security.MemorySessionStore
	mu     sync.Mutex
	keys   []security.SessionKey
	calls  atomic.Int64
	onCall func()
}

func (s *recordingStore) record(key security.SessionKey) {
	s.calls.Add(1)
	s.mu.Lock()
	s.keys = append(s.keys, key)
	s.mu.Unlock()
	if s.onCall != nil {
		s.onCall()
	}
}

func (s *recordingStore) Create(ctx context.Context, key security.SessionKey, session security.Session) error {
	s.record(key)
	return s.inner.Create(ctx, key, session)
}

func (s *recordingStore) Get(ctx context.Context, key security.SessionKey) (security.Session, bool, error) {
	s.record(key)
	return s.inner.Get(ctx, key)
}

func (s *recordingStore) Update(ctx context.Context, key security.SessionKey, session security.Session) (bool, error) {
	s.record(key)
	return s.inner.Update(ctx, key, session)
}

func (s *recordingStore) Replace(ctx context.Context, oldKey, newKey security.SessionKey, session security.Session) (bool, error) {
	s.record(oldKey)
	s.record(newKey)
	return s.inner.Replace(ctx, oldKey, newKey, session)
}

func (s *recordingStore) Delete(ctx context.Context, key security.SessionKey) error {
	s.record(key)
	return s.inner.Delete(ctx, key)
}

func (s *recordingStore) DeleteByPrincipal(ctx context.Context, principalID string) error {
	return s.inner.DeleteByPrincipal(ctx, principalID)
}

func TestStoreNeverReceivesRawSessionID(t *testing.T) {
	store := &recordingStore{inner: mustMemoryStore(t, 8)}
	sessions, err := security.NewSessions(security.SessionConfig{Store: store})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	id, _, err := sessions.Create(ctx, mustPrincipal(t, "user-1"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sessions.Authenticate(ctx, id); err != nil {
		t.Fatal(err)
	}
	if err := sessions.Revoke(ctx, id); err != nil {
		t.Fatal(err)
	}
	raw, err := base64.RawURLEncoding.DecodeString(id.Encode())
	if err != nil {
		t.Fatal(err)
	}
	expected := security.SessionKey(sha256.Sum256(raw))
	store.mu.Lock()
	keys := append([]security.SessionKey(nil), store.keys...)
	store.mu.Unlock()
	if len(keys) == 0 {
		t.Fatal("store was never called")
	}
	for _, key := range keys {
		if key != expected {
			t.Fatalf("store received key %x, want SHA-256 %x", key, expected)
		}
		if key.String() == id.Encode() || strings.Contains(key.String(), id.Encode()) {
			t.Fatal("store key exposes the raw session ID")
		}
	}
}

func mustMemoryStore(t *testing.T, maxSessions int) *security.MemorySessionStore {
	t.Helper()
	store, err := security.NewMemorySessionStore(maxSessions)
	if err != nil {
		t.Fatal(err)
	}
	return store
}

func sessionKeyOf(t *testing.T, id security.SessionID) security.SessionKey {
	t.Helper()
	raw, err := base64.RawURLEncoding.DecodeString(id.Encode())
	if err != nil {
		t.Fatal(err)
	}
	return security.SessionKey(sha256.Sum256(raw))
}
