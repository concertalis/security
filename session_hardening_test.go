package security_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/concertalis/security"
)

func TestOpaqueCredentialsHideNestedBytes(t *testing.T) {
	encoded := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0xd3}, 32))
	id, err := security.ParseSessionID(encoded)
	if err != nil {
		t.Fatal(err)
	}
	token, err := security.ParseCSRFToken(encoded)
	if err != nil {
		t.Fatal(err)
	}
	if reflect.TypeOf(id).Comparable() || reflect.TypeOf(token).Comparable() {
		t.Fatal("opaque credentials must use Equal, not ==")
	}
	type nested struct {
		id      security.SessionID
		token   security.CSRFToken
		session security.Session
	}
	value := nested{id, token, security.Session{CSRFToken: token}}
	wrapped := struct {
		ptr   *nested
		m     map[string]nested
		slice []nested
	}{slice: []nested{value}, ptr: &value, m: map[string]nested{"a": value}}
	check := func(label, output string) {
		t.Helper()
		for _, raw := range []string{encoded, strings.Repeat("211 ", 6), strings.Repeat("d3 ", 6), strings.Repeat("d3", 6)} {
			if strings.Contains(output, raw) {
				t.Errorf("%s emitted credential bytes", label)
				break
			}
		}
	}
	for _, v := range []any{id, token, &id, &token, value, &value, wrapped, &wrapped, wrapped.slice, wrapped.m} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%x"} {
			check(verb, fmt.Sprintf(verb, v))
		}
		var output bytes.Buffer
		for _, handler := range []slog.Handler{slog.NewTextHandler(&output, nil), slog.NewJSONHandler(&output, nil)} {
			slog.New(handler).Info("fixture", "value", v)
			check("slog", output.String())
			output.Reset()
		}
	}
	var zeroID security.SessionID
	var zeroToken security.CSRFToken
	parsedID, idErr := security.ParseSessionID(zeroID.Encode())
	parsedToken, tokenErr := security.ParseCSRFToken(zeroToken.Encode())
	if idErr != nil || tokenErr != nil || !parsedID.IsZero() || !parsedToken.IsZero() ||
		!parsedID.Equal(zeroID) || !parsedToken.Equal(zeroToken) {
		t.Fatal("zero-valued credentials did not round-trip")
	}
}

func TestSessionsRenew(t *testing.T) {
	store := mustMemoryStore(t, 1)
	now := time.Now()
	sessions, err := security.NewSessions(security.SessionConfig{Store: store, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	principal := mustPrincipal(t, "alice")
	old, first, err := sessions.Create(ctx, principal)
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Minute)
	elevated := mustPrincipal(t, "alice", "records.write")
	next, session, err := sessions.Renew(ctx, old, elevated)
	if err != nil {
		t.Fatal(err)
	}
	if next.IsZero() || next.Equal(old) || session.CSRFToken.Equal(first.CSRFToken) ||
		!session.Principal.HasPermission("records.write") || !session.CreatedAt.Equal(now) {
		t.Fatal("renewal did not refresh the credentials and principal")
	}
	if _, found, err := store.Get(ctx, sessionKeyOf(t, old)); err != nil || found {
		t.Fatalf("old record after renewal: found = %t, err = %v", found, err)
	}
	if _, _, err := sessions.Renew(ctx, next, mustPrincipal(t, "bob")); !errors.Is(err, security.ErrInvalidConfig) {
		t.Fatalf("Renew with a different principal = %v, want ErrInvalidConfig", err)
	}
	if err := sessions.RevokeAll(ctx, principal.ID()); err != nil {
		t.Fatal(err)
	}
	if id, _, err := sessions.Renew(ctx, next, principal); !errors.Is(err, security.ErrSessionRevoked) || !id.IsZero() {
		t.Fatalf("Renew after revocation = %v, want ErrSessionRevoked and no ID", err)
	}
	if _, _, err := sessions.Rotate(ctx, next, principal); err != nil {
		t.Fatalf("fresh sign-in after RevokeAll: %v", err)
	}
}

func TestSessionsConcurrentRenewAndRevokeAll(t *testing.T) {
	store := mustMemoryStore(t, 1)
	sessions, err := security.NewSessions(security.SessionConfig{Store: store})
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	principal := mustPrincipal(t, "alice")
	for round := range 3000 {
		old, _, err := sessions.Create(ctx, principal)
		if err != nil {
			t.Fatalf("round %d: Create: %v", round, err)
		}
		start := make(chan struct{})
		var next security.SessionID
		var renewErr, revokeErr error
		var wg sync.WaitGroup
		wg.Go(func() {
			<-start
			next, _, renewErr = sessions.Renew(ctx, old, principal)
		})
		wg.Go(func() {
			<-start
			revokeErr = sessions.RevokeAll(ctx, principal.ID())
		})
		close(start)
		wg.Wait()
		if revokeErr != nil || (renewErr != nil && !errors.Is(renewErr, security.ErrSessionRevoked)) {
			t.Fatalf("round %d: Renew = %v, RevokeAll = %v", round, renewErr, revokeErr)
		}
		for _, id := range []security.SessionID{old, next} {
			if _, found, err := store.Get(ctx, sessionKeyOf(t, id)); err != nil || found {
				t.Fatalf("round %d: record after RevokeAll: found = %t, err = %v", round, found, err)
			}
		}
	}
}

type revokeBeforeReplaceStore struct {
	*security.MemorySessionStore
}

func (s revokeBeforeReplaceStore) Replace(ctx context.Context, oldKey, newKey security.SessionKey, session security.Session) (bool, error) {
	if err := s.DeleteByPrincipal(ctx, session.Principal.ID()); err != nil {
		return false, err
	}
	return s.MemorySessionStore.Replace(ctx, oldKey, newKey, session)
}

func TestSessionsRenewPropagatesMissingAtReplace(t *testing.T) {
	store := revokeBeforeReplaceStore{mustMemoryStore(t, 1)}
	sessions, err := security.NewSessions(security.SessionConfig{Store: store})
	if err != nil {
		t.Fatal(err)
	}
	principal := mustPrincipal(t, "alice")
	id, _, err := sessions.Create(t.Context(), principal)
	if err != nil {
		t.Fatal(err)
	}
	next, session, err := sessions.Renew(t.Context(), id, principal)
	if !errors.Is(err, security.ErrSessionRevoked) || !next.IsZero() || !session.CSRFToken.IsZero() {
		t.Fatalf("Renew with missing old record at Replace: %v, want ErrSessionRevoked and no new credentials", err)
	}
}

func TestMemorySessionStoreTracksChangedExpiryAtCapacity(t *testing.T) {
	for _, operation := range []string{"update", "replace"} {
		t.Run(operation, func(t *testing.T) {
			store := mustMemoryStore(t, 1)
			ctx := t.Context()
			now := time.Now()
			old, next, probe := security.SessionKey{1}, security.SessionKey{2}, security.SessionKey{3}
			record := security.Session{CreatedAt: now, ExpiresAt: now.Add(time.Hour)}
			if err := store.Create(ctx, old, record); err != nil {
				t.Fatal(err)
			}
			record.IdleExpiresAt = now.Add(time.Minute)
			var ok bool
			var err error
			if operation == "update" {
				ok, err = store.Update(ctx, old, record)
			} else {
				ok, err = store.Replace(ctx, old, next, record)
			}
			if err != nil || !ok {
				t.Fatalf("%s = %t, %v", operation, ok, err)
			}
			fresh := security.Session{CreatedAt: record.IdleExpiresAt, ExpiresAt: now.Add(2 * time.Hour)}
			if err := store.Create(ctx, probe, fresh); err != nil {
				t.Fatalf("Create at the new idle deadline: %v", err)
			}
		})
	}
}

func BenchmarkFullMemorySessionStoreCreate(b *testing.B) {
	store, err := security.NewMemorySessionStore(100_000)
	if err != nil {
		b.Fatal(err)
	}
	now := time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)
	sessions, err := security.NewSessions(security.SessionConfig{Store: store, Now: func() time.Time { return now }})
	if err != nil {
		b.Fatal(err)
	}
	principal, err := security.NewPrincipal("member", "password")
	if err != nil {
		b.Fatal(err)
	}
	ctx := b.Context()
	for range 100_000 {
		if _, _, err := sessions.Create(ctx, principal); err != nil {
			b.Fatal(err)
		}
	}
	var key security.SessionKey
	probe := security.Session{CreatedAt: now, ExpiresAt: now.Add(time.Hour)}
	b.ReportAllocs()
	for i := uint64(0); b.Loop(); i++ {
		binary.LittleEndian.PutUint64(key[:], i)
		if err := store.Create(ctx, key, probe); !errors.Is(err, security.ErrSessionStoreFull) {
			b.Fatalf("Create at capacity: %v", err)
		}
	}
}
