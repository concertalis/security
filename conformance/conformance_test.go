package conformance_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/concertalis/security"
	"github.com/concertalis/security/conformance"
)

type recordingTB struct {
	testing.TB
	failures []string
}

func (r *recordingTB) Helper() {}

func (r *recordingTB) Errorf(format string, args ...any) {
	r.failures = append(r.failures, fmt.Sprintf(format, args...))
}

type faultySessionStore struct {
	security.SessionStore
	deleted map[security.SessionKey]bool
	fault   string
	mu      sync.Mutex
}

func newFaultySessionStore(fault string) *faultySessionStore {
	inner, err := security.NewMemorySessionStore(64)
	if err != nil {
		panic(err)
	}
	return &faultySessionStore{
		SessionStore: inner,
		deleted:      make(map[security.SessionKey]bool),
		fault:        fault,
	}
}

func (s *faultySessionStore) Create(ctx context.Context, key security.SessionKey, session security.Session) error {
	if s.fault == "accept-duplicate" {
		s.mu.Lock()
		wasDeleted := s.deleted[key]
		s.mu.Unlock()
		if !wasDeleted {
			_, found, err := s.SessionStore.Get(ctx, key)
			if err == nil && found {
				return nil
			}
		}
	}
	err := s.SessionStore.Create(ctx, key, session)
	if err == nil {
		s.mu.Lock()
		delete(s.deleted, key)
		s.mu.Unlock()
	}
	return err
}

func (s *faultySessionStore) Get(ctx context.Context, key security.SessionKey) (security.Session, bool, error) {
	session, found, err := s.SessionStore.Get(ctx, key)
	if err == nil && !found && s.fault == "missing-found-true" {
		return security.Session{}, true, nil
	}
	return session, found, err
}

func (s *faultySessionStore) Update(ctx context.Context, key security.SessionKey, session security.Session) (bool, error) {
	updated, err := s.SessionStore.Update(ctx, key, session)
	if err != nil {
		return updated, err
	}
	switch s.fault {
	case "update-missing-true":
		if !updated {
			return true, nil
		}
	case "update-creates":
		if !updated {
			return true, s.SessionStore.Create(ctx, key, session)
		}
	}
	return updated, nil
}

func (s *faultySessionStore) Delete(ctx context.Context, key security.SessionKey) error {
	switch s.fault {
	case "delete-noop":
		return nil
	case "delete-second-error":
		s.mu.Lock()
		already := s.deleted[key]
		s.mu.Unlock()
		if already {
			return errors.New("delete failed on a missing key")
		}
		err := s.SessionStore.Delete(ctx, key)
		if err == nil {
			s.mu.Lock()
			s.deleted[key] = true
			s.mu.Unlock()
		}
		return err
	default:
		return s.SessionStore.Delete(ctx, key)
	}
}

func (s *faultySessionStore) DeleteByPrincipal(ctx context.Context, principalID string) error {
	if s.fault == "delete-by-principal-noop" {
		return nil
	}
	return s.SessionStore.DeleteByPrincipal(ctx, principalID)
}

//nolint:govet // fieldalignment: test helper.
type noCleanupSessionStore struct {
	security.SessionStore
	capacity int
	mu       sync.Mutex
	entries  map[security.SessionKey]string
}

func newNoCleanupSessionStore() *noCleanupSessionStore {
	inner, err := security.NewMemorySessionStore(4)
	if err != nil {
		panic(err)
	}
	return &noCleanupSessionStore{
		SessionStore: inner,
		capacity:     4,
		entries:      make(map[security.SessionKey]string),
	}
}

func (s *noCleanupSessionStore) Create(ctx context.Context, key security.SessionKey, session security.Session) error {
	s.mu.Lock()
	if len(s.entries) >= s.capacity {
		_, exists := s.entries[key]
		s.mu.Unlock()
		if exists {
			return security.ErrSessionExists
		}
		return security.ErrSessionStoreFull
	}
	s.mu.Unlock()
	if err := s.SessionStore.Create(ctx, key, session); err != nil {
		return err
	}
	s.mu.Lock()
	s.entries[key] = session.Principal.ID()
	s.mu.Unlock()
	return nil
}

func (s *noCleanupSessionStore) Delete(ctx context.Context, key security.SessionKey) error {
	if err := s.SessionStore.Delete(ctx, key); err != nil {
		return err
	}
	s.mu.Lock()
	delete(s.entries, key)
	s.mu.Unlock()
	return nil
}

func (s *noCleanupSessionStore) DeleteByPrincipal(ctx context.Context, principalID string) error {
	if err := s.SessionStore.DeleteByPrincipal(ctx, principalID); err != nil {
		return err
	}
	s.mu.Lock()
	for key, owner := range s.entries {
		if owner == principalID {
			delete(s.entries, key)
		}
	}
	s.mu.Unlock()
	return nil
}

type faultyRateLimitStore struct {
	inner  security.RateLimitStore
	denied map[string]bool
	fault  string
	mu     sync.Mutex
}

func newFaultyRateLimitStore(fault string) *faultyRateLimitStore {
	inner, err := security.NewMemoryRateLimitStore(64)
	if err != nil {
		panic(err)
	}
	return &faultyRateLimitStore{
		inner:  inner,
		denied: make(map[string]bool),
		fault:  fault,
	}
}

func (s *faultyRateLimitStore) Allow(ctx context.Context, key string, limit security.RateLimit, now time.Time) (security.RateResult, error) {
	switch s.fault {
	case "accept-invalid":
		if err := limit.Validate(); err != nil {
			return security.RateResult{Allowed: true}, nil //nolint:nilerr // intentional faulty store accepts invalid limits.
		}
		return s.inner.Allow(ctx, key, limit, now)
	case "limit-ignored":
		result, err := s.inner.Allow(ctx, key, limit, now)
		if err == nil && !result.Allowed {
			result.Allowed = true
		}
		return result, err
	case "retry-wrong":
		result, err := s.inner.Allow(ctx, key, limit, now)
		if err == nil && !result.Allowed {
			result.RetryAfter += time.Second
		}
		return result, err
	case "keys-shared":
		return s.inner.Allow(ctx, "shared", limit, now)
	case "no-reopen":
		s.mu.Lock()
		wasDenied := s.denied[key]
		s.mu.Unlock()
		if wasDenied {
			return security.RateResult{RetryAfter: time.Second}, nil
		}
		result, err := s.inner.Allow(ctx, key, limit, now)
		if err == nil && !result.Allowed {
			s.mu.Lock()
			s.denied[key] = true
			s.mu.Unlock()
		}
		return result, err
	default:
		return s.inner.Allow(ctx, key, limit, now)
	}
}

func TestMemoryStoresConform(t *testing.T) {
	t.Parallel()

	sessions, err := security.NewMemorySessionStore(64)
	if err != nil {
		t.Fatal(err)
	}
	conformance.SessionStore(t, sessions)

	limits, err := security.NewMemoryRateLimitStore(64)
	if err != nil {
		t.Fatal(err)
	}
	conformance.RateLimitStore(t, limits)
}

func TestConformanceRejectsNilStores(t *testing.T) {
	t.Parallel()

	report := &recordingTB{}
	conformance.SessionStore(report, nil)
	if len(report.failures) == 0 {
		t.Error("SessionStore(nil) reported no failure")
	}
	report = &recordingTB{}
	conformance.RateLimitStore(report, nil)
	if len(report.failures) == 0 {
		t.Error("RateLimitStore(nil) reported no failure")
	}
}

func TestSessionStoreConformanceRejectsFaultyStores(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name  string
		fault string
	}{
		{name: "duplicate create accepted", fault: "accept-duplicate"},
		{name: "missing record reported found", fault: "missing-found-true"},
		{name: "missing update reported true", fault: "update-missing-true"},
		{name: "update creates missing record", fault: "update-creates"},
		{name: "delete leaves record", fault: "delete-noop"},
		{name: "second delete errors", fault: "delete-second-error"},
		{name: "delete by principal noop", fault: "delete-by-principal-noop"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			report := &recordingTB{}
			conformance.SessionStore(report, newFaultySessionStore(tc.fault))
			if len(report.failures) == 0 {
				t.Fatalf("SessionStore accepted a store with fault %q", tc.fault)
			}
		})
	}

	t.Run("full store keeps expired sessions", func(t *testing.T) {
		report := &recordingTB{}
		conformance.SessionStore(report, newNoCleanupSessionStore())
		if len(report.failures) == 0 {
			t.Fatal("SessionStore accepted a full store that did not clean expired sessions")
		}
	})
}

func TestRateLimitStoreConformanceRejectsFaultyStores(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name  string
		fault string
	}{
		{name: "invalid limit accepted", fault: "accept-invalid"},
		{name: "limit ignored", fault: "limit-ignored"},
		{name: "retry after wrong", fault: "retry-wrong"},
		{name: "keys share a window", fault: "keys-shared"},
		{name: "window does not reopen", fault: "no-reopen"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			report := &recordingTB{}
			conformance.RateLimitStore(report, newFaultyRateLimitStore(tc.fault))
			if len(report.failures) == 0 {
				t.Fatalf("RateLimitStore accepted a store with fault %q", tc.fault)
			}
		})
	}
}

func TestRootGoModIsFrameworkFree(t *testing.T) {
	t.Parallel()

	data, err := os.ReadFile("../go.mod")
	if err != nil {
		t.Fatalf("read go.mod: %v", err)
	}
	if strings.Contains(string(data), "github.com/concertalis/concertalis") {
		t.Fatal("root go.mod names the framework distribution")
	}
}

func TestPasswordGoModHasNoUnneededReplace(t *testing.T) {
	t.Parallel()

	data, err := os.ReadFile("../password/go.mod")
	if err != nil {
		t.Fatalf("read password/go.mod: %v", err)
	}
	if strings.Contains(string(data), "replace ") {
		t.Fatal("password/go.mod has a replace directive it does not need")
	}
}
