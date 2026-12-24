// Package conformance holds reusable checks for SessionStore and
// RateLimitStore implementations, so an application can prove its store keeps
// the security contract before using it.
package conformance

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/concertalis/security"
)

// SessionStore checks the SessionStore contract: create and get, duplicate
// create, update of an existing and a missing record, that update never
// creates, delete and idempotent delete, DeleteByPrincipal isolation, and that
// a delete before a save leaves the session absent. The caller supplies a
// fresh store.
func SessionStore(t testing.TB, store security.SessionStore) {
	t.Helper()
	if store == nil {
		t.Errorf("conformance: SessionStore needs a store")
		return
	}
	ctx := context.Background()
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	alice, err := security.NewPrincipal("alice", "password", "records.read")
	if err != nil {
		t.Errorf("conformance: SessionStore: build alice fixture: %v", err)
		return
	}
	bob, err := security.NewPrincipal("bob", "password", "records.read")
	if err != nil {
		t.Errorf("conformance: SessionStore: build bob fixture: %v", err)
		return
	}
	csrf, err := security.ParseCSRFToken(base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32)))
	if err != nil {
		t.Errorf("conformance: SessionStore: build CSRF fixture: %v", err)
		return
	}
	key := func(label string) security.SessionKey {
		return security.SessionKey(sha256.Sum256([]byte("security/conformance/session/" + label)))
	}
	session := func(principal security.Principal, lastUsedAt, expiresAt time.Time) security.Session {
		return security.Session{
			Principal:  principal,
			CSRFToken:  csrf,
			CreatedAt:  now,
			LastUsedAt: lastUsedAt,
			ExpiresAt:  expiresAt,
		}
	}
	matches := func(got, want security.Session) bool {
		return got.Principal.ID() == want.Principal.ID() &&
			got.Principal.Method() == want.Principal.Method() &&
			slices.Equal(got.Principal.Permissions(), want.Principal.Permissions()) &&
			got.CSRFToken.Equal(want.CSRFToken) &&
			got.CreatedAt.Equal(want.CreatedAt) &&
			got.LastUsedAt.Equal(want.LastUsedAt) &&
			got.ExpiresAt.Equal(want.ExpiresAt)
	}

	alpha := key("alpha")
	first := session(alice, now, now.Add(time.Hour))
	if err = store.Create(ctx, alpha, first); err != nil {
		t.Errorf("conformance: SessionStore: Create: %v", err)
		return
	}
	got, found, err := store.Get(ctx, alpha)
	switch {
	case err != nil:
		t.Errorf("conformance: SessionStore: Get after Create: %v", err)
	case !found:
		t.Errorf("conformance: SessionStore: Get after Create: found = false, want true")
	case !matches(got, first):
		t.Errorf("conformance: SessionStore: Get after Create = %+v, want %+v", got, first)
	}

	if err = store.Create(ctx, alpha, session(bob, now, now.Add(time.Hour))); !errors.Is(err, security.ErrSessionExists) {
		t.Errorf("conformance: SessionStore: duplicate Create error = %v, want ErrSessionExists", err)
	}
	got, found, err = store.Get(ctx, alpha)
	switch {
	case err != nil:
		t.Errorf("conformance: SessionStore: Get after duplicate Create: %v", err)
	case !found:
		t.Errorf("conformance: SessionStore: Get after duplicate Create: found = false, want true")
	case !matches(got, first):
		t.Errorf("conformance: SessionStore: duplicate Create replaced the record: %+v", got)
	}

	updated := session(alice, now.Add(time.Minute), now.Add(2*time.Hour))
	ok, err := store.Update(ctx, alpha, updated)
	switch {
	case err != nil:
		t.Errorf("conformance: SessionStore: Update existing: %v", err)
	case !ok:
		t.Errorf("conformance: SessionStore: Update existing: found = false, want true")
	default:
		got, found, err = store.Get(ctx, alpha)
		switch {
		case err != nil:
			t.Errorf("conformance: SessionStore: Get after Update: %v", err)
		case !found:
			t.Errorf("conformance: SessionStore: Get after Update: found = false, want true")
		case !matches(got, updated):
			t.Errorf("conformance: SessionStore: Update stored %+v, want %+v", got, updated)
		}
	}

	missing := key("missing")
	ok, err = store.Update(ctx, missing, updated)
	switch {
	case err != nil:
		t.Errorf("conformance: SessionStore: Update missing: %v", err)
	case ok:
		t.Errorf("conformance: SessionStore: Update missing: found = true, want false")
	}
	got, found, err = store.Get(ctx, missing)
	switch {
	case err != nil:
		t.Errorf("conformance: SessionStore: Get after Update missing: %v", err)
	case found:
		t.Errorf("conformance: SessionStore: Update created a missing record: %+v", got)
	}

	if err = store.Delete(ctx, alpha); err != nil {
		t.Errorf("conformance: SessionStore: Delete: %v", err)
	}
	got, found, err = store.Get(ctx, alpha)
	switch {
	case err != nil:
		t.Errorf("conformance: SessionStore: Get after Delete: %v", err)
	case found:
		t.Errorf("conformance: SessionStore: Delete left the record: %+v", got)
	}
	if err = store.Delete(ctx, alpha); err != nil {
		t.Errorf("conformance: SessionStore: second Delete: %v", err)
	}
	if err = store.Delete(ctx, key("never-created")); err != nil {
		t.Errorf("conformance: SessionStore: Delete of missing record: %v", err)
	}

	ok, err = store.Update(ctx, alpha, updated)
	switch {
	case err != nil:
		t.Errorf("conformance: SessionStore: Update after Delete: %v", err)
	case ok:
		t.Errorf("conformance: SessionStore: Update after Delete: found = true, want false")
	}
	got, found, err = store.Get(ctx, alpha)
	switch {
	case err != nil:
		t.Errorf("conformance: SessionStore: Get after Update post-Delete: %v", err)
	case found:
		t.Errorf("conformance: SessionStore: Update resurrected a deleted session: %+v", got)
	}

	aliceOne := key("alice-one")
	aliceTwo := key("alice-two")
	bobOne := key("bob-one")
	aliceSession := session(alice, now, now.Add(time.Hour))
	bobSession := session(bob, now, now.Add(time.Hour))
	if err = store.Create(ctx, aliceOne, aliceSession); err != nil {
		t.Errorf("conformance: SessionStore: Create for DeleteByPrincipal: %v", err)
		return
	}
	if err = store.Create(ctx, aliceTwo, aliceSession); err != nil {
		t.Errorf("conformance: SessionStore: Create for DeleteByPrincipal: %v", err)
		return
	}
	if err = store.Create(ctx, bobOne, bobSession); err != nil {
		t.Errorf("conformance: SessionStore: Create for DeleteByPrincipal: %v", err)
		return
	}
	if err = store.DeleteByPrincipal(ctx, "alice"); err != nil {
		t.Errorf("conformance: SessionStore: DeleteByPrincipal: %v", err)
	}
	if _, found, err = store.Get(ctx, aliceOne); err != nil {
		t.Errorf("conformance: SessionStore: Get after DeleteByPrincipal: %v", err)
	} else if found {
		t.Errorf("conformance: SessionStore: DeleteByPrincipal left alice-one")
	}
	if _, found, err = store.Get(ctx, aliceTwo); err != nil {
		t.Errorf("conformance: SessionStore: Get after DeleteByPrincipal: %v", err)
	} else if found {
		t.Errorf("conformance: SessionStore: DeleteByPrincipal left alice-two")
	}
	got, found, err = store.Get(ctx, bobOne)
	switch {
	case err != nil:
		t.Errorf("conformance: SessionStore: Get bob after DeleteByPrincipal: %v", err)
	case !found:
		t.Errorf("conformance: SessionStore: DeleteByPrincipal removed another principal's session")
	case !matches(got, bobSession):
		t.Errorf("conformance: SessionStore: DeleteByPrincipal changed bob's session: %+v", got)
	}
	if err = store.DeleteByPrincipal(ctx, "alice"); err != nil {
		t.Errorf("conformance: SessionStore: second DeleteByPrincipal: %v", err)
	}
	if err = store.DeleteByPrincipal(ctx, "nobody"); err != nil {
		t.Errorf("conformance: SessionStore: DeleteByPrincipal missing principal: %v", err)
	}

	// Where the store can be filled, prove that a full store removes expired
	// records instead of staying full of them.
	const expiredProbeLimit = 2048
	expiredAt := now.Add(-2 * time.Hour)
	expiredExpiry := now.Add(-time.Hour)
	for i := range expiredProbeLimit {
		expiredKey := key(fmt.Sprintf("expired-%d", i))
		createErr := store.Create(ctx, expiredKey, session(alice, expiredAt, expiredExpiry))
		if createErr == nil {
			continue
		}
		if !errors.Is(createErr, security.ErrSessionStoreFull) {
			t.Errorf("conformance: SessionStore: Create expired probe: %v", createErr)
			return
		}
		freshNow := now.Add(24 * time.Hour)
		if createErr = store.Create(ctx, key("after-expired"), session(alice, freshNow, freshNow.Add(time.Hour))); createErr != nil {
			t.Errorf("conformance: SessionStore: Create did not remove expired sessions when full: %v", createErr)
		}
		return
	}
}

// RateLimitStore checks the RateLimitStore contract: the fixed window, limit
// enforcement, reopening at the window boundary, separate keys, invalid-limit
// refusal, and concurrent requests against one key. The caller supplies a
// fresh store.
func RateLimitStore(t testing.TB, store security.RateLimitStore) {
	t.Helper()
	if store == nil {
		t.Errorf("conformance: RateLimitStore needs a store")
		return
	}
	ctx := context.Background()
	base := time.Date(2026, 2, 3, 4, 5, 6, 0, time.UTC)
	limitAlpha := security.RateLimit{Requests: 2, Window: time.Minute}
	limitBeta := security.RateLimit{Requests: 1, Window: 30 * time.Second}
	keyAlpha := "conformance-alpha"
	keyBeta := "conformance-beta"
	check := func(label, key string, limit security.RateLimit, now time.Time, want security.RateResult) {
		t.Helper()
		got, err := store.Allow(ctx, key, limit, now)
		if err != nil {
			t.Errorf("conformance: RateLimitStore: %s: Allow: %v", label, err)
			return
		}
		if got != want {
			t.Errorf("conformance: RateLimitStore: %s: Allow = %+v, want %+v", label, got, want)
		}
	}

	check("first request in window", keyAlpha, limitAlpha, base,
		security.RateResult{Allowed: true, Remaining: 1})
	check("second request in window", keyAlpha, limitAlpha, base.Add(10*time.Second),
		security.RateResult{Allowed: true, Remaining: 0})
	check("limit enforced", keyAlpha, limitAlpha, base.Add(20*time.Second),
		security.RateResult{Allowed: false, RetryAfter: 40 * time.Second})
	check("separate key first request", keyBeta, limitBeta, base.Add(20*time.Second),
		security.RateResult{Allowed: true, Remaining: 0})
	check("separate key enforced", keyBeta, limitBeta, base.Add(21*time.Second),
		security.RateResult{Allowed: false, RetryAfter: 29 * time.Second})
	check("first key unaffected by second", keyAlpha, limitAlpha, base.Add(21*time.Second),
		security.RateResult{Allowed: false, RetryAfter: 39 * time.Second})

	for _, invalid := range []security.RateLimit{
		{Requests: 0, Window: time.Minute},
		{Requests: 1, Window: 0},
		{Requests: -1, Window: time.Second},
		{Requests: 1, Window: -time.Second},
	} {
		result, err := store.Allow(ctx, keyAlpha, invalid, base.Add(25*time.Second))
		if !errors.Is(err, security.ErrInvalidConfig) {
			t.Errorf("conformance: RateLimitStore: invalid limit %+v error = %v, want ErrInvalidConfig", invalid, err)
		}
		if result.Allowed {
			t.Errorf("conformance: RateLimitStore: invalid limit %+v allowed the request", invalid)
		}
	}
	check("invalid limits do not consume", keyAlpha, limitAlpha, base.Add(25*time.Second),
		security.RateResult{Allowed: false, RetryAfter: 35 * time.Second})

	check("second key reopens at own boundary", keyBeta, limitBeta, base.Add(50*time.Second),
		security.RateResult{Allowed: true, Remaining: 0})
	check("first key still closed", keyAlpha, limitAlpha, base.Add(50*time.Second),
		security.RateResult{Allowed: false, RetryAfter: 10 * time.Second})
	check("first key reopens at boundary", keyAlpha, limitAlpha, base.Add(60*time.Second),
		security.RateResult{Allowed: true, Remaining: 1})
	check("second request in reopened window", keyAlpha, limitAlpha, base.Add(61*time.Second),
		security.RateResult{Allowed: true, Remaining: 0})
	check("limit enforced in reopened window", keyAlpha, limitAlpha, base.Add(62*time.Second),
		security.RateResult{Allowed: false, RetryAfter: 58 * time.Second})

	const (
		concurrentRequests = 50
		concurrentAllowed  = 10
	)
	concurrentLimit := security.RateLimit{Requests: concurrentAllowed, Window: time.Minute}
	concurrentKey := "conformance-concurrent"
	type outcome struct {
		err    error
		result security.RateResult
	}
	outcomes := make(chan outcome, concurrentRequests)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for range concurrentRequests {
		wg.Go(func() {
			<-start
			result, allowErr := store.Allow(ctx, concurrentKey, concurrentLimit, base)
			outcomes <- outcome{err: allowErr, result: result}
		})
	}
	close(start)
	wg.Wait()
	close(outcomes)
	allowed := 0
	remainingCounts := make(map[int]int, concurrentAllowed)
	for out := range outcomes {
		if out.err != nil {
			t.Errorf("conformance: RateLimitStore: concurrent Allow: %v", out.err)
			continue
		}
		if out.result.Allowed {
			allowed++
			remainingCounts[out.result.Remaining]++
			if out.result.RetryAfter != 0 {
				t.Errorf("conformance: RateLimitStore: allowed concurrent result has RetryAfter %s, want 0", out.result.RetryAfter)
			}
			continue
		}
		if out.result.Remaining != 0 || out.result.RetryAfter != concurrentLimit.Window {
			t.Errorf("conformance: RateLimitStore: denied concurrent result = %+v, want Remaining=0 RetryAfter=%s",
				out.result, concurrentLimit.Window)
		}
	}
	if allowed != concurrentAllowed {
		t.Errorf("conformance: RateLimitStore: concurrent Allow allowed %d requests, want %d", allowed, concurrentAllowed)
	}
	if len(remainingCounts) != concurrentAllowed {
		t.Errorf("conformance: RateLimitStore: concurrent allowed results covered %d remaining values, want %d",
			len(remainingCounts), concurrentAllowed)
	}
	for remaining := range concurrentAllowed {
		if remainingCounts[remaining] != 1 {
			t.Errorf("conformance: RateLimitStore: concurrent allowed results had Remaining=%d %d times, want once",
				remaining, remainingCounts[remaining])
		}
	}
}
