//nolint:govet // shadow: scoped test errors are intentional in this test file.
package security_test

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/concertalis/security"
)

func mustRateLimitStore(t *testing.T, maxKeys int) *security.MemoryRateLimitStore {
	t.Helper()
	store, err := security.NewMemoryRateLimitStore(maxKeys)
	if err != nil {
		t.Fatal(err)
	}
	return store
}

func TestRateLimitValidate(t *testing.T) {
	for _, limit := range []security.RateLimit{
		{Requests: 1, Window: time.Second},
		{Requests: 100, Window: time.Nanosecond},
	} {
		if err := limit.Validate(); err != nil {
			t.Errorf("Validate(%+v) = %v, want nil", limit, err)
		}
	}
	for _, limit := range []security.RateLimit{
		{},
		{Requests: 1},
		{Window: time.Second},
		{Requests: -1, Window: time.Second},
		{Requests: 1, Window: -time.Nanosecond},
	} {
		if err := limit.Validate(); !errors.Is(err, security.ErrInvalidConfig) {
			t.Errorf("Validate(%+v) = %v, want ErrInvalidConfig", limit, err)
		}
	}
}

func TestMemoryRateLimitStoreConfigAndInvalidLimit(t *testing.T) {
	for _, maxKeys := range []int{0, -1} {
		if _, err := security.NewMemoryRateLimitStore(maxKeys); !errors.Is(err, security.ErrInvalidConfig) {
			t.Errorf("NewMemoryRateLimitStore(%d) error = %v, want ErrInvalidConfig", maxKeys, err)
		}
	}
	store := mustRateLimitStore(t, 1)
	ctx := context.Background()
	now := time.Date(2026, 2, 3, 4, 5, 6, 0, time.UTC)
	valid := security.RateLimit{Requests: 1, Window: time.Minute}
	if res, err := store.Allow(ctx, "a", valid, now); err != nil || !res.Allowed || res.Remaining != 0 {
		t.Fatalf("Allow(a) = %+v, %v", res, err)
	}
	// An invalid limit is rejected before touching the store or failing full.
	for _, invalid := range []security.RateLimit{
		{},
		{Requests: 1},
		{Window: time.Minute},
	} {
		res, err := store.Allow(ctx, "new", invalid, now)
		if !errors.Is(err, security.ErrInvalidConfig) {
			t.Errorf("Allow(invalid %+v) error = %v, want ErrInvalidConfig", invalid, err)
		}
		if res != (security.RateResult{}) {
			t.Errorf("Allow(invalid %+v) result = %+v, want zero", invalid, res)
		}
	}
	// The invalid calls did not consume "a" or add "new".
	res, err := store.Allow(ctx, "a", valid, now)
	if err != nil || res.Allowed || res.Remaining != 0 || res.RetryAfter != time.Minute {
		t.Fatalf("Allow(a) after invalid limits = %+v, %v", res, err)
	}
	if _, err := store.Allow(ctx, "new", valid, now); !errors.Is(err, security.ErrRateLimitStoreFull) {
		t.Fatalf("Allow(new) error = %v, want ErrRateLimitStoreFull", err)
	}
}

func TestMemoryRateLimitStoreFixedWindow(t *testing.T) {
	store := mustRateLimitStore(t, 4)
	ctx := context.Background()
	limit := security.RateLimit{Requests: 3, Window: time.Minute}
	now := time.Date(2026, 2, 3, 4, 5, 6, 0, time.UTC)

	for i, wantRemaining := range []int{2, 1, 0} {
		res, err := store.Allow(ctx, "client", limit, now.Add(time.Duration(i)*time.Second))
		if err != nil {
			t.Fatal(err)
		}
		if !res.Allowed || res.Remaining != wantRemaining || res.RetryAfter != 0 {
			t.Fatalf("request %d = %+v, want allowed with remaining %d", i+1, res, wantRemaining)
		}
	}
	res, err := store.Allow(ctx, "client", limit, now.Add(10*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if res.Allowed || res.Remaining != 0 || res.RetryAfter != 50*time.Second {
		t.Fatalf("denied request = %+v, want denied with 50s retry", res)
	}
	res, err = store.Allow(ctx, "client", limit, now.Add(40*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if res.Allowed || res.Remaining != 0 || res.RetryAfter != 20*time.Second {
		t.Fatalf("still denied request = %+v, want denied with 20s retry", res)
	}
	// At the exact window end a new window starts anchored at that request.
	res, err = store.Allow(ctx, "client", limit, now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if !res.Allowed || res.Remaining != 2 || res.RetryAfter != 0 {
		t.Fatalf("boundary request = %+v, want a fresh window", res)
	}
	res, err = store.Allow(ctx, "client", limit, now.Add(time.Minute+30*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if !res.Allowed || res.Remaining != 1 {
		t.Fatalf("second request in new window = %+v", res)
	}
	res, err = store.Allow(ctx, "client", limit, now.Add(time.Minute+45*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if !res.Allowed || res.Remaining != 0 {
		t.Fatalf("third request in new window = %+v", res)
	}
	res, err = store.Allow(ctx, "client", limit, now.Add(time.Minute+50*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if res.Allowed || res.Remaining != 0 || res.RetryAfter != 10*time.Second {
		t.Fatalf("denied in second window = %+v, want 10s retry", res)
	}
}

func TestMemoryRateLimitStoreSeparateKeysAndLimits(t *testing.T) {
	store := mustRateLimitStore(t, 4)
	ctx := context.Background()
	now := time.Date(2026, 2, 3, 4, 5, 6, 0, time.UTC)
	short := security.RateLimit{Requests: 2, Window: time.Second}
	long := security.RateLimit{Requests: 1, Window: time.Hour}

	if res, err := store.Allow(ctx, "first", short, now); err != nil || !res.Allowed || res.Remaining != 1 {
		t.Fatalf("first Allow = %+v, %v", res, err)
	}
	if res, err := store.Allow(ctx, "second", long, now); err != nil || !res.Allowed || res.Remaining != 0 {
		t.Fatalf("second Allow = %+v, %v", res, err)
	}
	if res, err := store.Allow(ctx, "second", long, now.Add(time.Second)); err != nil || res.Allowed || res.RetryAfter != time.Hour-time.Second {
		t.Fatalf("second denied Allow = %+v, %v", res, err)
	}
	if res, err := store.Allow(ctx, "first", short, now.Add(500*time.Millisecond)); err != nil || !res.Allowed || res.Remaining != 0 {
		t.Fatalf("first second Allow = %+v, %v", res, err)
	}
	// "first" reopens after its own window even though "second" is still closed.
	if res, err := store.Allow(ctx, "first", short, now.Add(time.Second)); err != nil || !res.Allowed || res.Remaining != 1 {
		t.Fatalf("first reopened Allow = %+v, %v", res, err)
	}
}

func TestMemoryRateLimitStoreFullBehaviour(t *testing.T) {
	store := mustRateLimitStore(t, 2)
	ctx := context.Background()
	now := time.Date(2026, 2, 3, 4, 5, 6, 0, time.UTC)
	limit := security.RateLimit{Requests: 2, Window: time.Minute}

	if res, err := store.Allow(ctx, "a", limit, now); err != nil || !res.Allowed || res.Remaining != 1 {
		t.Fatalf("a first = %+v, %v", res, err)
	}
	if res, err := store.Allow(ctx, "b", limit, now.Add(10*time.Second)); err != nil || !res.Allowed || res.Remaining != 1 {
		t.Fatalf("b first = %+v, %v", res, err)
	}
	res, err := store.Allow(ctx, "c", limit, now.Add(20*time.Second))
	if !errors.Is(err, security.ErrRateLimitStoreFull) {
		t.Fatalf("c error = %v, want ErrRateLimitStoreFull", err)
	}
	if res != (security.RateResult{}) {
		t.Fatalf("c result = %+v, want zero result on store error", res)
	}
	for i := range 20 {
		key := fmt.Sprintf("extra-%d", i)
		if _, err := store.Allow(ctx, key, limit, now.Add(20*time.Second)); !errors.Is(err, security.ErrRateLimitStoreFull) {
			t.Fatalf("%s error = %v, want ErrRateLimitStoreFull", key, err)
		}
	}

	// Existing keys keep being counted while the store is full.
	if res, err := store.Allow(ctx, "a", limit, now.Add(20*time.Second)); err != nil || !res.Allowed || res.Remaining != 0 {
		t.Fatalf("a second = %+v, %v", res, err)
	}
	if res, err := store.Allow(ctx, "a", limit, now.Add(21*time.Second)); err != nil || res.Allowed || res.Remaining != 0 || res.RetryAfter != 39*time.Second {
		t.Fatalf("a third = %+v, %v", res, err)
	}
	if res, err := store.Allow(ctx, "b", limit, now.Add(65*time.Second)); err != nil || !res.Allowed || res.Remaining != 0 {
		t.Fatalf("b second = %+v, %v", res, err)
	}

	// At exactly one minute "a" has ended and is pruned so "c" fits.
	if res, err := store.Allow(ctx, "c", limit, now.Add(time.Minute)); err != nil || !res.Allowed || res.Remaining != 1 {
		t.Fatalf("c after pruning = %+v, %v", res, err)
	}
	// "b" (ends at 70s) and "c" (ends at 2m) keep the store full.
	if _, err := store.Allow(ctx, "d", limit, now.Add(time.Minute+time.Second)); !errors.Is(err, security.ErrRateLimitStoreFull) {
		t.Fatalf("d while full error = %v, want ErrRateLimitStoreFull", err)
	}
	// At 70s "b" has ended, so pruning opens a slot for "d".
	if res, err := store.Allow(ctx, "d", limit, now.Add(70*time.Second)); err != nil || !res.Allowed || res.Remaining != 1 {
		t.Fatalf("d after b pruning = %+v, %v", res, err)
	}
	// "c" is still tracked and its next request consumes the last slot.
	if res, err := store.Allow(ctx, "c", limit, now.Add(71*time.Second)); err != nil || !res.Allowed || res.Remaining != 0 {
		t.Fatalf("c second = %+v, %v", res, err)
	}
	if res, err := store.Allow(ctx, "c", limit, now.Add(72*time.Second)); err != nil || res.Allowed || res.RetryAfter != 48*time.Second {
		t.Fatalf("c third = %+v, %v", res, err)
	}
}

func TestMemoryRateLimitStoreRespectsContext(t *testing.T) {
	store := mustRateLimitStore(t, 2)
	limit := security.RateLimit{Requests: 2, Window: time.Minute}
	now := time.Date(2026, 2, 3, 4, 5, 6, 0, time.UTC)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	res, err := store.Allow(ctx, "key", limit, now)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled Allow error = %v, want context.Canceled", err)
	}
	if res != (security.RateResult{}) {
		t.Fatalf("cancelled Allow result = %+v, want zero", res)
	}
	// The cancelled call did not create or consume the key.
	res, err = store.Allow(context.Background(), "key", limit, now)
	if err != nil || !res.Allowed || res.Remaining != 1 {
		t.Fatalf("Allow after cancellation = %+v, %v", res, err)
	}
	cancelledCtx, cancelAgain := context.WithCancel(context.Background())
	cancelAgain()
	if _, err := store.Allow(cancelledCtx, "key", limit, now); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled second Allow error = %v, want context.Canceled", err)
	}
	res, err = store.Allow(context.Background(), "key", limit, now)
	if err != nil || !res.Allowed || res.Remaining != 0 {
		t.Fatalf("second Allow after cancellation = %+v, %v", res, err)
	}
}

func TestMemoryRateLimitStoreFiftyParallelRequests(t *testing.T) {
	store := mustRateLimitStore(t, 4)
	ctx := context.Background()
	limit := security.RateLimit{Requests: 10, Window: time.Minute}
	now := time.Date(2026, 2, 3, 4, 5, 6, 0, time.UTC)

	var allowed, denied atomic.Int64
	var wg sync.WaitGroup
	start := make(chan struct{})
	for range 50 {
		wg.Go(func() {
			<-start
			res, err := store.Allow(ctx, "shared", limit, now)
			if err != nil {
				t.Errorf("concurrent Allow error = %v", err)
				return
			}
			if res.Allowed {
				allowed.Add(1)
				if res.Remaining < 0 || res.Remaining >= limit.Requests || res.RetryAfter != 0 {
					t.Errorf("allowed result = %+v", res)
				}
				return
			}
			denied.Add(1)
			if res.Remaining != 0 || res.RetryAfter != time.Minute {
				t.Errorf("denied result = %+v", res)
			}
		})
	}
	close(start)
	wg.Wait()
	if allowed.Load() != 10 || denied.Load() != 40 {
		t.Fatalf("allowed = %d, denied = %d, want 10 and 40", allowed.Load(), denied.Load())
	}
	res, err := store.Allow(ctx, "shared", limit, now.Add(time.Minute))
	if err != nil || !res.Allowed || res.Remaining != 9 {
		t.Fatalf("reopened Allow = %+v, %v", res, err)
	}
}
