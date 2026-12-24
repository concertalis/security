package security

import (
	"container/heap"
	"context"
	"fmt"
	"sync"
	"time"
)

// RateLimit is a fixed-window request limit: Requests requests are allowed
// from the first request in a window until Window has passed.
type RateLimit struct {
	Requests int
	Window   time.Duration
}

// Validate requires a positive request count and a positive window.
func (l RateLimit) Validate() error {
	if l.Requests <= 0 {
		return fmt.Errorf("%w: rate limit requests must be positive", ErrInvalidConfig)
	}
	if l.Window <= 0 {
		return fmt.Errorf("%w: rate limit window must be positive", ErrInvalidConfig)
	}
	return nil
}

// RateResult is the outcome of one rate-limit request. Remaining is the count
// left after the request; a denied result carries RetryAfter until its window
// ends.
type RateResult struct {
	Allowed    bool
	Remaining  int
	RetryAfter time.Duration
}

// RateLimitStore counts requests for a key in a fixed window. Applications
// may supply a shared store; MemoryRateLimitStore serves one process only.
type RateLimitStore interface {
	Allow(ctx context.Context, key string, limit RateLimit, now time.Time) (RateResult, error)
}

type rateLimitEntry struct {
	windowEnd  time.Time
	generation uint64
	used       int
}

type rateHeapItem struct {
	windowEnd  time.Time
	key        string
	generation uint64
}

type rateLimitHeap []rateHeapItem

func (h rateLimitHeap) Len() int { return len(h) }

func (h rateLimitHeap) Less(i, j int) bool {
	if h[i].windowEnd.Equal(h[j].windowEnd) {
		return h[i].key < h[j].key
	}
	return h[i].windowEnd.Before(h[j].windowEnd)
}

func (h rateLimitHeap) Swap(i, j int) { h[i], h[j] = h[j], h[i] }

func (h *rateLimitHeap) Push(value any) {
	item, ok := value.(rateHeapItem)
	if !ok {
		panic("security: rateLimitHeap received a non-item value")
	}
	*h = append(*h, item)
}

func (h *rateLimitHeap) Pop() any {
	old := *h
	last := len(old) - 1
	item := old[last]
	old[last] = rateHeapItem{}
	*h = old[:last]
	return item
}

// MemoryRateLimitStore is a bounded in-process RateLimitStore. It serves one
// process only, starts no background goroutine and keeps window ends ordered
// so removing ended windows does not scan every key.
type MemoryRateLimitStore struct {
	entries        map[string]rateLimitEntry
	heap           rateLimitHeap
	mu             sync.Mutex
	nextGeneration uint64
	maxKeys        int
}

// NewMemoryRateLimitStore builds a store that refuses more than maxKeys keys.
func NewMemoryRateLimitStore(maxKeys int) (*MemoryRateLimitStore, error) {
	if maxKeys <= 0 {
		return nil, fmt.Errorf("%w: maxKeys must be positive", ErrInvalidConfig)
	}
	return &MemoryRateLimitStore{
		entries: make(map[string]rateLimitEntry),
		maxKeys: maxKeys,
	}, nil
}

// Allow counts one request. A new request at or after windowEnd starts a new
// window anchored at now. Entries whose windows have ended are removed from
// the end-ordered index; if the store is still full, a new key gets
// ErrRateLimitStoreFull and the store does not grow.
func (s *MemoryRateLimitStore) Allow(ctx context.Context, key string, limit RateLimit, now time.Time) (RateResult, error) {
	if err := limit.Validate(); err != nil {
		return RateResult{}, err
	}
	if err := ctx.Err(); err != nil {
		return RateResult{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	entry, exists := s.entries[key]
	if exists && now.Before(entry.windowEnd) {
		if entry.used >= limit.Requests {
			return RateResult{RetryAfter: entry.windowEnd.Sub(now)}, nil
		}
		entry.used++
		s.entries[key] = entry
		return RateResult{Allowed: true, Remaining: limit.Requests - entry.used}, nil
	}

	if exists {
		delete(s.entries, key)
	}
	for len(s.heap) > 0 && !now.Before(s.heap[0].windowEnd) {
		item := heap.Pop(&s.heap).(rateHeapItem)
		current, found := s.entries[item.key]
		if found && current.generation == item.generation && !now.Before(current.windowEnd) {
			delete(s.entries, item.key)
		}
	}
	if len(s.entries) >= s.maxKeys {
		return RateResult{}, ErrRateLimitStoreFull
	}

	s.nextGeneration++
	entry = rateLimitEntry{windowEnd: now.Add(limit.Window), used: 1, generation: s.nextGeneration}
	s.entries[key] = entry
	heap.Push(&s.heap, rateHeapItem{key: key, windowEnd: entry.windowEnd, generation: entry.generation})
	return RateResult{Allowed: true, Remaining: limit.Requests - 1}, nil
}

var _ RateLimitStore = (*MemoryRateLimitStore)(nil)
