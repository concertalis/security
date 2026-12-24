package password

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/argon2"
)

var fastParams = Params{Memory: 64, Time: 1, Threads: 1, SaltLength: 8, KeyLength: 16}

func FuzzParseHash(f *testing.F) {
	for _, seed := range []string{
		"$argon2id$v=19$m=64,t=1,p=1$AAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAA",
		"$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHRzYWx0c2E$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNo",
		"$argon2id$v=19$m=-1,t=1,p=1$AAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAA",
		"$argon2id$v=19$m=999999999999999999999,t=1,p=1$AAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAA",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, encoded string) {
		parsed, err := parseHash(encoded)
		if err != nil {
			if !errors.Is(err, ErrMalformedHash) {
				t.Fatalf("parse error %v is not ErrMalformedHash", err)
			}
			return
		}
		if len(encoded) > MaxEncodedLength {
			t.Fatalf("accepted encoded length %d", len(encoded))
		}
		if parsed.params.Memory == 0 || parsed.params.Memory > MaxMemoryKiB ||
			parsed.params.Time == 0 || parsed.params.Time > MaxTime ||
			parsed.params.Threads == 0 || parsed.params.Threads > MaxThreads ||
			parsed.params.Memory < 8*uint32(parsed.params.Threads) ||
			len(parsed.salt) < MinSaltLength || len(parsed.salt) > MaxSaltLength ||
			len(parsed.key) < MinKeyLength || len(parsed.key) > MaxKeyLength {
			t.Fatalf("accepted out-of-bound hash: %+v salt=%d key=%d", parsed.params, len(parsed.salt), len(parsed.key))
		}
	})
}

func TestSignInRunsOneHashCheckForUnknownAndWrongPassword(t *testing.T) {
	h, err := New(Options{Params: fastParams, MaxConcurrent: 2})
	if err != nil {
		t.Fatal(err)
	}
	stored, err := h.Hash(context.Background(), "correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int64
	h.derive = func(password, salt []byte, time, memory uint32, threads uint8, keyLen uint32) []byte {
		calls.Add(1)
		return argon2.IDKey(password, salt, time, memory, threads, keyLen)
	}
	lookup := mapLookup{
		"alice": {ID: "user-1", Hash: stored},
	}
	ctx := context.Background()

	calls.Store(0)
	_, err = h.SignIn(ctx, lookup, "nobody", "wrong password")
	if !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("unknown user error = %v", err)
	}
	unknownCalls := calls.Load()
	if unknownCalls != 1 {
		t.Fatalf("unknown user hash calls = %d, want 1", unknownCalls)
	}

	calls.Store(0)
	_, err = h.SignIn(ctx, lookup, "alice", "wrong password")
	if !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("wrong password error = %v", err)
	}
	wrongCalls := calls.Load()
	if wrongCalls != 1 {
		t.Fatalf("wrong password hash calls = %d, want 1", wrongCalls)
	}
	if unknownCalls != wrongCalls {
		t.Fatalf("unknown calls %d != wrong calls %d", unknownCalls, wrongCalls)
	}
}

func TestWaitingForSemaphoreRespectsContext(t *testing.T) {
	h, err := New(Options{Params: fastParams, MaxConcurrent: 1})
	if err != nil {
		t.Fatal(err)
	}
	started := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	h.derive = func(password, salt []byte, time, memory uint32, threads uint8, keyLen uint32) []byte {
		once.Do(func() { close(started) })
		<-release
		return argon2.IDKey(password, salt, time, memory, threads, keyLen)
	}
	done := make(chan error, 1)
	go func() {
		_, hashErr := h.Hash(context.Background(), "first")
		done <- hashErr
	}()
	<-started
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err = h.Hash(ctx, "second")
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("waiting Hash error = %v, want DeadlineExceeded", err)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatal("cancelled wait took too long")
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatalf("first Hash error = %v", err)
	}

	cancelled, cancelNow := context.WithCancel(context.Background())
	cancelNow()
	if _, err := h.Hash(cancelled, "third"); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled Hash error = %v, want context.Canceled", err)
	}
	if _, err := h.Verify(cancelled, "third", mustHash(t, h, "third")); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled Verify error = %v, want context.Canceled", err)
	}
}

func TestSignInUnknownUserUsesDummyHashWithConfiguredParams(t *testing.T) {
	var paramsSeen []uint32
	h, err := New(Options{Params: fastParams})
	if err != nil {
		t.Fatal(err)
	}
	h.derive = func(password, salt []byte, time, memory uint32, threads uint8, keyLen uint32) []byte {
		paramsSeen = append(paramsSeen, memory, time, uint32(threads), keyLen, uint32(len(salt)))
		return argon2.IDKey(password, salt, time, memory, threads, keyLen)
	}
	_, err = h.SignIn(context.Background(), mapLookup{}, "ghost", "secret")
	if !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("error = %v", err)
	}
	if len(paramsSeen) != 5 {
		t.Fatalf("derive saw %v", paramsSeen)
	}
	if paramsSeen[0] != fastParams.Memory || paramsSeen[1] != fastParams.Time ||
		paramsSeen[2] != uint32(fastParams.Threads) || paramsSeen[3] != fastParams.KeyLength ||
		paramsSeen[4] != fastParams.SaltLength {
		t.Fatalf("dummy hash used %v, want %+v", paramsSeen, fastParams)
	}
}

func mustHash(t *testing.T, h *Hasher, password string) string {
	t.Helper()
	encoded, err := h.Hash(context.Background(), password)
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}
