package password_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/concertalis/security/password"
)

var fast = password.Params{Memory: 64, Time: 1, Threads: 1, SaltLength: 8, KeyLength: 16}

func TestDefaultsAndValidate(t *testing.T) {
	p := password.DefaultParams()
	if p.Memory != password.DefaultMemoryKiB || p.Time != password.DefaultTime ||
		p.Threads != password.DefaultThreads || p.SaltLength != password.DefaultSaltLength ||
		p.KeyLength != password.DefaultKeyLength {
		t.Fatalf("DefaultParams = %+v", p)
	}
	if err := p.Validate(); err != nil {
		t.Fatalf("default params invalid: %v", err)
	}
	bad := []password.Params{
		{Memory: 0, Time: 1, Threads: 1, SaltLength: 8, KeyLength: 16},
		{Memory: password.MaxMemoryKiB + 1, Time: 1, Threads: 1, SaltLength: 8, KeyLength: 16},
		{Memory: 64, Time: 0, Threads: 1, SaltLength: 8, KeyLength: 16},
		{Memory: 64, Time: password.MaxTime + 1, Threads: 1, SaltLength: 8, KeyLength: 16},
		{Memory: 64, Time: 1, Threads: 0, SaltLength: 8, KeyLength: 16},
		{Memory: 64, Time: 1, Threads: password.MaxThreads + 1, SaltLength: 8, KeyLength: 16},
		{Memory: 8, Time: 1, Threads: 2, SaltLength: 8, KeyLength: 16},
		{Memory: 64, Time: 1, Threads: 1, SaltLength: password.MinSaltLength - 1, KeyLength: 16},
		{Memory: 64, Time: 1, Threads: 1, SaltLength: password.MaxSaltLength + 1, KeyLength: 16},
		{Memory: 64, Time: 1, Threads: 1, SaltLength: 16, KeyLength: password.MinKeyLength - 1},
		{Memory: 64, Time: 1, Threads: 1, SaltLength: 16, KeyLength: password.MaxKeyLength + 1},
	}
	for _, params := range bad {
		if err := params.Validate(); !errors.Is(err, password.ErrInvalidConfig) {
			t.Errorf("Validate(%+v) error = %v, want ErrInvalidConfig", params, err)
		}
	}
}

func TestNewOptions(t *testing.T) {
	if _, err := password.New(password.Options{}); err != nil {
		t.Fatalf("default New error: %v", err)
	}
	for _, opts := range []password.Options{
		{Params: fast, MaxConcurrent: -1},
		{Params: fast, MaxPasswordLength: -1},
		{Params: fast, MaxPasswordLength: password.DefaultMaxPasswordLength + 1},
		{Params: password.Params{Memory: 1, Time: 1, Threads: 1, SaltLength: 8, KeyLength: 16}},
	} {
		if _, err := password.New(opts); !errors.Is(err, password.ErrInvalidConfig) {
			t.Errorf("New(%+v) error = %v, want ErrInvalidConfig", opts, err)
		}
	}
}

func TestHashVerifyAndRehash(t *testing.T) {
	ctx := context.Background()
	h, err := password.New(password.Options{Params: fast})
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := h.Hash(ctx, "correct horse battery staple")
	if err != nil {
		t.Fatalf("Hash: %v", err)
	}
	if !strings.HasPrefix(encoded, "$argon2id$v=19$m=64,t=1,p=1$") {
		t.Fatalf("encoded hash = %q", encoded)
	}
	segments := strings.Split(encoded, "$")
	if len(segments) != 6 || strings.Contains(segments[4], "=") || strings.Contains(segments[5], "=") {
		t.Fatalf("encoded hash salt or key has padding: %q", encoded)
	}
	result, err := h.Verify(ctx, "correct horse battery staple", encoded)
	if err != nil || !result.Match || result.NeedsRehash {
		t.Fatalf("Verify correct = %+v, %v", result, err)
	}
	result, err = h.Verify(ctx, "wrong password", encoded)
	if err != nil || result.Match || result.NeedsRehash {
		t.Fatalf("Verify wrong = %+v, %v", result, err)
	}
	other, err := password.New(password.Options{Params: password.Params{Memory: 128, Time: 1, Threads: 1, SaltLength: 8, KeyLength: 16}})
	if err != nil {
		t.Fatal(err)
	}
	result, err = other.Verify(ctx, "correct horse battery staple", encoded)
	if err != nil || !result.Match || !result.NeedsRehash {
		t.Fatalf("Verify old params = %+v, %v, want Match and NeedsRehash", result, err)
	}
	otherLength, err := password.New(password.Options{Params: password.Params{Memory: 64, Time: 1, Threads: 1, SaltLength: 16, KeyLength: 16}})
	if err != nil {
		t.Fatal(err)
	}
	if result, verifyErr := otherLength.Verify(ctx, "correct horse battery staple", encoded); verifyErr != nil || !result.NeedsRehash {
		t.Fatalf("Verify different salt length = %+v, %v", result, verifyErr)
	}
	otherKeyLen, err := password.New(password.Options{Params: password.Params{Memory: 64, Time: 1, Threads: 1, SaltLength: 8, KeyLength: 32}})
	if err != nil {
		t.Fatal(err)
	}
	if result, err := otherKeyLen.Verify(ctx, "correct horse battery staple", encoded); err != nil || !result.NeedsRehash {
		t.Fatalf("Verify different key length = %+v, %v", result, err)
	}
}

func TestHashRejectsLongPasswordsWithoutLeaking(t *testing.T) {
	ctx := context.Background()
	h, err := password.New(password.Options{Params: fast, MaxPasswordLength: 8})
	if err != nil {
		t.Fatal(err)
	}
	secret := "123456789secret-tail"
	if _, hashErr := h.Hash(ctx, secret); !errors.Is(hashErr, password.ErrPasswordTooLong) {
		t.Fatalf("Hash long error = %v", hashErr)
	} else if strings.Contains(hashErr.Error(), secret) {
		t.Fatalf("error leaks password: %v", hashErr)
	}
	encoded, err := h.Hash(ctx, "short")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.Verify(ctx, secret, encoded); !errors.Is(err, password.ErrPasswordTooLong) {
		t.Fatalf("Verify long error = %v", err)
	}
	if _, err := h.SignIn(ctx, lookupFunc(func(context.Context, string) (password.User, bool, error) {
		return password.User{ID: "u", Hash: encoded}, true, nil
	}), "user", secret); !errors.Is(err, password.ErrPasswordTooLong) {
		t.Fatalf("SignIn long error = %v", err)
	}
	// Exactly the limit is allowed; one byte more is refused, so nothing is truncated.
	if _, err := h.Hash(ctx, "12345678"); err != nil {
		t.Fatalf("exact limit rejected: %v", err)
	}
}

func TestMalformedHashesAreRejected(t *testing.T) {
	ctx := context.Background()
	h, err := password.New(password.Options{Params: fast})
	if err != nil {
		t.Fatal(err)
	}
	valid := mustEncoded(t, h, "password")
	parts := strings.Split(valid, "$")
	// parts: "", argon2id, v=19, params, salt, hash
	mutate := func(index int, value string) string {
		copyParts := append([]string(nil), parts...)
		copyParts[index] = value
		return strings.Join(copyParts, "$")
	}
	secretMarker := "SECRETMARKER"
	cases := map[string]string{
		"empty":             "",
		"too long":          strings.Repeat("a", password.MaxEncodedLength+1),
		"wrong prefix":      strings.Replace(valid, "argon2id", "argon2i", 1),
		"missing prefix":    strings.TrimPrefix(valid, "$"),
		"wrong version":     mutate(2, "v=18"),
		"no version":        mutate(2, ""),
		"wrong order":       mutate(3, "t=1,m=64,p=1"),
		"missing param":     mutate(3, "m=64,t=1"),
		"extra param":       mutate(3, "m=64,t=1,p=1,x=1"),
		"negative":          mutate(3, "m=-64,t=1,p=1"),
		"plus sign":         mutate(3, "m=+64,t=1,p=1"),
		"space":             mutate(3, "m= 64,t=1,p=1"),
		"non numeric":       mutate(3, "m=abc,t=1,p=1"),
		"zero memory":       mutate(3, "m=0,t=1,p=1"),
		"zero time":         mutate(3, "m=64,t=0,p=1"),
		"zero threads":      mutate(3, "m=64,t=1,p=0"),
		"memory below min":  mutate(3, "m=8,t=1,p=2"),
		"huge memory":       mutate(3, "m=4294967295,t=1,p=1"),
		"overflow memory":   mutate(3, "m=999999999999999999999999,t=1,p=1"),
		"over max memory":   mutate(3, "m=262145,t=1,p=1"),
		"over max time":     mutate(3, "m=64,t=17,p=1"),
		"over max threads":  mutate(3, "m=64,t=1,p=17"),
		"empty salt":        mutate(4, ""),
		"padded salt":       mutate(4, parts[4]+"=="),
		"invalid salt":      mutate(4, "!!!!!!!"),
		"short salt":        mutate(4, "AAAA"),
		"long salt":         mutate(4, strings.Repeat("A", 100)),
		"empty key":         mutate(5, ""),
		"padded key":        mutate(5, parts[5]+"="),
		"invalid key":       mutate(5, "!!!!!!!"),
		"short key":         mutate(5, "AAAA"),
		"long key":          mutate(5, strings.Repeat("A", 100)),
		"extra field":       valid + "$extra",
		"marker in encoded": mutate(5, parts[5]) + secretMarker,
	}
	for name, encoded := range cases {
		t.Run(name, func(t *testing.T) {
			result, err := h.Verify(ctx, "password", encoded)
			if !errors.Is(err, password.ErrMalformedHash) {
				t.Fatalf("Verify error = %v, want ErrMalformedHash", err)
			}
			if result.Match {
				t.Fatal("malformed hash matched")
			}
			if strings.Contains(err.Error(), secretMarker) || (len(encoded) > 20 && strings.Contains(err.Error(), encoded)) {
				t.Fatalf("error leaks encoded hash: %v", err)
			}
		})
	}
}

func TestSignInBehaviour(t *testing.T) {
	ctx := context.Background()
	h, err := password.New(password.Options{Params: fast})
	if err != nil {
		t.Fatal(err)
	}
	oldParams, err := password.New(password.Options{Params: password.Params{Memory: 128, Time: 1, Threads: 1, SaltLength: 8, KeyLength: 16}})
	if err != nil {
		t.Fatal(err)
	}
	oldHash := mustEncoded(t, oldParams, "right")
	lookup := lookupFunc(func(_ context.Context, username string) (password.User, bool, error) {
		switch username {
		case "alice":
			return password.User{ID: "user-1", Hash: oldHash}, true, nil
		case "broken":
			return password.User{ID: "user-2", Hash: "$argon2id$v=19$m=0,t=1,p=1$AAAA$AAAA"}, true, nil
		case "error":
			return password.User{}, false, errors.New("lookup down")
		default:
			return password.User{}, false, nil
		}
	})
	result, err := h.SignIn(ctx, lookup, "alice", "right")
	if err != nil {
		t.Fatalf("SignIn success: %v", err)
	}
	if result.User.ID != "user-1" || !result.NeedsRehash {
		t.Fatalf("SignIn result = %+v", result)
	}
	if _, err := h.SignIn(ctx, lookup, "alice", "wrong"); !errors.Is(err, password.ErrInvalidCredentials) {
		t.Fatalf("wrong password error = %v", err)
	}
	if _, err := h.SignIn(ctx, lookup, "ghost", "right"); !errors.Is(err, password.ErrInvalidCredentials) {
		t.Fatalf("unknown user error = %v", err)
	}
	if _, err := h.SignIn(ctx, lookup, "broken", "right"); !errors.Is(err, password.ErrMalformedHash) {
		t.Fatalf("broken stored hash error = %v", err)
	}
	if _, err := h.SignIn(ctx, lookup, "error", "right"); err == nil || errors.Is(err, password.ErrInvalidCredentials) {
		t.Fatalf("lookup error = %v, want server error", err)
	}
	if _, err := h.SignIn(ctx, nil, "alice", "right"); err == nil {
		t.Fatal("nil lookup returned nil error")
	}
	if _, err := h.SignIn(ctx, lookup, "missing", strings.Repeat("x", password.DefaultMaxPasswordLength+1)); !errors.Is(err, password.ErrPasswordTooLong) {
		t.Fatalf("unknown too-long password error = %v", err)
	}
}

func TestDefaultHasherProducesValidPHC(t *testing.T) {
	ctx := context.Background()
	h, err := password.New(password.Options{})
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := h.Hash(ctx, "password")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(encoded, "$argon2id$v=19$m=19456,t=2,p=1$") {
		t.Fatalf("default encoded = %q", encoded)
	}
	result, err := h.Verify(ctx, "password", encoded)
	if err != nil || !result.Match || result.NeedsRehash {
		t.Fatalf("default Verify = %+v, %v", result, err)
	}
}

func mustEncoded(t *testing.T, h *password.Hasher, secret string) string {
	t.Helper()
	encoded, err := h.Hash(context.Background(), secret)
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

type lookupFunc func(context.Context, string) (password.User, bool, error)

func (f lookupFunc) Lookup(ctx context.Context, username string) (password.User, bool, error) {
	return f(ctx, username)
}
