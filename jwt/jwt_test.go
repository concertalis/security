package jwt_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	jwtlib "github.com/golang-jwt/jwt/v5"

	"github.com/concertalis/security"
	securityjwt "github.com/concertalis/security/jwt"
)

const (
	testIssuer   = "https://issuer.example"
	testAudience = "api"
	testKid      = "key-1"
)

var testSecret = []byte("test-shared-secret-with-enough-length-for-hs256-hs384-hs512-signing")

type keyMaterial struct {
	rsaKey   *rsa.PrivateKey
	ec256    *ecdsa.PrivateKey
	ec384    *ecdsa.PrivateKey
	ec521    *ecdsa.PrivateKey
	edPublic ed25519.PublicKey
	edKey    ed25519.PrivateKey
}

var (
	materialsOnce sync.Once
	materials     keyMaterial
	materialsErr  error
)

func testKeys(t *testing.T) keyMaterial {
	t.Helper()
	materialsOnce.Do(func() {
		materials.rsaKey, materialsErr = rsa.GenerateKey(rand.Reader, 2048)
		if materialsErr != nil {
			return
		}
		materials.ec256, materialsErr = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if materialsErr != nil {
			return
		}
		materials.ec384, materialsErr = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if materialsErr != nil {
			return
		}
		materials.ec521, materialsErr = ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
		if materialsErr != nil {
			return
		}
		materials.edPublic, materials.edKey, materialsErr = ed25519.GenerateKey(rand.Reader)
	})
	if materialsErr != nil {
		t.Fatal(materialsErr)
	}
	return materials
}

func fixedNow() time.Time {
	return time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
}

func baseClaims(now time.Time) jwtlib.MapClaims {
	return jwtlib.MapClaims{
		"sub":         "user-1",
		"iss":         testIssuer,
		"aud":         testAudience,
		"exp":         jwtlib.NewNumericDate(now.Add(time.Hour)),
		"permissions": []string{"users.read", "users.write"},
	}
}

func hsKeyset(t *testing.T) *securityjwt.FixedKeySet {
	t.Helper()
	set, err := securityjwt.NewFixedKeySet(map[string]securityjwt.Key{
		testKid: {Algorithm: securityjwt.HS256, Material: testSecret},
	})
	if err != nil {
		t.Fatal(err)
	}
	return set
}

func newHSVerifier(t *testing.T, mutate func(*securityjwt.Config)) *securityjwt.Verifier {
	t.Helper()
	now := fixedNow()
	cfg := securityjwt.Config{
		Issuer:     testIssuer,
		Audience:   testAudience,
		Algorithms: []securityjwt.Algorithm{securityjwt.HS256},
		Keys:       hsKeyset(t),
		Now:        func() time.Time { return now },
	}
	if mutate != nil {
		mutate(&cfg)
	}
	v, err := securityjwt.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func sign(t *testing.T, method jwtlib.SigningMethod, key any, claims jwtlib.MapClaims, kid string) string {
	t.Helper()
	token := jwtlib.NewWithClaims(method, claims)
	if kid != "" {
		token.Header["kid"] = kid
	}
	signed, err := token.SignedString(key)
	if err != nil {
		t.Fatalf("SignedString: %v", err)
	}
	return signed
}

func TestVerifyValidTokenAndClaims(t *testing.T) {
	v := newHSVerifier(t, nil)
	now := fixedNow()
	token := sign(t, jwtlib.SigningMethodHS256, testSecret, baseClaims(now), testKid)
	principal, err := v.Verify(context.Background(), token)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if principal.ID() != "user-1" || principal.Method() != "jwt" {
		t.Fatalf("principal = id %q method %q", principal.ID(), principal.Method())
	}
	if !principal.HasPermission("users.read") || !principal.HasPermission("users.write") || len(principal.Permissions()) != 2 {
		t.Fatalf("permissions = %v", principal.Permissions())
	}

	// Absent permissions claim is allowed and yields no permissions.
	claims := baseClaims(now)
	delete(claims, "permissions")
	principal, err = v.Verify(context.Background(), sign(t, jwtlib.SigningMethodHS256, testSecret, claims, testKid))
	if err != nil || len(principal.Permissions()) != 0 {
		t.Fatalf("absent permissions = %v, %v", principal.Permissions(), err)
	}

	// A custom claim name replaces the default.
	custom := newHSVerifier(t, func(cfg *securityjwt.Config) { cfg.PermissionsClaim = "roles" })
	claims = baseClaims(now)
	claims["roles"] = []string{"admin"}
	principal, err = custom.Verify(context.Background(), sign(t, jwtlib.SigningMethodHS256, testSecret, claims, testKid))
	if err != nil {
		t.Fatalf("custom claim Verify: %v", err)
	}
	if len(principal.Permissions()) != 1 || !principal.HasPermission("admin") || principal.HasPermission("users.read") {
		t.Fatalf("custom permissions = %v", principal.Permissions())
	}
}

func TestVerifyRefusals(t *testing.T) {
	v := newHSVerifier(t, nil)
	now := fixedNow()
	otherSecret := []byte("another-shared-secret-with-enough-length")
	valid := sign(t, jwtlib.SigningMethodHS256, testSecret, baseClaims(now), testKid)

	cases := []struct {
		name  string
		token string
	}{
		{
			"wrong issuer",
			sign(t, jwtlib.SigningMethodHS256, testSecret, withClaim(baseClaims(now), "iss", "https://other.example"), testKid),
		},
		{
			"wrong audience",
			sign(t, jwtlib.SigningMethodHS256, testSecret, withClaim(baseClaims(now), "aud", "other-api"), testKid),
		},
		{
			"expired",
			sign(t, jwtlib.SigningMethodHS256, testSecret, withClaim(baseClaims(now), "exp", jwtlib.NewNumericDate(now.Add(-time.Minute))), testKid),
		},
		{
			"no expiry",
			sign(t, jwtlib.SigningMethodHS256, testSecret, withoutClaim(baseClaims(now), "exp"), testKid),
		},
		{
			"not yet valid",
			sign(t, jwtlib.SigningMethodHS256, testSecret, withClaim(baseClaims(now), "nbf", jwtlib.NewNumericDate(now.Add(time.Minute))), testKid),
		},
		{
			"none algorithm",
			sign(t, jwtlib.SigningMethodNone, jwtlib.UnsafeAllowNoneSignatureType, baseClaims(now), testKid),
		},
		{
			"disallowed algorithm",
			sign(t, jwtlib.SigningMethodHS512, testSecret, baseClaims(now), testKid),
		},
		{
			"unknown key id",
			sign(t, jwtlib.SigningMethodHS256, testSecret, baseClaims(now), "missing-key"),
		},
		{
			"missing key id",
			sign(t, jwtlib.SigningMethodHS256, testSecret, baseClaims(now), ""),
		},
		{
			"wrong secret",
			sign(t, jwtlib.SigningMethodHS256, otherSecret, baseClaims(now), testKid),
		},
		{
			"changed signature",
			valid[:len(valid)-1] + flipByte(valid[len(valid)-1]),
		},
		{
			"malformed token",
			"not-a-jwt",
		},
		{
			"missing subject",
			sign(t, jwtlib.SigningMethodHS256, testSecret, withoutClaim(baseClaims(now), "sub"), testKid),
		},
		{
			"empty subject",
			sign(t, jwtlib.SigningMethodHS256, testSecret, withClaim(baseClaims(now), "sub", ""), testKid),
		},
		{
			"numeric subject",
			sign(t, jwtlib.SigningMethodHS256, testSecret, withClaim(baseClaims(now), "sub", 12), testKid),
		},
		{
			"permissions string",
			sign(t, jwtlib.SigningMethodHS256, testSecret, withClaim(baseClaims(now), "permissions", "users.read"), testKid),
		},
		{
			"permissions mixed array",
			sign(t, jwtlib.SigningMethodHS256, testSecret, withClaim(baseClaims(now), "permissions", []any{"users.read", 3}), testKid),
		},
		{
			"permissions null",
			sign(t, jwtlib.SigningMethodHS256, testSecret, withClaim(baseClaims(now), "permissions", nil), testKid),
		},
		{
			"crit array",
			signWithCrit(t, now, []string{"exp"}),
		},
		{
			"crit empty array",
			signWithCrit(t, now, []string{}),
		},
		{
			"crit string",
			signWithCrit(t, now, "exp"),
		},
		{
			"crit null",
			signWithCrit(t, now, nil),
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			principal, err := v.Verify(context.Background(), tc.token)
			if !errors.Is(err, securityjwt.ErrInvalidToken) {
				t.Fatalf("Verify error = %v, want ErrInvalidToken", err)
			}
			if !principal.IsAnonymous() {
				t.Fatalf("failed Verify returned principal %+v", principal)
			}
		})
	}

	if _, err := v.Verify(context.Background(), sign(t, jwtlib.SigningMethodHS256, testSecret, baseClaims(now), "missing-key")); !errors.Is(err, securityjwt.ErrUnknownKeyID) {
		t.Fatalf("unknown key id error = %v, want ErrUnknownKeyID too", err)
	}
	if _, err := v.Verify(context.Background(), sign(t, jwtlib.SigningMethodHS512, testSecret, baseClaims(now), testKid)); !errors.Is(err, securityjwt.ErrUnsupportedAlgorithm) {
		t.Fatalf("disallowed algorithm error = %v, want ErrUnsupportedAlgorithm too", err)
	}
}

func TestRSAPublicKeyCannotBeHMACSecret(t *testing.T) {
	keys := testKeys(t)
	if _, err := securityjwt.NewFixedKeySet(map[string]securityjwt.Key{
		testKid: {Algorithm: securityjwt.HS256, Material: &keys.rsaKey.PublicKey},
	}); !errors.Is(err, securityjwt.ErrInvalidKey) {
		t.Fatalf("NewFixedKeySet(HMAC with RSA key) error = %v, want ErrInvalidKey", err)
	}
	custom := keySetFunc(func(context.Context, string) (securityjwt.Key, error) {
		return securityjwt.Key{Algorithm: securityjwt.HS256, Material: &keys.rsaKey.PublicKey}, nil
	})
	now := fixedNow()
	v, err := securityjwt.New(securityjwt.Config{
		Issuer:     testIssuer,
		Audience:   testAudience,
		Algorithms: []securityjwt.Algorithm{securityjwt.HS256},
		Keys:       custom,
		Now:        func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	token := sign(t, jwtlib.SigningMethodHS256, testSecret, baseClaims(now), testKid)
	if _, err := v.Verify(context.Background(), token); !errors.Is(err, securityjwt.ErrInvalidKey) {
		t.Fatalf("Verify with RSA material as HMAC key error = %v, want ErrInvalidKey", err)
	}
}

func TestConfigValidation(t *testing.T) {
	now := fixedNow()
	base := func() securityjwt.Config {
		return securityjwt.Config{
			Issuer:     testIssuer,
			Audience:   testAudience,
			Algorithms: []securityjwt.Algorithm{securityjwt.HS256},
			Keys:       hsKeyset(t),
			Now:        func() time.Time { return now },
		}
	}
	//nolint:govet // fieldalignment: test table.
	cases := []struct {
		name   string
		mutate func(*securityjwt.Config)
		want   error
	}{
		{"empty issuer", func(c *securityjwt.Config) { c.Issuer = "" }, securityjwt.ErrInvalidConfig},
		{"blank issuer", func(c *securityjwt.Config) { c.Issuer = "  " }, securityjwt.ErrInvalidConfig},
		{"empty audience", func(c *securityjwt.Config) { c.Audience = "" }, securityjwt.ErrInvalidConfig},
		{"nil keys", func(c *securityjwt.Config) { c.Keys = nil }, securityjwt.ErrInvalidConfig},
		{"no algorithms", func(c *securityjwt.Config) { c.Algorithms = nil }, securityjwt.ErrInvalidConfig},
		{"unknown algorithm", func(c *securityjwt.Config) { c.Algorithms = []securityjwt.Algorithm{"BOGUS"} }, securityjwt.ErrUnsupportedAlgorithm},
		{"none algorithm", func(c *securityjwt.Config) { c.Algorithms = []securityjwt.Algorithm{"none"} }, securityjwt.ErrUnsupportedAlgorithm},
		{"duplicate algorithm", func(c *securityjwt.Config) {
			c.Algorithms = []securityjwt.Algorithm{securityjwt.HS256, securityjwt.HS256}
		}, securityjwt.ErrInvalidConfig},
		{"mixed key types", func(c *securityjwt.Config) {
			c.Algorithms = []securityjwt.Algorithm{securityjwt.HS256, securityjwt.RS256}
		}, securityjwt.ErrMixedKeyTypes},
		{"negative skew", func(c *securityjwt.Config) { c.ClockSkew = -time.Second }, securityjwt.ErrInvalidConfig},
		{"too much skew", func(c *securityjwt.Config) { c.ClockSkew = securityjwt.MaxClockSkew + time.Second }, securityjwt.ErrInvalidConfig},
		{"negative max length", func(c *securityjwt.Config) { c.MaxTokenLength = -1 }, securityjwt.ErrInvalidConfig},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := base()
			tc.mutate(&cfg)
			if _, err := securityjwt.New(cfg); !errors.Is(err, tc.want) {
				t.Fatalf("New error = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestTokenLengthAndClockSkew(t *testing.T) {
	now := fixedNow()
	v := newHSVerifier(t, nil)
	if _, err := v.Verify(context.Background(), strings.Repeat("a", securityjwt.DefaultMaxTokenLength+1)); !errors.Is(err, securityjwt.ErrTokenTooLong) {
		t.Fatalf("default too long error = %v", err)
	}
	short := newHSVerifier(t, func(c *securityjwt.Config) { c.MaxTokenLength = 32 })
	token := sign(t, jwtlib.SigningMethodHS256, testSecret, baseClaims(now), testKid)
	if _, err := short.Verify(context.Background(), token); !errors.Is(err, securityjwt.ErrTokenTooLong) {
		t.Fatalf("custom too long error = %v", err)
	}

	skewed := newHSVerifier(t, func(c *securityjwt.Config) { c.ClockSkew = time.Minute })
	expiredRecently := sign(t, jwtlib.SigningMethodHS256, testSecret, withClaim(baseClaims(now), "exp", jwtlib.NewNumericDate(now.Add(-30*time.Second))), testKid)
	if _, err := skewed.Verify(context.Background(), expiredRecently); err != nil {
		t.Fatalf("recently expired within skew rejected: %v", err)
	}
	expiredLongAgo := sign(t, jwtlib.SigningMethodHS256, testSecret, withClaim(baseClaims(now), "exp", jwtlib.NewNumericDate(now.Add(-2*time.Minute))), testKid)
	if _, err := skewed.Verify(context.Background(), expiredLongAgo); !errors.Is(err, securityjwt.ErrInvalidToken) {
		t.Fatalf("expired beyond skew error = %v", err)
	}
	nbfSoon := sign(t, jwtlib.SigningMethodHS256, testSecret, withClaim(baseClaims(now), "nbf", jwtlib.NewNumericDate(now.Add(30*time.Second))), testKid)
	if _, err := skewed.Verify(context.Background(), nbfSoon); err != nil {
		t.Fatalf("nbf within skew rejected: %v", err)
	}
	nbfLater := sign(t, jwtlib.SigningMethodHS256, testSecret, withClaim(baseClaims(now), "nbf", jwtlib.NewNumericDate(now.Add(2*time.Minute))), testKid)
	if _, err := skewed.Verify(context.Background(), nbfLater); !errors.Is(err, securityjwt.ErrInvalidToken) {
		t.Fatalf("nbf beyond skew error = %v", err)
	}
}

func TestAuthenticateHeaderHandling(t *testing.T) {
	now := fixedNow()
	v := newHSVerifier(t, nil)
	valid := sign(t, jwtlib.SigningMethodHS256, testSecret, baseClaims(now), testKid)
	ctx := context.Background()

	noCreds := []*http.Request{
		httptest.NewRequest(http.MethodGet, "/", nil),
		withHeader(httptest.NewRequest(http.MethodGet, "/", nil), "Authorization", "Basic abc"),
		withHeader(httptest.NewRequest(http.MethodGet, "/", nil), "Authorization", "Digest xyz"),
	}
	for i, req := range noCreds {
		result, err := v.Authenticate(ctx, req)
		if err != nil || result.Outcome != security.AuthNoCredentials {
			t.Fatalf("request %d = %+v, %v, want NoCredentials", i, result, err)
		}
	}

	good := []*http.Request{
		withHeader(httptest.NewRequest(http.MethodGet, "/", nil), "Authorization", "Bearer "+valid),
		withHeader(httptest.NewRequest(http.MethodGet, "/", nil), "Authorization", "bearer "+valid),
	}
	for i, req := range good {
		result, err := v.Authenticate(ctx, req)
		if err != nil || result.Outcome != security.AuthAuthenticated || result.Mechanism != security.MechanismBearer ||
			result.Principal.ID() != "user-1" {
			t.Fatalf("good request %d = %+v, %v", i, result, err)
		}
	}

	bad := []*http.Request{
		withHeader(httptest.NewRequest(http.MethodGet, "/", nil), "Authorization", "Bearer"),
		withHeader(httptest.NewRequest(http.MethodGet, "/", nil), "Authorization", "Bearer "),
		withHeader(httptest.NewRequest(http.MethodGet, "/", nil), "Authorization", "Bearer  "+valid),
		withHeader(httptest.NewRequest(http.MethodGet, "/", nil), "Authorization", "Bearer not-a-jwt"),
		withHeader(httptest.NewRequest(http.MethodGet, "/", nil), "Authorization", "Bearer "+valid+" extra"),
	}
	two := httptest.NewRequest(http.MethodGet, "/", nil)
	two.Header.Add("Authorization", "Bearer "+valid)
	two.Header.Add("Authorization", "Bearer "+valid)
	bad = append(bad, two)
	for i, req := range bad {
		result, err := v.Authenticate(ctx, req)
		if err != nil || result.Outcome != security.AuthBadCredentials || !result.Principal.IsAnonymous() {
			t.Fatalf("bad request %d = %+v, %v, want BadCredentials", i, result, err)
		}
	}
	if v.Challenge() != "Bearer" {
		t.Fatalf("Challenge() = %q", v.Challenge())
	}
	var _ security.Authenticator = v
	var _ security.Challenger = v
}

func TestKeySetErrorsAndBackendFailure(t *testing.T) {
	keys := testKeys(t)
	//nolint:govet // fieldalignment: test table.
	type keyCase struct {
		name string
		id   string
		key  securityjwt.Key
		want error
	}
	validRS := &keys.rsaKey.PublicKey
	cases := []keyCase{
		{name: "empty id", id: "", key: securityjwt.Key{Algorithm: securityjwt.HS256, Material: testSecret}, want: securityjwt.ErrInvalidKey},
		{name: "empty secret", id: "k", key: securityjwt.Key{Algorithm: securityjwt.HS256, Material: []byte{}}, want: securityjwt.ErrInvalidKey},
		{name: "hs wrong type", id: "k", key: securityjwt.Key{Algorithm: securityjwt.HS256, Material: validRS}, want: securityjwt.ErrInvalidKey},
		{name: "rs wrong type", id: "k", key: securityjwt.Key{Algorithm: securityjwt.RS256, Material: testSecret}, want: securityjwt.ErrInvalidKey},
		{name: "rs nil", id: "k", key: securityjwt.Key{Algorithm: securityjwt.RS256, Material: (*rsa.PublicKey)(nil)}, want: securityjwt.ErrInvalidKey},
		{name: "es wrong curve", id: "k", key: securityjwt.Key{Algorithm: securityjwt.ES256, Material: &keys.ec384.PublicKey}, want: securityjwt.ErrInvalidKey},
		{name: "es512 wrong curve", id: "k", key: securityjwt.Key{Algorithm: securityjwt.ES512, Material: &keys.ec256.PublicKey}, want: securityjwt.ErrInvalidKey},
		{name: "es wrong type", id: "k", key: securityjwt.Key{Algorithm: securityjwt.ES256, Material: validRS}, want: securityjwt.ErrInvalidKey},
		{name: "eddsa wrong type", id: "k", key: securityjwt.Key{Algorithm: securityjwt.EdDSA, Material: testSecret}, want: securityjwt.ErrInvalidKey},
		{name: "eddsa short", id: "k", key: securityjwt.Key{Algorithm: securityjwt.EdDSA, Material: ed25519.PublicKey{1, 2, 3}}, want: securityjwt.ErrInvalidKey},
		{name: "unknown algorithm", id: "k", key: securityjwt.Key{Algorithm: "BOGUS", Material: testSecret}, want: securityjwt.ErrUnsupportedAlgorithm},
		{name: "none algorithm", id: "k", key: securityjwt.Key{Algorithm: "none", Material: testSecret}, want: securityjwt.ErrUnsupportedAlgorithm},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := securityjwt.NewFixedKeySet(map[string]securityjwt.Key{tc.id: tc.key}); !errors.Is(err, tc.want) {
				t.Fatalf("NewFixedKeySet error = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestVerifierRequiresMatchingKeyAlgorithm(t *testing.T) {
	material := make([]byte, 64)
	now := fixedNow()
	token := sign(t, jwtlib.SigningMethodHS256, material, baseClaims(now), testKid)
	v := newHSVerifier(t, func(cfg *securityjwt.Config) {
		cfg.Algorithms = []securityjwt.Algorithm{securityjwt.HS256, securityjwt.HS512}
		cfg.Keys = keySetFunc(func(context.Context, string) (securityjwt.Key, error) {
			return securityjwt.Key{Algorithm: securityjwt.HS512, Material: material}, nil
		})
	})
	if _, err := v.Verify(t.Context(), token); !errors.Is(err, securityjwt.ErrUnsupportedAlgorithm) || !errors.Is(err, securityjwt.ErrInvalidToken) {
		t.Fatalf("mismatched algorithm = %v, want unsupported algorithm and invalid token", err)
	}
}

func TestAuthenticateReportsInvalidConfiguredKey(t *testing.T) {
	token := sign(t, jwtlib.SigningMethodHS256, testSecret, baseClaims(fixedNow()), testKid)
	for _, material := range []any{[]byte{}, "wrong key type"} {
		v := newHSVerifier(t, func(cfg *securityjwt.Config) {
			cfg.Keys = keySetFunc(func(context.Context, string) (securityjwt.Key, error) {
				return securityjwt.Key{Algorithm: securityjwt.HS256, Material: material}, nil
			})
		})
		req := withHeader(httptest.NewRequest(http.MethodGet, "/", nil), "Authorization", "Bearer "+token)
		result, err := v.Authenticate(t.Context(), req)
		if !errors.Is(err, securityjwt.ErrInvalidKey) || errors.Is(err, securityjwt.ErrInvalidToken) || result.Outcome == security.AuthAuthenticated {
			t.Fatalf("invalid server key (%T): outcome = %v, error = %v", material, result.Outcome, err)
		}
	}
}

func TestKeyLookupAndBackendFailure(t *testing.T) {
	set, err := securityjwt.NewFixedKeySet(map[string]securityjwt.Key{
		testKid: {Algorithm: securityjwt.HS256, Material: testSecret},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, keyErr := set.Key(context.Background(), "missing"); !errors.Is(keyErr, securityjwt.ErrUnknownKeyID) {
		t.Fatalf("Key missing error = %v", keyErr)
	}
	key, err := set.Key(context.Background(), testKid)
	if err != nil || key.Algorithm != securityjwt.HS256 {
		t.Fatalf("Key found = %+v, %v", key, err)
	}

	backendErr := errors.New("key backend down")
	failing := keySetFunc(func(context.Context, string) (securityjwt.Key, error) {
		return securityjwt.Key{}, backendErr
	})
	now := fixedNow()
	v, err := securityjwt.New(securityjwt.Config{
		Issuer:     testIssuer,
		Audience:   testAudience,
		Algorithms: []securityjwt.Algorithm{securityjwt.HS256},
		Keys:       failing,
		Now:        func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	token := sign(t, jwtlib.SigningMethodHS256, testSecret, baseClaims(now), testKid)
	if _, verifyErr := v.Verify(context.Background(), token); verifyErr == nil || !errors.Is(verifyErr, backendErr) {
		t.Fatalf("Verify backend error = %v, want backend failure", verifyErr)
	}
	result, err := v.Authenticate(context.Background(), withHeader(httptest.NewRequest(http.MethodGet, "/", nil), "Authorization", "Bearer "+token))
	if err == nil || !errors.Is(err, backendErr) {
		t.Fatalf("Authenticate backend failure error = %v, want backend failure; result = %+v", err, result)
	}
	if result.Outcome == security.AuthAuthenticated {
		t.Fatalf("Authenticate backend failure authenticated: %+v", result)
	}

	unknown := sign(t, jwtlib.SigningMethodHS256, testSecret, baseClaims(now), "missing-key")
	result, err = newHSVerifier(t, nil).Authenticate(context.Background(), withHeader(httptest.NewRequest(http.MethodGet, "/", nil), "Authorization", "Bearer "+unknown))
	if err != nil || result.Outcome != security.AuthBadCredentials {
		t.Fatalf("Authenticate unknown key ID = %+v, %v, want BadCredentials with nil error", result, err)
	}
}

func TestAuthenticateContextCancellationIsAnError(t *testing.T) {
	now := fixedNow()
	token := sign(t, jwtlib.SigningMethodHS256, testSecret, baseClaims(now), testKid)
	v := newHSVerifier(t, nil)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	result, err := v.Authenticate(ctx, withHeader(httptest.NewRequest(http.MethodGet, "/", nil), "Authorization", "Bearer "+token))
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Authenticate cancelled context error = %v, want context.Canceled; result = %+v", err, result)
	}
	if result.Outcome == security.AuthAuthenticated {
		t.Fatalf("Authenticate cancelled context authenticated: %+v", result)
	}

	lookupCancel := keySetFunc(func(context.Context, string) (securityjwt.Key, error) {
		return securityjwt.Key{}, context.Canceled
	})
	cancelledLookup, err := securityjwt.New(securityjwt.Config{
		Issuer:     testIssuer,
		Audience:   testAudience,
		Algorithms: []securityjwt.Algorithm{securityjwt.HS256},
		Keys:       lookupCancel,
		Now:        func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	result, err = cancelledLookup.Authenticate(context.Background(), withHeader(httptest.NewRequest(http.MethodGet, "/", nil), "Authorization", "Bearer "+token))
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Authenticate cancelled lookup error = %v, want context.Canceled; result = %+v", err, result)
	}
}

func TestHMACAndRSAKeyStrengthMinimums(t *testing.T) {
	keys := testKeys(t)
	cases := []struct { //nolint:govet // fieldalignment: test table.
		name string
		key  securityjwt.Key
	}{
		{"HS256 31 bytes", securityjwt.Key{Algorithm: securityjwt.HS256, Material: make([]byte, 31)}},
		{"HS384 47 bytes", securityjwt.Key{Algorithm: securityjwt.HS384, Material: make([]byte, 47)}},
		{"HS512 63 bytes", securityjwt.Key{Algorithm: securityjwt.HS512, Material: make([]byte, 63)}},
		{"RSA 1024 bits", securityjwt.Key{Algorithm: securityjwt.RS256, Material: &rsa.PublicKey{N: new(big.Int).Lsh(big.NewInt(1), 1023), E: 65537}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := securityjwt.NewFixedKeySet(map[string]securityjwt.Key{testKid: tc.key}); !errors.Is(err, securityjwt.ErrInvalidKey) {
				t.Fatalf("NewFixedKeySet error = %v, want ErrInvalidKey", err)
			}
			custom := keySetFunc(func(context.Context, string) (securityjwt.Key, error) {
				return tc.key, nil
			})
			allowed := tc.key.Algorithm
			now := fixedNow()
			v, err := securityjwt.New(securityjwt.Config{
				Issuer:     testIssuer,
				Audience:   testAudience,
				Algorithms: []securityjwt.Algorithm{allowed},
				Keys:       custom,
				Now:        func() time.Time { return now },
			})
			if err != nil {
				t.Fatalf("New with custom key set: %v", err)
			}
			var token string
			switch allowed {
			case securityjwt.HS256, securityjwt.HS384, securityjwt.HS512:
				method := jwtlib.SigningMethodHS256
				switch allowed {
				case securityjwt.HS384:
					method = jwtlib.SigningMethodHS384
				case securityjwt.HS512:
					method = jwtlib.SigningMethodHS512
				case securityjwt.HS256:
				}
				token = sign(t, method, testSecret, baseClaims(now), testKid)
			default:
				token = sign(t, jwtlib.SigningMethodRS256, keys.rsaKey, baseClaims(now), testKid)
			}
			if _, err := v.Verify(context.Background(), token); err == nil || !errors.Is(err, securityjwt.ErrInvalidKey) {
				t.Fatalf("custom key Verify error = %v, want invalid key", err)
			}
		})
	}

	for _, key := range []securityjwt.Key{
		{Algorithm: securityjwt.HS256, Material: make([]byte, 32)},
		{Algorithm: securityjwt.HS384, Material: make([]byte, 48)},
		{Algorithm: securityjwt.HS512, Material: make([]byte, 64)},
	} {
		if _, err := securityjwt.NewFixedKeySet(map[string]securityjwt.Key{testKid: key}); err != nil {
			t.Errorf("NewFixedKeySet(%s at exact hash length) = %v, want nil", key.Algorithm, err)
		}
	}
}

func signWithCrit(t *testing.T, now time.Time, crit any) string {
	t.Helper()
	token := jwtlib.NewWithClaims(jwtlib.SigningMethodHS256, baseClaims(now))
	token.Header["kid"] = testKid
	token.Header["crit"] = crit
	signed, err := token.SignedString(testSecret)
	if err != nil {
		t.Fatalf("SignedString with crit: %v", err)
	}
	return signed
}

func TestSupportedAlgorithms(t *testing.T) {
	keys := testKeys(t)
	now := fixedNow()
	verifierFor := func(alg securityjwt.Algorithm, material any) *securityjwt.Verifier {
		set, err := securityjwt.NewFixedKeySet(map[string]securityjwt.Key{
			testKid: {Algorithm: alg, Material: material},
		})
		if err != nil {
			t.Fatalf("NewFixedKeySet(%s): %v", alg, err)
		}
		v, err := securityjwt.New(securityjwt.Config{
			Issuer:     testIssuer,
			Audience:   testAudience,
			Algorithms: []securityjwt.Algorithm{alg},
			Keys:       set,
			Now:        func() time.Time { return now },
		})
		if err != nil {
			t.Fatalf("New(%s): %v", alg, err)
		}
		return v
	}
	//nolint:govet // fieldalignment: test table.
	cases := []struct {
		alg     securityjwt.Algorithm
		method  jwtlib.SigningMethod
		signKey any
		pubKey  any
	}{
		{securityjwt.HS256, jwtlib.SigningMethodHS256, testSecret, testSecret},
		{securityjwt.HS384, jwtlib.SigningMethodHS384, testSecret, testSecret},
		{securityjwt.HS512, jwtlib.SigningMethodHS512, testSecret, testSecret},
		{securityjwt.RS256, jwtlib.SigningMethodRS256, keys.rsaKey, &keys.rsaKey.PublicKey},
		{securityjwt.RS384, jwtlib.SigningMethodRS384, keys.rsaKey, &keys.rsaKey.PublicKey},
		{securityjwt.RS512, jwtlib.SigningMethodRS512, keys.rsaKey, &keys.rsaKey.PublicKey},
		{securityjwt.PS256, jwtlib.SigningMethodPS256, keys.rsaKey, &keys.rsaKey.PublicKey},
		{securityjwt.PS384, jwtlib.SigningMethodPS384, keys.rsaKey, &keys.rsaKey.PublicKey},
		{securityjwt.PS512, jwtlib.SigningMethodPS512, keys.rsaKey, &keys.rsaKey.PublicKey},
		{securityjwt.ES256, jwtlib.SigningMethodES256, keys.ec256, &keys.ec256.PublicKey},
		{securityjwt.ES384, jwtlib.SigningMethodES384, keys.ec384, &keys.ec384.PublicKey},
		{securityjwt.ES512, jwtlib.SigningMethodES512, keys.ec521, &keys.ec521.PublicKey},
		{securityjwt.EdDSA, jwtlib.SigningMethodEdDSA, keys.edKey, keys.edPublic},
	}
	for _, tc := range cases {
		t.Run(string(tc.alg), func(t *testing.T) {
			token := sign(t, tc.method, tc.signKey, baseClaims(now), testKid)
			v := verifierFor(tc.alg, tc.pubKey)
			if _, err := v.Verify(context.Background(), token); err != nil {
				t.Fatalf("Verify %s: %v", tc.alg, err)
			}
			// A key belonging to another algorithm is refused even when its type matches.
			other := verifierFor(tc.alg, tc.pubKey)
			if tc.alg == securityjwt.ES256 {
				if _, err := other.Verify(context.Background(), sign(t, jwtlib.SigningMethodES384, keys.ec384, baseClaims(now), testKid)); !errors.Is(err, securityjwt.ErrInvalidToken) {
					t.Fatalf("ES384 token accepted by ES256 verifier: %v", err)
				}
			}
		})
	}
}

func withClaim(claims jwtlib.MapClaims, name string, value any) jwtlib.MapClaims {
	claims[name] = value
	return claims
}

func withoutClaim(claims jwtlib.MapClaims, name string) jwtlib.MapClaims {
	delete(claims, name)
	return claims
}

func flipByte(b byte) string {
	if b == 'A' {
		return "B"
	}
	return "A"
}

func withHeader(req *http.Request, name, value string) *http.Request {
	req.Header.Set(name, value)
	return req
}

type keySetFunc func(context.Context, string) (securityjwt.Key, error)

func (f keySetFunc) Key(ctx context.Context, keyID string) (securityjwt.Key, error) {
	return f(ctx, keyID)
}
