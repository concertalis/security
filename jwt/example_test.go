package jwt_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"time"

	jwtlib "github.com/golang-jwt/jwt/v5"

	securityjwt "github.com/concertalis/security/jwt"
)

var exampleJWTKey = []byte("example-shared-signing-key-for-security-jwt")

func newJWTExampleVerifier() (*securityjwt.Verifier, string) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	keys, err := securityjwt.NewFixedKeySet(map[string]securityjwt.Key{
		"key-1": {Algorithm: securityjwt.HS256, Material: exampleJWTKey},
	})
	if err != nil {
		panic(err)
	}
	verifier, err := securityjwt.New(securityjwt.Config{
		Issuer:     "https://issuer.example",
		Audience:   "api",
		Algorithms: []securityjwt.Algorithm{securityjwt.HS256},
		Keys:       keys,
		Now:        func() time.Time { return now },
	})
	if err != nil {
		panic(err)
	}
	unsigned := jwtlib.NewWithClaims(jwtlib.SigningMethodHS256, jwtlib.MapClaims{
		"sub":         "alice",
		"iss":         "https://issuer.example",
		"aud":         "api",
		"exp":         jwtlib.NewNumericDate(now.Add(time.Hour)),
		"permissions": []string{"records.read"},
	})
	unsigned.Header["kid"] = "key-1"
	token, err := unsigned.SignedString(exampleJWTKey)
	if err != nil {
		panic(err)
	}
	return verifier, token
}

func ExampleNew() {
	verifier, token := newJWTExampleVerifier()
	principal, err := verifier.Verify(context.Background(), token)
	if err != nil {
		panic(err)
	}
	fmt.Println(principal.ID(), principal.Method(), principal.Permissions())
	// Output:
	// alice jwt [records.read]
}

func ExampleNewFixedKeySet() {
	keys, err := securityjwt.NewFixedKeySet(map[string]securityjwt.Key{
		"key-1": {Algorithm: securityjwt.HS256, Material: exampleJWTKey},
	})
	if err != nil {
		panic(err)
	}
	key, err := keys.Key(context.Background(), "key-1")
	if err != nil {
		panic(err)
	}
	fmt.Println(key.Algorithm)
	_, err = keys.Key(context.Background(), "missing")
	fmt.Println(errors.Is(err, securityjwt.ErrUnknownKeyID))
	// Output:
	// HS256
	// true
}

func ExampleVerifier_Verify() {
	verifier, token := newJWTExampleVerifier()
	principal, err := verifier.Verify(context.Background(), token)
	if err != nil {
		panic(err)
	}
	fmt.Println(principal.HasPermission("records.read"), principal.HasPermission("records.write"))
	// Output:
	// true false
}

func ExampleVerifier_Authenticate() {
	verifier, token := newJWTExampleVerifier()
	request := httptest.NewRequest(http.MethodGet, "/records", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	result, err := verifier.Authenticate(context.Background(), request)
	if err != nil {
		panic(err)
	}
	fmt.Println(result.Outcome, result.Principal.ID(), result.Mechanism)
	// Output:
	// authenticated alice bearer
}
