package password_test

import (
	"context"
	"errors"
	"fmt"

	"github.com/concertalis/security/password"
)

type exampleLookup map[string]password.User

func (m exampleLookup) Lookup(_ context.Context, username string) (password.User, bool, error) {
	user, found := m[username]
	return user, found, nil
}

func ExampleNew() {
	hasher, err := password.New(password.Options{})
	if err != nil {
		panic(err)
	}
	ctx := context.Background()
	hash, err := hasher.Hash(ctx, "correct horse battery staple")
	if err != nil {
		panic(err)
	}
	result, err := hasher.Verify(ctx, "correct horse battery staple", hash)
	if err != nil {
		panic(err)
	}
	wrong, err := hasher.Verify(ctx, "wrong password", hash)
	if err != nil {
		panic(err)
	}
	fmt.Println(hash[:10], result.Match, result.NeedsRehash, wrong.Match)
	// Output:
	// $argon2id$ true false false
}

func ExampleHasher_Verify() {
	oldHasher, err := password.New(password.Options{Params: password.Params{
		Memory:     password.DefaultMemoryKiB,
		Time:       1,
		Threads:    1,
		SaltLength: password.DefaultSaltLength,
		KeyLength:  password.DefaultKeyLength,
	}})
	if err != nil {
		panic(err)
	}
	ctx := context.Background()
	hash, err := oldHasher.Hash(ctx, "correct horse battery staple")
	if err != nil {
		panic(err)
	}
	current, err := password.New(password.Options{})
	if err != nil {
		panic(err)
	}
	result, err := current.Verify(ctx, "correct horse battery staple", hash)
	if err != nil {
		panic(err)
	}
	fmt.Println(result.Match, result.NeedsRehash)
	// Output:
	// true true
}

func ExampleHasher_SignIn() {
	hasher, err := password.New(password.Options{})
	if err != nil {
		panic(err)
	}
	ctx := context.Background()
	hash, err := hasher.Hash(ctx, "correct horse battery staple")
	if err != nil {
		panic(err)
	}
	users := exampleLookup{"alice": {ID: "user-1", Hash: hash}}
	signed, err := hasher.SignIn(ctx, users, "alice", "correct horse battery staple")
	if err != nil {
		panic(err)
	}
	fmt.Println(signed.User.ID, signed.NeedsRehash)
	_, err = hasher.SignIn(ctx, users, "alice", "wrong password")
	fmt.Println(errors.Is(err, password.ErrInvalidCredentials))
	_, err = hasher.SignIn(ctx, users, "nobody", "correct horse battery staple")
	fmt.Println(errors.Is(err, password.ErrInvalidCredentials))
	// Output:
	// user-1 false
	// true
	// true
}
