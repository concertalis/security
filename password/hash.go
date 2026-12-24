package password

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"io"
	"strconv"
	"strings"

	"golang.org/x/crypto/argon2"
)

const dummyPassword = "dummy-password-for-unknown-users"

type deriveFunc func(password, salt []byte, time, memory uint32, threads uint8, keyLen uint32) []byte

// Hasher hashes, verifies and signs in passwords with bounded concurrency.
//
//nolint:govet // fieldalignment: internal layout is not part of the contract.
type Hasher struct {
	derive            deriveFunc
	params            Params
	dummyHash         string
	sem               chan struct{}
	maxPasswordLength int
}

// New validates options, fills defaults and prepares the dummy hash.
func New(opts Options) (*Hasher, error) {
	params := opts.Params
	if params == (Params{}) {
		params = DefaultParams()
	}
	if err := params.Validate(); err != nil {
		return nil, err
	}
	maxConcurrent := opts.MaxConcurrent
	if maxConcurrent == 0 {
		maxConcurrent = DefaultMaxConcurrent
	}
	if maxConcurrent < 0 {
		return nil, fmt.Errorf("%w: max concurrency must be positive", ErrInvalidConfig)
	}
	maxPasswordLength := opts.MaxPasswordLength
	if maxPasswordLength == 0 {
		maxPasswordLength = DefaultMaxPasswordLength
	}
	if maxPasswordLength < 0 || maxPasswordLength > DefaultMaxPasswordLength {
		return nil, fmt.Errorf("%w: max password length must be between 1 and %d bytes", ErrInvalidConfig, DefaultMaxPasswordLength)
	}
	hasher := &Hasher{
		derive:            argon2.IDKey,
		params:            params,
		sem:               make(chan struct{}, maxConcurrent),
		maxPasswordLength: maxPasswordLength,
	}
	dummy, err := hasher.hashUnlocked(dummyPassword)
	if err != nil {
		return nil, err
	}
	hasher.dummyHash = dummy
	return hasher, nil
}

// Hash returns the PHC text form for password.
func (h *Hasher) Hash(ctx context.Context, password string) (string, error) {
	if len(password) > h.maxPasswordLength {
		return "", ErrPasswordTooLong
	}
	release, err := h.acquire(ctx)
	if err != nil {
		return "", err
	}
	defer release()
	return h.hashUnlocked(password)
}

func (h *Hasher) hashUnlocked(password string) (string, error) {
	salt := make([]byte, h.params.SaltLength)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return "", fmt.Errorf("password: random source failed: %w", err)
	}
	key := h.derive([]byte(password), salt, h.params.Time, h.params.Memory, h.params.Threads, h.params.KeyLength)
	encoded := "$argon2id$v=19$m=" + strconv.FormatUint(uint64(h.params.Memory), 10) +
		",t=" + strconv.FormatUint(uint64(h.params.Time), 10) +
		",p=" + strconv.FormatUint(uint64(h.params.Threads), 10) + "$" +
		base64.RawStdEncoding.EncodeToString(salt) + "$" +
		base64.RawStdEncoding.EncodeToString(key)
	return encoded, nil
}

// Verify checks password against a stored PHC hash.
func (h *Hasher) Verify(ctx context.Context, password, encoded string) (VerifyResult, error) {
	parsed, err := parseHash(encoded)
	if err != nil {
		return VerifyResult{}, err
	}
	if len(password) > h.maxPasswordLength {
		return VerifyResult{}, ErrPasswordTooLong
	}
	release, err := h.acquire(ctx)
	if err != nil {
		return VerifyResult{}, err
	}
	defer release()
	derived := h.derive([]byte(password), parsed.salt, parsed.params.Time, parsed.params.Memory, parsed.params.Threads, parsed.params.KeyLength)
	return VerifyResult{
		Match:       subtle.ConstantTimeCompare(derived, parsed.key) == 1,
		NeedsRehash: parsed.params != h.params,
	}, nil
}

// SignIn looks up username, verifies password and runs the dummy hash for an
// unknown user so unknown and wrong password look the same.
func (h *Hasher) SignIn(ctx context.Context, lookup Lookup, username, password string) (SignInResult, error) {
	if len(password) > h.maxPasswordLength {
		return SignInResult{}, ErrPasswordTooLong
	}
	if lookup == nil {
		return SignInResult{}, fmt.Errorf("%w: lookup is required", ErrInvalidConfig)
	}
	user, found, err := lookup.Lookup(ctx, username)
	if err != nil {
		return SignInResult{}, err
	}
	if !found {
		if _, verifyErr := h.Verify(ctx, password, h.dummyHash); verifyErr != nil {
			return SignInResult{}, verifyErr
		}
		return SignInResult{}, ErrInvalidCredentials
	}
	result, err := h.Verify(ctx, password, user.Hash)
	if err != nil {
		return SignInResult{}, err
	}
	if !result.Match {
		return SignInResult{}, ErrInvalidCredentials
	}
	return SignInResult{User: user, NeedsRehash: result.NeedsRehash}, nil
}

func (h *Hasher) acquire(ctx context.Context) (func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	select {
	case h.sem <- struct{}{}:
		if err := ctx.Err(); err != nil {
			<-h.sem
			return nil, err
		}
		return func() { <-h.sem }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

//nolint:govet // fieldalignment: internal layout is not part of the contract.
type parsedHash struct {
	params Params
	salt   []byte
	key    []byte
}

func parseHash(encoded string) (parsedHash, error) {
	if encoded == "" || len(encoded) > MaxEncodedLength {
		return parsedHash{}, ErrMalformedHash
	}
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" || parts[2] != "v=19" {
		return parsedHash{}, ErrMalformedHash
	}
	paramParts := strings.Split(parts[3], ",")
	if len(paramParts) != 3 {
		return parsedHash{}, ErrMalformedHash
	}
	memory, ok := parseParam(paramParts[0], "m=")
	if !ok {
		return parsedHash{}, ErrMalformedHash
	}
	timeCost, ok := parseParam(paramParts[1], "t=")
	if !ok {
		return parsedHash{}, ErrMalformedHash
	}
	threads, ok := parseParam(paramParts[2], "p=")
	if !ok {
		return parsedHash{}, ErrMalformedHash
	}
	if memory == 0 || memory > MaxMemoryKiB ||
		timeCost == 0 || timeCost > MaxTime ||
		threads == 0 || threads > MaxThreads ||
		memory < 8*threads {
		return parsedHash{}, ErrMalformedHash
	}
	salt, ok := decodeSegment(parts[4])
	if !ok || len(salt) < MinSaltLength || len(salt) > MaxSaltLength {
		return parsedHash{}, ErrMalformedHash
	}
	key, ok := decodeSegment(parts[5])
	if !ok || len(key) < MinKeyLength || len(key) > MaxKeyLength {
		return parsedHash{}, ErrMalformedHash
	}
	params := Params{
		Memory:     uint32(memory),
		Time:       uint32(timeCost),
		Threads:    uint8(threads),
		SaltLength: uint32(len(salt)), // #nosec G115 -- bounded by MaxSaltLength above.
		KeyLength:  uint32(len(key)),  // #nosec G115 -- bounded by MaxKeyLength above.
	}
	if err := params.Validate(); err != nil {
		return parsedHash{}, ErrMalformedHash
	}
	return parsedHash{params: params, salt: salt, key: key}, nil
}

func parseParam(part, prefix string) (uint64, bool) {
	number, ok := strings.CutPrefix(part, prefix)
	if !ok || number == "" {
		return 0, false
	}
	for i := range len(number) {
		if number[i] < '0' || number[i] > '9' {
			return 0, false
		}
	}
	value, err := strconv.ParseUint(number, 10, 64)
	if err != nil {
		return 0, false
	}
	return value, true
}

func decodeSegment(segment string) ([]byte, bool) {
	if segment == "" || strings.Contains(segment, "=") {
		return nil, false
	}
	decoded, err := base64.RawStdEncoding.Strict().DecodeString(segment)
	if err != nil {
		return nil, false
	}
	if base64.RawStdEncoding.EncodeToString(decoded) != segment {
		return nil, false
	}
	return decoded, true
}
