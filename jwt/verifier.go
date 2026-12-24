package jwt

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	jwtlib "github.com/golang-jwt/jwt/v5"

	"github.com/concertalis/security"
)

// Verifier validates bearer JWTs against a configured issuer, audience,
// algorithms and key set.
//
//nolint:govet // fieldalignment: internal layout is not part of the contract.
type Verifier struct {
	keys             KeySet
	allowed          map[Algorithm]struct{}
	permissionsClaim string
	parser           *jwtlib.Parser
	maxTokenLength   int
}

// New validates cfg and builds a Verifier.
func New(cfg Config) (*Verifier, error) {
	if strings.TrimSpace(cfg.Issuer) == "" {
		return nil, fmt.Errorf("%w: issuer is required", ErrInvalidConfig)
	}
	if strings.TrimSpace(cfg.Audience) == "" {
		return nil, fmt.Errorf("%w: audience is required", ErrInvalidConfig)
	}
	if cfg.Keys == nil {
		return nil, fmt.Errorf("%w: keys are required", ErrInvalidConfig)
	}
	if len(cfg.Algorithms) == 0 {
		return nil, fmt.Errorf("%w: at least one algorithm is required", ErrInvalidConfig)
	}
	allowed := make(map[Algorithm]struct{}, len(cfg.Algorithms))
	hasHMAC := false
	hasPublicKey := false
	for _, algorithm := range cfg.Algorithms {
		group, ok := classifyAlgorithm(algorithm)
		if !ok {
			return nil, fmt.Errorf("%w: %q", ErrUnsupportedAlgorithm, algorithm)
		}
		if _, duplicate := allowed[algorithm]; duplicate {
			return nil, fmt.Errorf("%w: duplicate algorithm %q", ErrInvalidConfig, algorithm)
		}
		allowed[algorithm] = struct{}{}
		switch group {
		case groupHMAC:
			hasHMAC = true
		case groupPublicKey:
			hasPublicKey = true
		}
	}
	if hasHMAC && hasPublicKey {
		return nil, ErrMixedKeyTypes
	}
	if cfg.ClockSkew < 0 || cfg.ClockSkew > MaxClockSkew {
		return nil, fmt.Errorf("%w: clock skew must be between 0 and %s", ErrInvalidConfig, MaxClockSkew)
	}
	maxTokenLength := cfg.MaxTokenLength
	if maxTokenLength == 0 {
		maxTokenLength = DefaultMaxTokenLength
	}
	if maxTokenLength < 0 {
		return nil, fmt.Errorf("%w: max token length must be positive", ErrInvalidConfig)
	}
	permissionsClaim := cfg.PermissionsClaim
	if strings.TrimSpace(permissionsClaim) == "" {
		permissionsClaim = "permissions"
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	parser := jwtlib.NewParser(
		jwtlib.WithIssuer(cfg.Issuer),
		jwtlib.WithAudience(cfg.Audience),
		jwtlib.WithExpirationRequired(),
		jwtlib.WithLeeway(cfg.ClockSkew),
		jwtlib.WithTimeFunc(now),
	)
	return &Verifier{
		keys:             cfg.Keys,
		allowed:          allowed,
		permissionsClaim: permissionsClaim,
		parser:           parser,
		maxTokenLength:   maxTokenLength,
	}, nil
}

// Verify validates the token and returns its principal, or a sentinel error
// that never contains the token.
func (v *Verifier) Verify(ctx context.Context, token string) (security.Principal, error) {
	if err := ctx.Err(); err != nil {
		return security.Anonymous(), err
	}
	if len(token) > v.maxTokenLength {
		return security.Anonymous(), ErrTokenTooLong
	}
	claims := jwtlib.MapClaims{}
	var keyErr error
	parsed, err := v.parser.ParseWithClaims(token, claims, func(token *jwtlib.Token) (any, error) {
		if err := ctx.Err(); err != nil {
			keyErr = err
			return nil, keyErr
		}
		if _, present := token.Header["crit"]; present {
			keyErr = fmt.Errorf("%w: token has a crit header", ErrInvalidToken)
			return nil, keyErr
		}
		algorithm := Algorithm(token.Method.Alg())
		if _, allowed := v.allowed[algorithm]; !allowed {
			keyErr = fmt.Errorf("%w: %w", ErrInvalidToken, ErrUnsupportedAlgorithm)
			return nil, keyErr
		}
		keyID, ok := token.Header["kid"].(string)
		if !ok || keyID == "" {
			keyErr = fmt.Errorf("%w: token has no key ID", ErrInvalidToken)
			return nil, keyErr
		}
		key, err := v.keys.Key(ctx, keyID)
		if err != nil {
			if errors.Is(err, ErrUnknownKeyID) {
				keyErr = fmt.Errorf("%w: %w", ErrInvalidToken, ErrUnknownKeyID)
			} else {
				keyErr = fmt.Errorf("jwt: key lookup: %w", err)
			}
			return nil, keyErr
		}
		if err := ctx.Err(); err != nil {
			keyErr = err
			return nil, keyErr
		}
		if err := validateKeyMaterial(key); err != nil {
			keyErr = fmt.Errorf("%w: %w", ErrInvalidToken, err)
			return nil, keyErr
		}
		if key.Algorithm != algorithm {
			keyErr = fmt.Errorf("%w: %w", ErrInvalidToken, ErrUnsupportedAlgorithm)
			return nil, keyErr
		}
		return key.Material, nil
	})
	if err != nil {
		if keyErr != nil {
			return security.Anonymous(), keyErr
		}
		return security.Anonymous(), ErrInvalidToken
	}
	if parsed == nil || !parsed.Valid {
		return security.Anonymous(), ErrInvalidToken
	}
	subject, err := claims.GetSubject()
	if err != nil || subject == "" {
		return security.Anonymous(), ErrInvalidToken
	}
	permissions, err := v.permissions(claims)
	if err != nil {
		return security.Anonymous(), ErrInvalidToken
	}
	principal, err := security.NewPrincipal(subject, "jwt", permissions...)
	if err != nil {
		return security.Anonymous(), ErrInvalidToken
	}
	return principal, nil
}

func (v *Verifier) permissions(claims jwtlib.MapClaims) ([]string, error) {
	raw, present := claims[v.permissionsClaim]
	if !present {
		return nil, nil
	}
	items, ok := raw.([]any)
	if !ok {
		return nil, fmt.Errorf("%w: permissions claim must be an array", ErrInvalidToken)
	}
	permissions := make([]string, 0, len(items))
	for _, item := range items {
		permission, ok := item.(string)
		if !ok {
			return nil, fmt.Errorf("%w: permissions claim must contain strings", ErrInvalidToken)
		}
		permissions = append(permissions, permission)
	}
	return permissions, nil
}

// Authenticate reads one Authorization header in the form "Bearer <token>".
func (v *Verifier) Authenticate(ctx context.Context, req *http.Request) (security.AuthResult, error) {
	if req == nil {
		return security.NoCredentials(), nil
	}
	values := req.Header.Values("Authorization")
	if len(values) == 0 {
		return security.NoCredentials(), nil
	}
	if len(values) > 1 {
		return security.BadCredentials(), nil
	}
	header := values[0]
	if header == "" {
		return security.NoCredentials(), nil
	}
	separator := strings.IndexAny(header, " \t")
	scheme := header
	rest := ""
	if separator >= 0 {
		scheme = header[:separator]
		rest = header[separator+1:]
	}
	if !strings.EqualFold(scheme, "Bearer") {
		return security.NoCredentials(), nil
	}
	if separator < 0 || header[separator] != ' ' || rest == "" || strings.ContainsAny(rest, " \t\r\n") {
		return security.BadCredentials(), nil
	}
	principal, err := v.Verify(ctx, rest)
	if err != nil {
		if errors.Is(err, ErrInvalidToken) || errors.Is(err, ErrTokenTooLong) {
			return security.BadCredentials(), nil
		}
		return security.AuthResult{}, err
	}
	return security.Authenticated(principal, security.MechanismBearer), nil
}

// Challenge returns the Bearer authentication challenge.
func (v *Verifier) Challenge() string {
	return "Bearer"
}

var (
	_ security.Authenticator = (*Verifier)(nil)
	_ security.Challenger    = (*Verifier)(nil)
)
