package security

import "errors"

// Errors returned by the security package. They never contain credentials,
// tokens, cookies or other secrets.
var (
	ErrInvalidPrincipal   = errors.New("security: invalid principal")
	ErrInvalidAuthResult  = errors.New("security: invalid authenticator result")
	ErrInvalidConfig      = errors.New("security: invalid configuration")
	ErrAnonymousPrincipal = errors.New("security: anonymous principal cannot own a session")
	ErrInvalidSessionID   = errors.New("security: invalid session ID")
	ErrInvalidCSRFToken   = errors.New("security: invalid CSRF token")
	ErrSessionNotFound    = errors.New("security: session not found")
	ErrSessionExpired     = errors.New("security: session expired")
	ErrSessionRevoked     = errors.New("security: session revoked")
	ErrSessionExists      = errors.New("security: session already exists")
	ErrSessionStoreFull   = errors.New("security: session store is full")
	ErrRateLimitStoreFull = errors.New("security: rate limit store is full")
	ErrEmptyPermission    = errors.New("security: permission must not be empty")
	ErrInvalidVoter       = errors.New("security: invalid voter")
	ErrInvalidVote        = errors.New("security: invalid vote")
)
