package security

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"
)

const (
	// DefaultIdleTimeout ends a session after this long without use.
	DefaultIdleTimeout = 30 * time.Minute
	// DefaultAbsoluteTimeout ends a session this long after creation.
	DefaultAbsoluteTimeout = 12 * time.Hour
)

const redactedValue = "[REDACTED]"

// SessionID is an opaque raw session identifier. Every formatting and
// encoding interface redacts it; Encode is the only way to obtain its text.
type SessionID struct {
	raw [32]byte
}

// ParseSessionID strictly parses a 43 character unpadded base64url session ID.
func ParseSessionID(encoded string) (SessionID, error) {
	raw, ok := parseOpaque(encoded)
	if !ok {
		return SessionID{}, ErrInvalidSessionID
	}
	return SessionID{raw: raw}, nil
}

// Encode returns the cookie text for the session ID.
func (id SessionID) Encode() string {
	return base64.RawURLEncoding.EncodeToString(id.raw[:])
}

// IsZero reports whether the ID is the uninitialized zero value.
func (id SessionID) IsZero() bool {
	return id.raw == [32]byte{}
}

// Equal compares two session IDs in constant time.
func (id SessionID) Equal(other SessionID) bool {
	return subtle.ConstantTimeCompare(id.raw[:], other.raw[:]) == 1
}

// String redacts the session ID.
func (id SessionID) String() string {
	return redactedValue
}

// GoString redacts the session ID.
func (id SessionID) GoString() string {
	return redactedValue
}

// Format redacts the session ID for every formatting verb.
func (id SessionID) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, redactedValue)
}

// MarshalJSON redacts the session ID.
func (id SessionID) MarshalJSON() ([]byte, error) {
	return []byte(`"[REDACTED]"`), nil
}

// MarshalText redacts the session ID.
func (id SessionID) MarshalText() ([]byte, error) {
	return []byte(redactedValue), nil
}

// SessionKey is the SHA-256 of a raw session ID; stores see only this value.
type SessionKey [32]byte

// String returns the lowercase hex of the key, never the raw session ID.
func (k SessionKey) String() string {
	return hex.EncodeToString(k[:])
}

func parseOpaque(encoded string) ([32]byte, bool) {
	var raw [32]byte
	if len(encoded) != 43 {
		return raw, false
	}
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	if err != nil || len(decoded) != 32 {
		return raw, false
	}
	if base64.RawURLEncoding.EncodeToString(decoded) != encoded {
		return raw, false
	}
	copy(raw[:], decoded)
	return raw, true
}

func newOpaque() ([32]byte, error) {
	var raw [32]byte
	if _, err := io.ReadFull(rand.Reader, raw[:]); err != nil {
		return raw, fmt.Errorf("security: random source failed: %w", err)
	}
	return raw, nil
}

func sessionKey(id SessionID) SessionKey {
	return SessionKey(sha256.Sum256(id.raw[:]))
}

// Session is the record a SessionStore holds. It never contains the raw ID.
type Session struct { //nolint:govet // fieldalignment: documented field order.
	Principal  Principal
	CSRFToken  CSRFToken
	CreatedAt  time.Time
	LastUsedAt time.Time
	ExpiresAt  time.Time
}

func cloneSession(s Session) Session {
	return Session{
		Principal:  clonePrincipal(s.Principal),
		CSRFToken:  s.CSRFToken,
		CreatedAt:  s.CreatedAt,
		LastUsedAt: s.LastUsedAt,
		ExpiresAt:  s.ExpiresAt,
	}
}

// SessionStore stores sessions by SessionKey. Create saves a new record and
// Update saves an existing record only, never creating one, so a revoked
// session cannot be resurrected by a concurrent save. Get rebuilds and returns
// a copy of the stored record. Delete and DeleteByPrincipal remove records.
// Implementations must preserve the full Session record, including Principal,
// CSRFToken, CreatedAt, LastUsedAt and ExpiresAt. Do not persist Session by
// encoding it as JSON: CSRFToken marshals as "[REDACTED]" and Principal's
// fields are unexported, so JSON silently hides the token and drops the
// principal without an error. Implementations must remove expired sessions,
// using session.ExpiresAt and session.CreatedAt as the current time on Create,
// so an expired backlog never keeps the store full.
type SessionStore interface {
	Create(ctx context.Context, key SessionKey, session Session) error
	Get(ctx context.Context, key SessionKey) (Session, bool, error)
	Update(ctx context.Context, key SessionKey, session Session) (bool, error)
	Delete(ctx context.Context, key SessionKey) error
	DeleteByPrincipal(ctx context.Context, principalID string) error
}

// MemorySessionStore is a bounded in-process SessionStore.
type MemorySessionStore struct {
	sessions    map[SessionKey]Session
	mu          sync.RWMutex
	maxSessions int
}

// NewMemorySessionStore builds a store that refuses more than maxSessions
// records.
func NewMemorySessionStore(maxSessions int) (*MemorySessionStore, error) {
	if maxSessions <= 0 {
		return nil, fmt.Errorf("%w: maxSessions must be positive", ErrInvalidConfig)
	}
	return &MemorySessionStore{
		sessions:    make(map[SessionKey]Session),
		maxSessions: maxSessions,
	}, nil
}

// Create stores a new record and returns ErrSessionExists if the key exists.
// When the store is full it first removes records whose ExpiresAt has passed
// relative to the new session's CreatedAt.
func (s *MemorySessionStore) Create(ctx context.Context, key SessionKey, session Session) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.sessions[key]; exists {
		return ErrSessionExists
	}
	if len(s.sessions) >= s.maxSessions {
		now := session.CreatedAt
		for existingKey, existing := range s.sessions {
			if !now.Before(existing.ExpiresAt) {
				delete(s.sessions, existingKey)
			}
		}
	}
	if len(s.sessions) >= s.maxSessions {
		return ErrSessionStoreFull
	}
	s.sessions[key] = cloneSession(session)
	return nil
}

// Get returns a copy of the record for key.
func (s *MemorySessionStore) Get(ctx context.Context, key SessionKey) (Session, bool, error) {
	if err := ctx.Err(); err != nil {
		return Session{}, false, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	session, found := s.sessions[key]
	if !found {
		return Session{}, false, nil
	}
	return cloneSession(session), true, nil
}

// Update replaces an existing record and reports false for a missing key.
func (s *MemorySessionStore) Update(ctx context.Context, key SessionKey, session Session) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.sessions[key]; !exists {
		return false, nil
	}
	s.sessions[key] = cloneSession(session)
	return true, nil
}

// Delete removes one record and is idempotent.
func (s *MemorySessionStore) Delete(ctx context.Context, key SessionKey) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.sessions, key)
	return nil
}

// DeleteByPrincipal removes every record belonging to principalID.
func (s *MemorySessionStore) DeleteByPrincipal(ctx context.Context, principalID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for key, session := range s.sessions {
		if session.Principal.ID() == principalID {
			delete(s.sessions, key)
		}
	}
	return nil
}

// SessionConfig configures a Sessions manager.
type SessionConfig struct { //nolint:govet // fieldalignment: documented field order.
	Store           SessionStore
	IdleTimeout     time.Duration
	AbsoluteTimeout time.Duration
	Now             func() time.Time
}

// Sessions creates, rotates, authenticates and revokes sessions.
type Sessions struct {
	store    SessionStore
	now      func() time.Time
	idle     time.Duration
	absolute time.Duration
}

// NewSessions validates config and applies timeout defaults.
func NewSessions(cfg SessionConfig) (*Sessions, error) {
	if cfg.Store == nil {
		return nil, fmt.Errorf("%w: store is required", ErrInvalidConfig)
	}
	idle := cfg.IdleTimeout
	if idle == 0 {
		idle = DefaultIdleTimeout
	}
	if idle < 0 {
		return nil, fmt.Errorf("%w: idle timeout must not be negative", ErrInvalidConfig)
	}
	absolute := cfg.AbsoluteTimeout
	if absolute == 0 {
		absolute = DefaultAbsoluteTimeout
	}
	if absolute < 0 {
		return nil, fmt.Errorf("%w: absolute timeout must not be negative", ErrInvalidConfig)
	}
	if idle > absolute {
		return nil, fmt.Errorf("%w: idle timeout must not exceed absolute timeout", ErrInvalidConfig)
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	return &Sessions{store: cfg.Store, now: now, idle: idle, absolute: absolute}, nil
}

// Create always makes a new session ID and CSRF token.
func (s *Sessions) Create(ctx context.Context, principal Principal) (SessionID, Session, error) {
	if principal.IsAnonymous() {
		return SessionID{}, Session{}, ErrAnonymousPrincipal
	}
	idRaw, err := newOpaque()
	if err != nil {
		return SessionID{}, Session{}, err
	}
	csrf, err := newCSRFToken()
	if err != nil {
		return SessionID{}, Session{}, err
	}
	now := s.now()
	session := Session{
		Principal:  clonePrincipal(principal),
		CSRFToken:  csrf,
		CreatedAt:  now,
		LastUsedAt: now,
		ExpiresAt:  now.Add(s.absolute),
	}
	id := SessionID{raw: idRaw}
	if err := s.store.Create(ctx, sessionKey(id), session); err != nil {
		return SessionID{}, Session{}, err
	}
	return id, cloneSession(session), nil
}

// Rotate creates a new session ID for principal and invalidates the old one.
func (s *Sessions) Rotate(ctx context.Context, old SessionID, principal Principal) (SessionID, Session, error) {
	if principal.IsAnonymous() {
		return SessionID{}, Session{}, ErrAnonymousPrincipal
	}
	if old.IsZero() {
		return s.Create(ctx, principal)
	}
	id, session, err := s.Create(ctx, principal)
	if err != nil {
		return SessionID{}, Session{}, err
	}
	if err := s.store.Delete(ctx, sessionKey(old)); err != nil {
		if cleanupErr := s.store.Delete(ctx, sessionKey(id)); cleanupErr != nil {
			return SessionID{}, Session{}, errors.Join(err, cleanupErr)
		}
		return SessionID{}, Session{}, err
	}
	return id, session, nil
}

// Authenticate validates a session ID, refreshes its last-used time and
// returns the saved record.
func (s *Sessions) Authenticate(ctx context.Context, id SessionID) (Session, error) {
	key := sessionKey(id)
	session, found, err := s.store.Get(ctx, key)
	if err != nil {
		return Session{}, err
	}
	if !found {
		return Session{}, ErrSessionNotFound
	}
	now := s.now()
	if !now.Before(session.ExpiresAt) || !now.Before(session.LastUsedAt.Add(s.idle)) {
		if deleteErr := s.store.Delete(ctx, key); deleteErr != nil {
			return Session{}, deleteErr
		}
		return Session{}, ErrSessionExpired
	}
	session = cloneSession(session)
	session.LastUsedAt = now
	updated, err := s.store.Update(ctx, key, session)
	if err != nil {
		return Session{}, err
	}
	if !updated {
		return Session{}, ErrSessionRevoked
	}
	return cloneSession(session), nil
}

// Revoke deletes one session; an absent session is not an error.
func (s *Sessions) Revoke(ctx context.Context, id SessionID) error {
	return s.store.Delete(ctx, sessionKey(id))
}

// RevokeAll deletes every session belonging to principalID.
func (s *Sessions) RevokeAll(ctx context.Context, principalID string) error {
	return s.store.DeleteByPrincipal(ctx, principalID)
}

var (
	_ SessionStore   = (*MemorySessionStore)(nil)
	_ fmt.Stringer   = SessionID{}
	_ fmt.GoStringer = SessionID{}
)
