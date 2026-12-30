package httpguard

import (
	"bytes"
	"context"
	"errors"
	"io"
	"math"
	"mime"
	"mime/multipart"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/concertalis/security"
)

type sessionContextKey struct{}

type requestContextKey struct{}

type requestState struct {
	guard      *Guard
	request    *http.Request
	writer     http.ResponseWriter
	sessionID  security.SessionID
	session    security.Session
	hasSession bool
	signedOut  bool
}

func requestStateFor(ctx context.Context, guard *Guard) *requestState {
	if ctx == nil {
		return nil
	}
	state, ok := ctx.Value(requestContextKey{}).(*requestState)
	if !ok || state == nil || state.guard != guard {
		return nil
	}
	return state
}

func (g *Guard) requestState(ctx context.Context) (*requestState, error) {
	state := requestStateFor(ctx, g)
	if state == nil || state.request == nil || state.writer == nil {
		return nil, ErrNoRequestContext
	}
	return state, nil
}

func withSession(ctx context.Context, session security.Session) context.Context {
	return context.WithValue(ctx, sessionContextKey{}, session)
}

// SessionFromContext returns the authenticated session placed by the guard.
func SessionFromContext(ctx context.Context) (security.Session, bool) {
	if ctx == nil {
		return security.Session{}, false
	}
	session, ok := ctx.Value(sessionContextKey{}).(security.Session)
	if !ok {
		return security.Session{}, false
	}
	return session, true
}

// CSRFFormField returns the configured form field name and the current
// session's CSRF token, or an empty value when there is no session or the
// context did not come from this guard's middleware. It must be used during
// the request, not after the handler has returned or from another goroutine.
func (g *Guard) CSRFFormField(ctx context.Context) (name, value string) {
	name = g.csrfFormField
	state, err := g.requestState(ctx)
	if err != nil || !state.hasSession || state.session.CSRFToken.IsZero() {
		return name, ""
	}
	return name, state.session.CSRFToken.Encode()
}

// IdentifyVisitor lets a handler on a public route identify a visitor without
// requiring sign-in. It returns a context holding the principal and, for a
// cookie session, the session, so PrincipalFromContext, SessionFromContext and
// CSRFFormField work with it. A session issued during the request takes
// precedence. Missing, bad or expired credentials produce an
// anonymous visitor with no error; an authenticator or session store outage
// returns an error. It needs the context passed to the handler by this guard's
// middleware, returns ErrNoRequestContext otherwise, and must be called during
// the request, not after the handler has returned or from another goroutine.
func (g *Guard) IdentifyVisitor(ctx context.Context) (context.Context, error) {
	state, err := g.requestState(ctx)
	if err != nil {
		return nil, err
	}
	var auth authState
	if !state.signedOut && !state.sessionID.IsZero() {
		auth.result, auth.session, auth.hasSession, auth.err = g.authenticateSessionID(ctx, state.sessionID)
	} else {
		auth = g.authenticate(ctx, state.request)
	}
	if auth.err != nil {
		return nil, auth.err
	}
	ctx = security.WithPrincipal(ctx, auth.result.Principal)
	state.session, state.hasSession = auth.session, auth.hasSession
	if auth.hasSession {
		return withSession(ctx, auth.session), nil
	}
	return context.WithValue(ctx, sessionContextKey{}, nil), nil
}

// SignIn creates or rotates a session, sets the session cookie and returns
// the new session. After SignIn, CSRFFormField with the same context returns
// the new session's token. It needs the context passed to the handler by this
// guard's middleware, returns ErrNoRequestContext otherwise, and must be
// called during the request before the response has started; once the response
// has started, a cookie can no longer be set. Do not call it after the handler
// has returned or from another goroutine.
func (g *Guard) SignIn(ctx context.Context, principal security.Principal) (security.Session, error) {
	state, err := g.requestState(ctx)
	if err != nil {
		return security.Session{}, err
	}
	if g.sessions == nil {
		return security.Session{}, ErrSessionsNotConfigured
	}
	id, session, err := g.sessions.Rotate(ctx, state.currentID(g.cookies.name), principal)
	if err != nil {
		return security.Session{}, err
	}
	g.setSession(state, id, session)
	return session, nil
}

// Renew replaces a live session for the same principal and sets its new
// cookie. It returns security.ErrSessionRevoked if the old session is gone.
// The same request and response lifetime restrictions as SignIn apply.
func (g *Guard) Renew(ctx context.Context, principal security.Principal) (security.Session, error) {
	state, err := g.requestState(ctx)
	if err != nil {
		return security.Session{}, err
	}
	if g.sessions == nil {
		return security.Session{}, ErrSessionsNotConfigured
	}
	if state.signedOut {
		return security.Session{}, security.ErrSessionRevoked
	}
	id, session, err := g.sessions.Renew(ctx, state.currentID(g.cookies.name), principal)
	if err != nil {
		return security.Session{}, err
	}
	g.setSession(state, id, session)
	return session, nil
}

func (g *Guard) setSession(state *requestState, id security.SessionID, session security.Session) {
	setSessionCookie(state.writer.Header(), g.cookie(id.Encode(), session.ExpiresAt, 0))
	state.sessionID = id
	state.session = session
	state.hasSession = true
	state.signedOut = false
}

// SignOut revokes the current session and expires the cookie. It needs the
// context passed to the handler by this guard's middleware, returns
// ErrNoRequestContext otherwise, and must be called during the request before
// the response has started; once the response has started, a cookie can no
// longer be set. Do not call it after the handler has returned or from another
// goroutine.
func (g *Guard) SignOut(ctx context.Context) error {
	state, err := g.requestState(ctx)
	if err != nil {
		return err
	}
	if g.sessions == nil {
		return ErrSessionsNotConfigured
	}
	var revokeErr error
	id := state.currentID(g.cookies.name)
	if !id.IsZero() {
		revokeErr = g.sessions.Revoke(ctx, id)
	}
	setSessionCookie(state.writer.Header(), g.cookie("", time.Unix(1, 0).UTC(), -1))
	state.session = security.Session{}
	state.hasSession = false
	state.signedOut = true
	state.sessionID = security.SessionID{}
	if revokeErr != nil {
		state.sessionID = id // Allow retrying the failed revoke in this request.
	}
	return revokeErr
}

func (s *requestState) currentID(cookieName string) security.SessionID {
	if s.signedOut || !s.sessionID.IsZero() {
		return s.sessionID
	}
	if cookie, err := s.request.Cookie(cookieName); err == nil {
		if id, err := security.ParseSessionID(cookie.Value); err == nil {
			return id
		}
	}
	return security.SessionID{}
}

func setSessionCookie(header http.Header, cookie *http.Cookie) {
	values := header.Values("Set-Cookie")
	kept := values[:0]
	for _, line := range values {
		name, _, ok := strings.Cut(line, "=")
		if !ok || strings.TrimSpace(name) != cookie.Name {
			kept = append(kept, line)
		}
	}
	header["Set-Cookie"] = append(kept, cookie.String())
}

func (g *Guard) cookie(value string, expires time.Time, maxAge int) *http.Cookie {
	cookie := &http.Cookie{ // #nosec G124 -- Secure, HttpOnly and SameSite are set; Secure is relaxed only by the explicit local-development option.
		Name:     g.cookies.name,
		Value:    value,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   g.cookies.secure,
		Expires:  expires,
	}
	if maxAge != 0 {
		cookie.MaxAge = maxAge
	}
	return cookie
}

func (g *Guard) authenticateSession(ctx context.Context, req *http.Request) (security.AuthResult, security.Session, bool, error) {
	if state := requestStateFor(ctx, g); state != nil && state.signedOut {
		return security.NoCredentials(), security.Session{}, false, nil
	}
	cookieValue := ""
	foundCookie := false
	for _, cookie := range req.Cookies() {
		if cookie.Name == g.cookies.name {
			cookieValue = cookie.Value
			foundCookie = true
			break
		}
	}
	if !foundCookie {
		return security.NoCredentials(), security.Session{}, false, nil
	}
	id, err := security.ParseSessionID(cookieValue)
	if err != nil {
		return security.BadCredentials(), security.Session{}, false, nil //nolint:nilerr // a malformed session cookie is bad credentials, not a server error.
	}
	return g.authenticateSessionID(ctx, id)
}

func (g *Guard) authenticateSessionID(ctx context.Context, id security.SessionID) (security.AuthResult, security.Session, bool, error) {
	session, err := g.sessions.Authenticate(ctx, id)
	if err != nil {
		if errors.Is(err, security.ErrSessionNotFound) ||
			errors.Is(err, security.ErrSessionExpired) ||
			errors.Is(err, security.ErrSessionRevoked) {
			return security.BadCredentials(), security.Session{}, false, nil
		}
		return security.AuthResult{}, security.Session{}, false, err
	}
	return security.Authenticated(session.Principal, security.MechanismSession), session, true, nil
}

func (g *Guard) verifyCSRFToken(req *http.Request, session security.Session) (bool, int, error) {
	if header := req.Header.Get(g.csrfHeader); header != "" {
		return tokenMatchesSession(session, header), 0, nil
	}
	value, found, tooLarge, err := g.readFormField(req)
	if tooLarge {
		return false, http.StatusRequestEntityTooLarge, nil
	}
	if err != nil {
		return false, http.StatusInternalServerError, err
	}
	if !found {
		return false, 0, nil
	}
	return tokenMatchesSession(session, value), 0, nil
}

func tokenMatchesSession(session security.Session, candidate string) bool {
	if session.CSRFToken.IsZero() {
		return false
	}
	token, err := security.ParseCSRFToken(candidate)
	if err != nil {
		return false
	}
	return session.CSRFToken.Equal(token)
}

func (g *Guard) readFormField(req *http.Request) (value string, found, tooLarge bool, err error) {
	if req.Body == nil {
		return "", false, false, nil
	}
	mediaType, params, parseErr := mime.ParseMediaType(req.Header.Get("Content-Type"))
	if parseErr != nil {
		return "", false, false, nil //nolint:nilerr // malformed Content-Type means no form token.
	}
	if mediaType != "application/x-www-form-urlencoded" && mediaType != "multipart/form-data" {
		return "", false, false, nil
	}
	limit := g.maxFormBytes
	if limit < math.MaxInt64 {
		limit++
	}
	data, err := io.ReadAll(io.LimitReader(req.Body, limit))
	if err != nil {
		return "", false, false, err
	}
	if int64(len(data)) > g.maxFormBytes {
		return "", false, true, nil
	}
	req.Body = io.NopCloser(bytes.NewReader(data))
	req.ContentLength = int64(len(data))

	switch mediaType {
	case "application/x-www-form-urlencoded":
		values, parseErr := url.ParseQuery(string(data))
		if parseErr != nil {
			return "", false, false, nil //nolint:nilerr // malformed form encoding means no CSRF token.
		}
		fieldValues, ok := values[g.csrfFormField]
		if !ok || len(fieldValues) == 0 {
			return "", false, false, nil
		}
		return fieldValues[0], true, false, nil
	default:
		boundary := params["boundary"]
		if boundary == "" {
			return "", false, false, nil
		}
		reader := multipart.NewReader(bytes.NewReader(data), boundary)
		for {
			part, nextErr := reader.NextPart()
			if errors.Is(nextErr, io.EOF) {
				return "", false, false, nil
			}
			if nextErr != nil {
				return "", false, false, nil //nolint:nilerr // malformed multipart body means no CSRF token.
			}
			if part.FormName() != g.csrfFormField {
				_ = part.Close()
				continue
			}
			fieldBytes, readErr := io.ReadAll(part)
			_ = part.Close()
			if readErr != nil {
				return "", false, false, readErr
			}
			return string(fieldBytes), true, false, nil
		}
	}
}
