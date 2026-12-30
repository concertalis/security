package httpguard_test

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	httpx "github.com/concertalis/http"
	"github.com/concertalis/security"
	"github.com/concertalis/security/httpguard"
	"github.com/concertalis/security/testprincipals"
)

//nolint:govet // fieldalignment: test helper.
type testClock struct {
	mu  sync.Mutex
	now time.Time
}

func newTestClock() *testClock {
	return &testClock{now: time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)}
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *testClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

type tokenAuth struct {
	tokens    map[string]security.Principal
	challenge string
}

func (a tokenAuth) Authenticate(_ context.Context, req *http.Request) (security.AuthResult, error) {
	header := req.Header.Get("Authorization")
	if header == "" {
		return security.NoCredentials(), nil
	}
	const prefix = "Bearer "
	if !strings.HasPrefix(header, prefix) {
		return security.BadCredentials(), nil
	}
	principal, ok := a.tokens[strings.TrimPrefix(header, prefix)]
	if !ok {
		return security.BadCredentials(), nil
	}
	return security.Authenticated(principal, security.MechanismBearer), nil
}

func (a tokenAuth) Challenge() string {
	if a.challenge == "" {
		return "Bearer"
	}
	return a.challenge
}

type challengeAuth struct {
	challenge string
}

func (a challengeAuth) Authenticate(context.Context, *http.Request) (security.AuthResult, error) {
	return security.NoCredentials(), nil
}

func (a challengeAuth) Challenge() string { return a.challenge }

type errorAuth struct {
	err error
}

func (a errorAuth) Authenticate(context.Context, *http.Request) (security.AuthResult, error) {
	return security.AuthResult{}, a.err
}

type allowVoter struct{}

func (allowVoter) Name() string { return "allow-all" }

func (allowVoter) Vote(context.Context, security.AccessRequest) (security.Vote, error) {
	return security.VoteAllow, nil
}

type denyVoter struct {
	name string
}

func (v denyVoter) Name() string { return v.name }

func (v denyVoter) Vote(context.Context, security.AccessRequest) (security.Vote, error) {
	return security.VoteDeny, nil
}

//nolint:govet // fieldalignment: test helper.
type recordStore struct {
	inner security.RateLimitStore
	mu    sync.Mutex
	keys  []string
}

func (s *recordStore) Allow(ctx context.Context, key string, limit security.RateLimit, now time.Time) (security.RateResult, error) {
	s.mu.Lock()
	s.keys = append(s.keys, key)
	s.mu.Unlock()
	return s.inner.Allow(ctx, key, limit, now)
}

func (s *recordStore) recordedKeys() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.keys)
}

func mustDecider(t *testing.T, voters ...security.Voter) *security.Decider {
	t.Helper()
	decider, err := security.NewDecider(security.DeciderConfig{Voters: voters})
	if err != nil {
		t.Fatal(err)
	}
	return decider
}

func newSessions(t *testing.T, now func() time.Time) *security.Sessions {
	t.Helper()
	store, err := security.NewMemorySessionStore(128)
	if err != nil {
		t.Fatal(err)
	}
	sessions, err := security.NewSessions(security.SessionConfig{Store: store, Now: now})
	if err != nil {
		t.Fatal(err)
	}
	return sessions
}

func newSessionsWithTimeouts(t *testing.T, now func() time.Time, idle, absolute time.Duration) *security.Sessions {
	t.Helper()
	store, err := security.NewMemorySessionStore(128)
	if err != nil {
		t.Fatal(err)
	}
	sessions, err := security.NewSessions(security.SessionConfig{
		Store:           store,
		IdleTimeout:     idle,
		AbsoluteTimeout: absolute,
		Now:             now,
	})
	if err != nil {
		t.Fatal(err)
	}
	return sessions
}

func mustGuard(t *testing.T, cfg httpguard.Config) *httpguard.Guard {
	t.Helper()
	guard, err := httpguard.New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return guard
}

func addRoute(router *httpx.Router, method, pattern, name string, h http.HandlerFunc, permissions ...string) *httpx.Route {
	route := router.Handle(method, pattern, h)
	if name != "" {
		route.Name(name)
	}
	for _, permission := range permissions {
		route.RequirePermission(permission)
	}
	return route
}

func assertProblem(t *testing.T, rec *httptest.ResponseRecorder, status int, code string) {
	t.Helper()
	if rec.Code != status {
		t.Fatalf("status = %d, want %d; body = %s", rec.Code, status, rec.Body.String())
	}
	contentType := rec.Header().Get("Content-Type")
	if !strings.HasPrefix(contentType, "application/problem+json") {
		t.Fatalf("Content-Type = %q, want application/problem+json", contentType)
	}
	var problem struct { //nolint:govet // fieldalignment: test decoding target.
		Code   string `json:"code"`
		Status int    `json:"status"`
		Title  string `json:"title"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &problem); err != nil {
		t.Fatalf("problem body is not JSON: %v; body = %s", err, rec.Body.String())
	}
	if problem.Code != code || problem.Status != status {
		t.Fatalf("problem = %+v, want code %q status %d", problem, code, status)
	}
}

func startSession(t *testing.T, sessions *security.Sessions, principal security.Principal) (security.Session, *http.Cookie) {
	t.Helper()
	id, session, err := sessions.Create(context.Background(), principal)
	if err != nil {
		t.Fatalf("create session: %v", err)
	}
	return session, &http.Cookie{
		Name:     httpguard.SecureCookieName,
		Value:    id.Encode(),
		Path:     "/",
		Expires:  session.ExpiresAt,
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	}
}

func TestMiddlewareName(t *testing.T) {
	guard := mustGuard(t, httpguard.Config{Decider: mustDecider(t, allowVoter{})})
	spec := guard.Middleware()
	want := "httpguard"
	if spec.Name != want || httpguard.MiddlewareName != want {
		t.Fatalf("Middleware Name = %q, want %q", spec.Name, want)
	}
	if spec.Middleware == nil {
		t.Fatal("Middleware is nil")
	}
}

func TestGuardRefusesBeforeSealAndRouterNeverRuns(t *testing.T) {
	guard := mustGuard(t, httpguard.Config{Decider: mustDecider(t, allowVoter{})})
	router := httpx.NewRouter(httpx.Config{})
	router.Use(guard.Middleware())
	called := 0
	addRoute(router, http.MethodGet, "/health", "health", func(w http.ResponseWriter, _ *http.Request) {
		called++
		w.WriteHeader(http.StatusOK)
	})
	addRoute(router, http.MethodPost, "/login", "users.login", func(w http.ResponseWriter, _ *http.Request) {
		called++
		w.WriteHeader(http.StatusOK)
	})
	guard.Public("health", "users.login")

	for _, method := range []string{http.MethodGet, http.MethodPost, http.MethodOptions} {
		path := "/health"
		if method == http.MethodPost {
			path = "/login"
		}
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(method, path, nil)
		router.ServeHTTP(rec, req)
		assertProblem(t, rec, http.StatusServiceUnavailable, "GUARD_NOT_SEALED")
	}
	if called != 0 {
		t.Fatalf("handlers ran %d times before Seal, want 0", called)
	}
}

func TestSealReportsAllProblemsAtOnce(t *testing.T) {
	guard := mustGuard(t, httpguard.Config{Decider: mustDecider(t, allowVoter{})})
	router := httpx.NewRouter(httpx.Config{})
	router.Use(guard.Middleware())
	h := func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }

	addRoute(router, http.MethodGet, "/unnamed", "", h, "ok")
	addRoute(router, http.MethodGet, "/undeclared", "undeclared", h)
	addRoute(router, http.MethodGet, "/both", "both", h)
	addRoute(router, http.MethodGet, "/conflict", "conflict", h, "conflict.read")
	addRoute(router, http.MethodGet, "/rate", "rate", h, "rate.read").RatePolicy("missing-limit")
	addRoute(router, http.MethodGet, "/badperm", "badperm", h, " users.bad ")
	addRoute(router, http.MethodGet, "/emptyperm", "emptyperm", h, "")

	guard.Public("both", "conflict", "ghost-public")
	guard.SignedIn("both", "ghost-signedin")

	err := guard.Seal(router)
	if err == nil {
		t.Fatal("Seal succeeded, want all problems")
	}
	var sealErr *httpguard.SealError
	if !errors.As(err, &sealErr) {
		t.Fatalf("Seal error = %T %v, want *SealError", err, err)
	}
	if got, want := len(sealErr.Problems), 9; got != want {
		t.Fatalf("Seal problems = %d, want %d: %+v", got, want, sealErr.Problems)
	}
	sorted := slices.Clone(sealErr.Problems)
	slices.SortFunc(sorted, func(a, b httpguard.SealProblem) int {
		if c := cmp.Compare(a.Route, b.Route); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Method, b.Method); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Pattern, b.Pattern); c != 0 {
			return c
		}
		return cmp.Compare(a.Problem, b.Problem)
	})
	if !slices.Equal(sealErr.Problems, sorted) {
		t.Fatalf("Seal problems are not sorted deterministically: %+v", sealErr.Problems)
	}

	hasRoute := func(route string) bool {
		return slices.ContainsFunc(sealErr.Problems, func(problem httpguard.SealProblem) bool {
			return problem.Route == route
		})
	}
	for _, name := range []string{"undeclared", "both", "conflict", "rate", "badperm", "emptyperm", "ghost-public", "ghost-signedin"} {
		if !hasRoute(name) {
			t.Errorf("Seal problems do not mention route %q: %+v", name, sealErr.Problems)
		}
	}
	if !slices.ContainsFunc(sealErr.Problems, func(problem httpguard.SealProblem) bool {
		return problem.Route == "" && problem.Method == http.MethodGet && problem.Pattern == "/unnamed"
	}) {
		t.Errorf("Seal problems do not mention the unnamed route: %+v", sealErr.Problems)
	}

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/undeclared", nil)
	router.ServeHTTP(rec, req)
	assertProblem(t, rec, http.StatusServiceUnavailable, "GUARD_NOT_SEALED")
}

func TestSealSuccessAndAlreadySealed(t *testing.T) {
	guard := mustGuard(t, httpguard.Config{Decider: mustDecider(t, allowVoter{})})
	router := httpx.NewRouter(httpx.Config{})
	router.Use(guard.Middleware())
	addRoute(router, http.MethodGet, "/health", "health", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	guard.Public("health")
	if sealErr := guard.Seal(router); sealErr != nil {
		t.Fatalf("first Seal: %v", sealErr)
	}
	if err := guard.Seal(router); !errors.Is(err, httpguard.ErrAlreadySealed) {
		t.Fatalf("second Seal error = %v, want ErrAlreadySealed", err)
	}
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/health", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("health status = %d, want 200", rec.Code)
	}
}

func TestRouteAddedAfterSealIs503AndHandlerNeverRuns(t *testing.T) {
	alice := testprincipals.WithMethod("alice", "jwt", "users.read")
	auth := tokenAuth{tokens: map[string]security.Principal{"alice": alice}}
	guard := mustGuard(t, httpguard.Config{
		Authenticators: []security.Authenticator{auth},
		Decider:        mustDecider(t, allowVoter{}),
	})
	router := httpx.NewRouter(httpx.Config{})
	router.Use(guard.Middleware())
	addRoute(router, http.MethodGet, "/users/me", "users.me", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}, "users.read")
	if sealErr := guard.Seal(router); sealErr != nil {
		t.Fatalf("Seal: %v", sealErr)
	}

	lateCalled := 0
	addRoute(router, http.MethodGet, "/late", "late", func(w http.ResponseWriter, _ *http.Request) {
		lateCalled++
		w.WriteHeader(http.StatusOK)
	})

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/late", nil)
	req.Header.Set("Authorization", "Bearer alice")
	router.ServeHTTP(rec, req)
	assertProblem(t, rec, http.StatusServiceUnavailable, "GUARD_ROUTES_CHANGED")
	if lateCalled != 0 {
		t.Fatalf("post-Seal route handler ran %d times, want 0", lateCalled)
	}

	// Once changed routes are detected every request is refused, including
	// the already sealed route with valid credentials.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/users/me", nil)
	req.Header.Set("Authorization", "Bearer alice")
	router.ServeHTTP(rec, req)
	assertProblem(t, rec, http.StatusServiceUnavailable, "GUARD_ROUTES_CHANGED")
}

func TestLateRouteShadowsPublicWildcardAndIsRefused(t *testing.T) {
	guard := mustGuard(t, httpguard.Config{Decider: mustDecider(t, allowVoter{})})
	router := httpx.NewRouter(httpx.Config{})
	router.Use(guard.Middleware())
	publicCalled := 0
	adminCalled := 0
	addRoute(router, http.MethodGet, "/pages/{id}", "pages.show", func(w http.ResponseWriter, _ *http.Request) {
		publicCalled++
		w.WriteHeader(http.StatusOK)
	})
	guard.Public("pages.show")
	if sealErr := guard.Seal(router); sealErr != nil {
		t.Fatalf("Seal: %v", sealErr)
	}
	addRoute(router, http.MethodGet, "/pages/admin", "pages.admin", func(w http.ResponseWriter, _ *http.Request) {
		adminCalled++
		w.WriteHeader(http.StatusOK)
	}, "pages.admin")

	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/pages/admin", nil))
	assertProblem(t, rec, http.StatusServiceUnavailable, "GUARD_ROUTES_CHANGED")
	if adminCalled != 0 || publicCalled != 0 {
		t.Fatalf("shadowed handlers ran: admin=%d public=%d", adminCalled, publicCalled)
	}
}

func TestSealReportsMissingGuardMiddleware(t *testing.T) {
	guard := mustGuard(t, httpguard.Config{Decider: mustDecider(t, allowVoter{})})
	router := httpx.NewRouter(httpx.Config{})
	called := 0
	addRoute(router, http.MethodGet, "/health", "health", func(w http.ResponseWriter, _ *http.Request) {
		called++
		w.WriteHeader(http.StatusOK)
	})
	guard.Public("health")

	err := guard.Seal(router)
	var sealErr *httpguard.SealError
	if !errors.As(err, &sealErr) {
		t.Fatalf("Seal error = %T %v, want *SealError", err, err)
	}
	found := false
	for _, problem := range sealErr.Problems {
		if strings.Contains(problem.Problem, "httpguard middleware") {
			found = true
		}
	}
	if !found {
		t.Fatalf("Seal problems do not report the missing middleware: %+v", sealErr.Problems)
	}

	// The second middleware is installed even when Seal fails and refuses
	// everything.
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/health", nil))
	assertProblem(t, rec, http.StatusServiceUnavailable, "GUARD_NOT_SEALED")
	if called != 0 {
		t.Fatalf("handler ran %d times after failed Seal, want 0", called)
	}
}

func TestFailedSealInstallsSecondMiddlewareOnceAndAllowsRetry(t *testing.T) {
	guard := mustGuard(t, httpguard.Config{Decider: mustDecider(t, allowVoter{})})
	router := httpx.NewRouter(httpx.Config{})
	router.Use(guard.Middleware())
	called := 0
	addRoute(router, http.MethodGet, "/health", "health", func(w http.ResponseWriter, _ *http.Request) {
		called++
		w.WriteHeader(http.StatusOK)
	})

	if err := guard.Seal(router); err == nil {
		t.Fatal("Seal succeeded with an undeclared route")
	}
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/health", nil))
	assertProblem(t, rec, http.StatusServiceUnavailable, "GUARD_NOT_SEALED")
	if called != 0 {
		t.Fatalf("handler ran %d times after failed Seal, want 0", called)
	}

	guard.Public("health")
	if err := guard.Seal(router); err != nil {
		t.Fatalf("Seal after repair: %v", err)
	}
	descriptors := router.Descriptors()
	if len(descriptors) != 1 {
		t.Fatalf("descriptors = %d, want 1", len(descriptors))
	}
	count := 0
	for _, name := range descriptors[0].Middleware {
		if name == httpguard.MiddlewareName {
			count++
		}
	}
	if count != 2 {
		t.Fatalf("httpguard middleware count = %d, want 2 (guard middleware and sealing middleware): %v",
			count, descriptors[0].Middleware)
	}
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/health", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("health after repair status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if called != 1 {
		t.Fatalf("handler calls = %d, want 1", called)
	}
}

func methodOverrideMiddleware() httpx.MiddlewareSpec {
	return httpx.MiddlewareSpec{
		Name: "method-override",
		Middleware: func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				if override := req.Header.Get("X-HTTP-Method-Override"); override != "" {
					req = req.Clone(req.Context())
					req.Method = override
				}
				next.ServeHTTP(w, req)
			})
		},
	}
}

func TestMiddlewareAfterGuardChangingMethodIsRefused(t *testing.T) {
	guard := mustGuard(t, httpguard.Config{Decider: mustDecider(t, allowVoter{})})
	router := httpx.NewRouter(httpx.Config{})
	router.Use(guard.Middleware())
	router.Use(methodOverrideMiddleware())
	publicCalled := 0
	deleteCalled := 0
	addRoute(router, http.MethodGet, "/items", "items.list", func(w http.ResponseWriter, _ *http.Request) {
		publicCalled++
		w.WriteHeader(http.StatusOK)
	})
	addRoute(router, http.MethodDelete, "/items", "items.delete", func(w http.ResponseWriter, _ *http.Request) {
		deleteCalled++
		w.WriteHeader(http.StatusOK)
	}, "items.delete")
	guard.Public("items.list")
	if sealErr := guard.Seal(router); sealErr != nil {
		t.Fatalf("Seal: %v", sealErr)
	}

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/items", nil)
	req.Header.Set("X-HTTP-Method-Override", http.MethodDelete)
	router.ServeHTTP(rec, req)
	if rec.Code < 400 {
		t.Fatalf("method override status = %d, want refusal; body = %s", rec.Code, rec.Body.String())
	}
	if publicCalled != 0 || deleteCalled != 0 {
		t.Fatalf("override reached handlers: public=%d delete=%d", publicCalled, deleteCalled)
	}
}

func TestMiddlewareAfterGuardChangingPathIsRefused(t *testing.T) {
	guard := mustGuard(t, httpguard.Config{Decider: mustDecider(t, allowVoter{})})
	router := httpx.NewRouter(httpx.Config{})
	router.Use(guard.Middleware())
	router.Use(httpx.MiddlewareSpec{
		Name: "path-rewrite",
		Middleware: func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				if target := req.Header.Get("X-Rewrite-Path"); target != "" {
					req = req.Clone(req.Context())
					req.URL.Path = target
				}
				next.ServeHTTP(w, req)
			})
		},
	})
	publicCalled := 0
	secretCalled := 0
	addRoute(router, http.MethodGet, "/public", "public", func(w http.ResponseWriter, _ *http.Request) {
		publicCalled++
		w.WriteHeader(http.StatusOK)
	})
	addRoute(router, http.MethodGet, "/secret", "secret", func(w http.ResponseWriter, _ *http.Request) {
		secretCalled++
		w.WriteHeader(http.StatusOK)
	}, "secret.read")
	guard.Public("public")
	if sealErr := guard.Seal(router); sealErr != nil {
		t.Fatalf("Seal: %v", sealErr)
	}

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/public", nil)
	req.Header.Set("X-Rewrite-Path", "/secret")
	router.ServeHTTP(rec, req)
	if rec.Code < 400 {
		t.Fatalf("path rewrite status = %d, want refusal; body = %s", rec.Code, rec.Body.String())
	}
	if publicCalled != 0 || secretCalled != 0 {
		t.Fatalf("rewritten path reached handlers: public=%d secret=%d", publicCalled, secretCalled)
	}
}

func TestMiddlewareAddedAfterSealIsRefused(t *testing.T) {
	guard := mustGuard(t, httpguard.Config{Decider: mustDecider(t, allowVoter{})})
	router := httpx.NewRouter(httpx.Config{})
	router.Use(guard.Middleware())
	called := 0
	addRoute(router, http.MethodGet, "/health", "health", func(w http.ResponseWriter, _ *http.Request) {
		called++
		w.WriteHeader(http.StatusOK)
	})
	guard.Public("health")
	if sealErr := guard.Seal(router); sealErr != nil {
		t.Fatalf("Seal: %v", sealErr)
	}
	router.Use(httpx.MiddlewareSpec{
		Name: "late-middleware",
		Middleware: func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				next.ServeHTTP(w, req)
			})
		},
	})
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/health", nil))
	assertProblem(t, rec, http.StatusServiceUnavailable, "GUARD_ROUTES_CHANGED")
	if called != 0 {
		t.Fatalf("late middleware request reached handler %d times, want 0", called)
	}
}

func TestPathParityWithRouterAndProtectedHEAD(t *testing.T) {
	alice := testprincipals.WithMethod("alice", "jwt", "users.read")
	auth := tokenAuth{tokens: map[string]security.Principal{"alice": alice}}
	handler := func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "ok")
	}

	direct := httpx.NewRouter(httpx.Config{})
	addRoute(direct, http.MethodGet, "/users/{id}", "users.byid", handler, "users.read")
	addRoute(direct, http.MethodGet, "/users/me", "users.me", handler, "users.read")

	guard := mustGuard(t, httpguard.Config{
		Authenticators: []security.Authenticator{auth},
		Decider:        mustDecider(t, allowVoter{}),
	})
	guarded := httpx.NewRouter(httpx.Config{})
	guarded.Use(guard.Middleware())
	addRoute(guarded, http.MethodGet, "/users/{id}", "users.byid", handler, "users.read")
	addRoute(guarded, http.MethodGet, "/users/me", "users.me", handler, "users.read")
	if sealErr := guard.Seal(guarded); sealErr != nil {
		t.Fatalf("Seal: %v", sealErr)
	}

	requests := []struct {
		method string
		target string
	}{
		{http.MethodGet, "/users/me"},
		{http.MethodHead, "/users/me"},
		{http.MethodGet, "/users/alice"},
		{http.MethodGet, "/users/%6de"},
		{http.MethodGet, "/users/../users/me"},
		{http.MethodGet, "/users//me"},
	}
	for _, tc := range requests {
		t.Run(tc.method+" "+tc.target, func(t *testing.T) {
			directRec := httptest.NewRecorder()
			direct.ServeHTTP(directRec, httptest.NewRequest(tc.method, tc.target, nil))

			allowedRec := httptest.NewRecorder()
			allowedReq := httptest.NewRequest(tc.method, tc.target, nil)
			allowedReq.Header.Set("Authorization", "Bearer alice")
			guarded.ServeHTTP(allowedRec, allowedReq)
			if allowedRec.Code != directRec.Code {
				t.Fatalf("guard status = %d, direct router status = %d; body = %s", allowedRec.Code, directRec.Code, allowedRec.Body.String())
			}
			if allowedRec.Header().Get("Location") != directRec.Header().Get("Location") {
				t.Fatalf("guard Location = %q, direct router Location = %q", allowedRec.Header().Get("Location"), directRec.Header().Get("Location"))
			}

			deniedRec := httptest.NewRecorder()
			guarded.ServeHTTP(deniedRec, httptest.NewRequest(tc.method, tc.target, nil))
			assertProblem(t, deniedRec, http.StatusUnauthorized, "UNAUTHENTICATED")
		})
	}

	rec := httptest.NewRecorder()
	guarded.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/users/me", nil))
	assertProblem(t, rec, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED")
	if allow := rec.Header().Get("Allow"); !strings.Contains(allow, http.MethodGet) {
		t.Fatalf("Allow = %q, want GET", allow)
	}
}

func TestProblems401403404405WithHeadersAndStableCodes(t *testing.T) {
	alice := testprincipals.WithMethod("alice", "jwt", "users.read", "users.write")
	auth := tokenAuth{tokens: map[string]security.Principal{"alice": alice}}
	clock := newTestClock()
	sessions := newSessionsWithTimeouts(t, clock.Now, time.Minute, time.Hour)
	voter := denyVoter{name: "leaky-voter-name"}
	decider := mustDecider(t, voter)
	guard := mustGuard(t, httpguard.Config{
		Authenticators: []security.Authenticator{
			challengeAuth{challenge: "Bearer"},
			challengeAuth{challenge: "Basic"},
			challengeAuth{challenge: "Bearer"},
			auth,
		},
		Decider:  decider,
		Sessions: sessions,
	})
	router := httpx.NewRouter(httpx.Config{})
	router.Use(guard.Middleware())
	called := 0
	h := func(w http.ResponseWriter, _ *http.Request) {
		called++
		w.WriteHeader(http.StatusOK)
	}
	addRoute(router, http.MethodGet, "/private", "private", h, "users.read")
	addRoute(router, http.MethodGet, "/readable", "readable", h, "users.write").RequirePermission("users.read")
	if sealErr := guard.Seal(router); sealErr != nil {
		t.Fatalf("Seal: %v", sealErr)
	}

	t.Run("401 missing credentials with ordered distinct challenges", func(t *testing.T) {
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/private", nil))
		assertProblem(t, rec, http.StatusUnauthorized, "UNAUTHENTICATED")
		if got, want := rec.Header().Values("WWW-Authenticate"), []string{"Bearer", "Basic"}; !slices.Equal(got, want) {
			t.Fatalf("WWW-Authenticate = %v, want %v", got, want)
		}
	})

	t.Run("401 bad bearer credentials", func(t *testing.T) {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/private", nil)
		req.Header.Set("Authorization", "Bearer wrong")
		router.ServeHTTP(rec, req)
		assertProblem(t, rec, http.StatusUnauthorized, "UNAUTHENTICATED")
	})

	t.Run("401 expired session", func(t *testing.T) {
		session, cookie := startSession(t, sessions, alice)
		_ = session
		clock.Advance(2 * time.Minute)
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/private", nil)
		req.AddCookie(cookie)
		router.ServeHTTP(rec, req)
		assertProblem(t, rec, http.StatusUnauthorized, "UNAUTHENTICATED")
	})

	t.Run("403 voter deny does not leak voter or permission", func(t *testing.T) {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/readable", nil)
		req.Header.Set("Authorization", "Bearer alice")
		router.ServeHTTP(rec, req)
		assertProblem(t, rec, http.StatusForbidden, "FORBIDDEN")
		body := rec.Body.String()
		for _, secret := range []string{"leaky-voter-name", "users.read", "users.write", "alice"} {
			if strings.Contains(body, secret) {
				t.Fatalf("403 body contains %q: %s", secret, body)
			}
		}
	})

	t.Run("403 voter error is forbidden", func(t *testing.T) {
		errVoter := security.NewVoterFunc("error-voter", func(context.Context, security.AccessRequest) (security.Vote, error) {
			return security.VoteAbstain, errors.New("secret-voter-error")
		})
		errorGuard := mustGuard(t, httpguard.Config{
			Authenticators: []security.Authenticator{auth},
			Decider:        mustDecider(t, errVoter),
		})
		errorRouter := httpx.NewRouter(httpx.Config{})
		errorRouter.Use(errorGuard.Middleware())
		addRoute(errorRouter, http.MethodGet, "/private", "private", h, "users.read")
		if err := errorGuard.Seal(errorRouter); err != nil {
			t.Fatalf("Seal: %v", err)
		}
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/private", nil)
		req.Header.Set("Authorization", "Bearer alice")
		errorRouter.ServeHTTP(rec, req)
		assertProblem(t, rec, http.StatusForbidden, "FORBIDDEN")
		if strings.Contains(rec.Body.String(), "secret-voter-error") || strings.Contains(rec.Body.String(), "error-voter") {
			t.Fatalf("403 body leaks voter detail: %s", rec.Body.String())
		}
	})

	t.Run("404 unknown path", func(t *testing.T) {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/missing", nil)
		req.Header.Set("Authorization", "Bearer alice")
		router.ServeHTTP(rec, req)
		assertProblem(t, rec, http.StatusNotFound, "NOT_FOUND")
	})

	t.Run("405 wrong method keeps Allow", func(t *testing.T) {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/private", nil)
		req.Header.Set("Authorization", "Bearer alice")
		router.ServeHTTP(rec, req)
		assertProblem(t, rec, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED")
		if allow := rec.Header().Get("Allow"); !strings.Contains(allow, http.MethodGet) {
			t.Fatalf("Allow = %q, want GET", allow)
		}
	})

	t.Run("500 authenticator error does not leak error text", func(t *testing.T) {
		errorGuard := mustGuard(t, httpguard.Config{
			Authenticators: []security.Authenticator{errorAuth{err: errors.New("super-secret-internal")}},
			Decider:        mustDecider(t, allowVoter{}),
		})
		errorRouter := httpx.NewRouter(httpx.Config{})
		errorRouter.Use(errorGuard.Middleware())
		addRoute(errorRouter, http.MethodGet, "/private", "private", h, "users.read")
		if err := errorGuard.Seal(errorRouter); err != nil {
			t.Fatalf("Seal: %v", err)
		}
		rec := httptest.NewRecorder()
		errorRouter.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/private", nil))
		assertProblem(t, rec, http.StatusInternalServerError, "INTERNAL_ERROR")
		if strings.Contains(rec.Body.String(), "super-secret-internal") {
			t.Fatalf("500 body leaks internal error: %s", rec.Body.String())
		}
	})

	if called != 0 {
		t.Fatalf("handlers ran %d times, want 0", called)
	}
}

func TestRateLimit429RetryAfterAnd503WhenStoreFull(t *testing.T) {
	clock := newTestClock()
	store, err := security.NewMemoryRateLimitStore(10)
	if err != nil {
		t.Fatal(err)
	}
	guard := mustGuard(t, httpguard.Config{
		Decider:        mustDecider(t, allowVoter{}),
		RateStore:      store,
		RateLimits:     map[string]security.RateLimit{"api": {Requests: 2, Window: time.Minute}},
		Now:            clock.Now,
		TrustedOrigins: nil,
	})
	router := httpx.NewRouter(httpx.Config{})
	router.Use(guard.Middleware())
	addRoute(router, http.MethodGet, "/limited", "limited", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}).RatePolicy("api")
	guard.Public("limited")
	if sealErr := guard.Seal(router); sealErr != nil {
		t.Fatalf("Seal: %v", sealErr)
	}

	for i := range 2 {
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/limited", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("request %d status = %d, want 200", i, rec.Code)
		}
	}
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/limited", nil))
	assertProblem(t, rec, http.StatusTooManyRequests, "RATE_LIMITED")
	if got := rec.Header().Get("Retry-After"); got != "60" {
		t.Fatalf("Retry-After = %q, want 60", got)
	}

	clock.Advance(30 * time.Second)
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/limited", nil))
	assertProblem(t, rec, http.StatusTooManyRequests, "RATE_LIMITED")
	if got := rec.Header().Get("Retry-After"); got != "30" {
		t.Fatalf("Retry-After after 30s = %q, want 30", got)
	}

	clock.Advance(30 * time.Second)
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/limited", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("request in new window status = %d, want 200; body = %s", rec.Code, rec.Body.String())
	}

	fullStore, err := security.NewMemoryRateLimitStore(1)
	if err != nil {
		t.Fatal(err)
	}
	fullGuard := mustGuard(t, httpguard.Config{
		Decider:    mustDecider(t, allowVoter{}),
		RateStore:  fullStore,
		RateLimits: map[string]security.RateLimit{"api": {Requests: 2, Window: time.Minute}},
		Now:        clock.Now,
	})
	fullRouter := httpx.NewRouter(httpx.Config{})
	fullRouter.Use(fullGuard.Middleware())
	addRoute(fullRouter, http.MethodGet, "/limited", "limited", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}).RatePolicy("api")
	fullGuard.Public("limited")
	if sealErr := fullGuard.Seal(fullRouter); sealErr != nil {
		t.Fatalf("Seal full: %v", sealErr)
	}
	rec = httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/limited", nil)
	req.RemoteAddr = "192.0.2.1:1000"
	fullRouter.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("first full-store request = %d, want 200", rec.Code)
	}
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/limited", nil)
	req.RemoteAddr = "192.0.2.2:1000"
	fullRouter.ServeHTTP(rec, req)
	assertProblem(t, rec, http.StatusServiceUnavailable, "RATE_LIMIT_UNAVAILABLE")
}

func TestRateLimitKeyPolicyPrincipalRemoteAndIgnoresForwardedFor(t *testing.T) {
	alice := testprincipals.WithMethod("alice", "jwt", "users.read")
	auth := tokenAuth{tokens: map[string]security.Principal{"alice": alice}}
	inner, err := security.NewMemoryRateLimitStore(10)
	if err != nil {
		t.Fatal(err)
	}
	store := &recordStore{inner: inner}
	guard := mustGuard(t, httpguard.Config{
		Authenticators: []security.Authenticator{auth},
		Decider:        mustDecider(t, allowVoter{}),
		RateStore:      store,
		RateLimits: map[string]security.RateLimit{
			"api":    {Requests: 5, Window: time.Minute},
			"public": {Requests: 5, Window: time.Minute},
		},
	})
	router := httpx.NewRouter(httpx.Config{})
	router.Use(guard.Middleware())
	addRoute(router, http.MethodGet, "/private", "private", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}, "users.read").RatePolicy("api")
	addRoute(router, http.MethodGet, "/public", "public", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}).RatePolicy("public")
	guard.Public("public")
	if sealErr := guard.Seal(router); sealErr != nil {
		t.Fatalf("Seal: %v", sealErr)
	}

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/private", nil)
	req.Header.Set("Authorization", "Bearer alice")
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("private status = %d", rec.Code)
	}

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/public", nil)
	req.RemoteAddr = "203.0.113.7:5555"
	req.Header.Set("X-Forwarded-For", "198.51.100.9")
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("public status = %d", rec.Code)
	}

	keys := store.recordedKeys()
	if len(keys) != 2 {
		t.Fatalf("recorded keys = %v, want 2", keys)
	}
	if !strings.Contains(keys[0], "api") || !strings.Contains(keys[0], "principal:alice") {
		t.Fatalf("private rate key = %q, want policy api and principal:alice", keys[0])
	}
	if !strings.Contains(keys[1], "public") || !strings.Contains(keys[1], "remote:203.0.113.7") {
		t.Fatalf("public rate key = %q, want policy public and remote:203.0.113.7", keys[1])
	}
	if strings.Contains(keys[1], "198.51.100.9") {
		t.Fatalf("rate key trusted X-Forwarded-For: %q", keys[1])
	}

	customInner, err := security.NewMemoryRateLimitStore(10)
	if err != nil {
		t.Fatal(err)
	}
	customStore := &recordStore{inner: customInner}
	customGuard := mustGuard(t, httpguard.Config{
		Authenticators: []security.Authenticator{auth},
		Decider:        mustDecider(t, allowVoter{}),
		RateStore:      customStore,
		RateLimits:     map[string]security.RateLimit{"api": {Requests: 5, Window: time.Minute}},
		RateKey: func(_ context.Context, req *http.Request, principal security.Principal) string {
			return "tenant:" + req.Header.Get("X-Tenant") + ":" + principal.ID()
		},
	})
	customRouter := httpx.NewRouter(httpx.Config{})
	customRouter.Use(customGuard.Middleware())
	addRoute(customRouter, http.MethodGet, "/private", "private", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}, "users.read").RatePolicy("api")
	if sealErr := customGuard.Seal(customRouter); sealErr != nil {
		t.Fatalf("Seal custom: %v", sealErr)
	}
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/private", nil)
	req.Header.Set("Authorization", "Bearer alice")
	req.Header.Set("X-Tenant", "acme")
	customRouter.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("custom status = %d", rec.Code)
	}
	customKeys := customStore.recordedKeys()
	if len(customKeys) != 1 || !strings.Contains(customKeys[0], "api") || !strings.Contains(customKeys[0], "tenant:acme:alice") {
		t.Fatalf("custom rate keys = %v, want policy and tenant:acme:alice", customKeys)
	}
}

func TestCrossOriginLoginAndPreflight(t *testing.T) {
	guard := mustGuard(t, httpguard.Config{
		Decider:        mustDecider(t, allowVoter{}),
		TrustedOrigins: []string{"https://partner.example"},
	})
	router := httpx.NewRouter(httpx.Config{
		CORS: httpx.CORSPolicy{
			AllowedOrigins:   []string{"https://app.example"},
			AllowedMethods:   []string{http.MethodPost},
			AllowedHeaders:   []string{"Content-Type", "X-CSRF-Token"},
			AllowCredentials: true,
		},
	})
	router.Use(guard.Middleware())
	called := 0
	addRoute(router, http.MethodPost, "/login", "users.login", func(w http.ResponseWriter, _ *http.Request) {
		called++
		w.WriteHeader(http.StatusOK)
	})
	guard.Public("users.login")
	if sealErr := guard.Seal(router); sealErr != nil {
		t.Fatalf("Seal: %v", sealErr)
	}

	preflight := httptest.NewRequest(http.MethodOptions, "/login", nil)
	preflight.Header.Set("Origin", "https://app.example")
	preflight.Header.Set("Access-Control-Request-Method", http.MethodPost)
	preflight.Header.Set("Access-Control-Request-Headers", "Content-Type, X-CSRF-Token")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, preflight)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("allowed preflight status = %d, want 204", rec.Code)
	}
	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "https://app.example" {
		t.Fatalf("preflight ACAO = %q", got)
	}
	if called != 0 {
		t.Fatalf("preflight ran the login handler")
	}

	wrongPreflight := httptest.NewRequest(http.MethodOptions, "/login", nil)
	wrongPreflight.Header.Set("Origin", "https://evil.example")
	wrongPreflight.Header.Set("Access-Control-Request-Method", http.MethodPost)
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, wrongPreflight)
	if rec.Code == http.StatusNoContent || rec.Code == http.StatusOK {
		t.Fatalf("wrong-origin preflight status = %d, want no route access", rec.Code)
	}
	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "" {
		t.Fatalf("wrong-origin preflight ACAO = %q, want empty", got)
	}
	if called != 0 {
		t.Fatalf("wrong-origin preflight ran the login handler")
	}

	crossSite := httptest.NewRequest(http.MethodPost, "/login", nil)
	crossSite.Header.Set("Origin", "https://evil.example")
	crossSite.Header.Set("Sec-Fetch-Site", "cross-site")
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, crossSite)
	assertProblem(t, rec, http.StatusForbidden, "CSRF_FAILED")
	if called != 0 {
		t.Fatalf("cross-site login ran the login handler")
	}

	sameSite := httptest.NewRequest(http.MethodPost, "/login", nil)
	sameSite.Header.Set("Sec-Fetch-Site", "same-site")
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, sameSite)
	assertProblem(t, rec, http.StatusForbidden, "CSRF_FAILED")

	trusted := httptest.NewRequest(http.MethodPost, "/login", nil)
	trusted.Header.Set("Origin", "https://partner.example")
	trusted.Header.Set("Sec-Fetch-Site", "cross-site")
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, trusted)
	if rec.Code != http.StatusOK {
		t.Fatalf("trusted-origin login status = %d, want 200; body = %s", rec.Code, rec.Body.String())
	}
	if called != 1 {
		t.Fatalf("login handler called %d times, want 1", called)
	}

	plain := httptest.NewRequest(http.MethodPost, "/login", nil)
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, plain)
	if rec.Code != http.StatusOK {
		t.Fatalf("plain login status = %d, want 200", rec.Code)
	}
}

func TestSessionCookieAttributesSignInRotationAndSignOut(t *testing.T) {
	type userResponse struct {
		User string `json:"user"`
	}
	clock := newTestClock()
	sessions := newSessions(t, clock.Now)
	alice := testprincipals.WithMethod("alice", "password")
	guard := mustGuard(t, httpguard.Config{
		Decider:  mustDecider(t, allowVoter{}),
		Sessions: sessions,
		Now:      clock.Now,
	})
	router := httpx.NewRouter(httpx.Config{})
	router.Use(guard.Middleware())
	var (
		signInSession security.Session
		signInErr     error
		signOutErr    error
	)
	router.Post("/login", func(ctx context.Context, _ struct{}) (userResponse, error) {
		signInSession, signInErr = guard.SignIn(ctx, alice)
		if signInErr != nil {
			return userResponse{}, signInErr
		}
		return userResponse{User: signInSession.Principal.ID()}, nil
	}).Name("users.login")
	router.Post("/logout", func(ctx context.Context, _ struct{}) (userResponse, error) {
		signOutErr = guard.SignOut(ctx)
		if signOutErr != nil {
			return userResponse{}, signOutErr
		}
		return userResponse{User: "bye"}, nil
	}).Name("users.logout")
	guard.Public("users.login", "users.logout")
	if sealErr := guard.Seal(router); sealErr != nil {
		t.Fatalf("Seal: %v", sealErr)
	}

	loginRec := httptest.NewRecorder()
	router.ServeHTTP(loginRec, httptest.NewRequest(http.MethodPost, "/login", nil))
	if loginRec.Code != http.StatusOK || signInErr != nil {
		t.Fatalf("first login status = %d err = %v", loginRec.Code, signInErr)
	}
	session1 := signInSession
	cookies := loginRec.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("SignIn set %d cookies, want 1", len(cookies))
	}
	cookie1 := cookies[0]
	wantSecureCookie := "__Host-session"
	if cookie1.Name != wantSecureCookie || httpguard.SecureCookieName != wantSecureCookie {
		t.Fatalf("cookie name = %q, want %q", cookie1.Name, wantSecureCookie)
	}
	if !cookie1.Secure || !cookie1.HttpOnly || cookie1.SameSite != http.SameSiteLaxMode || cookie1.Path != "/" || cookie1.Domain != "" {
		t.Fatalf("cookie attributes = %+v", cookie1)
	}
	if !cookie1.Expires.Equal(session1.ExpiresAt) {
		t.Fatalf("cookie Expires = %v, want %v", cookie1.Expires, session1.ExpiresAt)
	}
	oldID, err := security.ParseSessionID(cookie1.Value)
	if err != nil {
		t.Fatalf("cookie session ID: %v", err)
	}

	signInSession = security.Session{}
	signInErr = nil
	rec := httptest.NewRecorder()
	oldReq := httptest.NewRequest(http.MethodPost, "/login", nil)
	oldReq.AddCookie(cookie1)
	router.ServeHTTP(rec, oldReq)
	if rec.Code != http.StatusOK || signInErr != nil {
		t.Fatalf("second login status = %d err = %v", rec.Code, signInErr)
	}
	session2 := signInSession
	cookies = rec.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("second SignIn set %d cookies", len(cookies))
	}
	cookie2 := cookies[0]
	if cookie2.Value == cookie1.Value {
		t.Fatal("SignIn reused the old session ID")
	}
	if _, authErr := sessions.Authenticate(context.Background(), oldID); !errors.Is(authErr, security.ErrSessionNotFound) {
		t.Fatalf("old session Authenticate error = %v, want ErrSessionNotFound", authErr)
	}
	newID, err := security.ParseSessionID(cookie2.Value)
	if err != nil {
		t.Fatalf("new cookie session ID: %v", err)
	}
	if _, authErr := sessions.Authenticate(context.Background(), newID); authErr != nil {
		t.Fatalf("new session Authenticate: %v", authErr)
	}

	signOutRec := httptest.NewRecorder()
	signOutReq := httptest.NewRequest(http.MethodPost, "/logout", nil)
	signOutReq.AddCookie(cookie2)
	router.ServeHTTP(signOutRec, signOutReq)
	if signOutRec.Code != http.StatusOK || signOutErr != nil {
		t.Fatalf("logout status = %d err = %v", signOutRec.Code, signOutErr)
	}
	if _, authErr := sessions.Authenticate(context.Background(), newID); !errors.Is(authErr, security.ErrSessionNotFound) {
		t.Fatalf("revoked session Authenticate error = %v, want ErrSessionNotFound", authErr)
	}
	outCookies := signOutRec.Result().Cookies()
	if len(outCookies) != 1 {
		t.Fatalf("SignOut set %d cookies", len(outCookies))
	}
	expired := outCookies[0]
	if expired.Name != httpguard.SecureCookieName || expired.Value != "" || expired.MaxAge != -1 ||
		!expired.Expires.Before(clock.Now()) || expired.Path != "/" || !expired.HttpOnly || !expired.Secure {
		t.Fatalf("expired cookie = %+v", expired)
	}
	if session2.ExpiresAt.IsZero() {
		t.Fatal("SignIn returned zero session")
	}

	insecure := mustGuard(t, httpguard.Config{
		Decider:  mustDecider(t, allowVoter{}),
		Sessions: sessions,
		AllowInsecureCookiesForLocalDevelopmentOnly: true,
		Now: clock.Now,
	})
	insecureRouter := httpx.NewRouter(httpx.Config{})
	insecureRouter.Use(insecure.Middleware())
	var (
		localSession security.Session
		localErr     error
	)
	insecureRouter.Post("/login", func(ctx context.Context, _ struct{}) (userResponse, error) {
		localSession, localErr = insecure.SignIn(ctx, alice)
		if localErr != nil {
			return userResponse{}, localErr
		}
		return userResponse{User: localSession.Principal.ID()}, nil
	}).Name("users.login")
	insecure.Public("users.login")
	if sealErr := insecure.Seal(insecureRouter); sealErr != nil {
		t.Fatalf("Seal insecure: %v", sealErr)
	}
	rec = httptest.NewRecorder()
	insecureRouter.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/login", nil))
	if rec.Code != http.StatusOK || localErr != nil {
		t.Fatalf("local login status = %d err = %v", rec.Code, localErr)
	}
	localCookies := rec.Result().Cookies()
	if len(localCookies) != 1 {
		t.Fatalf("local SignIn set %d cookies, want 1", len(localCookies))
	}
	localCookie := localCookies[0]
	wantLocalCookie := "session"
	if localCookie.Name != wantLocalCookie || httpguard.InsecureLocalDevelopmentCookieName != wantLocalCookie {
		t.Fatalf("local cookie name = %q, want %q", localCookie.Name, wantLocalCookie)
	}
	if localCookie.Secure || !localCookie.HttpOnly || localCookie.SameSite != http.SameSiteLaxMode || localCookie.Path != "/" || localCookie.Domain != "" {
		t.Fatalf("local cookie attributes = %+v", localCookie)
	}

	noSessions := mustGuard(t, httpguard.Config{Decider: mustDecider(t, allowVoter{})})
	noSessionRouter := httpx.NewRouter(httpx.Config{})
	noSessionRouter.Use(noSessions.Middleware())
	var (
		noSignInErr  error
		noSignOutErr error
	)
	noSessionRouter.Post("/login", func(ctx context.Context, _ struct{}) (userResponse, error) {
		_, noSignInErr = noSessions.SignIn(ctx, alice)
		return userResponse{}, nil
	}).Name("users.login")
	noSessionRouter.Post("/logout", func(ctx context.Context, _ struct{}) (userResponse, error) {
		noSignOutErr = noSessions.SignOut(ctx)
		return userResponse{}, nil
	}).Name("users.logout")
	noSessions.Public("users.login", "users.logout")
	if sealErr := noSessions.Seal(noSessionRouter); sealErr != nil {
		t.Fatalf("Seal no sessions: %v", sealErr)
	}
	rec = httptest.NewRecorder()
	noSessionRouter.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/login", nil))
	if !errors.Is(noSignInErr, httpguard.ErrSessionsNotConfigured) {
		t.Fatalf("SignIn without sessions error = %v, want ErrSessionsNotConfigured", noSignInErr)
	}
	rec = httptest.NewRecorder()
	noSessionRouter.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/logout", nil))
	if !errors.Is(noSignOutErr, httpguard.ErrSessionsNotConfigured) {
		t.Fatalf("SignOut without sessions error = %v, want ErrSessionsNotConfigured", noSignOutErr)
	}
}

func TestCookieSessionCSRFTokenAndBodyPreservation(t *testing.T) {
	clock := newTestClock()
	sessions := newSessions(t, clock.Now)
	alice := testprincipals.WithMethod("alice", "password", "records.write")
	auth := tokenAuth{tokens: map[string]security.Principal{"alice": alice}}
	guard := mustGuard(t, httpguard.Config{
		Authenticators: []security.Authenticator{auth},
		Decider:        mustDecider(t, allowVoter{}),
		Sessions:       sessions,
		MaxFormBytes:   1024,
		Now:            clock.Now,
	})
	router := httpx.NewRouter(httpx.Config{})
	router.Use(guard.Middleware())

	var (
		profileCalls  int
		accountCalls  int
		seenPrincipal security.Principal
		seenSession   security.Session
		hasSession    bool
		seenFieldName string
		seenFieldVal  string
		seenBody      string
		seenLength    int64
	)
	addRoute(router, http.MethodGet, "/profile", "profile", func(w http.ResponseWriter, req *http.Request) {
		profileCalls++
		seenPrincipal, _ = security.PrincipalFromContext(req.Context())
		seenSession, hasSession = httpguard.SessionFromContext(req.Context())
		seenFieldName, seenFieldVal = guard.CSRFFormField(req.Context())
		w.WriteHeader(http.StatusOK)
	})
	addRoute(router, http.MethodPost, "/account", "account", func(w http.ResponseWriter, req *http.Request) {
		accountCalls++
		seenPrincipal, _ = security.PrincipalFromContext(req.Context())
		seenSession, hasSession = httpguard.SessionFromContext(req.Context())
		raw, err := io.ReadAll(req.Body)
		if err != nil {
			http.Error(w, "read", http.StatusInternalServerError)
			return
		}
		seenBody = string(raw)
		seenLength = req.ContentLength
		w.WriteHeader(http.StatusOK)
	})
	addRoute(router, http.MethodPost, "/records", "records", func(w http.ResponseWriter, _ *http.Request) {
		accountCalls++
		w.WriteHeader(http.StatusOK)
	}, "records.write")
	guard.SignedIn("profile", "account")
	if sealErr := guard.Seal(router); sealErr != nil {
		t.Fatalf("Seal: %v", sealErr)
	}

	session, cookie := startSession(t, sessions, alice)
	token := session.CSRFToken.Encode()

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/profile", nil)
	req.AddCookie(cookie)
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("profile status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if profileCalls != 1 || seenPrincipal.ID() != "alice" || !hasSession || !seenSession.CSRFToken.Equal(session.CSRFToken) {
		t.Fatalf("profile context principal=%q session=%v hasSession=%v", seenPrincipal.ID(), seenSession.CSRFToken, hasSession)
	}
	if seenFieldName != httpguard.DefaultCSRFFormField || seenFieldVal != token {
		t.Fatalf("CSRFFormField = %q%q, want %q%q", seenFieldName, seenFieldVal, httpguard.DefaultCSRFFormField, token)
	}

	noCookieRec := httptest.NewRecorder()
	router.ServeHTTP(noCookieRec, httptest.NewRequest(http.MethodGet, "/profile", nil))
	assertProblem(t, noCookieRec, http.StatusUnauthorized, "UNAUTHENTICATED")

	req = httptest.NewRequest(http.MethodGet, "/", nil)
	if _, value := guard.CSRFFormField(req.Context()); value != "" {
		t.Fatalf("CSRFFormField without session value = %q, want empty", value)
	}
	if name, _ := guard.CSRFFormField(req.Context()); name != httpguard.DefaultCSRFFormField {
		t.Fatalf("CSRFFormField without session name = %q", name)
	}

	refused := []struct {
		name   string
		header string
	}{
		{name: "no token", header: ""},
		{name: "malformed token", header: "not-a-token"},
		{name: "wrong token", header: strings.Repeat("A", 43)},
	}
	for _, tc := range refused {
		t.Run(tc.name, func(t *testing.T) {
			caseRec := httptest.NewRecorder()
			caseReq := httptest.NewRequest(http.MethodPost, "/account", nil)
			caseReq.AddCookie(cookie)
			if tc.header != "" {
				caseReq.Header.Set(httpguard.DefaultCSRFHeader, tc.header)
			}
			router.ServeHTTP(caseRec, caseReq)
			assertProblem(t, caseRec, http.StatusForbidden, "CSRF_FAILED")
		})
	}
	if accountCalls != 0 {
		t.Fatalf("account handler ran %d times on refused CSRF, want 0", accountCalls)
	}

	otherSession, _ := startSession(t, sessions, alice)
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/account", nil)
	req.AddCookie(cookie)
	req.Header.Set(httpguard.DefaultCSRFHeader, otherSession.CSRFToken.Encode())
	router.ServeHTTP(rec, req)
	assertProblem(t, rec, http.StatusForbidden, "CSRF_FAILED")
	if accountCalls != 0 {
		t.Fatalf("account handler ran on another session's token")
	}

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/account", nil)
	req.AddCookie(cookie)
	req.Header.Set(httpguard.DefaultCSRFHeader, token)
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("header token status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if accountCalls != 1 || seenPrincipal.ID() != "alice" || !hasSession || !seenSession.CSRFToken.Equal(session.CSRFToken) {
		t.Fatalf("header token handler context principal=%q hasSession=%v", seenPrincipal.ID(), hasSession)
	}

	urlBody := "note=hello&_csrf=" + token + "&extra=world"
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/account", strings.NewReader(urlBody))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(cookie)
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("form token status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if seenBody != urlBody || seenLength != int64(len(urlBody)) {
		t.Fatalf("handler body = %q len=%d, want %q len=%d", seenBody, seenLength, urlBody, len(urlBody))
	}

	var multipartBody bytes.Buffer
	writer := multipart.NewWriter(&multipartBody)
	if err := writer.WriteField("note", "hello from multipart"); err != nil {
		t.Fatal(err)
	}
	if err := writer.WriteField(httpguard.DefaultCSRFFormField, token); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	mediaType, params, err := mime.ParseMediaType(writer.FormDataContentType())
	if err != nil || mediaType != "multipart/form-data" {
		t.Fatalf("multipart content type: %v %v", mediaType, err)
	}
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/account", bytes.NewReader(multipartBody.Bytes()))
	req.Header.Set("Content-Type", writer.FormDataContentType())
	req.AddCookie(cookie)
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("multipart token status = %d, body = %s; boundary=%q", rec.Code, rec.Body.String(), params["boundary"])
	}
	if seenBody != multipartBody.String() || seenLength != int64(multipartBody.Len()) {
		t.Fatalf("multipart body restored len=%d want %d", seenLength, multipartBody.Len())
	}

	oversized := "note=" + strings.Repeat("a", 1500)
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/account", strings.NewReader(oversized))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(cookie)
	beforeCalls := accountCalls
	router.ServeHTTP(rec, req)
	assertProblem(t, rec, http.StatusRequestEntityTooLarge, "REQUEST_ENTITY_TOO_LARGE")
	if accountCalls != beforeCalls {
		t.Fatalf("oversized form reached the handler")
	}

	// The permission route also requires CSRF for a cookie session and checks
	// the cookie token before the permission decision.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/records", nil)
	req.AddCookie(cookie)
	router.ServeHTTP(rec, req)
	assertProblem(t, rec, http.StatusForbidden, "CSRF_FAILED")
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/records", nil)
	req.AddCookie(cookie)
	req.Header.Set(httpguard.DefaultCSRFHeader, token)
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("cookie permission POST status = %d, body = %s", rec.Code, rec.Body.String())
	}
}

func TestCustomCSRFNamesAndCookiePermissionDenied(t *testing.T) {
	sessions := newSessions(t, time.Now)
	alice := testprincipals.WithMethod("alice", "password", "records.write")
	guard := mustGuard(t, httpguard.Config{
		Decider:       mustDecider(t, denyVoter{name: "deny"}),
		Sessions:      sessions,
		CSRFHeader:    "X-Custom-CSRF",
		CSRFFormField: "csrf_token",
	})
	router := httpx.NewRouter(httpx.Config{})
	router.Use(guard.Middleware())
	var fieldName, fieldValue string
	addRoute(router, http.MethodPost, "/records", "records", func(w http.ResponseWriter, req *http.Request) {
		fieldName, fieldValue = guard.CSRFFormField(req.Context())
		w.WriteHeader(http.StatusOK)
	}, "records.write")
	if sealErr := guard.Seal(router); sealErr != nil {
		t.Fatalf("Seal: %v", sealErr)
	}
	session, cookie := startSession(t, sessions, alice)
	token := session.CSRFToken.Encode()

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/records", nil)
	req.AddCookie(cookie)
	req.Header.Set(httpguard.DefaultCSRFHeader, token)
	router.ServeHTTP(rec, req)
	assertProblem(t, rec, http.StatusForbidden, "CSRF_FAILED")

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/records", nil)
	req.AddCookie(cookie)
	req.Header.Set("X-Custom-CSRF", token)
	router.ServeHTTP(rec, req)
	assertProblem(t, rec, http.StatusForbidden, "FORBIDDEN")
	if fieldName != "" || fieldValue != "" {
		t.Fatalf("denied handler ran and saw field %q=%q", fieldName, fieldValue)
	}

	allowSessions := newSessions(t, time.Now)
	allowGuard := mustGuard(t, httpguard.Config{
		Decider:       mustDecider(t, allowVoter{}),
		Sessions:      allowSessions,
		CSRFHeader:    "X-Custom-CSRF",
		CSRFFormField: "csrf_token",
	})
	allowRouter := httpx.NewRouter(httpx.Config{})
	allowRouter.Use(allowGuard.Middleware())
	addRoute(allowRouter, http.MethodPost, "/records", "records", func(w http.ResponseWriter, req *http.Request) {
		fieldName, fieldValue = allowGuard.CSRFFormField(req.Context())
		w.WriteHeader(http.StatusOK)
	}, "records.write")
	if sealErr := allowGuard.Seal(allowRouter); sealErr != nil {
		t.Fatalf("Seal allow: %v", sealErr)
	}
	allowSession, allowCookie := startSession(t, allowSessions, alice)
	allowToken := allowSession.CSRFToken.Encode()
	formBody := "csrf_token=" + allowToken + "&note=ok"
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/records", strings.NewReader(formBody))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(allowCookie)
	allowRouter.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("custom form token status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if fieldName != "csrf_token" || fieldValue != allowToken {
		t.Fatalf("custom CSRFFormField = %q=%q", fieldName, fieldValue)
	}
}

func TestBearerWinsOverCookieAndInvalidBearerIsNotRescued(t *testing.T) {
	sessions := newSessions(t, time.Now)
	alice := testprincipals.WithMethod("alice", "password", "records.write")
	bob := testprincipals.WithMethod("bob", "jwt", "records.write")
	auth := tokenAuth{tokens: map[string]security.Principal{"bob": bob}}
	guard := mustGuard(t, httpguard.Config{
		Authenticators: []security.Authenticator{auth},
		Decider:        mustDecider(t, allowVoter{}),
		Sessions:       sessions,
	})
	router := httpx.NewRouter(httpx.Config{})
	router.Use(guard.Middleware())
	var calls int
	var seenID string
	var hasSession bool
	addRoute(router, http.MethodPost, "/account", "account", func(w http.ResponseWriter, req *http.Request) {
		calls++
		principal, _ := security.PrincipalFromContext(req.Context())
		seenID = principal.ID()
		_, hasSession = httpguard.SessionFromContext(req.Context())
		w.WriteHeader(http.StatusOK)
	})
	guard.SignedIn("account")
	if sealErr := guard.Seal(router); sealErr != nil {
		t.Fatalf("Seal: %v", sealErr)
	}
	session, cookie := startSession(t, sessions, alice)

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/account", nil)
	req.AddCookie(cookie)
	req.Header.Set("Authorization", "Bearer bob")
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("bearer+cookie status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if seenID != "bob" || hasSession {
		t.Fatalf("bearer precedence principal=%q hasSession=%v, want bob without cookie session", seenID, hasSession)
	}
	if calls != 1 {
		t.Fatalf("handler calls = %d, want 1", calls)
	}

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/account", nil)
	req.AddCookie(cookie)
	req.Header.Set("Authorization", "Bearer not-valid")
	req.Header.Set(httpguard.DefaultCSRFHeader, session.CSRFToken.Encode())
	router.ServeHTTP(rec, req)
	assertProblem(t, rec, http.StatusUnauthorized, "UNAUTHENTICATED")
	if calls != 1 {
		t.Fatalf("invalid bearer rescued by cookie; handler calls = %d", calls)
	}
}

//nolint:govet // fieldalignment: test helper.
type guardErrorRecord struct {
	err   error
	route string
	ctx   context.Context
}

//nolint:govet // fieldalignment: test helper.
type guardErrorRecorder struct {
	mu      sync.Mutex
	records []guardErrorRecord
}

func (r *guardErrorRecorder) record(ctx context.Context, route string, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.records = append(r.records, guardErrorRecord{ctx: ctx, route: route, err: err})
}

func (r *guardErrorRecorder) snapshot() []guardErrorRecord {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.records)
}

type failingRateStore struct {
	err error
}

func (s failingRateStore) Allow(context.Context, string, security.RateLimit, time.Time) (security.RateResult, error) {
	return security.RateResult{}, s.err
}

type failingGetSessionStore struct {
	*security.MemorySessionStore
	getErr error
	mu     sync.Mutex
}

func (s *failingGetSessionStore) fail(err error) {
	s.mu.Lock()
	s.getErr = err
	s.mu.Unlock()
}

func (s *failingGetSessionStore) Get(ctx context.Context, key security.SessionKey) (security.Session, bool, error) {
	s.mu.Lock()
	err := s.getErr
	s.mu.Unlock()
	if err != nil {
		return security.Session{}, false, err
	}
	return s.MemorySessionStore.Get(ctx, key)
}

func TestGuardOnErrorReceivesInternalErrorsAndNotRefusals(t *testing.T) {
	alice := testprincipals.WithMethod("alice", "jwt", "users.read")
	authError := errors.New("authenticator-down")
	t.Run("sign-in error", func(t *testing.T) {
		recorder := &guardErrorRecorder{}
		guard := mustGuard(t, httpguard.Config{
			Authenticators: []security.Authenticator{errorAuth{err: authError}},
			Decider:        mustDecider(t, allowVoter{}),
			OnError:        recorder.record,
		})
		router := httpx.NewRouter(httpx.Config{})
		router.Use(guard.Middleware())
		addRoute(router, http.MethodGet, "/private", "private", func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}, "users.read")
		if sealErr := guard.Seal(router); sealErr != nil {
			t.Fatal(sealErr)
		}
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/private", nil))
		assertProblem(t, rec, http.StatusInternalServerError, "INTERNAL_ERROR")
		records := recorder.snapshot()
		if len(records) != 1 || records[0].route != "private" || !errors.Is(records[0].err, authError) {
			t.Fatalf("OnError records = %+v, want one sign-in error for private", records)
		}
	})

	t.Run("session store error", func(t *testing.T) {
		recorder := &guardErrorRecorder{}
		inner, err := security.NewMemorySessionStore(8)
		if err != nil {
			t.Fatal(err)
		}
		store := &failingGetSessionStore{MemorySessionStore: inner}
		sessions, err := security.NewSessions(security.SessionConfig{Store: store})
		if err != nil {
			t.Fatal(err)
		}
		guard := mustGuard(t, httpguard.Config{
			Decider:  mustDecider(t, allowVoter{}),
			Sessions: sessions,
			OnError:  recorder.record,
		})
		router := httpx.NewRouter(httpx.Config{})
		router.Use(guard.Middleware())
		addRoute(router, http.MethodGet, "/private", "private", func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}, "users.read")
		if sealErr := guard.Seal(router); sealErr != nil {
			t.Fatal(sealErr)
		}
		_, cookie := startSession(t, sessions, alice)
		storeErr := errors.New("session-store-down")
		store.fail(storeErr)
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/private", nil)
		req.AddCookie(cookie)
		router.ServeHTTP(rec, req)
		assertProblem(t, rec, http.StatusInternalServerError, "INTERNAL_ERROR")
		records := recorder.snapshot()
		if len(records) != 1 || records[0].route != "private" || !errors.Is(records[0].err, storeErr) {
			t.Fatalf("OnError records = %+v, want one session store error for private", records)
		}
		if strings.Contains(rec.Body.String(), "session-store-down") {
			t.Fatalf("response leaks store error: %s", rec.Body.String())
		}
	})

	t.Run("rate store error", func(t *testing.T) {
		recorder := &guardErrorRecorder{}
		rateErr := errors.New("rate-store-down")
		guard := mustGuard(t, httpguard.Config{
			Decider:    mustDecider(t, allowVoter{}),
			RateStore:  failingRateStore{err: rateErr},
			RateLimits: map[string]security.RateLimit{"api": {Requests: 1, Window: time.Minute}},
			OnError:    recorder.record,
		})
		router := httpx.NewRouter(httpx.Config{})
		router.Use(guard.Middleware())
		addRoute(router, http.MethodGet, "/limited", "limited", func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}).RatePolicy("api")
		guard.Public("limited")
		if sealErr := guard.Seal(router); sealErr != nil {
			t.Fatal(sealErr)
		}
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/limited", nil))
		assertProblem(t, rec, http.StatusServiceUnavailable, "RATE_LIMIT_UNAVAILABLE")
		records := recorder.snapshot()
		if len(records) != 1 || records[0].route != "limited" || !errors.Is(records[0].err, rateErr) {
			t.Fatalf("OnError records = %+v, want one rate store error for limited", records)
		}
	})

	t.Run("voter error", func(t *testing.T) {
		recorder := &guardErrorRecorder{}
		voterErr := errors.New("voter-down")
		auth := tokenAuth{tokens: map[string]security.Principal{"alice": alice}}
		guard := mustGuard(t, httpguard.Config{
			Authenticators: []security.Authenticator{auth},
			Decider: mustDecider(t, security.NewVoterFunc("broken", func(context.Context, security.AccessRequest) (security.Vote, error) {
				return security.VoteAbstain, voterErr
			})),
			OnError: recorder.record,
		})
		router := httpx.NewRouter(httpx.Config{})
		router.Use(guard.Middleware())
		addRoute(router, http.MethodGet, "/private", "private", func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}, "users.read")
		if sealErr := guard.Seal(router); sealErr != nil {
			t.Fatal(sealErr)
		}
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/private", nil)
		req.Header.Set("Authorization", "Bearer alice")
		router.ServeHTTP(rec, req)
		assertProblem(t, rec, http.StatusForbidden, "FORBIDDEN")
		records := recorder.snapshot()
		if len(records) != 1 || records[0].route != "private" || !errors.Is(records[0].err, voterErr) {
			t.Fatalf("OnError records = %+v, want one voter error for private", records)
		}
	})

	t.Run("late route error", func(t *testing.T) {
		recorder := &guardErrorRecorder{}
		guard := mustGuard(t, httpguard.Config{
			Decider: mustDecider(t, allowVoter{}),
			OnError: recorder.record,
		})
		router := httpx.NewRouter(httpx.Config{})
		router.Use(guard.Middleware())
		addRoute(router, http.MethodGet, "/health", "health", func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		})
		guard.Public("health")
		if sealErr := guard.Seal(router); sealErr != nil {
			t.Fatal(sealErr)
		}
		addRoute(router, http.MethodGet, "/late", "late", func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		})
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/late", nil))
		assertProblem(t, rec, http.StatusServiceUnavailable, "GUARD_ROUTES_CHANGED")
		records := recorder.snapshot()
		if len(records) != 1 || !errors.Is(records[0].err, httpguard.ErrRoutesChanged) {
			t.Fatalf("OnError records = %+v, want one late-route error", records)
		}
	})

	t.Run("refused requests are not errors", func(t *testing.T) {
		recorder := &guardErrorRecorder{}
		auth := tokenAuth{tokens: map[string]security.Principal{"alice": alice}}
		guard := mustGuard(t, httpguard.Config{
			Authenticators: []security.Authenticator{auth},
			Decider:        mustDecider(t, denyVoter{name: "deny"}),
			OnError:        recorder.record,
		})
		router := httpx.NewRouter(httpx.Config{})
		router.Use(guard.Middleware())
		addRoute(router, http.MethodGet, "/private", "private", func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}, "users.read")
		if sealErr := guard.Seal(router); sealErr != nil {
			t.Fatal(sealErr)
		}

		unauth := httptest.NewRecorder()
		router.ServeHTTP(unauth, httptest.NewRequest(http.MethodGet, "/private", nil))
		assertProblem(t, unauth, http.StatusUnauthorized, "UNAUTHENTICATED")

		badCreds := httptest.NewRecorder()
		badReq := httptest.NewRequest(http.MethodGet, "/private", nil)
		badReq.Header.Set("Authorization", "Bearer wrong")
		router.ServeHTTP(badCreds, badReq)
		assertProblem(t, badCreds, http.StatusUnauthorized, "UNAUTHENTICATED")

		forbidden := httptest.NewRecorder()
		allowedReq := httptest.NewRequest(http.MethodGet, "/private", nil)
		allowedReq.Header.Set("Authorization", "Bearer alice")
		router.ServeHTTP(forbidden, allowedReq)
		assertProblem(t, forbidden, http.StatusForbidden, "FORBIDDEN")

		notFound := httptest.NewRecorder()
		router.ServeHTTP(notFound, httptest.NewRequest(http.MethodGet, "/missing", nil))
		assertProblem(t, notFound, http.StatusNotFound, "NOT_FOUND")

		if records := recorder.snapshot(); len(records) != 0 {
			t.Fatalf("OnError called for refused requests: %+v", records)
		}
	})
}

type countingSessionStore struct {
	*security.MemorySessionStore
	gets    atomic.Int64
	updates atomic.Int64
}

func (s *countingSessionStore) Get(ctx context.Context, key security.SessionKey) (security.Session, bool, error) {
	s.gets.Add(1)
	return s.MemorySessionStore.Get(ctx, key)
}

func (s *countingSessionStore) Update(ctx context.Context, key security.SessionKey, session security.Session) (bool, error) {
	s.updates.Add(1)
	return s.MemorySessionStore.Update(ctx, key, session)
}

func TestRateLimitKeyIPv6PrefixAndIPv4Mapped(t *testing.T) {
	inner, err := security.NewMemoryRateLimitStore(10)
	if err != nil {
		t.Fatal(err)
	}
	store := &recordStore{inner: inner}
	guard := mustGuard(t, httpguard.Config{
		Decider:    mustDecider(t, allowVoter{}),
		RateStore:  store,
		RateLimits: map[string]security.RateLimit{"public": {Requests: 100, Window: time.Minute}},
	})
	router := httpx.NewRouter(httpx.Config{})
	router.Use(guard.Middleware())
	addRoute(router, http.MethodGet, "/public", "public", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}).RatePolicy("public")
	guard.Public("public")
	if sealErr := guard.Seal(router); sealErr != nil {
		t.Fatal(sealErr)
	}
	remotes := []string{
		"[2001:db8:1:2:aaaa:bbbb:cccc:dddd]:1234",
		"[2001:db8:1:2:1111:2222:3333:4444]:5555",
		"[2001:db8:1:3::1]:1234",
		"[::ffff:192.0.2.1]:1234",
		"192.0.2.1:9999",
	}
	for _, remote := range remotes {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/public", nil)
		req.RemoteAddr = remote
		router.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("request from %s status = %d", remote, rec.Code)
		}
	}
	keys := store.recordedKeys()
	want := []string{
		"public:remote:2001:db8:1:2::/64",
		"public:remote:2001:db8:1:2::/64",
		"public:remote:2001:db8:1:3::/64",
		"public:remote:192.0.2.1",
		"public:remote:192.0.2.1",
	}
	if !slices.Equal(keys, want) {
		t.Fatalf("rate keys = %v, want %v", keys, want)
	}
}

func TestPublicRouteIdentifyVisitor(t *testing.T) {
	alice := testprincipals.WithMethod("alice", "password", "records.read")
	auth := tokenAuth{tokens: map[string]security.Principal{"alice": alice}}

	t.Run("valid cookie identifies principal and session", func(t *testing.T) {
		clock := newTestClock()
		sessions := newSessions(t, clock.Now)
		guard := mustGuard(t, httpguard.Config{
			Authenticators: []security.Authenticator{auth},
			Decider:        mustDecider(t, allowVoter{}),
			Sessions:       sessions,
			Now:            clock.Now,
		})
		router := httpx.NewRouter(httpx.Config{})
		router.Use(guard.Middleware())
		var seenID, fieldName, fieldValue string
		var seenSession security.Session
		var hasSession, anonymous bool
		var identifyErr error
		addRoute(router, http.MethodGet, "/home", "home", func(w http.ResponseWriter, req *http.Request) {
			identified, err := guard.IdentifyVisitor(req.Context())
			if err != nil {
				identifyErr = err
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			principal, _ := security.PrincipalFromContext(identified)
			seenID = principal.ID()
			anonymous = principal.IsAnonymous()
			seenSession, hasSession = httpguard.SessionFromContext(identified)
			fieldName, fieldValue = guard.CSRFFormField(identified)
			w.WriteHeader(http.StatusOK)
		})
		guard.Public("home")
		if sealErr := guard.Seal(router); sealErr != nil {
			t.Fatal(sealErr)
		}
		session, cookie := startSession(t, sessions, alice)
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/home", nil)
		req.AddCookie(cookie)
		router.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || identifyErr != nil {
			t.Fatalf("home status = %d err = %v body = %s", rec.Code, identifyErr, rec.Body.String())
		}
		if anonymous || seenID != "alice" || !hasSession || !seenSession.CSRFToken.Equal(session.CSRFToken) {
			t.Fatalf("identified visitor id=%q anonymous=%v hasSession=%v", seenID, anonymous, hasSession)
		}
		if fieldName != httpguard.DefaultCSRFFormField || fieldValue != session.CSRFToken.Encode() {
			t.Fatalf("CSRFFormField on public route = %q=%q", fieldName, fieldValue)
		}
	})

	t.Run("bad and expired credentials give anonymous visitor", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			bad  bool
		}{
			{name: "bad bearer", bad: true},
			{name: "expired session", bad: false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				clock := newTestClock()
				sessions := newSessionsWithTimeouts(t, clock.Now, time.Minute, time.Hour)
				guard := mustGuard(t, httpguard.Config{
					Authenticators: []security.Authenticator{auth},
					Decider:        mustDecider(t, allowVoter{}),
					Sessions:       sessions,
					Now:            clock.Now,
				})
				router := httpx.NewRouter(httpx.Config{})
				router.Use(guard.Middleware())
				var anonymous, hasSession, identifyFailed bool
				var fieldValue string
				addRoute(router, http.MethodGet, "/home", "home", func(w http.ResponseWriter, req *http.Request) {
					identified, err := guard.IdentifyVisitor(req.Context())
					if err != nil {
						identifyFailed = true
						w.WriteHeader(http.StatusInternalServerError)
						return
					}
					principal, _ := security.PrincipalFromContext(identified)
					anonymous = principal.IsAnonymous()
					_, hasSession = httpguard.SessionFromContext(identified)
					_, fieldValue = guard.CSRFFormField(identified)
					w.WriteHeader(http.StatusOK)
				})
				guard.Public("home")
				if sealErr := guard.Seal(router); sealErr != nil {
					t.Fatal(sealErr)
				}
				req := httptest.NewRequest(http.MethodGet, "/home", nil)
				if tc.bad {
					req.Header.Set("Authorization", "Bearer wrong")
				} else {
					_, cookie := startSession(t, sessions, alice)
					req.AddCookie(cookie)
					clock.Advance(2 * time.Minute)
				}
				rec := httptest.NewRecorder()
				router.ServeHTTP(rec, req)
				if rec.Code != http.StatusOK || identifyFailed {
					t.Fatalf("home status = %d identifyFailed = %v", rec.Code, identifyFailed)
				}
				if !anonymous || hasSession || fieldValue != "" {
					t.Fatalf("visitor anonymous=%v hasSession=%v csrf=%q, want anonymous without session", anonymous, hasSession, fieldValue)
				}
			})
		}
	})

	t.Run("authenticator outage returns error", func(t *testing.T) {
		authErr := errors.New("idp-down")
		guard := mustGuard(t, httpguard.Config{
			Authenticators: []security.Authenticator{errorAuth{err: authErr}},
			Decider:        mustDecider(t, allowVoter{}),
		})
		router := httpx.NewRouter(httpx.Config{})
		router.Use(guard.Middleware())
		var identifyErr error
		addRoute(router, http.MethodGet, "/home", "home", func(w http.ResponseWriter, req *http.Request) {
			_, identifyErr = guard.IdentifyVisitor(req.Context())
			w.WriteHeader(http.StatusOK)
		})
		guard.Public("home")
		if sealErr := guard.Seal(router); sealErr != nil {
			t.Fatal(sealErr)
		}
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/home", nil))
		if !errors.Is(identifyErr, authErr) {
			t.Fatalf("IdentifyVisitor error = %v, want authenticator outage", identifyErr)
		}
	})

	t.Run("session store outage returns error", func(t *testing.T) {
		inner, err := security.NewMemorySessionStore(8)
		if err != nil {
			t.Fatal(err)
		}
		store := &failingGetSessionStore{MemorySessionStore: inner}
		sessions, err := security.NewSessions(security.SessionConfig{Store: store})
		if err != nil {
			t.Fatal(err)
		}
		guard := mustGuard(t, httpguard.Config{
			Decider:  mustDecider(t, allowVoter{}),
			Sessions: sessions,
		})
		router := httpx.NewRouter(httpx.Config{})
		router.Use(guard.Middleware())
		var identifyErr error
		addRoute(router, http.MethodGet, "/home", "home", func(w http.ResponseWriter, req *http.Request) {
			_, identifyErr = guard.IdentifyVisitor(req.Context())
			w.WriteHeader(http.StatusOK)
		})
		guard.Public("home")
		if sealErr := guard.Seal(router); sealErr != nil {
			t.Fatal(sealErr)
		}
		_, cookie := startSession(t, sessions, alice)
		storeErr := errors.New("session-store-down")
		store.fail(storeErr)
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/home", nil)
		req.AddCookie(cookie)
		router.ServeHTTP(rec, req)
		if !errors.Is(identifyErr, storeErr) {
			t.Fatalf("IdentifyVisitor error = %v, want session store outage", identifyErr)
		}
	})

	t.Run("public route itself never touches session store", func(t *testing.T) {
		inner, err := security.NewMemorySessionStore(8)
		if err != nil {
			t.Fatal(err)
		}
		store := &countingSessionStore{MemorySessionStore: inner}
		sessions, err := security.NewSessions(security.SessionConfig{Store: store})
		if err != nil {
			t.Fatal(err)
		}
		guard := mustGuard(t, httpguard.Config{
			Decider:  mustDecider(t, allowVoter{}),
			Sessions: sessions,
		})
		router := httpx.NewRouter(httpx.Config{})
		router.Use(guard.Middleware())
		addRoute(router, http.MethodGet, "/home", "home", func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		})
		guard.Public("home")
		if sealErr := guard.Seal(router); sealErr != nil {
			t.Fatal(sealErr)
		}
		_, cookie := startSession(t, sessions, alice)
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/home", nil)
		req.AddCookie(cookie)
		router.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("public status = %d, body = %s", rec.Code, rec.Body.String())
		}
		if store.gets.Load() != 0 || store.updates.Load() != 0 {
			t.Fatalf("public route touched session store: gets=%d updates=%d", store.gets.Load(), store.updates.Load())
		}
	})
}

func TestTypedHelpersNeedSameGuardMiddlewareContext(t *testing.T) {
	alice := testprincipals.WithMethod("alice", "password")
	sessionsA := newSessions(t, time.Now)
	sessionsB := newSessions(t, time.Now)
	guardA := mustGuard(t, httpguard.Config{
		Decider:  mustDecider(t, allowVoter{}),
		Sessions: sessionsA,
	})
	guardB := mustGuard(t, httpguard.Config{
		Decider:  mustDecider(t, allowVoter{}),
		Sessions: sessionsB,
	})

	plain := context.Background()
	if _, err := guardA.SignIn(plain, alice); !errors.Is(err, httpguard.ErrNoRequestContext) {
		t.Fatalf("SignIn without middleware error = %v, want ErrNoRequestContext", err)
	}
	if err := guardA.SignOut(plain); !errors.Is(err, httpguard.ErrNoRequestContext) {
		t.Fatalf("SignOut without middleware error = %v, want ErrNoRequestContext", err)
	}
	if _, err := guardA.IdentifyVisitor(plain); !errors.Is(err, httpguard.ErrNoRequestContext) {
		t.Fatalf("IdentifyVisitor without middleware error = %v, want ErrNoRequestContext", err)
	}
	if name, value := guardA.CSRFFormField(plain); value != "" || name != httpguard.DefaultCSRFFormField {
		t.Fatalf("CSRFFormField without middleware = %q=%q, want default name and empty value", name, value)
	}

	session, cookie := startSession(t, sessionsA, alice)
	router := httpx.NewRouter(httpx.Config{})
	router.Use(guardA.Middleware())
	var (
		foreignSignInErr   error
		foreignSignOutErr  error
		foreignIdentifyErr error
		foreignValue       string
		ownValue           string
	)
	router.Get("/home", func(ctx context.Context, _ struct{}) (struct{}, error) {
		_, foreignSignInErr = guardB.SignIn(ctx, alice)
		foreignSignOutErr = guardB.SignOut(ctx)
		_, foreignIdentifyErr = guardB.IdentifyVisitor(ctx)
		_, foreignValue = guardB.CSRFFormField(ctx)
		_, ownValue = guardA.CSRFFormField(ctx)
		return struct{}{}, nil
	}).Name("home")
	guardA.SignedIn("home")
	if sealErr := guardA.Seal(router); sealErr != nil {
		t.Fatalf("Seal: %v", sealErr)
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/home", nil)
	req.AddCookie(cookie)
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("home status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if !errors.Is(foreignSignInErr, httpguard.ErrNoRequestContext) {
		t.Fatalf("other guard SignIn error = %v, want ErrNoRequestContext", foreignSignInErr)
	}
	if !errors.Is(foreignSignOutErr, httpguard.ErrNoRequestContext) {
		t.Fatalf("other guard SignOut error = %v, want ErrNoRequestContext", foreignSignOutErr)
	}
	if !errors.Is(foreignIdentifyErr, httpguard.ErrNoRequestContext) {
		t.Fatalf("other guard IdentifyVisitor error = %v, want ErrNoRequestContext", foreignIdentifyErr)
	}
	if foreignValue != "" {
		t.Fatalf("other guard CSRFFormField value = %q, want empty", foreignValue)
	}
	if ownValue != session.CSRFToken.Encode() {
		t.Fatalf("same guard CSRFFormField value = %q, want current session token", ownValue)
	}
}

func TestSignInUpdatesCSRFFormFieldForSameContext(t *testing.T) {
	clock := newTestClock()
	sessions := newSessions(t, clock.Now)
	alice := testprincipals.WithMethod("alice", "password")
	bob := testprincipals.WithMethod("bob", "password")
	guard := mustGuard(t, httpguard.Config{
		Decider:  mustDecider(t, allowVoter{}),
		Sessions: sessions,
		Now:      clock.Now,
	})
	router := httpx.NewRouter(httpx.Config{})
	router.Use(guard.Middleware())
	var (
		beforeValue   string
		oldValue      string
		newName       string
		newValue      string
		oldSession    security.Session
		hasOldSession bool
		newSession    security.Session
		identifyErr   error
		signInErr     error
	)
	router.Post("/login", func(ctx context.Context, _ struct{}) (struct{}, error) {
		_, beforeValue = guard.CSRFFormField(ctx)
		identified, err := guard.IdentifyVisitor(ctx)
		if err != nil {
			identifyErr = err
			return struct{}{}, err
		}
		oldSession, hasOldSession = httpguard.SessionFromContext(identified)
		_, oldValue = guard.CSRFFormField(ctx)
		newSession, signInErr = guard.SignIn(ctx, alice)
		if signInErr != nil {
			return struct{}{}, signInErr
		}
		newName, newValue = guard.CSRFFormField(ctx)
		return struct{}{}, nil
	}).Name("users.login")
	guard.Public("users.login")
	if sealErr := guard.Seal(router); sealErr != nil {
		t.Fatalf("Seal: %v", sealErr)
	}
	oldStart, oldCookie := startSession(t, sessions, bob)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/login", nil)
	req.AddCookie(oldCookie)
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || identifyErr != nil || signInErr != nil {
		t.Fatalf("login status = %d identifyErr = %v signInErr = %v", rec.Code, identifyErr, signInErr)
	}
	if beforeValue != "" {
		t.Fatalf("CSRFFormField before identifying visitor = %q, want empty", beforeValue)
	}
	if !hasOldSession || !oldSession.CSRFToken.Equal(oldStart.CSRFToken) {
		t.Fatal("IdentifyVisitor did not expose the old session")
	}
	if oldValue != oldStart.CSRFToken.Encode() {
		t.Fatalf("CSRFFormField before SignIn = %q, want old token", oldValue)
	}
	if newSession.Principal.ID() != "alice" || newSession.CSRFToken.Equal(oldStart.CSRFToken) {
		t.Fatal("SignIn did not rotate to a new token for alice")
	}
	if newName != httpguard.DefaultCSRFFormField || newValue != newSession.CSRFToken.Encode() {
		t.Fatalf("CSRFFormField after SignIn = %q=%q, want new session token", newName, newValue)
	}
	if newValue == oldValue {
		t.Fatal("CSRFFormField after SignIn returned the old token")
	}
	oldID, err := security.ParseSessionID(oldCookie.Value)
	if err != nil {
		t.Fatalf("parse old session ID: %v", err)
	}
	if _, err := sessions.Authenticate(context.Background(), oldID); !errors.Is(err, security.ErrSessionNotFound) {
		t.Fatalf("old session Authenticate error = %v, want ErrSessionNotFound", err)
	}
}

func TestTypedResponsesKeepSignInAndSignOutCookies(t *testing.T) {
	type typedUser struct {
		User string `json:"user"`
	}
	assertLoginCookie := func(t *testing.T, rec *httptest.ResponseRecorder, wantStatus int, session security.Session) *http.Cookie {
		t.Helper()
		if rec.Code != wantStatus {
			t.Fatalf("login status = %d, want %d; body = %s", rec.Code, wantStatus, rec.Body.String())
		}
		cookies := rec.Result().Cookies()
		if len(cookies) != 1 {
			t.Fatalf("SignIn set %d cookies, want 1", len(cookies))
		}
		cookie := cookies[0]
		if cookie.Name != httpguard.SecureCookieName || cookie.Value == "" || !cookie.Secure ||
			!cookie.HttpOnly || cookie.SameSite != http.SameSiteLaxMode || cookie.Path != "/" || cookie.Domain != "" {
			t.Fatalf("SignIn cookie attributes = %+v", cookie)
		}
		if !cookie.Expires.Equal(session.ExpiresAt) {
			t.Fatalf("SignIn cookie Expires = %v, want %v", cookie.Expires, session.ExpiresAt)
		}
		return cookie
	}
	assertLogoutCookie := func(t *testing.T, rec *httptest.ResponseRecorder, wantStatus int, now time.Time) {
		t.Helper()
		if rec.Code != wantStatus {
			t.Fatalf("logout status = %d, want %d; body = %s", rec.Code, wantStatus, rec.Body.String())
		}
		cookies := rec.Result().Cookies()
		if len(cookies) != 1 {
			t.Fatalf("SignOut set %d cookies, want 1", len(cookies))
		}
		expired := cookies[0]
		if expired.Name != httpguard.SecureCookieName || expired.Value != "" || expired.MaxAge != -1 ||
			!expired.Expires.Before(now) || expired.Path != "/" || !expired.HttpOnly || !expired.Secure {
			t.Fatalf("SignOut cookie = %+v", expired)
		}
	}

	setup := func(t *testing.T) (*httpguard.Guard, *security.Sessions, *httpx.Router, *testClock, security.Principal) {
		t.Helper()
		clock := newTestClock()
		sessions := newSessions(t, clock.Now)
		guard := mustGuard(t, httpguard.Config{
			Decider:  mustDecider(t, allowVoter{}),
			Sessions: sessions,
			Now:      clock.Now,
		})
		router := httpx.NewRouter(httpx.Config{})
		router.Use(guard.Middleware())
		return guard, sessions, router, clock, testprincipals.WithMethod("alice", "password")
	}

	t.Run("normal value", func(t *testing.T) {
		guard, sessions, router, clock, alice := setup(t)
		var loginSession security.Session
		var loginErr, logoutErr error
		router.Post("/login", func(ctx context.Context, _ struct{}) (typedUser, error) {
			loginSession, loginErr = guard.SignIn(ctx, alice)
			if loginErr != nil {
				return typedUser{}, loginErr
			}
			return typedUser{User: "alice"}, nil
		}).Name("users.login")
		router.Post("/logout", func(ctx context.Context, _ struct{}) (typedUser, error) {
			logoutErr = guard.SignOut(ctx)
			if logoutErr != nil {
				return typedUser{}, logoutErr
			}
			return typedUser{User: "bye"}, nil
		}).Name("users.logout")
		guard.Public("users.login")
		guard.SignedIn("users.logout")
		if sealErr := guard.Seal(router); sealErr != nil {
			t.Fatal(sealErr)
		}
		loginRec := httptest.NewRecorder()
		router.ServeHTTP(loginRec, httptest.NewRequest(http.MethodPost, "/login", nil))
		if loginErr != nil {
			t.Fatalf("SignIn: %v", loginErr)
		}
		cookie := assertLoginCookie(t, loginRec, http.StatusOK, loginSession)
		logoutRec := httptest.NewRecorder()
		logoutReq := httptest.NewRequest(http.MethodPost, "/logout", nil)
		logoutReq.AddCookie(cookie)
		logoutReq.Header.Set(httpguard.DefaultCSRFHeader, loginSession.CSRFToken.Encode())
		router.ServeHTTP(logoutRec, logoutReq)
		if logoutErr != nil {
			t.Fatalf("SignOut: %v", logoutErr)
		}
		assertLogoutCookie(t, logoutRec, http.StatusOK, clock.Now())
		id, err := security.ParseSessionID(cookie.Value)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := sessions.Authenticate(context.Background(), id); !errors.Is(err, security.ErrSessionNotFound) {
			t.Fatalf("signed-out session Authenticate error = %v, want ErrSessionNotFound", err)
		}
	})

	t.Run("httpx Response", func(t *testing.T) {
		guard, sessions, router, clock, alice := setup(t)
		var loginSession security.Session
		var loginErr, logoutErr error
		router.Post("/login", func(ctx context.Context, _ struct{}) (httpx.Response, error) {
			loginSession, loginErr = guard.SignIn(ctx, alice)
			if loginErr != nil {
				return nil, loginErr
			}
			return httpx.JSON(http.StatusCreated, typedUser{User: "alice"}), nil
		}).Name("users.login")
		router.Post("/logout", func(ctx context.Context, _ struct{}) (httpx.Response, error) {
			logoutErr = guard.SignOut(ctx)
			if logoutErr != nil {
				return nil, logoutErr
			}
			return httpx.NoContent(), nil
		}).Name("users.logout")
		guard.Public("users.login")
		guard.SignedIn("users.logout")
		if sealErr := guard.Seal(router); sealErr != nil {
			t.Fatal(sealErr)
		}
		loginRec := httptest.NewRecorder()
		router.ServeHTTP(loginRec, httptest.NewRequest(http.MethodPost, "/login", nil))
		if loginErr != nil {
			t.Fatalf("SignIn: %v", loginErr)
		}
		cookie := assertLoginCookie(t, loginRec, http.StatusCreated, loginSession)
		logoutRec := httptest.NewRecorder()
		logoutReq := httptest.NewRequest(http.MethodPost, "/logout", nil)
		logoutReq.AddCookie(cookie)
		logoutReq.Header.Set(httpguard.DefaultCSRFHeader, loginSession.CSRFToken.Encode())
		router.ServeHTTP(logoutRec, logoutReq)
		if logoutErr != nil {
			t.Fatalf("SignOut: %v", logoutErr)
		}
		assertLogoutCookie(t, logoutRec, http.StatusNoContent, clock.Now())
		id, err := security.ParseSessionID(cookie.Value)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := sessions.Authenticate(context.Background(), id); !errors.Is(err, security.ErrSessionNotFound) {
			t.Fatalf("signed-out session Authenticate error = %v, want ErrSessionNotFound", err)
		}
	})

	t.Run("httpx Problem", func(t *testing.T) {
		guard, sessions, router, clock, alice := setup(t)
		var loginSession security.Session
		var loginErr, logoutErr error
		router.Post("/login", func(ctx context.Context, _ struct{}) (typedUser, error) {
			loginSession, loginErr = guard.SignIn(ctx, alice)
			if loginErr != nil {
				return typedUser{}, loginErr
			}
			return typedUser{}, httpx.NewProblem(http.StatusConflict, "LOGIN_PROBLEM", "Conflict")
		}).Name("users.login")
		router.Post("/logout", func(ctx context.Context, _ struct{}) (typedUser, error) {
			logoutErr = guard.SignOut(ctx)
			if logoutErr != nil {
				return typedUser{}, logoutErr
			}
			return typedUser{}, httpx.NewProblem(http.StatusConflict, "LOGOUT_PROBLEM", "Conflict")
		}).Name("users.logout")
		guard.Public("users.login")
		guard.SignedIn("users.logout")
		if sealErr := guard.Seal(router); sealErr != nil {
			t.Fatal(sealErr)
		}
		loginRec := httptest.NewRecorder()
		router.ServeHTTP(loginRec, httptest.NewRequest(http.MethodPost, "/login", nil))
		if loginErr != nil {
			t.Fatalf("SignIn: %v", loginErr)
		}
		cookie := assertLoginCookie(t, loginRec, http.StatusConflict, loginSession)
		logoutRec := httptest.NewRecorder()
		logoutReq := httptest.NewRequest(http.MethodPost, "/logout", nil)
		logoutReq.AddCookie(cookie)
		logoutReq.Header.Set(httpguard.DefaultCSRFHeader, loginSession.CSRFToken.Encode())
		router.ServeHTTP(logoutRec, logoutReq)
		if logoutErr != nil {
			t.Fatalf("SignOut: %v", logoutErr)
		}
		assertLogoutCookie(t, logoutRec, http.StatusConflict, clock.Now())
		id, err := security.ParseSessionID(cookie.Value)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := sessions.Authenticate(context.Background(), id); !errors.Is(err, security.ErrSessionNotFound) {
			t.Fatalf("signed-out session Authenticate error = %v, want ErrSessionNotFound", err)
		}
	})
}

func TestNewValidation(t *testing.T) {
	decider := mustDecider(t, allowVoter{})
	store, err := security.NewMemoryRateLimitStore(4)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct { //nolint:govet // fieldalignment: test table.
		name string
		cfg  httpguard.Config
	}{
		{name: "nil decider", cfg: httpguard.Config{}},
		{
			name: "nil authenticator",
			cfg:  httpguard.Config{Decider: decider, Authenticators: []security.Authenticator{nil}},
		},
		{
			name: "invalid rate limit",
			cfg: httpguard.Config{
				Decider:    decider,
				RateStore:  store,
				RateLimits: map[string]security.RateLimit{"bad": {Requests: 0, Window: time.Minute}},
			},
		},
		{
			name: "missing rate store",
			cfg: httpguard.Config{
				Decider:    decider,
				RateLimits: map[string]security.RateLimit{"api": {Requests: 1, Window: time.Minute}},
			},
		},
		{
			name: "negative max form bytes",
			cfg:  httpguard.Config{Decider: decider, MaxFormBytes: -1},
		},
		{
			name: "invalid trusted origin",
			cfg:  httpguard.Config{Decider: decider, TrustedOrigins: []string{"://bad"}},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := httpguard.New(tc.cfg)
			if !errors.Is(err, httpguard.ErrInvalidConfig) {
				t.Fatalf("New error = %v, want ErrInvalidConfig", err)
			}
		})
	}
}

func TestGuardSealNilRouter(t *testing.T) {
	guard := mustGuard(t, httpguard.Config{Decider: mustDecider(t, allowVoter{})})
	if err := guard.Seal(nil); !errors.Is(err, httpguard.ErrInvalidConfig) {
		t.Fatalf("Seal(nil) error = %v, want ErrInvalidConfig", err)
	}
}

func ExampleGuard_CSRFFormField() {
	fmt.Println(httpguard.DefaultCSRFFormField)
	// Output: _csrf
}
