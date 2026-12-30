package httpguard_test

import (
	"context"
	"errors"
	"math"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"

	httpx "github.com/concertalis/http"
	"github.com/concertalis/security"
	"github.com/concertalis/security/httpguard"
	"github.com/concertalis/security/testprincipals"
)

type observedSessionStore struct {
	*security.MemorySessionStore
	deleteErr error
	created   []security.SessionKey
}

func (s *observedSessionStore) Create(ctx context.Context, key security.SessionKey, session security.Session) error {
	if err := s.MemorySessionStore.Create(ctx, key, session); err != nil {
		return err
	}
	s.created = append(s.created, key)
	return nil
}

func (s *observedSessionStore) Delete(ctx context.Context, key security.SessionKey) error {
	if s.deleteErr != nil {
		return s.deleteErr
	}
	return s.MemorySessionStore.Delete(ctx, key)
}

func TestGuardFailedSignOutStaysSignedOut(t *testing.T) {
	inner, err := security.NewMemorySessionStore(3)
	if err != nil {
		t.Fatal(err)
	}
	outage := errors.New("store outage")
	store := &observedSessionStore{MemorySessionStore: inner}
	sessions, err := security.NewSessions(security.SessionConfig{Store: store})
	if err != nil {
		t.Fatal(err)
	}
	guard := mustGuard(t, httpguard.Config{Sessions: sessions, Decider: mustDecider(t, allowVoter{})})
	router := httpx.NewRouter(httpx.Config{})
	router.Use(guard.Middleware())
	addRoute(router, http.MethodPost, "/leave", "leave", func(w http.ResponseWriter, req *http.Request) {
		store.deleteErr = outage
		if signOutErr := guard.SignOut(req.Context()); !errors.Is(signOutErr, outage) {
			t.Errorf("SignOut = %v, want the store's error", signOutErr)
		}
		identified, identifyErr := guard.IdentifyVisitor(req.Context())
		if identifyErr != nil {
			t.Fatalf("IdentifyVisitor: %v", identifyErr)
		}
		if principal, _ := security.PrincipalFromContext(identified); !principal.IsAnonymous() {
			t.Error("the visitor is still signed in after a failed sign-out")
		}
		store.deleteErr = nil
		if signOutErr := guard.SignOut(req.Context()); signOutErr != nil {
			t.Errorf("second SignOut: %v", signOutErr)
		}
		w.WriteHeader(http.StatusNoContent)
	})
	guard.Public("leave")
	if sealErr := guard.Seal(router); sealErr != nil {
		t.Fatal(sealErr)
	}
	_, cookie := startSession(t, sessions, testprincipals.WithMethod("alice", "password"))
	id, err := security.ParseSessionID(cookie.Value)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/leave", nil)
	req.AddCookie(cookie)
	router.ServeHTTP(httptest.NewRecorder(), req)
	if _, authErr := sessions.Authenticate(t.Context(), id); !errors.Is(authErr, security.ErrSessionNotFound) {
		t.Errorf("Authenticate after the retry = %v, want ErrSessionNotFound", authErr)
	}
}

func TestGuardSessionOperationsWithinRequest(t *testing.T) {
	for _, tc := range []struct {
		name     string
		steps    string
		capacity int
		wantLive bool
	}{
		{name: "sign in then out", steps: "+-", capacity: 3},
		{name: "sign in twice", steps: "++", capacity: 3, wantLive: true},
		{name: "sign out then in", steps: "-+", capacity: 1, wantLive: true},
		{name: "sign in then identify", steps: "+?", capacity: 3, wantLive: true},
		{name: "failed replacement then sign out", steps: "+!-", capacity: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			inner, storeErr := security.NewMemorySessionStore(tc.capacity)
			if storeErr != nil {
				t.Fatal(storeErr)
			}
			store := &observedSessionStore{MemorySessionStore: inner}
			sessions, sessionErr := security.NewSessions(security.SessionConfig{Store: store})
			if sessionErr != nil {
				t.Fatal(sessionErr)
			}
			alice := testprincipals.WithMethod("alice", "password")
			guard := mustGuard(t, httpguard.Config{Sessions: sessions, Decider: mustDecider(t, allowVoter{})})
			router := httpx.NewRouter(httpx.Config{})
			router.Use(guard.Middleware())
			otherCookies := []string{"prefs=compact; Path=/", httpguard.SecureCookieName + "-prefs=compact; Path=/"}
			addRoute(router, http.MethodPost, "/change", "change", func(w http.ResponseWriter, req *http.Request) {
				ctx := req.Context()
				for _, line := range otherCookies {
					w.Header().Add("Set-Cookie", line)
				}
				var current security.Session
				for _, step := range tc.steps {
					switch step {
					case '+':
						var err error
						current, err = guard.SignIn(ctx, alice)
						if err != nil {
							t.Fatalf("SignIn: %v", err)
						}
					case '-':
						if err := guard.SignOut(ctx); err != nil {
							t.Fatalf("SignOut: %v", err)
						}
						if _, token := guard.CSRFFormField(ctx); token != "" {
							t.Fatal("SignOut left a current CSRF token")
						}
					case '?':
						identified, err := guard.IdentifyVisitor(ctx)
						if err != nil {
							t.Fatalf("IdentifyVisitor: %v", err)
						}
						principal, _ := security.PrincipalFromContext(identified)
						session, ok := httpguard.SessionFromContext(identified)
						if !ok || principal.ID() != alice.ID() || !session.CSRFToken.Equal(current.CSRFToken) {
							t.Fatal("IdentifyVisitor did not return the new session")
						}
					case '!':
						if _, err := guard.SignIn(ctx, alice); !errors.Is(err, security.ErrSessionStoreFull) {
							t.Fatalf("replacement SignIn = %v, want ErrSessionStoreFull", err)
						}
					}
					if step != '-' {
						if _, token := guard.CSRFFormField(ctx); token != current.CSRFToken.Encode() {
							t.Fatal("last successful sign-in's CSRF token was lost")
						}
					}
				}
				w.WriteHeader(http.StatusNoContent)
			})
			guard.Public("change")
			if err := guard.Seal(router); err != nil {
				t.Fatal(err)
			}
			req := httptest.NewRequest(http.MethodPost, "/change", nil)
			if tc.steps[0] == '-' {
				_, cookie := startSession(t, sessions, alice)
				req.AddCookie(cookie)
			}
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)
			if rec.Code != http.StatusNoContent {
				t.Fatalf("status = %d, want 204", rec.Code)
			}
			lines := rec.Header().Values("Set-Cookie")
			if len(lines) != 3 || !slices.Equal(lines[:2], otherCookies) {
				t.Fatal("expected one guard cookie and the two unchanged application cookies")
			}
			cookie, cookieErr := http.ParseSetCookie(lines[2])
			if cookieErr != nil || cookie.Name != httpguard.SecureCookieName || (cookie.MaxAge >= 0) != tc.wantLive {
				t.Fatal("guard cookie does not match the final session state")
			}
			for i, key := range store.created {
				want := tc.wantLive && i == len(store.created)-1
				if _, found, err := store.Get(t.Context(), key); err != nil || found != want {
					t.Fatalf("stored session %d: found = %t, want %t; err = %v", i, found, want, err)
				}
			}
		})
	}
}

func TestGuardRenewWithConcurrentRevocation(t *testing.T) {
	for _, revoke := range []bool{false, true} {
		name := "live"
		if revoke {
			name = "revoked"
		}
		t.Run(name, func(t *testing.T) {
			clock := newTestClock()
			sessions := newSessions(t, clock.Now)
			alice := testprincipals.WithMethod("alice", "password")
			guard := mustGuard(t, httpguard.Config{Sessions: sessions, Decider: mustDecider(t, allowVoter{})})
			router := httpx.NewRouter(httpx.Config{})
			router.Use(guard.Middleware())
			ready, resume, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
			var renewed security.Session
			var renewErr error
			addRoute(router, http.MethodPost, "/renew", "renew", func(w http.ResponseWriter, req *http.Request) {
				close(ready)
				<-resume
				renewed, renewErr = guard.Renew(req.Context(), alice)
				w.WriteHeader(http.StatusNoContent)
			})
			guard.SignedIn("renew")
			if err := guard.Seal(router); err != nil {
				t.Fatal(err)
			}
			first, cookie := startSession(t, sessions, alice)
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodPost, "/renew", nil)
			req.AddCookie(cookie)
			req.Header.Set(httpguard.DefaultCSRFHeader, first.CSRFToken.Encode())
			go func() {
				defer close(done)
				router.ServeHTTP(rec, req)
			}()
			select {
			case <-ready:
			case <-done:
				t.Fatalf("handler did not start: status %d", rec.Code)
			}
			var revokeErr error
			if revoke {
				revokeErr = sessions.RevokeAll(t.Context(), alice.ID())
			}
			close(resume)
			<-done
			if revokeErr != nil {
				t.Fatal(revokeErr)
			}
			cookies := rec.Header().Values("Set-Cookie")
			if revoke {
				if !errors.Is(renewErr, security.ErrSessionRevoked) || len(cookies) != 0 {
					t.Fatalf("revoked renewal: error = %v, cookie count = %d", renewErr, len(cookies))
				}
			} else if renewErr != nil || len(cookies) != 1 || renewed.CSRFToken.Equal(first.CSRFToken) {
				t.Fatalf("live renewal: error = %v, cookie count = %d; expected fresh credentials", renewErr, len(cookies))
			}
		})
	}
}

func TestGuardCSRFMethodsAndFormLimit(t *testing.T) {
	sessions := newSessions(t, newTestClock().Now)
	guard := mustGuard(t, httpguard.Config{Decider: mustDecider(t, allowVoter{}), Sessions: sessions, MaxFormBytes: math.MaxInt64})
	router := httpx.NewRouter(httpx.Config{})
	router.Use(guard.Middleware())
	methods := []string{http.MethodPut, http.MethodPatch, http.MethodDelete}
	for _, method := range methods {
		addRoute(router, method, "/record", method, func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNoContent)
		})
	}
	guard.SignedIn(methods...)
	if err := guard.Seal(router); err != nil {
		t.Fatal(err)
	}
	session, cookie := startSession(t, sessions, testprincipals.WithMethod("alice", "password"))
	for _, method := range methods {
		t.Run(method, func(t *testing.T) {
			req := httptest.NewRequest(method, "/record", nil)
			req.AddCookie(cookie)
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)
			assertProblem(t, rec, http.StatusForbidden, "CSRF_FAILED")

			form := url.Values{httpguard.DefaultCSRFFormField: {session.CSRFToken.Encode()}}
			req = httptest.NewRequest(method, "/record", strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.AddCookie(cookie)
			rec = httptest.NewRecorder()
			router.ServeHTTP(rec, req)
			if rec.Code != http.StatusNoContent {
				t.Fatalf("valid CSRF form at maximum configured size: status = %d, want 204", rec.Code)
			}
		})
	}
}
