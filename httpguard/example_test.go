package httpguard_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"time"

	httpx "github.com/concertalis/http"
	"github.com/concertalis/security"
	"github.com/concertalis/security/httpguard"
)

type exampleAuth struct {
	principals map[string]security.Principal
}

func (a exampleAuth) Authenticate(_ context.Context, request *http.Request) (security.AuthResult, error) {
	const prefix = "Bearer "
	header := request.Header.Get("Authorization")
	if header == "" {
		return security.NoCredentials(), nil
	}
	token, ok := strings.CutPrefix(header, prefix)
	if !ok {
		return security.BadCredentials(), nil
	}
	principal, ok := a.principals[token]
	if !ok {
		return security.BadCredentials(), nil
	}
	return security.Authenticated(principal, security.MechanismBearer), nil
}

func (exampleAuth) Challenge() string { return "Bearer" }

type examplePermissionVoter struct{}

func (examplePermissionVoter) Name() string { return "permissions" }

func (examplePermissionVoter) Vote(_ context.Context, request security.AccessRequest) (security.Vote, error) {
	if request.Principal.HasPermission(request.Permission) {
		return security.VoteAllow, nil
	}
	return security.VoteDeny, nil
}

type exampleOwnerVoter struct{}

func (exampleOwnerVoter) Name() string { return "owner" }

func (exampleOwnerVoter) Vote(_ context.Context, request security.AccessRequest) (security.Vote, error) {
	owner, ok := request.Object.(string)
	if !ok {
		return security.VoteAbstain, nil
	}
	if owner == request.Principal.ID() {
		return security.VoteAllow, nil
	}
	return security.VoteDeny, nil
}

func mustExamplePrincipal(id string, permissions ...string) security.Principal {
	principal, err := security.NewPrincipal(id, "password", permissions...)
	if err != nil {
		panic(err)
	}
	return principal
}

func ExampleNew() {
	decider, err := security.NewDecider(security.DeciderConfig{
		Voters: []security.Voter{examplePermissionVoter{}, exampleOwnerVoter{}},
	})
	if err != nil {
		panic(err)
	}
	alice := mustExamplePrincipal("alice", "records.read")
	bob := mustExamplePrincipal("bob", "records.read")
	auth := exampleAuth{principals: map[string]security.Principal{
		"alice-token": alice,
		"bob-token":   bob,
	}}
	guard, err := httpguard.New(httpguard.Config{
		Authenticators: []security.Authenticator{auth},
		Decider:        decider,
	})
	if err != nil {
		panic(err)
	}
	router := httpx.NewRouter(httpx.Config{})
	router.Use(guard.Middleware())
	router.Handle(http.MethodGet, "/records/{owner}", http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		principal, ok := security.PrincipalFromContext(request.Context())
		if !ok {
			http.Error(w, "unauthenticated", http.StatusUnauthorized)
			return
		}
		owner := request.PathValue("owner")
		decision, err := decider.Decide(request.Context(), principal, "records.read", owner)
		if err != nil || !decision.Allowed {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		_, _ = fmt.Fprintf(w, "%s reads %s", principal.ID(), owner)
	})).Name("records.read").RequirePermission("records.read")
	if err := guard.Seal(router); err != nil {
		panic(err)
	}

	for _, request := range []struct {
		token string
		owner string
	}{
		{token: "alice-token", owner: "alice"},
		{token: "bob-token", owner: "alice"},
	} {
		req := httptest.NewRequest(http.MethodGet, "/records/"+request.owner, nil)
		req.Header.Set("Authorization", "Bearer "+request.token)
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		fmt.Println(rec.Code, strings.TrimSpace(rec.Body.String()))
	}
	// Output:
	// 200 alice reads alice
	// 403 forbidden
}

func ExampleGuard_SignIn() {
	store, err := security.NewMemorySessionStore(16)
	if err != nil {
		panic(err)
	}
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	sessions, err := security.NewSessions(security.SessionConfig{
		Store: store,
		Now:   func() time.Time { return now },
	})
	if err != nil {
		panic(err)
	}
	decider, err := security.NewDecider(security.DeciderConfig{
		Voters: []security.Voter{examplePermissionVoter{}},
	})
	if err != nil {
		panic(err)
	}
	guard, err := httpguard.New(httpguard.Config{
		Decider:  decider,
		Sessions: sessions,
		Now:      func() time.Time { return now },
	})
	if err != nil {
		panic(err)
	}
	alice := mustExamplePrincipal("alice", "records.read")
	router := httpx.NewRouter(httpx.Config{})
	router.Use(guard.Middleware())
	type loginInput struct {
		Username string `json:"username"`
	}
	type userOutput struct {
		User string `json:"user"`
	}
	var signedIn security.Session
	router.Post("/login", func(ctx context.Context, in loginInput) (userOutput, error) {
		if in.Username != "alice" {
			return userOutput{}, httpx.NewProblem(http.StatusUnauthorized, "INVALID_CREDENTIALS", "Unauthorized")
		}
		session, signInErr := guard.SignIn(ctx, alice)
		if signInErr != nil {
			return userOutput{}, signInErr
		}
		signedIn = session
		return userOutput{User: session.Principal.ID()}, nil
	}).Name("users.login")
	router.Post("/logout", func(ctx context.Context, _ struct{}) (httpx.Response, error) {
		if signOutErr := guard.SignOut(ctx); signOutErr != nil {
			return nil, signOutErr
		}
		return httpx.NoContent(), nil
	}).Name("users.logout")
	guard.Public("users.login")
	guard.SignedIn("users.logout")
	if sealErr := guard.Seal(router); sealErr != nil {
		panic(sealErr)
	}

	loginReq := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(`{"username":"alice"}`))
	loginReq.Header.Set("Content-Type", "application/json")
	loginRec := httptest.NewRecorder()
	router.ServeHTTP(loginRec, loginReq)
	cookie := loginRec.Result().Cookies()[0]
	fmt.Println("login", loginRec.Code, strings.TrimSpace(loginRec.Body.String()))
	fmt.Println(cookie.Name, cookie.Secure, cookie.HttpOnly, cookie.SameSite == http.SameSiteLaxMode)

	logoutReq := httptest.NewRequest(http.MethodPost, "/logout", nil)
	logoutReq.AddCookie(cookie)
	logoutReq.Header.Set(httpguard.DefaultCSRFHeader, signedIn.CSRFToken.Encode())
	logoutRec := httptest.NewRecorder()
	router.ServeHTTP(logoutRec, logoutReq)
	fmt.Println("logout", logoutRec.Code, logoutRec.Result().Cookies()[0].MaxAge)
	// Output:
	// login 200 {"user":"alice"}
	// __Host-session true true true
	// logout 204 -1
}

func ExampleGuard_IdentifyVisitor() {
	store, err := security.NewMemorySessionStore(16)
	if err != nil {
		panic(err)
	}
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	sessions, err := security.NewSessions(security.SessionConfig{
		Store: store,
		Now:   func() time.Time { return now },
	})
	if err != nil {
		panic(err)
	}
	decider, err := security.NewDecider(security.DeciderConfig{
		Voters: []security.Voter{examplePermissionVoter{}},
	})
	if err != nil {
		panic(err)
	}
	guard, err := httpguard.New(httpguard.Config{
		Decider:  decider,
		Sessions: sessions,
		Now:      func() time.Time { return now },
	})
	if err != nil {
		panic(err)
	}
	alice := mustExamplePrincipal("alice", "records.read")
	router := httpx.NewRouter(httpx.Config{})
	router.Use(guard.Middleware())
	type greetingOutput struct {
		Greeting string `json:"greeting"`
	}
	router.Get("/", func(ctx context.Context, _ struct{}) (greetingOutput, error) {
		visitor, identifyErr := guard.IdentifyVisitor(ctx)
		if identifyErr != nil {
			return greetingOutput{}, identifyErr
		}
		principal, _ := security.PrincipalFromContext(visitor)
		if principal.IsAnonymous() {
			return greetingOutput{Greeting: "Hello, guest"}, nil
		}
		return greetingOutput{Greeting: "Hello, " + principal.ID()}, nil
	}).Name("home")
	guard.Public("home")
	if sealErr := guard.Seal(router); sealErr != nil {
		panic(sealErr)
	}
	id, _, err := sessions.Create(context.Background(), alice)
	if err != nil {
		panic(err)
	}
	cookie := &http.Cookie{Name: httpguard.SecureCookieName, Value: id.Encode()}
	for _, withCookie := range []bool{true, false} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		if withCookie {
			req.AddCookie(cookie)
		}
		router.ServeHTTP(rec, req)
		fmt.Println(rec.Code, strings.TrimSpace(rec.Body.String()))
	}
	// Output:
	// 200 {"greeting":"Hello, alice"}
	// 200 {"greeting":"Hello, guest"}
}
