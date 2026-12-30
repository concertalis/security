// Package httpguard protects httpx routes with authentication, permission
// decisions, CSRF tokens, rate limits and explicit route declarations.
package httpguard

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"net/http"
	"net/netip"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	httpx "github.com/concertalis/http"
	"github.com/concertalis/security"
)

const (
	// SecureCookieName is the production session cookie name.
	SecureCookieName = "__Host-session"
	// InsecureLocalDevelopmentCookieName is the local HTTP session cookie name.
	InsecureLocalDevelopmentCookieName = "session"
	// DefaultCSRFHeader is the default CSRF token header.
	DefaultCSRFHeader = "X-CSRF-Token"
	// DefaultCSRFFormField is the default CSRF form field name.
	DefaultCSRFFormField = "_csrf"
	// DefaultMaxFormBytes is the default bounded CSRF form read limit.
	DefaultMaxFormBytes = 1 << 20
	// MiddlewareName is the name recorded in route descriptors.
	MiddlewareName = "httpguard"
)

var (
	// ErrInvalidConfig wraps every configuration problem.
	ErrInvalidConfig = errors.New("httpguard: invalid configuration")
	// ErrAlreadySealed is returned by a second successful Seal call.
	ErrAlreadySealed = errors.New("httpguard: guard is already sealed")
	// ErrSessionsNotConfigured is returned when SignIn or SignOut has no sessions.
	ErrSessionsNotConfigured = errors.New("httpguard: sessions are not configured")
	// ErrNoRequestContext is returned by SignIn, SignOut and IdentifyVisitor
	// when the context did not come from this guard's middleware.
	ErrNoRequestContext = errors.New("httpguard: guard middleware request context is missing or belongs to another guard")
	// ErrRoutesChanged is reported when the router's descriptors changed after Seal.
	ErrRoutesChanged = errors.New("httpguard: router routes or middleware changed after Seal")
	// ErrRouteMismatch is reported when the request matched a different route by the time it reached the sealing middleware.
	ErrRouteMismatch = errors.New("httpguard: request route changed after the guard checked it")
)

// ErrorFunc receives an internal guard error. The route name is the matched
// route when one is known and empty otherwise.
type ErrorFunc func(ctx context.Context, route string, err error)

// Config configures a Guard. Authentication, permission decisions, sessions
// and rate limits are all explicit.
//
//nolint:govet // fieldalignment: documented field order.
type Config struct {
	Authenticators                              []security.Authenticator
	Decider                                     *security.Decider
	Sessions                                    *security.Sessions
	RateStore                                   security.RateLimitStore
	RateLimits                                  map[string]security.RateLimit
	RateKey                                     func(ctx context.Context, req *http.Request, principal security.Principal) string
	TrustedOrigins                              []string
	AllowInsecureCookiesForLocalDevelopmentOnly bool
	CSRFHeader                                  string
	CSRFFormField                               string
	MaxFormBytes                                int64
	Now                                         func() time.Time
	OnError                                     ErrorFunc
}

type cookieConfig struct {
	name   string
	secure bool
}

//nolint:govet // fieldalignment: internal layout is not part of the contract.
type sealedRoute struct {
	rateLimit    security.RateLimit
	name         string
	method       string
	pattern      string
	ratePolicy   string
	permissions  []string
	hasRateLimit bool
	public       bool
	signedIn     bool
}

type sealedState struct {
	mux         *http.ServeMux
	routes      map[string]sealedRoute
	router      *httpx.Router
	descriptors []httpx.RouteDescriptor
	checkOnce   sync.Once
	changed     bool
}

type guardDecisionContextKey struct{}

// Guard enforces route policies for an httpx.Router. A zero Guard is invalid;
// construct one with New.
//
//nolint:govet // fieldalignment: internal layout is not part of the contract.
type Guard struct {
	mu             sync.RWMutex
	state          *sealedState
	installed      map[*httpx.Router]struct{}
	decider        *security.Decider
	authenticators []security.Authenticator
	challenges     []string
	sessions       *security.Sessions
	rateStore      security.RateLimitStore
	rateLimits     map[string]security.RateLimit
	rateKey        func(ctx context.Context, req *http.Request, principal security.Principal) string
	crossOrigin    *http.CrossOriginProtection
	cookies        cookieConfig
	csrfHeader     string
	csrfFormField  string
	maxFormBytes   int64
	now            func() time.Time
	onError        ErrorFunc
	public         map[string]struct{}
	signedIn       map[string]struct{}
}

// New validates configuration and builds a Guard. The guard refuses every
// request until Seal succeeds.
func New(cfg Config) (*Guard, error) {
	if cfg.Decider == nil {
		return nil, fmt.Errorf("%w: decider is required", ErrInvalidConfig)
	}
	authenticators := make([]security.Authenticator, len(cfg.Authenticators))
	challenges := make([]string, 0, len(cfg.Authenticators))
	for i, authenticator := range cfg.Authenticators {
		if isNilValue(authenticator) {
			return nil, fmt.Errorf("%w: authenticator %d is nil", ErrInvalidConfig, i)
		}
		authenticators[i] = authenticator
		if challenger, ok := authenticator.(security.Challenger); ok {
			challenge := challenger.Challenge()
			if challenge != "" && !slices.Contains(challenges, challenge) {
				challenges = append(challenges, challenge)
			}
		}
	}

	rateLimits := make(map[string]security.RateLimit, len(cfg.RateLimits))
	for policy, limit := range cfg.RateLimits {
		if err := limit.Validate(); err != nil {
			return nil, fmt.Errorf("%w: rate limit %q: %w", ErrInvalidConfig, policy, err)
		}
		rateLimits[policy] = limit
	}
	if len(rateLimits) > 0 && cfg.RateStore == nil {
		return nil, fmt.Errorf("%w: rate store is required when rate limits are configured", ErrInvalidConfig)
	}

	crossOrigin := http.NewCrossOriginProtection()
	for _, origin := range cfg.TrustedOrigins {
		if err := crossOrigin.AddTrustedOrigin(origin); err != nil {
			return nil, fmt.Errorf("%w: trusted origin %q: %w", ErrInvalidConfig, origin, err)
		}
	}

	maxFormBytes := cfg.MaxFormBytes
	if maxFormBytes == 0 {
		maxFormBytes = DefaultMaxFormBytes
	}
	if maxFormBytes < 0 {
		return nil, fmt.Errorf("%w: max form bytes must not be negative", ErrInvalidConfig)
	}

	csrfHeader := cfg.CSRFHeader
	if csrfHeader == "" {
		csrfHeader = DefaultCSRFHeader
	}
	csrfFormField := cfg.CSRFFormField
	if csrfFormField == "" {
		csrfFormField = DefaultCSRFFormField
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	cookies := cookieConfig{name: SecureCookieName, secure: true}
	if cfg.AllowInsecureCookiesForLocalDevelopmentOnly {
		cookies = cookieConfig{name: InsecureLocalDevelopmentCookieName, secure: false}
	}

	return &Guard{
		decider:        cfg.Decider,
		installed:      make(map[*httpx.Router]struct{}),
		authenticators: authenticators,
		challenges:     challenges,
		sessions:       cfg.Sessions,
		rateStore:      cfg.RateStore,
		rateLimits:     rateLimits,
		rateKey:        cfg.RateKey,
		crossOrigin:    crossOrigin,
		cookies:        cookies,
		csrfHeader:     csrfHeader,
		csrfFormField:  csrfFormField,
		maxFormBytes:   maxFormBytes,
		now:            now,
		onError:        cfg.OnError,
		public:         make(map[string]struct{}),
		signedIn:       make(map[string]struct{}),
	}, nil
}

func isNilValue(value any) bool {
	if value == nil {
		return true
	}
	reflected := reflect.ValueOf(value)
	switch reflected.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return reflected.IsNil()
	default:
		return false
	}
}

// Middleware returns the named middleware that enforces the sealed routes.
func (g *Guard) Middleware() httpx.MiddlewareSpec {
	return httpx.MiddlewareSpec{
		Name: MiddlewareName,
		Middleware: func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				state := g.sealedState()
				if state == nil {
					writeProblem(w, req, http.StatusServiceUnavailable, "GUARD_NOT_SEALED", "Service Unavailable")
					return
				}
				if !g.checkRouteSnapshot(state, req.Context(), req) {
					writeProblem(w, req, http.StatusServiceUnavailable, "GUARD_ROUTES_CHANGED", "Service Unavailable")
					return
				}
				handler, pattern := state.mux.Handler(req)
				if pattern == "" {
					settleUnmatched(w, handler, req)
					return
				}
				route, found := state.routes[pattern]
				if !found {
					writeProblem(w, req, http.StatusNotFound, "NOT_FOUND", "Not Found")
					return
				}
				requestState := &requestState{guard: g, request: req, writer: w}
				requestContext := context.WithValue(req.Context(), requestContextKey{}, requestState)
				requestContext = context.WithValue(requestContext, guardDecisionContextKey{}, pattern)
				req = req.WithContext(requestContext)
				requestState.request = req
				g.serveRoute(w, req, next, route)
			})
		},
	}
}

// sealingMiddleware is installed by Seal last so it runs immediately before
// the route. It verifies that the request still matches the route the named
// guard middleware decided on.
func (g *Guard) sealingMiddleware() httpx.MiddlewareSpec {
	return httpx.MiddlewareSpec{
		Name: MiddlewareName,
		Middleware: func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				state := g.sealedState()
				if state == nil {
					writeProblem(w, req, http.StatusServiceUnavailable, "GUARD_NOT_SEALED", "Service Unavailable")
					return
				}
				decision, ok := req.Context().Value(guardDecisionContextKey{}).(string)
				if !ok || decision == "" {
					g.reportError(req.Context(), "", ErrRouteMismatch)
					writeProblem(w, req, http.StatusInternalServerError, "GUARD_ROUTE_MISMATCH", "Internal Server Error")
					return
				}
				_, pattern := state.mux.Handler(req)
				if pattern == "" || pattern != decision {
					routeName := ""
					if route, found := state.routes[decision]; found {
						routeName = route.name
					}
					g.reportError(req.Context(), routeName, ErrRouteMismatch)
					writeProblem(w, req, http.StatusInternalServerError, "GUARD_ROUTE_MISMATCH", "Internal Server Error")
					return
				}
				next.ServeHTTP(w, req)
			})
		},
	}
}

func (g *Guard) checkRouteSnapshot(state *sealedState, ctx context.Context, req *http.Request) bool {
	state.checkOnce.Do(func() {
		g.verifyRouteSnapshot(state, ctx, req)
	})
	return !state.changed
}

func (g *Guard) verifyRouteSnapshot(state *sealedState, ctx context.Context, req *http.Request) {
	current := state.router.Descriptors()
	if !reflect.DeepEqual(state.descriptors, current) {
		state.changed = true
		g.reportError(ctx, routeNameForRequest(current, req), ErrRoutesChanged)
	}
}

func routeNameForRequest(descriptors []httpx.RouteDescriptor, req *http.Request) (name string) {
	defer func() {
		if recover() != nil {
			name = ""
		}
	}()
	mux := http.NewServeMux()
	names := make(map[string]string, len(descriptors))
	for _, descriptor := range descriptors {
		if descriptor.Method == "" || descriptor.Pattern == "" {
			continue
		}
		pattern := descriptor.Method + " " + descriptor.Pattern
		if _, duplicate := names[pattern]; duplicate {
			continue
		}
		mux.Handle(pattern, http.NotFoundHandler())
		names[pattern] = descriptor.Name
	}
	_, pattern := mux.Handler(req)
	return names[pattern]
}

func (g *Guard) reportError(ctx context.Context, route string, err error) {
	if g.onError == nil || err == nil {
		return
	}
	g.onError(ctx, route, err)
}

func (g *Guard) sealedState() *sealedState {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.state
}

type responseCapture struct {
	header http.Header
	status int
}

func newResponseCapture() *responseCapture {
	return &responseCapture{header: make(http.Header)}
}

func (c *responseCapture) Header() http.Header { return c.header }

func (c *responseCapture) WriteHeader(status int) {
	if c.status == 0 {
		c.status = status
	}
}

func (c *responseCapture) Write(data []byte) (int, error) {
	if c.status == 0 {
		c.status = http.StatusOK
	}
	return len(data), nil
}

func settleUnmatched(w http.ResponseWriter, handler http.Handler, req *http.Request) {
	capture := newResponseCapture()
	handler.ServeHTTP(capture, req)
	if capture.status == http.StatusMethodNotAllowed {
		copyHeaders(w.Header(), capture.header)
		writeProblem(w, req, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method Not Allowed")
		return
	}
	if capture.status == http.StatusNotFound {
		copyHeaders(w.Header(), capture.header)
	}
	writeProblem(w, req, http.StatusNotFound, "NOT_FOUND", "Not Found")
}

func copyHeaders(destination, source http.Header) {
	for key, values := range source {
		destination[key] = slices.Clone(values)
	}
}

// Public declares named routes that skip authentication, CSRF and permission
// checks. Declarations are made before Seal.
func (g *Guard) Public(names ...string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, name := range names {
		g.public[name] = struct{}{}
	}
}

// SignedIn declares named routes that require any signed-in principal but no
// permission. Declarations are made before Seal.
func (g *Guard) SignedIn(names ...string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, name := range names {
		g.signedIn[name] = struct{}{}
	}
}

// SealProblem is one route declaration or route policy problem.
type SealProblem struct {
	Route   string
	Method  string
	Pattern string
	Problem string
}

// SealError lists every problem found by Seal.
type SealError struct {
	Problems []SealProblem
}

// Error renders every problem in deterministic order.
func (e *SealError) Error() string {
	if e == nil || len(e.Problems) == 0 {
		return "httpguard: seal failed"
	}
	parts := make([]string, 0, len(e.Problems))
	for _, problem := range e.Problems {
		label := strings.TrimSpace(problem.Method + " " + problem.Pattern)
		switch {
		case problem.Route != "" && label != "":
			label = problem.Route + " (" + label + ")"
		case problem.Route != "":
			label = problem.Route
		}
		if label == "" {
			parts = append(parts, problem.Problem)
			continue
		}
		parts = append(parts, label+": "+problem.Problem)
	}
	return "httpguard: seal failed: " + strings.Join(parts, "; ")
}

// Seal snapshots the router's descriptors and seals their policies. Every
// problem is reported at once; nothing is sealed when any problem exists.
func (g *Guard) Seal(router *httpx.Router) error {
	if router == nil {
		return fmt.Errorf("%w: router is required", ErrInvalidConfig)
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.state != nil {
		return ErrAlreadySealed
	}
	if g.installed == nil {
		g.installed = make(map[*httpx.Router]struct{})
	}
	_, alreadyInstalled := g.installed[router]
	descriptors := router.Descriptors()
	routes := make(map[string]sealedRoute, len(descriptors))
	mux := http.NewServeMux()
	seenPatterns := make(map[string]struct{}, len(descriptors))
	routeNames := make(map[string]struct{}, len(descriptors))
	var problems []SealProblem

	for _, descriptor := range descriptors {
		if descriptor.Name != "" {
			routeNames[descriptor.Name] = struct{}{}
		}
		_, isPublic := g.public[descriptor.Name]
		_, isSignedIn := g.signedIn[descriptor.Name]
		if descriptor.Name == "" {
			isPublic = false
			isSignedIn = false
		}
		route := sealedRoute{
			name:        descriptor.Name,
			method:      descriptor.Method,
			pattern:     descriptor.Pattern,
			permissions: slices.Clone(descriptor.Permissions),
			ratePolicy:  descriptor.RatePolicy,
			public:      isPublic,
			signedIn:    isSignedIn,
		}

		problem := func(text string) {
			problems = append(problems, SealProblem{
				Route:   descriptor.Name,
				Method:  descriptor.Method,
				Pattern: descriptor.Pattern,
				Problem: text,
			})
		}
		if descriptor.Name == "" {
			problem("route has no name")
		}
		if len(descriptor.Permissions) == 0 && !isPublic && !isSignedIn {
			problem("route has no permission and is neither Public nor SignedIn")
		}
		if isPublic && isSignedIn {
			problem("route is declared both Public and SignedIn")
		}
		if len(descriptor.Permissions) > 0 && (isPublic || isSignedIn) {
			problem("route with a permission cannot also be Public or SignedIn")
		}
		for _, permission := range descriptor.Permissions {
			switch {
			case strings.TrimSpace(permission) == "":
				problem("permission must not be empty")
			case permission != strings.TrimSpace(permission):
				problem(fmt.Sprintf("permission %q must not have surrounding whitespace", permission))
			}
		}
		if descriptor.RatePolicy != "" {
			limit, ok := g.rateLimits[descriptor.RatePolicy]
			if !ok {
				problem(fmt.Sprintf("rate policy %q has no configured limit", descriptor.RatePolicy))
			} else {
				route.rateLimit = limit
				route.hasRateLimit = true
			}
		}
		requiredMiddleware := 1
		if alreadyInstalled {
			requiredMiddleware = 2
		}
		middlewareCount := 0
		for _, name := range descriptor.Middleware {
			if name == MiddlewareName {
				middlewareCount++
			}
		}
		if middlewareCount < requiredMiddleware {
			problem("route does not have the httpguard middleware")
		}

		if descriptor.Method == "" || descriptor.Pattern == "" {
			problem("route method and pattern are required")
			continue
		}
		pattern := descriptor.Method + " " + descriptor.Pattern
		if _, duplicate := seenPatterns[pattern]; duplicate {
			problem("duplicate route method and pattern")
			continue
		}
		registered := true
		func() {
			defer func() {
				if recovered := recover(); recovered != nil {
					registered = false
					problem(fmt.Sprintf("route pattern is invalid: %v", recovered))
				}
			}()
			mux.Handle(pattern, http.NotFoundHandler())
		}()
		if registered {
			seenPatterns[pattern] = struct{}{}
			routes[pattern] = route
		}
	}

	declared := make([]string, 0, len(g.public)+len(g.signedIn))
	for name := range g.public {
		declared = append(declared, name)
	}
	for name := range g.signedIn {
		if _, duplicate := g.public[name]; !duplicate {
			declared = append(declared, name)
		}
	}
	slices.Sort(declared)
	for _, name := range declared {
		if _, exists := routeNames[name]; !exists {
			if _, isPublic := g.public[name]; isPublic {
				problems = append(problems, SealProblem{Route: name, Problem: "Public declaration matches no route"})
			}
			if _, isSignedIn := g.signedIn[name]; isSignedIn {
				problems = append(problems, SealProblem{Route: name, Problem: "SignedIn declaration matches no route"})
			}
		}
	}

	slices.SortFunc(problems, func(a, b SealProblem) int {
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
	if !alreadyInstalled {
		router.Use(g.sealingMiddleware())
		g.installed[router] = struct{}{}
	}
	if len(problems) > 0 {
		return &SealError{Problems: problems}
	}
	sealedDescriptors := router.Descriptors()
	g.state = &sealedState{
		mux:         mux,
		routes:      routes,
		router:      router,
		descriptors: sealedDescriptors,
	}
	return nil
}

//nolint:govet // fieldalignment: internal layout is not part of the contract.
type authState struct {
	err        error
	result     security.AuthResult
	session    security.Session
	hasSession bool
}

func (g *Guard) serveRoute(w http.ResponseWriter, req *http.Request, next http.Handler, route sealedRoute) {
	ctx := req.Context()
	if route.public {
		if err := g.crossOrigin.Check(req); err != nil {
			writeProblem(w, req, http.StatusForbidden, "CSRF_FAILED", "Forbidden")
			return
		}
		if !g.checkRateLimit(w, req, route, authState{}) {
			return
		}
		next.ServeHTTP(w, req)
		return
	}

	if err := g.crossOrigin.Check(req); err != nil {
		writeProblem(w, req, http.StatusForbidden, "CSRF_FAILED", "Forbidden")
		return
	}
	state := g.authenticate(ctx, req)
	if !g.checkRateLimit(w, req, route, state) {
		return
	}
	if state.err != nil {
		g.reportError(ctx, route.name, state.err)
		writeProblem(w, req, http.StatusInternalServerError, "INTERNAL_ERROR", "Internal Server Error")
		return
	}
	switch state.result.Outcome {
	case security.AuthAuthenticated:
	case security.AuthNoCredentials, security.AuthBadCredentials:
		g.writeUnauthenticated(w, req)
		return
	default:
		g.reportError(ctx, route.name, fmt.Errorf("%w: authenticator returned an unknown outcome", security.ErrInvalidAuthResult))
		writeProblem(w, req, http.StatusInternalServerError, "INTERNAL_ERROR", "Internal Server Error")
		return
	}
	if state.result.Mechanism == security.MechanismSession && isUnsafeMethod(req.Method) {
		if !state.hasSession {
			writeProblem(w, req, http.StatusForbidden, "CSRF_FAILED", "Forbidden")
			return
		}
		ok, failure, csrfErr := g.verifyCSRFToken(req, state.session)
		switch failure {
		case 0:
			if !ok {
				writeProblem(w, req, http.StatusForbidden, "CSRF_FAILED", "Forbidden")
				return
			}
		case http.StatusRequestEntityTooLarge:
			writeProblem(w, req, http.StatusRequestEntityTooLarge, "REQUEST_ENTITY_TOO_LARGE", "Request Entity Too Large")
			return
		default:
			g.reportError(ctx, route.name, csrfErr)
			writeProblem(w, req, http.StatusInternalServerError, "INTERNAL_ERROR", "Internal Server Error")
			return
		}
	}
	if len(route.permissions) > 0 {
		decision, err := g.decider.DecideAll(ctx, state.result.Principal, route.permissions, nil)
		if err != nil {
			g.reportError(ctx, route.name, err)
		}
		if err != nil || !decision.Allowed {
			writeProblem(w, req, http.StatusForbidden, "FORBIDDEN", "Forbidden")
			return
		}
	}
	requestContext := security.WithPrincipal(ctx, state.result.Principal)
	if state.hasSession {
		requestContext = withSession(requestContext, state.session)
	}
	if requestContextState := requestStateFor(ctx, g); requestContextState != nil {
		requestContextState.session = state.session
		requestContextState.hasSession = state.hasSession
	}
	next.ServeHTTP(w, req.WithContext(requestContext))
}

func (g *Guard) authenticate(ctx context.Context, req *http.Request) authState {
	for _, authenticator := range g.authenticators {
		result, err := authenticator.Authenticate(ctx, req)
		if err != nil {
			return authState{err: err}
		}
		switch result.Outcome {
		case security.AuthAuthenticated:
			if result.Principal.IsAnonymous() {
				return authState{err: fmt.Errorf("%w: authenticator authenticated an anonymous principal", security.ErrInvalidAuthResult)}
			}
			return authState{result: result}
		case security.AuthNoCredentials:
			if !result.Principal.IsAnonymous() {
				return authState{err: fmt.Errorf("%w: authenticator returned a principal with no credentials", security.ErrInvalidAuthResult)}
			}
		case security.AuthBadCredentials:
			if !result.Principal.IsAnonymous() {
				return authState{err: fmt.Errorf("%w: authenticator returned a principal with bad credentials", security.ErrInvalidAuthResult)}
			}
			return authState{result: result}
		default:
			return authState{err: fmt.Errorf("%w: authenticator returned an unknown outcome", security.ErrInvalidAuthResult)}
		}
	}
	if g.sessions != nil {
		result, session, hasSession, err := g.authenticateSession(ctx, req)
		if err != nil {
			return authState{err: err}
		}
		return authState{result: result, session: session, hasSession: hasSession}
	}
	return authState{result: security.NoCredentials()}
}

func (g *Guard) writeUnauthenticated(w http.ResponseWriter, req *http.Request) {
	for _, challenge := range g.challenges {
		w.Header().Add("WWW-Authenticate", challenge)
	}
	writeProblem(w, req, http.StatusUnauthorized, "UNAUTHENTICATED", "Unauthorized")
}

func (g *Guard) checkRateLimit(w http.ResponseWriter, req *http.Request, route sealedRoute, state authState) bool {
	if route.ratePolicy == "" {
		return true
	}
	if !route.hasRateLimit || g.rateStore == nil {
		g.reportError(req.Context(), route.name, fmt.Errorf("%w: route %q has no configured rate limit", ErrInvalidConfig, route.ratePolicy))
		writeProblem(w, req, http.StatusServiceUnavailable, "RATE_LIMIT_UNAVAILABLE", "Service Unavailable")
		return false
	}
	principal := security.Anonymous()
	if state.err == nil && state.result.Outcome == security.AuthAuthenticated {
		principal = state.result.Principal
	}
	var clientKey string
	switch {
	case g.rateKey != nil:
		clientKey = g.rateKey(req.Context(), req, principal)
	case !principal.IsAnonymous():
		clientKey = "principal:" + principal.ID()
	default:
		clientKey = "remote:" + remoteHost(req.RemoteAddr)
	}
	key := route.ratePolicy + ":" + clientKey
	result, err := g.rateStore.Allow(req.Context(), key, route.rateLimit, g.now())
	if err != nil {
		g.reportError(req.Context(), route.name, err)
		writeProblem(w, req, http.StatusServiceUnavailable, "RATE_LIMIT_UNAVAILABLE", "Service Unavailable")
		return false
	}
	if !result.Allowed {
		seconds := max(int64(math.Ceil(result.RetryAfter.Seconds())), int64(1))
		w.Header().Set("Retry-After", strconv.FormatInt(seconds, 10))
		writeProblem(w, req, http.StatusTooManyRequests, "RATE_LIMITED", "Too Many Requests")
		return false
	}
	return true
}

func remoteHost(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	address, parseErr := netip.ParseAddr(host)
	if parseErr != nil {
		return host
	}
	address = address.WithZone("").Unmap()
	if address.Is4() {
		return address.String()
	}
	if address.Is6() {
		return netip.PrefixFrom(address, 64).Masked().String()
	}
	return host
}

func isUnsafeMethod(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodTrace:
		return false
	default:
		return true
	}
}

func writeProblem(w http.ResponseWriter, req *http.Request, status int, code, title string) {
	_ = httpx.NewProblem(status, code, title).WriteTo(req.Context(), w)
}
