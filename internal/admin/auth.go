package admin

import (
	"errors"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"ipproxy/internal/config"
	"ipproxy/internal/store"
	"ipproxy/internal/webui"
)

// Session and login constants. Named rather than inlined because two of them
// (cookie name and the 401 shape) are also depended on by the web client.
const (
	// sessionCookieName deliberately differs from the old ipproxy_admin token
	// cookie: a browser that still holds one must not be mistaken for a logged-in
	// session, and the two have different provenance (HMAC of an expiry vs a
	// shared secret).
	sessionCookieName = "ipproxy_session"
	// sessionTTL is how long a login lasts. Matches the documented default.
	sessionTTL = 24 * time.Hour
	// loginWindow and loginMaxFailures bound brute force. In-process only:
	// persisting it would mean writing a row per failed attempt to a
	// single-connection database, and the threat here is a script, not an
	// auditor. A restart clearing the counter is acceptable.
	loginWindow      = 5 * time.Minute
	loginMaxFailures = 10
	// minPasswordLen is shared by every path that sets a panel password so the
	// wizard, the settings form and --reset-admin-password cannot disagree.
	minPasswordLen = 6
)

// errAuthNotReady means the server was built without a store (tests that only
// exercise the proxy-facing handlers). Auth then cannot be enforced, and the
// endpoints answer 503 rather than silently allowing everything.
var errAuthNotReady = errors.New("鉴权接口未就绪")

// loginLimiter counts failures per client IP.
//
// A plain map guarded by a mutex is enough at this scale: one user, one panel,
// maybe a handful of concurrent tabs.
type loginLimiter struct {
	mu sync.Mutex
	fs map[string]*failWindow
	// lastSweep bounds how often expired windows are reaped. Purely a map of source
	// addresses, so growth is driven by clients, not by this program: without a sweep an
	// attacker cycling addresses (or a busy NAT) adds an entry per address and nothing
	// ever removes it, because blocked() only reaps the key it was asked about. That is an
	// unbounded allocation reached without any credentials.
	lastSweep time.Time
}

// limiterSweepInterval is how often the whole map is scanned for expired windows.
const limiterSweepInterval = time.Minute

// sweepLocked drops every window older than loginWindow.
//
// Amortised: called at most once per limiterSweepInterval from fail(), it is O(n) a few
// times per hour instead of O(1) per attempt with unbounded retention.
func (l *loginLimiter) sweepLocked(now time.Time) {
	if !l.lastSweep.IsZero() && now.Sub(l.lastSweep) < limiterSweepInterval {
		return
	}
	l.lastSweep = now
	for ip, w := range l.fs {
		if now.Sub(w.since) > loginWindow {
			delete(l.fs, ip)
		}
	}
}

type failWindow struct {
	count int
	since time.Time
}

func newLoginLimiter() *loginLimiter { return &loginLimiter{fs: map[string]*failWindow{}} }

// blocked reports whether ip is over the limit, and how long until it clears.
func (l *loginLimiter) blocked(ip string, now time.Time) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	w, ok := l.fs[ip]
	if !ok {
		return false, 0
	}
	if now.Sub(w.since) > loginWindow {
		// The window expired; forget it so a user who fat-fingered yesterday is
		// not locked out today.
		delete(l.fs, ip)
		return false, 0
	}
	if w.count < loginMaxFailures {
		return false, 0
	}
	return true, loginWindow - now.Sub(w.since)
}

// fail records a failed attempt.
func (l *loginLimiter) fail(ip string, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.sweepLocked(now)
	w, ok := l.fs[ip]
	if !ok || now.Sub(w.since) > loginWindow {
		l.fs[ip] = &failWindow{count: 1, since: now}
		return
	}
	w.count++
}

// reset clears the counter after a successful login.
func (l *loginLimiter) reset(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.fs, ip)
}

// clientIP is the TCP peer, not a forwarded header. This program terminates no
// TLS and trusts no proxy, so X-Forwarded-For would be attacker-controlled input
// that lets one address disable the rate limit for everybody.
func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// authState is the answer to "do I need to log in, and am I".
type authState struct {
	Required      bool   `json:"required"`
	Authenticated bool   `json:"authenticated"`
	User          string `json:"user"`
	// Loopback explains why login is not required, so the client does not have to
	// guess that an empty password simply means "skip".
	Loopback bool `json:"loopback"`
}

// currentAuthState computes the state for a request.
func (s *Server) currentAuthState(r *http.Request) authState {
	st := authState{}
	if s.console == nil || s.console.st == nil {
		// No store: the password state is unknowable, so no login can be
		// verified. The real binary always has a store (main opens it before the
		// server); this path exists for tests and for a hypothetical store-less
		// embed. It degrades to the pre-login rule rather than answering
		// "authenticated" for everything, so a store-less console on a LAN
		// address still refuses instead of silently opening up.
		loop := isLoopbackListen(s.cfg.Admin.Listen)
		return authState{Loopback: loop, Required: !loop, Authenticated: loop}
	}
	auth := s.console.st.Auth()
	hasPW, err := auth.IsPasswordSet()
	if err != nil {
		// Cannot read the database: assume a password is required. Failing closed
		// is the only safe answer, and the caller reports the error rather than
		// locking the operator out permanently.
		return authState{Required: true}
	}
	st.User = auth.User()
	st.Loopback = isLoopbackListen(s.cfg.Admin.Listen)
	// Login is waived only for the single-user desktop case: loopback listener AND
	// no password set. Setting a password is an explicit request for a login even
	// on loopback, because the reason to set one is usually "someone else uses
	// this machine".
	st.Required = hasPW || !st.Loopback
	st.Authenticated = !st.Required || s.sessionValid(r)
	return st
}

// sessionValid reports whether the request carries a good session cookie.
func (s *Server) sessionValid(r *http.Request) bool {
	if s.console == nil || s.console.st == nil {
		return false
	}
	c, err := r.Cookie(sessionCookieName)
	if err != nil || c.Value == "" {
		return false
	}
	return s.console.st.Auth().VerifyCookie(c.Value) == nil
}

// setSessionCookie mints and sends a session cookie.
func (s *Server) setSessionCookie(w http.ResponseWriter) (time.Time, error) {
	if s.console == nil || s.console.st == nil {
		return time.Time{}, errAuthNotReady
	}
	val, exp, err := s.console.st.Auth().SessionCookie(sessionTTL)
	if err != nil {
		return time.Time{}, err
	}
	http.SetCookie(w, &http.Cookie{
		Name:  sessionCookieName,
		Value: val,
		Path:  "/",
		// HttpOnly: the cookie is only ever read by the server, and leaving it
		// reachable from JavaScript turns any XSS into a session theft.
		HttpOnly: true,
		// Lax rather than Strict: with Strict, following a link into the panel
		// from anywhere else omits the cookie and shows the login page, which
		// reads as "my session died" when it did not.
		SameSite: http.SameSiteLaxMode,
		// Secure is off because this server speaks plain HTTP; enabling it would
		// silently prevent the cookie from being stored at all. It becomes
		// correct when a TLS-terminating reverse proxy is in front, which is
		// deployment-specific and not detectable from here.
		Secure:  false,
		Expires: exp,
		MaxAge:  int(time.Until(exp).Seconds()),
	})
	return exp, nil
}

func clearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
		Expires:  time.Unix(1, 0),
	})
}

// --- endpooints ---------------------------------------------------------

// handleAuthState answers GET /api/auth/state. Never guarded: the client has to
// be able to ask whether a login is needed before it can show one.
func (s *Server) handleAuthState(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "需要 GET", http.StatusMethodNotAllowed)
		return
	}
	s.writeAuthState(w, s.currentAuthState(r))
}

// writeAuthState answers with one computed state.
//
// Split from the handler because the WebSocket dispatch has no *http.Request to hand over:
// its request is synthetic, with no cookies, so currentAuthState would report a session it
// already accepted as logged out. Passing the state in keeps that decision at the call site,
// where the information actually is, instead of threading a fake request through the check.
func (s *Server) writeAuthState(w http.ResponseWriter, st authState) {
	// has_password lets the settings page say whether a password exists at all.
	//
	// Without it the browser has to infer that from "required", and the inference is
	// wrong in a case that matters: on loopback WITH a password configured, the page
	// showed "未设置密码". The operator then believes they have no password, while
	// login is in fact enforced -- and the only other way to learn the truth is to
	// restart and try to log in. It reveals nothing beyond what an unauthenticated
	// login attempt already does (the endpoint answers 400 "尚未设置面板密码").
	hasPassword := false
	if s.console != nil && s.console.st != nil {
		if set, err := s.console.st.Auth().IsPasswordSet(); err == nil {
			hasPassword = set
		}
	}
	writeJSON(w, map[string]any{
		"ok":            true,
		"required":      st.Required,
		"authenticated": st.Authenticated,
		"user":          st.User,
		"loopback":      st.Loopback,
		"has_password":  hasPassword,
	})
}

// sessionAuthState is the state for a caller that already passed the handshake.
//
// Reached only from the WebSocket dispatch, where the connection was authenticated before the
// upgrade. currentAuthState with the synthetic request would answer "not authenticated", and
// the settings page would then offer to set a password that already exists.
func (s *Server) sessionAuthState() authState {
	// Built from the store, not from currentAuthState(nil).
	//
	// currentAuthState dereferences the request to read the cookie, so passing nil panics --
	// and "bypass the check by lying to it" is the wrong shape anyway: the state this wants
	// is "authenticated", which is exactly what the derived one refuses to say without a
	// cookie. Constructing it keeps the two derivations independent.
	st := authState{Authenticated: true}
	if s.console == nil || s.console.st == nil {
		// No store means no password can exist, so login was never required. Same
		// degradation as currentAuthState's store-less branch.
		st.Loopback = isLoopbackListen(s.cfg.Admin.Listen)
		st.Required = false
		return st
	}
	auth := s.console.st.Auth()
	st.User = auth.User()
	st.Loopback = isLoopbackListen(s.cfg.Admin.Listen)
	st.Required = false
	return st
}

// handleLogin answers POST /api/auth/login.
func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "需要 POST", http.StatusMethodNotAllowed)
		return
	}
	if s.console == nil || s.console.st == nil {
		writeJSONStatus(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "err": errAuthNotReady.Error()})
		return
	}
	auth := s.console.st.Auth()
	hasPW, err := auth.IsPasswordSet()
	if err != nil {
		writeJSONStatus(w, http.StatusInternalServerError, map[string]any{"ok": false, "err": "读取密码状态失败: " + err.Error()})
		return
	}
	if !hasPW {
		// Telling the truth here beats a confusing "用户名或密码错误" for an account
		// that has no password at all. It leaks only that no password is
		// configured, which the operator can see anyway.
		writeJSONStatus(w, http.StatusBadRequest, map[string]any{
			"ok": false, "err": "尚未设置面板密码；可在本机直接打开面板设置，或用 --reset-admin-password 重置",
		})
		return
	}

	ip := clientIP(r)
	now := time.Now()
	if blocked, wait := s.logins.blocked(ip, now); blocked {
		w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds())+1))
		writeJSONStatus(w, http.StatusTooManyRequests, map[string]any{
			"ok": false, "err": "尝试过于频繁，请稍后再试",
		})
		return
	}

	var body struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decodeStrict(r, &body); err != nil {
		writeJSONStatus(w, http.StatusBadRequest, map[string]any{"ok": false, "err": err.Error()})
		return
	}
	if err := auth.Verify(body.Username, body.Password); err != nil {
		s.logins.fail(ip, now)
		// One message for both wrong-username and wrong-password: distinguishing
		// them turns the form into a username oracle.
		writeJSONStatus(w, http.StatusUnauthorized, map[string]any{
			"ok": false, "err": "用户名或密码错误",
		})
		return
	}
	s.logins.reset(ip)

	exp, err := s.setSessionCookie(w)
	if err != nil {
		writeJSONStatus(w, http.StatusInternalServerError, map[string]any{"ok": false, "err": err.Error()})
		return
	}
	writeJSON(w, map[string]any{
		"ok": true, "user": auth.User(), "expires_at": exp.Unix(),
	})
}

// handleLogout answers POST /api/auth/logout[?all=1].
func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "需要 POST", http.StatusMethodNotAllowed)
		return
	}
	if s.console == nil || s.console.st == nil {
		writeJSONStatus(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "err": errAuthNotReady.Error()})
		return
	}
	all := r.URL.Query().Get("all") == "1"
	if all {
		// Rotating the signing key invalidates every cookie ever minted. This is
		// the "I think someone else has my session" button; changing the password
		// does the same thing, but requires changing the password.
		if err := s.console.st.Auth().InvalidateSessions(); err != nil {
			writeJSONStatus(w, http.StatusInternalServerError, map[string]any{"ok": false, "err": err.Error()})
			return
		}
	}
	clearSessionCookie(w)
	writeJSON(w, map[string]any{"ok": true, "all": all})
}

// handleSetPassword answers POST /api/auth/password.
//
// Deliberately not part of PUT /api/settings: the password is not in the settings
// row (it is a bcrypt hash in schema_meta), so routing it through the settings API
// is what produced the original bug -- the form wrote server.auth.password, the
// PROXY credentials, while the panel password silently did not change.
func (s *Server) handleSetPassword(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "需要 POST", http.StatusMethodNotAllowed)
		return
	}
	if s.console == nil || s.console.st == nil {
		writeJSONStatus(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "err": errAuthNotReady.Error()})
		return
	}
	auth := s.console.st.Auth()

	var body struct {
		Current  string `json:"current"`
		Password string `json:"password"`
	}
	if err := decodeStrict(r, &body); err != nil {
		writeJSONStatus(w, http.StatusBadRequest, map[string]any{"ok": false, "err": err.Error()})
		return
	}

	hasPW, err := auth.IsPasswordSet()
	if err != nil {
		writeJSONStatus(w, http.StatusInternalServerError, map[string]any{"ok": false, "err": err.Error()})
		return
	}
	// Changing an existing password requires the current one, even from an
	// authenticated session: it is the difference between "a logged-in tab
	// changed the password" and "someone at an unlocked browser did".
	if hasPW {
		if err := auth.Verify("", body.Current); err != nil {
			writeJSONStatus(w, http.StatusUnauthorized, map[string]any{"ok": false, "err": "当前密码不正确"})
			return
		}
	}
	pw := strings.TrimSpace(body.Password)
	if len(pw) < minPasswordLen {
		writeJSONStatus(w, http.StatusBadRequest, map[string]any{
			"ok": false, "err": "面板密码至少 " + strconv.Itoa(minPasswordLen) + " 位",
		})
		return
	}
	if err := auth.SetPassword("admin", pw); err != nil {
		writeJSONStatus(w, http.StatusInternalServerError, map[string]any{"ok": false, "err": "保存密码失败: " + err.Error()})
		return
	}
	// SetPassword already rotated the signing key, so the cookie this request
	// arrived with is now invalid. Mint a fresh one, otherwise the operator is
	// logged out by their own successful password change.
	if s.deps != nil && s.deps.Cfg != nil {
		if cfg := s.deps.Cfg(); cfg != nil {
			cfg.Admin.HasPassword = true
		}
	}
	exp, cerr := s.setSessionCookie(w)
	resp := map[string]any{"ok": true, "note": "密码已更新，其它设备上的登录已失效"}
	if cerr == nil {
		resp["expires_at"] = exp.Unix()
	}
	writeJSON(w, resp)
}

// guard enforces authentication for everything it wraps.
//
// Three-way decision, in this order:
//
//  1. an auth endpoint or the login page: always allowed through
//  2. a valid session cookie, or the no-login-needed configuration
//  3. otherwise: an API request gets 401 JSON, a page request gets the app
//     shell (which routes to the login view)
//
// Point 3 is why this cannot simply answer 401: opening the panel in a browser
// and receiving a JSON blob is how a login screen becomes a support ticket.
func (s *Server) guard(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// Bound the response here rather than with a server-wide WriteTimeout: a
		// server-wide one is absolute from the request head, so it cannot distinguish a
		// stalled write from a slow one. Every guarded route gets a per-request deadline
		// instead.
		writeDeadline(w)
		if isAuthExempt(r.URL.Path) {
			next(w, r)
			return
		}
		st := s.currentAuthState(r)
		if st.Authenticated {
			next(w, r)
			return
		}
		if isAPIPath(r.URL.Path) {
			writeJSONStatus(w, http.StatusUnauthorized, map[string]any{
				"ok": false, "err": "需要登录", "login_required": true,
			})
			return
		}
		// Build output is served as-is so the browser gets the right MIME type.
		//
		// This branch must come before the SPA fallback below. Answering
		// /assets/index-*.js with index.html made the browser reject the module
		// script ("Expected a JavaScript module but the server responded with
		// text/html"), so nothing mounted and the login form never appeared --
		// the panel looked dead on exactly the setup that needs a form.
		if webui.IsAsset(r.URL.Path) {
			webuiHandler.ServeHTTP(w, r)
			return
		}
		// A page request: serve the SPA so it can render the login view. The
		// client decides between the login form and the panel from
		// /api/auth/state, so no redirect is needed and a deep link survives.
		serveShell(w, r)
	}
}

// isAuthExempt lists the paths that must work before logging in.
func isAuthExempt(path string) bool {
	switch path {
	case "/api/auth/login", "/api/auth/logout", "/api/auth/state":
		return true
	}
	return false
}

func isAPIPath(path string) bool {
	return strings.HasPrefix(path, "/api/")
}

// serveShell writes the console's index.html without letting the file server
// decide, so an unauthenticated deep link still gets the app.
func serveShell(w http.ResponseWriter, r *http.Request) {
	webuiHandler.ServeHTTP(w, withIndexPath(r))
}

// withIndexPath rewrites a deep link to "/" so the SPA fallback serves index.html
// rather than 404. Cloning the request keeps the caller's context and cookies.
func withIndexPath(r *http.Request) *http.Request {
	c := r.Clone(r.Context())
	c.URL.Path = "/"
	return c
}

// SyncAdminPasswordState copies the real password state from the database into the
// config before validation.
//
// The flag is derived, never stored, and every caller that validates must run this
// first. Without it the flag stays false and config.Validate refuses to bind the
// console to a non-loopback address even when a password exists -- which is the
// bug this function exists to fix. It was previously always false, so the check
// passed for the wrong reason: it never had a chance to see a password at all.
//
// A database error is returned rather than swallowed: guessing "no password" would
// reject a legitimate configuration, and guessing "has password" would let a
// passwordless console onto the LAN.
func SyncAdminPasswordState(st *store.Store, cfg *config.Config) error {
	if st == nil || cfg == nil {
		return nil
	}
	has, err := st.Auth().IsPasswordSet()
	if err != nil {
		return err
	}
	cfg.Admin.HasPassword = has
	if u := st.Auth().User(); u != "" {
		cfg.Admin.Username = u
	}
	return nil
}

// prepareForValidation is the one call every validating path makes: refresh the
// derived state, then normalize.
func prepareForValidation(st *store.Store, cfg *config.Config) error {
	if err := SyncAdminPasswordState(st, cfg); err != nil {
		return err
	}
	cfg.Normalize()
	return nil
}

// store returns the database handle, or nil when this server was built without
// one.
func (s *Server) store() *store.Store {
	if s.console == nil {
		return nil
	}
	return s.console.st
}
