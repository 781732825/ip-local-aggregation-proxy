package admin

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"ipproxy/internal/config"
	"ipproxy/internal/fixed"
	"ipproxy/internal/store"
)

// newGuardServer builds a Server with a real store so the password state and
// session cookies behave exactly as in production.
func newGuardServer(t *testing.T, adminListen, password string) *Server {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "auth.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { st.Close() })
	if password != "" {
		if err := st.Auth().SetPassword("admin", password); err != nil {
			t.Fatalf("set password: %v", err)
		}
	}

	cfg := config.Default()
	cfg.Server.Admin.Listen = adminListen
	if err := SyncAdminPasswordState(st, cfg); err != nil {
		t.Fatalf("sync password state: %v", err)
	}

	s := New(cfg.Server, nil, nil, nil, nil)
	s.WithConsole(NewConsole(st, nil, fixed.NewChecker(), NewPidRules()))
	return s
}

func doGuard(s *Server, path, remote string, mutate func(*http.Request)) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.RemoteAddr = remote
	if mutate != nil {
		mutate(req)
	}
	rec := httptest.NewRecorder()
	s.guard(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})(rec, req)
	return rec
}

// loginCookie logs in and returns the session cookie.
func loginCookie(t *testing.T, s *Server, password string) *http.Cookie {
	t.Helper()
	body := `{"username":"admin","password":"` + password + `"}`
	req := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(body))
	req.RemoteAddr = "127.0.0.1:5555"
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	s.handleLogin(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("login failed: %d %s", rec.Code, rec.Body.String())
	}
	for _, c := range rec.Result().Cookies() {
		if c.Name == sessionCookieName {
			return c
		}
	}
	t.Fatal("login set no session cookie")
	return nil
}

// TestLoopbackNoPasswordIsOpen is the single-user desktop case: it must not ask
// for a login every time.
func TestLoopbackNoPasswordIsOpen(t *testing.T) {
	s := newGuardServer(t, "127.0.0.1:9000", "")
	for _, remote := range []string{"127.0.0.1:1", "[::1]:1"} {
		if got := doGuard(s, "/api/pool", remote, nil).Code; got != http.StatusOK {
			t.Errorf("%s: status = %d, want 200", remote, got)
		}
	}
}

// TestLoopbackWithPasswordStillRequiresLogin: setting a password is an explicit
// request for a login, usually because someone else shares the machine. The
// listener being loopback must not waive it.
func TestLoopbackWithPasswordStillRequiresLogin(t *testing.T) {
	s := newGuardServer(t, "127.0.0.1:9000", "secret123")
	if got := doGuard(s, "/api/pool", "127.0.0.1:1", nil).Code; got != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", got)
	}
	c := loginCookie(t, s, "secret123")
	if got := doGuard(s, "/api/pool", "127.0.0.1:1", func(r *http.Request) {
		r.AddCookie(c)
	}).Code; got != http.StatusOK {
		t.Fatalf("after login status = %d, want 200", got)
	}
}

// TestPublicListenerRequiresLogin: the LAN case that the removed token used to
// cover.
func TestPublicListenerRequiresLogin(t *testing.T) {
	s := newGuardServer(t, "0.0.0.0:9000", "secret123")
	if got := doGuard(s, "/api/settings", "192.168.1.50:1", nil).Code; got != http.StatusUnauthorized {
		t.Fatalf("unauthenticated API status = %d, want 401", got)
	}
}

// TestPageRequestGetsShellNot401 is the whole reason guard branches on the path:
// a browser opening the panel must see a login form, not a JSON body.
func TestPageRequestGetsShellNot401(t *testing.T) {
	s := newGuardServer(t, "0.0.0.0:9000", "secret123")
	rec := doGuard(s, "/", "192.168.1.50:1", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (the shell)", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, "text/html") {
		t.Errorf("content type = %q, want html", ct)
	}
	if strings.Contains(rec.Body.String(), `"login_required"`) {
		t.Error("a page request was answered with the JSON error body")
	}
}

// TestDeepLinkGetsShell: /pool must not 404 for a logged-out visitor.
func TestDeepLinkGetsShell(t *testing.T) {
	s := newGuardServer(t, "0.0.0.0:9000", "secret123")
	if got := doGuard(s, "/pool", "192.168.1.50:1", nil).Code; got != http.StatusOK {
		t.Fatalf("deep link status = %d, want 200", got)
	}
}

// TestLoginRejectsWrongPasswordWithoutLeakingTheUsername.
func TestLoginRejectsWrongPassword(t *testing.T) {
	s := newGuardServer(t, "0.0.0.0:9000", "secret123")

	post := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(body))
		req.RemoteAddr = "10.0.0.9:1"
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		s.handleLogin(rec, req)
		return rec
	}

	wrongPw := post(`{"username":"admin","password":"nope"}`)
	wrongUser := post(`{"username":"someoneelse","password":"secret123"}`)
	if wrongPw.Code != http.StatusUnauthorized || wrongUser.Code != http.StatusUnauthorized {
		t.Fatalf("codes = %d/%d, want 401/401", wrongPw.Code, wrongUser.Code)
	}
	if wrongPw.Body.String() != wrongUser.Body.String() {
		t.Errorf("responses differ, which reveals whether the username exists:\n%s\n%s",
			wrongPw.Body.String(), wrongUser.Body.String())
	}
}

// TestLoginRateLimit: enough failures from one address must stop the attempts, and
// a success must clear the counter.
func TestLoginRateLimit(t *testing.T) {
	s := newGuardServer(t, "0.0.0.0:9000", "secret123")
	const ip = "203.0.113.7:1234"

	post := func(pw string) int {
		req := httptest.NewRequest(http.MethodPost, "/api/auth/login",
			strings.NewReader(`{"username":"admin","password":"`+pw+`"}`))
		req.RemoteAddr = ip
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		s.handleLogin(rec, req)
		return rec.Code
	}

	for i := 0; i < loginMaxFailures; i++ {
		if got := post("bad"); got != http.StatusUnauthorized {
			t.Fatalf("attempt %d: status = %d, want 401", i+1, got)
		}
	}
	if got := post("bad"); got != http.StatusTooManyRequests {
		t.Fatalf("after %d failures status = %d, want 429", loginMaxFailures, got)
	}
	// Even the correct password is refused while blocked: otherwise the limiter
	// would only slow down wrong guesses, which is not what it is for.
	if got := post("secret123"); got != http.StatusTooManyRequests {
		t.Fatalf("correct password while blocked = %d, want 429", got)
	}
}

// TestSuccessfulLoginResetsTheCounter.
func TestSuccessfulLoginResetsTheCounter(t *testing.T) {
	s := newGuardServer(t, "0.0.0.0:9000", "secret123")
	const ip = "203.0.113.8:1"

	post := func(pw string) int {
		req := httptest.NewRequest(http.MethodPost, "/api/auth/login",
			strings.NewReader(`{"username":"admin","password":"`+pw+`"}`))
		req.RemoteAddr = ip
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		s.handleLogin(rec, req)
		return rec.Code
	}

	for i := 0; i < 3; i++ {
		post("bad")
	}
	if got := post("secret123"); got != http.StatusOK {
		t.Fatalf("status = %d, want 200", got)
	}
	// Counter cleared, so another wrong attempt is 401 rather than 429.
	if got := post("bad"); got != http.StatusUnauthorized {
		t.Fatalf("status after reset = %d, want 401", got)
	}
}

// TestPasswordChangeInvalidatesOldCookieAndIssuesNewOne.
func TestPasswordChangeInvalidatesOldCookieAndIssuesNewOne(t *testing.T) {
	s := newGuardServer(t, "0.0.0.0:9000", "secret123")
	old := loginCookie(t, s, "secret123")

	req := httptest.NewRequest(http.MethodPost, "/api/auth/password",
		strings.NewReader(`{"current":"secret123","password":"newsecret"}`))
	req.RemoteAddr = "127.0.0.1:1"
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(old)
	rec := httptest.NewRecorder()
	s.handleSetPassword(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body=%s", rec.Code, rec.Body.String())
	}

	// The old cookie must be dead: changing a password that leaked has to evict
	// whoever already had one.
	if err := s.console.st.Auth().VerifyCookie(old.Value); err == nil {
		t.Fatal("old cookie still verifies after a password change")
	}
	// And a fresh cookie must be sent, or the operator is logged out by their own
	// successful action.
	var fresh *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == sessionCookieName && c.Value != "" {
			fresh = c
		}
	}
	if fresh == nil {
		t.Fatal("password change did not issue a new session cookie")
	}
	if err := s.console.st.Auth().VerifyCookie(fresh.Value); err != nil {
		t.Fatalf("new cookie does not verify: %v", err)
	}
}

// TestPasswordChangeRequiresCurrentPassword.
func TestPasswordChangeRequiresCurrentPassword(t *testing.T) {
	s := newGuardServer(t, "0.0.0.0:9000", "secret123")
	req := httptest.NewRequest(http.MethodPost, "/api/auth/password",
		strings.NewReader(`{"current":"wrong","password":"newsecret"}`))
	req.RemoteAddr = "127.0.0.1:1"
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	s.handleSetPassword(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}
}

// TestPasswordTooShortIsRejected uses the shared minimum.
func TestPasswordTooShortIsRejected(t *testing.T) {
	s := newGuardServer(t, "0.0.0.0:9000", "secret123")
	req := httptest.NewRequest(http.MethodPost, "/api/auth/password",
		strings.NewReader(`{"current":"secret123","password":"abc"}`))
	req.RemoteAddr = "127.0.0.1:1"
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	s.handleSetPassword(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rec.Code)
	}
}

// TestLogoutAllInvalidatesEveryCookie.
func TestLogoutAllInvalidatesEveryCookie(t *testing.T) {
	s := newGuardServer(t, "0.0.0.0:9000", "secret123")
	c1 := loginCookie(t, s, "secret123")
	c2 := loginCookie(t, s, "secret123")

	req := httptest.NewRequest(http.MethodPost, "/api/auth/logout?all=1", nil)
	req.RemoteAddr = "127.0.0.1:1"
	rec := httptest.NewRecorder()
	s.handleLogout(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	for _, c := range []*http.Cookie{c1, c2} {
		if err := s.console.st.Auth().VerifyCookie(c.Value); err == nil {
			t.Error("a cookie survived logout?all=1")
		}
	}
}

// TestAuthStateEndpointIsUnGuarded: the client must be able to ask before it has a
// session.
func TestAuthStateEndpointIsUnGuarded(t *testing.T) {
	s := newGuardServer(t, "0.0.0.0:9000", "secret123")
	req := httptest.NewRequest(http.MethodGet, "/api/auth/state", nil)
	req.RemoteAddr = "192.168.1.9:1"
	rec := httptest.NewRecorder()
	s.handleAuthState(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), `"required": true`) {
		t.Errorf("state does not report that login is required: %s", rec.Body.String())
	}
}

// TestExpiredCookieIsRefused.
func TestExpiredCookieIsRefused(t *testing.T) {
	s := newGuardServer(t, "0.0.0.0:9000", "secret123")
	// Mint a cookie that has already expired.
	val, _, err := s.console.st.Auth().SessionCookie(-time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if got := doGuard(s, "/api/pool", "10.0.0.1:1", func(r *http.Request) {
		r.AddCookie(&http.Cookie{Name: sessionCookieName, Value: val})
	}).Code; got != http.StatusUnauthorized {
		t.Fatalf("expired cookie status = %d, want 401", got)
	}
}

// TestForgedCookieIsRefused.
func TestForgedCookieIsRefused(t *testing.T) {
	s := newGuardServer(t, "0.0.0.0:9000", "secret123")
	for _, val := range []string{"garbage", "9999999999.deadbeef", "."} {
		if got := doGuard(s, "/api/pool", "10.0.0.1:1", func(r *http.Request) {
			r.AddCookie(&http.Cookie{Name: sessionCookieName, Value: val})
		}).Code; got != http.StatusUnauthorized {
			t.Errorf("cookie %q gave %d, want 401", val, got)
		}
	}
}

// TestLoginLimiterReapsExpiredWindows.
//
// The limiter is a map keyed by source address and blocked() only ever looked at the key it
// was handed, so an expired entry for a DIFFERENT address was never removed. Any client
// that can reach the port can therefore add entries without presenting credentials: cycling
// source addresses, or sitting behind a busy NAT, grows the map forever. fail() now sweeps
// the whole map at most once per minute.
func TestLoginLimiterReapsExpiredWindows(t *testing.T) {
	l := newLoginLimiter()
	now := time.Now()

	// A burst of distinct sources, all within the sweep interval so nothing is reaped yet.
	for i := 0; i < 500; i++ {
		l.fail("10.0."+strconv.Itoa(i/256)+"."+strconv.Itoa(i%256), now)
	}
	l.mu.Lock()
	peak := len(l.fs)
	l.mu.Unlock()
	if peak != 500 {
		t.Fatalf("limiter holds %d entries, want 500 (the burst should be recorded)", peak)
	}

	// Well past both the window and the sweep interval: one more failure must clear them.
	later := now.Add(loginWindow + 2*limiterSweepInterval)
	l.fail("192.0.2.99", later)

	l.mu.Lock()
	remaining := len(l.fs)
	l.mu.Unlock()
	if remaining != 1 {
		t.Errorf("after the window expired and a sweep ran, limiter holds %d entries "+
			"(want 1: only the new failure); expired windows grow the map without bound", remaining)
	}
}

// TestLoginLimiterSweepIsAmortised: the sweep must not run on every attempt, or a burst of
// failures would make each one O(size of map).
func TestLoginLimiterSweepIsAmortised(t *testing.T) {
	l := newLoginLimiter()
	now := time.Now()
	l.fail("10.1.1.1", now)

	l.mu.Lock()
	first := l.lastSweep
	l.mu.Unlock()
	if first.IsZero() {
		t.Fatal("first failure did not record a sweep time")
	}

	// Immediately afterwards the sweep must be skipped, so an entry inserted directly
	// (bypassing fail's own bookkeeping) survives.
	l.mu.Lock()
	l.fs["stale.example"] = &failWindow{count: 1, since: now.Add(-2 * loginWindow)}
	l.mu.Unlock()

	l.fail("10.1.1.2", now.Add(time.Second))
	l.mu.Lock()
	_, survived := l.fs["stale.example"]
	l.mu.Unlock()
	if !survived {
		t.Error("a sweep ran again inside the interval; the amortisation is not working")
	}
}

// TestLoginLimiterBlocksAfterThreshold pins the behaviour the sweep must not weaken: a
// single address still gets locked out.
func TestLoginLimiterBlocksAfterThreshold(t *testing.T) {
	l := newLoginLimiter()
	now := time.Now()
	for i := 0; i < loginMaxFailures; i++ {
		if blocked, _ := l.blocked("10.5.5.5", now); blocked {
			t.Fatalf("blocked after %d failures, want %d", i, loginMaxFailures)
		}
		l.fail("10.5.5.5", now)
	}
	if blocked, _ := l.blocked("10.5.5.5", now); !blocked {
		t.Errorf("not blocked after %d failures", loginMaxFailures)
	}
	// And the block expires with the window.
	if blocked, _ := l.blocked("10.5.5.5", now.Add(loginWindow+time.Second)); blocked {
		t.Error("still blocked after the window expired")
	}
}

// TestAuthStateReportsHasPasswordOnLoopback.
//
// required alone cannot express the state that matters: listening on loopback WITH a
// password set. There required=true and loopback=true, so a page deriving "a password
// exists" from other fields renders "未设置密码" while login is actually enforced -- and
// the operator's only recourse is to restart and try. has_password makes it explicit.
func TestAuthStateReportsHasPasswordOnLoopback(t *testing.T) {
	for _, tc := range []struct {
		name     string
		listen   string
		password string
		want     bool
	}{
		{"loopback without password", "127.0.0.1:9000", "", false},
		{"loopback with password", "127.0.0.1:9000", "hunter22", true},
		{"lan with password", "0.0.0.0:9000", "hunter22", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newGuardServer(t, tc.listen, tc.password)
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodGet, "/api/auth/state", nil)
			req.RemoteAddr = "127.0.0.1:5000"
			s.routes().ServeHTTP(rec, req)

			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200", rec.Code)
			}
			var body struct {
				Required    bool `json:"required"`
				Loopback    bool `json:"loopback"`
				HasPassword bool `json:"has_password"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				t.Fatalf("decode: %v\n%s", err, rec.Body.String())
			}
			if body.HasPassword != tc.want {
				t.Errorf("has_password = %v, want %v (required=%v loopback=%v)",
					body.HasPassword, tc.want, body.Required, body.Loopback)
			}
			// The two states the page must never confuse.
			if tc.password != "" && !body.Required {
				t.Error("a password is set but login is not required")
			}
			if tc.password == "" && body.Loopback && body.Required {
				t.Error("loopback without a password should not require login")
			}
		})
	}
}

// TestAuthStateNeverLeaksTheHash: the endpoint is unauthenticated, so it may answer
// "a password exists" and nothing more.
func TestAuthStateNeverLeaksTheHash(t *testing.T) {
	s := newGuardServer(t, "0.0.0.0:9000", "hunter22")
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/auth/state", nil)
	req.RemoteAddr = "192.168.1.40:5000"
	s.routes().ServeHTTP(rec, req)

	body := strings.ToLower(rec.Body.String())
	for _, forbidden := range []string{"$2a$", "$2b$", "hunter22", "hash"} {
		if strings.Contains(body, forbidden) {
			t.Errorf("/api/auth/state body contains %q:\n%s", forbidden, rec.Body.String())
		}
	}
}
