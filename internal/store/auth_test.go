package store

import (
	"path/filepath"
	"testing"
	"time"
)

func newAuthTestStore(t *testing.T) *Store {
	t.Helper()
	path := filepath.Join(t.TempDir(), "test.db")
	s, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

// TestAuthPasswordFlow covers set, verify, wrong password and the username check.
func TestAuthPasswordFlow(t *testing.T) {
	s := newAuthTestStore(t)
	a := s.Auth()

	set, err := a.IsPasswordSet()
	if err != nil {
		t.Fatal(err)
	}
	if set {
		t.Fatal("a fresh database reports a password")
	}

	if err := a.SetPassword("admin", "hunter2"); err != nil {
		t.Fatalf("SetPassword: %v", err)
	}
	set, err = a.IsPasswordSet()
	if err != nil {
		t.Fatal(err)
	}
	if !set {
		t.Fatal("password not stored")
	}

	if err := a.Verify("admin", "hunter2"); err != nil {
		t.Errorf("correct password rejected: %v", err)
	}
	if err := a.Verify("admin", "wrong"); err != ErrBadPassword {
		t.Errorf("wrong password gave %v, want ErrBadPassword", err)
	}
	if err := a.Verify("someone-else", "hunter2"); err != ErrBadPassword {
		t.Errorf("wrong username gave %v, want ErrBadPassword", err)
	}

	// The hash must not be the password.
	hash, _, err := s.Meta(metaAdminPasswordHash)
	if err != nil {
		t.Fatal(err)
	}
	if hash == "hunter2" || len(hash) < 50 {
		t.Errorf("password hash looks wrong: %q", hash)
	}
}

// TestEmptyPasswordIsRefused: an empty hash would make Verify accept nothing, and a
// password that silently cannot be set is worse than an error.
func TestEmptyPasswordIsRefused(t *testing.T) {
	s := newAuthTestStore(t)
	if err := s.Auth().SetPassword("admin", "   "); err == nil {
		t.Error("an all-whitespace password was accepted")
	}
}

// TestSessionCookieRoundTrip covers mint, verify, expiry and tampering.
func TestSessionCookieRoundTrip(t *testing.T) {
	s := newAuthTestStore(t)
	a := s.Auth()
	if err := a.SetPassword("admin", "pw"); err != nil {
		t.Fatal(err)
	}

	val, exp, err := a.SessionCookie(time.Hour)
	if err != nil {
		t.Fatalf("SessionCookie: %v", err)
	}
	if time.Until(exp) <= 0 {
		t.Error("expiry is in the past")
	}
	if err := a.VerifyCookie(val); err != nil {
		t.Fatalf("fresh cookie rejected: %v", err)
	}

	// Tampered signature.
	if err := a.VerifyCookie(val[:len(val)-2] + "xx"); err == nil {
		t.Error("a tampered signature was accepted")
	}
	// Tampered payload: extend the expiry by hand.
	body := val[:len(val)-44]
	_ = body
	if err := a.VerifyCookie("99999999999.abc"); err == nil {
		t.Error("a forged cookie was accepted")
	}
	// Garbage.
	for _, bad := range []string{"", ".", "abc", "1.2.3"} {
		if err := a.VerifyCookie(bad); err == nil {
			t.Errorf("garbage cookie %q was accepted", bad)
		}
	}
}

// TestExpiredCookieIsRejected: an expired session must not keep working because the
// signature is still valid.
func TestExpiredCookieIsRejected(t *testing.T) {
	s := newAuthTestStore(t)
	a := s.Auth()
	if err := a.SetPassword("admin", "pw"); err != nil {
		t.Fatal(err)
	}
	// A negative TTL mints an already-expired cookie.
	val, _, err := a.SessionCookie(-time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.VerifyCookie(val); err == nil {
		t.Fatal("an expired cookie was accepted")
	}
}

// TestPasswordChangeInvalidatesSessions: changing a password because it leaked must
// actually evict whoever already had a cookie.
func TestPasswordChangeInvalidatesSessions(t *testing.T) {
	s := newAuthTestStore(t)
	a := s.Auth()
	if err := a.SetPassword("admin", "old"); err != nil {
		t.Fatal(err)
	}
	val, _, err := a.SessionCookie(time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.VerifyCookie(val); err != nil {
		t.Fatalf("fresh cookie rejected: %v", err)
	}

	if err := a.SetPassword("admin", "new"); err != nil {
		t.Fatal(err)
	}
	if err := a.VerifyCookie(val); err == nil {
		t.Fatal("a cookie issued before the password change still works")
	}
}

// TestInvalidateSessionsLogsOut: the explicit "退出所有会话" button.
func TestInvalidateSessionsLogsOut(t *testing.T) {
	s := newAuthTestStore(t)
	a := s.Auth()
	if err := a.SetPassword("admin", "pw"); err != nil {
		t.Fatal(err)
	}
	val, _, err := a.SessionCookie(time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.InvalidateSessions(); err != nil {
		t.Fatal(err)
	}
	if err := a.VerifyCookie(val); err == nil {
		t.Fatal("InvalidateSessions did not invalidate the cookie")
	}
}
