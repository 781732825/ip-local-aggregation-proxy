package admin

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"ipproxy/internal/fixed"
)

// TestCheckCancelWithoutARunIsHarmless: the caller's intent ("stop it") is already
// true, so this must not be an error. A 409 here would make the UI report a failure
// for a no-op.
func TestCheckCancelWithoutARunIsHarmless(t *testing.T) {
	s := &Server{console: NewConsole(nil, nil, fixed.NewChecker(), NewPidRules())}
	req := httptest.NewRequest(http.MethodPost, "/api/fixed/check/cancel", nil)
	rec := httptest.NewRecorder()
	s.handleCheckCancel(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if body := rec.Body.String(); !strings.Contains(body, `"cancelled": false`) {
		t.Errorf("body = %s, want cancelled:false", body)
	}
}

// TestCheckCancelRequiresPost.
func TestCheckCancelRequiresPost(t *testing.T) {
	s := &Server{console: NewConsole(nil, nil, fixed.NewChecker(), NewPidRules())}
	req := httptest.NewRequest(http.MethodGet, "/api/fixed/check/cancel", nil)
	rec := httptest.NewRecorder()
	s.handleCheckCancel(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("status = %d, want 405", rec.Code)
	}
}

// TestCheckCancelWithoutStoreIs503 keeps the nil-console guard consistent with the
// other fixed-pool endpoints.
func TestCheckCancelWithoutStoreIs503(t *testing.T) {
	s := &Server{}
	req := httptest.NewRequest(http.MethodPost, "/api/fixed/check/cancel", nil)
	rec := httptest.NewRecorder()
	s.handleCheckCancel(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", rec.Code)
	}
}
