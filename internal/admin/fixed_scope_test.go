package admin

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ipproxy/internal/config"
	"ipproxy/internal/fixed"
	"ipproxy/internal/store"
)

// newFixedTestServer builds a server whose fixed pool has the given addresses, all in
// the given state, plus the metadata rows to match.
func newFixedTestServer(t *testing.T, states map[string]string) (*Server, *fixed.Store, *store.Store) {
	t.Helper()
	// Reset per test: several tests assert on how many times the pool was rebuilt,
	// and a leftover count from another test would make them pass or fail at random
	// depending on test order.
	poolPushes.Store(0)
	db, err := store.Open(filepath.Join(t.TempDir(), "fixed.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { db.Close() })

	fx, err := fixed.NewStore(filepath.Join(t.TempDir(), fixed.FileName), 0, nil)
	if err != nil {
		t.Fatalf("open fixed store: %v", err)
	}
	t.Cleanup(fx.Stop)

	cfg := config.Default()
	server := &Server{logins: newLoginLimiter()}
	server.cfg = cfg.Server

	c := NewConsole(db, fx, fixed.NewChecker(), NewPidRules())
	c.currentCfg = func() *config.Config { return cfg }
	c.applyFixed = func() { poolPushes.Add(1) }
	server.console = c

	list := make([]fixed.Proxy, 0, len(states))
	for addr := range states {
		list = append(list, fixed.Proxy{Scheme: "http", Addr: addr})
	}
	fx.Add(list)

	for addr, st := range states {
		key := "http://" + addr
		if err := db.UpsertFixedMeta(store.FixedMeta{
			Key: key, Scheme: "http", State: store.FixedState(st),
		}); err != nil {
			t.Fatalf("upsert meta %s: %v", key, err)
		}
	}
	return server, fx, db
}

// TestFixedActionScopeResolvesStateSelection is the capability handleFixedAction was
// missing: "purge everything in the recycle bin" without listing every key.
func TestFixedActionScopeResolvesStateSelection(t *testing.T) {
	s, _, db := newFixedTestServer(t, map[string]string{
		"1.1.1.1:1": "ok",
		"2.2.2.2:2": "disabled",
		"3.3.3.3:3": "removed",
		"4.4.4.4:4": "removed",
	})

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/fixed/action",
		strings.NewReader(`{"action":"enable","scope":"state:removed"}`))
	req.Header.Set("Content-Type", "application/json")
	s.handleFixedAction(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body=%s", rec.Code, rec.Body.String())
	}
	if n := affectedOf(t, rec); n != 2 {
		t.Errorf("affected = %d, want 2", n)
	}

	metas, err := db.ListFixedMeta()
	if err != nil {
		t.Fatalf("ListFixedMeta: %v", err)
	}
	for _, k := range []string{"http://3.3.3.3:3", "http://4.4.4.4:4"} {
		if metas[k].State != store.FixedOK {
			t.Errorf("%s state = %q, want ok", k, metas[k].State)
		}
	}
	// Untouched rows must stay untouched: scope must not be read as "all".
	if metas["http://2.2.2.2:2"].State != store.FixedDisabled {
		t.Errorf("an out-of-scope row was modified: %q", metas["http://2.2.2.2:2"].State)
	}
}

// TestFixedActionScopeAll.
func TestFixedActionScopeAll(t *testing.T) {
	s, _, _ := newFixedTestServer(t, map[string]string{
		"1.1.1.1:1": "ok",
		"2.2.2.2:2": "disabled",
	})
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/fixed/action",
		strings.NewReader(`{"action":"disable","scope":"all"}`))
	req.Header.Set("Content-Type", "application/json")
	s.handleFixedAction(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body=%s", rec.Code, rec.Body.String())
	}
	if n := affectedOf(t, rec); n != 2 {
		t.Errorf("affected = %d, want 2", n)
	}
}

// TestFixedActionKeysWinOverScope: keys are the more specific statement. Honouring
// scope instead could touch rows the caller never named.
func TestFixedActionKeysWinOverScope(t *testing.T) {
	s, _, db := newFixedTestServer(t, map[string]string{
		"1.1.1.1:1": "ok",
		"2.2.2.2:2": "ok",
		"3.3.3.3:3": "ok",
	})

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/fixed/action",
		strings.NewReader(`{"action":"disable","keys":["http://1.1.1.1:1"],"scope":"all"}`))
	req.Header.Set("Content-Type", "application/json")
	s.handleFixedAction(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body=%s", rec.Code, rec.Body.String())
	}
	if n := affectedOf(t, rec); n != 1 {
		t.Errorf("affected = %d, want 1 (keys only)", n)
	}
	metas, _ := db.ListFixedMeta()
	if metas["http://2.2.2.2:2"].State != store.FixedOK {
		t.Error("scope was applied even though keys were given")
	}
}

// TestFixedActionEmptySelectionIs400: reporting "affected:0" as success leaves the
// operator believing something happened.
func TestFixedActionEmptySelectionIs400(t *testing.T) {
	s, _, _ := newFixedTestServer(t, map[string]string{"1.1.1.1:1": "ok"})
	for _, body := range []string{
		`{"action":"disable"}`,
		`{"action":"disable","keys":[]}`,
		`{"action":"disable","scope":"state:removed"}`, // nothing in that state
		`{"action":"disable","keys":["",""]}`,
	} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/api/fixed/action", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		s.handleFixedAction(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("body %s: status = %d, want 400", body, rec.Code)
		}
	}
}

// TestFixedActionInvalidScopeIs400.
func TestFixedActionInvalidScopeIs400(t *testing.T) {
	s, _, _ := newFixedTestServer(t, map[string]string{"1.1.1.1:1": "ok"})
	for _, scope := range []string{"state:bogus", "bogus", "state:"} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/api/fixed/action",
			strings.NewReader(`{"action":"disable","scope":"`+scope+`"}`))
		req.Header.Set("Content-Type", "application/json")
		s.handleFixedAction(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("scope %q: status = %d, want 400", scope, rec.Code)
		}
	}
}

// TestFixedActionKeysAreDeduplicated: a caller building the list from a table may
// include a row twice, and "affected" should not count it twice.
func TestFixedActionKeysAreDeduplicated(t *testing.T) {
	s, _, _ := newFixedTestServer(t, map[string]string{"1.1.1.1:1": "ok"})
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/fixed/action",
		strings.NewReader(`{"action":"disable","keys":["http://1.1.1.1:1","http://1.1.1.1:1","HTTP://1.1.1.1:1"]}`))
	req.Header.Set("Content-Type", "application/json")
	s.handleFixedAction(rec, req)
	if n := affectedOf(t, rec); n != 1 {
		t.Errorf("affected = %d, want 1", n)
	}
}

// TestFixedCheckOneIsReachableDuringABatchRun is the reason this endpoint does not go
// through Checker.Run: that function holds a process-wide mutex, and a one-off
// diagnostic usually gets clicked *because* a batch is slow.
func TestFixedCheckOneIsReachableDuringABatchRun(t *testing.T) {
	s, _, _ := newFixedTestServer(t, map[string]string{"127.0.0.1:1": "ok"})

	// Start a real batch run whose probe genuinely hangs, so the Checker's running
	// mutex is held while the single check arrives. A silent listener is needed rather
	// than an unroutable address: connecting to a black-holed IP fails fast on Windows
	// (unreachable), which would end the run before the assertion.
	hangAddr := newSilentListener(t)
	go s.console.chk.Run(context.Background(),
		[]fixed.Proxy{{Scheme: "http", Addr: hangAddr}},
		fixed.CheckConfig{Depth: fixed.DepthProtocol, Timeout: 4 * time.Second}, nil)
	deadline := time.Now().Add(time.Second)
	for !s.console.chk.Running() {
		if time.Now().After(deadline) {
			t.Fatal("the batch run never started")
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Cleanup(s.console.chk.Cancel)

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/fixed/check/one",
		strings.NewReader(`{"key":"http://127.0.0.1:1"}`))
	req.Header.Set("Content-Type", "application/json")
	s.handleFixedCheckOne(rec, req)

	// 127.0.0.1:1 refuses, so ok:false -- but the request must be *served*, not
	// blocked or refused with "检测进行中".
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body=%s (a single check must not be blocked by a batch run)",
			rec.Code, rec.Body.String())
	}
	var resp struct {
		OK bool `json:"ok"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("response is not JSON: %v (%s)", err, rec.Body.String())
	}
	if resp.OK {
		t.Errorf("body = %s, want ok:false for a refused port", rec.Body.String())
	}
}

// TestFixedCheckOneSuccessRestoresAParkedProxy is the requested semantics: the
// operator asked "does this work?", the answer was yes, so leaving it parked would
// contradict the answer.
func TestFixedCheckOneSuccessRestoresAParkedProxy(t *testing.T) {
	// A listener that accepts and then answers the CONNECT, so the probe succeeds.
	addr, _ := newWorkingHTTPProxy(t)
	s, _, db := newFixedTestServer(t, map[string]string{addr: "removed"})

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/fixed/check/one",
		strings.NewReader(`{"key":"http://`+addr+`"}`))
	req.Header.Set("Content-Type", "application/json")
	s.handleFixedCheckOne(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body=%s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	var resp struct {
		Restored bool   `json:"restored"`
		State    string `json:"state"`
	}
	if err := json.Unmarshal([]byte(body), &resp); err != nil {
		t.Fatalf("response is not JSON: %v (%s)", err, body)
	}
	if !resp.Restored {
		t.Errorf("body = %s, want restored:true", body)
	}
	metas, _ := db.ListFixedMeta()
	m := metas["http://"+addr]
	if m.State != store.FixedOK {
		t.Errorf("state = %q, want ok after a passing manual check", m.State)
	}
	if m.RemovedAt != 0 {
		t.Errorf("RemovedAt = %d, want 0", m.RemovedAt)
	}
	if m.FailsInRow != 0 {
		t.Errorf("FailsInRow = %d, want 0", m.FailsInRow)
	}
}

// TestFixedCheckOneFailureDoesNotChangeState is the locked default: one manual click
// must never park or delete a proxy. That belongs to the batch pass and its
// configurable N-consecutive-failures policy.
func TestFixedCheckOneFailureDoesNotChangeState(t *testing.T) {
	const addr = "127.0.0.1:1" // refuses
	s, _, db := newFixedTestServer(t, map[string]string{addr: "ok"})

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/fixed/check/one",
		strings.NewReader(`{"key":"http://`+addr+`"}`))
	req.Header.Set("Content-Type", "application/json")
	s.handleFixedCheckOne(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body=%s", rec.Code, rec.Body.String())
	}
	metas, _ := db.ListFixedMeta()
	m := metas["http://"+addr]
	if m.State != store.FixedOK {
		t.Errorf("state = %q; a manual failure must not change it", m.State)
	}
	// But the failure is recorded: the operator needs to see why.
	if m.FailsInRow != 1 || m.FailsTotal != 1 {
		t.Errorf("fails = %d/%d, want 1/1", m.FailsInRow, m.FailsTotal)
	}
	if m.LastError == "" {
		t.Error("LastError was not recorded")
	}
}

// TestFixedCheckOneRepeatedFailureNeverTripsThePolicy drives the failure count past a
// low threshold and confirms nothing is parked.
func TestFixedCheckOneRepeatedFailureNeverTripsThePolicy(t *testing.T) {
	const addr = "127.0.0.1:1"
	s, fx, db := newFixedTestServer(t, map[string]string{addr: "ok"})
	// Threshold 1 would remove it on the first batch pass.
	cfg := config.Default()
	cfg.Check.FailThreshold = 1
	cfg.Fixed.RemovalMode = config.FixedRemovalHard
	s.console.currentCfg = func() *config.Config { return cfg }

	for i := 0; i < 5; i++ {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/api/fixed/check/one",
			strings.NewReader(`{"key":"http://`+addr+`"}`))
		req.Header.Set("Content-Type", "application/json")
		s.handleFixedCheckOne(rec, req)
	}

	if _, ok := fx.Get("http://" + addr); !ok {
		t.Fatal("five manual checks deleted the proxy; the failure policy must belong to the batch pass")
	}
	metas, _ := db.ListFixedMeta()
	if m := metas["http://"+addr]; m.State != store.FixedOK {
		t.Errorf("state = %q, want ok", m.State)
	}
}

// TestFixedCheckOneUnknownKeyIs404.
func TestFixedCheckOneUnknownKeyIs404(t *testing.T) {
	s, _, _ := newFixedTestServer(t, map[string]string{"1.1.1.1:1": "ok"})
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/fixed/check/one",
		strings.NewReader(`{"key":"http://9.9.9.9:9999"}`))
	req.Header.Set("Content-Type", "application/json")
	s.handleFixedCheckOne(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", rec.Code)
	}
}

// TestFixedCheckOneRequiresKeyAndPost.
func TestFixedCheckOneRequiresKeyAndPost(t *testing.T) {
	s, _, _ := newFixedTestServer(t, map[string]string{"1.1.1.1:1": "ok"})

	rec := httptest.NewRecorder()
	s.handleFixedCheckOne(rec, httptest.NewRequest(http.MethodPost, "/api/fixed/check/one",
		strings.NewReader(`{}`)))
	if rec.Code != http.StatusBadRequest {
		t.Errorf("missing key: status = %d, want 400", rec.Code)
	}

	rec = httptest.NewRecorder()
	s.handleFixedCheckOne(rec, httptest.NewRequest(http.MethodGet, "/api/fixed/check/one", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("GET: status = %d, want 405", rec.Code)
	}
}

// newWorkingHTTPProxy starts a fake HTTP proxy that accepts CONNECT and answers 200,
// so fixed.Check reports success against it.
func newWorkingHTTPProxy(t *testing.T) (addr string, hits *int32) {
	t.Helper()
	var n int32
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				atomic.AddInt32(&n, 1)
				br := bufio.NewReader(c)
				for {
					line, err := br.ReadString('\n')
					if err != nil {
						return
					}
					if strings.TrimSpace(line) == "" {
						break
					}
				}
				fmt.Fprintf(c, "HTTP/1.1 200 Connection established\r\nContent-Length: 0\r\n\r\n")
			}(c)
		}
	}()
	return ln.Addr().String(), &n
}

// affectedOf decodes the "affected" count from an action response.
//
// Decoded rather than substring-matched because encoding/json writes a space after
// the colon: a `"affected":2` needle never matches the real body, so the old shape of
// these assertions would have passed for the wrong reason (or, as happened, failed
// while the code was correct).
func affectedOf(t *testing.T, rec *httptest.ResponseRecorder) int {
	t.Helper()
	var resp struct {
		Affected int `json:"affected"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("response is not JSON: %v (%s)", err, rec.Body.String())
	}
	return resp.Affected
}

// newSilentListener accepts connections and never speaks, so a protocol-depth probe
// blocks until its timeout.
func newSilentListener(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	var conns []net.Conn
	var mu sync.Mutex
	t.Cleanup(func() {
		ln.Close()
		mu.Lock()
		for _, c := range conns {
			c.Close()
		}
		mu.Unlock()
	})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, c)
			mu.Unlock()
		}
	}()
	return ln.Addr().String()
}

// poolPushes counts how many times a handler asked the pool to rebuild its fixed view.
//
// Package-level because newFixedTestServer wires the callback before it returns, and
// the count is the only observable that distinguishes "the store changed" from "the
// proxy path will actually use the change".
var poolPushes atomic.Int64
