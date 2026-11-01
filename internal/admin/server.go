package admin

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"ipproxy/internal/applog"
	"ipproxy/internal/config"
	"ipproxy/internal/dialer"
	"ipproxy/internal/fixed"
	"ipproxy/internal/hijack"
	"ipproxy/internal/pool"
	"ipproxy/internal/store"
)

// Server is the local admin panel + JSON API.
type Server struct {
	cfg      config.Server
	p        *pool.Pool
	d        *dialer.Dialer
	log      *applog.Logger
	reloavel func() error
	started  time.Time
	mu       sync.Mutex
	busy     bool
	deps     *Deps
	// console holds the database-backed surface. nil means the process started
	// without a store (tests), and the endpoints that need it answer 503 rather
	// than panicking.
	console *Console
	// logins tracks failed attempts per client IP.
	logins *loginLimiter
	// devMode is set by --dev. It only adds extra exclusions (see
	// config.Transparent.DevExcludeNames); the hijack code path is otherwise
	// identical, so what a developer exercises is the real path.
	devMode bool

	// overviewMu guards the short-lived share of the dashboard payload.
	//
	// The push loop calls overviewPayload once per second per connection, and the payload
	// includes a full pool snapshot. Two tabs should not cost two snapshots for data that is
	// identical; this cache makes the cost per tick rather than per tab.
	overviewMu    sync.Mutex
	overviewCache map[string]any
	overviewAt    time.Time

	// sessions are the live WebSocket consoles, so a mutation can notify the others.
	// Guarded by mu.
	sessions map[*wsSession]struct{}

	// procMu guards the cached process enumeration that driverStatus embeds.
	//
	// driverStatus runs once per second per pushed tick, and two of its inputs are full
	// scans: a toolhelp snapshot for the ancestor set and the driver's per-process stats.
	// Both were uncached, which was defensible when the panel polled every 2.5s from one
	// tab and is not now that a 1s ticker drives every connection.
	//
	// The TTL is short on purpose. This list explains "why is my rule not matching", and an
	// answer that is minutes old points the operator at a process that has exited.
	procMu    sync.Mutex
	procCache procSnapshot
	procAt    time.Time
}

// procSnapshotTTL bounds how stale the enumerated process data may be.
//
// Two seconds: long enough to collapse every tab's tick into one scan, short enough that a
// process started in response to the immediately preceding screen appears on the next one.
const procSnapshotTTL = 2 * time.Second

// procSnapshot is the cached half of driverStatus.
type procSnapshot struct {
	procs     []hijack.ProcessStat
	protected []hijack.ProtectedProcess
	pids      []uint32
}

// invalidateProcCache forces the next driverStatus to re-enumerate.
//
// Called when something the list explains has just changed: applying rules, starting or
// stopping the driver, or a manual refresh. Without it the operator who clicks "add this
// process" would keep seeing the pre-add table for up to the TTL, and read it as the rule
// not working.
func (s *Server) invalidateProcCache() {
	s.procMu.Lock()
	s.procAt = time.Time{}
	s.procMu.Unlock()
}

// processSnapshot returns the cached enumeration, refreshing it when stale.
//
// One scan per TTL for the whole process, not per connection: the data is identical for
// every tab, so charging each of them is pure waste on a ticker.
func (s *Server) processSnapshot(now time.Time) procSnapshot {
	s.procMu.Lock()
	defer s.procMu.Unlock()
	if !s.procAt.IsZero() && now.Sub(s.procAt) < procSnapshotTTL {
		return s.procCache
	}
	var out procSnapshot
	if d := s.dependencies(); d != nil && d.Hijack != nil {
		out.procs = d.Hijack.Processes()
	}
	// Resolved from the live process tree rather than from a cached copy: this view exists
	// to explain a rule that did not apply, and a stale list would explain the wrong thing.
	out.protected = hijack.ResolveProtected(uint32(os.Getpid()))
	out.pids = hijack.ProtectedPIDs(out.protected)
	s.procCache = out
	s.procAt = now
	return out
}

// SetDevMode records whether this run should apply the development exclusions.
func (s *Server) SetDevMode(v bool) { s.devMode = v }

func New(cfg config.Server, p *pool.Pool, d *dialer.Dialer, log *applog.Logger, reload func() error) *Server {
	return &Server{
		cfg: cfg, p: p, d: d, log: log, reloavel: reload, started: time.Now(),
		logins: newLoginLimiter(),
	}
}

// NewConsole builds the database-backed half of the console.
func NewConsole(st *store.Store, fx *fixed.Store, chk *fixed.Checker, pids *PidRules) *Console {
	if pids == nil {
		pids = NewPidRules()
	}
	return &Console{st: st, fx: fx, chk: chk, pids: pids}
}

// WithConsole attaches it.
func (s *Server) WithConsole(c *Console) *Server {
	s.mu.Lock()
	s.console = c
	s.mu.Unlock()
	if c != nil {
		// Wired here rather than in NewConsole because the Console cannot know which
		// Server will host it, and this is the one place that knows both.
		c.onRulesChanged = s.invalidateProcCache
	}
	return s
}

// Configure wires the callbacks that let the console reach the live config, the
// pool and the driver. Separate from NewConsole because main constructs those after
// the server.
func (c *Console) Configure(
	currentCfg func() *config.Config,
	applyNameRules func(include, exclude []string) error,
	reapplyRules func() error,
	applyFixed func(),
	applyPoolMode func(string),
) {
	c.currentCfg = currentCfg
	c.applyNameRules = applyNameRules
	c.applyRules = reapplyRules
	c.applyFixed = applyFixed
	c.applyPoolMode = applyPoolMode
}

func (s *Server) Serve(ctx context.Context) error {
	mux := s.routes()

	ln, err := net.Listen("tcp", s.cfg.Admin.Listen)
	if err != nil {
		return fmt.Errorf("监听 %s 失败: %w", s.cfg.Admin.Listen, err)
	}
	srv := newAdminServer(mux)
	go func() {
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()
	s.log.Info("管理面板已启动", "url", "http://"+s.cfg.Admin.Listen+"/")
	if err := srv.Serve(ln); err != nil && !strings.Contains(err.Error(), "closed") {
		return err
	}
	return nil
}

// newAdminServer builds the panel's HTTP server with its timeout policy.
//
// Extracted from Serve so a test can run the real configuration instead of asserting on
// source text. An earlier "test" for this grepped server.go for the string "WriteTimeout:"
// -- and passed with the bug in place, because WriteTimeout being present WAS the bug: it
// is absolute from the request head and severed the long-lived response that used to live
// here. That response is gone, but the per-request deadline is kept: it is the shape that
// bounds a wedged client without bounding a legitimate long response.
//
// The policy, and why:
//
//   - ReadTimeout 30s: bounds a request whose body is dribbled forever. Measured before the
//     fix, such a connection stayed open past 45s having sent 45 bytes.
//   - No WriteTimeout: absolute from the request head, so it cannot tell a stalled write
//     from a slow-but-progressing one. The response side is bounded per request instead,
//     by writeDeadline in guard.
//   - ReadHeaderTimeout 10s, IdleTimeout 120s: standard hardening.
func newAdminServer(h http.Handler) *http.Server {
	return &http.Server{
		Handler:           h,
		ReadTimeout:       30 * time.Second,
		IdleTimeout:       120 * time.Second,
		ReadHeaderTimeout: 10 * time.Second,
	}
}

// adminWriteTimeout bounds a single response write for the panel's handlers.
//
// A variable, not a constant, so a test can shorten it and observe a stalled response
// being cut rather than waiting a minute for the real value.
var adminWriteTimeout = 60 * time.Second

// writeDeadline applies a per-request response deadline.
//
// This replaces a server-wide WriteTimeout, which is absolute from the request head: it
// kills a slow-but-alive response instead of a stalled one. ResponseController sets the
// deadline for THIS request only, so a wedged client still fails at 60s and a handler that
// legitimately writes for longer can renew, which the WebSocket path does per frame.
//
// A nil error from the controller is not guaranteed on every ResponseWriter (httptest's
// recorder does not implement it), and a missing deadline must never turn into a 500: the
// worst case is the pre-existing behaviour of no response bound.
func writeDeadline(w http.ResponseWriter) {
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(adminWriteTimeout))
}

func (s *Server) handleStats(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, s.p.Snapshot())
}

func (s *Server) handlePool(w http.ResponseWriter, r *http.Request) {
	snap := s.p.Snapshot()
	writeJSON(w, map[string]any{
		"rotation": snap.Rotation,
		// availability is the one-shot answer the panel needs for its banner:
		// ok | low | empty | degraded. Deriving it in the browser from
		// fresh/bad/get counts would duplicate the pool-mode rules and drift.
		"availability": snap.Availability,
		// refill explains a stalled pool. Without it "empty and refilling" and
		// "empty and never refilling because the source is dead" look identical.
		"refill":      s.p.RefillStatus(),
		"entries":     snap.Entries,
		"leases":      snap.Leases,
		"fresh":       snap.Fresh,
		"bad":         snap.Bad,
		"degraded":    snap.Degraded,
		"uptime_secs": snap.UptimeSecs,
		"counters":    snap.Counters,
		// config previously reached the console only through /api/overview, so a
		// page that polled just this endpoint could not show the billing caps it
		// is subject to.
		"config": snap.Config,
	})
}

func (s *Server) handleLogs(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, s.log.Ring.Tail(500))
}

func (s *Server) handleRotate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "需要 POST", http.StatusMethodNotAllowed)
		return
	}
	if err := s.p.Rotate(); err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, map[string]any{"ok": true, "note": "下一个连接将使用新的出口 IP"})
}

func (s *Server) handleRefill(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "需要 POST", http.StatusMethodNotAllowed)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	if err := s.p.ForceRefill(ctx); err != nil {
		// A refill already in flight is not a failure of the button. The background
		// loop runs every 500ms, so clicking 「立即提取」 routinely races it, and
		// ErrRefillThrottled reached the panel as "补货被限频跳过" -- text that
		// blames the operator for a throttle they did not hit. Report it as what it
		// is: the work is already happening.
		if errors.Is(err, pool.ErrRefillThrottled) {
			writeJSON(w, map[string]any{
				"ok":   true,
				"note": "已有一轮提取在进行中，无需重复触发",
				// Progress is observable through the normal pool endpoint, so the
				// panel does not need to guess whether anything happened.
				"in_progress": true,
			})
			return
		}
		writeErr(w, err)
		return
	}
	writeJSON(w, map[string]any{"ok": true, "note": "已刷新（提取不计费）"})
}

// handleTest dials one specific entry (or a random one) to a probe URL. It costs one lease.
type testReq struct {
	Addr   string `json:"addr"`
	Scheme string `json:"scheme"`
	Target string `json:"target"`
}

func (s *Server) handleTest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "需要 POST", http.StatusMethodNotAllowed)
		return
	}
	var req testReq
	// A malformed body is reported rather than replaced by an empty request. Silently
	// decoding into the zero value made a typo in the field name look like "probe the
	// default target", so a caller could believe it tested the address it sent.
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil && err != io.EOF {
		writeJSONStatus(w, http.StatusBadRequest, map[string]any{
			"ok": false, "err": "请求体不是合法 JSON: " + err.Error(),
		})
		return
	}
	if req.Target == "" {
		req.Target = "http://httpbin.org/ip"
	}

	s.mu.Lock()
	if s.busy {
		s.mu.Unlock()
		http.Error(w, "已有测试在进行中", http.StatusConflict)
		return
	}
	s.busy = true
	s.mu.Unlock()
	defer func() { s.mu.Lock(); s.busy = false; s.mu.Unlock() }()

	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()

	start := time.Now()
	body, err := ProbeHTTP(ctx, req.Scheme, req.Addr, req.Target)
	if err != nil {
		writeJSON(w, map[string]any{"ok": false, "err": err.Error(), "cost": 1,
			"elapsed_ms": time.Since(start).Milliseconds()})
		return
	}
	writeJSON(w, map[string]any{"ok": true, "body": body, "cost": 1,
		"elapsed_ms": time.Since(start).Milliseconds()})
}

func (s *Server) handleReload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "需要 POST", http.StatusMethodNotAllowed)
		return
	}
	if s.reloavel == nil {
		writeErr(w, fmt.Errorf("热加载不可用"))
		return
	}
	if err := s.reloavel(); err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, map[string]any{"ok": true})
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

func writeErr(w http.ResponseWriter, err error) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusBadRequest)
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "err": err.Error()})
}

// RoutesForTest exposes the route table.
//
// The panel-save wiring had no test: swapping Deps.Apply for a function that skips
// persistence left all 14 packages green. Proving the chain needs the real mux,
// which is unexported, so this getter follows the *ForTest convention used by the
// entry package rather than making routes public API.
func (s *Server) RoutesForTest() *http.ServeMux { return s.routes() }
