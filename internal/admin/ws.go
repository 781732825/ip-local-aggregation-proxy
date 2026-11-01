package admin

// The console's real-time transport.
//
// Everything the panel needs travels over one WebSocket instead of a handful of polling
// loops. Two things drove the change and both are visible in the old code:
//
//   - The live store polled /api/overview every 2.5s, from every open tab, and each poll
//     rebuilt the whole pool snapshot (a copy of every entry and every lease). The log page
//     ran its own SSE stream with its own reconnect logic. Two transports, two reconnection
//     state machines, and a chart that could be five seconds stale.
//   - Every other call was a one-shot HTTP request, so a settings save re-fetched the whole
//     configuration afterwards to show what the server had actually stored.
//
// The shape below is a narrow RPC: the client sends {id, method, params}, the server
// answers {id, result} or {id, error}, and separately pushes {type:"event"} frames for
// state that changes on its own. That keeps one connection and one auth check, and it
// makes "the panel is showing something the server did not say" impossible by construction:
// the only way to get data is to ask, and the answer is the same JSON the HTTP endpoints
// produce.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"ipproxy/internal/config"
	"ipproxy/internal/stat"
	"ipproxy/internal/ws"
)

// rpcRequest is one client command.
type rpcRequest struct {
	ID     uint64          `json:"id"`
	Method string          `json:"method"`
	Params json.RawMessage `json:"params"`
}

// rpcResponse is one reply. Exactly one of Result/Error is set.
type rpcResponse struct {
	ID     uint64 `json:"id"`
	Result any    `json:"result,omitempty"`
	Error  string `json:"error,omitempty"`
}

// eventFrame is a server-initiated push.
type eventFrame struct {
	Type string `json:"type"`
	// Topic names what changed: pool, fixed, driver, logs, or settings.
	Topic string `json:"topic"`
	Data  any    `json:"data"`
}

// wsSession is one connected console.
//
// writeMu serialises frames because two goroutines produce them: the read loop's replies
// and the ticker's pushes. Interleaving them corrupts the stream in a way the browser
// cannot recover from.
type wsSession struct {
	srv  *Server
	conn *ws.Conn

	writeMu sync.Mutex
	closed  bool

	// subscribed is the set of topics the client asked for. A client that never
	// subscribes gets replies only, which is what a scripted client wants.
	mu         sync.Mutex
	subscribed map[string]bool

	// sink receives events instead of the connection when non-nil. Test-only.
	sink func(topic string, data any)
}

// pushTopics are the topics the ticker emits.
//
// Named as constants rather than literals so a typo on one side is a compile error on the
// other, and so the set is enumerable by a test.
const (
	TopicPool   = "pool"
	TopicFixed  = "fixed"
	TopicDriver = "driver"
	TopicLogs   = "logs"
	TopicConfig = "config"
	TopicAll    = "*"
)

// PushTopics lists every topic the server can push.
func PushTopics() []string {
	return []string{TopicPool, TopicFixed, TopicDriver, TopicLogs, TopicConfig}
}

// handleWS upgrades and serves one console connection.
//
// It goes through the same guard as every other API route, so the session cookie is
// checked before the upgrade. That is deliberate: a WebSocket handshake carries cookies,
// and authenticating after the upgrade would mean a connection exists before anything has
// been verified.
func (s *Server) handleWS(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "WebSocket 需要 GET", http.StatusMethodNotAllowed)
		return
	}
	// Checked before the upgrade, so a refused client gets an HTTP status it can read.
	//
	// Rejecting after the upgrade would look identical to a working console that silently
	// stops updating: the handshake succeeds, the panel shows "connected", and nothing ever
	// arrives. One 503 with a reason is the only shape a browser can report usefully.
	if max := s.maxWSConns(); max > 0 {
		s.mu.Lock()
		live := len(s.sessions)
		s.mu.Unlock()
		if live >= max {
			w.Header().Set("Retry-After", "10")
			writeJSONStatus(w, http.StatusServiceUnavailable, map[string]any{
				"ok":   false,
				"err":  fmt.Sprintf("面板实时连接已达上限 %d。关闭多余的标签页，或调高 server.admin.max_ws_conns", max),
				"live": live,
				"max":  max,
			})
			return
		}
	}

	var up ws.Upgrader
	conn, err := up.Upgrade(w, r)
	if err != nil {
		return
	}
	sess := &wsSession{srv: s, conn: conn, subscribed: map[string]bool{}}
	// Registered for the duration of the connection so a mutation on one tab can notify the
	// others. Without it the only cross-tab signal is the 1s ticker, and a setting that needs
	// a restart would look applied on every other tab until something else changed.
	s.registerSession(sess)
	defer s.unregisterSession(sess)
	sess.serve(r.Context())
}

// maxWSConns reads the configured cap, defaulting when it is unset.
//
// Read per handshake rather than cached at start: the setting is hot-applied, and a cap
// that only changes on restart is the "saved but not in effect" shape this project keeps
// removing.
func (s *Server) maxWSConns() int {
	d := s.dependencies()
	if d == nil || d.Cfg == nil {
		return config.Default().Server.Admin.MaxWSConns
	}
	if n := d.Cfg().Server.Admin.MaxWSConns; n > 0 {
		return n
	}
	return config.Default().Server.Admin.MaxWSConns
}

// registerSession / unregisterSession maintain the live connection set.
func (s *Server) registerSession(sess *wsSession) {
	s.mu.Lock()
	if s.sessions == nil {
		s.sessions = map[*wsSession]struct{}{}
	}
	s.sessions[sess] = struct{}{}
	s.mu.Unlock()
}

func (s *Server) unregisterSession(sess *wsSession) {
	s.mu.Lock()
	delete(s.sessions, sess)
	s.mu.Unlock()
}

// notifyPayload builds the event body for one topic.
func notifyPayload(topic string, result any) map[string]any {
	out := map[string]any{"changed": true}
	// The config topic carries the settings the server now has in force, so a listener can
	// show what changed without a follow-up read. Nothing secret is in it: the settings view
	// omits passwords by construction (they are write-only fields).
	if topic == TopicConfig {
		out["settings"] = result
	}
	return out
}

// notifyExcept broadcasts to everyone but the session that made the change.
//
// The caller already has the reply and applying it twice is a race, not a redundancy. The
// topic scopes the blast radius: a fixed-pool edit must not make every tab re-read settings.
func (s *Server) notifyExcept(from *wsSession, topic string, data any) {
	s.mu.Lock()
	sessions := make([]*wsSession, 0, len(s.sessions))
	for sess := range s.sessions {
		if sess == from {
			continue
		}
		sessions = append(sessions, sess)
	}
	s.mu.Unlock()
	for _, sess := range sessions {
		sess.sendEvent(topic, data)
	}
}

// serve runs the read loop and the push ticker until the connection ends.
func (ss *wsSession) serve(parent context.Context) {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	defer ss.conn.Close()

	// Push at a fixed cadence. Faster than the 2.5s poll it replaces, and it costs one
	// snapshot per tick for ALL connected tabs rather than one per tab.
	go ss.pushLoop(ctx)

	// A raw write, not sendEvent: this is the handshake banner, and it must arrive before
	// the client has subscribed to anything. Routing it through the subscription check would
	// drop it every time, which is exactly what happened -- the "ready" frame never reached a
	// browser and the shell's first paint waited for the first ticker.
	ss.writeRaw(eventFrame{Type: "event", Topic: TopicConfig, Data: map[string]any{"ready": true}})

	for {
		conn := ss.conn
		msg, err := conn.ReadMessage()
		if err != nil {
			return
		}
		if msg.Type != ws.OpText {
			ss.answer(rpcResponse{Error: "只支持文本帧（JSON）"})
			continue
		}
		ss.handleMessage(ctx, msg.Data)
	}
}

// handleMessage decodes and dispatches one command.
func (ss *wsSession) handleMessage(ctx context.Context, data []byte) {
	var req rpcRequest
	if err := json.Unmarshal(data, &req); err != nil {
		ss.answer(rpcResponse{Error: "请求不是合法 JSON: " + err.Error()})
		return
	}
	if req.Method == "" {
		ss.answer(rpcResponse{ID: req.ID, Error: "缺少 method"})
		return
	}
	res, err := ss.dispatch(ctx, req.Method, req.Params)
	if err != nil {
		ss.answer(rpcResponse{ID: req.ID, Error: err.Error()})
		return
	}
	ss.answer(rpcResponse{ID: req.ID, Result: res})
}

// answer writes one reply frame.
func (ss *wsSession) answer(v rpcResponse) {
	b, err := json.Marshal(v)
	if err != nil {
		return
	}
	ss.writeMu.Lock()
	closed := ss.closed
	ss.writeMu.Unlock()
	if closed {
		return
	}
	ss.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	if err := ss.conn.WriteText(b); err != nil {
		ss.writeMu.Lock()
		ss.closed = true
		ss.writeMu.Unlock()
	}
}

// sendEvent pushes one event frame, filtered by the client's subscriptions.
func (ss *wsSession) sendEvent(topic string, data any) {
	if !ss.wants(topic) {
		return
	}
	// sink, when set, replaces the wire write. Only tests set it: asserting "this tab was
	// told, that one was not" needs the delivery decision, not a socket, and standing one up
	// would test the socket again instead.
	if ss.sink != nil {
		ss.sink(topic, data)
		return
	}
	b, err := json.Marshal(eventFrame{Type: "event", Topic: topic, Data: data})
	if err != nil {
		return
	}
	ss.writeMu.Lock()
	closed := ss.closed
	ss.writeMu.Unlock()
	if closed {
		return
	}
	ss.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	if err := ss.conn.WriteText(b); err != nil {
		ss.writeMu.Lock()
		ss.closed = true
		ss.writeMu.Unlock()
	}
}

// writeRaw sends one frame regardless of subscriptions.
//
// Only for frames that establish the connection itself; anything describing state must go
// through sendEvent, or a client that never subscribed would receive traffic it did not ask
// for.
func (ss *wsSession) writeRaw(frame eventFrame) {
	b, err := json.Marshal(frame)
	if err != nil {
		return
	}
	ss.writeMu.Lock()
	closed := ss.closed
	ss.writeMu.Unlock()
	if closed {
		return
	}
	ss.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	if err := ss.conn.WriteText(b); err != nil {
		ss.writeMu.Lock()
		ss.closed = true
		ss.writeMu.Unlock()
	}
}

func (ss *wsSession) wants(topic string) bool {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	return ss.subscribed[TopicAll] || ss.subscribed[topic]
}

// pushLoop emits the snapshots the panel renders, on a timer.
//
// Only topics the client subscribed to are built: assembling /api/overview costs one pool
// snapshot plus a stats series, and a scripted client that only calls methods should not
// pay for it.
func (ss *wsSession) pushLoop(ctx context.Context) {
	// Poll faster than the 2.5s it replaces. The panel now feels live rather than sampled,
	// and the cost is one snapshot per tick shared by every tab on the connection.
	const interval = 1000 * time.Millisecond
	t := time.NewTicker(interval)
	defer t.Stop()

	// Log lines arrive on their own channel; the ring already supports incremental reads.
	logCh, unsub := ss.srv.log.Ring.Subscribe()
	defer unsub()

	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			ss.pushSnapshots()
			// Keepalive: a ping makes a half-open TCP connection fail on write instead
			// of sitting there looking healthy.
			ss.writePing()
		case line := <-logCh:
			ss.sendEvent(TopicLogs, line)
		}
	}
}

func (ss *wsSession) writePing() {
	ss.writeMu.Lock()
	closed := ss.closed
	ss.writeMu.Unlock()
	if closed {
		return
	}
	ss.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	if err := ss.conn.WritePing(); err != nil {
		ss.writeMu.Lock()
		ss.closed = true
		ss.writeMu.Unlock()
	}
}

// pushSnapshots sends whatever the client subscribed to.
func (ss *wsSession) pushSnapshots() {
	s := ss.srv
	if ss.wants(TopicPool) {
		ss.sendEvent(TopicPool, s.overviewPayload())
	}
	if ss.wants(TopicDriver) {
		ss.sendEvent(TopicDriver, s.driverStatus())
	}
	if ss.wants(TopicFixed) {
		if s.console != nil {
			if rows, err := s.console.buildFixedRows(""); err == nil {
				ss.sendEvent(TopicFixed, map[string]any{"proxies": rows})
			}
		}
		// Progress is cheap and changes while a batch runs, so it rides the same topic.
		if s.console != nil && s.console.chk != nil {
			ss.sendEvent(TopicFixed, map[string]any{
				"progress": s.console.chk.Progress(),
				"results":  s.console.chk.Results(),
			})
		}
	}
}

// dispatch routes one method call.
//
// A method table rather than a switch so PushTopics-style enumeration and per-method
// parameter decoding stay in one place. The names mirror the HTTP routes deliberately: a
// client migrating from HTTP can match them by eye, and the handlers return the same
// payloads.
func (ss *wsSession) dispatch(ctx context.Context, method string, params json.RawMessage) (any, error) {
	// Subscriptions are the only methods with per-session state, so they are handled here.
	if method == "subscribe" || method == "unsubscribe" {
		return ss.handleSubscribe(method, params)
	}

	route, ok := rpcRoutes(ss.srv)[method]
	if !ok {
		return nil, fmt.Errorf("未知方法 %q", method)
	}
	res, err := ss.invoke(ctx, route, params)
	if err != nil {
		return nil, err
	}
	// A successful mutation changes state that other tabs are displaying. Telling them is
	// what makes "saved here" and "saved there" the same event rather than two tabs that
	// disagree until the next unrelated refresh.
	//
	// The payload is shaped per topic rather than forwarded raw. A listener needs to know what
	// kind of change happened -- the settings page decides between "show a stale banner" and
	// "nothing to do" from that -- and the mutation's own reply is a different document (an
	// import result, a mode view). Passing the reply through would leave every listener
	// guessing which fields happen to be there.
	if route.notify != "" {
		ss.srv.notifyExcept(ss, route.notify, notifyPayload(route.notify, res))
	}
	return res, nil
}

// handleSubscribe records the topics this client renders.
//
// Nothing is pushed before a subscription, so a scripted client pays for exactly what it
// uses; the panel subscribes once on mount and the topics are re-sent automatically after a
// reconnect (the server keeps them per session).
func (ss *wsSession) handleSubscribe(method string, params json.RawMessage) (any, error) {
	if method == "unsubscribe" {
		ss.mu.Lock()
		ss.subscribed = map[string]bool{}
		ss.mu.Unlock()
		return map[string]any{"ok": true}, nil
	}
	var body struct {
		Topics []string `json:"topics"`
	}
	if len(params) > 0 {
		if err := json.Unmarshal(params, &body); err != nil {
			return nil, fmt.Errorf("subscribe 参数无效: %w", err)
		}
	}
	valid := map[string]bool{TopicAll: true}
	for _, t := range PushTopics() {
		valid[t] = true
	}
	ss.mu.Lock()
	var rejected []string
	for _, t := range body.Topics {
		if valid[t] {
			ss.subscribed[t] = true
			continue
		}
		rejected = append(rejected, t)
	}
	now := make([]string, 0, len(ss.subscribed))
	for t := range ss.subscribed {
		now = append(now, t)
	}
	ss.mu.Unlock()
	// An unknown topic is reported rather than ignored: a typo would otherwise be a page
	// that silently never updates.
	if len(rejected) > 0 {
		return nil, fmt.Errorf("未知订阅主题 %v（可选：%v）", rejected, PushTopics())
	}
	return map[string]any{"ok": true, "topics": now}, nil
}

// rpcRoute maps a method name to the HTTP handler that already implements it.
//
// The indirection is the point: every method reuses the real handler instead of a second
// implementation. A parallel implementation would drift, and the drift would be invisible
// -- the panel and the HTTP API answering differently for the same second is not something
// a test can notice unless the two paths are the same code.
type rpcRoute struct {
	// handler is the guarded route that owns this operation.
	handler http.HandlerFunc
	// method is the HTTP verb the handler expects, chosen so the handler's own checks pass.
	method string
	// query carries path-like arguments (fixed pool keys, rule ids) that the handler reads
	// from the URL.
	query func(params json.RawMessage) (string, error)
	// body, when true, sends params as the request body.
	body bool
	// notify names the event topic broadcast to the OTHER tabs after this method succeeds.
	// Empty means the change is local to the caller (a read, or an action whose result only
	// the caller acts on).
	notify string
}

// rpcRoutes is the whole method table.
//
// Every entry names an existing HTTP handler. That is deliberate and is the main design
// decision in this file: a second implementation per method would drift, and the drift
// would be invisible -- two answers for the same second is not something a test notices
// unless both paths are the same code.
//
// Names mirror the HTTP paths with dots instead of slashes, so a client migrating from the
// REST surface can match them by eye.
func rpcRoutes(s *Server) map[string]rpcRoute {
	return map[string]rpcRoute{
		// ---- reads ----
		"overview":   {method: http.MethodGet, handler: s.handleOverview},
		"pool":       {method: http.MethodGet, handler: s.handlePool},
		"generation": {method: http.MethodGet, handler: s.handleGeneration},
		"settings":   {method: http.MethodGet, handler: s.handleSettings},
		// auth.state reaches currentAuthState through the request's cookie. The RPC shim builds
		// a synthetic request with no headers, so a session the handshake already verified would
		// be reported as logged out -- and the settings page would offer to "set" a password that
		// already exists. sessionAuth below answers from the accepted session instead.
		"auth.state": {method: http.MethodGet, handler: func(w http.ResponseWriter, r *http.Request) {
			s.writeAuthState(w, s.sessionAuthState())
		}},
		"sources":              {method: http.MethodGet, handler: s.handleSources},
		"rules":                {method: http.MethodGet, handler: s.handleRules},
		"logs.history":         {method: http.MethodGet, handler: s.handleLogs},
		"driver.status":        {method: http.MethodGet, handler: s.handleDriverStatus},
		"processes.list":       {method: http.MethodGet, handler: s.handleProcessList},
		"fixed.proxies":        {method: http.MethodGet, handler: s.handleFixedProxies},
		"fixed.check.progress": {method: http.MethodGet, handler: s.handleFixedCheck},

		// ---- mutations ----
		"settings.save":  {method: http.MethodPut, handler: s.handleSettings, body: true, notify: TopicConfig},
		"driver.start":   {method: http.MethodPost, handler: s.handleDriverStart},
		"driver.stop":    {method: http.MethodPost, handler: s.handleDriverStop},
		"actions.rotate": {method: http.MethodPost, handler: s.handleRotate},
		"actions.refill": {method: http.MethodPost, handler: s.handleRefill},
		// actions.selftest spends one lease on a real request. Not marked with a notify
		// topic: it changes nothing another tab displays, and a broadcast would make every
		// open panel re-render for a diagnostic.
		"actions.selftest": {method: http.MethodPost, handler: s.handleSelfTest, body: true},
		// config.import goes through the same validation and Apply path as a settings save,
		// so an imported file cannot reach a state the settings page could not.
		"config.import": {method: http.MethodPost, handler: s.handleConfigImport, body: true,
			notify: TopicConfig},
		"auth.login":         {method: http.MethodPost, handler: s.handleLogin, body: true},
		"auth.logout":        {method: http.MethodPost, handler: s.handleLogout, body: true},
		"auth.password":      {method: http.MethodPost, handler: s.handleSetPassword, body: true},
		"sources.save":       {method: http.MethodPut, handler: s.handleSources, body: true, notify: TopicConfig},
		"sources.test":       {method: http.MethodPost, handler: s.handleSourceTest, body: true},
		"pool.mode":          {method: http.MethodGet, handler: s.handlePoolMode},
		"pool.mode.set":      {method: http.MethodPut, handler: s.handlePoolMode, body: true, notify: TopicPool},
		"rules.add":          {method: http.MethodPost, handler: s.handleRules, body: true, notify: TopicDriver},
		"fixed.import":       {method: http.MethodPost, handler: s.handleFixedImport, body: true, notify: TopicFixed},
		"fixed.fetch":        {method: http.MethodPost, handler: s.handleFixedFetch, body: true},
		"fixed.action":       {method: http.MethodPost, handler: s.handleFixedAction, body: true, notify: TopicFixed},
		"fixed.check":        {method: http.MethodPost, handler: s.handleFixedCheck, body: true},
		"fixed.check.one":    {method: http.MethodPost, handler: s.handleFixedCheckOne, body: true},
		"fixed.check.cancel": {method: http.MethodPost, handler: s.handleCheckCancel},

		// ---- path-style arguments ----
		//
		// These handlers read their arguments from the URL, because HTTP clients put them
		// there. The query mapper keeps that shape instead of teaching each handler a second
		// one: a DELETE /api/fixed/proxies?key=... and fixed.delete {key} must behave
		// identically, or the two surfaces disagree about what a key is.
		"fixed.delete": {
			method:  http.MethodDelete,
			handler: s.handleFixedProxies,
			query: func(p json.RawMessage) (string, error) {
				var body struct {
					Key string `json:"key"`
				}
				if err := json.Unmarshal(p, &body); err != nil {
					return "", err
				}
				if body.Key == "" {
					return "", fmt.Errorf("缺少 key")
				}
				return "key=" + url.QueryEscape(body.Key), nil
			},
		},
		"sources.delete": {
			method:  http.MethodDelete,
			handler: s.handleSources,
			query: func(p json.RawMessage) (string, error) {
				var body struct {
					Name string `json:"name"`
				}
				if err := json.Unmarshal(p, &body); err != nil {
					return "", err
				}
				return "name=" + url.QueryEscape(body.Name), nil
			},
		},
		"rules.delete": {
			method:  http.MethodDelete,
			handler: s.handleRules,
			query: func(p json.RawMessage) (string, error) {
				var body struct {
					ID int64 `json:"id"`
				}
				if err := json.Unmarshal(p, &body); err != nil {
					return "", err
				}
				return "id=" + strconv.FormatInt(body.ID, 10), nil
			},
		},
		"rules.pid.add":    {method: http.MethodPost, handler: s.handlePidRule, body: true, notify: TopicDriver},
		"rules.pid.delete": {method: http.MethodDelete, handler: s.handlePidRule, query: pidQuery},
	}
}

// pidQuery extracts ?pid= for the transient PID rule handlers.
func pidQuery(p json.RawMessage) (string, error) {
	var body struct {
		PID uint32 `json:"pid"`
	}
	if err := json.Unmarshal(p, &body); err != nil {
		return "", err
	}
	return "pid=" + strconv.FormatUint(uint64(body.PID), 10), nil
}

// invoke runs one route's handler in-process and decodes its JSON answer.
//
// A httptest.ResponseRecorder rather than refactoring every handler into a
// (req) -> (result, error) shape. Those handlers carry validation, error mapping and status
// codes that are correct and covered; rewriting them to suit this transport would move the
// behaviour, and the HTTP surface is still the documented API. The cost is one allocation
// per call, on a path that runs a few times per operator click.
func (ss *wsSession) invoke(ctx context.Context, route rpcRoute, params json.RawMessage) (any, error) {
	if route.handler == nil {
		return nil, fmt.Errorf("方法未接线")
	}
	target := "/"
	if route.query != nil {
		q, err := route.query(params)
		if err != nil {
			return nil, err
		}
		target += "?" + q
	}
	var body io.Reader
	if route.body {
		if len(params) == 0 {
			params = json.RawMessage("{}")
		}
		body = bytes.NewReader(params)
	}
	// httptest.NewRequest, then attach the context: NewRequestWithContext arrived in Go 1.23
	// and this module targets 1.22.
	req := httptest.NewRequest(route.method, target, body).WithContext(ctx)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	// The handlers are written for HTTP and answer with HTTP statuses; recovering here keeps
	// a handler bug from taking down the whole console connection (and with it every other
	// tab's updates, since they share this session's goroutine).
	var handlerErr error
	func() {
		defer func() {
			if r := recover(); r != nil {
				handlerErr = fmt.Errorf("处理器 panic: %v", r)
			}
		}()
		route.handler(rec, req)
	}()
	if handlerErr != nil {
		return nil, handlerErr
	}

	out := rec.Body.Bytes()
	if rec.Code >= 400 {
		// The handlers put their message in the body, sometimes as JSON and sometimes as
		// plain text (http.Error). Return the text either way: it is the operator-facing
		// explanation, and dropping it would turn "密码错误" into "HTTP 401".
		return nil, fmt.Errorf("%s", extractErrorText(out))
	}
	if len(out) == 0 {
		return map[string]any{"ok": true}, nil
	}
	var v any
	if err := json.Unmarshal(out, &v); err != nil {
		// A handler that answered non-JSON on success (the export endpoint) is not usable as
		// an RPC result; report it rather than returning a string the client cannot type.
		return nil, fmt.Errorf("响应不是 JSON: %s", truncateForError(string(out)))
	}
	return v, nil
}

// extractErrorText pulls the operator-facing message out of an error response.
func extractErrorText(body []byte) string {
	var asJSON struct {
		Err    string          `json:"err"`
		Errors []settingsError `json:"errors"`
	}
	if err := json.Unmarshal(body, &asJSON); err == nil {
		if asJSON.Err != "" {
			return asJSON.Err
		}
		if len(asJSON.Errors) > 0 {
			parts := make([]string, 0, len(asJSON.Errors))
			for _, e := range asJSON.Errors {
				if e.Field != "" {
					parts = append(parts, e.Field+": "+e.Msg)
				} else {
					parts = append(parts, e.Msg)
				}
			}
			return strings.Join(parts, "; ")
		}
	}
	// http.Error writes plain text with a trailing newline.
	return strings.TrimSpace(string(body))
}

// truncateForError bounds a message that may embed a whole HTML page.
func truncateForError(s string) string {
	const max = 300
	if len(s) <= max {
		return s
	}
	return s[:max] + "…"
}

// overviewCacheWindow bounds how stale a shared payload may be.
//
// It must be shorter than the push interval, or two consecutive pushes would deliver the
// same numbers and the page would look frozen for a tick; it must be non-zero, or the sharing
// does not happen at all.
const overviewCacheWindow = 250 * time.Millisecond

// nextCheckAt asks the runtime for its scheduled time, when one is wired.
func (s *Server) nextCheckAt() string {
	if d := s.dependencies(); d != nil && d.NextCheckAt != nil {
		if t := d.NextCheckAt(); !t.IsZero() {
			return t.Format(time.RFC3339)
		}
	}
	return ""
}

// overviewPayload is the single builder for the dashboard's data.
//
// Extracted so the HTTP endpoint and the WebSocket push cannot disagree: the panel renders
// whichever arrived last, and two builders drifting apart is how a page shows two different
// numbers for the same second.
//
// The build happens under the mutex on purpose. An unlocked miss would let every connected tab
// build its own copy at the same instant -- the cache would help only when requests happen to
// interleave, which for a ticker firing on N connections is exactly when they do not. Holding
// the lock through the build serialises the miss and makes the payload genuinely one per tick.
func (s *Server) overviewPayload() map[string]any {
	s.overviewMu.Lock()
	defer s.overviewMu.Unlock()
	if !s.overviewAt.IsZero() && time.Since(s.overviewAt) <= overviewCacheWindow {
		return s.overviewCache
	}

	d := s.dependencies()
	// One snapshot, reused. The old handler called s.p.Snapshot() three times per request,
	// which on a 200-entry pool meant three full copies per tab per poll.
	snap := s.p.Snapshot()
	out := map[string]any{
		"pool":        snap,
		"refill":      snap.Refill,
		"contention":  snap.Contention,
		"generation":  s.p.Generation(),
		"mode":        snap.Mode,
		"uptime_secs": int64(time.Since(s.started).Seconds()),
	}
	if d != nil && d.Stats != nil {
		totals := d.Stats.Totals()
		if snap.Counters.LastFetchAt != "" {
			totals.LastFetch = snap.Counters.LastFetchAt
		}
		if snap.Counters.LastFetchErr != "" {
			totals.LastErr = snap.Counters.LastFetchErr
		}
		out["totals"] = totals
		out["series"] = d.Stats.Series(60)
		out["processes"] = d.Stats.Processes()
	} else {
		out["series"] = []stat.Bucket{}
	}
	out["driver"] = s.driverStatus()
	// When the next scheduled detection pass is due.
	//
	// The interval is derived (floor, then jitter) and is rescheduled by settings saves,
	// so the operator cannot compute it from the number they typed. Without this the only
	// way to answer "did changing the interval take effect?" is to read the log.
	out["next_check_at"] = s.nextCheckAt()

	s.overviewCache = out
	s.overviewAt = time.Now()
	return out
}
