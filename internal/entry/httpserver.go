package entry

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"ipproxy/internal/config"
	"ipproxy/internal/dialer"
	"ipproxy/internal/pool"
)

// HTTPServer is the HTTP proxy entry (CONNECT + absolute-URI forwarding).
type HTTPServer struct {
	cfg config.Server
	d   *dialer.Dialer
	p   *pool.Pool
	log *slog.Logger

	// The mutable settings are guarded so the console can change access control
	// and tunnel timeouts while connections are in flight. cfg.Listen is not
	// here on purpose: rebinding a listener needs a restart.
	mu           sync.RWMutex
	cidrs        *CIDRs
	auth         *Auth
	lifetime     time.Duration
	tunnels      TunnelTimeouts
	preferSocks5 bool
	// onStats reports finished connections to the time-series store. Nil is valid and
	// means "record nothing".
	onStats EntryStats
	// limiter is the connection cap, installed by Serve. Nil until then, and nil is a
	// valid "unlimited" value everywhere it is read.
	limiter *connLimiter
}

// ConnLimit reports the configured connection cap and how many were refused.
//
// Exposed for the panel: "the entry refused 800 connections" is the difference between
// "my proxy is slow" and "my proxy is shedding load", and only the server knows it.
func (s *HTTPServer) ConnLimit() (limit int, rejected int64) {
	if s.limiter == nil {
		return 0, 0
	}
	return s.limiter.Limit(), s.limiter.Rejected()
}

// SetStatsHook installs the per-connection reporter.
//
// A setter rather than a constructor argument: the store is created after the entry
// servers in main (it needs the pool's counters), and threading it through three
// constructors would have produced three more parameters that every test has to pass.
func (s *HTTPServer) SetStatsHook(fn EntryStats) {
	s.mu.Lock()
	s.onStats = fn
	s.mu.Unlock()
}

// SetConnLimit retunes the connection cap on a running entry.
//
// max_conns is a settings-page field, so it has to be hot: an operator turning it down
// while an entry is being flooded cannot be told "restart to apply". Live connections are
// never evicted; the cap only decides whether the NEXT connection is admitted.
func (s *HTTPServer) SetConnLimit(max int) {
	if s.limiter == nil {
		// Serve has not run yet; it will read cfg. Nothing to retune.
		return
	}
	s.limiter.SetLimit(max)
}

// reportStats invokes the hook if one is installed.
func (s *HTTPServer) reportStats(dst string, st TunnelStats) {
	s.mu.RLock()
	fn := s.onStats
	s.mu.RUnlock()
	if fn != nil {
		fn("http", dst, st)
	}
}

// preferSocks5ForHTTPS reads pool.prefer_socks5_for_https under the lock.
func (s *HTTPServer) preferSocks5ForHTTPS() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.preferSocks5
}

// Configure applies settings that do not require rebinding the listener.
func (s *HTTPServer) Configure(server config.Server, pc config.Pool) {
	s.mu.Lock()
	s.cidrs = NewCIDRs(server.AllowCIDRs)
	s.auth = &Auth{Enabled: server.Auth.Enabled, Username: server.Auth.Username, Password: server.Auth.Password}
	s.preferSocks5 = pc.PreferSocks5ForHTTPS
	s.lifetime = pc.MaxConnectionLifetime.Duration
	s.tunnels = TunnelTimeouts{
		Idle:      pc.TunnelIdle.Duration,
		FirstByte: pc.TunnelFirstByte.Duration,
		Stall:     pc.TunnelStall.Duration,
	}
	s.mu.Unlock()
}

// access returns the access-control pair under one lock so a connection cannot
// observe a half-applied update (new CIDRs with the old credentials).
func (s *HTTPServer) access() (*CIDRs, *Auth) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.cidrs, s.auth
}

// TunnelIdle reports the configured idle timeout. It exists so tests can
// assert that a live settings change actually reached the entry server.
func (s *HTTPServer) TunnelIdle() time.Duration { t, _ := s.tunnelCfg(); return t.Idle }

// AccessForTest exposes the live access-control pair for cross-package tests.
//
// Configure assigns s.cidrs and s.auth, and those two are what decide whether a
// client is allowed in at all. A regression that dropped either assignment would
// have left the whole suite green: the fields are unexported and there was no way
// to read them from cmd/ipproxy without opening a socket.
func AccessForTest(s *HTTPServer) (CIDRs, Auth) {
	c, a := s.access()
	if c == nil || a == nil {
		return CIDRs{}, Auth{}
	}
	return *c, *a
}

// PreferSocks5ForTest exposes the live HTTPS routing preference.
func PreferSocks5ForTest(s *HTTPServer) bool { return s.preferSocks5ForHTTPS() }

// LifetimeForTest exposes the live max_connection_lifetime.
func LifetimeForTest(s *HTTPServer) time.Duration { _, lt := s.tunnelCfg(); return lt }

// TunnelTimeoutsForTest exposes all three tunnel timeouts.
//
// TunnelIdle() alone was not enough: FirstByte and Stall could be dropped from
// Configure and every test still passed, so a half-dead upstream would hold a
// client open for the full connection lifetime instead of being cut at
// tunnel_first_byte. README lists tunnel_* as applying to all three entries.
func TunnelTimeoutsForTest(s *HTTPServer) TunnelTimeouts {
	t, _ := s.tunnelCfg()
	return t
}

// tunnelCfg returns the tunnel settings and connection lifetime in one read.
func (s *HTTPServer) tunnelCfg() (TunnelTimeouts, time.Duration) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.tunnels, s.lifetime
}

func NewHTTPServer(cfg config.Server, d *dialer.Dialer, p *pool.Pool, pc config.Pool, log *slog.Logger) *HTTPServer {
	return &HTTPServer{
		cfg:      cfg,
		d:        d,
		p:        p,
		log:      log,
		cidrs:    NewCIDRs(cfg.AllowCIDRs),
		auth:     &Auth{Enabled: cfg.Auth.Enabled, Username: cfg.Auth.Username, Password: cfg.Auth.Password},
		lifetime: pc.MaxConnectionLifetime.Duration,
		tunnels: TunnelTimeouts{
			Idle:      pc.TunnelIdle.Duration,
			FirstByte: pc.TunnelFirstByte.Duration,
			Stall:     pc.TunnelStall.Duration,
		},
	}
}

// Serve runs the HTTP proxy listener until ctx is cancelled.
func (s *HTTPServer) Serve(ctx context.Context) error {
	ln, err := net.Listen("tcp", s.cfg.HTTP.Listen)
	if err != nil {
		return fmt.Errorf("监听 %s 失败: %w", s.cfg.HTTP.Listen, err)
	}
	// Count connections here, at Accept, not inside ServeHTTP: a CONNECT tunnel is
	// hijacked, after which net/http no longer tracks the socket, so a handler-level
	// counter would miss exactly the connections that hold descriptors longest.
	s.limiter = newConnLimiter(s.cfg.HTTP.MaxConns)
	ln = &limitListener{
		Listener: ln,
		lim:      s.limiter,
		reject:   httpReject,
		log: func(addr net.Addr) {
			s.log.Warn("HTTP 入口并发已满，已拒绝连接",
				"limit", s.cfg.HTTP.MaxConns,
				"client", clientKey(addr.String()),
				"rejected_total", s.limiter.Rejected())
		},
	}
	s.log.Info("HTTP 代理已启动", "listen", s.cfg.HTTP.Listen,
		"max_conns", s.cfg.HTTP.MaxConns)
	// The proxy's own timeouts (dial budgets, first-byte watchdogs, idle timeouts) are
	// enforced per tunnel, not by net/http. ReadTimeout is left at 0 on purpose: a
	// long-lived CONNECT tunnel legitimately reads nothing from the client for minutes,
	// and a server-wide ReadTimeout would cut it. ReadHeaderTimeout is the bound that
	// matters here -- it stops a client that opens a socket and never finishes the
	// request line, which is the shape that otherwise pins a connection.
	srv := &http.Server{
		Handler:           s,
		ReadHeaderTimeout: 15 * time.Second,
		// IdleTimeout applies between requests on a kept-alive connection, not during a
		// hijacked tunnel, so it is safe to bound.
		IdleTimeout: 120 * time.Second,
		BaseContext: func(net.Listener) context.Context { return ctx },
	}
	go func() {
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()
	if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func clientKey(remote string) string {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		return remote
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.Unmap().String()
	}
	return host
}

func (s *HTTPServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ck := clientKey(r.RemoteAddr)
	reqStart := time.Now()
	s.log.Debug("收到请求", "method", r.Method, "host", r.Host, "client", ck)

	cidrs, auth := s.access()
	if !cidrs.AllowedAddr(r.RemoteAddr) {
		s.log.Warn("拒绝非白名单来源", "client", ck, "host", r.Host)
		http.Error(w, "来源地址不在 allow_cidrs 白名单内", http.StatusForbidden)
		return
	}
	if _, ok := auth.CheckHTTP(r); !ok {
		w.Header().Set("Proxy-Authenticate", `Basic realm="ipproxy"`)
		http.Error(w, "需要代理认证", http.StatusProxyAuthRequired)
		return
	}

	if strings.EqualFold(r.Method, http.MethodConnect) {
		s.handleConnect(w, r, ck, reqStart)
		return
	}
	if r.URL.Host == "" {
		http.Error(w, "这是代理端口，请把该地址配置为 HTTP 代理使用", http.StatusBadRequest)
		return
	}
	s.handleForward(w, r, ck)
}

// handleConnect establishes a blind tunnel (HTTPS, arbitrary TCP).
func (s *HTTPServer) handleConnect(w http.ResponseWriter, r *http.Request, ck string, reqStart time.Time) {
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "不支持连接劫持", http.StatusInternalServerError)
		return
	}

	start := reqStart
	target := r.Host
	if target == "" {
		http.Error(w, "CONNECT 缺少目标", http.StatusBadRequest)
		return
	}
	if _, _, err := net.SplitHostPort(target); err != nil {
		target = net.JoinHostPort(target, "443")
	}

	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()

	// Hijack before dialing: TLS verification has to read the client's
	// ClientHello, and net/http will not let us near the raw socket afterwards.
	client, brw, err := hj.Hijack()
	if err != nil {
		s.log.Error("劫持客户端连接失败", "err", err.Error())
		http.Error(w, "不支持连接劫持", http.StatusInternalServerError)
		return
	}
	defer client.Close()

	// brw.Reader is still bound to the server's request reader, which panics if
	// read after Hijack. Rebuild a reader over the raw socket, preserving any
	// bytes the client pipelined before the hijack.
	clientReader, carryErr := hijackedReader(client, brw.Reader)
	if carryErr != nil {
		return
	}

	isTLS := strings.HasSuffix(target, ":443")
	opts := dialer.ConnectOpts{
		IsTLS:                isTLS,
		Mode:                 dialer.ModeTunnel,
		PreferSocks5ForHTTPS: s.preferSocks5ForHTTPS(),
	}

	// For 443 the tunnel's first upstream bytes are checked to be real TLS: an
	// upstream error page would otherwise surface as an opaque client-side TLS
	// failure and the IP would stay in rotation.
	timeouts, _ := s.tunnelCfg()
	if isTLS {
		timeouts.ExpectTLS = true
	}

	up, err := s.d.Connect(ctx, ck, target, opts)
	if err != nil {
		s.log.Warn("CONNECT 失败", "target", target, "client", ck,
			"elapsed_ms", time.Since(start).Milliseconds(), "err", err.Error())
		writeProxyErrorHijacked(client, err)
		return
	}
	defer s.p.Release(up.Lease)

	reply := "HTTP/1.1 200 Connection Established\r\n\r\n"
	if up.Direct {
		// Stated explicitly rather than only logged: a client that believes it is going
		// through a proxy is wrong at this point, and only the header says so.
		reply = "HTTP/1.1 200 Connection Established\r\nX-IPProxy-Direct: 1\r\n\r\n"
		s.log.Warn("隧道已直连（会暴露真实 IP）", "target", target, "client", ck)
	}
	if _, err := io.WriteString(client, reply); err != nil {
		up.Close()
		return
	}

	// A rejected upstream must be retired, not just logged: the client will
	// retry, and that retry must not land on the same dead IP.
	timeouts.OnBadProxy = func(reason string) {
		s.log.Warn("上游代理假通（返回错误页而非 TLS），已淘汰", "target", target, "client", ck,
			"upstream", up.Lease.Proxy.Addr, "reason", reason)
		s.p.Report(up.Lease, 0, fmt.Errorf("%s", reason))
	}
	s.log.Debug("隧道建立", "target", target, "elapsed_ms", time.Since(start).Milliseconds())
	// Re-read so the connection uses whatever is configured by the time the
	// tunnel actually exists; the earlier read was only for ExpectTLS. Both
	// derived fields must be carried over: a fresh copy has neither, and losing
	// OnBadProxy would silently stop retiring fake-through upstreams.
	final, lifetime := s.tunnelCfg()
	final.ExpectTLS = timeouts.ExpectTLS
	final.OnBadProxy = timeouts.OnBadProxy
	s.pipeOpts(client, clientReader, up, target, ck, start, final, lifetime)
}

// handleForward proxies a plain-HTTP request. Through an HTTP upstream the
// request keeps its absolute URI, which avoids CONNECT entirely and is both
// faster and immune to upstreams that refuse CONNECT.
func (s *HTTPServer) handleForward(w http.ResponseWriter, r *http.Request, ck string) {
	targetHost := r.URL.Host
	if !strings.Contains(targetHost, ":") {
		port := "80"
		if strings.EqualFold(r.URL.Scheme, "https") {
			port = "443"
		}
		targetHost = net.JoinHostPort(targetHost, port)
	}

	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()

	outReq := r.Clone(ctx)
	outReq.RequestURI = ""
	stripHopByHop(outReq.Header)
	outReq.Header.Del("Proxy-Authorization")

	hasExpect := strings.EqualFold(outReq.Header.Get("Expect"), "100-continue")
	// The header is the CLIENT's protocol, not the upstream's. Go's server sends the
	// interim 100 itself, but only when something reads the request body -- and the
	// forward path streams the body straight to an upstream that has not been chosen
	// yet. Telling the upstream "I expect 100-continue" and then sending the body
	// anyway is a different request than the one the client sent, and some origins
	// wait for their own interim reply that never comes from us.
	outReq.Header.Del("Expect")

	// Content-Length lives on the struct, not in Header, so headers built from the
	// map alone lose the framing of any request that has a body.
	//
	// Measured: a POST through this proxy reached the origin as "Content-Length: 10"
	// followed by zero bytes, the origin blocked until its own timeout, and the client
	// was told "上游未返回有效响应: i/o timeout". The body was never written either --
	// serializeRequest only ever produced a head -- so this is the one place both
	// halves of the framing have to be decided together.
	head, err := serializeRequest(outReq, true)
	if err != nil {
		http.Error(w, "构造上游请求失败", http.StatusBadGateway)
		return
	}

	// The body is handed over as a stream, never buffered: a 50 MB upload must not
	// become 50 MB of RSS, and net/http has already de-chunked it.
	var body io.Reader
	bodyLen := int64(0)
	if r.Body != nil && r.Body != http.NoBody {
		body = r.Body
		bodyLen = outReq.ContentLength
		if len(outReq.TransferEncoding) > 0 {
			bodyLen = -1 // chunked; the head already says so
		}
	}
	if body == nil {
		bodyLen = 0
	}

	// Expect: 100-continue, for a request with no body, has to be answered here.
	//
	// When there IS a body, net/http sends the interim 100 by itself the first time
	// the handler reads r.Body -- which is exactly the right moment: it happens while
	// the body is being streamed to an already-chosen upstream, not before one exists.
	// Sending it twice is a protocol violation, and sending it early would invite a
	// client to upload into a socket nobody is reading yet.
	if hasExpect && body == nil {
		w.WriteHeader(http.StatusContinue)
	}

	retryable := isEmptyBodyIdempotent(outReq)
	start := time.Now()

	// The client's own budget, so an abandoned request stops spending upstream IPs.
	alive := func() bool { return ctx.Err() == nil }

	res, err := s.d.Forward(ctx, ck, dialer.ForwardRequest{
		Target:     targetHost,
		Head:       head,
		Body:       body,
		BodyLength: bodyLen,
		Retryable:  retryable,
		Alive:      alive,
	})
	if err != nil {
		s.log.Warn("明文转发失败", "target", targetHost, "client", ck,
			"elapsed_ms", time.Since(start).Milliseconds(), "err", err.Error())
		writeProxyError(w, err)
		return
	}
	// A direct fallback has no lease and no buffered reader.
	if res.Lease != nil {
		defer s.p.Release(res.Lease)
	}
	defer res.Conn.Close()

	// The interim 100 has already gone out, either from the branch above (no body) or
	// from net/http while the body was being streamed. Writing it again here is what
	// made a client read two interim replies: the second one arrived after the head of
	// the real response, so http.ReadResponse returned it as the final answer and the
	// caller saw status 100 with an empty body.

	// Tell the client when no proxy was used. The dialer logs it, the panel counts it,
	// but neither reaches a program: a host silently switching to its real IP is the
	// one fallback outcome an automated caller must be able to detect.
	if res.Direct {
		w.Header().Set("X-IPProxy-Direct", "1")
	}

	// Copy the origin's headers, keeping its own framing intact.
	//
	// stripHopByHop removes Transfer-Encoding from the destination map, which is
	// correct for a hop-by-hop header but wrong for a response being relayed: the
	// length of a chunked origin response is carried by that header, and dropping it
	// while writing the (still chunked) body leaves the client unable to find the end
	// of the message. net/http re-applies the framing it needs when it sees the body
	// is chunked, so the header list is filtered for the connection but the framing
	// headers are restored from the parsed response.
	dst := w.Header()
	for k, vs := range res.Resp.Header {
		for _, v := range vs {
			dst.Add(k, v)
		}
	}
	stripHopByHop(dst)
	restoreFraming(dst, res.Resp)

	w.WriteHeader(res.Resp.StatusCode)

	// Flush the head early so a long download starts arriving immediately instead of
	// waiting for net/http's 2 KB buffer to fill.
	if f, ok := w.(http.Flusher); ok {
		f.Flush()
	}

	n, copyErr := io.Copy(w, res.Resp.Body)
	res.Resp.Body.Close()
	// Bytes and request counts reach the panel through here. The cleartext path has no
	// tunnel, so it would otherwise be invisible in both the series and the per-process
	// table -- which is exactly the state the whole stat store used to be in.
	s.reportStats(targetHost, TunnelStats{Up: bodyLen, Down: n, Reason: "forward"})
	if copyErr != nil {
		// A truncated relay is not a server error to report: the status line is
		// already on the wire. Log it, because a body cut short by an upstream that
		// died mid-response is exactly the "it looked like a working IP" case.
		s.log.Warn("转发响应体中断", "target", targetHost, "client", ck,
			"bytes", n, "err", copyErr.Error())
		return
	}
	s.log.Debug("HTTP 转发完成", "target", targetHost, "status", res.Resp.StatusCode,
		"bytes", n, "client", ck)
}

// restoreFraming puts back the headers that describe how the body is delimited.
//
// They are hop-by-hop by RFC classification but load-bearing for a relay: without
// Transfer-Encoding a chunked body has no terminator, and without Content-Length a
// client cannot tell where the body ends before the connection closes. net/http will
// add framing of its own for the response it is writing, so this only has to make
// sure it is not stripped of the information it needs.
func restoreFraming(dst http.Header, resp *http.Response) {
	if len(resp.TransferEncoding) > 0 {
		dst.Set("Transfer-Encoding", strings.Join(resp.TransferEncoding, ", "))
		// Content-Length and Transfer-Encoding are mutually exclusive on the wire.
		dst.Del("Content-Length")
		return
	}
	if resp.ContentLength >= 0 && dst.Get("Content-Length") == "" {
		dst.Set("Content-Length", strconv.FormatInt(resp.ContentLength, 10))
	}
}

// isEmptyBodyIdempotent reports whether a retry cannot duplicate side effects.
//
// The method list matters more than it looks: DELETE is idempotent by definition but
// is not retried here, because a second attempt on a different IP could hit a
// different edge node and delete a different object's state. GET/HEAD/OPTIONS are the
// only methods where "the same bytes twice" is indistinguishable from "once".
func isEmptyBodyIdempotent(r *http.Request) bool {
	if r.ContentLength != 0 || len(r.TransferEncoding) > 0 {
		return false
	}
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return true
	}
	return false
}

// serializeRequest writes a request head. absolute=true keeps the full URI in
// the request line, which is what an HTTP proxy expects for cleartext traffic.
//
// Content-Length is written explicitly, because it is not in Header. A head built
// from the header map alone announces no body for a request that has one, and the
// origin then treats the body bytes as the start of the next request. Header order
// is stable (Host first, then sorted keys) so the same request produces byte-identical
// heads -- which is what makes a hedged race able to compare them.
func serializeRequest(r *http.Request, absolute bool) ([]byte, error) {
	var b strings.Builder
	b.WriteString(r.Method)
	b.WriteString(" ")

	target := r.URL.Path
	if target == "" {
		target = "/"
	}
	if r.URL.RawQuery != "" {
		target += "?" + r.URL.RawQuery
	}
	if absolute {
		scheme := r.URL.Scheme
		if scheme == "" {
			scheme = "http"
		}
		target = scheme + "://" + r.URL.Host + target
	}

	b.WriteString(target)
	b.WriteString(" HTTP/1.1\r\n")

	host := r.Host
	if host == "" {
		host = r.URL.Host
	}
	b.WriteString("Host: ")
	b.WriteString(host)
	b.WriteString("\r\n")

	// Framing first, so a reader of the raw head sees it with the other mandatory
	// headers rather than buried among the application ones.
	chunked := len(r.TransferEncoding) > 0
	if chunked {
		b.WriteString("Transfer-Encoding: chunked\r\n")
	} else if r.ContentLength > 0 || (r.ContentLength == 0 && bodyMayBePresent(r)) {
		b.WriteString("Content-Length: ")
		b.WriteString(strconv.FormatInt(r.ContentLength, 10))
		b.WriteString("\r\n")
	}

	// Deterministic order: map iteration is randomised, and a head that differs
	// between attempts makes every request look like a different one in an upstream's
	// access log.
	keys := make([]string, 0, len(r.Header))
	for k := range r.Header {
		if strings.EqualFold(k, "Content-Length") || strings.EqualFold(k, "Host") {
			// Content-Length is emitted above from the struct field, and Host is
			// mandatory and position-sensitive. Emitting either twice produces a head
			// no origin will parse.
			continue
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		for _, v := range r.Header[k] {
			b.WriteString(k)
			b.WriteString(": ")
			b.WriteString(v)
			b.WriteString("\r\n")
		}
	}
	b.WriteString("\r\n")
	return []byte(b.String()), nil
}

// bodyMayBePresent reports whether a request with ContentLength == 0 can still carry
// a body.
//
// net/http uses ContentLength == 0 for "definitely empty" and -1 for unknown, so the
// zero case here is narrow but real: a request with "Content-Length: 0" explicitly
// set must still emit the header, because the distinction between "no body" and "an
// empty body" matters to some origins (an empty POST is a different operation from a
// GET-shaped one).
func bodyMayBePresent(r *http.Request) bool {
	if r.ContentLength > 0 || len(r.TransferEncoding) > 0 {
		return true
	}
	// An explicitly-sent zero length. Header.Get returns "" both when the header is
	// absent and when it is empty, so the check has to look at the value's presence.
	_, present := r.Header["Content-Length"]
	return present
}

func (s *HTTPServer) pipeOpts(client net.Conn, clientReader io.Reader, up net.Conn, target, ck string, start time.Time, t TunnelTimeouts, lifetime time.Duration) {
	if lifetime > 0 {
		// A hard connection lifetime is also a hard upper bound on idleness.
		t.Idle = lifetime
	}
	if t.FirstByte > 0 && t.FirstByteDeadline.IsZero() {
		t.FirstByteDeadline = start.Add(t.FirstByte)
	}
	// Anything still running at HardDeadline is cut. The deadline is exactly the
	// budget, not budget+slack: the promise is "the client waits at most
	// total_timeout", and a 1s grace turned an 8s budget into a 9s wait whenever
	// every upstream was dead.
	if budget := s.d.Budget(); budget > 0 {
		t.HardDeadline = start.Add(budget)
	}
	// The stall window is also clamped to what is left of the client's budget:
	// the promise is "this request will not hang", and a slow-but-alive upstream
	// must not turn into a 15s wait just because it kept dribbling bytes.
	if budget := s.d.Budget(); budget > 0 && t.Stall > 0 {
		left := time.Until(start.Add(budget))
		if left < 3*time.Second {
			left = 3 * time.Second
		}
		if left < t.Stall {
			t.Stall = left
		}
	}
	st := pipeTunnel(client, clientReader, up, t)
	s.reportStats(target, st)
	lvl := s.log.Debug
	if st.Reason == "upstream_first_byte_timeout" || st.Reason == "upstream_not_tls" {
		lvl = s.log.Warn
	}
	lvl("隧道关闭", "target", target, "client", ck, "reason", st.Reason,
		"up", st.Up, "down", st.Down)
}

// proxyErrorStatusAndBody is the single mapping from an internal failure to what the
// client is told.
//
// Extracted because the hijacked and non-hijacked writers each used to hold their own
// copy, and they drifted: one documented 503/rep=0x02 for a spent cap while the other
// always answered 502. A shared table makes divergence impossible.
//
// The distinctions matter to a client, not just to a log reader:
//
//   - ErrExhausted: the pool has nothing. Retrying immediately is useless; retrying
//     after a second may well work, because the background loop keeps refilling.
//   - ErrDegraded: extraction itself is failing. Retrying is useless until the
//     operator fixes the source -- a different situation from "just out of stock".
//   - ErrBudget: there were candidates and every one failed. Also worth retrying.
//   - ErrCostCap: a deliberate stop. Retrying changes nothing.
//
// Saying "代理池当前没有可用 IP" instead of a generic "上游代理不可用" is the point: a
// client cannot tell a dead upstream from an empty pool by timing alone, and those two
// want opposite reactions.
func proxyErrorStatusAndBody(err error) (int, string) {
	switch {
	case errors.Is(err, pool.ErrCostCap):
		return http.StatusServiceUnavailable, "已达到计费上限，代理暂停服务\r\n"
	case errors.Is(err, context.Canceled):
		return 499, "客户端已断开\r\n"
	case errors.Is(err, pool.ErrDegraded):
		return http.StatusBadGateway,
			"代理池不可用：连续提取失败，暂时没有可用 IP，请检查提取源\r\n"
	case errors.Is(err, pool.ErrFixedPoolEmpty):
		// Not retryable and not "out of stock": 仅固定 mode never refills, so the next
		// step is on the operator's side. "请稍后重试" here was false advice that a
		// client would follow forever.
		return http.StatusServiceUnavailable,
			"固定代理池为空：当前是「仅固定」模式，不会自动补货。请导入固定代理或改用其它选池模式\r\n"
	case errors.Is(err, pool.ErrExhausted):
		return http.StatusBadGateway,
			"代理池当前没有可用 IP（可能已全部失效或正在补货），请稍后重试\r\n"
	case errors.Is(err, pool.ErrStrictWait):
		return http.StatusBadGateway,
			"等待新一批代理超时（strict 模式），请稍后重试\r\n"
	case errors.Is(err, dialer.ErrBudget):
		return http.StatusBadGateway, "上游代理全部不可用（预算内未建立连接）\r\n"
	}
	return http.StatusBadGateway, "上游代理不可用\r\n"
}

// writeProxyErrorHijacked answers on an already-hijacked connection.
func writeProxyErrorHijacked(c net.Conn, err error) {
	code, body := proxyErrorStatusAndBody(err)
	head := fmt.Sprintf("HTTP/1.1 %d %s\r\nContent-Type: text/plain; charset=utf-8\r\n"+
		"X-IPProxy-Error: %s\r\nContent-Length: %d\r\nConnection: close\r\n\r\n",
		code, http.StatusText(code), truncateHeader(err.Error()), len(body))
	_, _ = io.WriteString(c, head+body)
}

// writeProxyError maps internal failures to a stable client-facing answer.
func writeProxyError(w http.ResponseWriter, err error) {
	code, body := proxyErrorStatusAndBody(err)
	msg := strings.TrimSuffix(body, "\r\n")
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("X-IPProxy-Error", truncateHeader(err.Error()))
	w.WriteHeader(code)
	_, _ = io.WriteString(w, msg+"\r\n")
}

func truncateHeader(s string) string {
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	if len(s) > 300 {
		return s[:300]
	}
	return s
}

// hijackedReader rebuilds a bufio.Reader over a hijacked connection, carrying
// over any bytes already buffered by net/http.
func hijackedReader(c net.Conn, old *bufio.Reader) (*bufio.Reader, error) {
	var carry []byte
	if n := old.Buffered(); n > 0 {
		head, _ := old.Peek(n)
		carry = append(carry, head...)
	}
	br := bufio.NewReaderSize(c, 32*1024)
	if len(carry) > 0 {
		br = bufio.NewReader(io.MultiReader(bytes.NewReader(carry), c))
	}
	return br, nil
}
