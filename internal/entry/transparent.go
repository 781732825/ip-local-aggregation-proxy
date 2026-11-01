package entry

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync"
	"time"

	"ipproxy/internal/config"
	"ipproxy/internal/dialer"
	"ipproxy/internal/pool"
)

// TransparentServer accepts connections that a hijack driver redirected here.
//
// There is no proxy handshake on this socket: the client believes it is talking
// straight to the origin, so the first bytes are a TLS ClientHello or a plain
// HTTP request. That means:
//
//   - nothing may be written to the client before bytes flow back from upstream;
//   - whatever we peek to find the hostname must be replayed byte-for-byte.
//
// The second point is not a detail. An earlier version of this project lost the
// first client byte in a similar spot and every request through SOCKS5 failed
// with a 400. The replay is covered by a unit test.
type TransparentServer struct {
	d        *dialer.Dialer
	p        *pool.Pool
	log      *slog.Logger
	timeouts TunnelTimeouts
	lifetime time.Duration

	// Guarded so the console can flip sniffing and the HTTPS upstream preference
	// while connections are in flight. Both were previously captured once in the
	// constructor, which made the settings-page switches no-ops.
	mu           sync.RWMutex
	sniff        bool
	preferSocks5 bool
	// onStats reports finished connections to the time-series store. See
	// HTTPServer.SetStatsHook.
	onStats EntryStats
}

// SetStatsHook installs the per-connection reporter.
func (s *TransparentServer) SetStatsHook(fn EntryStats) {
	s.mu.Lock()
	s.onStats = fn
	s.mu.Unlock()
}

// reportStats invokes the hook if one is installed.
//
// The entry key carries the process name, not the client address: every hijacked
// connection comes from 127.0.0.1, so an address-keyed table would collapse every
// program into one row. "tun:<exe>" is the same key format pool.rotation=per_process
// uses, so the panel's process table and the pool's lease bindings name the same thing
// the same way.
func (s *TransparentServer) reportStats(entry, dst string, st TunnelStats) {
	s.mu.RLock()
	fn := s.onStats
	s.mu.RUnlock()
	if fn != nil {
		fn(entry, dst, st)
	}
}

// Configure applies the settings that do not need a new listener.
//
// transparent.sni_sniff used to be read once at construction and never again, so
// toggling it in the panel changed nothing while the response still claimed
// everything had been applied.
// Configure also carries the tunnel timeouts and the connection lifetime.
//
// It previously set only sniff and the HTTPS preference, while HTTPServer and
// Socks5Server updated their timeouts in the same helper. pool.tunnel_idle,
// tunnel_first_byte, tunnel_stall and max_connection_lifetime are documented as
// hot-reloadable and genuinely were on two of the three entries -- so a user who
// retuned them to stop a half-dead upstream from holding a client open saw no
// change on the transparent path, and nothing told them why.
func (s *TransparentServer) Configure(cfg config.Transparent, pc config.Pool) {
	s.mu.Lock()
	s.sniff = cfg.SniSniff
	s.preferSocks5 = pc.PreferSocks5ForHTTPS
	s.timeouts = TunnelTimeouts{
		Idle:      pc.TunnelIdle.Duration,
		FirstByte: pc.TunnelFirstByte.Duration,
		Stall:     pc.TunnelStall.Duration,
	}
	s.lifetime = pc.MaxConnectionLifetime.Duration
	s.mu.Unlock()
}

func (s *TransparentServer) sniffEnabled() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.sniff
}

func (s *TransparentServer) preferSocks5ForHTTPS() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.preferSocks5
}

// tunnelCfg returns the timeouts and lifetime under one lock so a connection
// cannot observe a half-applied update.
func (s *TransparentServer) tunnelCfg() (TunnelTimeouts, time.Duration) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.timeouts, s.lifetime
}

// TimeoutsForTest reports the live tunnel settings. The values are guarded, and
// the only other way to observe them is to open a socket and wait out a stall,
// which no unit test should do.
func TimeoutsForTest(s *TransparentServer) (idle, firstByte, stall, lifetime time.Duration) {
	t, lt := s.tunnelCfg()
	return t.Idle, t.FirstByte, t.Stall, lt
}

// NewTransparentServer builds the transparent entry.
func NewTransparentServer(d *dialer.Dialer, p *pool.Pool, log *slog.Logger, sniff bool, t TunnelTimeouts, lifetime time.Duration) *TransparentServer {
	return &TransparentServer{d: d, p: p, log: log, sniff: sniff, timeouts: t, lifetime: lifetime}
}

// NewTransparentServerFromConfig builds the entry with every setting taken from
// the config, so the constructor and Configure cannot disagree.
func NewTransparentServerFromConfig(d *dialer.Dialer, p *pool.Pool, log *slog.Logger, cfg config.Config, t TunnelTimeouts) *TransparentServer {
	return &TransparentServer{
		d: d, p: p, log: log,
		timeouts:     t,
		lifetime:     cfg.Pool.MaxConnectionLifetime.Duration,
		sniff:        cfg.Transparent.SniSniff,
		preferSocks5: cfg.Pool.PreferSocks5ForHTTPS,
	}
}

// ServeConn handles one redirected connection for the given original target.
//
// target is always "ip:port" today: netfilter never has a hostname. The
// host:port form is still accepted because the parameter is a plain address and
// a future driver (or a test) may supply a name. When sniffing is enabled and the
// target only had an IP, the TLS SNI or HTTP Host overrides the host part so the
// upstream connects by name.
func (s *TransparentServer) ServeConn(ctx context.Context, conn net.Conn, target, clientKey string) {
	defer conn.Close()

	start := time.Now()
	host, _, err := net.SplitHostPort(target)
	if err != nil {
		s.log.Warn("透明连接目标非法", "target", target, "err", err.Error())
		return
	}

	var reader io.Reader = conn
	var carry *bufio.Reader

	if s.sniffEnabled() {
		carry = bufio.NewReaderSize(conn, 4096)
		reader = carry
		peeked := s.peekHost(conn, carry)
		if peeked != "" && net.ParseIP(host) != nil {
			// Only override a literal IP: a driver that already supplied a name
			// is more authoritative than anything we can sniff.
			_, port, _ := net.SplitHostPort(target)
			s.log.Debug("透明连接嗅探到域名", "ip", host, "host", peeked, "port", port)
			target = net.JoinHostPort(peeked, port)
		}
	}

	isTLS := strings.HasSuffix(target, ":443")

	// The client's budget is measured from `start`, but dialer.Connect only starts
	// its own total_timeout clock when it is called. Everything already spent above
	// -- the SNI/Host peek, up to sniffBudget -- was therefore added on top of the
	// 8s promise. Measured: an all-dead pool answered at 8827ms because 800ms of
	// sniffing preceded the 8000ms dial budget.
	//
	// Deriving the dial deadline from `start` is what makes the promise hold for
	// the whole request rather than just the dialing part.
	dctx, dcancel := ctx, context.CancelFunc(func() {})
	if budget := s.d.Budget(); budget > 0 {
		dctx, dcancel = context.WithDeadline(ctx, start.Add(budget))
	}
	defer dcancel()

	up, err := s.d.Connect(dctx, clientKey, target, dialer.ConnectOpts{
		IsTLS:                isTLS,
		Mode:                 dialer.ModeTunnel,
		PreferSocks5ForHTTPS: s.preferSocks5ForHTTPS(),
	})
	if err != nil {
		// Cannot write an HTTP error: the client speaks TLS or arbitrary TCP and
		// would misparse it. Closing is the only honest signal.
		s.log.Warn("透明转发失败", "target", target, "client", clientKey,
			"elapsed_ms", time.Since(start).Milliseconds(), "err", err.Error())
		return
	}
	defer s.p.Release(up.Lease)
	defer up.Close()
	// Transparent traffic has no protocol field to carry a marker, so the log is the
	// only place this can surface. It matters here more than anywhere else: the client
	// never asked to go through a proxy and cannot know it is now on the real IP.
	if up.Direct {
		s.log.Warn("透明转发已直连（会暴露真实 IP）", "target", target, "client", clientKey)
	}

	t, lifetime := s.tunnelCfg()
	if lifetime > 0 {
		t.Idle = lifetime
	}
	if t.FirstByte > 0 && t.FirstByteDeadline.IsZero() {
		t.FirstByteDeadline = start.Add(t.FirstByte)
	}
	if budget := s.d.Budget(); budget > 0 {
		// The promise is "the client waits at most total_timeout", measured from
		// the moment the connection was accepted. Any slack added here directly
		// breaks that promise: a 1s buffer turned an 8s budget into 9s of waiting
		// when every upstream was dead.
		t.HardDeadline = start.Add(budget)
	}

	st := pipeTunnel(conn, reader, up, t)
	s.reportStats(clientKey, target, st)
	s.log.Debug("透明隧道关闭", "target", target, "client", clientKey,
		"reason", st.Reason, "up", st.Up, "down", st.Down)
}

// peekHostFrom is a thin wrapper over peekHost so tests can exercise the exact
// same code path without constructing a full TransparentServer.
func (s *TransparentServer) peekHostFrom(conn net.Conn, br *bufio.Reader) string {
	return s.peekHost(conn, br)
}

// sniffBudget bounds how long we wait for the first bytes. A client that opens a
// connection and stays silent must not stall the request.
const sniffBudget = 800 * time.Millisecond

// peekHost inspects the first bytes to recover the requested hostname.
//
// It returns "" when the connection is not TLS-with-SNI or HTTP-with-Host. The
// bytes it consumes stay in the bufio.Reader, so the caller keeps reading from
// the same reader and nothing is lost.
func (s *TransparentServer) peekHost(conn net.Conn, br *bufio.Reader) string {
	// Peek would otherwise block until the requested count is buffered, which
	// never happens for a short request. A deadline turns that into "no
	// information" instead of a hang.
	_ = conn.SetReadDeadline(time.Now().Add(sniffBudget))
	defer conn.SetReadDeadline(time.Time{})

	if _, err := br.Peek(1); err != nil {
		return ""
	}
	// Take whatever the first read produced. Asking for more than arrived is
	// expected to fail and is not an error condition.
	want := br.Buffered()
	if want < 2048 {
		want = 2048
	}
	head, err := br.Peek(want)
	if err != nil {
		if head, err = br.Peek(br.Buffered()); err != nil || len(head) == 0 {
			return ""
		}
	}
	if len(head) == 0 {
		return ""
	}

	if head[0] == 0x16 { // TLS handshake record
		return tlsServerName(head)
	}
	return httpHostHeader(head)
}

// tlsServerName extracts the SNI from a ClientHello.
func tlsServerName(b []byte) string {
	if len(b) < 5 || b[0] != 0x16 {
		return ""
	}
	// TLS record: type(1) version(2) length(2)
	if int(b[3])<<8|int(b[4]) > len(b)-5 && len(b) < 5 {
		return ""
	}
	p := 5
	if p+4 > len(b) || b[p] != 0x01 { // handshake type: client_hello
		return ""
	}
	p += 4 // type + 3-byte length
	p += 2 // client_version
	p += 32
	if p >= len(b) {
		return ""
	}
	sidLen := int(b[p])
	p += 1 + sidLen
	if p+2 > len(b) {
		return ""
	}
	csLen := int(binary.BigEndian.Uint16(b[p:]))
	p += 2 + csLen
	if p >= len(b) {
		return ""
	}
	compLen := int(b[p])
	p += 1 + compLen
	if p+2 > len(b) {
		return ""
	}
	extLen := int(binary.BigEndian.Uint16(b[p:]))
	p += 2
	end := p + extLen
	if end > len(b) {
		end = len(b)
	}
	for p+4 <= end {
		typ := binary.BigEndian.Uint16(b[p:])
		l := int(binary.BigEndian.Uint16(b[p+2:]))
		p += 4
		if p+l > end {
			return ""
		}
		if typ == 0x0000 { // server_name
			d := b[p : p+l]
			if len(d) < 5 {
				return ""
			}
			nameLen := int(binary.BigEndian.Uint16(d[3:]))
			if 5+nameLen > len(d) {
				return ""
			}
			return string(d[5 : 5+nameLen])
		}
		p += l
	}
	return ""
}

// httpHostHeader extracts the Host header from a plain HTTP request head.
func httpHostHeader(b []byte) string {
	idx := bytes.Index(b, []byte("\r\n"))
	if idx < 0 {
		idx = len(b)
	}
	line := string(b[:idx])
	upper := strings.ToUpper(line)
	ok := false
	for _, m := range []string{"GET ", "POST ", "HEAD ", "PUT ", "DELETE ", "OPTIONS ", "PATCH ", "CONNECT ", "TRACE "} {
		if strings.HasPrefix(upper, m) {
			ok = true
			break
		}
	}
	if !ok {
		return ""
	}
	// idx points at the end of the request line, so the first iteration would
	// read the empty line right after it. Skip the CRLF and start at the first
	// real header.
	rest := b[idx+2:]
	for {
		if len(rest) < 2 {
			return ""
		}
		nl := bytes.Index(rest, []byte("\r\n"))
		if nl < 0 {
			return ""
		}
		h := string(rest[:nl])
		rest = rest[nl+2:]
		if h == "" {
			return ""
		}
		if len(h) > 5 && strings.EqualFold(h[:5], "Host:") {
			host := strings.TrimSpace(h[5:])
			if i := strings.LastIndex(host, ":"); i > 0 && !strings.Contains(host[i:], "]") {
				host = host[:i]
			}
			return host
		}
	}
}

// SniffEnabledForTest exposes the live sniff flag for cross-package tests.
//
// A getter rather than an exported field because the value is guarded; tests in
// cmd/ipproxy need to prove the settings path actually reaches this struct, and
// there is no other way to observe it without opening a socket.
func SniffEnabledForTest(s *TransparentServer) bool { return s.sniffEnabled() }

// PreferSocks5TransparentForTest exposes the live HTTPS routing preference.
func PreferSocks5TransparentForTest(s *TransparentServer) bool { return s.preferSocks5ForHTTPS() }
