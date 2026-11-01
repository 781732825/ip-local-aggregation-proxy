package entry

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strconv"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"ipproxy/internal/config"
	"ipproxy/internal/dialer"
	"ipproxy/internal/pool"
)

// Socks5Server is the SOCKS5 entry (CONNECT only).
type Socks5Server struct {
	cfg config.Server
	d   *dialer.Dialer
	p   *pool.Pool
	log *slog.Logger

	// See HTTPServer: guarded so the console can retune access control and
	// tunnel timeouts without a restart. cfg.Listen is deliberately excluded.
	mu           sync.RWMutex
	cidrs        *CIDRs
	auth         *Auth
	lifetime     time.Duration
	tunnels      TunnelTimeouts
	preferSocks5 bool
	// onStats reports finished connections to the time-series store. See
	// HTTPServer.SetStatsHook.
	onStats EntryStats
	// limiter is the connection cap, installed by Serve. Nil means unlimited.
	limiter *connLimiter
}

// SetConnLimit retunes the connection cap on a running entry. See HTTPServer.
func (s *Socks5Server) SetConnLimit(max int) {
	if s.limiter == nil {
		return
	}
	s.limiter.SetLimit(max)
}

// ConnLimit reports the configured connection cap and how many were refused.
func (s *Socks5Server) ConnLimit() (limit int, rejected int64) {
	if s.limiter == nil {
		return 0, 0
	}
	return s.limiter.Limit(), s.limiter.Rejected()
}

// SetStatsHook installs the per-connection reporter.
func (s *Socks5Server) SetStatsHook(fn EntryStats) {
	s.mu.Lock()
	s.onStats = fn
	s.mu.Unlock()
}

// reportStats invokes the hook if one is installed.
func (s *Socks5Server) reportStats(dst string, st TunnelStats) {
	s.mu.RLock()
	fn := s.onStats
	s.mu.RUnlock()
	if fn != nil {
		fn("socks5", dst, st)
	}
}

// preferSocks5ForHTTPS reads pool.prefer_socks5_for_https under the lock.
func (s *Socks5Server) preferSocks5ForHTTPS() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.preferSocks5
}

// Configure applies settings that do not require rebinding the listener.
func (s *Socks5Server) Configure(server config.Server, pc config.Pool) {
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
// observe a half-applied update.
func (s *Socks5Server) access() (*CIDRs, *Auth) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.cidrs, s.auth
}

// TunnelIdle reports the configured idle timeout. See HTTPServer.TunnelIdle.
func (s *Socks5Server) TunnelIdle() time.Duration { t, _ := s.tunnelCfg(); return t.Idle }

// SOCKS5AccessForTest exposes the live access-control pair. See
// HTTPServer's AccessForTest for why these getters exist.
func SOCKS5AccessForTest(s *Socks5Server) (CIDRs, Auth) {
	c, a := s.access()
	if c == nil || a == nil {
		return CIDRs{}, Auth{}
	}
	return *c, *a
}

// SOCKS5PreferSocks5ForTest exposes the live HTTPS routing preference.
func SOCKS5PreferSocks5ForTest(s *Socks5Server) bool { return s.preferSocks5ForHTTPS() }

// SOCKS5LifetimeForTest exposes the live max_connection_lifetime.
func SOCKS5LifetimeForTest(s *Socks5Server) time.Duration { _, lt := s.tunnelCfg(); return lt }

// SOCKS5TunnelTimeoutsForTest exposes all three tunnel timeouts.
// See HTTPServer's TunnelTimeoutsForTest for why Idle alone was insufficient.
func SOCKS5TunnelTimeoutsForTest(s *Socks5Server) TunnelTimeouts {
	t, _ := s.tunnelCfg()
	return t
}

// tunnelCfg returns the tunnel settings and connection lifetime in one read.
func (s *Socks5Server) tunnelCfg() (TunnelTimeouts, time.Duration) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.tunnels, s.lifetime
}

func NewSocks5Server(cfg config.Server, d *dialer.Dialer, p *pool.Pool, pc config.Pool, log *slog.Logger) *Socks5Server {
	return &Socks5Server{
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

func (s *Socks5Server) Serve(ctx context.Context) error {
	ln, err := net.Listen("tcp", s.cfg.Socks5.Listen)
	if err != nil {
		return fmt.Errorf("监听 %s 失败: %w", s.cfg.Socks5.Listen, err)
	}
	// Same cap as the HTTP entry, and the same position: before the goroutine, so a
	// refused connection costs nothing.
	//
	// No rejection frame: SOCKS5 has no message a server may send before the version
	// negotiation, so the refused client sees the connection close. A SOCKS5 client
	// treats that as "this proxy is not usable" and moves on, which is the outcome we
	// want; there is nothing to explain to it.
	s.limiter = newConnLimiter(s.cfg.Socks5.MaxConns)
	ln = &limitListener{
		Listener: ln,
		lim:      s.limiter,
		log: func(addr net.Addr) {
			s.log.Warn("SOCKS5 入口并发已满，已拒绝连接",
				"limit", s.cfg.Socks5.MaxConns,
				"client", clientKey(addr.String()),
				"rejected_total", s.limiter.Rejected())
		},
	}
	s.log.Info("SOCKS5 代理已启动", "listen", s.cfg.Socks5.Listen,
		"max_conns", s.cfg.Socks5.MaxConns)
	var wg sync.WaitGroup
	go func() {
		<-ctx.Done()
		ln.Close()
	}()
	for {
		c, err := ln.Accept()
		if err != nil {
			select {
			case <-ctx.Done():
				wg.Wait()
				return nil
			default:
			}
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			wg.Wait()
			return err
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			// A panic in one client's handshake must not take the proxy down with it.
			// net/http recovers per request for the HTTP entry; this Accept loop has no
			// such safety net, so an out-of-range index on a malformed frame (or any
			// future bug) used to crash the whole program -- which for a background
			// gateway means every client loses service, not just the malformed one.
			s.serveOne(ctx, c)
		}()
	}
}

// serveOne isolates one client's handshake from the process.
//
// Extracted from the Accept loop so the recovery is testable on its own: the panic it
// guards against only comes from a bug, so a test cannot reach it through the wire
// protocol without inventing a bad frame that happens to crash. A panicking net.Conn
// reproduces the real condition.
func (s *Socks5Server) serveOne(ctx context.Context, c net.Conn) {
	defer func() {
		if r := recover(); r != nil {
			s.log.Error("SOCKS5 处理 panic，已隔离该连接",
				"client", clientKey(c.RemoteAddr().String()), "panic", fmt.Sprint(r))
			_ = c.Close()
		}
	}()
	s.handle(ctx, c)
}

func (s *Socks5Server) handle(ctx context.Context, c net.Conn) {
	defer c.Close()
	ck := clientKey(c.RemoteAddr().String())

	// Read the access-control pair once so an update mid-handshake cannot make
	// the greeting advertise no-auth while the sub-negotiation demands it.
	cidrs, auth := s.access()
	if !cidrs.AllowedAddr(c.RemoteAddr().String()) {
		s.log.Warn("拒绝非白名单来源", "client", ck)
		return
	}

	_ = c.SetDeadline(time.Now().Add(20 * time.Second))

	// Greeting.
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(c, hdr); err != nil || hdr[0] != 0x05 {
		return
	}
	methods := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(c, methods); err != nil {
		return
	}
	want := byte(0x00)
	if auth.Enabled {
		want = 0x02
	}
	offered := false
	for _, m := range methods {
		if m == want {
			offered = true
			break
		}
	}
	if !offered {
		c.Write([]byte{0x05, 0xFF})
		return
	}
	if _, err := c.Write([]byte{0x05, want}); err != nil {
		return
	}

	// RFC1929 username/password sub-negotiation.
	if auth.Enabled {
		v := make([]byte, 2)
		if _, err := io.ReadFull(c, v); err != nil || v[0] != 0x01 {
			return
		}
		user := make([]byte, int(v[1]))
		if _, err := io.ReadFull(c, user); err != nil {
			return
		}
		pl := make([]byte, 1)
		if _, err := io.ReadFull(c, pl); err != nil {
			return
		}
		pass := make([]byte, int(pl[0]))
		if _, err := io.ReadFull(c, pass); err != nil {
			return
		}
		if !auth.Check(string(user), string(pass)) {
			c.Write([]byte{0x01, 0x01})
			s.log.Warn("SOCKS5 认证失败", "client", ck)
			return
		}
		if _, err := c.Write([]byte{0x01, 0x00}); err != nil {
			return
		}
	}

	// Request.
	req := make([]byte, 4)
	if _, err := io.ReadFull(c, req); err != nil {
		return
	}
	if req[0] != 0x05 {
		return
	}
	if req[1] != 0x01 { // CONNECT only
		socksReply(c, 0x07)
		s.log.Warn("SOCKS5 不支持的 CMD", "cmd", req[1], "client", ck)
		return
	}
	host, err := readSocksAddr(c, req[3])
	if err != nil {
		socksReply(c, 0x08)
		return
	}
	pbuf := make([]byte, 2)
	if _, err := io.ReadFull(c, pbuf); err != nil {
		return
	}
	port := int(binary.BigEndian.Uint16(pbuf))
	target := net.JoinHostPort(host, strconv.Itoa(port))
	// A SOCKS5 client always expects a transparent tunnel, so the request line
	// it sends is origin-form; we must therefore always CONNECT upstream.
	isTLS := port == 443
	const mode = dialer.ModeTunnel

	_ = c.SetDeadline(time.Time{})

	dctx, dcancel := context.WithCancel(ctx)
	defer dcancel()

	// alive reports whether the client socket is still open, without consuming data.
	alive := watchClient(c)

	dialStart := time.Now()
	// pool.prefer_socks5_for_https applies here too: a SOCKS5 client asking for
	// port 443 gets the same upstream preference as a CONNECT client.
	up, derr := s.d.Connect(dctx, ck, target, dialer.ConnectOpts{
		IsTLS:                isTLS,
		Mode:                 mode,
		Alive:                alive,
		PreferSocks5ForHTTPS: s.preferSocks5ForHTTPS(),
	})
	if derr != nil {
		socksReply(c, replyFor(derr))
		s.log.Warn("SOCKS5 转发失败", "target", target, "client", ck,
			"elapsed_ms", time.Since(dialStart).Milliseconds(), "err", derr.Error())
		return
	}
	defer s.p.Release(up.Lease)
	defer up.Close()

	// Success reply with a zeroed BND.ADDR.
	if _, err := c.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}
	// SOCKS5 has no header field either, so the only channel is the log. Said loudly:
	// with fallback: direct this connection is not going through a proxy.
	if up.Direct {
		s.log.Warn("SOCKS5 已直连（会暴露真实 IP）", "target", target, "client", ck)
	}

	timeouts, lifetime := s.tunnelCfg()
	if lifetime > 0 {
		timeouts.Idle = lifetime
	}
	if fb := timeouts.FirstByte; fb > 0 {
		timeouts.FirstByteDeadline = dialStart.Add(fb)
	}
	// Exactly the budget: a grace period here would make the SOCKS5 entry
	// overrun the same client-visible limit the HTTP entry honours.
	if budget := s.d.Budget(); budget > 0 {
		timeouts.HardDeadline = dialStart.Add(budget)
	}
	if budget := s.d.Budget(); budget > 0 && timeouts.Stall > 0 {
		left := time.Until(dialStart.Add(budget))
		if left < 3*time.Second {
			left = 3 * time.Second
		}
		if left < timeouts.Stall {
			timeouts.Stall = left
		}
	}
	st := pipeTunnel(c, c, up, timeouts)
	s.reportStats(target, st)
	if st.Reason == "upstream_first_byte_timeout" {
		s.log.Warn("隧道上游无响应，主动断开", "target", target, "client", ck,
			"up", st.Up, "down", st.Down)
	} else {
		s.log.Debug("隧道关闭", "target", target, "client", ck, "reason", st.Reason,
			"up", st.Up, "down", st.Down)
	}
}

// watchClient returns a function reporting whether the client connection is still
// open. It never blocks and never consumes payload.
//
// The previous version called WSARecv(MSG_PEEK) inline and its comment claimed this
// was non-blocking because Go puts sockets in non-blocking mode. That is not true on
// Windows: Go drives sockets with overlapped I/O and an IOCP, and the socket's own
// mode for direct Winsock calls stays blocking. A bare WSARecv therefore waits until
// data arrives -- and during a dial the client is by definition quiet, so the
// "liveness check" blocked for as long as the dial took.
//
// The defect had been invisible because ConnectOpts.Alive was never read. Wiring it
// up hung TestSocks5NoAuthConnect forever: the SOCKS5 client had sent its CONNECT and
// was waiting for the reply that this deadlock prevented.
//
// WSAPoll answers the same question without blocking: with a zero timeout it returns
// immediately, and a closed peer reports POLLHUP while an idle open socket reports
// nothing at all. Measured on this machine: revents=0x0 for an open idle socket,
// 0x2 (POLLHUP) once the peer closed.
//
// Every uncertain case answers "alive". This is a cost guard, not a correctness
// mechanism: refusing to hedge because a probe was inconclusive would trade money for
// failed requests, which is the wrong way round.
func watchClient(c net.Conn) func() bool {
	sc, ok := c.(syscall.Conn)
	if !ok {
		return func() bool { return true }
	}
	raw, err := sc.SyscallConn()
	if err != nil {
		return func() bool { return true }
	}
	return func() bool {
		alive := true
		// Control is what makes the fd usable from here; it acquires the netFD's
		// read lock, so it is never held across a blocking call.
		_ = raw.Control(func(fd uintptr) {
			var pfd wsapollfd
			pfd.fd = windows.Handle(fd)
			// POLLRDNORM: "there is data, or the peer is gone". Asking only for
			// readability would not distinguish the two, so the revents are inspected
			// instead of the return value.
			pfd.events = pollRDNorm
			r, _, _ := procWSAPoll.Call(uintptr(unsafe.Pointer(&pfd)), 1, 0)
			if int32(r) < 0 {
				return // the call itself failed: assume alive
			}
			if pfd.revents&(pollHUP|pollErr|pollNVal) != 0 {
				alive = false
			}
		})
		return alive
	}
}

// wsapollfd mirrors WSAPOLLFD from winsock2.h.
type wsapollfd struct {
	fd      windows.Handle
	events  int16
	revents int16
}

// WSAPoll event bits (winsock2.h). Only the three this file needs.
const (
	pollRDNorm = 0x0100
	pollErr    = 0x0001
	pollHUP    = 0x0002
	pollNVal   = 0x0004
)

var procWSAPoll = windows.NewLazySystemDLL("ws2_32.dll").NewProc("WSAPoll")

func readSocksAddr(r io.Reader, atyp byte) (string, error) {
	switch atyp {
	case 0x01:
		b := make([]byte, 4)
		if _, err := io.ReadFull(r, b); err != nil {
			return "", err
		}
		return net.IP(b).String(), nil
	case 0x04:
		b := make([]byte, 16)
		if _, err := io.ReadFull(r, b); err != nil {
			return "", err
		}
		return net.IP(b).String(), nil
	case 0x03:
		l := make([]byte, 1)
		if _, err := io.ReadFull(r, l); err != nil {
			return "", err
		}
		b := make([]byte, int(l[0]))
		if _, err := io.ReadFull(r, b); err != nil {
			return "", err
		}
		return string(b), nil
	}
	return "", errors.New("未知地址类型")
}

// socksReply writes a SOCKS5 reply and then shuts the connection down gracefully.
//
// Writing the reply and just returning is not enough. The request that triggered
// the rejection is already in the receive buffer: a client sends the whole
// 10-byte CONNECT request in one write, and the CMD check only reads the first 4
// bytes before deciding the command is unsupported. On Windows, close() with
// unread inbound data sends RST instead of FIN, and the RST can discard a reply
// that has not been delivered yet -- so the client sees "connection forcibly
// closed by the remote host" instead of the REP byte the protocol promises.
//
// Measured before the fix: 3 of 300 sequential runs of TestSocks5RejectsBind
// failed with exactly that error. It stayed hidden because the loss is a race
// against localhost delivery, which is why it only showed up under load.
func socksReply(c net.Conn, rep byte) {
	_, _ = c.Write([]byte{0x05, rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	lingerClose(c)
}

// lingerClose half-closes the write side, drains unread inbound bytes, then
// closes. Draining is what prevents the RST.
//
// The deadline bounds the drain: a peer that keeps sending must not hold this
// goroutine (and its buffered reply) open.
func lingerClose(c net.Conn) {
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}
	_ = c.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	_, _ = io.Copy(io.Discard, c)
	_ = c.Close()
}

// replyFor maps an internal failure to a SOCKS5 reply code.
//
// SOCKS5 has no field for a message: the reply is one byte. So the "the pool has no
// usable IP" explanation cannot reach the client here at all -- it goes to the log
// and to the panel banner instead, and that is the only place an operator will see
// it. Pretending otherwise (inventing a private code) would break clients.
//
// The two codes carry genuinely different instructions and must not be collapsed:
//
//	0x02 (connection not allowed by ruleset)
//	     A deliberate stop. Retrying is pointless and costs nothing.
//	0x04 (host unreachable)
//	     Nothing could be reached. Retrying may work once the pool refills.
//
// 0x01 (general failure) is the fallback for anything unrecognised.
func replyFor(err error) byte {
	switch {
	case errors.Is(err, pool.ErrCostCap):
		// 0x02 "connection not allowed by ruleset" is the accurate code: a lease cap IS
		// a rule refusing the connection. Considered 0x04 (used below for "try again
		// later") and rejected -- 0x04 means "host unreachable", which would tell the
		// client the target's network is broken when the target is perfectly reachable
		// and this proxy merely declined to spend money on it. The reply code describes
		// the CAUSE, not how long it lasts.
		return 0x02
	case errors.Is(err, pool.ErrFixedPoolEmpty):
		// Nothing will restock a 仅固定 pool on its own; a client retrying gets the
		// same answer forever. 0x02 is the accurate code here: policy, not weather.
		return 0x02
	case errors.Is(err, dialer.ErrBudget),
		errors.Is(err, pool.ErrDegraded),
		errors.Is(err, pool.ErrExhausted),
		// Strict mode waited out strict_wait_timeout for the next batch. A
		// retryable "not right now", which is exactly 0x04; before the mapping it
		// fell through to 0x01 (general failure), the least informative code
		// available, for the single most common strict-mode outcome.
		errors.Is(err, pool.ErrStrictWait):
		return 0x04 // host unreachable
	}
	return 0x01
}
