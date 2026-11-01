package entry

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"
)

// connLimiter caps how many client connections an entry holds at once.
//
// Only the transparent entry had a cap. The HTTP and SOCKS5 entries accepted whatever
// arrived and started a goroutine (and, for HTTP, a file descriptor) per connection, so
// a port scan -- or a client that leaks connections -- could exhaust the process's
// descriptors. The console shares those: the panel would fail to load at exactly the
// moment the operator needs it to find out what happened.
//
// Rejection rather than queueing is deliberate. Wrapping the listener so Accept blocks
// when the limit is reached (what netutil.LimitListener does) leaves new connections
// sitting in the kernel backlog, where the client sees a connection that opened and then
// never responds. That is indistinguishable from a hung proxy, and it hides the cause.
// Here the connection is accepted, refused, and closed at once -- an explicit 503 for
// HTTP and a reset for SOCKS5 -- and the refusal is counted so the panel can show it.
type connLimiter struct {
	mu sync.Mutex
	// sem holds one token per live connection. A nil semaphore means unlimited.
	sem chan struct{}
	max int
	// overflow counts live connections beyond the current cap, left over from a shrink.
	// See SetLimit.
	overflow int
	// rejected counts connections refused since start. Cumulative, not a rate: the
	// question it answers is "has this entry been under pressure at all", and a windowed
	// rate would need its own history for no better answer.
	rejected atomic.Int64
}

// newConnLimiter builds a limiter. max <= 0 means unlimited, and returns a limiter
// whose acquire always succeeds -- the call sites then need no branch.
func newConnLimiter(max int) *connLimiter {
	l := &connLimiter{max: max}
	if max > 0 {
		l.sem = make(chan struct{}, max)
	}
	return l
}

// Rejected reports how many connections were refused.
func (l *connLimiter) Rejected() int64 {
	if l == nil {
		return 0
	}
	return l.rejected.Load()
}

// Limit reports the configured cap, 0 meaning unlimited.
func (l *connLimiter) Limit() int {
	if l == nil {
		return 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.max
}

// SetLimit retunes the cap without dropping live connections.
//
// The cap has to be hot: it is a settings-page field, and the alternative -- "changing it
// needs a restart", the same message listeners already carry -- would be wrong for the one
// setting an operator reaches for while an entry is being flooded. Shrinking below the
// current count does not evict anything; the excess drains as connections close, and
// tryAcquire refuses new ones until the count is back under the new cap.
func (l *connLimiter) SetLimit(max int) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if max == l.max {
		return
	}
	l.max = max
	if max <= 0 {
		l.sem = nil
		return
	}
	// Build a NEW channel and pre-fill the already-live slots.
	//
	// Resizing in place is impossible for a buffered channel (the capacity is fixed, and
	// reusing a smaller one would panic on the leftover tokens), so the live count has to be
	// transcribed. When the new cap is SMALLER than the live count the channel fills up and
	// the surplus cannot be represented -- so it is tracked separately in overflow and
	// counted against every later acquire. Dropping it was the first version of this
	// function, and it silently raised the effective cap: 3 live connections retuned to a cap
	// of 2 admitted a 3rd, because the channel could only remember 2 of the 3.
	live := 0
	if l.sem != nil {
		live = len(l.sem)
	}
	next := make(chan struct{}, max)
	for i := 0; i < live && i < max; i++ {
		next <- struct{}{}
	}
	l.overflow = live - len(next)
	l.sem = next
}

// tryAcquire takes a slot without blocking. Returns false when the entry is full.
func (l *connLimiter) tryAcquire() bool {
	if l == nil {
		return true
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.sem == nil {
		return true
	}
	// Connections that predate a shrink still count against the new cap.
	if l.overflow > 0 {
		l.rejected.Add(1)
		return false
	}
	select {
	case l.sem <- struct{}{}:
		return true
	default:
		l.rejected.Add(1)
		return false
	}
}

func (l *connLimiter) release() {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.sem == nil {
		return
	}
	if l.overflow > 0 {
		// The connection that is closing was one of the surplus ones: it never held a
		// token, so consuming one would hand out capacity that does not exist.
		l.overflow--
		return
	}
	select {
	case <-l.sem:
	default:
		// Releasing without a token would mean the accounting is wrong; draining a
		// nonexistent slot must not block or panic a connection teardown.
	}
}

// limitListener applies a connLimiter to a net.Listener.
//
// A listener wrapper rather than a check inside ServeHTTP because CONNECT tunnels are
// hijacked: once net/http hands the socket over it stops tracking the connection, so a
// handler-level counter would miss exactly the long-lived tunnels that hold descriptors
// the longest. Counting at Accept counts everything.
type limitListener struct {
	net.Listener
	lim *connLimiter
	// reject, when non-nil, is written to a refused connection before it is closed.
	// HTTP can say "503"; SOCKS5 has no frame it may send before version negotiation,
	// so it passes nil and the client sees a reset.
	reject []byte
	log    func(net.Addr)
}

func (l *limitListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if l.lim.tryAcquire() {
			return &limitedConn{Conn: c, lim: l.lim}, nil
		}
		// Refuse this one and keep accepting: returning the error would end the serving
		// loop, so a burst would take the whole entry down instead of shedding load.
		//
		// The write has a deadline because an unresponsive peer would otherwise pin this
		// goroutine -- a refusal path that blocks is worse than the overload it refuses.
		//
		// The drain is what makes the refusal readable. Closing a socket that still holds
		// unread inbound data makes the kernel send RST instead of FIN, and an RST
		// discards whatever is still in the client's receive buffer -- measured here as
		// "wsarecv: An existing connection was forcibly closed by the remote host" on a
		// client that had just been sent a perfectly good 503. Reading the request that
		// provoked the refusal costs one bounded read and makes the answer survive.
		if len(l.reject) > 0 {
			_ = c.SetWriteDeadline(time.Now().Add(2 * time.Second))
			_, _ = c.Write(l.reject)
			_ = c.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
			_, _ = io.CopyN(io.Discard, c, 8<<10)
		}
		_ = c.Close()
		if l.log != nil {
			l.log(c.RemoteAddr())
		}
	}
}

// limitedConn releases its slot when closed. Wrapping the connection is what makes the
// accounting correct for hijacked tunnels: net/http closes the connection it was given,
// which is this wrapper.
type limitedConn struct {
	net.Conn
	lim  *connLimiter
	once atomic.Bool
}

func (c *limitedConn) Close() error {
	// Idempotent: a hijacked tunnel is closed by the handler AND by net/http's cleanup,
	// and releasing twice would hand a phantom slot back to the pool.
	if c.once.CompareAndSwap(false, true) {
		c.lim.release()
	}
	return c.Conn.Close()
}

// httpReject is the refusal written to an over-limit HTTP connection.
//
// A real response rather than a bare close: a client that gets a reset retries (it looks
// like a network glitch), while 503 with Retry-After is a statement it can honour.
var httpReject = []byte(fmt.Sprintf(
	"HTTP/1.1 %d %s\r\nContent-Type: text/plain; charset=utf-8\r\n"+
		"Content-Length: %d\r\nConnection: close\r\nRetry-After: 1\r\n\r\n%s",
	http.StatusServiceUnavailable, http.StatusText(http.StatusServiceUnavailable),
	len(httpRejectBody), httpRejectBody))

const httpRejectBody = "超过并发连接上限（server.http.max_conns），请稍后重试\n"
