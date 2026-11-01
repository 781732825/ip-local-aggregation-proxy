// Package probe checks whether an upstream proxy is reachable before spending a
// billed request on it.
//
// Read this before changing anything here.
//
// A probe can only ever prove that a proxy is *unreachable*. It can NEVER prove
// that a proxy is *usable*, because usability depends on whether the proxy is
// willing to forward, which no pre-check exercises:
//
//	probe says reachable → the proxy may still answer CONNECT with 503
//	probe says unreachable → the proxy really is dead
//
// That asymmetry is measured, not theoretical. Across this project's test runs,
// roughly a third of freshly extracted IPs accepted a TCP connection and then
// refused to forward with "503". A SYN or TCP probe calls those healthy.
//
// Consequently the rules enforced by callers are:
//
//   - a passing probe must not increment OK or raise health;
//   - a failing probe may only lower priority, never permanently retire an IP,
//     because a transient network hiccup would otherwise burn a good batch;
//   - health keeps coming from real forwarding results via pool.Report.
//
// On cost: neither tcp nor syn can be guaranteed free. Whether a provider bills
// them depends on what it counts (request, connection, or bytes). The panel
// states this and tells the operator to confirm in the provider's dashboard
// rather than pretending it is free.
package probe

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"
)

// Mode is how aggressively to pre-check.
type Mode string

const (
	// ModeNone disables pre-checks entirely: only real traffic decides health.
	ModeNone Mode = "none"
	// ModeTCP connects and closes without sending a byte (one RTT).
	ModeTCP Mode = "tcp"
	// ModeSYN sends a hand-built SYN and never completes the handshake.
	ModeSYN Mode = "syn"
)

// ParseMode validates a configured mode string.
func ParseMode(s string) (Mode, error) {
	switch Mode(s) {
	case ModeNone, ModeTCP, ModeSYN:
		return Mode(s), nil
	}
	return ModeNone, fmt.Errorf("未知探测模式 %q（可选 none/tcp/syn）", s)
}

// Result is the outcome for one address.
type Result struct {
	Addr    string
	OK      bool
	Elapsed time.Duration
	Err     error
	// None marks a result produced with probing disabled. OK is also true in that
	// case, because "no evidence of failure" is the honest value -- but a caller that
	// renders OK as green would then show every proxy as healthy while nothing was
	// actually tested. Consumers must check None first.
	None bool
	// Note explains a substitution the caller did not ask for, currently only the syn ->
	// tcp downgrade. Empty in the ordinary case, so a UI can show it as an aside rather
	// than as part of every row.
	Note string
}

// Prober runs pre-checks with bounded concurrency.
//
// mode and timeout are guarded because the settings page can change them while
// CheckAll is running goroutines that read them; an unguarded field here is a
// real data race, not a theoretical one.
type Prober struct {
	mu      sync.RWMutex
	mode    Mode
	timeout time.Duration
	sem     chan struct{}
}

// New builds a prober. concurrency <= 0 means 8.
func New(mode Mode, timeout time.Duration, concurrency int) *Prober {
	if timeout <= 0 {
		timeout = 800 * time.Millisecond
	}
	if concurrency <= 0 {
		concurrency = 8
	}
	return &Prober{mode: mode, timeout: timeout, sem: make(chan struct{}, concurrency)}
}

// Mode reports the configured mode.
func (p *Prober) Mode() Mode {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.mode
}

// SetMode swaps the mode at runtime (settings page).
func (p *Prober) SetMode(m Mode) {
	p.mu.Lock()
	p.mode = m
	p.mu.Unlock()
}

// Configure swaps the timeout at runtime. Concurrency is fixed at construction
// because the semaphore's capacity cannot change without dropping in-flight
// probes; the panel reports that as needing a restart.
func (p *Prober) Configure(m Mode, timeout time.Duration) {
	if timeout <= 0 {
		timeout = 800 * time.Millisecond
	}
	p.mu.Lock()
	p.mode = m
	p.timeout = timeout
	p.mu.Unlock()
}

// Concurrency reports the fixed worker limit.
func (p *Prober) Concurrency() int { return cap(p.sem) }

// Timeout reports the configured per-check timeout.
func (p *Prober) Timeout() time.Duration { return p.timeoutCfg() }

// timeoutCfg reads the per-check timeout under the lock.
func (p *Prober) timeoutCfg() time.Duration {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.timeout
}

// Check runs the configured probe against one address.
//
// In ModeNone it returns OK=true without touching the network, which callers
// must treat as "no information" rather than "healthy".
func (p *Prober) Check(ctx context.Context, addr string) Result {
	start := time.Now()
	// One read per check: the mode must not change mid-switch, and a change
	// arriving during a check simply applies to the next one.
	p.mu.RLock()
	mode := p.mode
	p.mu.RUnlock()
	switch mode {
	case ModeNone:
		return Result{Addr: addr, OK: true, None: true, Elapsed: time.Since(start)}
	case ModeTCP:
		return p.checkTCP(ctx, addr, start)
	case ModeSYN:
		return p.checkSYN(ctx, addr, start)
	}
	return Result{Addr: addr, OK: true, Elapsed: time.Since(start)}
}

// CheckAll probes every address, preserving input order. It never returns an
// error: a failed probe is data, not a problem.
//
// Addresses are probed in parallel up to the configured concurrency. Anything
// still running when ctx ends is abandoned with OK=false, which callers treat as
// "no information" once they notice ctx.Err().
func (p *Prober) CheckAll(ctx context.Context, addrs []string) []Result {
	out := make([]Result, len(addrs))
	// Read the mode once and route every address through that single decision.
	//
	// The previous version had its own none-mode shortcut that built Result values by
	// hand, so any field added to Result had to be added in two places, and the two
	// could silently disagree (they did: the shortcut omitted None). Calling Check for
	// every address keeps one source of truth. Skipping the semaphore in none mode is
	// still right -- there is no network work to bound.
	none := p.Mode() == ModeNone
	if none || len(addrs) == 0 {
		for i, a := range addrs {
			out[i] = p.Check(ctx, a)
		}
		return out
	}
	var wg sync.WaitGroup
	for i, a := range addrs {
		wg.Add(1)
		go func(i int, addr string) {
			defer wg.Done()
			select {
			case p.sem <- struct{}{}:
				defer func() { <-p.sem }()
			case <-ctx.Done():
				out[i] = Result{Addr: addr, Err: ctx.Err()}
				return
			}
			out[i] = p.Check(ctx, addr)
		}(i, a)
	}
	wg.Wait()
	return out
}

// checkTCP opens a connection and closes it immediately.
//
// This is the cheapest useful pre-check: one round trip, no bytes sent. It
// distinguishes "port closed/filtered" from "TCP listener present" and nothing
// more.
func (p *Prober) checkTCP(ctx context.Context, addr string, start time.Time) Result {
	timeout := p.timeoutCfg()
	d := net.Dialer{Timeout: timeout}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	conn, err := d.DialContext(cctx, "tcp", addr)
	elapsed := time.Since(start)
	if err != nil {
		return Result{Addr: addr, OK: false, Elapsed: elapsed, Err: err}
	}
	// Closed without writing: no HTTP request, no CONNECT, nothing billable if
	// the provider counts requests.
	_ = conn.Close()
	return Result{Addr: addr, OK: true, Elapsed: elapsed}
}

// ErrSYNUnsupported is returned when raw sockets are unavailable.
var ErrSYNUnsupported = errors.New("半开 SYN 探测需要管理员权限与原始套接字，当前不可用")

// checkSYN builds a SYN by hand and waits for the answer without completing the
// handshake.
//
// It is implemented on top of the OS raw socket so the packet really is a bare
// SYN. A failure here is reported as "no information" rather than "dead": if the
// platform refuses raw sockets, retiring IPs on that basis would be wrong.
func (p *Prober) checkSYN(ctx context.Context, addr string, start time.Time) Result {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return Result{Addr: addr, OK: false, Elapsed: time.Since(start), Err: err}
	}
	var port int
	if _, err := fmt.Sscanf(portStr, "%d", &port); err != nil {
		return Result{Addr: addr, Err: err}
	}
	ip := net.ParseIP(host)
	if ip == nil || ip.To4() == nil {
		return Result{Addr: addr, Err: fmt.Errorf("SYN 探测仅支持 IPv4: %s", host)}
	}

	conn, err := dialSYNImpl(ctx, ip.To4(), uint16(port), p.timeoutCfg())
	if err != nil {
		// Raw sockets unavailable (not elevated, or a policy blocks them). Fall back to
		// TCP and say so, rather than reporting a failure the operator would read as "the
		// proxy is down".
		//
		// The alternative -- returning ErrSYNUnsupported as a failed result -- made the
		// mode look broken for every non-elevated run, which is the normal way to run this
		// program. A downgrade with a marker is honest and still useful.
		if errors.Is(err, ErrSYNUnsupported) {
			res := p.checkTCP(ctx, addr, start)
			res.Note = "syn 不可用（需要管理员权限），已按 tcp 探测"
			return res
		}
		return Result{Addr: addr, OK: false, Elapsed: time.Since(start), Err: err}
	}
	elapsed := time.Since(start)
	defer conn.Close()
	return Result{Addr: addr, OK: true, Elapsed: elapsed}
}
