package dialer

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"ipproxy/internal/config"
	"ipproxy/internal/pool"
)

// Phase marks how far an attempt got. Once a tunnel is established we must
// never retry on another IP, because the client may already have sent data.
type Phase int

const (
	// PhaseUpstream: we never reached / never handshook with the upstream proxy.
	PhaseUpstream Phase = iota
	// PhaseTunnel: the upstream proxy refused or dropped the CONNECT / SOCKS handshake.
	PhaseTunnel
	// PhaseEstablished: a tunnel exists and the client has been told so.
	PhaseEstablished
)

func (p Phase) String() string {
	switch p {
	case PhaseUpstream:
		return "upstream"
	case PhaseTunnel:
		return "tunnel"
	case PhaseEstablished:
		return "established"
	}
	return "unknown"
}

// ErrBudget is returned when the total time budget for a connection ran out.
// ErrBudget carries no duration on purpose. It used to read "8 秒预算内...", and
// dial.total_timeout is configurable -- set it to 2000ms and the client is told "8 秒"
// (verified live: X-IPProxy-Error read "8 秒预算内没有可用的上游代理" with a 2s budget).
// A number that can be wrong is worse than no number: the operator cannot tell whether
// the message or their setting is broken. The configured budget is in the logs and the
// panel; the error only needs to say which of the two failures happened.
var ErrBudget = errors.New("总预算内没有可用的上游代理")

// Conn is a dialed upstream link plus the lease that produced it.
type Conn struct {
	net.Conn
	Lease   *pool.Lease
	Elapsed time.Duration
	Attempt int
	// AbsoluteURI is true when the upstream is a plain HTTP proxy and the
	// request must be written in absolute-URI form (no CONNECT for cleartext).
	AbsoluteURI bool
	// Direct is true when no proxy was used at all: fallback: direct took over
	// because the pool had nothing usable.
	//
	// The dialer has always logged this, but the log is invisible to the client and
	// to anything automated. A machine whose pool is empty silently starts using its
	// real IP; the caller needs a machine-readable signal so it can surface it
	// (response header) instead of leaving the operator to notice by accident.
	Direct bool
}

// Mode selects how a cleartext request reaches the origin.
type Mode int

const (
	// ModeTunnel uses CONNECT (HTTP upstream) or SOCKS5 for any port.
	ModeTunnel Mode = iota
	// ModeForward uses absolute-URI forwarding when the upstream is an HTTP
	// proxy (correct for plain HTTP; no CONNECT at all).
	ModeForward
)

// ConnectOpts carries per-connection options.
type ConnectOpts struct {
	// IsTLS marks a TLS destination (port 443 / wrapped in CONNECT).
	IsTLS bool
	// PreferSocks5ForHTTPS mirrors pool.prefer_socks5_for_https. When true and
	// IsTLS, a SOCKS5 upstream in the pool is tried before an HTTP one.
	//
	// This used to be hardcoded: the flag existed in config and was documented as
	// a working knob, but no code read it, so setting it false changed nothing and
	// no restart would have helped. The entry points now pass the configured value
	// through and the dialer obeys it.
	PreferSocks5ForHTTPS bool
	// Mode is tunnel (CONNECT/SOCKS5) or absolute-URI forwarding.
	Mode Mode
	// Alive, when non-nil, is polled before launching another hedged attempt so
	// an abandoned client never keeps spending billed upstream IPs.
	Alive func() bool
}

// Dialer turns a target host:port into an outbound connection through a pooled upstream.
//
// The config is guarded by a mutex because the settings page can rewrite the
// dial budget while connections are in flight. Without it, saving a new budget
// would either race or -- worse -- appear to succeed while the old values kept
// being used, which is exactly the silent failure this type used to have.
type Dialer struct {
	mu   sync.RWMutex
	cfg  config.Dial
	pool *pool.Pool
	log  *slog.Logger
}

func New(cfg config.Dial, p *pool.Pool, log *slog.Logger) *Dialer {
	return &Dialer{cfg: cfg, pool: p, log: log}
}

// Configure swaps the dial budget at runtime. In-flight attempts keep the budget
// they started with; new connections use the new values immediately.
func (d *Dialer) Configure(cfg config.Dial) {
	d.mu.Lock()
	d.cfg = cfg
	d.mu.Unlock()
}

// cfgSnapshot returns a copy so callers do not read fields the setter may be
// rewriting underneath them.
func (d *Dialer) cfgSnapshot() config.Dial {
	d.mu.RLock()
	c := d.cfg
	d.mu.RUnlock()
	return c
}

// Budget is the client-visible wait ceiling configured via dial.total_timeout.
func (d *Dialer) Budget() time.Duration { return d.cfgSnapshot().TotalTimeout.Duration }

// Attempts returns how many upstreams may be tried concurrently/sequentially.
func (d *Dialer) Attempts() int {
	n := d.cfgSnapshot().MaxAttempts
	if n < 1 {
		return 1
	}
	return n
}

// Strategy reports how many upstreams may be in flight at once.
//
// An unknown value falls back to hedge: Validate rejects anything else, so this only
// guards against a config written by hand or by a future version, and the safe
// default is the behaviour the pool was tuned for.
func (d *Dialer) Strategy() string {
	if d.cfgSnapshot().Strategy == config.StrategySequential {
		return config.StrategySequential
	}
	return config.StrategyHedge
}

// parallelism is how many attempts may overlap, which is what attemptCeiling needs
// to know: a hedged schedule must fit every launch inside the budget, while a
// sequential one may spend the whole budget on its single in-flight attempt.
func (d *Dialer) parallelism() int {
	if d.Strategy() == config.StrategySequential {
		return 1
	}
	return d.Attempts()
}

// attemptFn performs the work of one attempt against one leased upstream.
// attemptFn performs the work of one attempt against one leased upstream.
//
// hedge is the interval race() is actually using. It is passed in rather than
// recomputed so the per-attempt deadline and the launch schedule cannot disagree:
// hedgeDelay() reads the live median dial time, and two reads inside one request can
// return different values.
type attemptFn func(ctx context.Context, lease *pool.Lease, hedge time.Duration) (Phase, error)

// hedgeDelay sizes the parallelism window from observed behaviour.
//
// Measured on a real short-lived provider, the same proxy answers in 100ms or
// in 3.5s depending on the moment, with a median near 3s. A fixed short delay
// therefore spent ~5 billed IPs per request; a fixed long delay made the first
// request of every process feel dead. Scaling with the observed median keeps
// cost near 1 IP per request once the pool warms up, while never exceeding the
// configured hedge_delay when the provider is quick.
func (d *Dialer) hedgeDelay() time.Duration {
	c := d.cfgSnapshot()
	base := c.HedgeDelay.Duration
	typical := d.pool.TypicalDialTime()
	if typical <= 0 {
		return base
	}
	// Hedge at ~1.5x the median: slow-but-healthy IPs get a fair chance, and a
	// positive escalation below still fires immediately on hard failures.
	want := typical * 3 / 2
	floor := base
	// The budget must be split evenly across the attempts, otherwise the last
	// hedge would start after the client had already timed out.
	slots := time.Duration(d.Attempts())
	if slots < 1 {
		slots = 1
	}
	ceiling := c.TotalTimeout.Duration / slots
	if ceiling <= floor {
		ceiling = floor
	}
	if want < floor {
		want = floor
	}
	if want > ceiling {
		want = ceiling
	}
	return want
}

// attemptCeiling bounds a single upstream handshake.
//
// The client-visible promise is total_timeout. With N hedging slots started
// hedge_delay apart, the last one begins at (N-1)*hedge_delay, so it may only
// take total_timeout - (N-1)*hedge_delay; otherwise a request that never won
// would outlive the budget. attempt_timeout is still respected when it is the
// tighter of the two.
// attemptCeiling bounds a single upstream handshake.
//
// hedgeIn is the hedge interval the caller has ALREADY decided to use, not a value
// recomputed here.
//
// It used to call d.hedgeDelay() itself -- twice, in fact -- and hedgeDelay derives its
// answer from pool.TypicalDialTime(), the live median of recent dials. Two reads of a
// moving input inside one decision is a latent inconsistency: a sample landing between
// them makes the ceiling disagree with the hedge interval race() actually uses. The
// numbers are far apart today so nothing breaks, but the coupling is unnecessary and
// the fix is free. Measured on a warm pool (median 500ms, 8s budget, 4 attempts) the
// hedge interval goes 100ms -> 750ms purely from samples arriving.
func (d *Dialer) attemptCeiling(hedgeIn time.Duration) time.Duration {
	c := d.cfgSnapshot()
	n := d.parallelism()
	ceiling := c.AttemptTimeout.Duration

	// slack is how long a hedge that starts last may still take. With one attempt
	// there is no offset, so the whole budget is available.
	if n > 1 {
		if slack := c.TotalTimeout.Duration - time.Duration(n-1)*hedgeIn; slack < ceiling {
			ceiling = slack
		}
	}
	// Never hand out a slice bigger than the whole budget, and never so small
	// that every attempt is doomed from the start.
	if ceiling > c.TotalTimeout.Duration {
		ceiling = c.TotalTimeout.Duration
	}
	// The floor keeps an attempt from being dead on arrival when the computed ceiling
	// is tiny -- but it may only raise the ceiling up to the time actually left.
	//
	// It used to be applied last and unconditionally. With total_timeout=400ms,
	// max_attempts=4 and hedge_delay=50ms the slack is 250ms, the floor raised the
	// ceiling to 300ms, and a hedge starting at t=150ms could run to t=450ms -- past a
	// budget the client was promised. Clamping to total_timeout instead of slack does
	// not fix it: the ceiling has to fit in what remains, not in the whole.
	if min := 300 * time.Millisecond; ceiling < min {
		ceiling = min
	}
	if n > 1 {
		if slack := c.TotalTimeout.Duration - time.Duration(n-1)*hedgeIn; ceiling > slack {
			ceiling = slack
		}
	}
	return ceiling
}

// race obtains an upstream and runs attemptFn against it, honouring dial.strategy.
//
// Two shapes, one budget:
//
//	hedge      -- the historical behaviour. Measured against real short-lived
//	              proxies, a single CONNECT handshake takes anywhere from 100ms to
//	              more than 10s, and dead IPs simply never answer, so sequential
//	              retrying either gives up on slow-but-working IPs or blows the
//	              client's budget. One attempt starts immediately and another
//	              begins every hedge_delay; first success wins.
//	sequential -- strictly one in flight. The next attempt starts only when the
//	              previous one has failed, still inside total_timeout.
//
// Why sequential exists at all: hedge sends the client's request to several
// origins at once. For most traffic that is invisible, but an endpoint that
// issues a one-time nonce, counts concurrent connections against a rate limit, or
// treats only the first request as valid sees a burst of identical requests and
// answers all but one with an error -- and the gateway then reports whichever
// answer won the race, so the client sees intermittent failures it cannot explain.
//
// The shared code below is the whole point: an earlier draft had two functions and
// the sequential copy had already drifted on how a cancelled attempt is reported to
// the pool. Both shapes now run the same attempt closure and the same accounting.
func (d *Dialer) race(ctx context.Context, clientKey, prefer string, alive func() bool, fn attemptFn) (*pool.Lease, error) {
	actx, cancel := context.WithTimeout(ctx, d.cfgSnapshot().TotalTimeout.Duration)
	defer cancel()

	var (
		mu       sync.Mutex
		exclude  = map[string]bool{}
		launched int
		done     int
		lastErr  error
	)

	type raceResult struct {
		lease *pool.Lease
		err   error
		phase Phase
		idx   int
		// poolErr means no upstream could be obtained at all, so launching
		// more attempts cannot help; it is a pool-level condition.
		poolErr bool
	}
	results := make(chan raceResult, d.Attempts())
	var wg sync.WaitGroup

	// Decided once, before any attempt starts, and used for BOTH the launch schedule
	// and each attempt's own deadline. hedgeDelay reads the live median dial time, so
	// recomputing it inside the attempt could return a different interval than the one
	// the schedule is running on.
	hedgeDelay := d.hedgeDelay()

	launch := func() bool {
		// An abandoned client must not keep spending billed upstream IPs.
		//
		// Alive was declared on ConnectOpts and never read, so a browser tab closed
		// mid-request still caused the full hedge: up to max_attempts billed upstream
		// connections for a request nobody is waiting for. Checked here rather than in
		// the goroutine because this is the only place an attempt is created.
		if alive != nil && !alive() {
			return false
		}
		mu.Lock()
		if launched >= d.Attempts() {
			mu.Unlock()
			return false
		}
		idx := launched
		launched++
		snapshot := make(map[string]bool, len(exclude))
		for k := range exclude {
			snapshot[k] = true
		}
		mu.Unlock()

		wg.Add(1)
		go func() {
			defer wg.Done()
			lease, err := d.pool.Acquire(actx, pool.AcquireOpts{
				ClientKey:    clientKey,
				Exclude:      snapshot,
				PreferScheme: prefer,
				Distinct:     idx > 0,
			})
			if err != nil {
				results <- raceResult{err: err, phase: PhaseUpstream, idx: idx, poolErr: true}
				return
			}
			if actx.Err() != nil {
				d.pool.Abandon(lease)
				results <- raceResult{err: actx.Err(), phase: PhaseUpstream, idx: idx}
				return
			}

			started := time.Now()
			phase, err := fn(actx, lease, hedgeDelay)
			spent := time.Since(started)
			if err != nil {
				if actx.Err() != nil {
					// Two very different reasons end up here, and conflating them is
					// what made a dead batch cost 8s on every subsequent request:
					//
					//   DeadlineExceeded -- the client's budget ran out while this
					//     upstream had not finished its handshake. For our purposes
					//     that is indistinguishable from dead, and leaving the entry
					//     "fresh with zero fails" meant the next request leased the
					//     same IPs and spent another full budget.
					//
					//   Canceled -- another hedged attempt won, or the caller went
					//     away. That is not evidence against this upstream, so it must
					//     not be counted (a winning race would otherwise park every
					//     losing-but-perfectly-good proxy).
					if errors.Is(actx.Err(), context.DeadlineExceeded) {
						d.pool.ReportKind(lease, spent, errAttemptTimeout, failKindOf(phase))
					} else {
						d.pool.Abandon(lease)
					}
				} else {
					mu.Lock()
					exclude[pool.Key(lease)] = true
					mu.Unlock()
					d.pool.ReportKind(lease, spent, err, failKindOf(phase))
					d.log.Warn("上游尝试失败", "addr", lease.Proxy.Addr, "scheme", lease.Proxy.Scheme,
						"phase", phase.String(), "attempt", idx+1,
						"spent_ms", spent.Milliseconds(), "err", err.Error())
				}
			} else {
				d.pool.Report(lease, spent, nil)
			}
			results <- raceResult{lease: lease, err: err, phase: phase, idx: idx}
		}()
		return true
	}

	launch()

	// The hedge timer only exists in hedge mode.
	//
	// A nil channel blocks forever, so sequential mode needs no separate loop: the
	// select below simply never takes that branch. Running a deadline-driven launch in
	// sequential mode would be the opposite of what the operator asked for -- it would
	// overlap two upstreams the moment the first was merely slow rather than failed.
	var hedgeC <-chan time.Time
	var hedge *time.Timer
	if d.Strategy() == config.StrategyHedge {
		hedge = time.NewTimer(hedgeDelay)
		hedgeC = hedge.C
		defer hedge.Stop()
	}

	for {
		select {
		case r := <-results:
			done++
			if r.err == nil {
				cancel()
				wg.Wait()
				return r.lease, nil
			}
			// A tunnel that already answered must not be retried, our own
			// cancellation is not a failure, and an empty pool cannot be fixed
			// by launching more attempts.
			if r.phase >= PhaseEstablished || errors.Is(r.err, context.Canceled) || r.poolErr {
				cancel()
				wg.Wait()
				return nil, r.err
			}
			lastErr = r.err
			if done >= d.Attempts() {
				cancel()
				wg.Wait()
				return nil, lastErr
			}
			// Next upstream. In hedge mode this is the escalation that skips the
			// remaining delay after a hard failure; in sequential mode it is the
			// only way a second attempt ever starts.
			//
			// Counted either way: the counter means "another billed IP was touched",
			// which is true of a sequential failover too. Leaving it at zero in
			// sequential mode would make the panel report a pool that never retries.
			d.pool.CountRetry()
			if !launch() && done >= d.Attempts() {
				cancel()
				wg.Wait()
				return nil, lastErr
			}

		case <-hedgeC:
			mu.Lock()
			before := launched
			mu.Unlock()
			if before < d.Attempts() {
				d.pool.CountRetry()
				d.log.Debug("上游静默超过 hedge_delay，并行试探下一个 IP",
					"hedge_delay", hedgeDelay.String())
				launch()
				if before+1 < d.Attempts() && hedge != nil {
					hedge.Reset(hedgeDelay)
				}
			}

		case <-actx.Done():
			// Each in-flight attempt records its own outcome against the pool (see the
			// DeadlineExceeded branch above); waiting for them here is what guarantees
			// the next request sees the updated state instead of racing it.
			cancel()
			wg.Wait()
			if errors.Is(ctx.Err(), context.Canceled) {
				return nil, context.Canceled
			}
			if lastErr == nil {
				lastErr = ErrBudget
			}
			return nil, lastErr
		}
	}
}

// Connect establishes an outbound tunnel to target ("host:port").
func (d *Dialer) Connect(ctx context.Context, clientKey, target string, opts ConnectOpts) (*Conn, error) {
	start := time.Now()
	prefer := ""
	if opts.IsTLS && opts.PreferSocks5ForHTTPS {
		prefer = "socks5"
	}

	var (
		conn     net.Conn
		absolute bool
	)
	lease, err := d.race(ctx, clientKey, prefer, opts.Alive, func(actx context.Context, l *pool.Lease, hedge time.Duration) (Phase, error) {
		c, phase, abs, aerr := d.attempt(actx, l, target, opts.Mode, hedge)
		if aerr != nil {
			return phase, aerr
		}
		conn, absolute = c, abs
		return phase, nil
	})
	if err != nil {
		if errors.Is(err, context.Canceled) {
			return nil, err
		}
		return d.fail(ctx, target, err)
	}
	return &Conn{Conn: conn, Lease: lease, Elapsed: time.Since(start), AbsoluteURI: absolute}, nil
}

// fail applies the configured fallback and reports why the dial gave up.
//
// Billing-cap exhaustion is returned unwrapped and skips the fallback, for two
// separate reasons:
//
//  1. It is not a budget problem. "Could not connect within 8s" invites a retry;
//     "the hourly cap is spent" does not, and only the second is true. Wrapping it
//     in ErrBudget also used to break the cause chain -- see below.
//  2. fallback: direct exists so a dead proxy pool does not take the machine
//     offline. Reaching the cap is a deliberate stop, and silently falling back to
//     a direct connection would expose the real IP for exactly the traffic the cap
//     was meant to bound. The default (fallback: fail) hides this, but a config of
//     fallback: direct used to turn a cost guard into an IP leak.
//
// The wrap uses %w, not %v. With %v the cause chain ends here, so every
// errors.Is(err, pool.ErrCostCap) downstream was unreachable: the panel documented
// 503/rep=0x02, the code had those branches, and clients always saw 502/0x04.
//
// Pool-level conditions (ErrDegraded, ErrExhausted) are returned unwrapped for the
// same reason the cost cap is: they are not budget failures, and the wrapping used to
// erase the distinction. A client told "no upstream within the 8s budget" concludes
// "timed out, retry"; a client told "the pool has no usable IP" concludes something
// else, and the entry layer renders those as different 502 bodies. Wrapping them into
// ErrBudget made those bodies unreachable.
//
// They still honour fallback: direct -- unlike the cost cap. An empty pool is the
// outage the fallback exists for; only the cap is a deliberate stop where leaking the
// real IP would defeat the guard.
// fallbackContext bounds a direct-fallback dial by whichever comes first: the caller's
// remaining budget or tcp_timeout.
//
// The fallback used context.Background() with its own tcp_timeout, so it ignored
// total_timeout entirely. With acquire_timeout=5s and tcp_timeout=3s a pool outage
// could keep the client waiting 8s+ -- past the promise the whole dialer is built
// around. The client is waiting for this one connection, so it must fit in the same
// budget as any other attempt.
//
// Returns a nil ctx when there is no budget left at all; the caller then skips the dial
// rather than opening a connection nobody is waiting for.
func fallbackContext(ctx context.Context, tcpTimeout time.Duration) (context.Context, context.CancelFunc, bool) {
	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Err() != nil {
		return nil, nil, false
	}
	deadline := time.Now().Add(tcpTimeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	dctx, cancel := context.WithDeadline(ctx, deadline)
	return dctx, cancel, true
}

func (d *Dialer) fail(outer context.Context, target string, lastErr error) (*Conn, error) {
	if errors.Is(outer.Err(), context.Canceled) {
		return nil, context.Canceled
	}
	if errors.Is(lastErr, pool.ErrCostCap) {
		return nil, lastErr
	}
	cfg := d.cfgSnapshot()
	if cfg.Fallback == "direct" {
		if dctx, cancel, ok := fallbackContext(outer, cfg.TCPTimeout.Duration); ok {
			defer cancel()
			if conn, err := (&net.Dialer{}).DialContext(dctx, "tcp", target); err == nil {
				d.log.Warn("代理池不可用，已直连（会暴露真实 IP）", "target", target)
				return &Conn{Conn: conn, Direct: true}, nil
			}
		}
	}
	if lastErr == nil || errors.Is(lastErr, ErrBudget) {
		return nil, ErrBudget
	}
	if errors.Is(lastErr, pool.ErrDegraded) || errors.Is(lastErr, pool.ErrExhausted) {
		// Pool-level, not a timeout. Leave the sentinel intact so the entry layer
		// can say "the pool has no usable IP" instead of "nothing answered within
		// the budget".
		return nil, lastErr
	}
	return nil, fmt.Errorf("%w: %w", ErrBudget, lastErr)
}

// attempt performs one upstream dial (+ tunnel establishment when needed).
// It reports whether the caller must write an absolute-URI request line.
func (d *Dialer) attempt(ctx context.Context, l *pool.Lease, target string, mode Mode, hedge time.Duration) (net.Conn, Phase, bool, error) {
	nd := &net.Dialer{Timeout: d.cfgSnapshot().TCPTimeout.Duration}
	tcpCtx, tcpCancel := context.WithTimeout(ctx, d.cfgSnapshot().TCPTimeout.Duration)
	raw, err := nd.DialContext(tcpCtx, "tcp", l.Proxy.Addr)
	tcpCancel()
	if err != nil {
		return nil, PhaseUpstream, false, fmt.Errorf("连接上游 %s 失败: %w", l.Proxy.Addr, err)
	}

	// A blocked read on a dead proxy cannot be interrupted by context, only by
	// closing the socket. Without this watchdog a cancelled attempt would keep
	// the whole connection (and the client) waiting for the full deadline.
	stopWatch := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = raw.Close()
		case <-stopWatch:
		}
	}()
	defer close(stopWatch)

	// Plain HTTP through an HTTP proxy: no CONNECT, just absolute-URI forwarding.
	if mode == ModeForward && l.Proxy.Scheme != "socks5" {
		_ = raw.SetDeadline(time.Time{})
		return raw, PhaseUpstream, true, nil
	}

	// Cap the handshake. The ceiling is attempt_timeout, but a silent attempt is
	// also abandoned once the race has clearly moved on: waiting 7s on an IP that
	// lost to a hedged sibling only delays the client.
	hsDeadline := time.Now().Add(d.attemptCeiling(hedge))
	if dl, ok := ctx.Deadline(); ok && dl.Before(hsDeadline) {
		hsDeadline = dl
	}
	_ = raw.SetDeadline(hsDeadline)

	creds := Credentials{User: l.Proxy.User, Pass: l.Proxy.Pass}
	var c net.Conn
	if l.Proxy.Scheme == "socks5" {
		c, err = socks5Handshake(raw, target, creds)
	} else {
		c, err = httpConnect(raw, target, creds)
	}
	if err != nil {
		raw.Close()
		return nil, PhaseTunnel, false, err
	}
	_ = raw.SetDeadline(time.Time{})
	return c, PhaseEstablished, l.Proxy.Scheme != "socks5" && mode == ModeForward, nil
}

// failKindOf decides whether a failed attempt counts against the upstream proxy.
//
// The Phase already carries the answer, and it was being discarded: every failure
// path called pool.Report, which counts unconditionally. So a proxy that accepted the
// TCP connection and relayed a request the ORIGIN then timed out on was retired
// exactly like one that refused the connection.
//
//	PhaseUpstream -- the socket to the proxy never opened, or the forward never got
//	                 a response header. The proxy (or the route to it) is at fault.
//	PhaseTunnel   -- the proxy accepted the connection and then refused or dropped
//	                 the CONNECT / SOCKS handshake. Also the proxy's fault: it is
//	                 saying it will not relay for us.
//	Established   -- a tunnel existed, so anything that broke afterwards is about the
//	                 origin or the path beyond the proxy. Recorded as transient.
//
// Deliberately NOT extended to cleartext forwarding: there, silence after the request
// was written stays FailProxy. A forward proxy that accepts the TCP connection and then
// never answers is the fake-through signature -- roughly a third of a dead batch on
// this provider behaves exactly that way -- and treating it as transient would
// reintroduce the defect where a dead batch cost a full budget on every subsequent
// request. The ambiguity is real, but the asymmetry is not: "maybe the origin is slow"
// does not justify spending 8 seconds on the same dead IP on every request.
func failKindOf(p Phase) pool.FailKind {
	if p >= PhaseEstablished {
		return pool.FailTransient
	}
	return pool.FailProxy
}

// Credentials are the upstream proxy's own account, if it has one.
//
// Extraction sources never set these (the provider authenticates by source IP), so
// the no-auth path is what has always run. A fixed pool is different: a paid static
// proxy normally requires a login, and without this the proxy would authenticate as
// nobody and fail with 407 / method=2 forever.
type Credentials struct{ User, Pass string }

// HasAuth reports whether any credential is set.
func (c Credentials) HasAuth() bool { return c.User != "" || c.Pass != "" }

// httpConnect performs CONNECT on an HTTP proxy connection.
func httpConnect(raw net.Conn, target string, creds Credentials) (net.Conn, error) {
	req := "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\nProxy-Connection: Keep-Alive\r\n"
	if creds.HasAuth() {
		req += "Proxy-Authorization: " + ProxyBasicAuth(creds.User, creds.Pass) + "\r\n"
	}
	req += "\r\n"
	if _, err := io.WriteString(raw, req); err != nil {
		return nil, fmt.Errorf("发送 CONNECT 失败: %w", err)
	}
	br := bufio.NewReaderSize(raw, 4096)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		return nil, fmt.Errorf("读取 CONNECT 响应失败: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		io.CopyN(io.Discard, resp.Body, 512)
		resp.Body.Close()
		if resp.StatusCode == http.StatusProxyAuthRequired {
			// Named explicitly: "407" alone sends the operator looking at the
			// destination, when the problem is this proxy's own login.
			return nil, fmt.Errorf("上游 CONNECT 返回 407：该代理需要用户名密码认证（或账号错误）")
		}
		return nil, fmt.Errorf("上游 CONNECT 返回 %d", resp.StatusCode)
	}
	resp.Body.Close()
	if br.Buffered() > 0 {
		return &bufferedConn{Conn: raw, r: br}, nil
	}
	return raw, nil
}

// socks5Handshake performs a SOCKS5 CONNECT to target, with username/password
// authentication when the upstream has credentials.
func socks5Handshake(raw net.Conn, target string, creds Credentials) (net.Conn, error) {
	// Method negotiation. Offering only what we can actually perform is what makes
	// a 0xFF answer meaningful: "the proxy accepts neither of the two we know".
	if creds.HasAuth() {
		// 0x00 first so a proxy that accepts both still takes the cheaper path,
		// 0x02 second because a proxy that requires auth will insist on it.
		if _, err := raw.Write([]byte{0x05, 0x02, 0x00, 0x02}); err != nil {
			return nil, fmt.Errorf("SOCKS5 发送握手失败: %w", err)
		}
	} else {
		if _, err := raw.Write([]byte{0x05, 0x01, 0x00}); err != nil {
			return nil, fmt.Errorf("SOCKS5 发送握手失败: %w", err)
		}
	}
	buf := make([]byte, 2)
	if _, err := io.ReadFull(raw, buf); err != nil {
		return nil, fmt.Errorf("SOCKS5 读取握手响应失败: %w", err)
	}
	if buf[0] != 0x05 {
		return nil, fmt.Errorf("SOCKS5 版本错误: %d", buf[0])
	}
	switch buf[1] {
	case 0x00:
		// No authentication needed, even though credentials were configured.
	case 0x02:
		if !creds.HasAuth() {
			return nil, fmt.Errorf("SOCKS5 上游要求用户名密码认证，但该代理没有配置账号")
		}
		if err := socks5Auth(raw, creds); err != nil {
			return nil, err
		}
	case 0xFF:
		if creds.HasAuth() {
			return nil, fmt.Errorf("SOCKS5 上游拒绝了我们提供的认证方式（不接受无认证也不接受用户名密码）")
		}
		return nil, fmt.Errorf("SOCKS5 上游要求认证，但该代理没有配置账号")
	default:
		return nil, fmt.Errorf("SOCKS5 上游选择了不支持的认证方式（method=%d）", buf[1])
	}

	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		return nil, fmt.Errorf("目标地址非法 %q: %w", target, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return nil, fmt.Errorf("目标端口非法 %q: %w", portStr, err)
	}

	req := []byte{0x05, 0x01, 0x00}
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			req = append(req, 0x01)
			req = append(req, v4...)
		} else {
			req = append(req, 0x04)
			req = append(req, ip.To16()...)
		}
	} else {
		if len(host) > 255 {
			return nil, fmt.Errorf("目标域名过长")
		}
		req = append(req, 0x03, byte(len(host)))
		req = append(req, host...)
	}
	req = append(req, byte(port>>8), byte(port))

	if _, err := raw.Write(req); err != nil {
		return nil, fmt.Errorf("SOCKS5 发送 CONNECT 失败: %w", err)
	}
	hdr := make([]byte, 4)
	if _, err := io.ReadFull(raw, hdr); err != nil {
		return nil, fmt.Errorf("SOCKS5 读取 CONNECT 响应失败: %w", err)
	}
	if hdr[0] != 0x05 {
		return nil, fmt.Errorf("SOCKS5 CONNECT 版本错误: %d", hdr[0])
	}
	if hdr[1] != 0x00 {
		return nil, fmt.Errorf("SOCKS5 CONNECT 被拒绝 (rep=%d %s)", hdr[1], socksReplyText(hdr[1]))
	}
	var skip int
	switch hdr[3] {
	case 0x01:
		skip = 4 + 2
	case 0x04:
		skip = 16 + 2
	case 0x03:
		one := make([]byte, 1)
		if _, err := io.ReadFull(raw, one); err != nil {
			return nil, fmt.Errorf("SOCKS5 读取地址长度失败: %w", err)
		}
		skip = int(one[0]) + 2
	default:
		return nil, fmt.Errorf("SOCKS5 未知地址类型 %d", hdr[3])
	}
	if _, err := io.ReadFull(raw, make([]byte, skip)); err != nil {
		return nil, fmt.Errorf("SOCKS5 读取绑定地址失败: %w", err)
	}
	return raw, nil
}

// socks5Auth performs RFC 1929 username/password authentication.
//
// The length limits are not cosmetic: the protocol carries a single byte for each,
// so a longer value cannot be sent at all and must be reported here rather than
// silently truncated into a wrong password.
func socks5Auth(raw net.Conn, creds Credentials) error {
	if len(creds.User) > 255 || len(creds.Pass) > 255 {
		return fmt.Errorf("SOCKS5 账号或密码超过 255 字节，无法编码")
	}
	req := make([]byte, 0, 3+len(creds.User)+len(creds.Pass))
	req = append(req, 0x01, byte(len(creds.User)))
	req = append(req, creds.User...)
	req = append(req, byte(len(creds.Pass)))
	req = append(req, creds.Pass...)
	if _, err := raw.Write(req); err != nil {
		return fmt.Errorf("SOCKS5 发送认证请求失败: %w", err)
	}
	resp := make([]byte, 2)
	if _, err := io.ReadFull(raw, resp); err != nil {
		return fmt.Errorf("SOCKS5 读取认证响应失败: %w", err)
	}
	if resp[0] != 0x01 {
		return fmt.Errorf("SOCKS5 认证响应版本错误: %d", resp[0])
	}
	if resp[1] != 0x00 {
		// 0x01 is "bad credentials" in RFC 1929 and deserves a distinct message:
		// a wrong password is an operator problem, not a network problem.
		if resp[1] == 0x01 {
			return fmt.Errorf("SOCKS5 认证失败：用户名或密码错误")
		}
		return fmt.Errorf("SOCKS5 认证失败 (status=%d)", resp[1])
	}
	return nil
}

func socksReplyText(rep byte) string {
	switch rep {
	case 0x01:
		return "general failure"
	case 0x02:
		return "connection not allowed"
	case 0x03:
		return "network unreachable"
	case 0x04:
		return "host unreachable"
	case 0x05:
		return "connection refused"
	case 0x06:
		return "TTL expired"
	case 0x07:
		return "command not supported"
	case 0x08:
		return "address type not supported"
	}
	return "unknown"
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) { return c.r.Read(p) }

// ProxyBasicAuth encodes credentials for a chained HTTP proxy if ever needed.
func ProxyBasicAuth(user, pass string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass))
}

// ParseTarget normalises "host:port" / "http://host" into host:port.
func ParseTarget(raw string, defaultPort string) (string, bool, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", false, errors.New("空目标")
	}
	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil {
			return "", false, err
		}
		port := u.Port()
		if port == "" {
			if strings.EqualFold(u.Scheme, "https") {
				port = "443"
			} else {
				port = defaultPort
			}
		}
		// TLS is decided by the resolved port, not the URL scheme: an https://
		// URL on :8443 is still a non-443 tunnel that the upstream may handle.
		return net.JoinHostPort(u.Hostname(), port), port == "443", nil
	}
	if _, _, err := net.SplitHostPort(s); err != nil {
		return net.JoinHostPort(s, defaultPort), defaultPort == "443", nil
	}
	_, p, _ := net.SplitHostPort(s)
	return s, p == "443", nil
}

// ForwardResult is a response obtained with absolute-URI forwarding, which is
// how cleartext HTTP is proxied without a CONNECT handshake.
type ForwardResult struct {
	Resp   *http.Response
	Conn   net.Conn
	Reader *bufio.Reader
	Lease  *pool.Lease
	// Elapsed is the time from the start of ForwardRequest to the upstream's
	// response head.
	Elapsed time.Duration
	// Direct is true when no proxy was used: fallback: direct opened the connection.
	Direct bool
}

// ForwardRequest is one cleartext request to relay through an upstream.
//
// The head and the body are separate because they are consumed at different points:
// the head is what decides a hedged race (it is cheap and safe to send twice), while
// the body can only be sent once, on the winner. Passing them together as one []byte
// is what lost the body entirely -- see the note on Body.
type ForwardRequest struct {
	// Target is host:port, used by the fallback: direct path and by nothing else.
	Target string
	// Head is the serialised request head including the terminating CRLFCRLF, in
	// absolute-URI form, with an upstream's Proxy-Authorization not yet added.
	Head []byte
	// Body is the request body, or nil.
	//
	// This field exists because the previous API took the whole request as one
	// []byte and the entry layer serialised only the head. Every POST/PUT/PATCH with
	// a payload therefore reached the upstream as "Content-Length: N" followed by
	// nothing: the origin waited for N bytes until its own timeout, the client waited
	// for the response, and the 502 blamed the upstream proxy. GET was unaffected,
	// which is why a green test suite missed it.
	Body io.Reader
	// BodyLength is the exact byte count, or -1 when the body is chunked. The
	// distinction decides the framing on the wire and cannot be recovered from
	// reading Body.
	BodyLength int64
	// Retryable means the request carries no body and repeating it cannot duplicate
	// a side effect, so a hedged race may try several upstreams.
	Retryable bool
	// Alive, when non-nil, is polled before each additional hedged attempt so an
	// abandoned client does not keep spending billed upstream IPs.
	Alive func() bool
}

// Forward proxies a cleartext HTTP request through an upstream HTTP proxy using
// absolute-URI form, racing several IPs exactly like Connect does.
//
// The body is relayed, not just the head. It is written only after an upstream
// answered anything at all (or immediately, when it is a race with a bodiless
// request): the race can abandon a losing attempt at any moment, and a body that had
// already been half-sent cannot be replayed on the winner.
func (d *Dialer) Forward(ctx context.Context, clientKey string, req ForwardRequest) (*ForwardResult, error) {
	start := time.Now()
	if !req.Retryable {
		// Single attempt, in BOTH strategies. This is not about concurrency: it is
		// about replayability. Request.Body is an io.Reader that the first write
		// consumes, so a second attempt would send a half-payload -- and a
		// non-idempotent method with no body (DELETE) must not be sent twice either.
		//
		// A request lands here because of what it IS, not because of what the operator
		// asked for, which is why dial.strategy does not change this branch. Retryable
		// requests below go through race(), and race() is where the strategy applies:
		// hedge overlaps several upstreams, sequential never does.
		lease, err := d.pool.Acquire(ctx, pool.AcquireOpts{ClientKey: clientKey})
		if err != nil {
			if res, ferr := d.forwardFallback(ctx, req, err, start); res != nil || ferr != nil {
				return res, ferr
			}
			return nil, err
		}
		res, err := d.forwardOnce(ctx, lease, req, d.hedgeDelay())
		if err != nil {
			d.pool.Abandon(lease)
			return nil, err
		}
		return res, nil
	}

	var out *ForwardResult
	_, err := d.race(ctx, clientKey, "", req.Alive, func(actx context.Context, lease *pool.Lease, hedge time.Duration) (Phase, error) {
		res, ferr := d.forwardOnce(actx, lease, req, hedge)
		if ferr != nil {
			return PhaseUpstream, ferr
		}
		out = res
		return PhaseEstablished, nil
	})
	if err != nil {
		if errors.Is(err, context.Canceled) {
			return nil, err
		}
		// Same reasoning as fail(): a spent cap is not a budget failure and must
		// stay identifiable to the entry layer (502 would be the wrong answer,
		// and 503/rep=0x02 were unreachable while this used %v).
		if errors.Is(err, pool.ErrCostCap) {
			return nil, err
		}
		if res, ferr := d.forwardFallback(ctx, req, err, start); res != nil || ferr != nil {
			return res, ferr
		}
		return nil, fmt.Errorf("%w: %w", ErrBudget, err)
	}
	return out, nil
}

// forwardFallback applies fallback: direct to the forwarding path.
//
// A helper rather than a third inline copy: the CONNECT path already had one, and the
// forwarding path had none at all, which is how the same outage came to answer
// differently depending on the URL scheme.
//
// It performs the whole exchange, not just the dial: the head is serialised in
// absolute-URI form (correct for a proxy, tolerated but not required of an origin
// server), so the request line is rewritten to origin form here. Returning a bare
// connection would have pushed that rewrite onto every caller -- and the body, which
// is replayed verbatim in both cases, would have been the caller's problem twice.
//
// Returns (nil, nil) when the fallback does not apply, so the caller can carry on with
// its own error wrapping.
func (d *Dialer) forwardFallback(ctx context.Context, req ForwardRequest, cause error, start time.Time) (*ForwardResult, error) {
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if errors.Is(cause, pool.ErrCostCap) {
		return nil, cause
	}
	cfg := d.cfgSnapshot()
	if cfg.Fallback != "direct" {
		return nil, nil
	}
	dctx, cancel, ok := fallbackContext(ctx, cfg.TCPTimeout.Duration)
	if !ok {
		return nil, nil
	}
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(dctx, "tcp", req.Target)
	if err != nil {
		return nil, nil
	}
	origin, err := originFormRequest(req.Head)
	if err != nil {
		conn.Close()
		return nil, nil
	}
	// The whole exchange (write + read the response head) shares the one deadline.
	if dl, hasDL := dctx.Deadline(); hasDL {
		_ = conn.SetDeadline(dl)
	}
	if _, err := conn.Write(origin); err != nil {
		conn.Close()
		return nil, nil
	}
	// The body goes to the origin verbatim. A direct request keeps its original
	// framing: an origin server understands chunked natively, and re-framing it here
	// would mean buffering the whole payload.
	if err := writeBody(conn, req); err != nil {
		conn.Close()
		return nil, nil
	}
	br := bufio.NewReaderSize(conn, 32*1024)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		conn.Close()
		return nil, nil
	}
	d.log.Warn("代理池不可用，已直连（会暴露真实 IP）", "target", req.Target)
	return &ForwardResult{Resp: resp, Conn: conn, Reader: br, Elapsed: time.Since(start), Direct: true}, nil
}

// writeBody relays the request body with the framing the client used.
//
// A fixed length is written as-is; -1 means the head already carries
// "Transfer-Encoding: chunked" and the body must be re-chunked, because the client's
// chunk framing was consumed by net/http and cannot be copied through.
//
// The copy is bounded by the connection's deadline, which the caller set. A client
// that uploads slowly is therefore bounded by total_timeout, the same promise as
// everything else on this path.
func writeBody(w io.Writer, req ForwardRequest) error {
	if req.Body == nil {
		return nil
	}
	if req.BodyLength >= 0 {
		if _, err := io.CopyN(w, req.Body, req.BodyLength); err != nil {
			return fmt.Errorf("转发请求体失败: %w", err)
		}
		return nil
	}
	// Chunked: re-frame what net/http de-chunked for us.
	//
	// Not httputil.NewChunkedWriter: its Close writes only the terminal chunk header,
	// while RFC 7230 requires the terminal chunk to be followed by an empty trailer
	// section -- that is two CRLFs after the zero. An origin that waits for the
	// trailer never finishes the request.
	//
	// Measured with the standard writer in place: the origin received body="hello"
	// and then reported "unexpected EOF reading trailer", while the client waited out
	// the attempt deadline and was told "上游未返回有效响应: i/o timeout" for a body
	// that had already been sent.
	cw := &chunkedWriter{w: w}
	if _, err := io.Copy(cw, req.Body); err != nil {
		return fmt.Errorf("转发分块请求体失败: %w", err)
	}
	if err := cw.close(); err != nil {
		return fmt.Errorf("结束分块请求体失败: %w", err)
	}
	return nil
}

// Wire-level byte sequences, kept as bytes rather than string literals.
//
// A trailing carriage return is invisible in a string literal, and this file has been
// mangled by a tool that rewrote escape sequences before: a silently stripped CR
// produces a chunked body no origin will parse, and the symptom is a timeout rather
// than a parse error.
var (
	crlf = []byte{13, 10}
	// terminalChunk is "0" CRLF CRLF: the zero-length chunk that ends the body, plus
	// the empty trailer section.
	terminalChunk = []byte{48, 13, 10, 13, 10}
)

// chunkedWriter encodes one HTTP/1.1 chunked stream, terminating it correctly.
//
// Hand-written because the standard library's writer omits the final CRLF (see
// writeBody). The buffering rule is the same: a chunk header must be followed by its
// data, so the full chunk is written in one Write call.
type chunkedWriter struct{ w io.Writer }

func (c *chunkedWriter) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	buf := make([]byte, 0, len(p)+20)
	buf = append(buf, []byte(fmt.Sprintf("%x", len(p)))...)
	buf = append(buf, crlf...)
	buf = append(buf, p...)
	buf = append(buf, '\r', '\n')
	if _, err := c.w.Write(buf); err != nil {
		return 0, err
	}
	return len(p), nil
}

// close writes the terminating chunk and the empty trailer section.
func (c *chunkedWriter) close() error {
	// Terminal chunk, then the empty trailer section: exactly what RFC 7230 4.1
	// requires. Written as bytes so the two CRLFs cannot be mangled by an editor.
	_, err := c.w.Write(terminalChunk)
	return err
}

// withProxyAuth inserts Proxy-Authorization into a serialised request head.
//
// Insert, not append: appending after the blank line would put the header in the body.
// An existing Proxy-Authorization is replaced in place, because a stale one (a client
// configured to talk to the same proxy directly) would otherwise take precedence and
// authenticate as the wrong user.
func withProxyAuth(reqBytes []byte, creds Credentials) []byte {
	head, body, found := bytes.Cut(reqBytes, reqHeadEnd)
	if !found {
		// Malformed: no head terminator. Leave it alone rather than inventing a
		// boundary the upstream will misinterpret.
		return reqBytes
	}
	hdr := []byte("Proxy-Authorization: " + ProxyBasicAuth(creds.User, creds.Pass))

	lines := bytes.Split(head, reqLineEnd)
	replaced := false
	for i, line := range lines {
		if bytes.HasPrefix(bytes.ToLower(line), reqProxyAuthPrefix) {
			lines[i] = hdr
			replaced = true
			break
		}
	}

	var out bytes.Buffer
	out.Grow(len(reqBytes) + len(hdr) + 4)
	for _, line := range lines {
		out.Write(line)
		out.Write(reqLineEnd)
	}
	if !replaced {
		out.Write(hdr)
		out.Write(reqLineEnd)
	}
	out.Write(reqLineEnd)
	out.Write(body)
	return out.Bytes()
}

// Byte values rather than string literals: this file has been mangled by tools that
// rewrite escape sequences before, and a silently stripped carriage return produces
// a request head no upstream will parse.
var (
	reqLineEnd         = []byte{13, 10}
	reqHeadEnd         = []byte{13, 10, 13, 10}
	reqProxyAuthPrefix = []byte("proxy-authorization:")
)

// originFormRequest rewrites "GET http://host/path HTTP/1.1" to "GET /path HTTP/1.1".
//
// An origin server is only required to accept the origin form (RFC 7230 5.3.2); the
// absolute form is a proxy convention that many servers reject outright.
func originFormRequest(reqBytes []byte) ([]byte, error) {
	nl := bytes.IndexByte(reqBytes, 0x0a)
	if nl < 0 {
		return nil, errors.New("请求行不完整")
	}
	line := reqBytes[:nl]
	parts := bytes.SplitN(line, []byte(" "), 3)
	if len(parts) != 3 {
		return nil, errors.New("请求行格式异常")
	}
	u, err := url.Parse(string(parts[1]))
	if err != nil || u.Host == "" {
		// Already origin form, or not something we can rewrite: send it unchanged.
		return reqBytes, nil
	}
	p := u.RequestURI()
	if p == "" {
		p = "/"
	}
	out := make([]byte, 0, len(reqBytes))
	out = append(out, parts[0]...)
	out = append(out, ' ')
	out = append(out, p...)
	out = append(out, ' ')
	out = append(out, parts[2]...)
	out = append(out, reqBytes[nl:]...)
	return out, nil
}

func (d *Dialer) forwardOnce(ctx context.Context, lease *pool.Lease, req ForwardRequest, hedge time.Duration) (*ForwardResult, error) {
	start := time.Now()
	nd := &net.Dialer{Timeout: d.cfgSnapshot().TCPTimeout.Duration}
	tcpCtx, tcpCancel := context.WithTimeout(ctx, d.cfgSnapshot().TCPTimeout.Duration)
	raw, err := nd.DialContext(tcpCtx, "tcp", lease.Proxy.Addr)
	tcpCancel()
	if err != nil {
		return nil, fmt.Errorf("连接上游 %s 失败: %w", lease.Proxy.Addr, err)
	}

	deadline := time.Now().Add(d.attemptCeiling(hedge))
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = raw.SetDeadline(deadline)

	stopWatch := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = raw.Close()
		case <-stopWatch:
		}
	}()
	defer close(stopWatch)

	// Cleartext forwarding authenticates the same way CONNECT does.
	//
	// httpConnect adds Proxy-Authorization, but this path writes a pre-serialised
	// request from the entry layer -- which deletes the header on purpose, because the
	// CLIENT's proxy credentials are not the UPSTREAM's. Nothing re-added the
	// upstream's, so a fixed HTTP proxy with a login answered 407 for plain http://
	// traffic while the very same proxy worked for https:// over CONNECT.
	head := req.Head
	creds := Credentials{User: lease.Proxy.User, Pass: lease.Proxy.Pass}
	if creds.HasAuth() {
		head = withProxyAuth(req.Head, creds)
	}

	// The head and the body are written separately, in that order, and the body is
	// the part that must not be written twice.
	//
	// A hedged race abandons losing attempts; if the body had been concatenated into
	// the head buffer and written by every attempt, the origin would receive one
	// complete payload per attempt on the same connection, the first response would be
	// read against the wrong request, and the extra bytes would desynchronise the
	// stream. Body is consumed by exactly one attempt because only the winner reaches
	// this line -- losing attempts fail earlier (dial, connect) or are cancelled
	// before they get here.
	if _, err := raw.Write(head); err != nil {
		raw.Close()
		return nil, fmt.Errorf("写入请求失败: %w", err)
	}
	if err := writeBody(raw, req); err != nil {
		raw.Close()
		return nil, err
	}
	// Expect: 100-continue is the client's protocol, not the upstream's: the entry
	// layer answered it (or not) already, so the header was removed from the head.
	// The body is sent unconditionally here for that reason.

	br := bufio.NewReaderSize(raw, 32*1024)
	// Skip 1xx interim responses.
	//
	// http.ReadResponse returns them like any other status, and they carry no body.
	// Passing a 100 through to the client would make every client that honours
	// Expect: 100-continue read it as the final answer for a request it never
	// finished sending; passing 103 through would be harmless but confusing. The
	// final response is the one the client is waiting for.
	var resp *http.Response
	for i := 0; ; i++ {
		resp, err = http.ReadResponse(br, nil)
		if err != nil {
			raw.Close()
			return nil, fmt.Errorf("上游未返回有效响应: %w", err)
		}
		if resp.StatusCode >= 200 || resp.StatusCode == http.StatusSwitchingProtocols || i >= 8 {
			break
		}
		// 1xx: discard anything attached and read the next response.
		_, _ = io.CopyN(io.Discard, resp.Body, 4096)
		resp.Body.Close()
	}
	// A "tunnel is up but the proxy itself is broken" answer (Squid error page,
	// 407, 502/503/504 generated by the proxy) is not the origin's answer. If it
	// is passed through, the client sees a fake page instead of a working IP, so
	// treat it as a failed attempt and let the race pick another upstream.
	if reason := proxyFailureReason(resp, br); reason != "" {
		raw.Close()
		return nil, fmt.Errorf("上游代理自身异常: %s", reason)
	}
	_ = raw.SetDeadline(time.Time{})
	return &ForwardResult{Resp: resp, Conn: raw, Reader: br, Lease: lease, Elapsed: time.Since(start)}, nil
}

// proxyFailureReason detects responses generated by the proxy rather than the
// origin. Returning "" means "this is a genuine origin response".
func proxyFailureReason(resp *http.Response, br *bufio.Reader) string {
	switch resp.StatusCode {
	case http.StatusProxyAuthRequired:
		return "407 需要代理认证"
	case http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		// Fall through to signature checks: a real origin 503 must survive.
	default:
		return ""
	}
	for _, h := range []string{"X-Squid-Error", "X-Cache", "Proxy-Agent", "Via", "X-Squid-Status"} {
		if v := resp.Header.Get(h); v != "" && containsFold(v, "squid") {
			return fmt.Sprintf("%d (Squid 错误页: %s=%s)", resp.StatusCode, h, v)
		}
	}
	// Last resort: peek the first bytes for Squid's error page banner.
	peek, _ := br.Peek(1024)
	if containsFold(string(peek), "squid") && containsFold(string(peek), "error page") {
		return fmt.Sprintf("%d (Squid 错误页)", resp.StatusCode)
	}
	return ""
}

func containsFold(s, sub string) bool {
	return len(sub) == 0 || strings.Contains(strings.ToLower(s), strings.ToLower(sub))
}

// NewHTTPConnectUpstream opens an HTTP CONNECT tunnel to target through proxyAddr.
func NewHTTPConnectUpstream(ctx context.Context, proxyAddr, target string) (net.Conn, error) {
	nd := &net.Dialer{Timeout: 10 * time.Second}
	raw, err := nd.DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, fmt.Errorf("连接上游 %s 失败: %w", proxyAddr, err)
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = raw.SetDeadline(dl)
	} else {
		_ = raw.SetDeadline(time.Now().Add(15 * time.Second))
	}
	c, err := httpConnect(raw, target, Credentials{})
	if err != nil {
		raw.Close()
		return nil, err
	}
	_ = raw.SetDeadline(time.Time{})
	return c, nil
}

// NewSocks5Upstream opens a SOCKS5 tunnel to target through proxyAddr.
func NewSocks5Upstream(ctx context.Context, proxyAddr, target string) (net.Conn, error) {
	nd := &net.Dialer{Timeout: 10 * time.Second}
	raw, err := nd.DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, fmt.Errorf("连接上游 %s 失败: %w", proxyAddr, err)
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = raw.SetDeadline(dl)
	} else {
		_ = raw.SetDeadline(time.Now().Add(15 * time.Second))
	}
	c, err := socks5Handshake(raw, target, Credentials{})
	if err != nil {
		raw.Close()
		return nil, err
	}
	_ = raw.SetDeadline(time.Time{})
	return c, nil
}

// errAttemptTimeout is reported against upstreams whose attempt was still running when
// the client's budget ran out.
//
// Not ctx.Err(): that is context.Canceled, which Report treats as "not evidence" and
// which the metrics would count as a client disconnect rather than a dead upstream.
var errAttemptTimeout = errors.New("上游在总预算内未完成握手")
