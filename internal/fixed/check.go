package fixed

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Depth is how thoroughly one proxy is checked.
type Depth string

const (
	// DepthTCP only proves something is listening on the port. Cheap, and wrong
	// often enough to be misleading: a dead HTTP proxy usually still accepts the
	// TCP connection and then answers 502/503.
	DepthTCP Depth = "tcp"
	// DepthProtocol performs a real CONNECT through the proxy, which is the only
	// way to tell "the port is open" from "this proxy actually forwards traffic".
	DepthProtocol Depth = "protocol"
)

// Validate reports whether d is a known depth.
func (d Depth) Valid() bool { return d == DepthTCP || d == DepthProtocol }

// CheckConfig is one detection run's parameters.
type CheckConfig struct {
	// Depth selects how thoroughly each proxy is checked.
	Depth Depth
	// Canary is the host:port the protocol check asks the proxy to reach.
	//
	// Something tiny and universally reachable matters here: the point is to test
	// the proxy, not the target, and a large response would make a slow-but-working
	// proxy look dead.
	Canary string
	// Timeout bounds one proxy's whole check, including the TCP connect.
	Timeout time.Duration
	// Concurrency caps how many proxies are checked at once. Each check opens a
	// real socket, so an unbounded fan-out over a few thousand entries would
	// exhaust the local ephemeral ports and fail proxies that are perfectly fine.
	Concurrency int
	// ProbeCanary asks for a direct reachability test of Canary before the batch
	// starts, downgrading to DepthTCP when it fails.
	//
	// Off means "trust the caller": a test that wants the exact configured depth
	// keeps it. The settings path turns it on.
	ProbeCanary bool
}

// CanaryProbeTimeout bounds the one direct connection made before a batch.
//
// Shorter than a proxy check on purpose: this is a liveness question about the local
// network, and a canary that answers in eight seconds is already telling us it is not
// a useful yardstick for proxies that must answer within the same budget.
const CanaryProbeTimeout = 5 * time.Second

// CanaryReachable reports whether Canary accepts a TCP connection directly.
//
// TCP only, deliberately. The question is "can this machine reach the probe target at
// all", and a bare connect answers it without depending on DNS inside a tunnel, TLS
// policy, or an interception layer that would answer for a host it cannot see. A wrong
// "reachable" here costs one proxy check that really was going to fail anyway; a wrong
// "unreachable" would downgrade the depth for a pass that could have been accurate.
func CanaryReachable(ctx context.Context, canary string) (bool, string) {
	if canary == "" {
		return true, ""
	}
	d := net.Dialer{Timeout: CanaryProbeTimeout}
	c, cancel := context.WithTimeout(ctx, CanaryProbeTimeout)
	defer cancel()
	conn, err := d.DialContext(c, "tcp", canary)
	if err != nil {
		return false, err.Error()
	}
	_ = conn.Close()
	return true, ""
}

// Result is one proxy's outcome.
type Result struct {
	Key     string        `json:"key"`
	OK      bool          `json:"ok"`
	Latency time.Duration `json:"-"`
	// Error is a human-readable reason, already translated for the panel.
	Error string `json:"error,omitempty"`
}

// Progress is a snapshot for the panel's progress bar.
type Progress struct {
	Total     int  `json:"total"`
	Done      int  `json:"done"`
	OK        int  `json:"ok"`
	Failed    int  `json:"failed"`
	Running   bool `json:"running"`
	Cancelled bool `json:"cancelled"`
	// Current is the key being checked right now, purely informational.
	Current string `json:"current,omitempty"`
	// EffectiveDepth is the depth this run is actually using, which can differ
	// from the configured one when the canary probe failed.
	EffectiveDepth Depth `json:"effective_depth,omitempty"`
	// DowngradeNote explains a depth downgrade in the operator's terms. Empty when
	// the configured depth was used.
	DowngradeNote string `json:"downgrade_note,omitempty"`
}

// Checker runs batch checks with progress reporting and cancellation.
//
// One Checker lives for the process: two concurrent full runs would double the
// outbound traffic and each would see a half-finished world.
type Checker struct {
	mu       sync.Mutex
	prog     Progress
	cancel   context.CancelFunc
	results  []Result
	running  bool
	finished time.Time
}

// NewChecker builds an idle checker.
func NewChecker() *Checker { return &Checker{} }

// Progress returns a copy of the live progress.
func (c *Checker) Progress() Progress {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.prog
}

// Results returns the results of the last run.
func (c *Checker) Results() []Result {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]Result, len(c.results))
	copy(out, c.results)
	return out
}

// Running reports whether a run is in flight.
func (c *Checker) Running() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.running
}

// Cancel aborts the current run. The already-completed results stay available.
func (c *Checker) Cancel() {
	c.mu.Lock()
	cancel := c.cancel
	c.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// Run checks every proxy in list, honouring ctx.
//
// onResult is called from multiple goroutines, so it must be safe for concurrent
// use; the caller normally just writes to a store.
func (c *Checker) Run(ctx context.Context, list []Proxy, cfg CheckConfig, onResult func(Result)) []Result {
	if cfg.Timeout <= 0 {
		cfg.Timeout = 8 * time.Second
	}
	if cfg.Concurrency <= 0 {
		cfg.Concurrency = 16
	}
	if !cfg.Depth.Valid() {
		cfg.Depth = DepthProtocol
	}
	if cfg.Canary == "" {
		cfg.Canary = "www.gstatic.com:443"
	}

	// Probe before claiming the run, so a canary problem is reported by the batch
	// rather than by every single proxy in it.
	//
	// The failure this prevents: on a network that cannot reach the canary, a
	// protocol-depth pass reports every proxy as failed. The panel then shows a
	// hundred red rows and the honest reading is "all my proxies broke" -- so the
	// operator goes and replaces proxies that were never the problem. Downgrading
	// is not as good as a working protocol check, but it is not a lie, and the note
	// says exactly what happened.
	depth := cfg.Depth
	note := ""
	if cfg.ProbeCanary && cfg.Depth == DepthProtocol {
		if ok, why := CanaryReachable(ctx, cfg.Canary); !ok {
			depth = DepthTCP
			note = fmt.Sprintf(
				"探测目标 %s 本机无法直连（%s），本次降级为「仅端口」检测；"+
					"该模式无法区分「端口开放」与「真能转发」。请换一个可达的 check.canary",
				cfg.Canary, why)
		}
	}

	runCtx, cancel := context.WithCancel(ctx)

	c.mu.Lock()
	if c.running {
		// A second concurrent run would double the traffic and race on results.
		// Refusing is better than queuing: the panel's button shows "检测中".
		c.mu.Unlock()
		cancel()
		return nil
	}
	c.running = true
	c.cancel = cancel
	c.results = nil
	c.prog = Progress{Total: len(list), Running: true,
		EffectiveDepth: depth, DowngradeNote: note}
	c.mu.Unlock()

	defer func() {
		c.mu.Lock()
		c.running = false
		c.cancel = nil
		c.prog.Running = false
		c.finished = time.Now()
		c.mu.Unlock()
		cancel()
	}()

	sem := make(chan struct{}, cfg.Concurrency)
	var wg sync.WaitGroup
	var resMu sync.Mutex
	results := make([]Result, 0, len(list))

	// A duplicated key would be probed twice and reported twice, which would make
	// the progress bar reach "50/47" and waste a real outbound request.
	checkedKey := make(map[string]struct{}, len(list))

	for _, p := range list {
		if _, dup := checkedKey[p.Key()]; dup {
			continue
		}
		checkedKey[p.Key()] = struct{}{}
		select {
		case <-runCtx.Done():
			// Drain: the panel already shows "已中止".
			wg.Wait()
			// The in-flight probes above may have produced results. Recording them
			// here is what makes "已完成的检测结果已保留" true for Results() as well as
			// for the database: without this assignment a cancelled run reported an
			// empty result list even though every finished probe had been persisted,
			// so the panel showed nothing while the table showed failures.
			resMu.Lock()
			finished := append([]Result(nil), results...)
			resMu.Unlock()
			c.mu.Lock()
			c.results = finished
			c.prog.Cancelled = true
			c.mu.Unlock()
			return finished
		case sem <- struct{}{}:
		}

		wg.Add(1)
		go func(p Proxy) {
			defer wg.Done()
			defer func() { <-sem }()

			c.mu.Lock()
			c.prog.Current = p.Key()
			c.mu.Unlock()

			// A per-goroutine copy with the effective depth. Reusing cfg directly would
			// keep the configured depth after the canary probe already decided otherwise,
			// and mutating cfg would race with every other check in the batch.
			run := cfg
			run.Depth = depth
			res := Check(runCtx, p, run)

			resMu.Lock()
			results = append(results, res)
			resMu.Unlock()

			if onResult != nil {
				onResult(res)
			}

			c.mu.Lock()
			c.prog.Done++
			if res.OK {
				c.prog.OK++
			} else {
				c.prog.Failed++
			}
			c.mu.Unlock()
		}(p)
	}
	wg.Wait()

	c.mu.Lock()
	c.results = append([]Result(nil), results...)
	c.mu.Unlock()
	return results
}

// Check probes one proxy.
//
// Exported so a single "test this proxy" button and the batch path share one
// implementation -- a second copy of the HTTP and SOCKS5 handshakes is how the two
// drift until one of them accepts proxies the other rejects.
func Check(ctx context.Context, p Proxy, cfg CheckConfig) Result {
	if cfg.Timeout <= 0 {
		cfg.Timeout = 8 * time.Second
	}
	if cfg.Canary == "" {
		cfg.Canary = "www.gstatic.com:443"
	}
	if !cfg.Depth.Valid() {
		cfg.Depth = DepthProtocol
	}

	res := Result{Key: p.Key()}
	start := time.Now()

	cctx, cancel := context.WithTimeout(ctx, cfg.Timeout)
	defer cancel()

	// A context cancellation cannot wake a goroutine blocked in a handshake Read:
	// the socket has no idea the ctx died. Without this watchdog, "中止检测" on a
	// pool of silent proxies would take timeout x batches to actually stop, and the
	// panel would look frozen. Closing the socket is the only thing that reliably
	// unblocks the read (see also the dialer's per-attempt watcher, same reason).
	stopWatch := watchAndClose(cctx, func() net.Conn { return nil })
	d := &net.Dialer{}
	raw, err := d.DialContext(cctx, "tcp", p.Addr)
	stopWatch()
	if err != nil {
		res.Error = describeDialError(err)
		res.Latency = time.Since(start)
		return res
	}
	defer raw.Close()

	// The deadline covers the handshake, not just the connect: a proxy that accepts
	// TCP and then never answers is the common failure mode, and without this the
	// check would hang until the goroutine's context watchdog fired.
	if dl, ok := cctx.Deadline(); ok {
		_ = raw.SetDeadline(dl)
	}
	// Re-arm the watchdog now that the socket exists.
	stopWatch = watchAndClose(cctx, func() net.Conn { return raw })
	defer stopWatch()

	if cfg.Depth == DepthTCP {
		res.OK = true
		res.Latency = time.Since(start)
		return res
	}

	var checkErr error
	switch p.Scheme {
	case "socks5":
		checkErr = checkSocks5(raw, cfg.Canary, p)
	default:
		checkErr = checkHTTPConnect(raw, cfg.Canary, p)
	}
	res.Latency = time.Since(start)
	if checkErr != nil {
		res.Error = checkErr.Error()
		return res
	}
	res.OK = true
	return res
}

// checkHTTPConnect performs CONNECT and requires a 200.
func checkHTTPConnect(raw net.Conn, canary string, p Proxy) error {
	var b strings.Builder
	b.WriteString("CONNECT " + canary + " HTTP/1.1\r\nHost: " + canary + "\r\n")
	if p.HasAuth() {
		b.WriteString("Proxy-Authorization: Basic " +
			base64.StdEncoding.EncodeToString([]byte(p.User+":"+p.Pass)) + "\r\n")
	}
	b.WriteString("\r\n")
	if _, err := io.WriteString(raw, b.String()); err != nil {
		return fmt.Errorf("发送 CONNECT 失败: %w", err)
	}

	br := bufio.NewReader(raw)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		return fmt.Errorf("响应不是合法的 HTTP: %w", err)
	}
	defer resp.Body.Close()

	switch {
	case resp.StatusCode == http.StatusOK:
		return nil
	case resp.StatusCode == http.StatusProxyAuthRequired:
		if p.HasAuth() {
			return dnsStyleErr("需要认证，但账号密码被拒绝")
		}
		return dnsStyleErr("该代理需要用户名密码认证，但没有配置账号")
	default:
		return fmt.Errorf("CONNECT 返回 %d %s", resp.StatusCode, strings.TrimSpace(resp.Status))
	}
}

// checkSocks5 performs the full SOCKS5 handshake, including authentication.
//
// Authentication is not optional here: a proxy that requires a login and receives
// none answers method=0xFF, and treating that as "dead" would retire every
// authenticated proxy in the pool on the first pass.
func checkSocks5(raw net.Conn, canary string, p Proxy) error {
	methods := []byte{0x00}
	if p.HasAuth() {
		methods = []byte{0x00, 0x02}
	}
	req := append([]byte{0x05, byte(len(methods))}, methods...)
	if _, err := raw.Write(req); err != nil {
		return fmt.Errorf("发送握手失败: %w", err)
	}

	head := make([]byte, 2)
	if _, err := io.ReadFull(raw, head); err != nil {
		return fmt.Errorf("读取握手响应失败: %w", err)
	}
	if head[0] != 0x05 {
		return fmt.Errorf("不是 SOCKS5 代理（版本字节 %d）", head[0])
	}
	switch head[1] {
	case 0x00:
	case 0x02:
		if !p.HasAuth() {
			return dnsStyleErr("该代理需要用户名密码认证，但没有配置账号")
		}
		if err := socks5Auth(raw, p); err != nil {
			return err
		}
	case 0xFF:
		return dnsStyleErr("代理拒绝了所有可用的认证方式")
	default:
		return fmt.Errorf("代理要求不支持的认证方式（%d）", head[1])
	}

	// CONNECT to the canary. The address type is chosen from the canary itself so a
	// literal IP canary does not need a DNS lookup by the proxy.
	host, portStr, err := net.SplitHostPort(canary)
	if err != nil {
		return fmt.Errorf("canary 地址非法: %w", err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return fmt.Errorf("canary 端口非法: %w", err)
	}

	var creq []byte
	creq = append(creq, 0x05, 0x01, 0x00) // VER, CONNECT, RSV
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			creq = append(creq, 0x01)
			creq = append(creq, ip4...)
		} else {
			creq = append(creq, 0x04)
			creq = append(creq, ip.To16()...)
		}
	} else {
		creq = append(creq, 0x03, byte(len(host)))
		creq = append(creq, host...)
	}
	var pb [2]byte
	binary.BigEndian.PutUint16(pb[:], uint16(port))
	creq = append(creq, pb[:]...)
	if _, err := raw.Write(creq); err != nil {
		return fmt.Errorf("发送 CONNECT 失败: %w", err)
	}

	reply := make([]byte, 4)
	if _, err := io.ReadFull(raw, reply); err != nil {
		return fmt.Errorf("读取 CONNECT 响应失败: %w", err)
	}
	if reply[0] != 0x05 {
		return fmt.Errorf("CONNECT 响应版本错误: %d", reply[0])
	}
	if reply[1] != 0x00 {
		return fmt.Errorf("CONNECT 被拒绝: %s", socks5ReplyText(reply[1]))
	}
	// Drain the bound address so the connection is left in a clean state; nothing
	// reads it afterwards, but leaving unread bytes would make a later reuse of the
	// socket misinterpret them.
	var skip int
	switch reply[3] {
	case 0x01:
		skip = 4
	case 0x04:
		skip = 16
	case 0x03:
		l := make([]byte, 1)
		if _, err := io.ReadFull(raw, l); err != nil {
			return nil // the CONNECT succeeded; the bound address is informational
		}
		skip = int(l[0])
	default:
		return nil
	}
	_, _ = io.ReadFull(raw, make([]byte, skip+2))
	return nil
}

func socks5Auth(raw net.Conn, p Proxy) error {
	if len(p.User) > 255 || len(p.Pass) > 255 {
		return dnsStyleErr("账号或密码超过 255 字节，无法编码")
	}
	req := append([]byte{0x01, byte(len(p.User))}, p.User...)
	req = append(req, byte(len(p.Pass)))
	req = append(req, p.Pass...)
	if _, err := raw.Write(req); err != nil {
		return fmt.Errorf("发送认证失败: %w", err)
	}
	resp := make([]byte, 2)
	if _, err := io.ReadFull(raw, resp); err != nil {
		return fmt.Errorf("读取认证响应失败: %w", err)
	}
	if resp[1] != 0x00 {
		return dnsStyleErr("用户名或密码错误")
	}
	return nil
}

func socks5ReplyText(rep byte) string {
	switch rep {
	case 0x01:
		return "代理内部错误"
	case 0x02:
		return "代理规则不允许该目标"
	case 0x03:
		return "网络不可达"
	case 0x04:
		return "目标主机不可达"
	case 0x05:
		return "目标拒绝连接"
	case 0x06:
		return "TTL 过期"
	case 0x07:
		return "不支持的命令"
	case 0x08:
		return "不支持的地址类型"
	default:
		return fmt.Sprintf("未知错误码 %d", rep)
	}
}

// watchAndClose spawns a goroutine that closes the connection when ctx ends.
//
// The getter is called lazily from the goroutine so the caller can arm the watcher
// before the socket exists (the dial itself must be interruptible too). The returned
// stop function must be called on every path, or the watcher outlives the check.
func watchAndClose(ctx context.Context, get func() net.Conn) (stop func()) {
	done := make(chan struct{})
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		select {
		case <-ctx.Done():
			if c := get(); c != nil {
				_ = c.Close()
			}
		case <-done:
		}
	}()
	var once sync.Once
	return func() {
		once.Do(func() {
			close(done)
			<-finished
		})
	}
}

// describeDialError turns a net error into something an operator can act on.
func describeDialError(err error) string {
	if errors.Is(err, context.DeadlineExceeded) {
		return "连接超时"
	}
	msg := err.Error()
	switch {
	case strings.Contains(msg, "refused"):
		return "端口拒绝连接"
	case strings.Contains(msg, "no such host"):
		return "域名解析失败"
	case strings.Contains(msg, "timeout"), strings.Contains(msg, "i/o timeout"):
		return "连接超时"
	case strings.Contains(msg, "network is unreachable"):
		return "网络不可达"
	}
	return msg
}

// dnsStyleErr is a plain message wrapper (named for the "already user-facing"
// distinction, not for DNS).
func dnsStyleErr(msg string) error { return errors.New(msg) }
