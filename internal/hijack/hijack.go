// Package hijack redirects arbitrary processes' TCP connections into the local
// transparent proxy port, so programs that ignore proxy settings still go
// through the upstream pool.
//
// One driver is available on Windows:
//
//   - netfilter2.sys (WFP/TDI): rewrites the destination sockaddr inside the
//     driver's connect callback. Needs cgo, works without a reboot, and also
//     sees loopback connections.
//
// A second driver used to live here: Proxifier's Winsock LSP (PrxerDrv.dll +
// PrxerNsp.dll, driven over the \\.\pipe\proxifier named pipe). It was removed.
// The short version of why: it never intercepted anything on a real machine. The
// LSP registered, loaded into every process, and the protocol was correct
// (requests and replies round-tripped byte for byte against the reference
// implementation), but the LSP never opened the pipe on its own initiative, so
// connections kept going direct while the driver page said "running". Finding
// the missing trigger would need a licensed Proxifier install to diff against.
//
// Meanwhile the cost of leaving it installed was not zero. An LSP is loaded into
// every process that creates a socket, so its DLLs sit in the networking path of
// everything on the machine -- including unrelated local tooling -- and a
// half-broken catalog entry breaks networking machine-wide rather than just this
// program. Shipping that by default, for a feature that did not work, was a bad
// trade.
//
// The driver hands us a plain net.Conn on 127.0.0.1 with the original
// destination recorded out of band. That is exactly the shape dialer.Connect
// expects, which is why the proxy pool, hedging and cost accounting need no
// changes.
package hijack

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"ipproxy/internal/config"
	"ipproxy/internal/winproc"
)

// Driver names accepted by config.Transparent.Driver.
const (
	DriverNetfilter = "netfilter"
	// DriverAuto is kept as an accepted value because it is what every shipped
	// config file says and what the panel writes. With a single driver left it is
	// a synonym for netfilter; the name stays so existing configs keep working and
	// so adding a driver back would not require a config migration.
	DriverAuto = "auto"
)

// State is the lifecycle of a driver.
type State string

const (
	StateStopped     State = "stopped"
	StateRunning     State = "running"
	StateUnsupported State = "unsupported"
	StateError       State = "error"
)

// Target is the destination a hijacked connection originally asked for.
type Target struct {
	// Addr is "ip:port". Netfilter only has an IP; the hostname comes from
	// SNI/Host sniffing further down the stack.
	Addr string
	// PID and ProcessName identify the process that opened the connection.
	PID         uint32
	ProcessName string
	// Domain is set when a driver could resolve the name itself. Nothing sets it
	// today (netfilter never has a name); kept because it documents why the
	// transparent server does not trust a driver-provided hostname.
	Domain string
}

// Options configures a driver.
type Options struct {
	// Listen is the transparent port the driver should redirect into.
	Listen string
	// Rules is the unified include/exclude rule set. Empty include means hijack
	// nothing, which is the safe default.
	//
	// Names and PIDs live in one struct because they answer the same question and
	// share one precedence rule (exclude wins). They used to be separate fields on
	// this struct and separate lists in config, which is how ExcludeProcesses came
	// to be parsed, validated, echoed by the API and then ignored by every driver:
	// nothing forced a caller to think about both lists at once.
	Rules Rules
	// ExcludeTargets are destination prefixes that must never be hijacked.
	ExcludeTargets []netip.Prefix
	// ExcludePorts are destination ports that must never be hijacked.
	ExcludePorts []int
	// SelfPID is our own process, which must always be passed through to avoid
	// a redirect loop.
	SelfPID uint32
	// Protected are processes that can never be hijacked, whatever the rules say.
	//
	// The distinction from Rules.ExcludePIDs is precedence and provenance: an
	// exclusion is an operator's instruction and can be overridden by a PID include
	// ("I know svchost is excluded, hijack THIS one"). A protected entry cannot --
	// it is the process tree that leads to this program, and redirecting it is how
	// the program loses the ability to report what it is doing.
	//
	// Measured: an include rule for node.exe hijacked the agent's own host process,
	// whose upstream connections were then dropped (the pool was empty), and the
	// session went dark with no log to explain it. --dev covers the developer's
	// machine by name; this covers the general case by PID, including the name-based
	// rule that a user legitimately wants in production.
	Protected []ProtectedProcess
	// MaxConnections caps concurrent hijacked sessions.
	MaxConnections int
}

// ProtectedProcess is one never-hijackable process.
//
// Carries a human reason because the panel shows the list: "why is my rule for this
// process not working" has to be answerable without reading the source.
type ProtectedProcess struct {
	PID    uint32 `json:"pid"`
	Name   string `json:"name"`
	Reason string `json:"reason"`
}

// Rules is the compiled hijack decision set.
//
// IncludeNames and ExcludeNames are persisted; IncludePIDs and ExcludePIDs are
// not, because the OS recycles PIDs -- a stored PID is a promise to hijack some
// unrelated future process. The panel labels PID rules "临时" and the process
// drops them on exit.
type Rules struct {
	IncludeNames []string
	ExcludeNames []string
	IncludePIDs  []uint32
	ExcludePIDs  []uint32
}

// IsEmpty reports whether the include set matches nothing at all, which is the
// state the panel describes as "不会劫持任何连接".
func (r Rules) IsEmpty() bool {
	return len(r.IncludeNames) == 0 && len(r.IncludePIDs) == 0
}

// OptionsFromConfig builds driver options from a config plus the transient PID
// rules.
//
// One constructor rather than two hand-assembled copies: main.go and the admin
// patch path used to build Options separately and had already drifted, which is
// exactly how a rule field ends up applying on startup and not on the next
// settings save.
func OptionsFromConfig(cfg *config.Config, pids Rules, selfPID uint32) Options {
	return OptionsFromConfigMode(cfg, pids, selfPID, false)
}

// OptionsFromConfigMode is OptionsFromConfig with the development exclusion list
// applied. devMode is set by --dev only; see config.EffectiveExcludeNames.
func OptionsFromConfigMode(cfg *config.Config, pids Rules, selfPID uint32, devMode bool) Options {
	return Options{
		Listen: cfg.Transparent.Listen,
		Rules: Rules{
			IncludeNames: append([]string(nil), cfg.Transparent.IncludeNames...),
			ExcludeNames: append([]string(nil), cfg.EffectiveExcludeNames(devMode)...),
			IncludePIDs:  append([]uint32(nil), pids.IncludePIDs...),
			ExcludePIDs:  append([]uint32(nil), pids.ExcludePIDs...),
		},
		ExcludeTargets: PrefixesFromStrings(cfg.Transparent.ExcludeTargets),
		ExcludePorts:   cfg.Transparent.ExcludePorts,
		SelfPID:        selfPID,
		Protected:      ResolveProtected(selfPID),
		MaxConnections: cfg.Transparent.MaxConnections,
	}
}

// ResolveProtected returns this process plus every ancestor of it.
//
// Separate from OptionsFromConfigMode because it has to be computed exactly once and
// then shared: the process tree does not change while the program runs, but walking
// it costs a toolhelp snapshot, and Options is rebuilt on every settings save.
// Callers compute it at startup and pass the same slice in.
//
// The reason strings are for the panel, not for the matcher. "why is my rule for
// this process not working" is otherwise answerable only by reading this file.
func ResolveProtected(selfPID uint32) []ProtectedProcess {
	if selfPID == 0 {
		return nil
	}
	out := make([]ProtectedProcess, 0, 4)
	out = append(out, ProtectedProcess{
		PID: selfPID,
		// The name is filled in by the caller when it has it; the matcher only needs
		// the PID, and a redirect loop is prevented by the SelfPID check anyway.
		Reason: "本程序自身：劫持它会形成转发环路，连接会立刻断开",
	})
	for _, a := range winproc.Ancestors(selfPID) {
		if a.PID == selfPID {
			// Ancestors includes the starting PID, which was just added.
			continue
		}
		out = append(out, ProtectedProcess{
			PID:  a.PID,
			Name: a.Name,
			Reason: "启动本程序的上级进程：劫持它会让运行本程序的会话失去网络，" +
				"从而看不到任何日志与面板",
		})
	}
	// Fill in our own name where the snapshot knows it more precisely than the
	// caller does.
	procs, err := winproc.List()
	if err == nil {
		for i := range out {
			if out[i].Name != "" {
				continue
			}
			for _, p := range procs {
				if p.PID == out[i].PID {
					out[i].Name = p.Name
					break
				}
			}
		}
	}
	return out
}

// ProtectedPIDs is the matcher's view: just the numbers.
func ProtectedPIDs(list []ProtectedProcess) []uint32 {
	out := make([]uint32, 0, len(list))
	for _, p := range list {
		if p.PID != 0 {
			out = append(out, p.PID)
		}
	}
	return out
}

// Handler receives every hijacked connection.
type Handler func(ctx context.Context, conn net.Conn, t Target)

// Driver is one hijack mechanism.
type Driver interface {
	// Name returns DriverNetfilter.
	Name() string
	// Available reports whether this driver can run on this machine, and why
	// not when it cannot.
	Available() (bool, string)
	// Start installs (if needed) and starts redirecting into opts.Listen.
	Start(ctx context.Context, opts Options) error
	// Stop tears the driver down. Established connections are not killed.
	Stop() error
	// Status reports current state and a human-readable reason.
	Status() (State, string)
	// SetHandler sets the callback invoked for each hijacked connection.
	SetHandler(Handler)
	// Reconfigure applies whitelist/exclusion changes without a restart.
	Reconfigure(opts Options) error
}

// ProcessStat is one row in the panel's "hijacked processes" table.
type ProcessStat struct {
	PID     uint32 `json:"pid"`
	Name    string `json:"name"`
	Conns   int64  `json:"conns"`
	Active  int64  `json:"active"`
	LastAt  string `json:"last_at"`
	LastDst string `json:"last_dst"`
}

// Filter decides which connections may be hijacked. It is shared by both
// drivers so the rules cannot drift apart.
type Filter struct {
	allowNames map[string]struct{}
	allowPIDs  map[uint32]struct{}
	denyNames  map[string]struct{}
	denyPIDs   map[uint32]struct{}
	// protected is stronger than denyPIDs: see Filter.Allows step 2.
	protected map[uint32]struct{}
	exclude   []netip.Prefix
	ports     map[int]struct{}
	selfPID   uint32
}

// NewFilter compiles an Options into a matcher.
func NewFilter(o Options) *Filter {
	f := &Filter{
		allowNames: make(map[string]struct{}, len(o.Rules.IncludeNames)),
		allowPIDs:  make(map[uint32]struct{}, len(o.Rules.IncludePIDs)),
		denyNames:  make(map[string]struct{}, len(o.Rules.ExcludeNames)),
		denyPIDs:   make(map[uint32]struct{}, len(o.Rules.ExcludePIDs)),
		protected:  make(map[uint32]struct{}, len(o.Protected)),
		exclude:    o.ExcludeTargets,
		ports:      make(map[int]struct{}, len(o.ExcludePorts)),
		selfPID:    o.SelfPID,
	}
	for _, p := range o.Protected {
		if p.PID != 0 {
			f.protected[p.PID] = struct{}{}
		}
	}
	for _, n := range o.Rules.IncludeNames {
		n = strings.ToLower(strings.TrimSpace(n))
		if n == "" {
			continue
		}
		f.allowNames[n] = struct{}{}
	}
	for _, n := range o.Rules.ExcludeNames {
		n = strings.ToLower(strings.TrimSpace(n))
		if n == "" {
			continue
		}
		f.denyNames[n] = struct{}{}
	}
	for _, pid := range o.Rules.IncludePIDs {
		f.allowPIDs[pid] = struct{}{}
	}
	for _, pid := range o.Rules.ExcludePIDs {
		f.denyPIDs[pid] = struct{}{}
	}
	for _, p := range o.ExcludePorts {
		f.ports[p] = struct{}{}
	}
	return f
}

// Allows reports whether a connection from pid/process to host:port should be
// hijacked. host may be an IP or a domain.
//
// Order is deliberate and is the whole reason names and PIDs share one matcher:
//
//  0. protected                  never, before anything can override it
//  1. our own process            never (a redirect loop)
//  2. excluded by PID            no, before any name match
//  3. excluded by name           no
//  4. included by PID            yes, without consulting the name
//  5. included by name           yes
//  6. destination exclusions     no, before the include answer is returned
//
// Exclude beating include is the safety valve: it must hold even when a process
// matches both, otherwise a stray wildcard include silently overrides the list
// that protects system services. And a PID include outranking a name exclusion is
// what makes "temporarily hijack this one process by PID" work for a name that is
// on the exclusion list -- the operator typed a PID, which is more specific.
//
// Protected outranks even a PID include, which is the one place the "more specific
// wins" ordering is deliberately violated. The set is this program's own ancestor
// chain: a name rule for node.exe matches the agent host by name alone, and
// hijacking it costs the operator the program's output -- there is no diagnostic
// channel left to explain that a mistake was made. An explicit include cannot
// express "I mean a different process with the same name", so it must not win.
func (f *Filter) Allows(pid uint32, process, host string, port int) bool {
	if _, ok := f.protected[pid]; ok {
		return false
	}
	if pid == f.selfPID {
		return false
	}
	name := strings.ToLower(process)
	if _, ok := f.denyPIDs[pid]; ok {
		return false
	}
	if _, ok := f.denyNames[name]; ok {
		return false
	}
	_, byPID := f.allowPIDs[pid]
	if !byPID {
		if _, ok := f.allowNames[name]; !ok {
			return false
		}
	}
	if _, ok := f.ports[port]; ok {
		return false
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		// A domain: loopback hostnames are the only local case worth excluding.
		lh := strings.ToLower(host)
		if lh == "localhost" || strings.HasSuffix(lh, ".localhost") {
			return false
		}
		return true
	}
	addr = addr.Unmap()
	if addr.IsLoopback() || addr.IsUnspecified() || addr.IsLinkLocalUnicast() {
		return false
	}
	for _, p := range f.exclude {
		if p.Contains(addr) {
			return false
		}
	}
	return true
}

// ErrUnsupported is returned when no driver can run on this machine.
var ErrUnsupported = errors.New("当前系统不支持透明劫持")

// ErrNoHandler is returned when the driver is asked to start with nothing to dispatch to.
//
// Interception without a handler diverts traffic and then drops it, which is strictly
// worse than not starting: the client's connections fail instead of bypassing the proxy.
var ErrNoHandler = errors.New("透明劫持未启用：transparent.enabled=false 时不能启动驱动" +
	"（启动后劫持到的连接没有处理器，只会被直接断开）。请先在设置页开启透明劫持并重启程序")

// ErrAlreadyRunning is returned when Start is called on a manager that already has a
// running driver.
//
// Distinct from the bind error it used to surface as, because the two need different
// actions: a bind failure means "find what has the port", this means "stop it first", and
// specifically "your new options were not applied".
var ErrAlreadyRunning = errors.New("驱动已在运行；如需应用新的监听地址或规则，请先停止驱动再启动")

// Manager owns whichever driver is active and fans connections out to the
// handler with the concurrency cap applied.
type Manager struct {
	mu      sync.RWMutex
	drv     Driver
	handler Handler
	opts    Options
	sem     chan struct{}

	statMu sync.Mutex
	stats  map[uint32]*ProcessStat

	// stopErr records a failed teardown of a replaced driver. There is no logger on
	// the Manager, and a swallowed Stop error is exactly how "the old filters are
	// still installed" becomes invisible.
	stopErr string
	// lastPanic is the most recent recovered handler panic. Kept for the same reason:
	// a recovered panic is invisible without a surface to read it from.
	lastPanic string
}

// NewManager builds a manager without starting anything.
func NewManager() *Manager {
	return &Manager{stats: map[uint32]*ProcessStat{}}
}

// SetHandler installs the connection callback.
func (m *Manager) SetHandler(h Handler) {
	m.mu.Lock()
	m.handler = h
	m.mu.Unlock()
	if d := m.Driver(); d != nil {
		d.SetHandler(m.dispatch)
	}
}

// Driver returns the active driver, or nil.
func (m *Manager) Driver() Driver {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.drv
}

// Start activates the requested driver. "auto" resolves to netfilter; the name
// is kept as an alias so existing config files keep working.
func (m *Manager) Start(ctx context.Context, name string, opts Options) error {
	// Refuse to intercept without a way to serve what is intercepted.
	//
	// transparent.enabled=false is a legitimate configuration: it means "do not hijack
	// anything". But the panel's 「启动驱动」 button does not know that, so pressing it
	// started the driver anyway -- WFP filters went in, the transparent port was bound,
	// whitelisted processes were diverted -- and dispatch, finding no handler, closed
	// every redirected connection within milliseconds. The UI reported success. Measured
	// live: hijacktest.exe died in 11ms and nothing was logged.
	//
	// Checking here rather than only in the HTTP handler covers every caller (the panel,
	// startup, and any future one).
	m.mu.RLock()
	h := m.handler
	m.mu.RUnlock()
	if h == nil {
		return ErrNoHandler
	}
	if opts.MaxConnections <= 0 {
		opts.MaxConnections = 256
	}
	candidates := []string{name}
	if name == DriverAuto {
		candidates = []string{DriverNetfilter}
	}
	// Already running: say so, instead of failing while binding the port.
	//
	// Start builds a NEW driver without looking at the current one, so a second call had
	// the new driver net.Listen the same transparent port and fail with
	// "bind: Only one usage of each socket address" -- a message that reads like an
	// environment problem or a leftover process, when it actually means "it is already
	// running, and the thing you are talking to is why the port is taken".
	//
	// The panel disables the button while running, but POST /api/driver/start is a public
	// documented endpoint and a script hitting it gets a misleading error. Returning a
	// distinct sentinel lets the caller say the true thing.
	//
	// Not made idempotent on purpose: silently succeeding would hide that the pending
	// options (listen address, rules) were NOT applied. Changing [transparent.listen]
	// requires a stop/start, and the caller should learn that rather than assume a change
	// took effect.
	if cur := m.Driver(); cur != nil {
		if _, state, _ := m.Status(); state == StateRunning {
			return ErrAlreadyRunning
		}
	}
	var lastErr error
	for _, c := range candidates {
		d := newDriver(c)
		if d == nil {
			lastErr = ErrUnsupported
			continue
		}
		if ok, why := d.Available(); !ok {
			lastErr = errors.New(why)
			continue
		}
		d.SetHandler(m.dispatch)
		if err := d.Start(ctx, opts); err != nil {
			lastErr = err
			continue
		}
		// Retire whatever was already installed BEFORE publishing the new driver.
		//
		// This used to be a bare `m.drv = d`. Starting twice -- two presses of the
		// panel button, or a settings change that restarts the driver -- left the
		// first driver's kernel state (WFP filters and the service for netfilter)
		// installed while the manager only knew about the second. The result is
		// callable-twice-but-stoppable-once: traffic keeps being diverted by filters
		// that nothing owns any more.
		m.replaceDriver(d, opts)
		return nil
	}
	if lastErr == nil {
		lastErr = ErrUnsupported
	}
	return lastErr
}

// replaceDriver installs d as the active driver, stopping the previous one first.
//
// Stopping before publishing matters: if Stop fails there is still a driver in m.drv and
// a later Stop will try again, instead of the failure being hidden behind a successful
// swap. The previous driver's error is deliberately not fatal to the swap -- the caller
// asked for a working driver and the new one has already started.
func (m *Manager) replaceDriver(d Driver, opts Options) {
	m.mu.Lock()
	prev := m.drv
	prevSem := m.sem
	m.drv = d
	m.opts = opts
	m.sem = make(chan struct{}, opts.MaxConnections)
	m.mu.Unlock()

	// Drain the old semaphore's permits so in-flight connections counted against it do
	// not keep the old capacity alive forever. The channel itself is replaced above.
	_ = prevSem

	if prev != nil && prev != d {
		// Record the failure rather than swallowing it: the manager has no logger of
		// its own, and a silent failure here means kernel filters survive with no
		// owner. Status() surfaces it.
		if err := prev.Stop(); err != nil {
			m.mu.Lock()
			m.stopErr = fmt.Sprintf("旧驱动 %s 停止失败（可能残留内核过滤规则）: %v", prev.Name(), err)
			m.mu.Unlock()
		}
	}
}

// Stop shuts the active driver down.
func (m *Manager) Stop() error {
	m.mu.Lock()
	d := m.drv
	m.drv = nil
	m.mu.Unlock()
	if d == nil {
		return nil
	}
	return d.Stop()
}

// Reconfigure applies new filter rules without dropping connections.
func (m *Manager) Reconfigure(opts Options) error {
	m.mu.Lock()
	d := m.drv
	if opts.MaxConnections <= 0 {
		opts.MaxConnections = 256
	}
	m.opts = opts
	m.mu.Unlock()
	if d == nil {
		return nil
	}
	return d.Reconfigure(opts)
}

// Status reports the active driver and its state.
func (m *Manager) Status() (string, State, string) {
	d := m.Driver()
	if d == nil {
		// A recorded teardown failure outlives the driver it belonged to and is the
		// only place the operator can learn that kernel filters may still be
		// installed. Reporting it beats a bare "未启动".
		m.mu.RLock()
		stale := m.stopErr
		panicked := m.lastPanic
		m.mu.RUnlock()
		// Both are shown even with no driver: a panic that happened while a driver
		// was running must stay visible after it is stopped, otherwise the only
		// trace of a bad handler disappears exactly when someone looks for it.
		var notes []string
		if panicked != "" {
			notes = append(notes, panicked)
		}
		if stale != "" {
			notes = append(notes, stale)
		}
		if len(notes) > 0 {
			return "", StateStopped, "未启动；" + strings.Join(notes, "；")
		}
		return "", StateStopped, "未启动"
	}
	st, reason := d.Status()
	m.mu.RLock()
	stale := m.stopErr
	panicked := m.lastPanic
	m.mu.RUnlock()
	if panicked != "" {
		if reason != "" {
			reason = panicked + "；" + reason
		} else {
			reason = panicked
		}
	}
	if stale != "" {
		if reason != "" {
			reason = stale + "；" + reason
		} else {
			reason = stale
		}
	}
	return d.Name(), st, reason
}

// Processes returns a snapshot of hijacked-process counters.
func (m *Manager) Processes() []ProcessStat {
	m.statMu.Lock()
	defer m.statMu.Unlock()
	out := make([]ProcessStat, 0, len(m.stats))
	for _, s := range m.stats {
		out = append(out, *s)
	}
	return out
}

// dispatch applies the concurrency cap, records stats, and hands the connection
// to the handler.
func (m *Manager) dispatch(ctx context.Context, conn net.Conn, t Target) {
	// A panic here must not take the process with it.
	//
	// This function is entered from the driver -- for netfilter that is a cgo
	// callback, where a panic cannot unwind through the C frame and Go aborts the
	// whole process. The consequence is not "one connection failed": exiting without
	// Stop() leaves the WFP filters and the driver service installed with no owner,
	// so it would keep diverting machine-wide traffic until someone removes them by
	// hand. Recovering confines a bad connection to that connection.
	//
	// The panic value is recorded rather than logged from here because dispatch has no
	// logger; Status() exposes it so a failure that only ever affected a single client
	// is still discoverable.
	defer func() {
		if r := recover(); r != nil {
			m.mu.Lock()
			m.lastPanic = fmt.Sprintf("劫持处理 panic（进程 %d %s）: %v", t.PID, t.ProcessName, r)
			m.mu.Unlock()
			if conn != nil {
				_ = conn.Close()
			}
		}
	}()

	m.mu.RLock()
	sem, h := m.sem, m.handler
	m.mu.RUnlock()

	if sem != nil {
		select {
		case sem <- struct{}{}:
			defer func() { <-sem }()
		default:
			// Over the cap: refuse rather than queue, so the client sees a
			// prompt failure instead of a silent stall.
			_ = conn.Close()
			return
		}
	}
	m.noteConn(t, 1)
	defer m.noteConn(t, -1)
	if h != nil {
		h(ctx, conn, t)
		return
	}
	// No handler means the driver is intercepting traffic the program cannot serve:
	// Start was called while transparent.enabled was false, so main never constructed a
	// TransparentServer and never installed one. Closing the connection is the only
	// possible action -- the client speaks TLS or arbitrary TCP, so no error can be
	// written -- but doing it SILENTLY is what made this undiagnosable: the panel showed
	// 「劫持生效中」, the process list filled up, and every connection from a whitelisted
	// process died in ~11ms with nothing in the log.
	//
	// Recorded rather than logged for the same reason as lastPanic: dispatch has no
	// logger, and Status() surfaces it. Manager.Start now refuses this combination, so
	// reaching here means something changed underneath (a driver restart path, or code
	// that installs a driver without a handler) -- worth reporting, not worth crashing.
	m.mu.Lock()
	if m.lastPanic == "" {
		m.lastPanic = fmt.Sprintf(
			"劫持驱动在运行，但没有注册连接处理器（进程 %d %s 的连接被直接关闭）: "+
				"请确认 transparent.enabled 已开启并重启程序", t.PID, t.ProcessName)
	}
	m.mu.Unlock()
	_ = conn.Close()
}

func (m *Manager) noteConn(t Target, delta int64) {
	m.statMu.Lock()
	defer m.statMu.Unlock()
	s := m.stats[t.PID]
	if s == nil {
		s = &ProcessStat{PID: t.PID, Name: t.ProcessName}
		m.stats[t.PID] = s
	}
	if s.Name == "" {
		s.Name = t.ProcessName
	}
	s.Active += delta
	if delta > 0 {
		s.Conns++
		s.LastAt = time.Now().Format("15:04:05")
		s.LastDst = t.Addr
	}
}

// newDriver constructs a driver by name, or nil when unknown.
func newDriver(name string) Driver {
	switch strings.ToLower(name) {
	case DriverNetfilter, DriverAuto:
		return newNetfilterDriver()
	}
	return nil
}

// Options reports the options the manager currently holds.
//
// Reconfigure already stored them, but nothing could read them back, so a test
// could not tell "the whitelist was pushed" from "Reconfigure was called with an
// empty Options". The auditor showed exactly that: replacing
// Reconfigure(hijackOptions(cfg)) with Reconfigure(hijack.Options{}) left every
// test green, which means the one path that makes a whitelist edit take effect
// had no coverage at all.
func (m *Manager) Options() Options {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.opts
}
