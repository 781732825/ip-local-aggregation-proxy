package pool

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"sync"
	"time"

	"ipproxy/internal/config"
	"ipproxy/internal/source"
)

// Kind says where an entry came from, which decides whether it expires and which
// pool mode may select it.
type Kind string

const (
	// KindDynamic is a short-lived IP from an extraction source: it expires, it
	// is billed per lease, and it is the whole reason this program exists.
	KindDynamic Kind = "dynamic"
	// KindFixed is an operator-supplied proxy that stays valid until its health
	// says otherwise. Fixed entries have no TTL, so `expireEntries` must skip
	// them -- otherwise the zero ExpireAt reads as "expired in year 1" and the
	// whole fixed pool would be deleted on the first tick.
	KindFixed Kind = "fixed"
)

// State is the lifecycle state of a pool entry.
type State string

const (
	StateFresh  State = "fresh"
	StateActive State = "active"
	StateBad    State = "bad"
)

// stickyFailureMemory is how long a failed upstream is avoided when deciding
// whether an existing sticky/per-client lease may be reused.
const stickyFailureMemory = 5 * time.Minute

// rotateMemory is how long a manually rotated-away IP stays deprioritised.
const rotateMemory = 30 * time.Second

// Errors returned by Acquire.
var (
	ErrDegraded  = errors.New("代理池不可用（提取持续失败）")
	ErrExhausted = errors.New("代理池已空（没有可用上游代理）")
	ErrCostCap   = errors.New("已达到计费上限")
	// ErrFixedPoolEmpty is ErrExhausted's sibling for the one situation where "retry in
	// a moment" is false advice: 仅固定 mode with nothing importable.
	//
	// The distinction is not cosmetic. In fixed_only, shouldRefill is hard-wired off (a
	// refill would buy dynamic IPs the mode forbids selecting), so nothing can arrive on
	// its own -- the operator has to import a proxy or change the mode. Reporting that as
	// ErrExhausted told clients "可能已全部失效或正在补货，请稍后重试", where every clause
	// was wrong: nothing is refilling, there is no "later", and retrying fails forever.
	ErrFixedPoolEmpty = errors.New("固定池为空（仅固定模式不会自动补货，请导入固定代理或切换选池模式）")
)

// Entry is one upstream proxy plus its health record.
type Entry struct {
	Proxy source.Proxy
	// Kind is dynamic or fixed. Selection filters on it; expiration does not
	// apply to fixed entries.
	Kind       Kind
	State      State
	Attempts   int
	OK         int
	Fails      int
	LatencyEWM time.Duration
	LastError  string
	LastUsed   time.Time
	ExpireAt   time.Time
	CooldownTo time.Time
	CreatedAt  time.Time
	// Gen is the extraction batch this IP belongs to.
	Gen int64
	// lastFailAt is when the most recent data-path failure was recorded.
	//
	// Needed so a checker verdict can be compared against it: see SetFixed. Zero means
	// "never failed", which makes any verdict newer.
	lastFailAt time.Time
	// seq gives a deterministic creation order so candidate selection and
	// round-robin rotation never depend on Go's randomised map iteration.
	seq    uint64
	UsedBy string // last client key that leased it (informational)
	InUse  int    // live grant count
}

// Lease is a grant to use one upstream proxy for one logical client connection.
type Lease struct {
	ID         uint64
	Proxy      source.Proxy
	ClientKey  string
	AcquiredAt time.Time
	ExpiresAt  time.Time

	refs     int
	entryKey string
	mode     string
}

// Counters are the cost/visibility numbers shown in the panel.
type Counters struct {
	LeasesTotal  int64   `json:"leases_total"`
	LeasesToday  int64   `json:"leases_today"`
	LeasesHour   int64   `json:"leases_this_hour"`
	Success      int64   `json:"success"`
	Fail         int64   `json:"fail"`
	Retries      int64   `json:"retries"`
	FetchOK      int64   `json:"fetch_ok"`
	FetchFail    int64   `json:"fetch_fail"`
	SuccessRatio float64 `json:"success_ratio"`
	P50DialMs    int64   `json:"p50_dial_ms"`
	P95DialMs    int64   `json:"p95_dial_ms"`
	Degraded     bool    `json:"degraded"`
	LastFetchErr string  `json:"last_fetch_err"`
	LastFetchAt  string  `json:"last_fetch_at"`
}

// EntryView is the panel projection of one entry.
type EntryView struct {
	// Kind is dynamic or fixed; the pool page splits its two tabs on it.
	Kind      string `json:"kind"`
	Addr      string `json:"addr"`
	Scheme    string `json:"scheme"`
	Source    string `json:"source"`
	State     string `json:"state"`
	OK        int    `json:"ok"`
	Fails     int    `json:"fails"`
	Attempts  int    `json:"attempts"`
	LatencyMs int64  `json:"latency_ms"`
	LastError string `json:"last_error"`
	ExpiresIn int64  `json:"expires_in_secs"`
	Cooldown  int64  `json:"cooldown_secs"`
	UsedBy    string `json:"used_by"`
}

// LeaseView is the panel projection of one lease.
type LeaseView struct {
	ID        uint64 `json:"id"`
	Addr      string `json:"addr"`
	Scheme    string `json:"scheme"`
	ClientKey string `json:"client_key"`
	Refs      int    `json:"refs"`
	ExpiresIn int64  `json:"expires_in_secs"`
}

// Snapshot is a read-only view for the admin panel.
type Snapshot struct {
	Rotation string `json:"rotation"`
	// Mode is the active pool mode (fixed_first / dynamic_first / fixed_only /
	// dynamic_only).
	//
	// Declared because the panel reads pool.mode in two places -- the sidebar status
	// line and the overview card -- and both rendered an empty string for as long as
	// this field did not exist. The client was reading a key the server never sent,
	// which no test caught because JSON decoding to a typed struct silently ignores
	// absent keys.
	Mode     string `json:"mode"`
	Degraded bool   `json:"degraded"`
	// Availability summarises whether a request can be served right now:
	// ok | low | empty | degraded. The panel shows a banner on empty/degraded,
	// because "the pool is empty" is the one condition an operator must see
	// without reading counters.
	Availability string      `json:"availability"`
	UptimeSecs   int64       `json:"uptime_secs"`
	Counters     Counters    `json:"counters"`
	Entries      []EntryView `json:"entries"`
	Leases       []LeaseView `json:"leases"`
	Fresh        int         `json:"fresh"`
	Bad          int         `json:"bad"`
	Config       SnapshotCfg `json:"config"`
	// Refill explains why the pool is or is not replenishing. Embedded here rather
	// than only on /api/pool because the panel's banner is driven by /api/overview;
	// without it the banner had a title and an empty reason.
	Refill RefillStatus `json:"refill"`
	// Contention shows how many callers are queued behind the pool right now.
	Contention Contention `json:"contention"`
}

// Contention is the queueing picture at the moment of the snapshot.
//
// Reporting, not enforcing. Nothing in the pool throttles on these numbers: the
// decision about how much concurrency a machine should allow belongs to the operator,
// and any limit invented here would be wrong somewhere. What was missing was the
// ability to SEE the queue at all.
type Contention struct {
	// Waiting is the number of callers inside Acquire with no entry to lease.
	Waiting int `json:"waiting"`
	// LeasesInUse is how many entries are currently granted to a caller.
	LeasesInUse int `json:"leases_in_use"`
	// Selectable is what those callers are competing for.
	Selectable int `json:"selectable"`
}

// SnapshotCfg exposes the pool settings the panel is meant to show alongside the
// live counters.
//
// Every field here is filled in Snapshot. Seven used to be declared and left at
// zero -- including three dial fields that already appear verbatim in
// GET /api/settings -- so a client reading this block saw 0 for caps it had
// configured to 7 and could not tell a working limit from a missing one. The dial
// fields were removed rather than duplicated: the pool has no dial config, wiring
// one in would have meant threading config.Dial through pool.New for a copy of
// data that already has an authoritative home.
type SnapshotCfg struct {
	LowWatermark int   `json:"low_watermark"`
	Batch        int   `json:"batch"`
	TTLSecs      int64 `json:"ttl_secs"`
	// Cost caps, so the panel can show how close the pool is to them instead of
	// the operator only discovering the cap from a 502.
	MaxLeasesPerHour int    `json:"max_leases_per_hour"`
	MaxLeasesPerDay  int    `json:"max_leases_per_day"`
	RefreshMode      string `json:"refresh_mode"`
	TunnelIdleMS     int64  `json:"tunnel_idle_ms"`
}

// RefillStatus explains why the pool is or is not replenishing.
//
// The panel previously had only last_fetch_at / last_fetch_err, which cannot
// distinguish "nothing to fetch because the pool is full" from "fetching is being
// skipped for a reason the operator should fix". An empty pool with a healthy
// source and an empty pool with a misconfigured source looked identical.
type RefillStatus struct {
	// Usable is the mode-aware count of entries a request could be given.
	Usable int `json:"usable"`
	// LowWatermark is the configured threshold that triggers a top-up.
	LowWatermark int `json:"low_watermark"`
	// Empty is Usable == 0.
	Empty bool `json:"empty"`
	// Fetching is true while a refill is in flight.
	Fetching bool `json:"fetching"`
	// NextAllowedInMS is how long until the pacing window opens; 0 means now.
	NextAllowedInMS int64 `json:"next_allowed_in_ms"`
	// SkipReason names the reason a refill is not happening, empty when none.
	// One of: fixed_only, no_sources, degraded, fetching, min_interval, expiring, "".
	//
	// min_interval only ever appears while Usable > 0. An empty pool bypasses the
	// pacing window on purpose (that refill is the self-healing path), so reporting
	// "throttled" exactly when the pool is empty would be a lie in the one situation
	// the operator is trying to diagnose.
	//
	// fixed_only reports itself rather than staying empty: refills never happen in
	// that mode, and an empty reason next to an empty pool is the least helpful
	// possible state.
	SkipReason string `json:"skip_reason"`
	// Degraded mirrors the pool's degraded flag.
	Degraded bool `json:"degraded"`
}

// Pool is the in-memory proxy pool.
type Pool struct {
	cfg  config.Pool
	cost config.Cost
	// sources is guarded by mu because the console can replace it live. It used
	// to be written once in New and only read, which is why changing a source URL
	// required a restart; making it hot means every reader must hold the lock.
	sources []source.Source
	// mode is one of config.PoolMode*. Guarded by mu: the panel switches it
	// without a restart.
	mode string
	// fixedSeen remembers the fixed keys currently installed, so SetFixed can
	// tell an update from an insert and can retire the ones that disappeared.
	fixedSeen map[string]struct{}
	log       *slog.Logger

	mu      sync.Mutex
	entries map[string]*Entry // key = scheme://addr
	leases  map[uint64]*Lease
	sticky  *Lease
	clients map[string]*Lease
	nextID  uint64
	nextSeq uint64
	// rotatedAway remembers entries the operator just rotated away from, so the
	// very next Acquire picks a different IP without marking it unhealthy.
	rotatedAway map[string]time.Time
	rr          int

	degraded  bool
	fetching  bool
	lastFetch time.Time
	consecErr int
	// refillBackoff is the next time a refill may be attempted while degraded.
	//
	// Degraded used to have no time limit and no backoff: shouldRefill did not check
	// it at all, so a failing source was re-queried on every 500ms tick (measured
	// 2 req/s). The obvious fix -- skip refills while degraded -- would have been
	// worse: a successful refill is the ONLY thing that clears the flag, so the pool
	// would stay dead until a restart or a manual button press.
	//
	// Backoff threads that needle: keep refilling (recovery stays possible) but
	// exponentially less often, capped at refill.degraded_max_backoff.
	refillBackoff time.Time

	// counters
	leasesTotal  int64
	succ         int64
	fail         int64
	retries      int64
	fetchOK      int64
	fetchFail    int64
	dayKey       string
	dayCount     int64
	hourKey      int
	hourCount    int64
	lastFetchAt  time.Time
	lastFetchEr  string
	totalFetched int

	latency []int64 // recent dial latencies, ms

	// generation state, see generation.go
	refresh      refreshCfg
	gen          int64
	genExpire    time.Time
	genFetching  bool
	genNextReady bool
	genWaiters   int
	// acquireWaiters counts callers currently blocked inside Acquire with no entry
	// to lease. Purely observability: nothing reads it to make a decision.
	//
	// It exists because the pool could be saturated with queueing requests and the
	// panel showed only "entries: 3" -- the operator had no way to tell "one slow
	// request" from "forty clients piling up behind three dead IPs". Both look like
	// slow traffic from the outside.
	acquireWaiters int

	notify chan struct{}
	start  time.Time

	// onSuspectFixed is told when a FIXED entry has failed on the data path enough
	// times that "the proxy is bad" and "the target is unreachable through it" are
	// worth telling apart by an actual probe.
	//
	// A callback rather than the pool probing directly: probing needs the checker, the
	// config and the metadata store, none of which the pool knows about. It is invoked
	// without p.mu held and on its own goroutine, because the check opens real sockets
	// and can take seconds.
	onSuspectFixed func(poolKey, addr, scheme string)

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

// SetSuspectHandler installs the callback described on Pool.onSuspectFixed.
//
// Wired after construction because it needs the console, which is built after the pool.
func (p *Pool) SetSuspectHandler(fn func(poolKey, addr, scheme string)) {
	p.mu.Lock()
	p.onSuspectFixed = fn
	p.mu.Unlock()
}

// New builds a pool. Call Start to begin background refilling.
func New(cfg config.Pool, cost config.Cost, srcs []source.Source, log *slog.Logger) *Pool {
	ctx, cancel := context.WithCancel(context.Background())
	return &Pool{
		cfg:     cfg,
		cost:    cost,
		sources: srcs,
		log:     log,
		// Seed the refresh policy with the same defaults SetRefresh applies.
		// Without this the zero value reports refresh_mode "" to the panel until
		// the caller happens to call SetRefresh -- an observable invalid state
		// that only looks fine because main() always does. Same reasoning as the
		// snapshot fields: a zero must never be indistinguishable from "unset".
		refresh: refreshCfg{mode: "prefetch", generationTTL: 60 * time.Second},
		// fixed_first is the cheapest default and matches config.Default(); the
		// pool must not start in a mode the settings page never chose.
		mode:        config.PoolModeFixedFirst,
		fixedSeen:   map[string]struct{}{},
		entries:     map[string]*Entry{},
		leases:      map[uint64]*Lease{},
		clients:     map[string]*Lease{},
		latency:     make([]int64, 0, 512),
		rotatedAway: map[string]time.Time{},
		notify:      make(chan struct{}),
		start:       time.Now(),
		ctx:         ctx,
		cancel:      cancel,
	}
}

// cfgLocked returns a copy of the live config. Callers must hold p.mu.
//
// A copy, not a pointer, and that is the point. It used to return &p.cfg, which made
// every "p.cfgLocked().Field" read look legitimate while carrying an unwritten
// precondition: configure writes the same struct under the lock, so a caller that had
// forgotten to take it was racing with no compiler complaint. One such caller existed
// (Refill, reading Refill.Batch inside its fetch loop) and -race only caught it once a
// test forced Configure and Refill to overlap.
//
// Returning a value makes the escape impossible: the copy cannot be written through,
// and reading it is safe for exactly as long as the lock is held -- which is what the
// name claims.
func (p *Pool) cfgLocked() config.Pool { return p.cfg }

// Configure swaps the pool's settings at runtime.
//
// It replaces the whole config.Pool, not a hand-picked subset. The earlier comment
// claimed the opposite ("only the subset the console exposes is taken from cfg") and
// was wrong: the assignment was always the whole struct. That is the correct behaviour
// anyway -- callers pass a value derived from the live config, so anything omitted
// would be a field the caller deliberately restored -- but a comment that describes
// code the file does not contain is worse than no comment, because the next change is
// written against it.
//
// Entries already in the pool keep their own deadline; the next acquisition and
// the next refill use the new values. Settings that require rebinding listeners
// are reported by the caller, not here.
func (p *Pool) Configure(cfg config.Pool) {
	p.mu.Lock()
	p.cfg = cfg
	p.signalLocked()
	p.mu.Unlock()
}

// Settings reports the live tunables the panel can change.
//
// A getter is needed to prove that pushSettings actually delivered them; without
// one the only observable was indirect behaviour, so a missing Configure call
// looked identical to a working one.
func (p *Pool) Settings() (rotation string, rotateBeforeExpiry, tunnelIdle, maxLifetime time.Duration) {
	p.mu.Lock()
	defer p.mu.Unlock()
	c := p.cfgLocked()
	return c.Rotation, c.RotateBeforeExpiry.Duration, c.TunnelIdle.Duration, c.MaxConnectionLifetime.Duration
}

// CostCapPerHour reports the hourly billing cap (0 = unlimited).
func (p *Pool) CostCapPerHour() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.cost.MaxLeasesPerHour
}

// RefreshMode reports the active generation policy.
func (p *Pool) RefreshMode() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.refresh.mode
}

// SetCost updates the billing caps at runtime.
func (p *Pool) SetCost(c config.Cost) {
	p.mu.Lock()
	p.cost = c
	p.signalLocked()
	p.mu.Unlock()
}

// sourceProxy lets generation.go refer to source.Proxy without importing it.
type sourceProxy = source.Proxy

// Start launches the background refill/rotation loop.
func (p *Pool) Start() {
	p.wg.Add(1)
	go p.loop()
}

// Stop shuts the loop down.
func (p *Pool) Stop() {
	p.cancel()
	p.wg.Wait()
}

// Sources returns the compiled extraction sources.
//
// Guarded because SetSources can replace the slice while a refill is running; an
// unguarded read here would be a genuine data race, not a theoretical one.
func (p *Pool) Sources() []source.Source {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.sources
}

// SetSources swaps the extraction sources at runtime.
//
// This is what makes a source edit in the console take effect without a restart.
// Before it existed, a changed URL/timeout/parse rule was rejected on reload with
// "sources 改动需要重启进程后生效", which turned a panel field into a half-feature.
//
// In-flight refills keep the slice they started with (they hold a local copy), so
// the swap never leaves a half-updated source list in one batch.
func (p *Pool) SetSources(srcs []source.Source) {
	p.mu.Lock()
	p.sources = srcs
	// Clearing lastFetch lets the next Acquire refill immediately: otherwise the
	// operator fixes a broken source URL and the pool keeps refusing to fetch for
	// up to min_interval, which reads as "the fix did not work".
	p.lastFetch = time.Time{}
	p.signalLocked()
	p.mu.Unlock()
}

// SetMode switches the fixed/dynamic priority at runtime.
func (p *Pool) SetMode(mode string) {
	p.mu.Lock()
	p.mode = mode
	// The lease bindings were chosen under the old mode. Dropping them means the
	// next request actually obeys the new setting instead of inheriting a lease
	// that the old mode handed out.
	p.sticky = nil
	p.clients = map[string]*Lease{}
	p.signalLocked()
	p.mu.Unlock()
}

// Mode reports the active pool mode.
func (p *Pool) Mode() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.mode
}

// FixedProxy is one operator-supplied upstream, as the pool needs it.
//
// Declared here rather than importing the fixed package so the pool has no
// dependency on file parsing or the store.
type FixedProxy struct {
	Addr   string
	Scheme string
	User   string
	Pass   string
	// Disabled entries stay in the file but are never selected. The pool keeps
	// them so the panel can list and re-enable them without re-reading the file.
	Disabled bool
	// Healthy reports that the fixed-pool checker's latest verdict on this proxy was
	// a pass. Disabled still takes precedence, because an operator's explicit "off"
	// is not something a probe may override.
	Healthy bool
	// HealthyAt is when that verdict was reached, in unix seconds; 0 means no verdict.
	//
	// The timestamp is what makes the verdict usable. Only "Healthy" cannot tell "the
	// checker just proved this works" from "the database row has said ok for an hour",
	// and SetFixed runs on every unrelated settings save and every 30s file flush --
	// so clearing the failure counters on a bare bool would erase a live
	// consecutive-failure count several times a minute and quietly disable
	// health.max_fails for the whole fixed pool.
	//
	// With a time, the pool can apply the rule the panel promises: a pass newer than
	// the last data-path failure wins. Anything older is stale information and must
	// not resurrect a proxy that has been failing since.
	HealthyAt int64
}

// SetFixed replaces the whole fixed-pool entry set.
//
// Health counters for a key that survives the swap are preserved: a routine file
// flush must not reset the failure count that decides whether that proxy is about
// to be retired. Entries that vanish from the set are dropped along with their
// leases, so a proxy the operator deleted cannot keep serving traffic.
func (p *Pool) SetFixed(list []FixedProxy) {
	now := time.Now()
	p.mu.Lock()
	defer p.mu.Unlock()

	incoming := make(map[string]FixedProxy, len(list))
	for _, f := range list {
		if f.Addr == "" {
			continue
		}
		if f.Scheme == "" {
			f.Scheme = "http"
		}
		incoming[fixedKey(f.Scheme, f.Addr)] = f
	}

	// Retire entries that are no longer in the file.
	for k := range p.fixedSeen {
		if _, still := incoming[k]; still {
			continue
		}
		if p.sticky != nil && p.sticky.entryKey == k {
			p.dropLeaseLocked(p.sticky)
			p.sticky = nil
		}
		// Collect first, then drop: dropLeaseLocked mutates p.leases.
		var doomed []*Lease
		for _, l := range p.leases {
			if l.entryKey == k {
				doomed = append(doomed, l)
			}
		}
		for _, l := range doomed {
			p.dropLeaseLocked(l)
		}
		delete(p.entries, k)
		delete(p.fixedSeen, k)
	}

	for k, f := range incoming {
		e, exists := p.entries[k]
		if exists && e.Kind == KindFixed {
			// Keep health, refresh the connection details and the disabled flag.
			e.Proxy.User = f.User
			e.Proxy.Pass = f.Pass
			if f.Disabled {
				e.State = StateBad
				if e.CooldownTo.IsZero() {
					e.CooldownTo = now.Add(stickyFixedDisable)
				}
				// A disabled entry ignores the checker entirely: an operator's explicit
				// "off" outranks any probe.
				continue
			}
			// A passing verdict NEWER than the last data-path failure wins, and it
			// clears the counters rather than only the state.
			//
			// Clearing only the state was the bug: the entry reappeared as "fresh"
			// while its Fails stayed at the threshold, so the very next hiccup retired
			// it again. The panel simultaneously showed "ok, 120ms" from the checker
			// and "上游全部不可用" from the data path, and neither side could be
			// reconciled from the other.
			//
			// Comparing timestamps is what keeps the fix from being worse than the
			// bug: SetFixed runs on every settings save and every file flush, so
			// "Healthy" alone would wipe a real failure count several times a minute.
			if f.Healthy && f.HealthyAt > 0 &&
				(e.lastFailAt.IsZero() || f.HealthyAt >= e.lastFailAt.Unix()) {
				e.State = StateFresh
				e.Fails = 0
				e.CooldownTo = time.Time{}
				e.LastError = ""
				continue
			}
			if e.State == StateBad && !e.CooldownTo.After(now) {
				// Cooldown elapsed: give it another chance, but keep the failure
				// history so a proxy that fails every time is still retired.
				e.State = StateFresh
			}
			continue
		}
		p.nextSeq++
		entry := &Entry{
			Proxy: source.Proxy{
				Addr:   f.Addr,
				Scheme: f.Scheme,
				Source: "fixed",
				User:   f.User,
				Pass:   f.Pass,
			},
			Kind:      KindFixed,
			State:     StateFresh,
			CreatedAt: now,
			seq:       p.nextSeq,
		}
		if f.Disabled {
			entry.State = StateBad
			entry.CooldownTo = now.Add(stickyFixedDisable)
		}
		p.entries[k] = entry
		p.fixedSeen[k] = struct{}{}
	}
	p.signalLocked()
}

// stickyFixedDisable is how long a disabled fixed entry stays unselectable from
// the moment the pool learns about it.
//
// A fixed proxy has no TTL, so "disabled" cannot be expressed as a short expiry.
// Reusing the cooldown field keeps one mechanism (State==Bad && now<CooldownTo)
// for both "failed recently" and "switched off", which is why selection needs no
// special case for the operator-disabled state.
const stickyFixedDisable = 100 * 365 * 24 * time.Hour

func fixedKey(scheme, addr string) string { return scheme + "://" + addr }

func (p *Pool) loop() {
	defer p.wg.Done()
	t := time.NewTicker(500 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-p.ctx.Done():
			return
		case <-t.C:
		}
		p.proactiveRotate()
		p.generationTick()
		if p.shouldRefill() {
			fctx, cancel := context.WithTimeout(p.ctx, 15*time.Second)
			_ = p.Refill(fctx)
			cancel()
		}
	}
}

// shouldRefill is the background loop's refill decision, extracted so it can be
// tested directly.
//
// It was inline in the loop, and the test for the "empty pool must not be skipped"
// fix had to reproduce the expression itself -- which meant a mutant that restored
// the skip still passed the test. Calling the real function is the only way that
// test can fail when the behaviour regresses.
func (p *Pool) shouldRefill() bool {
	p.mu.Lock()
	defer p.mu.Unlock()

	// fixed_only never selects a dynamic entry, so a refill there buys IPs that can
	// never be used -- while still calling the provider's extraction API. The mode's
	// whole promise is "not one request billed"; before this check the loop refilled
	// whenever the FIXED pool was below the watermark, which it always is on a fresh
	// install. Measured: five billed Fetches for a pool that could not use any of them.
	if p.mode == config.PoolModeFixedOnly {
		return false
	}
	// Degraded: retry, but exponentially less often. See refillBackoff.
	if p.degraded && time.Now().Before(p.refillBackoff) {
		return false
	}
	usables := p.selectableLocked()
	// Skipping near the generation boundary avoids paying for IPs that would
	// expire in seconds -- but that reasoning only applies when there is stock to
	// waste. On an empty pool the skip delayed recovery by up to 2s while there
	// was nothing to protect.
	skip := usables > 0 && p.generationExpiringSoonLocked(2*time.Second)
	watermark := p.cfgLocked().Refill.LowWatermark
	return usables < watermark && !skip
}

// proactiveRotate drops an expiring sticky lease so the next connection picks a
// fresher IP.
//
// The rotation only happens when a younger IP actually exists. Under the
// generation model every IP in a batch expires at the same instant, so rotating
// purely because "this one is about to expire" would throw away a working IP and
// immediately re-acquire an identical one -- an infinite churn loop that also
// spams the log every tick.
func (p *Pool) proactiveRotate() {
	p.mu.Lock()
	c := p.cfgLocked()
	margin := c.RotateBeforeExpiry.Duration
	mode := c.Rotation
	p.mu.Unlock()
	if margin <= 0 || mode != "sticky" {
		p.expireEntries()
		return
	}
	p.mu.Lock()
	dropped := false
	if l := p.sticky; l != nil && time.Until(l.ExpiresAt) <= margin {
		if p.hasYoungerEntryLocked(l.ExpiresAt, margin) {
			p.sticky = nil
			if e, ok := p.entries[l.entryKey]; ok && e.State == StateActive {
				e.State = StateFresh
			}
			p.dropLeaseLocked(l)
			dropped = true
		}
	}
	p.mu.Unlock()
	if dropped {
		p.log.Info("粘滞出口即将到期且池中有更新的 IP，已标记换新", "margin", margin.String())
	}
	p.expireEntries()
}

// hasYoungerEntryLocked reports whether any usable entry outlives cutoff by at
// least margin, i.e. whether rotating away from the current lease buys any extra
// lifetime. Must be called with p.mu held.
func (p *Pool) hasYoungerEntryLocked(cutoff time.Time, margin time.Duration) bool {
	now := time.Now()
	want := cutoff.Add(margin)
	for _, e := range p.entries {
		// A fixed entry has no expiry, so it can never be "younger" in the sense
		// this predicate means (will still be alive later). Counting it would let a
		// proactive rotation churn the dynamic lease for no extra lifetime.
		if e.Kind == KindFixed || now.After(e.ExpireAt) {
			continue
		}
		if e.State == StateBad && now.Before(e.CooldownTo) {
			continue
		}
		if e.ExpireAt.After(want) {
			return true
		}
	}
	return false
}

// expireEntries retires entries whose TTL elapsed.
func (p *Pool) expireEntries() {
	now := time.Now()
	var dropped []string
	p.mu.Lock()
	for k, e := range p.entries {
		// Fixed entries never expire: they have no TTL, and an operator-supplied
		// proxy disappears only by being removed from the file or by its health.
		if e.Kind == KindFixed {
			continue
		}
		if !e.ExpireAt.IsZero() && now.After(e.ExpireAt) {
			if p.sticky != nil && p.sticky.entryKey == k {
				p.dropLeaseLocked(p.sticky)
				p.sticky = nil
			}
			var doomed []*Lease
			for _, l := range p.leases {
				if l.entryKey == k {
					doomed = append(doomed, l)
				}
			}
			for _, l := range doomed {
				p.dropLeaseLocked(l)
			}
			delete(p.entries, k)
			dropped = append(dropped, e.Proxy.Addr)
		}
	}
	if len(dropped) > 0 {
		p.signalLocked()
	}
	p.mu.Unlock()
	for _, a := range dropped {
		p.log.Debug("上游代理到期下线", "addr", a)
	}
}

func (p *Pool) signalLocked() {
	close(p.notify)
	p.notify = make(chan struct{})
}

func (p *Pool) usableLocked() int {
	now := time.Now()
	n := 0
	for _, e := range p.entries {
		if e.Kind != KindFixed && now.After(e.ExpireAt) {
			continue
		}
		if e.State == StateBad && now.Before(e.CooldownTo) {
			continue
		}
		n++
	}
	return n
}

// selectableLocked counts the entries pickLocked could actually return right now.
//
// This is NOT usableLocked. usableLocked ignores the pool mode, so in fixed_only
// with an empty fixed pool and a full dynamic pool it reports a healthy count
// while pickLocked returns nothing -- and Acquire used to consult the healthy
// count, decide "there is stock, keep waiting", and sit there for the whole
// acquire_timeout before failing. That stall is what this function removes.
//
// Must be called with p.mu held.
func (p *Pool) selectableLocked() int {
	now := time.Now()
	fixed := p.countKindLocked(KindFixed, now)
	dynamic := p.countKindLocked(KindDynamic, now)

	// Mirrors applyModeLocked exactly. Keeping the two in step matters: this
	// function exists to predict what pickLocked will do, and a prediction that is
	// merely "usually right" reintroduces the stall it was written to remove.
	switch p.mode {
	case config.PoolModeFixedOnly:
		return fixed
	case config.PoolModeDynamicOnly:
		return dynamic
	case config.PoolModeDynamicFirst:
		if dynamic > 0 {
			return dynamic
		}
		return fixed
	default: // fixed_first and anything unrecognised
		if fixed > 0 {
			return fixed
		}
		return dynamic
	}
}

// selectableEntryLocked reports whether one entry is currently selectable at all,
// before the pool-mode split. Must be called with p.mu held.
func (p *Pool) selectableEntryLocked(e *Entry, now time.Time) bool {
	if e.Kind != KindFixed && now.After(e.ExpireAt) {
		return false
	}
	if e.State == StateBad && now.Before(e.CooldownTo) {
		return false
	}
	return true
}

// countKindLocked counts selectable entries of one kind. Must hold p.mu.
func (p *Pool) countKindLocked(k Kind, now time.Time) int {
	n := 0
	for _, e := range p.entries {
		if e.Kind == k && p.selectableEntryLocked(e, now) {
			n++
		}
	}
	return n
}

// ErrRefillThrottled is returned when another refill is in flight or the
// min_interval pacing window has not elapsed yet. It is not a failure.
var ErrRefillThrottled = errors.New("补货被限频跳过")

// Refill fetches one batch, respecting refill.min_interval.
func (p *Pool) Refill(ctx context.Context) error {
	p.mu.Lock()
	if p.fetching {
		p.mu.Unlock()
		return ErrRefillThrottled
	}
	// min_interval paces top-ups of a pool that still has stock. An empty pool is
	// the opposite situation: the once-a-second refill there is the self-healing
	// path, not waste, and applying the pacing window to it delayed recovery by up
	// to min_interval for no benefit. The fetching gate above is kept, so a
	// burst of requests still collapses into one provider call.
	empty := p.selectableLocked() == 0
	if !empty {
		if wait := time.Until(p.lastFetch.Add(p.cfgLocked().Refill.MinInterval.Duration)); wait > 0 {
			p.mu.Unlock()
			return ErrRefillThrottled
		}
	}
	p.fetching = true
	p.mu.Unlock()

	defer func() {
		p.mu.Lock()
		p.fetching = false
		p.lastFetch = time.Now()
		p.signalLocked()
		p.mu.Unlock()
	}()

	// Snapshot the source list once, under the lock: SetSources may replace it
	// mid-refill, and each batch must use one coherent list rather than half of
	// each. The sources slice used to be immutable so this was a plain read.
	p.mu.Lock()
	srcs := p.sources
	p.mu.Unlock()

	if len(srcs) == 0 {
		return errors.New("没有可用的提取源")
	}

	// The batch size is read ONCE, under the lock, before the first fetch.
	//
	// It used to be read inside the loop via cfgLocked(), which takes no lock of its
	// own -- the "Locked" suffix is a promise, not a mechanism -- so every iteration
	// raced a concurrent Configure. -race flagged it as a write in Configure against a
	// read here. Taking the value up front also means one refill uses one batch size,
	// which is what the source-list snapshot below already does for the same reason.
	p.mu.Lock()
	batch := p.cfg.Refill.Batch
	p.mu.Unlock()

	var lastE error
	for _, src := range srcs {
		proxies, err := src.Fetch(ctx, batch)
		if err != nil {
			lastE = err
			p.mu.Lock()
			p.fetchFail++
			p.mu.Unlock()
			p.log.Warn("提取失败", "source", src.Name(), "err", err.Error())
			continue
		}
		added := p.addProxies(proxies)
		p.mu.Lock()
		p.consecErr = 0
		p.degraded = false
		p.refillBackoff = time.Time{}
		p.fetchOK++
		p.lastFetchAt = time.Now()
		p.lastFetchEr = ""
		p.totalFetched += added
		p.signalLocked()
		p.mu.Unlock()
		p.log.Info("提取成功", "source", src.Name(), "got", len(proxies), "new", added,
			"usable", p.usable())
		return nil
	}

	p.mu.Lock()
	p.consecErr++
	becameDegraded := false
	if p.consecErr >= p.cfgLocked().Refill.MaxConsecutiveFailures && !p.degraded {
		p.degraded = true
		becameDegraded = true
	}
	// Back off once failing repeatedly. Doubling from the configured base, capped:
	// a source that is down for hours must not be polled every 500ms, but must not
	// be abandoned either -- a successful refill is the only exit from degraded.
	if p.degraded {
		rc := p.cfgLocked().Refill
		base := rc.DegradedBackoff.Duration
		if base <= 0 {
			base = 2 * time.Second
		}
		cap := rc.DegradedMaxBackoff.Duration
		if cap <= 0 {
			cap = 30 * time.Second
		}
		over := p.consecErr - rc.MaxConsecutiveFailures
		if over < 0 {
			over = 0
		}
		// Shift by at most 20 to keep the shift cheap and avoid overflow; base<<20
		// is far past any sane cap already.
		if over > 20 {
			over = 20
		}
		wait := base << uint(over)
		if wait > cap || wait <= 0 {
			wait = cap
		}
		p.refillBackoff = time.Now().Add(wait)
	}
	if lastE != nil {
		p.lastFetchEr = lastE.Error()
		p.lastFetchAt = time.Now()
		p.signalLocked()
	}
	p.mu.Unlock()
	if becameDegraded {
		p.log.Error("代理池进入 degraded：连续提取失败", "consecutive", p.consecErr)
	}
	// Unreachable by construction: len(srcs) > 0 above guarantees the loop ran at least
	// once, and each iteration either returns nil or assigns lastE. Kept as a nil guard so
	// a future change cannot make Refill return (nil, nil), which Acquire would treat as
	// success with an empty pool.
	if lastE == nil {
		lastE = errors.New("提取没有返回任何结果")
	}
	return lastE
}

func (p *Pool) addProxies(list []source.Proxy) int {
	now := time.Now()
	added := 0
	p.mu.Lock()
	gen := p.stampBatchLocked(list, now)
	// Snapshot the two TTL knobs once, under the lock. Reading them per entry through
	// cfgLocked() was the same unlocked-escape pattern the copy return type now makes
	// impossible; this is simply the cheap version of the same fix.
	ttlDefault := p.cfg.TTL.Default.Duration
	ttlMargin := p.cfg.TTL.SafetyMargin.Duration
	maxEntries := p.cfg.MaxEntries
	skipped := 0
	for _, px := range list {
		k := px.Key()
		if e, ok := p.entries[k]; ok {
			if px.ExpireAt.After(e.ExpireAt) {
				e.ExpireAt = px.ExpireAt
			}
			if e.State == StateBad && !now.Before(e.CooldownTo) {
				e.State = StateFresh
				e.Fails = 0
				delete(p.entries, k) // recreate below for a clean slate
			} else {
				continue
			}
		}
		// Two independent caps, whichever is tighter wins:
		//
		//   pool.ttl.default   the operator's expectation for a single IP
		//   generation expiry  the batch as a whole expires together
		//
		// The generation is what implements "this batch is good for 60s", so it
		// usually wins; ttl.default still protects against a source that reports
		// an implausibly long lifetime.
		cap := now.Add(ttlDefault)
		if ttlMargin > 0 && time.Until(cap) > ttlMargin {
			cap = cap.Add(-ttlMargin)
		}
		if !p.genExpire.IsZero() && p.genExpire.Before(cap) {
			cap = p.genExpire
		}
		exp := px.ExpireAt
		if exp.IsZero() || exp.After(cap) {
			exp = cap
		}
		// Cap the pool. Refill.Batch is what we ASK a source for; this is what we
		// accept. A source that ignores ?num= (or one pointed at a full-list endpoint)
		// returns everything it has, and every row used to be kept -- a few thousand
		// entries turns each Snapshot into a full copy, once per second per open tab.
		//
		// New entries are refused, existing ones kept. Evicting the oldest would drop
		// exactly the entries that have already proved they work in favour of untested
		// ones, which is the wrong trade for a paid pool.
		if maxEntries > 0 && len(p.entries) >= maxEntries {
			skipped++
			continue
		}
		added++
		p.nextSeq++
		p.entries[px.Key()] = &Entry{Proxy: px, Kind: KindDynamic, State: StateFresh,
			ExpireAt: exp, CreatedAt: now, seq: p.nextSeq, Gen: gen}
	}
	if skipped > 0 {
		// Once per batch, not per entry: a misconfigured source would otherwise write one
		// log line per refused row, on every refill, forever.
		p.log.Warn("池内条目已达上限，本批多余的新 IP 已丢弃",
			"max_entries", maxEntries, "held", len(p.entries), "skipped", skipped,
			"hint", "提取源可能忽略了 num 参数，返回了完整列表；调大 pool.max_entries 或修正提取地址")
	}
	if added > 0 {
		p.signalLocked()
	}
	p.mu.Unlock()
	return added
}

// AcquireOpts tunes how a lease is chosen.
type AcquireOpts struct {
	// ClientKey identifies the caller (client source IP).
	ClientKey string
	// Exclude holds entry keys that must not be chosen (recently failed upstreams).
	Exclude map[string]bool
	// PreferScheme, when set and present in the pool, is tried first ("socks5").
	PreferScheme string
	// Distinct asks for an IP different from any already in use by this caller.
	Distinct bool
}

// Key is the pool key of the lease's upstream.
func Key(l *Lease) string {
	if l == nil {
		return ""
	}
	return l.entryKey
}

// Acquire grants a lease. exclude holds entry keys that must not be chosen
// (used by the dialer to avoid retrying a just-failed upstream).
func (p *Pool) Acquire(ctx context.Context, opts AcquireOpts) (*Lease, error) {
	p.mu.Lock()
	acquireTimeout := p.cfgLocked().AcquireTimeout.Duration
	p.mu.Unlock()
	deadline := time.Now().Add(acquireTimeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	// In strict mode a request that arrives after the generation expired has to
	// wait for the replacement batch. Prefetch mode never blocks here: it always
	// keeps a usable generation on hand.
	if err := p.awaitGeneration(ctx); err != nil {
		return nil, err
	}

	// refilled tracks whether this call already spent its one synchronous refill
	// budget. Without the flag a caller could loop back and refill again, turning
	// the bounded wait back into the unbounded one this rewrite removed.
	refilled := false

	// One timer for the whole call. Reset before each wait rather than
	// time.After, which allocated a fresh timer every poll -- 20 concurrent
	// clients on an empty pool meant hundreds of throwaway allocations.
	timer := time.NewTimer(acquirePollInterval)
	timer.Stop()
	defer timer.Stop()

	// Counted for the whole call rather than per wait: a caller that is in Acquire
	// without a lease is queued from its own point of view, even between polls.
	waiting := false
	defer func() {
		if !waiting {
			return
		}
		p.mu.Lock()
		p.acquireWaiters--
		p.mu.Unlock()
	}()

	for {
		p.mu.Lock()

		if err := p.costGateLocked(); err != nil {
			p.mu.Unlock()
			return nil, err
		}
		if !opts.Distinct {
			if l, ok := p.reuseLocked(opts.ClientKey, opts.Exclude); ok {
				p.mu.Unlock()
				return l, nil
			}
		}
		if e, ok := p.pickLocked(opts); ok {
			l := p.grantLocked(e, opts.ClientKey)
			p.mu.Unlock()
			return l, nil
		}

		// Nothing is selectable. Before waiting, decide whether waiting can
		// possibly help. This is the whole fix: the old code assumed "no entry
		// now" implies "an entry soon" and slept for acquire_timeout, which was
		// measured at 5.2s of client-visible waiting during which not a single
		// upstream connection was ever attempted.
		verdict := p.emptyVerdictLocked(deadline, refilled)
		ch := p.notify
		p.mu.Unlock()

		switch verdict {
		case verdictHopeless:
			// No sources, degraded, or the refill pacing window is longer than
			// what is left of the budget. Waiting cannot change the answer.
			return nil, p.emptyError()
		case verdictWaitForRefill:
			// A refill might succeed: run one, bounded by refillWaitBudget rather
			// than the whole acquire_timeout. Extraction is not billed, and the
			// background loop keeps retrying, so a short synchronous attempt
			// hands the client a fast answer instead of holding the connection
			// open on the provider's behalf.
			refilled = true
			budget := refillWaitBudget
			if left := time.Until(deadline); left < budget {
				budget = left
			}
			if budget <= 0 {
				return nil, p.emptyError()
			}
			fctx, cancel := context.WithTimeout(ctx, budget)
			err := p.Refill(fctx)
			cancel()
			if err == nil {
				continue
			}
			// A refill that failed (as opposed to being throttled because another
			// one is already running) means the extraction source itself is not
			// answering. Polling out the rest of the budget would just delay the
			// same answer: the background loop owns retrying, not this request.
			if !errors.Is(err, ErrRefillThrottled) {
				return nil, p.emptyError()
			}
		}

		if time.Now().After(deadline) {
			return nil, p.emptyError()
		}
		if !waiting {
			waiting = true
			p.mu.Lock()
			p.acquireWaiters++
			p.mu.Unlock()
		}

		// Wait for a state change, but never longer than what remains. A reused
		// timer rather than time.After: with 20 concurrent clients every poll used
		// to allocate a fresh timer, and the polling interval was unrelated to how
		// much budget was actually left.
		wait := time.Until(deadline)
		if wait > acquirePollInterval {
			wait = acquirePollInterval
		}
		if wait <= 0 {
			return nil, p.emptyError()
		}
		timer.Reset(wait)
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-p.ctx.Done():
			return nil, errors.New("代理池已停止")
		case <-ch:
		case <-timer.C:
		}
	}
}

// refillWaitBudget bounds the one synchronous refill Acquire may perform.
//
// A constant, not a setting. It answers a different question from acquire_timeout:
// acquire_timeout is "how long may a request wait for an upstream", while this is
// "how long may a request wait for the extraction API before giving up and letting
// the background loop keep trying". Extraction is not billed and the loop retries
// forever, so a long synchronous wait buys the client nothing -- it only converts
// "fail in 400ms, retry" into "fail in 5s".
const refillWaitBudget = 400 * time.Millisecond

// acquirePollInterval caps one wait on the notify channel.
const acquirePollInterval = 250 * time.Millisecond

// emptyVerdict is the result of asking "can waiting possibly help?".
type emptyVerdict int

const (
	// verdictWait: an entry may appear shortly; wait on the notify channel.
	verdictWait emptyVerdict = iota
	// verdictWaitForRefill: a synchronous refill has a realistic chance.
	verdictWaitForRefill
	// verdictHopeless: nothing can change within the remaining budget.
	verdictHopeless
)

// emptyVerdictLocked decides what Acquire should do when no entry is selectable.
// Must be called with p.mu held.
func (p *Pool) emptyVerdictLocked(deadline time.Time, refilled bool) emptyVerdict {
	// Degraded means extraction has failed repeatedly. Waiting is pointless, and
	// reporting ErrDegraded tells the client the cause is upstream of the pool.
	if p.degraded {
		return verdictHopeless
	}
	// fixed_only cannot be helped by a refill at all: refill only ever adds dynamic
	// entries. Waiting here was measured at the full acquire_timeout for a condition
	// no amount of waiting changes.
	if p.mode == config.PoolModeFixedOnly {
		return verdictHopeless
	}
	// No sources: nothing will ever replenish the pool.
	if len(p.sources) == 0 {
		return verdictHopeless
	}
	// One synchronous refill per call. A second attempt within the same Acquire
	// would recreate the unbounded wait through the back door.
	//
	// After that refill has been spent, the only thing still worth waiting for is a
	// refill the background loop is already running; otherwise the provider has had
	// its chance within this request and polling out the rest of the budget only
	// delays the same answer. This branch is what makes a refill that "succeeds"
	// while returning only already-cooling addresses fail fast instead of waiting
	// for the full acquire_timeout.
	if refilled {
		if p.fetching {
			return verdictWait
		}
		return verdictHopeless
	}
	// Already fetching: wait for that one rather than piling on a second request
	// to the provider.
	if p.fetching {
		return verdictWait
	}
	// Note what is NOT checked here: refill.min_interval.
	//
	// This function only runs when nothing is selectable, i.e. when the pool is
	// empty -- and Refill deliberately bypasses the pacing window for an empty
	// pool, because that refill is the self-healing path rather than a top-up.
	// Gatekeeping on min_interval here would have reimposed the very throttle
	// Refill just stopped applying, and did: it turned a 400ms answer into
	// measuring "wait out the pacing window, then refill".
	return verdictWaitForRefill
}

// emptyError maps "no lease available" to the right sentinel so the entry layer can
// tell the client what actually happened.
// emptyError explains why the pool could not serve the request.
//
// Mode-aware because the correct client reaction differs. ErrExhausted means "stock is
// coming"; ErrFixedPoolEmpty means "nobody is going to restock this for you".
func (p *Pool) emptyError() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.degraded {
		return ErrDegraded
	}
	if p.mode == config.PoolModeFixedOnly && p.selectableLocked() == 0 {
		return ErrFixedPoolEmpty
	}
	return ErrExhausted
}

// dropLeaseLocked removes a lease from the pool when it must be forgotten without a
// matching Release: the entry was retired, expired, rotated away, or replaced.
//
// Every one of those paths used to call delete(p.leases, ...) directly, which left the
// entry's InUse counter at 1 forever. The count is what "is this upstream busy?" and the
// panel's lease numbers come from, and a Release for a lease that is no longer in the map
// silently returns early -- so nothing ever brought the counter back down. With fixed
// entries never expiring, that meant an upstream that looked permanently in use and,
// once every entry reached InUse>0, a pool that refused to hand any of them out.
//
// Must be called with p.mu held.
func (p *Pool) dropLeaseLocked(l *Lease) {
	if l == nil {
		return
	}
	if _, ok := p.leases[l.ID]; !ok {
		return
	}
	delete(p.leases, l.ID)
	if e, ok := p.entries[l.entryKey]; ok {
		e.InUse -= l.refs
		if e.InUse < 0 {
			e.InUse = 0
		}
		if e.InUse == 0 && e.State == StateActive {
			e.State = StateFresh
		}
	}
	if l.mode == "per_client" || l.mode == "per_process" {
		if c, ok := p.clients[l.ClientKey]; ok && c.ID == l.ID {
			delete(p.clients, l.ClientKey)
		}
	}
}

func (p *Pool) reuseLocked(clientKey string, exclude map[string]bool) (*Lease, bool) {
	now := time.Now()
	ok := func(l *Lease) bool {
		if l == nil || exclude[l.entryKey] || exclude[l.Proxy.Addr] {
			return false
		}
		e, exists := p.entries[l.entryKey]
		if !exists {
			return false
		}
		// Expiry applies to dynamic entries only. A fixed entry has no expiry, so its
		// zero ExpireAt reads as "expired in year 1" -- which made every fixed lease
		// fail this check, so sticky rotation silently degenerated into picking a
		// fresh lease on every request. The symptom is subtle: the same upstream is
		// still chosen (it sorts first by latency), but each request allocates a new
		// lease, so the "one upstream for this client" promise in the panel's rotation
		// setting simply did not hold, and the lease counters lied.
		if e.Kind != KindFixed && !l.ExpiresAt.IsZero() && now.After(l.ExpiresAt) {
			return false
		}
		if e.State == StateBad && now.Before(e.CooldownTo) {
			return false
		}
		// Never keep sticking to an upstream that already failed: a dead
		// short-lived proxy must be replaced, not reused.
		if e.Fails > 0 && now.Sub(e.LastUsed) < stickyFailureMemory {
			return false
		}
		return true
	}
	switch p.cfgLocked().Rotation {
	case "sticky":
		if ok(p.sticky) {
			p.sticky.refs++
			return p.sticky, true
		}
		if p.sticky != nil {
			p.dropLeaseLocked(p.sticky)
			p.sticky = nil
		}
	case "per_client", "per_process":
		if l := p.clients[clientKey]; ok(l) {
			l.refs++
			return l, true
		}
		delete(p.clients, clientKey)
	}
	return nil, false
}

// pickLocked chooses an entry. per_connection rotates round-robin; the others
// prefer the lowest observed latency.
// applyModeLocked narrows a candidate set according to the pool mode.
//
// The fallback is the important part. "fixed_first" and "dynamic_first" name a
// preference, not a requirement: if the preferred kind has nothing selectable, the
// other kind must still answer, or one pool being empty would take the whole
// program offline -- which is exactly what the operator was trying to avoid by
// running two pools. The two *_only modes are the opposite promise and never
// cross over.
func (p *Pool) applyModeLocked(cand []*Entry) []*Entry {
	var fixed, dynamic []*Entry
	for _, e := range cand {
		if e.Kind == KindFixed {
			fixed = append(fixed, e)
		} else {
			dynamic = append(dynamic, e)
		}
	}
	// A pure mode: return its half even if empty, so the caller reports
	// "exhausted" instead of silently using the pool the operator switched off.
	switch p.mode {
	case config.PoolModeFixedOnly:
		return fixed
	case config.PoolModeDynamicOnly:
		return dynamic
	case config.PoolModeDynamicFirst:
		if len(dynamic) > 0 {
			return dynamic
		}
		return fixed
	default: // config.PoolModeFixedFirst and anything unrecognised
		if len(fixed) > 0 {
			return fixed
		}
		return dynamic
	}
}

func (p *Pool) pickLocked(opts AcquireOpts) (*Entry, bool) {
	now := time.Now()
	cand := make([]*Entry, 0, len(p.entries))
	preferred := make([]*Entry, 0, len(p.entries))
	for k, e := range p.entries {
		// Exclude accepts both the pool key (scheme://addr) and the bare address,
		// so a caller cannot accidentally re-use a just-failed IP by using the
		// wrong spelling.
		if opts.Exclude[k] || opts.Exclude[e.Proxy.Addr] {
			continue
		}
		// Only dynamic entries carry an expiry. A fixed entry has none, and
		// applying the same test would read its zero ExpireAt as "expired since
		// year 1" and silently hide the whole fixed pool.
		if e.Kind != KindFixed && now.After(e.ExpireAt) {
			continue
		}
		if e.State == StateBad {
			if now.Before(e.CooldownTo) {
				continue
			}
			e.State = StateFresh
			e.Fails = 0
		}
		cand = append(cand, e)
		if opts.PreferScheme != "" && e.Proxy.Scheme == opts.PreferScheme {
			preferred = append(preferred, e)
		}
	}
	if len(preferred) > 0 {
		cand = preferred
	}

	// Pool mode decides which kind may answer at all. Filtering here -- before
	// ordering -- is what makes "fixed_first" mean "only fall back to dynamic when
	// no fixed proxy is selectable", rather than "prefer fixed within one merged
	// ranking" where a lucky dynamic IP could outrank a working fixed one.
	cand = p.applyModeLocked(cand)
	if len(cand) == 0 {
		return nil, false
	}
	// Prefer proven IPs over untested ones.
	//
	// The naive "try untested first, it's free to learn" policy is exactly
	// backwards here: each attempt through a short-lived IP is billed, and on
	// this provider most freshly extracted IPs are already dead. Ordering by
	// known-good first means a batch that produced one working IP keeps serving
	// traffic from it instead of burning an attempt after attempt on strangers.
	sort.SliceStable(cand, func(i, j int) bool {
		a, b := cand[i], cand[j]
		if (a.OK > 0) != (b.OK > 0) {
			return a.OK > 0
		}
		if a.Fails != b.Fails {
			return a.Fails < b.Fails
		}
		la, lb := a.LatencyEWM, b.LatencyEWM
		if (la == 0) != (lb == 0) {
			return la != 0 // a measured latency beats an unknown one
		}
		if la != lb {
			return la < lb
		}
		return a.seq < b.seq
	})
	// Prefer an entry nobody is currently using, so hedged attempts land on
	// different IPs instead of piling onto the same one.
	idle := make([]*Entry, 0, len(cand))
	for _, e := range cand {
		if e.InUse == 0 {
			idle = append(idle, e)
		}
	}
	if len(idle) > 0 {
		cand = idle
	}

	// Honour a manual rotation: skip the IP we just left, unless it is the only
	// thing left (better to reuse a known-good IP than to fail the request).
	fresh := make([]*Entry, 0, len(cand))
	for _, e := range cand {
		if at, ok := p.rotatedAway[e.Proxy.Key()]; ok && time.Since(at) < rotateMemory {
			continue
		}
		fresh = append(fresh, e)
	}
	if len(fresh) > 0 {
		cand = fresh
	}

	if p.cfgLocked().Rotation == "per_connection" {
		return cand[p.rr%len(cand)], true
	}
	return cand[0], true
}

func (p *Pool) grantLocked(e *Entry, clientKey string) *Lease {
	p.nextID++
	l := &Lease{
		ID:         p.nextID,
		Proxy:      e.Proxy,
		ClientKey:  clientKey,
		AcquiredAt: time.Now(),
		ExpiresAt:  e.ExpireAt,
		refs:       1,
		entryKey:   e.Proxy.Key(),
		mode:       p.cfgLocked().Rotation,
	}
	e.State = StateActive
	e.InUse++
	e.UsedBy = clientKey
	e.LastUsed = l.AcquiredAt
	p.leases[l.ID] = l
	p.rr++
	p.chargeLocked()

	switch p.cfgLocked().Rotation {
	case "sticky":
		p.sticky = l
	case "per_client", "per_process":
		// per_process is per_client keyed by process name (the transparent entry
		// passes "tun:<exe>"): same bookkeeping, different key format.
		p.clients[clientKey] = l
	}
	return l
}

func (p *Pool) chargeLocked() {
	now := time.Now()
	if p.dayKey != now.Format("2006-01-02") {
		p.dayKey = now.Format("2006-01-02")
		p.dayCount = 0
	}
	if p.hourKey != now.Hour() {
		p.hourKey = now.Hour()
		p.hourCount = 0
	}
	p.leasesTotal++
	p.dayCount++
	p.hourCount++
}

func (p *Pool) costGateLocked() error {
	now := time.Now()
	if p.dayKey != now.Format("2006-01-02") {
		p.dayKey = now.Format("2006-01-02")
		p.dayCount = 0
	}
	if p.hourKey != now.Hour() {
		p.hourKey = now.Hour()
		p.hourCount = 0
	}
	if p.cost.MaxLeasesPerHour > 0 && p.hourCount >= int64(p.cost.MaxLeasesPerHour) {
		return fmt.Errorf("%w：本小时已租 %d 个（上限 %d）", ErrCostCap, p.hourCount, p.cost.MaxLeasesPerHour)
	}
	if p.cost.MaxLeasesPerDay > 0 && p.dayCount >= int64(p.cost.MaxLeasesPerDay) {
		return fmt.Errorf("%w：今天已租 %d 个（上限 %d）", ErrCostCap, p.dayCount, p.cost.MaxLeasesPerDay)
	}
	return nil
}

// FailKind classifies an attempt failure by whose fault it was.
//
// Only some failures are evidence against the proxy. A short-lived IP that refuses a
// TCP connection is dead and must be retired on the spot; a proxy that accepted the
// connection and then relayed a read timeout may be perfectly healthy with an
// origin that is not. Counting both the same way is how a working proxy gets
// retired for a reason it cannot control -- and with dynamic max_fails defaulting to
// 1, "retired" means "for the rest of its 60-second life".
type FailKind int

const (
	// FailProxy means the failure is attributable to the upstream proxy.
	FailProxy FailKind = iota
	// FailTransient means the exchange broke in a way the proxy may not be
	// responsible for. Recorded, not counted toward retirement.
	FailTransient
)

// Report feeds a lease outcome back into the pool.
//
// Conservative by construction: it assumes the proxy is at fault, because every
// caller that has no classification information is reporting a failure it observed
// while talking to (or trying to talk to) that proxy. Callers that CAN tell the
// difference use ReportKind.
func (p *Pool) Report(l *Lease, dialDur time.Duration, err error) {
	p.ReportKind(l, dialDur, err, FailProxy)
}

// ReportKind feeds a classified outcome back into the pool.
func (p *Pool) ReportKind(l *Lease, dialDur time.Duration, err error, kind FailKind) {
	if l == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	e, ok := p.entries[l.entryKey]
	if !ok {
		return
	}
	// Collected under the lock, dispatched after it is released: the probe opens real
	// sockets and can take seconds, and holding p.mu for that would stall every
	// Acquire and Report in the process.
	var suspectKey, suspectAddr, suspectScheme string
	e.Attempts++
	e.LastUsed = time.Now()
	if err != nil {
		// Counted only when the proxy is plausibly at fault.
		//
		// The counter drives retirement, so an increment here is a decision to stop
		// using this proxy. A transient failure still bumps Attempts and LastError --
		// the operator can see it -- but must not reach max_fails: an origin that
		// times out through a working proxy is not a broken proxy, and with
		// dynamic max_fails=1 the difference between "count" and "do not count" is
		// "keep using it" versus "retire it immediately".
		if kind == FailProxy {
			e.Fails++
			e.lastFailAt = e.LastUsed
			p.fail++
		}
		e.LastError = err.Error()
		// Fixed and dynamic entries use different thresholds: a short-lived IP that
		// fails once is dead and costs a billed lease to replace, while an operator's
		// own server failing once is more likely the target refusing it.
		maxFails := p.cfgLocked().Health.MaxFails
		cooldown := p.cfgLocked().Health.FailCooldown.Duration
		if e.Kind == KindFixed {
			maxFails = p.cfgLocked().Health.FixedMaxFails
			cooldown = p.cfgLocked().Health.FixedFailCooldown.Duration
		}
		if maxFails <= 0 {
			maxFails = 1
		}
		if e.Fails >= maxFails {
			e.State = StateBad
			e.CooldownTo = time.Now().Add(cooldown)
			p.log.Warn("淘汰上游代理", "addr", e.Proxy.Addr, "kind", e.Kind,
				"fails", e.Fails, "err", err.Error())
			// A fixed proxy failing on the data path is ambiguous in a way a dynamic
			// one is not: it may be dead, or the target may refuse it. Nothing else in
			// the system can tell those apart -- the data path only sees failures, and
			// the checker only probes the canary -- so a fixed entry that reaches its
			// failure threshold is handed to a probe that CAN tell.
			//
			// Dynamic entries are excluded on purpose: they expire in about a minute and
			// every probe of one is a billed request against an IP that is probably
			// already dead. The cost/benefit is the opposite of a proxy the operator
			// owns.
			if e.Kind == KindFixed && p.onSuspectFixed != nil {
				suspectKey = e.Proxy.Key()
				suspectAddr, suspectScheme = e.Proxy.Addr, e.Proxy.Scheme
			}
		}
		// Any failure is enough to stop binding new connections to this IP.
		// The lease objects stay in p.leases so Release/Abandon keep working;
		// only the sticky/per-client bindings are dropped.
		if p.sticky != nil && p.sticky.entryKey == l.entryKey {
			p.sticky = nil
		}
		for ck, cl := range p.clients {
			if cl.entryKey == l.entryKey {
				delete(p.clients, ck)
			}
		}
	} else {
		e.OK++
		p.succ++
		if dialDur > 0 {
			if e.LatencyEWM == 0 {
				e.LatencyEWM = dialDur
			} else {
				e.LatencyEWM = (e.LatencyEWM*3 + dialDur) / 4
			}
			p.latency = append(p.latency, dialDur.Milliseconds())
			if len(p.latency) > 512 {
				p.latency = p.latency[len(p.latency)-512:]
			}
		}
	}

	if suspectKey != "" {
		// A copy of the callback, read under the same lock that set it, so a concurrent
		// SetSuspectHandler cannot be observed half-applied.
		fn := p.onSuspectFixed
		go func() {
			defer func() {
				// The probe runs in a goroutine the pool does not wait for. A panic there
				// would take down the process with no connection to the request that
				// triggered it, so it is contained here.
				_ = recover()
			}()
			fn(suspectKey, suspectAddr, suspectScheme)
		}()
	}
}

// Abandon drops a lease whose attempt was cancelled by us (client went away or
// another hedged attempt won). No health penalty, no extra charge.
func (p *Pool) Abandon(l *Lease) {
	p.endLease(l, false)
}

// Release is called when a connection using the lease is finished.
func (p *Pool) Release(l *Lease) {
	p.endLease(l, true)
}

// endLease decrements the reference count and removes the lease when unused.
func (p *Pool) endLease(l *Lease, graceful bool) {
	if l == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()

	cur, ok := p.leases[l.ID]
	if !ok {
		return
	}
	cur.refs--
	if cur.refs > 0 {
		return
	}

	// Drop sticky / per-client bindings that point at this lease.
	if p.sticky != nil && p.sticky.ID == cur.ID && (!graceful || cur.mode != "sticky") {
		p.sticky = nil
	}
	if cur.mode == "per_client" {
		if c, exists := p.clients[cur.ClientKey]; exists && c.ID == cur.ID && !graceful {
			delete(p.clients, cur.ClientKey)
		}
	}

	delete(p.leases, cur.ID)
	if e, exists := p.entries[cur.entryKey]; exists {
		if e.InUse > 0 {
			e.InUse--
		}
		if e.InUse == 0 && e.State == StateActive {
			e.State = StateFresh
		}
	}
}

// TypicalDialTime returns the median observed dial latency, or 0 when there is
// not enough data. The dialer uses it to size the hedge delay: on a fast
// provider a short delay is enough, on a slow one hedging early would burn a
// billed IP on every request for nothing.
func (p *Pool) TypicalDialTime() time.Duration {
	p.mu.Lock()
	defer p.mu.Unlock()
	n := len(p.latency)
	if n < 5 {
		return 0
	}
	sorted := append([]int64(nil), p.latency...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
	return time.Duration(sorted[n/2]) * time.Millisecond
}

// CountRetry records that the dialer went to another IP (visibility only).
func (p *Pool) CountRetry() {
	p.mu.Lock()
	p.retries++
	p.mu.Unlock()
}

// Rotate forces the next connection onto a different upstream IP.
func (p *Pool) Rotate() error {
	p.mu.Lock()

	// Remember what we were just using so the next pick lands somewhere else.
	prev := ""
	if p.sticky != nil {
		prev = p.sticky.entryKey
		p.dropLeaseLocked(p.sticky)
		p.sticky = nil
	}
	var dropped []*Lease
	for k, l := range p.clients {
		if prev == "" {
			prev = l.entryKey
		}
		dropped = append(dropped, l)
		delete(p.clients, k)
	}
	for _, l := range dropped {
		p.dropLeaseLocked(l)
	}
	if prev == "" {
		// No active lease: fall back to the most recently used entry.
		var latest *Entry
		for _, e := range p.entries {
			if latest == nil || e.LastUsed.After(latest.LastUsed) {
				latest = e
			}
		}
		if latest != nil {
			prev = latest.Proxy.Key()
		}
	}

	// Do not mutate the previous entry's health: it did nothing wrong, and a
	// manual rotation must never show a working IP as failed. Instead, park it
	// so the immediate next Acquire cannot pick it again.
	if prev != "" {
		p.rotatedAway[prev] = time.Now()
	}
	p.signalLocked()
	p.mu.Unlock()
	p.log.Info("已手动切换出口 IP", "previous", prev)
	return nil
}

func (p *Pool) usable() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.usableLocked()
}

// RefillStatus reports why the pool is or is not replenishing.
func (p *Pool) RefillStatus() RefillStatus {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.refillStatusLocked()
}

// refillStatusLocked is RefillStatus for callers already holding p.mu.
//
// It exists because Snapshot also holds the lock and now embeds this value: the
// panel reads the pool through /api/overview, which used to get a Snapshot with no
// refill block at all, so the banner could say "no usable IP" but never why.
// Skip reasons for RefillStatus, as constants rather than literals.
//
// The panel's banner switches on these strings to explain why the pool is not
// replenishing. A code the panel does not know falls through to an empty string, which
// renders as a banner with a title and no reason -- the exact defect (a title with nothing
// under it) this mechanism was built to remove. fixed_only was added to this list and the
// frontend was not updated, so the defect came back; naming them makes the set
// enumerable, and RefillSkipReasons is what a test compares against the panel's cases.
const (
	// SkipReasonFixedOnly: 仅固定 mode never refills, so there is no in-flight state to
	// report -- only the instruction to import fixed proxies.
	SkipReasonFixedOnly = "fixed_only"
	// SkipReasonNoSources: no enabled extraction source.
	SkipReasonNoSources = "no_sources"
	// SkipReasonDegraded: extraction has failed repeatedly and is backing off.
	SkipReasonDegraded = "degraded"
	// SkipReasonFetching: a refill is in flight.
	SkipReasonFetching = "fetching"
	// SkipReasonMinInterval: topped up recently; only reported while stock remains,
	// because an empty pool bypasses the pacing window.
	SkipReasonMinInterval = "min_interval"
	// SkipReasonExpiring: the current generation is about to expire, so a new one is
	// expected rather than a failure.
	SkipReasonExpiring = "expiring"
)

// RefillSkipReasons lists every code refillStatusLocked can emit.
//
// Exists so the set is assertable: a test checks each entry is reachable and the panel
// handles it, which is what stops a new code from silently rendering as no reason at all.
func RefillSkipReasons() []string {
	return []string{
		SkipReasonFixedOnly,
		SkipReasonNoSources,
		SkipReasonDegraded,
		SkipReasonFetching,
		SkipReasonMinInterval,
		SkipReasonExpiring,
	}
}

func (p *Pool) refillStatusLocked() RefillStatus {
	sel := p.selectableLocked()
	st := RefillStatus{
		Usable:       sel,
		LowWatermark: p.cfgLocked().Refill.LowWatermark,
		Empty:        sel == 0,
		Fetching:     p.fetching,
		Degraded:     p.degraded,
	}
	switch {
	case p.mode == config.PoolModeFixedOnly:
		// Refills never happen in this mode (shouldRefill returns false), so there is
		// no in-flight status to report -- but leaving SkipReason empty made the panel
		// show no reason at all for an empty pool, which is exactly when the operator
		// needs to be told "this mode does not refill; import fixed proxies".
		st.SkipReason = SkipReasonFixedOnly
	case len(p.sources) == 0:
		st.SkipReason = SkipReasonNoSources
	case p.degraded:
		st.SkipReason = SkipReasonDegraded
	case p.fetching:
		st.SkipReason = SkipReasonFetching
	default:
		if wait := time.Until(p.lastFetch.Add(p.cfgLocked().Refill.MinInterval.Duration)); wait > 0 && sel > 0 {
			// Note the sel > 0: an empty pool bypasses the pacing window, so
			// reporting min_interval as the reason would be a lie exactly when the
			// operator most needs the truth.
			st.SkipReason = SkipReasonMinInterval
			st.NextAllowedInMS = wait.Milliseconds()
		} else if sel > 0 && sel < p.cfgLocked().Refill.LowWatermark && p.generationExpiringSoonLocked(2*time.Second) {
			st.SkipReason = SkipReasonExpiring
		}
	}
	return st
}

// ForceRefill bypasses the low-watermark check (used by the panel).
func (p *Pool) ForceRefill(ctx context.Context) error {
	p.mu.Lock()
	p.lastFetch = time.Time{}
	p.mu.Unlock()
	return p.Refill(ctx)
}

// Snapshot returns a consistent view for the panel.
func (p *Pool) Snapshot() Snapshot {
	now := time.Now()
	p.mu.Lock()
	defer p.mu.Unlock()

	selectable := p.selectableLocked()
	watermark := p.cfgLocked().Refill.LowWatermark
	avail := "ok"
	switch {
	case p.degraded:
		avail = "degraded"
	case selectable == 0:
		avail = "empty"
	case selectable < watermark:
		avail = "low"
	}

	s := Snapshot{
		Rotation:     p.cfgLocked().Rotation,
		Mode:         p.mode,
		Degraded:     p.degraded,
		Availability: avail,
		UptimeSecs:   int64(time.Since(p.start).Seconds()),
		Fresh:        0,
		Bad:          0,
		// Every declared field is filled here; a field added without being filled
		// shows up as a zero in the panel, which is indistinguishable from a real 0.
		Config: SnapshotCfg{
			LowWatermark:     p.cfgLocked().Refill.LowWatermark,
			Batch:            p.cfgLocked().Refill.Batch,
			TTLSecs:          int64(p.cfgLocked().TTL.Default.Seconds()),
			MaxLeasesPerHour: p.cost.MaxLeasesPerHour,
			MaxLeasesPerDay:  p.cost.MaxLeasesPerDay,
			RefreshMode:      p.refresh.mode,
			TunnelIdleMS:     int64(p.cfgLocked().TunnelIdle.Duration.Seconds() * 1000),
		},
		// Initialised so an empty pool serialises as [] rather than null; the
		// console iterates these directly.
		Entries: []EntryView{},
		Leases:  []LeaseView{},
		Refill:  p.refillStatusLocked(),
		Contention: Contention{
			Waiting:     p.acquireWaiters,
			LeasesInUse: len(p.leases),
			Selectable:  selectable,
		},
	}
	total := p.succ + p.fail
	ratio := 0.0
	if total > 0 {
		ratio = float64(p.succ) / float64(total)
	}
	s.Counters = Counters{
		LeasesTotal:  p.leasesTotal,
		LeasesToday:  p.dayCount,
		LeasesHour:   p.hourCount,
		Success:      p.succ,
		Fail:         p.fail,
		Retries:      p.retries,
		FetchOK:      p.fetchOK,
		FetchFail:    p.fetchFail,
		SuccessRatio: ratio,
		Degraded:     p.degraded,
		LastFetchErr: p.lastFetchEr,
	}
	if !p.lastFetchAt.IsZero() {
		s.Counters.LastFetchAt = p.lastFetchAt.Format("15:04:05")
	}
	if len(p.latency) > 0 {
		sorted := append([]int64(nil), p.latency...)
		sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
		s.Counters.P50DialMs = sorted[len(sorted)*50/100]
		idx := len(sorted) * 95 / 100
		if idx >= len(sorted) {
			idx = len(sorted) - 1
		}
		s.Counters.P95DialMs = sorted[idx]
	}

	// Deterministic ordering keeps the panel stable.
	keys := make([]string, 0, len(p.entries))
	for k := range p.entries {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		e := p.entries[k]
		ev := EntryView{
			Kind:      string(e.Kind),
			Addr:      e.Proxy.Addr,
			Scheme:    e.Proxy.Scheme,
			Source:    e.Proxy.Source,
			State:     string(e.State),
			OK:        e.OK,
			Fails:     e.Fails,
			Attempts:  e.Attempts,
			LastError: e.LastError,
			UsedBy:    e.UsedBy,
		}
		if e.LatencyEWM > 0 {
			ev.LatencyMs = e.LatencyEWM.Milliseconds()
		}
		ev.ExpiresIn = int64(time.Until(e.ExpireAt).Seconds())
		if ev.ExpiresIn < 0 {
			ev.ExpiresIn = 0
		}
		if e.State == StateBad {
			if cd := int64(time.Until(e.CooldownTo).Seconds()); cd > 0 {
				ev.Cooldown = cd
			}
			s.Bad++
		}
		if e.Kind != KindFixed && now.After(e.ExpireAt) {
			continue
		}
		s.Entries = append(s.Entries, ev)
		if e.State != StateBad {
			s.Fresh++
		}
	}

	for _, l := range p.leases {
		s.Leases = append(s.Leases, LeaseView{
			ID:        l.ID,
			Addr:      l.Proxy.Addr,
			Scheme:    l.Proxy.Scheme,
			ClientKey: l.ClientKey,
			Refs:      l.refs,
			ExpiresIn: int64(time.Until(l.ExpiresAt).Seconds()),
		})
	}
	sort.Slice(s.Leases, func(i, j int) bool { return s.Leases[i].ID < s.Leases[j].ID })
	return s
}

// Counters exposes the monotonic gauges for the stats store. A plain struct is
// returned so the caller does not need to know about pool internals.
func (p *Pool) Counters() struct {
	LeasesTotal int64
	Success     int64
	Fail        int64
	P50DialMs   int64
} {
	snap := p.Snapshot()
	return struct {
		LeasesTotal int64
		Success     int64
		Fail        int64
		P50DialMs   int64
	}{
		LeasesTotal: snap.Counters.LeasesTotal,
		Success:     snap.Counters.Success,
		Fail:        snap.Counters.Fail,
		P50DialMs:   snap.Counters.P50DialMs,
	}
}
