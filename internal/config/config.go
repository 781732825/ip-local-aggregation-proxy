package config

import (
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Duration is a time.Duration that serialises as a string ("8s", "1200ms").
//
// It exists because the settings now live in SQLite as JSON, and a bare
// time.Duration would be written as an integer nanosecond count: readable by the
// program and by nothing else. "8s" survives a human opening the database, a
// hand-edited payload, and a future tool that is not written in Go.
type Duration struct{ time.Duration }

// Accepted values for Transparent.Driver.
//
// Only Netfilter exists. A second driver (Proxifier's Winsock LSP) was deleted
// from the program: it registered, loaded into processes, and spoke a correct
// protocol, but the LSP never opened the named pipe on its own, so connections
// kept going direct while the panel said "running". While installed it also put
// its DLLs in the networking path of every process on the machine. A driver that
// does not work but does touch everything is not worth shipping.
//
// "auto" survives as a synonym for netfilter so a stored setting written before
// the removal still loads.
const (
	driverNetfilter = "netfilter"
	driverAuto      = "auto"
)

// UnmarshalJSON accepts both "8s" and a plain number of seconds.
//
// Seconds-as-a-number is accepted because a hand-written JSON payload or an older
// panel build may send {"generation_ttl": 60} and the alternative is a failure
// that reads like a schema problem rather than a unit problem.
func (d *Duration) UnmarshalJSON(b []byte) error {
	s := strings.TrimSpace(string(b))
	if s == "null" || s == `""` {
		d.Duration = 0
		return nil
	}
	if len(s) > 0 && s[0] == '"' {
		unquoted, err := strconv.Unquote(s)
		if err != nil {
			return fmt.Errorf("duration 字面量非法 %s: %w", s, err)
		}
		v, err := time.ParseDuration(strings.TrimSpace(unquoted))
		if err != nil {
			return fmt.Errorf("duration 格式非法 %q（示例：8s、1200ms、1m30s）: %w", unquoted, err)
		}
		d.Duration = v
		return nil
	}
	// A bare number, interpreted as seconds.
	var secs float64
	if err := json.Unmarshal(b, &secs); err != nil {
		return fmt.Errorf("duration 必须是字符串（如 \"8s\"）或秒数，收到 %s", s)
	}
	d.Duration = time.Duration(secs * float64(time.Second))
	return nil
}

func (d Duration) MarshalJSON() ([]byte, error) {
	return json.Marshal(d.Duration.String())
}

type Config struct {
	// warnings collects values Normalize replaced (unexported: never serialized).
	warnings []string

	Server      Server      `json:"server"`
	Pool        Pool        `json:"pool"`
	Dial        Dial        `json:"dial"`
	Cost        Cost        `json:"cost"`
	Sources     []Source    `json:"sources"`
	Logging     Logging     `json:"logging"`
	Transparent Transparent `json:"transparent"`
	Refresh     Refresh     `json:"refresh"`
	Probe       Probe       `json:"probe"`
	Stats       Stats       `json:"stats"`
	// PoolMode decides whether the dynamic or the fixed pool answers a request.
	// See PoolMode* constants.
	PoolMode string `json:"pool_mode"`
	// Fixed controls the fixed pool's removal policy.
	Fixed Fixed `json:"fixed"`
	// Check controls the fixed pool's bulk health checks.
	Check Check `json:"check"`
	// Admin holds panel authentication. Kept out of Server because it is about
	// who may open the console, not about the proxy listeners.
	Admin Admin `json:"admin"`
}

// PoolMode values. The four combinations exist because they answer different
// operational questions and no single default is right for all of them:
//
//	fixed_first    use the proxies you pay for monthly before the ones billed per
//	               request; fall back to dynamic when the fixed pool is empty or
//	               unhealthy. This is the default because it is the cheapest.
//	dynamic_first  the mirror image, for when the fixed pool is the reserve.
//	fixed_only     never touch the metered provider (cost control, or a provider
//	               outage you do not want to paper over).
//	dynamic_only   ignore the fixed pool entirely (testing, or a fixed pool kept
//	               only for manual use).
const (
	PoolModeFixedFirst   = "fixed_first"
	PoolModeDynamicFirst = "dynamic_first"
	PoolModeFixedOnly    = "fixed_only"
	PoolModeDynamicOnly  = "dynamic_only"
)

// PoolModes lists every accepted PoolMode.
func PoolModes() []string {
	return []string{PoolModeFixedFirst, PoolModeDynamicFirst, PoolModeFixedOnly, PoolModeDynamicOnly}
}

// Fixed configures how unhealthy fixed-pool proxies are retired.
type Fixed struct {
	// RemovalMode is soft | hard | recycle.
	//
	// This is a setting rather than a fixed behaviour because the right answer
	// depends on how the pool was built. A hand-curated list of ten paid proxies
	// should never be silently deleted (soft); a bulk import of two thousand
	// scraped addresses needs the list to stay readable (hard or recycle).
	RemovalMode string `json:"removal_mode"`
	// RecycleRetention is how long a removed proxy stays restorable.
	RecycleRetention Duration `json:"recycle_retention"`
	// FlushInterval is how often the in-memory pool is written back to
	// fixed_proxies.txt. The file is the durable copy; the memory copy is
	// authoritative while running, so this is a checkpoint interval rather than
	// a write-through.
	FlushInterval Duration `json:"flush_interval"`
	// DefaultScheme is used for import lines that carry no scheme.
	DefaultScheme string `json:"default_scheme"`
	// FetchURL is where the panel pulls a fixed-proxy list from on demand.
	//
	// Empty means unconfigured. Deliberately a one-shot on demand rather than a timer:
	// a fixed pool is a curated list, and a scheduled re-pull would fight both hand
	// edits to fixed_proxies.txt and the failure policy that parks dead entries. It is
	// stored because re-typing a URL with an API key in it every time is absurd, and
	// because the panel's "重新拉取" button needs to know where to pull from.
	//
	// The URL commonly carries a credential, so it is serialised (the operator must be
	// able to edit it) but redacted everywhere it would be logged.
	FetchURL string `json:"fetch_url"`
}

// Fixed removal modes.
const (
	// FixedRemovalSoft parks the proxy: still listed and still in the file, shown
	// greyed out, skipped when picking. One click restores it. This is the
	// default because a wrong "it is dead" verdict from a flaky network must be
	// cheap to undo -- re-entering a password is not.
	FixedRemovalSoft = "soft"
	// FixedRemovalHard deletes it from the file and the metadata table.
	FixedRemovalHard = "hard"
	// FixedRemovalRecycle moves it to a bin that is purged after
	// RecycleRetention.
	FixedRemovalRecycle = "recycle"
)

// FixedRemovalModes lists every accepted removal mode.
func FixedRemovalModes() []string {
	return []string{FixedRemovalSoft, FixedRemovalHard, FixedRemovalRecycle}
}

// Check configures the fixed pool's scheduled health checks.
type Check struct {
	Enabled bool `json:"enabled"`
	// Depth is protocol | tcp.
	//
	// tcp only proves the port accepts a connection, which is exactly the
	// false-positive this project measured on its metered provider: about a third
	// of live-looking IPs then refused to forward. protocol performs a real
	// CONNECT (HTTP) or SOCKS5 handshake through the proxy, so it can tell "open
	// port" from "actually proxies". Fixed proxies are the operator's own, so the
	// extra request costs nothing -- hence the default is protocol.
	Depth string `json:"depth"`
	// Interval is the gap between full passes over the pool.
	Interval Duration `json:"interval"`
	// Jitter randomises the start of each pass so a fleet of installs does not
	// all probe at once.
	Jitter Duration `json:"jitter"`
	// Concurrency bounds simultaneous checks.
	Concurrency int `json:"concurrency"`
	// Timeout bounds one proxy check.
	Timeout Duration `json:"timeout"`
	// FailThreshold is how many consecutive failures retire a proxy.
	FailThreshold int `json:"fail_threshold"`
	// Cooldown is how long a retired proxy waits before it may be checked again
	// by the automatic pass.
	Cooldown Duration `json:"cooldown"`
	// Canary is the host:port a protocol-depth check asks the proxy to reach.
	Canary string `json:"canary"`
	// RetestValid makes the scheduled pass also re-check proxies currently
	// marked ok, not just the suspect ones. Off by default: re-checking healthy
	// proxies every pass is the difference between a few requests a minute and a
	// few hundred.
	RetestValid bool `json:"retest_valid"`
	// CanaryProbe makes a protocol-depth check first verify that the canary is
	// reachable from this machine at all.
	//
	// The point is to keep "the proxy is dead" and "this network cannot reach the
	// probe target" from producing the same result. Without the probe, a machine
	// behind a firewall that blocks the canary sees every single proxy reported as
	// protocol-failed -- and the honest reading of that screen is "all my proxies
	// broke", which is wrong and unactionable.
	//
	// When the probe fails the check downgrades to depth=tcp for that pass and says
	// so in the result note. On by default: one extra connection per pass is cheap
	// next to a screen of false negatives.
	CanaryProbe bool `json:"canary_probe"`
	// MinInterval is the floor applied to interval_secs before jitter.
	//
	// The scheduler used to clamp anything under a minute to exactly one minute,
	// silently. An operator who set 10 seconds got 60 and no indication that the
	// number had been ignored -- so the setting appeared to work and the behaviour
	// never changed. Making the floor explicit and editable turns it into a
	// documented limit instead of a hidden one.
	MinInterval Duration `json:"min_interval"`
}

// Check depths.
const (
	CheckDepthProtocol = "protocol"
	CheckDepthTCP      = "tcp"
)

// CheckDepths lists every accepted check depth.
func CheckDepths() []string { return []string{CheckDepthProtocol, CheckDepthTCP} }

// Admin is the console authentication state.
//
// The password itself is not here: it is a bcrypt hash in the database's
// schema_meta table, because putting a hash in the settings blob would mean every
// settings read carries it to the browser's JSON response by accident.
type Admin struct {
	// Username is the single console account.
	Username string `json:"username"`
	// HasPassword mirrors whether a hash exists, so the panel can show state
	// without ever returning the hash.
	//
	// Never serialised. It is derived from the database on every start and before
	// every validation (see admin.SyncAdminPasswordState). Storing it in the
	// settings row would let the two disagree -- a row saying true next to a
	// database with no hash -- and the check it feeds is the one that refuses to
	// expose the console on a LAN address without a password. A derived flag that
	// can be wrong is worse than no flag at all.
	HasPassword bool `json:"-"`
}

// Transparent configures the process-hijacking driver that forces traffic from
// programs that ignore proxy settings through the pool.
type Transparent struct {
	Enabled bool   `json:"enabled"`
	Listen  string `json:"listen"`
	// Driver is netfilter | auto. "auto" is a synonym for netfilter.
	Driver string `json:"driver"`
	// IncludeNames are lower-case exe names to hijack. Empty hijacks nothing:
	// opting in per process is the only safe default for a system-wide hook.
	//
	// This replaced ProcessWhitelist when the rule model was unified. A single
	// list could express "hijack these" but the panel could not show, next to it,
	// which processes were explicitly spared; two lists in different sections
	// meant the precedence rule (exclude wins) lived only in code.
	IncludeNames []string `json:"include_names"`
	// DevExcludeNames are extra exclusions that apply only when the program runs
	// with --dev. They are never persisted and never shown as editable rules.
	//
	// The purpose is narrow: while developing, the terminal, editor or agent host
	// that runs the tool is frequently a process you would otherwise want to hijack
	// (node.exe, python.exe, ...). Hijacking it redirects the very session that is
	// reading the output; with an empty proxy pool those connections are dropped and
	// the session appears to hang. --dev adds those names to the exclusion list so a
	// careless rule cannot cut the developer's own lifeline, while production runs
	// keep the full ability to hijack any process.
	//
	// json:"-" is load-bearing, not decoration. The whole Config is marshalled into
	// the single settings row, so a JSON tag here would write the --dev list into the
	// database. The comment above said "never persisted" while the tag made it
	// persist: one save during a --dev session left node.exe excluded forever, which
	// looks like the driver silently failing to hijack one process. It is refilled
	// from Default() in Normalize instead.
	DevExcludeNames []string `json:"-"`
	// ExcludeNames are never hijacked, even when they also appear in IncludeNames.
	ExcludeNames []string `json:"exclude_names"`
	// ExcludeTargets are destination CIDRs that always go direct.
	ExcludeTargets []string `json:"exclude_targets"`
	// ExcludePorts are destination ports that always go direct.
	ExcludePorts []int `json:"exclude_ports"`
	// SniSniff reads the TLS ClientHello SNI (or HTTP Host) so the upstream sees
	// a hostname instead of a bare IP.
	SniSniff bool `json:"sni_sniff"`
	// MaxConnections caps concurrent hijacked sessions.
	MaxConnections int `json:"max_connections"`
}

// Refresh controls how a batch of leased IPs is replaced when it expires.
type Refresh struct {
	// Mode is prefetch or strict.
	//
	//   prefetch: fetch the next generation before the current one expires, so
	//             requests never wait. Old and new coexist briefly.
	//   strict:   the whole generation expires at once and requests block until
	//             the next one arrives, bounded by StrictWaitTimeout.
	Mode string `json:"mode"`
	// GenerationTTL is how long one extracted batch stays usable.
	GenerationTTL Duration `json:"generation_ttl"`
	// PrefetchLead is how early prefetch mode starts the next batch.
	PrefetchLead Duration `json:"prefetch_lead"`
	// StrictWaitTimeout caps how long a request may block in strict mode.
	//
	// Normalize clamps it to Dial.TotalTimeout. The two are not independent: the
	// dialer wraps every Acquire in a TotalTimeout context, so a larger value here
	// could never take effect -- the request would be cancelled by the dialer first.
	// Leaving it larger only advertised a timeout the program did not honour, and a
	// smaller one would silently truncate the wait. Equal is the only honest value.
	StrictWaitTimeout Duration `json:"strict_wait_timeout"`
}

// Probe controls optional upstream reachability pre-checks.
type Probe struct {
	// Mode is none | tcp | syn.
	//
	//   none: only real forwarding results decide health (cheapest, no extra
	//         traffic).
	//   tcp:  connect to the IP and close immediately without sending a byte.
	//         Filters out dead ports; proves nothing about forwarding.
	//   syn:  hand-built SYN without completing the handshake. Same limits as
	//         tcp, and needs raw sockets.
	Mode string `json:"mode"`
	// Timeout bounds one probe.
	Timeout Duration `json:"timeout"`
	// Concurrency bounds simultaneous probes.
	Concurrency int `json:"concurrency"`
}

// Stats controls the panel's time-series retention.
type Stats struct {
	Persist       bool `json:"persist"`
	RetainMinutes int  `json:"retain_minutes"`
}

type Listener struct {
	Enabled bool   `json:"enabled"`
	Listen  string `json:"listen"`
	// MaxConns caps simultaneous client connections on this entry. Zero means the
	// built-in default; negative means unlimited.
	//
	// Only the transparent entry had a cap. Both socket entries accepted whatever
	// arrived and started a goroutine per connection, so a port scan -- or a client
	// that leaks connections -- could exhaust the process's file descriptors, and the
	// console shares those descriptors: the panel would stop loading at exactly the
	// moment the operator needs it to see what happened.
	MaxConns int `json:"max_conns"`
}

// AdminListener is the console's bind address.
//
// It used to carry a Token that gated the panel. That scheme is gone: a shared
// bearer token cannot be revoked per session, cannot be changed without editing a
// file, and was sent in a query string. Logins are now a bcrypt password with a
// signed session cookie (see store.Auth). A stored `token` key in an existing
// database is simply ignored by the decoder.
type AdminListener struct {
	Enabled bool   `json:"enabled"`
	Listen  string `json:"listen"`
	// MaxWSConns caps simultaneous panel WebSocket connections. Zero means the
	// built-in default.
	//
	// The console had no cap at all: every connection costs a goroutine on a 1s
	// ticker plus a per-session write mutex, and the only thing limiting them was
	// the operator's patience in opening tabs. A script that holds a valid session
	// cookie could open them without limit -- not a privilege escalation, but a way
	// to make the panel slow for the person actually using it.
	//
	// The limit is checked before the upgrade, so a refused client gets an HTTP
	// status it can read rather than a socket that opens and is then dropped.
	MaxWSConns int `json:"max_ws_conns"`
	// MetricsEnabled exposes /metrics. Off by default.
	//
	// Prometheus scraping needs an unauthenticated endpoint (a scraper rarely has a
	// session cookie), so "always on and open" was the easy choice, and it left the
	// only data endpoint that skips auth. An operator who wants metrics opts in and
	// supplies the token the scraper will send; otherwise the endpoint does not exist.
	MetricsEnabled bool `json:"metrics_enabled"`
	// MetricsToken is the bearer token /metrics requires when it is enabled.
	//
	// Deliberately not the panel password: a scraper config is a file on another
	// machine, and a leaked scrape config must not hand over the console.
	MetricsToken string `json:"metrics_token"`
}

type Auth struct {
	Enabled  bool   `json:"enabled"`
	Username string `json:"username"`
	Password string `json:"password"`
}

type Server struct {
	HTTP       Listener      `json:"http"`
	Socks5     Listener      `json:"socks5"`
	Admin      AdminListener `json:"admin"`
	AllowCIDRs []string      `json:"allow_cidrs"`
	Auth       Auth          `json:"auth"`
}

type Refill struct {
	LowWatermark           int      `json:"low_watermark"`
	Batch                  int      `json:"batch"`
	MinInterval            Duration `json:"min_interval"`
	MaxConsecutiveFailures int      `json:"max_consecutive_failures"`
	// DegradedBackoff is the first retry delay once extraction has failed
	// MaxConsecutiveFailures times. It doubles per further failure, capped by
	// DegradedMaxBackoff.
	//
	// Without it a failing source was re-queried on every 500ms loop tick (measured
	// 2 req/s, indefinitely). Backing off is not the same as stopping: a successful
	// refill is the only thing that clears the degraded flag, so refusing to retry
	// would leave the pool permanently dead.
	DegradedBackoff    Duration `json:"degraded_backoff"`
	DegradedMaxBackoff Duration `json:"degraded_max_backoff"`
}

type TTL struct {
	Default      Duration `json:"default"`
	SafetyMargin Duration `json:"safety_margin"`
}

type Health struct {
	MaxFails int `json:"max_fails"`
	// FailCooldown is how long a retired DYNAMIC proxy waits before it may be leased
	// again.
	//
	// Note what this cannot do: a dynamic entry's life is refresh.generation_ttl (60s
	// by default), and the cooldown defaults to the same 60s. The revival branch in the
	// picker therefore almost never fires for a dynamic entry -- by the time the
	// cooldown expires, the generation it belonged to is gone. That behaviour is
	// correct (a dead short-lived IP should not be retried; every retry is billed), but
	// it means this setting only has an observable effect when it is set SHORTER than
	// the generation lifetime. Warnings() says so at startup instead of leaving the
	// operator to discover it.
	//
	// The default stays at the generation lifetime on purpose, and the warning is not a
	// defect report. Lowering it to, say, 15s would make the setting observable, at the
	// cost of retrying a dead IP inside the same generation -- and every such retry is a
	// billed lease on an address that just proved it does not work. Against suppliers
	// whose IPs die in under a minute (the common case), the retry almost always fails,
	// so the trade is one wasted charge per failure for a marginally faster recovery.
	// The knob is exposed for the operator whose supplier behaves differently.
	FailCooldown Duration `json:"fail_cooldown"`
	// FixedMaxFails and FixedFailCooldown apply to user-supplied fixed proxies
	// instead of the dynamic values above.
	//
	// They are separate because the failure semantics differ. A dynamic short-lived IP
	// that fails once is almost certainly dead and another costs a billed lease to
	// replace, so retiring on the first failure is right. A fixed proxy is the
	// operator's own long-lived server: a single failure is far more likely to be the
	// target refusing a connection (or one unlucky timeout) than a dead proxy, and
	// disabling it for a minute hides a perfectly good upstream. Defaults: 3 failures,
	// 30s cooldown.
	FixedMaxFails     int      `json:"fixed_max_fails"`
	FixedFailCooldown Duration `json:"fixed_fail_cooldown"`
}

type Pool struct {
	Rotation string `json:"rotation"`
	// MaxEntries caps how many dynamic entries the pool will hold. Zero uses the default.
	//
	// Refill.Batch is what the program ASKS a source for, not what it accepts back. A
	// source that ignores ?num= (or one pointed at a full-list endpoint by mistake)
	// returns everything it has, and every row was accepted: a few thousand entries turns
	// every Snapshot into a full copy -- and Snapshot runs once per second per open panel
	// tab -- plus a linear scan per pick.
	//
	// Over the cap, NEW entries are refused and existing ones kept. Dropping the oldest
	// would evict exactly the entries that have already proved they work in favour of
	// untested ones, which is the wrong trade for a paid, short-lived pool.
	MaxEntries            int      `json:"max_entries"`
	RotateBeforeExpiry    Duration `json:"rotate_before_expiry"`
	MaxConnectionLifetime Duration `json:"max_connection_lifetime"`
	// TunnelIdle closes an established tunnel after this much silence, so a
	// half-dead upstream cannot hold a client hostage.
	TunnelIdle Duration `json:"tunnel_idle"`
	// TunnelFirstByte bounds "client spoke, upstream never answered".
	TunnelFirstByte Duration `json:"tunnel_first_byte"`
	// TunnelStall bounds "upstream answered a little, then went silent": a
	// client stuck mid-TLS-handshake must not wait for the full idle timeout.
	TunnelStall          Duration `json:"tunnel_stall"`
	PreferSocks5ForHTTPS bool     `json:"prefer_socks5_for_https"`
	AcquireTimeout       Duration `json:"acquire_timeout"`
	Refill               Refill   `json:"refill"`
	TTL                  TTL      `json:"ttl"`
	Health               Health   `json:"health"`
}

// Dial strategies. See Dial.Strategy.
const (
	// StrategyHedge starts a new upstream every hedge_delay and takes the first success.
	StrategyHedge = "hedge"
	// StrategySequential tries one upstream at a time, moving to a different one only
	// after the previous attempt has failed.
	StrategySequential = "sequential"
)

// DialStrategies lists the valid values for the settings API and the error text.
func DialStrategies() []string { return []string{StrategyHedge, StrategySequential} }

type Dial struct {
	// TotalTimeout caps how long a client waits for a usable upstream.
	TotalTimeout Duration `json:"total_timeout"`
	// TCPTimeout caps the TCP connect to one upstream proxy.
	TCPTimeout Duration `json:"tcp_timeout"`
	// AttemptTimeout caps one upstream tunnel handshake (CONNECT / SOCKS5).
	AttemptTimeout Duration `json:"attempt_timeout"`
	// HedgeDelay is how long the first attempt may stay silent before a second
	// upstream is tried in parallel on a different IP.
	//
	// Only consulted when Strategy is hedge. In sequential mode nothing starts early,
	// so this value has no meaning and the settings page says so.
	HedgeDelay  Duration `json:"hedge_delay"`
	MaxAttempts int      `json:"max_attempts"`
	Fallback    string   `json:"fallback"`
	// Strategy selects how one client request reaches an upstream.
	//
	//	hedge      -- start another upstream every hedge_delay; first success wins.
	//	              Fast, costs more billed IPs, and can hand the origin several
	//	              requests at once for the same client action.
	//	sequential -- strictly one upstream at a time. Each failure is followed by a
	//	              different upstream, still inside total_timeout. The origin sees at
	//	              most one request at a moment, which is what some endpoints require
	//	              (nonce checks, "only the first request counts" promotions, rate
	//	              limits that count concurrent connections).
	//
	// Hedge is the default because it is what the project was built around and what
	// makes a pool of unreliable short-lived IPs usable. It is a bad default for the
	// requests above, and there was no way to ask for the other behaviour: the code
	// already had both paths, chosen by whether the request had a body, not by what
	// the operator needed.
	Strategy string `json:"strategy"`
}

type Cost struct {
	MaxLeasesPerHour int `json:"max_leases_per_hour"`
	MaxLeasesPerDay  int `json:"max_leases_per_day"`
}

type JSONParse struct {
	List string `json:"list"`
	IP   string `json:"ip"`
	Port string `json:"port"`
	Addr string `json:"addr"`
}

type Parse struct {
	Kind          string     `json:"kind"` // lines | regex | json
	Regex         string     `json:"regex"`
	ErrorPatterns []string   `json:"error_patterns"`
	JSON          *JSONParse `json:"json"`
}

type Source struct {
	Name string `json:"name"`
	Type string `json:"type"`
	// Enabled defaults to true when the key is absent: a source written by
	// hand should just work, and turning one off should be explicit.
	Enabled *bool             `json:"enabled"`
	Scheme  string            `json:"scheme"`
	URL     string            `json:"url"`
	Headers map[string]string `json:"headers"`
	Timeout Duration          `json:"timeout"`
	Parse   Parse             `json:"parse"`
	TTL     Duration          `json:"ttl"`
}

type Logging struct {
	Level     string `json:"level"`
	Dir       string `json:"dir"`
	MaxSizeMB int    `json:"max_size_mb"`
	MaxFiles  int    `json:"max_files"`
	RingLines int    `json:"ring_lines"`
}

// Default returns a fully populated configuration.
func Default() *Config {
	return &Config{
		Server: Server{
			HTTP:       Listener{Enabled: true, Listen: "127.0.0.1:8899", MaxConns: 512},
			Socks5:     Listener{Enabled: true, Listen: "127.0.0.1:8898", MaxConns: 512},
			Admin:      AdminListener{Enabled: true, Listen: "127.0.0.1:9000", MaxWSConns: 32},
			AllowCIDRs: []string{"127.0.0.1/32", "::1/128"},
			Auth:       Auth{Enabled: false, Username: "u"},
		},
		Pool: Pool{
			Rotation: "sticky",
			// The generation model already swaps whole batches. Proactively
			// rotating individual sticky leases on top of that would discard a
			// working IP and immediately acquire an equally old one, so the
			// default is off. It stays configurable for sources whose IPs expire
			// at staggered times.
			RotateBeforeExpiry:    Duration{0},
			MaxConnectionLifetime: Duration{0},
			TunnelIdle:            Duration{90 * time.Second},
			TunnelFirstByte:       Duration{10 * time.Second},
			TunnelStall:           Duration{8 * time.Second},
			PreferSocks5ForHTTPS:  true,
			// acquire_timeout answers "how long may a request wait for a usable
			// upstream", not "how long may it wait for a cooldown to end". At 5s it
			// consumed 62% of the 8s total budget during which, measured, not a
			// single upstream connection was attempted. 1.5s still covers one fast
			// refill, and the pool now fails immediately when waiting provably
			// cannot help.
			AcquireTimeout: Duration{1500 * time.Millisecond},
			MaxEntries:     2000,
			Refill: Refill{
				LowWatermark:           8,
				Batch:                  10,
				MinInterval:            Duration{time.Second},
				MaxConsecutiveFailures: 5,
				DegradedBackoff:        Duration{2 * time.Second},
				DegradedMaxBackoff:     Duration{30 * time.Second},
			},
			TTL: TTL{Default: Duration{30 * time.Minute}, SafetyMargin: Duration{60 * time.Second}},
			// Measured on this provider: a freshly extracted batch loses most of
			// its IPs within a minute, so retire on a single hard failure rather
			// than waiting for a second one that would cost another billed try.
			Health: Health{
				MaxFails:     1,
				FailCooldown: Duration{60 * time.Second},
				// See Health.FixedMaxFails: one data-path failure is not evidence
				// against an operator's own server.
				FixedMaxFails:     3,
				FixedFailCooldown: Duration{30 * time.Second},
			},
		},
		Dial: Dial{
			TotalTimeout:   Duration{8 * time.Second},
			TCPTimeout:     Duration{3 * time.Second},
			AttemptTimeout: Duration{8 * time.Second},
			HedgeDelay:     Duration{800 * time.Millisecond},
			MaxAttempts:    4,
			Fallback:       "fail",
			Strategy:       StrategyHedge,
		},
		Cost: Cost{},
		Logging: Logging{
			Level:     "info",
			Dir:       "logs",
			MaxSizeMB: 20,
			MaxFiles:  5,
			RingLines: 2000,
		},
		Transparent: Transparent{
			Enabled:  false, // opting in per process is the only safe default
			Listen:   "127.0.0.1:8897",
			Driver:   "auto",
			SniSniff: true,
			ExcludeNames: []string{
				"system", "idle", "msmpeng.exe", "svchost.exe", "lsass.exe",
				"services.exe", "wininit.exe", "csrss.exe", "smss.exe",
			},
			// Dev mode is how this tool is developed. The host process that runs it
			// is a node.exe agent, so hijacking node.exe during development kills
			// the session instead of demonstrating anything.
			DevExcludeNames: []string{"node.exe"},
			ExcludeTargets: []string{
				"127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12",
				"192.168.0.0/16", "169.254.0.0/16", "::1/128", "fc00::/7", "fe80::/10",
			},
			ExcludePorts:   []int{135, 139, 445, 3389},
			MaxConnections: 256,
		},
		Refresh: Refresh{
			Mode:              "prefetch",
			GenerationTTL:     Duration{60 * time.Second},
			PrefetchLead:      Duration{10 * time.Second},
			StrictWaitTimeout: Duration{15 * time.Second},
		},
		Probe: Probe{
			Mode:        "tcp",
			Timeout:     Duration{800 * time.Millisecond},
			Concurrency: 8,
		},
		Stats: Stats{Persist: true, RetainMinutes: 180},

		// fixed_first is the cheapest default: the fixed proxies are already paid
		// for, while every dynamic lease is a billed request.
		PoolMode: PoolModeFixedFirst,
		Fixed: Fixed{
			// soft by default: an automatic verdict that a paid proxy is dead must
			// be one click to undo, and re-entering a password is not one click.
			RemovalMode:      FixedRemovalSoft,
			RecycleRetention: Duration{7 * 24 * time.Hour},
			// The file is written back every 30s when dirty, so a crash loses at
			// most half a minute of counter updates and never an address the
			// operator typed.
			FlushInterval: Duration{30 * time.Second},
			DefaultScheme: "http",
		},
		Check: Check{
			Enabled: true,
			// protocol, not tcp: on a real provider a third of the IPs that accept
			// a TCP connection then refuse to forward, so a tcp-only check calls
			// dead proxies healthy and the panel reports a healthy pool that fails
			// every request.
			Depth:         CheckDepthProtocol,
			Interval:      Duration{10 * time.Minute},
			Jitter:        Duration{30 * time.Second},
			Concurrency:   16,
			Timeout:       Duration{8 * time.Second},
			FailThreshold: 3,
			Cooldown:      Duration{30 * time.Minute},
			Canary:        "www.gstatic.com:443",
			RetestValid:   false,
			CanaryProbe:   true,
			MinInterval:   Duration{time.Minute},
		},
		Admin: Admin{Username: "admin"},
	}
}

// warn records a value that was replaced during Normalize.
//
// Normalize is called from both Load (a hand-edited file) and applySettings (the
// API). The API validates before normalizing and rejects bad input with a 400, but
// a file cannot be rejected one field at a time -- refusing to start over a typo in
// logging.level would be worse than starting with a logged warning. Collected here
// and surfaced by Load's caller so the substitution is never silent.
func (c *Config) warn(field, msg string) {
	c.warnings = append(c.warnings, fmt.Sprintf("%s: %s", field, msg))
}

// Normalize fills zero values with defaults and expands env references.
func (c *Config) Normalize() {
	d := Default()

	if c.Server.HTTP.Listen == "" {
		c.Server.HTTP.Listen = d.Server.HTTP.Listen
	}
	if c.Server.Socks5.Listen == "" {
		c.Server.Socks5.Listen = d.Server.Socks5.Listen
	}
	if c.Server.Admin.Listen == "" {
		c.Server.Admin.Listen = d.Server.Admin.Listen
	}
	if len(c.Server.AllowCIDRs) == 0 {
		c.Server.AllowCIDRs = d.Server.AllowCIDRs
	}
	if c.Server.Auth.Username == "" {
		c.Server.Auth.Username = d.Server.Auth.Username
	}
	c.Server.Auth.Password = ExpandEnv(c.Server.Auth.Password)

	switch strings.ToLower(strings.TrimSpace(c.Pool.Rotation)) {
	// per_process only differs from per_client in how the caller forms the key
	// (tun:<exe> instead of an address) and is therefore handled by the pool as
	// per_client. Listing it here is not enough on its own: Normalize runs before
	// validation and would otherwise reset it to the default, silently ignoring
	// the operator's choice.
	case "sticky", "per_client", "per_connection", "per_process":
		c.Pool.Rotation = strings.ToLower(strings.TrimSpace(c.Pool.Rotation))
	default:
		c.Pool.Rotation = d.Pool.Rotation
	}
	if c.Pool.RotateBeforeExpiry.Duration < 0 {
		c.Pool.RotateBeforeExpiry = d.Pool.RotateBeforeExpiry
	}
	// A negative lifetime is not equivalent to 0. Every reader tests `> 0`
	// (httpserver/transparent/socks5 use it as "cap the tunnel idle time"), so a
	// negative value silently behaves like "no cap" while the config file says -3s
	// and the panel echoes -3 back. Clamp instead of keeping a value whose meaning
	// is only an accident of the comparison.
	if c.Pool.MaxConnectionLifetime.Duration < 0 {
		c.Pool.MaxConnectionLifetime = Duration{0}
	}
	if c.Pool.TunnelIdle.Duration <= 0 {
		c.Pool.TunnelIdle = d.Pool.TunnelIdle
	}
	if c.Pool.TunnelFirstByte.Duration < 0 {
		c.Pool.TunnelFirstByte = d.Pool.TunnelFirstByte
	}
	if c.Pool.TunnelStall.Duration <= 0 {
		c.Pool.TunnelStall = d.Pool.TunnelStall
	}
	if c.Pool.TunnelStall.Duration <= 0 {
		c.Pool.TunnelStall = d.Pool.TunnelStall
	}
	if c.Pool.AcquireTimeout.Duration <= 0 {
		c.Pool.AcquireTimeout = d.Pool.AcquireTimeout
	}
	if c.Pool.Refill.LowWatermark <= 0 {
		c.Pool.Refill.LowWatermark = d.Pool.Refill.LowWatermark
	}
	if c.Pool.MaxEntries <= 0 {
		c.Pool.MaxEntries = d.Pool.MaxEntries
	}
	if c.Pool.Refill.Batch <= 0 {
		c.Pool.Refill.Batch = d.Pool.Refill.Batch
	}
	if c.Pool.Refill.MinInterval.Duration <= 0 {
		c.Pool.Refill.MinInterval = d.Pool.Refill.MinInterval
	}
	if c.Pool.Refill.MaxConsecutiveFailures <= 0 {
		c.Pool.Refill.MaxConsecutiveFailures = d.Pool.Refill.MaxConsecutiveFailures
	}
	if c.Pool.Refill.DegradedBackoff.Duration <= 0 {
		c.Pool.Refill.DegradedBackoff = d.Pool.Refill.DegradedBackoff
	}
	if c.Pool.Refill.DegradedMaxBackoff.Duration <= 0 {
		c.Pool.Refill.DegradedMaxBackoff = d.Pool.Refill.DegradedMaxBackoff
	}
	if c.Pool.TTL.Default.Duration <= 0 {
		c.Pool.TTL.Default = d.Pool.TTL.Default
	}
	if c.Pool.Health.MaxFails <= 0 {
		c.Pool.Health.MaxFails = d.Pool.Health.MaxFails
	}
	if c.Pool.Health.FixedMaxFails <= 0 {
		c.Pool.Health.FixedMaxFails = d.Pool.Health.FixedMaxFails
	}
	if c.Pool.Health.FixedFailCooldown.Duration <= 0 {
		c.Pool.Health.FixedFailCooldown = d.Pool.Health.FixedFailCooldown
	}
	if c.Pool.Health.FailCooldown.Duration <= 0 {
		c.Pool.Health.FailCooldown = d.Pool.Health.FailCooldown
	}

	if c.Dial.TotalTimeout.Duration <= 0 {
		c.Dial.TotalTimeout = d.Dial.TotalTimeout
	}
	if c.Dial.TCPTimeout.Duration <= 0 {
		c.Dial.TCPTimeout = d.Dial.TCPTimeout
	}
	if c.Dial.AttemptTimeout.Duration <= 0 {
		c.Dial.AttemptTimeout = d.Dial.AttemptTimeout
	}
	if c.Dial.HedgeDelay.Duration <= 0 {
		c.Dial.HedgeDelay = d.Dial.HedgeDelay
	}
	if c.Dial.MaxAttempts <= 0 {
		c.Dial.MaxAttempts = d.Dial.MaxAttempts
	}
	// Absent means hedge: an existing database has no such key, and silently switching
	// everyone to sequential would change behaviour on upgrade without anyone asking.
	//
	// Folded to canonical form here rather than only in ValidateRawInput, because the
	// two used to disagree: validation accepted "Sequential" (it lowercases before
	// comparing) while Dialer.Strategy compared the stored string exactly, so a value
	// that passed every check ran as hedge. Storing the canonical spelling makes the
	// comparison downstream trivially correct instead of requiring every reader to
	// remember to fold.
	c.Dial.Strategy = strings.ToLower(strings.TrimSpace(c.Dial.Strategy))
	if c.Dial.Strategy == "" {
		c.Dial.Strategy = StrategyHedge
	}
	if c.Dial.AttemptTimeout.Duration > c.Dial.TotalTimeout.Duration {
		c.Dial.AttemptTimeout = c.Dial.TotalTimeout
	}
	if c.Dial.HedgeDelay.Duration >= c.Dial.TotalTimeout.Duration {
		c.Dial.HedgeDelay = Duration{c.Dial.TotalTimeout.Duration / 4}
	}
	if c.Dial.Fallback == "" {
		c.Dial.Fallback = d.Dial.Fallback
	}
	c.Dial.Fallback = strings.ToLower(strings.TrimSpace(c.Dial.Fallback))
	// Strict wait cannot outlive the dial budget: Acquire runs inside a
	// TotalTimeout context, so anything above it is unreachable and anything below
	// it silently truncates the wait the operator configured.
	if c.Refresh.StrictWaitTimeout.Duration > c.Dial.TotalTimeout.Duration {
		c.Refresh.StrictWaitTimeout = c.Dial.TotalTimeout
	}
	// acquire_timeout is spent before any upstream is tried. Left larger than
	// total_timeout it consumes the whole budget queueing inside the pool, and the
	// dialer's own context then cancels every attempt before it starts: the client
	// waits the full budget and is guaranteed to fail. Capped at half the budget so a
	// lease always leaves something to dial with.
	if maxAcquire := c.Dial.TotalTimeout.Duration / 2; maxAcquire > 0 &&
		c.Pool.AcquireTimeout.Duration > maxAcquire {
		c.Pool.AcquireTimeout = Duration{Duration: maxAcquire}
	}

	// A bad logging.level in the file used to survive Normalize untouched:
	// applog.ParseLevel silently ran at info while GET /api/settings echoed the
	// nonsense back, and because applySettings validates the merged clone, that one
	// stale value made every unrelated save fail with an error about a field the
	// operator never touched. Coerce it here and leave a warning for the caller to
	// log, so the file path degrades gracefully while the API path still rejects
	// (ValidateRawInput runs before Normalize).
	if c.Logging.Level == "" {
		c.Logging.Level = d.Logging.Level
	} else if lv := strings.ToLower(strings.TrimSpace(c.Logging.Level)); lv == "warning" {
		c.Logging.Level = "warn"
	} else {
		switch lv {
		case "debug", "info", "warn", "error":
			c.Logging.Level = lv
		default:
			c.warn("logging.level", fmt.Sprintf("%q 不是合法级别，已改为 info", c.Logging.Level))
			c.Logging.Level = "info"
		}
	}
	if c.Logging.Dir == "" {
		c.Logging.Dir = d.Logging.Dir
	}
	if c.Logging.MaxSizeMB <= 0 {
		c.Logging.MaxSizeMB = d.Logging.MaxSizeMB
	}
	if c.Logging.MaxFiles <= 0 {
		c.Logging.MaxFiles = d.Logging.MaxFiles
	}
	if c.Logging.RingLines <= 0 {
		c.Logging.RingLines = d.Logging.RingLines
	}

	for i := range c.Sources {
		s := &c.Sources[i]
		if s.Type == "" {
			s.Type = "generic"
		}
		if s.Scheme == "" {
			s.Scheme = "http"
		}
		s.Scheme = strings.ToLower(strings.TrimSpace(s.Scheme))
		if s.Timeout.Duration <= 0 {
			s.Timeout = Duration{10 * time.Second}
		}
		if s.TTL.Duration <= 0 {
			s.TTL = c.Pool.TTL.Default
		}
		if s.Parse.Kind == "" {
			s.Parse.Kind = "lines"
		}
		s.Parse.Kind = strings.ToLower(strings.TrimSpace(s.Parse.Kind))
		if s.Parse.Kind == "regex" && s.Parse.Regex == "" {
			s.Parse.Regex = defaultIPPortRegex
		}
	}
	// Transparent
	switch strings.ToLower(strings.TrimSpace(c.Transparent.Driver)) {
	case driverNetfilter, driverAuto:
		c.Transparent.Driver = strings.ToLower(strings.TrimSpace(c.Transparent.Driver))
	default:
		c.Transparent.Driver = d.Transparent.Driver
	}
	if c.Transparent.Listen == "" {
		c.Transparent.Listen = d.Transparent.Listen
	}
	// nil means "the key was not in the file", so the default applies. A non-nil
	// empty slice means "the operator emptied this list" and must stay empty.
	//
	// The previous condition was len(...) == 0, which cannot tell those apart:
	// clearing an exclusion list from the panel (or writing `exclude_processes: []`
	// by hand) returned "全部设置已生效" and then Normalize silently restored all
	// nine defaults. For an exclusion list that is a safety-relevant lie -- the
	// operator believes system processes are now eligible or excluded when the
	// opposite is true. The stored JSON keeps the distinction: an absent key leaves the
	// pre-seeded default in place, an explicit [] yields a non-nil empty slice.
	if c.Transparent.ExcludeTargets == nil {
		c.Transparent.ExcludeTargets = d.Transparent.ExcludeTargets
	}
	if c.Transparent.ExcludeNames == nil {
		c.Transparent.ExcludeNames = d.Transparent.ExcludeNames
	}
	if c.Transparent.MaxConnections <= 0 {
		c.Transparent.MaxConnections = d.Transparent.MaxConnections
	}
	// DevExcludeNames is not serialised (json:"-"), so every load from the database
	// produces an empty slice. Refilling it from the defaults is what makes --dev keep
	// working across restarts; the alternative -- trusting whatever was in the row --
	// is exactly the bug that made a dev session leak node.exe into production.
	if len(c.Transparent.DevExcludeNames) == 0 {
		c.Transparent.DevExcludeNames = cloneSlice(d.Transparent.DevExcludeNames)
	}
	c.Transparent.IncludeNames = normalizeNames(c.Transparent.IncludeNames)
	c.Transparent.ExcludeNames = normalizeNames(c.Transparent.ExcludeNames)
	c.Transparent.DevExcludeNames = normalizeNames(c.Transparent.DevExcludeNames)

	// Refresh
	switch strings.ToLower(strings.TrimSpace(c.Refresh.Mode)) {
	case "prefetch", "strict":
		c.Refresh.Mode = strings.ToLower(strings.TrimSpace(c.Refresh.Mode))
	default:
		c.Refresh.Mode = d.Refresh.Mode
	}
	if c.Refresh.GenerationTTL.Duration <= 0 {
		c.Refresh.GenerationTTL = d.Refresh.GenerationTTL
	}
	if c.Refresh.PrefetchLead.Duration < 0 {
		c.Refresh.PrefetchLead = d.Refresh.PrefetchLead
	}
	if c.Refresh.StrictWaitTimeout.Duration <= 0 {
		c.Refresh.StrictWaitTimeout = d.Refresh.StrictWaitTimeout
	}

	// Probe
	switch strings.ToLower(strings.TrimSpace(c.Probe.Mode)) {
	case "none", "tcp", "syn":
		c.Probe.Mode = strings.ToLower(strings.TrimSpace(c.Probe.Mode))
	default:
		c.Probe.Mode = d.Probe.Mode
	}
	if c.Probe.Timeout.Duration <= 0 {
		c.Probe.Timeout = d.Probe.Timeout
	}
	if c.Probe.Concurrency <= 0 {
		c.Probe.Concurrency = d.Probe.Concurrency
	}

	// Stats
	if c.Stats.RetainMinutes <= 0 {
		c.Stats.RetainMinutes = d.Stats.RetainMinutes
	}

	// Pool mode
	switch strings.ToLower(strings.TrimSpace(c.PoolMode)) {
	case PoolModeFixedFirst, PoolModeDynamicFirst, PoolModeFixedOnly, PoolModeDynamicOnly:
		c.PoolMode = strings.ToLower(strings.TrimSpace(c.PoolMode))
	case "":
		c.PoolMode = d.PoolMode
	default:
		c.warn("pool_mode", fmt.Sprintf("%q 不是合法模式，已改为 %s", c.PoolMode, d.PoolMode))
		c.PoolMode = d.PoolMode
	}

	// Fixed pool policy
	switch strings.ToLower(strings.TrimSpace(c.Fixed.RemovalMode)) {
	case FixedRemovalSoft, FixedRemovalHard, FixedRemovalRecycle:
		c.Fixed.RemovalMode = strings.ToLower(strings.TrimSpace(c.Fixed.RemovalMode))
	case "":
		c.Fixed.RemovalMode = d.Fixed.RemovalMode
	default:
		c.warn("fixed.removal_mode", fmt.Sprintf("%q 不是合法模式，已改为 %s", c.Fixed.RemovalMode, d.Fixed.RemovalMode))
		c.Fixed.RemovalMode = d.Fixed.RemovalMode
	}
	// A non-positive retention means "never purge", which is a legitimate choice
	// and must not be replaced by the default: an operator who sets 0 wants the
	// bin to keep everything.
	if c.Fixed.RecycleRetention.Duration < 0 {
		c.Fixed.RecycleRetention = Duration{0}
	}
	if c.Fixed.FlushInterval.Duration <= 0 {
		c.Fixed.FlushInterval = d.Fixed.FlushInterval
	}
	c.Fixed.FetchURL = strings.TrimSpace(c.Fixed.FetchURL)
	c.Fixed.DefaultScheme = strings.ToLower(strings.TrimSpace(c.Fixed.DefaultScheme))
	if c.Fixed.DefaultScheme != "http" && c.Fixed.DefaultScheme != "socks5" {
		if c.Fixed.DefaultScheme != "" {
			c.warn("fixed.default_scheme", fmt.Sprintf("%q 不是合法协议，已改为 http", c.Fixed.DefaultScheme))
		}
		c.Fixed.DefaultScheme = d.Fixed.DefaultScheme
	}

	// Check scheduler
	switch strings.ToLower(strings.TrimSpace(c.Check.Depth)) {
	case CheckDepthProtocol, CheckDepthTCP:
		c.Check.Depth = strings.ToLower(strings.TrimSpace(c.Check.Depth))
	case "":
		c.Check.Depth = d.Check.Depth
	default:
		c.warn("check.depth", fmt.Sprintf("%q 不是合法深度，已改为 %s", c.Check.Depth, d.Check.Depth))
		c.Check.Depth = d.Check.Depth
	}
	if c.Check.Interval.Duration <= 0 {
		c.Check.Interval = d.Check.Interval
	}
	if c.Check.Jitter.Duration < 0 {
		c.Check.Jitter = d.Check.Jitter
	}
	if c.Check.Concurrency <= 0 {
		c.Check.Concurrency = d.Check.Concurrency
	}
	if c.Check.Timeout.Duration <= 0 {
		c.Check.Timeout = d.Check.Timeout
	}
	if c.Check.FailThreshold <= 0 {
		c.Check.FailThreshold = d.Check.FailThreshold
	}
	if c.Check.Cooldown.Duration < 0 {
		c.Check.Cooldown = d.Check.Cooldown
	}
	c.Check.Canary = strings.TrimSpace(c.Check.Canary)
	if c.Check.Canary == "" {
		c.Check.Canary = d.Check.Canary
	}
	// Zero MinInterval would make the floor meaningless, and the scheduler would
	// then accept "check every second" -- thousands of billed handshakes an hour
	// from a field the operator set while thinking about something else.
	if c.Check.MinInterval.Duration <= 0 {
		c.Check.MinInterval = d.Check.MinInterval
	}

	if c.Server.Admin.MaxWSConns <= 0 {
		c.Server.Admin.MaxWSConns = d.Server.Admin.MaxWSConns
	}

	// Negative means "unlimited", so only zero is filled in.
	if c.Server.HTTP.MaxConns == 0 {
		c.Server.HTTP.MaxConns = d.Server.HTTP.MaxConns
	}
	if c.Server.Socks5.MaxConns == 0 {
		c.Server.Socks5.MaxConns = d.Server.Socks5.MaxConns
	}
	// An enabled /metrics with no token is the unauthenticated endpoint this setting
	// exists to remove. Refusing to serve it (rather than inventing a token) keeps the
	// failure visible: the operator enables metrics, the scrape gets 404, and the
	// settings page says why.
	c.Server.Admin.MetricsToken = strings.TrimSpace(c.Server.Admin.MetricsToken)

	c.Admin.Username = strings.TrimSpace(c.Admin.Username)
	if c.Admin.Username == "" {
		c.Admin.Username = d.Admin.Username
	}

	// The old two-list model is gone. Fold any value that survived from it into
	// the unified rule lists so a database written by the old code keeps working
	// rather than silently hijacking nothing.
	c.Transparent.IncludeNames = normalizeNames(c.Transparent.IncludeNames)
	c.Transparent.ExcludeNames = normalizeNames(c.Transparent.ExcludeNames)
	c.Transparent.DevExcludeNames = normalizeNames(c.Transparent.DevExcludeNames)
}

// IsEnabled reports whether this source should be used (default true).
func (s Source) IsEnabled() bool { return s.Enabled == nil || *s.Enabled }

// EnabledSources returns the sources that are switched on.
func (c *Config) EnabledSources() []Source {
	out := make([]Source, 0, len(c.Sources))
	for _, s := range c.Sources {
		if s.IsEnabled() {
			out = append(out, s)
		}
	}
	return out
}

func (c *Config) Validate() error {
	if !c.Server.HTTP.Enabled && !c.Server.Socks5.Enabled {
		return fmt.Errorf("http 与 socks5 入口至少启用一个")
	}
	if c.Server.Auth.Enabled && c.Server.Auth.Password == "" {
		return fmt.Errorf("server.auth.enabled=true 但 password 为空 (可用 env:IPP_PROXY_PASS)")
	}
	for _, cidr := range c.Server.AllowCIDRs {
		if _, err := netip.ParsePrefix(strings.TrimSpace(cidr)); err != nil {
			return fmt.Errorf("server.allow_cidrs 含非法 CIDR %q: %w", cidr, err)
		}
	}
	// Listeners are validated before anything that reasons about them.
	//
	// The admin password rule calls isLoopback(listen), and isLoopback("nonsense")
	// returns false -- so a malformed address was reported as "非本机监听，必须设置
	// 密码", an error about a different field that would send the operator to set a
	// password for an address that can never bind. Validate the shape first so the
	// message names the actual problem.
	// Every listener is checked here, not just the transparent one.
	//
	// The three server addresses had no validation at all: PUT {"server":{"admin":
	// {"listen":"127.0.0.1:99999"}}} answered "需要重启才能生效", wrote it to
	// the settings row, and only on the next start did the panel fail to bind -- taking
	// away the very UI needed to fix the typo. A listener address has a definition
	// (resolvable host, port 1-65535); anything else can only end that way.
	// Two listeners on one address cannot both bind, and the failure would surface at
	// startup as a bare "address already in use" with no hint about which pair
	// collided -- after the operator had already been told the settings were accepted.
	// Catch it here, where the message can name both fields.
	//
	// Compared after normalisation because "127.0.0.1:9000", "localhost:9000" and
	// ":9000" can resolve to the same socket; the literal strings are compared, which
	// is stricter than the socket layer and therefore cannot miss a real collision it
	// would catch (only mention two addresses that might not actually clash).
	bound := map[string]string{}
	for _, l := range []struct{ name, addr string }{
		{"server.http.listen", c.Server.HTTP.Listen},
		{"server.socks5.listen", c.Server.Socks5.Listen},
		{"server.admin.listen", c.Server.Admin.Listen},
	} {
		if err := validateListen(l.name, l.addr); err != nil {
			return err
		}
		key := canonicalListen(l.addr)
		if prev, dup := bound[key]; dup {
			return fmt.Errorf("%s 与 %s 使用了同一个监听地址 %s，两者无法同时启动",
				prev, l.name, l.addr)
		}
		bound[key] = l.name
	}
	// The console stores upstream proxy credentials, so exposing it beyond
	// loopback without a password is not a warning-level problem.
	if c.Server.Admin.Enabled && !isLoopback(c.Server.Admin.Listen) && !c.Admin.HasPassword {
		return fmt.Errorf("面板监听 %s 不是本机地址，必须先设置面板密码（否则任何能访问该端口的人都能读到上游代理账号）", c.Server.Admin.Listen)
	}

	// Only dynamic_only makes a source mandatory.
	//
	// fixed_first falls back to the dynamic pool when the fixed pool is empty or
	// entirely disabled, so it does read as "needs a source" -- but rejecting it
	// here makes the setup wizard impossible to complete on a fresh install: the
	// wizard asks for listeners and a password, not for a paid extraction account,
	// and the default mode is fixed_first. The honest handling is a warning (see
	// Warnings) rather than a hard error, because a fixed-only deployment that
	// happens to run in fixed_first still works until both pools are empty.
	//
	// dynamic_only has no fallback at all, so without a source every request would
	// fail and there is nothing to warn about after the fact.
	if c.PoolMode == PoolModeDynamicOnly && len(c.EnabledSources()) == 0 {
		return fmt.Errorf("pool_mode=%s 没有任何回退池，必须至少配置一个启用的提取源（sources）", c.PoolMode)
	}
	for _, s := range c.EnabledSources() {
		if s.Name == "" {
			return fmt.Errorf("sources 项缺少 name")
		}
		if s.URL == "" {
			return fmt.Errorf("source %q 缺少 url", s.Name)
		}
		if s.Scheme != "http" && s.Scheme != "socks5" {
			return fmt.Errorf("source %q 的 scheme 必须是 http 或 socks5", s.Name)
		}
		switch s.Parse.Kind {
		case "lines", "regex", "json":
		default:
			return fmt.Errorf("source %q 的 parse.kind 必须是 lines/regex/json", s.Name)
		}
		if s.Parse.Regex != "" {
			if _, err := regexp.Compile(s.Parse.Regex); err != nil {
				return fmt.Errorf("source %q 的 parse.regex 非法: %w", s.Name, err)
			}
		}
		for _, p := range s.Parse.ErrorPatterns {
			if _, err := regexp.Compile(p); err != nil {
				return fmt.Errorf("source %q 的 error_patterns %q 非法: %w", s.Name, p, err)
			}
		}
	}
	if c.Dial.Fallback != "fail" && c.Dial.Fallback != "direct" {
		return fmt.Errorf("dial.fallback 必须是 fail 或 direct")
	}
	switch c.Transparent.Driver {
	case driverNetfilter, driverAuto:
	default:
		return fmt.Errorf("transparent.driver 必须是 netfilter/auto")
	}
	// These are validated whether or not the driver is enabled.
	//
	// Guarding on Enabled let a bad value be stored while the feature was off and
	// only surface later, on the unrelated PUT that turned it on: the operator
	// saved "nonsense" as a listen address, then a later toggle failed with an
	// error about a field they were not editing. Validate what is stored, always.
	if err := validateListen("transparent.listen", c.Transparent.Listen); err != nil {
		return err
	}
	for _, cidr := range c.Transparent.ExcludeTargets {
		if _, err := netip.ParsePrefix(strings.TrimSpace(cidr)); err != nil {
			return fmt.Errorf("transparent.exclude_targets 含非法 CIDR %q: %w", cidr, err)
		}
	}
	for _, port := range c.Transparent.ExcludePorts {
		if port < 1 || port > 65535 {
			return fmt.Errorf("transparent.exclude_ports 含非法端口 %d（必须在 1-65535 之间）", port)
		}
	}
	switch c.Refresh.Mode {
	case "prefetch", "strict":
	default:
		return fmt.Errorf("refresh.mode 必须是 prefetch 或 strict")
	}
	switch c.Probe.Mode {
	case "none", "tcp", "syn":
	default:
		return fmt.Errorf("probe.mode 必须是 none/tcp/syn")
	}
	switch c.PoolMode {
	case PoolModeFixedFirst, PoolModeDynamicFirst, PoolModeFixedOnly, PoolModeDynamicOnly:
	default:
		return fmt.Errorf("pool_mode 必须是 %s", strings.Join(PoolModes(), "/"))
	}
	switch c.Fixed.RemovalMode {
	case FixedRemovalSoft, FixedRemovalHard, FixedRemovalRecycle:
	default:
		return fmt.Errorf("fixed.removal_mode 必须是 %s", strings.Join(FixedRemovalModes(), "/"))
	}
	if c.Fixed.DefaultScheme != "http" && c.Fixed.DefaultScheme != "socks5" {
		return fmt.Errorf("fixed.default_scheme 必须是 http 或 socks5")
	}
	// Catch a typo'd pull URL at save time rather than when the operator clicks
	// 「重新拉取」. Only the scheme is checked here: the host may legitimately be a
	// machine on the LAN, and a network probe during a settings save would make the
	// save fail for an unrelated outage.
	if c.Fixed.FetchURL != "" {
		u, err := url.Parse(c.Fixed.FetchURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return fmt.Errorf("fixed.fetch_url 必须是完整的 http:// 或 https:// 地址")
		}
	}
	switch c.Check.Depth {
	case CheckDepthProtocol, CheckDepthTCP:
	default:
		return fmt.Errorf("check.depth 必须是 %s", strings.Join(CheckDepths(), "/"))
	}
	if _, _, err := net.SplitHostPort(c.Check.Canary); err != nil {
		return fmt.Errorf("check.canary 必须是 host:port: %w", err)
	}
	return nil
}

// EffectiveExcludeNames returns the exclusion list the driver should use.
//
// devMode is the only input that differs between a development run and a
// production one: --dev appends DevExcludeNames so a rule for the process hosting
// the developer's own session cannot take that session offline. Everything else is
// identical, which is the point -- the code path being tested is the real one.
func (c *Config) EffectiveExcludeNames(devMode bool) []string {
	out := make([]string, 0, len(c.Transparent.ExcludeNames)+len(c.Transparent.DevExcludeNames))
	out = append(out, c.Transparent.ExcludeNames...)
	if !devMode {
		return out
	}
	seen := make(map[string]struct{}, len(out))
	for _, n := range out {
		seen[n] = struct{}{}
	}
	for _, n := range c.Transparent.DevExcludeNames {
		n = strings.ToLower(strings.TrimSpace(n))
		if n == "" {
			continue
		}
		if _, dup := seen[n]; dup {
			continue
		}
		seen[n] = struct{}{}
		out = append(out, n)
	}
	return out
}

// NeedsDynamicPool reports whether dynamic proxies may be selected.
func (c *Config) NeedsDynamicPool() bool {
	return c.PoolMode != PoolModeFixedOnly
}

// normalizeNames lower-cases and trims a list of exe names, dropping empties.
func normalizeNames(in []string) []string {
	out := make([]string, 0, len(in))
	seen := make(map[string]struct{}, len(in))
	for _, n := range in {
		n = strings.ToLower(strings.TrimSpace(n))
		if n == "" {
			continue
		}
		if _, ok := seen[n]; ok {
			continue
		}
		seen[n] = struct{}{}
		out = append(out, n)
	}
	return out
}

// Warnings reports risky-but-allowed settings, including any value Normalize had
// to replace. Both belong in the same place: the operator reads one list after
// startup and sees "your file said X, the process is using Y" next to "this
// listener has no auth".
func (c *Config) Warnings() []string {
	out := append([]string(nil), c.warnings...)
	// allow_cidrs that cannot admit any real client is the one combination that makes a
	// LAN listener look broken rather than insecure.
	//
	// The default is 127.0.0.1/32 + ::1/128, chosen for the loopback-only default
	// listener. Changing the listener to 0.0.0.0 without touching the CIDR list then
	// produces a proxy port that accepts connections and immediately refuses them with
	// "来源地址不在 allow_cidrs 白名单内". Validate cannot reject it -- a machine may
	// legitimately expose the port for a local forwarder -- so it is a warning, and a
	// loud one: it is indistinguishable from a firewall problem until you read this.
	if !isLoopback(c.Server.HTTP.Listen) || !isLoopback(c.Server.Socks5.Listen) {
		if onlyLoopbackCIDRs(c.Server.AllowCIDRs) {
			out = append(out, fmt.Sprintf(
				"入口监听在非本机地址（http=%s socks5=%s），但 server.allow_cidrs 只包含回环地址 %v："+
					"来自局域网的连接会全部被拒绝。请在该列表里加上来源网段（例如 192.168.0.0/16）",
				c.Server.HTTP.Listen, c.Server.Socks5.Listen, c.Server.AllowCIDRs))
		}
	}
	if c.Server.HTTP.Enabled && !isLoopback(c.Server.HTTP.Listen) && !c.Server.Auth.Enabled {
		out = append(out, fmt.Sprintf("http 入口监听 %s 但未启用 server.auth，局域网内任何人可用", c.Server.HTTP.Listen))
	}
	if c.Server.Socks5.Enabled && !isLoopback(c.Server.Socks5.Listen) && !c.Server.Auth.Enabled {
		out = append(out, fmt.Sprintf("socks5 入口监听 %s 但未启用 server.auth，局域网内任何人可用", c.Server.Socks5.Listen))
	}
	// A check interval below the floor is accepted and then ignored, which is exactly the
	// "saved but not in effect" shape this project keeps removing. It cannot be an error
	// -- the floor is a legitimate limit -- so it is said out loud at every start.
	// A cooldown at or above the generation lifetime is inert for dynamic entries. Not a
	// misconfiguration -- the defaults produce it -- but the setting then looks like a
	// knob that does nothing, which is worse than no knob.
	if c.Pool.Health.FailCooldown.Duration > 0 && c.Refresh.GenerationTTL.Duration > 0 &&
		c.Pool.Health.FailCooldown.Duration >= c.Refresh.GenerationTTL.Duration &&
		c.PoolMode != PoolModeFixedOnly {
		out = append(out, fmt.Sprintf(
			"pool.health.fail_cooldown=%v 不短于 refresh.generation_ttl=%v：动态代理被淘汰后，"+
				"冷却到期时它所属的那一批通常已经过期，所以这个值对动态池基本不会有可观察的效果"+
				"（对固定池仍然生效）。想让淘汰的短效 IP 在一个代次内被重试，把 fail_cooldown 调到"+
				"小于 %v",
			c.Pool.Health.FailCooldown.Duration, c.Refresh.GenerationTTL.Duration,
			c.Refresh.GenerationTTL.Duration))
	}
	if c.Check.Enabled && c.Check.MinInterval.Duration > 0 &&
		c.Check.Interval.Duration > 0 && c.Check.Interval.Duration < c.Check.MinInterval.Duration {
		out = append(out, fmt.Sprintf(
			"check.interval=%v 小于 check.min_interval=%v，实际会按 %v 运行。"+
				"要让更短的间隔生效，先把 min_interval 调低",
			c.Check.Interval.Duration, c.Check.MinInterval.Duration, c.Check.MinInterval.Duration))
	}
	if c.PoolMode != PoolModeFixedOnly && len(c.EnabledSources()) == 0 {
		out = append(out, fmt.Sprintf(
			"pool_mode=%s 在固定池为空时会回落到动态池，但当前没有任何启用的提取源：动态池将始终为空。"+
				"请到「设置 → 提取源」配置，或把选池模式改成 fixed_only", c.PoolMode))
	}
	// Overlapping listeners. The duplicate check in Validate only folds aliases of the
	// SAME bind (":9000" == "0.0.0.0:9000"); a wildcard and a loopback entry on the
	// same port are left distinct because on Windows they can both bind. What they
	// cannot do is offer a predictable split: which listener receives a loopback
	// connection depends on the bind order. That is worth saying out loud but not
	// worth refusing to start over.
	type listener struct {
		name    string
		addr    string
		enabled bool
	}
	all := []listener{
		{name: "http", addr: c.Server.HTTP.Listen, enabled: c.Server.HTTP.Enabled},
		{name: "socks5", addr: c.Server.Socks5.Listen, enabled: c.Server.Socks5.Enabled},
		{name: "admin", addr: c.Server.Admin.Listen, enabled: c.Server.Admin.Enabled},
	}
	byPort := map[string][]listener{}
	for _, l := range all {
		if !l.enabled {
			continue
		}
		host, port, err := net.SplitHostPort(strings.TrimSpace(l.addr))
		if err != nil || port == "" {
			continue
		}
		_ = host
		byPort[port] = append(byPort[port], l)
	}
	for port, ls := range byPort {
		if len(ls) < 2 {
			continue
		}
		// Only report when the pair is NOT the same socket. Identical addresses are
		// already a hard error in Validate; reporting them again here would be noise.
		sameSocket := true
		for _, l := range ls[1:] {
			if canonicalListen(l.addr) != canonicalListen(ls[0].addr) {
				sameSocket = false
				break
			}
		}
		if sameSocket {
			continue
		}
		var names []string
		for _, l := range ls {
			names = append(names, fmt.Sprintf("%s (%s)", l.name, l.addr))
		}
		out = append(out, fmt.Sprintf(
			"%s 监听同一端口 %s 的不同地址：本机回环连接最终落到哪个监听取决于绑定顺序，"+
				"行为不确定。建议改成不同端口", strings.Join(names, " 与 "), port))
	}

	for _, s := range c.EnabledSources() {
		if s.Parse.Kind == "lines" && s.Parse.Regex == "" {
			out = append(out, fmt.Sprintf("source %q 使用 lines 解析但未配置 regex，只能匹配纯 ip:port 行", s.Name))
		}
		// The example template ships placeholders rather than a real account.
		// Leaving them in means every extraction fails with a provider error
		// that looks like a network problem, so say what is actually wrong.
		if strings.Contains(s.URL, "<UID>") || strings.Contains(s.URL, "<VKEY>") {
			out = append(out, fmt.Sprintf("source %q 的 url 里还有 <UID>/<VKEY> 占位符，请在设置页里换成你自己的提取账号", s.Name))
		}
	}
	return out
}

// onlyLoopbackCIDRs reports whether every prefix is a loopback range.
//
// An empty list means "allow everything" (see entry.CIDRs.Allowed), so it is not
// loopback-only and must not trigger the warning.
func onlyLoopbackCIDRs(list []string) bool {
	if len(list) == 0 {
		return false
	}
	for _, raw := range list {
		p, err := netip.ParsePrefix(strings.TrimSpace(raw))
		if err != nil {
			// Unparseable: Validate reports it separately, and this function must not
			// claim to know what it means.
			return false
		}
		if !p.Addr().IsLoopback() {
			return false
		}
	}
	return true
}

// isHostJunk reports bytes that cannot appear in a host name. Expressed as
// numeric codes so the check needs no escaping and reads as one condition.
func isHostJunk(r rune) bool {
	switch r {
	case 0x20, 0x09, 0x0A, 0x0D, 0x2F, 0x5C, 0x3F, 0x23, 0x40, 0x3C, 0x3E, 0x22, 0x27:
		return true
	}
	return r < 0x20
}

// validateListen checks a host:port listener address.
//
// Port 0 is rejected on purpose: it asks the kernel for an arbitrary free port, so
// the operator could never find the listener to use it, and the address written to
// the settings row would name a port nothing is listening on.
// canonicalListen folds the forms that reach the same socket.
//
// Only the wildcard-vs-loopback distinction is resolved: "0.0.0.0:9000" and ":9000" are
// the same bind, while ":9000" and "127.0.0.1:9000" are not (the latter can coexist with
// the former only on some stacks, so they are left alone rather than guessed at).
func canonicalListen(addr string) string {
	addr = strings.ToLower(strings.TrimSpace(addr))
	if strings.HasPrefix(addr, ":") {
		return "0.0.0.0" + addr
	}
	if strings.HasPrefix(addr, "0.0.0.0:") {
		return "0.0.0.0:" + addr[len("0.0.0.0:"):]
	}
	return addr
}

func validateListen(field, addr string) error {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("%s 非法: %w", field, err)
	}
	if port == "" {
		return fmt.Errorf("%s 缺少端口", field)
	}
	n, err := strconv.Atoi(port)
	if err != nil {
		return fmt.Errorf("%s 端口 %q 不是数字", field, port)
	}
	if n < 1 || n > 65535 {
		return fmt.Errorf("%s 端口 %d 超出范围（1-65535）", field, n)
	}
	if host != "" {
		// A literal IP or a hostname; reject obvious junk so "nonsense:8899" is
		// caught here rather than at bind time.
		if strings.ContainsFunc(host, isHostJunk) {
			return fmt.Errorf("%s 主机名 %q 非法", field, host)
		}
	}
	return nil
}

func isLoopback(listen string) bool {
	host := listen
	if i := strings.LastIndex(listen, ":"); i >= 0 {
		host = listen[:i]
	}
	host = strings.Trim(host, "[]")
	if host == "" {
		return false
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return strings.EqualFold(host, "localhost")
	}
	return addr.IsLoopback()
}

// defaultIPPortRegex extracts ip:port pairs from arbitrary text.
const defaultIPPortRegex = `(\d{1,3}(?:\.\d{1,3}){3}):(\d{1,5})`

// ExpandEnv turns "env:NAME" into the environment value.
func ExpandEnv(v string) string {
	v = strings.TrimSpace(v)
	if strings.HasPrefix(v, "env:") {
		return os.Getenv(strings.TrimSpace(strings.TrimPrefix(v, "env:")))
	}
	return v
}

// CloneForPatch returns a deep-enough copy for the settings API: the caller
// mutates it and validates, leaving the live config untouched on failure.
func (c *Config) CloneForPatch() *Config {
	cp := *c
	cp.Sources = append([]Source(nil), c.Sources...)
	cp.Server.AllowCIDRs = append([]string(nil), c.Server.AllowCIDRs...)
	cp.Transparent.IncludeNames = cloneSlice(c.Transparent.IncludeNames)
	cp.Transparent.DevExcludeNames = cloneSlice(c.Transparent.DevExcludeNames)
	cp.Transparent.ExcludeNames = cloneSlice(c.Transparent.ExcludeNames)
	cp.Transparent.ExcludeTargets = cloneSlice(c.Transparent.ExcludeTargets)
	cp.Transparent.ExcludePorts = cloneSlice(c.Transparent.ExcludePorts)
	return &cp
}

// cloneSlice deep-copies a slice while preserving nil-ness.
//
// append([]T(nil), empty...) returns nil, which erased the "operator emptied this
// list" state on the next partial settings patch: Normalize would then see nil and
// restore the defaults the operator had just cleared.
func cloneSlice[T any](in []T) []T {
	if in == nil {
		return nil
	}
	out := make([]T, len(in))
	copy(out, in)
	return out
}

// ValidateRawInput checks values that Normalize would otherwise silently replace
// with defaults. The settings API needs this: a user typing probe.mode=magic
// should get an error, not a quiet fallback to tcp.
func (c *Config) ValidateRawInput() error {
	switch strings.ToLower(strings.TrimSpace(c.Refresh.Mode)) {
	case "", "prefetch", "strict":
	default:
		return fmt.Errorf("refresh.mode 必须是 prefetch 或 strict，收到 %q", c.Refresh.Mode)
	}
	switch strings.ToLower(strings.TrimSpace(c.Probe.Mode)) {
	case "", "none", "tcp", "syn":
	default:
		return fmt.Errorf("probe.mode 必须是 none/tcp/syn，收到 %q", c.Probe.Mode)
	}
	switch strings.ToLower(strings.TrimSpace(c.Transparent.Driver)) {
	case "", driverNetfilter, driverAuto:
	default:
		// proxifier is rejected here like any other unknown name. It used to get a
		// special message because config files in the wild still said proxifier;
		// there are no such files now (the program has no config file at all), so a
		// dedicated branch would only be a comment about history.
		return fmt.Errorf("transparent.driver 必须是 netfilter/auto，收到 %q", c.Transparent.Driver)
	}
	switch strings.ToLower(strings.TrimSpace(c.Dial.Strategy)) {
	case "", StrategyHedge, StrategySequential:
	default:
		return fmt.Errorf("dial.strategy 必须是 %s，收到 %q",
			strings.Join(DialStrategies(), "/"), c.Dial.Strategy)
	}
	switch strings.ToLower(strings.TrimSpace(c.Pool.Rotation)) {
	case "", "sticky", "per_client", "per_connection", "per_process":
	default:
		return fmt.Errorf("pool.rotation 取值非法: %q", c.Pool.Rotation)
	}
	switch strings.ToLower(strings.TrimSpace(c.PoolMode)) {
	case "", PoolModeFixedFirst, PoolModeDynamicFirst, PoolModeFixedOnly, PoolModeDynamicOnly:
	default:
		return fmt.Errorf("pool_mode 必须是 %s，收到 %q", strings.Join(PoolModes(), "/"), c.PoolMode)
	}
	switch strings.ToLower(strings.TrimSpace(c.Fixed.RemovalMode)) {
	case "", FixedRemovalSoft, FixedRemovalHard, FixedRemovalRecycle:
	default:
		return fmt.Errorf("fixed.removal_mode 必须是 %s，收到 %q", strings.Join(FixedRemovalModes(), "/"), c.Fixed.RemovalMode)
	}
	switch strings.ToLower(strings.TrimSpace(c.Check.Depth)) {
	case "", CheckDepthProtocol, CheckDepthTCP:
	default:
		return fmt.Errorf("check.depth 必须是 %s，收到 %q", strings.Join(CheckDepths(), "/"), c.Check.Depth)
	}
	// logging.level is applied through ParseLevel, which silently falls back to
	// info. Without this check a PUT of "nonsense" returned 200, echoed the
	// nonsense back, wrote it to the settings row, and ran at info -- the panel showing
	// a value the process does not use.
	switch strings.ToLower(strings.TrimSpace(c.Logging.Level)) {
	case "", "debug", "info", "warn", "warning", "error":
	default:
		return fmt.Errorf("logging.level 必须是 debug/info/warn/error，收到 %q", c.Logging.Level)
	}
	if err := c.validateRanges(); err != nil {
		return err
	}
	if err := c.validateNoNegatives(); err != nil {
		return err
	}
	if err := c.validateTransparentPorts(); err != nil {
		return err
	}
	return nil
}

// validateTransparentPorts range-checks transparent.exclude_ports.
//
// exclude_targets has always been CIDR-validated, but the sibling list of ports
// had no bound check at all: PUT {"exclude_ports":[-1,70000,0,445]} answered
// "全部设置已生效" and wrote -1 / 70000 / 0 into the settings row. A port is 1..65535 by
// definition, so those are not "unusual values", they are impossible ones, and
// nothing downstream would ever match them.
func (c *Config) validateTransparentPorts() error {
	for _, port := range c.Transparent.ExcludePorts {
		if port < 1 || port > 65535 {
			return fmt.Errorf("transparent.exclude_ports 含非法端口 %d（必须在 1-65535 之间）", port)
		}
	}
	return nil
}

// validateNoNegatives rejects negative numbers arriving through the settings API.
//
// Pointer-ising the request fields made "-1" expressible for the first time, and
// nothing downstream handled it consistently: Normalize silently replaced a
// negative prefetch_lead / rotate_before_expiry with the default (so the API
// answered "全部设置已生效" for a value it discarded), while a negative
// max_connection_lifetime was written to disk verbatim and then behaved as "no
// cap" only because every reader happens to test `> 0`.
//
// A negative duration has no meaning for any of these fields, so the honest answer
// is a 400 rather than a silent revert or an accidentally-working value.
func (c *Config) validateNoNegatives() error {
	for _, f := range []struct {
		name  string
		value time.Duration
	}{
		{"dial.total_timeout", c.Dial.TotalTimeout.Duration},
		{"dial.tcp_timeout", c.Dial.TCPTimeout.Duration},
		{"dial.attempt_timeout", c.Dial.AttemptTimeout.Duration},
		{"dial.hedge_delay", c.Dial.HedgeDelay.Duration},
		{"pool.rotate_before_expiry", c.Pool.RotateBeforeExpiry.Duration},
		{"pool.max_connection_lifetime", c.Pool.MaxConnectionLifetime.Duration},
		{"pool.tunnel_idle", c.Pool.TunnelIdle.Duration},
		{"pool.tunnel_first_byte", c.Pool.TunnelFirstByte.Duration},
		{"pool.tunnel_stall", c.Pool.TunnelStall.Duration},
		{"pool.acquire_timeout", c.Pool.AcquireTimeout.Duration},
		{"refresh.generation_ttl", c.Refresh.GenerationTTL.Duration},
		{"refresh.prefetch_lead", c.Refresh.PrefetchLead.Duration},
		{"refresh.strict_wait_timeout", c.Refresh.StrictWaitTimeout.Duration},
		{"probe.timeout", c.Probe.Timeout.Duration},
		// fixed.recycle_retention is here for the opposite reason to the fields
		// above: it must allow 0. Zero means "never purge the recycle bin", which
		// is a documented and meaningful choice, so validateRanges cannot guard
		// it. What must be rejected is a negative, because Normalize rewrites a
		// negative retention to 0 -- it would answer "全部设置已生效" for a value it
		// discarded, and the discarded value inverts the meaning: the operator
		// asked to purge sooner and got "never purge".
		//
		// Overflow lands here too. The settings API takes seconds and multiplies
		// by time.Second, so {"recycle_retention_secs": 9223372037} overflows to a
		// negative duration and used to be stored as 0 (never purge) with a 200.
		{"fixed.recycle_retention", c.Fixed.RecycleRetention.Duration},
	} {
		if f.value < 0 {
			return fmt.Errorf("%s 不能为负数（收到 %v）", f.name, f.value)
		}
	}
	for _, f := range []struct {
		name  string
		value int
	}{
		{"dial.max_attempts", c.Dial.MaxAttempts},
		{"probe.concurrency", c.Probe.Concurrency},
		{"stats.retain_minutes", c.Stats.RetainMinutes},
		{"transparent.max_connections", c.Transparent.MaxConnections},
		{"cost.max_leases_per_hour", c.Cost.MaxLeasesPerHour},
		{"cost.max_leases_per_day", c.Cost.MaxLeasesPerDay},
		{"logging.ring_lines", c.Logging.RingLines},
		{"logging.max_size_mb", c.Logging.MaxSizeMB},
		{"logging.max_files", c.Logging.MaxFiles},
	} {
		if f.value < 0 {
			return fmt.Errorf("%s 不能为负数（收到 %d）", f.name, f.value)
		}
	}
	return nil
}

// validateRanges rejects values Normalize would silently overwrite.
//
// Normalize treats "<= 0" as "not configured" and substitutes the default. That
// is right for a file a human hand-edits, but wrong for the settings API: the
// panel renders numeric inputs, a user can type 0, and the old flow returned
// "全部设置已生效" while Normalize quietly restored the previous value. For these
// fields 0 is not merely absent, it is harmful -- hedge_delay 0 fires every
// attempt at once (the billing bug), tunnel_idle 0 lets a half-dead upstream hold
// a client open forever -- so the honest answer is a 400 naming the field, not a
// silent revert.
//
// Fields where 0 is documented and meaningful are deliberately absent here:
// pool.rotate_before_expiry (0 = 关闭), pool.max_connection_lifetime (0 = 不限),
// refresh.prefetch_lead (0 = 不预取). Normalize already accepts those with "< 0".
func (c *Config) validateRanges() error {
	type d struct {
		name  string
		value time.Duration
	}
	for _, f := range []d{
		{"dial.total_timeout", c.Dial.TotalTimeout.Duration},
		{"dial.tcp_timeout", c.Dial.TCPTimeout.Duration},
		{"dial.attempt_timeout", c.Dial.AttemptTimeout.Duration},
		{"dial.hedge_delay", c.Dial.HedgeDelay.Duration},
		{"pool.tunnel_idle", c.Pool.TunnelIdle.Duration},
		{"pool.tunnel_first_byte", c.Pool.TunnelFirstByte.Duration},
		{"pool.tunnel_stall", c.Pool.TunnelStall.Duration},
		{"pool.acquire_timeout", c.Pool.AcquireTimeout.Duration},
		{"refresh.generation_ttl", c.Refresh.GenerationTTL.Duration},
		{"refresh.strict_wait_timeout", c.Refresh.StrictWaitTimeout.Duration},
		{"probe.timeout", c.Probe.Timeout.Duration},
		{"pool.health.fail_cooldown", c.Pool.Health.FailCooldown.Duration},
		{"pool.health.fixed_fail_cooldown", c.Pool.Health.FixedFailCooldown.Duration},
		{"check.min_interval", c.Check.MinInterval.Duration},
	} {
		if f.value <= 0 {
			return fmt.Errorf("%s 必须大于 0（收到 %v）；0 会被还原成默认值，不会生效", f.name, f.value)
		}
	}
	for _, f := range []d{
		{"dial.max_attempts", time.Duration(c.Dial.MaxAttempts)},
		{"probe.concurrency", time.Duration(c.Probe.Concurrency)},
		{"stats.retain_minutes", time.Duration(c.Stats.RetainMinutes)},
		{"transparent.max_connections", time.Duration(c.Transparent.MaxConnections)},
		// The lease caps are deliberately NOT in this list: 0 means "no cap" there, so
		// requiring a positive integer would reject the default configuration. They are
		// covered by validateNoNegatives instead.
		{"logging.ring_lines", time.Duration(c.Logging.RingLines)},
		{"logging.max_size_mb", time.Duration(c.Logging.MaxSizeMB)},
		{"logging.max_files", time.Duration(c.Logging.MaxFiles)},
		{"pool.health.max_fails", time.Duration(c.Pool.Health.MaxFails)},
		{"pool.health.fixed_max_fails", time.Duration(c.Pool.Health.FixedMaxFails)},
		{"server.admin.max_ws_conns", time.Duration(c.Server.Admin.MaxWSConns)},
	} {
		if f.value <= 0 {
			return fmt.Errorf("%s 必须是正整数（收到 %d）；0 会被还原成默认值，不会生效", f.name, int(f.value))
		}
	}
	return nil
}
