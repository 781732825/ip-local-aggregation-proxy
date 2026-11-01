// Package stat keeps the time series the panel charts.
//
// One bucket per minute, ring-buffered for retain_minutes. Buckets are additive
// counters plus latency percentiles accumulated from the pool's dial samples, so
// the panel can draw throughput, success rate and latency on the same axis.
//
// Daily lease counts are persisted to disk because they are what the operator
// reconciles against the provider's dashboard; losing them on restart would make
// the cost figures untrustworthy.
package stat

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"log/slog"
)

// Bucket is one minute of activity.
type Bucket struct {
	// TS is the bucket start, unix seconds (minute aligned).
	TS int64 `json:"ts"`
	// Requests counts client-visible proxy requests (HTTP + SOCKS5 + transparent).
	Requests int64 `json:"requests"`
	// Success and Fail count how those requests ended.
	Success int64 `json:"success"`
	Fail    int64 `json:"fail"`
	// Leases counts upstream IPs acquired (each is a potential billing event).
	Leases int64 `json:"leases"`
	// LatencyMs is the sum and count of dial latencies in this minute, used to
	// derive an average without storing every sample.
	LatencySum int64 `json:"latency_sum_ms"`
	LatencyN   int64 `json:"latency_n"`
	// BytesUp and BytesDown are client-visible payload bytes.
	BytesUp   int64 `json:"bytes_up"`
	BytesDown int64 `json:"bytes_down"`
}

// AvgLatencyMs is the mean dial latency in this bucket.
func (b Bucket) AvgLatencyMs() int64 {
	if b.LatencyN == 0 {
		return 0
	}
	return b.LatencySum / b.LatencyN
}

// procStat is per-process counters for hijacked traffic.
type procStat struct {
	Name    string `json:"name"`
	Conns   int64  `json:"conns"`
	Success int64  `json:"success"`
	Fail    int64  `json:"fail"`
	Leases  int64  `json:"leases"`
}

// persisted is what survives a restart.
type persisted struct {
	DayKey     string `json:"day_key"`
	LeasesDay  int64  `json:"leases_today"`
	LeasesAll  int64  `json:"leases_total"`
	UpdatedAt  string `json:"updated_at"`
	LastFetch  string `json:"last_fetch_at"`
	LastErrMsg string `json:"last_fetch_err"`
}

// Store accumulates buckets and exposes them to the panel.
type Store struct {
	mu        sync.Mutex
	retain    int
	persist   bool
	log       *slog.Logger
	buckets   []Bucket
	processes map[string]*procStat

	seenLeases  int64
	seenSuccess int64
	seenFail    int64

	leasesDay  int64
	leasesAll  int64
	dayKey     string
	lastFetch  string
	lastErrMsg string

	path string
}

// New builds a store. retain <= 0 means 180 minutes.
func New(retain int, persist bool, log *slog.Logger) *Store {
	if retain <= 0 {
		retain = 180
	}
	return &Store{
		retain:    retain,
		persist:   persist,
		log:       log,
		processes: map[string]*procStat{},
		dayKey:    time.Now().Format("2006-01-02"),
	}
}

// SetPath overrides the persistence location (tests use a temp dir).
func (s *Store) SetPath(p string) { s.path = p }

// Settings reports the live retention window and persistence flag.
//
// A getter exists so a test can prove that pushSettings actually pushed, rather
// than only that the setter would work if called. Without it the only observable
// was Series() length, which cannot distinguish retain=180 from retain=2000.
func (s *Store) Settings() (retain int, persist bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.retain, s.persist
}

// Configure applies stats.retain_minutes and stats.persist at runtime.
//
// Both were accepted by the settings API and stored in the config, but the store
// had no setter, so editing them changed nothing while the panel reported success.
// Shrinking the retention window trims the ring immediately rather than waiting
// for the next Observe, so the series endpoint stops returning dropped minutes
// straight away.
func (s *Store) Configure(retain int, persist bool) {
	if retain <= 0 {
		retain = 180
	}
	s.mu.Lock()
	s.retain = retain
	s.persist = persist
	if len(s.buckets) > s.retain {
		s.buckets = s.buckets[len(s.buckets)-s.retain:]
	}
	s.mu.Unlock()
}

// dbPath is where the persisted day counters live.
//
// The default below is a fallback for embedders and tests only. main always calls
// SetPath so the file sits in --data alongside the database, the logs and
// fixed_proxies.txt; the previous hard-coded %ProgramData% path contradicted the
// documented "one folder is the whole program" layout, survived --data, and even
// survived deleting the install folder.
func (s *Store) dbPath() string {
	if s.path != "" {
		return s.path
	}
	base := os.Getenv("ProgramData")
	if base == "" {
		base = `C:\ProgramData`
	}
	return filepath.Join(base, "ipproxy", "stats.json")
}

// Load restores the persisted day counters.
func (s *Store) Load() error {
	if !s.persist {
		return nil
	}
	raw, err := os.ReadFile(s.dbPath())
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	var p persisted
	if err := json.Unmarshal(raw, &p); err != nil {
		return fmt.Errorf("stats.json 解析失败: %w", err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	// A day counter from a previous day is meaningless; keep only the totals.
	if p.DayKey == time.Now().Format("2006-01-02") {
		s.leasesDay = p.LeasesDay
	}
	s.leasesAll = p.LeasesAll
	s.lastFetch = p.LastFetch
	s.lastErrMsg = p.LastErrMsg
	return nil
}

// save writes the persisted subset atomically.
func (s *Store) save() {
	if !s.persist {
		return
	}
	s.mu.Lock()
	p := persisted{
		DayKey:     s.dayKey,
		LeasesDay:  s.leasesDay,
		LeasesAll:  s.leasesAll,
		UpdatedAt:  time.Now().Format(time.RFC3339),
		LastFetch:  s.lastFetch,
		LastErrMsg: s.lastErrMsg,
	}
	s.mu.Unlock()

	dir := filepath.Dir(s.dbPath())
	if err := os.MkdirAll(dir, 0o755); err != nil {
		s.log.Warn("创建统计目录失败", "err", err.Error())
		return
	}
	raw, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return
	}
	tmp := s.dbPath() + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o644); err != nil {
		s.log.Warn("统计文件写入失败", "err", err.Error())
		return
	}
	if err := os.Rename(tmp, s.dbPath()); err != nil {
		s.log.Warn("统计文件替换失败", "err", err.Error())
	}
}

// Run samples the pool every second and persists every 30 seconds.
func (s *Store) Run(ctx context.Context, src CounterSource) error {
	sample := time.NewTicker(time.Second)
	save := time.NewTicker(30 * time.Second)
	defer sample.Stop()
	defer save.Stop()

	for {
		select {
		case <-ctx.Done():
			s.save()
			return nil
		case <-save.C:
			s.save()
		case <-sample.C:
			c := src.Counters()
			s.Observe(c.LeasesTotal, c.Success, c.Fail, c.P50DialMs)
		}
	}
}

// CounterSource is the tiny slice of pool.Pool the store needs: the three
// monotonic gauges plus the current median latency. Declared as a method set so
// stat never imports pool (and pool never imports stat).
type CounterSource interface {
	Counters() Counters
}

// Counters mirrors the fields of pool.Counters that the series needs.
type Counters struct {
	LeasesTotal int64
	Success     int64
	Fail        int64
	P50DialMs   int64
}

// Observe folds cumulative pool counters into the current bucket. Counters are
// monotonic, so each call adds only the delta since the last one.
func (s *Store) Observe(leasesTotal, success, fail, p50 int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.advanceDayLocked()

	cur := s.currentLocked()

	dLeases := leasesTotal - s.seenLeases
	dSucc := success - s.seenSuccess
	dFail := fail - s.seenFail
	if dLeases < 0 {
		dLeases = 0
	}
	if dSucc < 0 {
		dSucc = 0
	}
	if dFail < 0 {
		dFail = 0
	}
	s.seenLeases, s.seenSuccess, s.seenFail = leasesTotal, success, fail

	cur.Leases += dLeases
	cur.Success += dSucc
	cur.Fail += dFail
	cur.Requests += dSucc + dFail
	if dSucc+dFail > 0 && p50 > 0 {
		cur.LatencySum += p50 * (dSucc + dFail)
		cur.LatencyN += dSucc + dFail
	}
	s.leasesAll += dLeases
	s.leasesDay += dLeases
}

func (s *Store) advanceDayLocked() {
	today := time.Now().Format("2006-01-02")
	if s.dayKey != today {
		s.dayKey = today
		s.leasesDay = 0
	}
}

// currentLocked returns the bucket for the current minute, creating it if this
// is a new minute and trimming the ring.
func (s *Store) currentLocked() *Bucket {
	now := time.Now().Truncate(time.Minute).Unix()
	if n := len(s.buckets); n > 0 && s.buckets[n-1].TS == now {
		return &s.buckets[n-1]
	}
	s.buckets = append(s.buckets, Bucket{TS: now})
	if len(s.buckets) > s.retain {
		s.buckets = s.buckets[len(s.buckets)-s.retain:]
	}
	return &s.buckets[len(s.buckets)-1]
}

// NoteProcess records one hijacked connection outcome.
func (s *Store) NoteProcess(name, dst string, ok bool, leases int64) {
	if name == "" {
		name = "unknown"
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.processes[name]
	if p == nil {
		p = &procStat{Name: name}
		s.processes[name] = p
	}
	p.Conns++
	if ok {
		p.Success++
	} else {
		p.Fail++
	}
	p.Leases += leases

	cur := s.currentLocked()
	cur.Requests++
	if ok {
		cur.Success++
	} else {
		cur.Fail++
	}
}

// AddBytes records payload volume for the current minute.
func (s *Store) AddBytes(up, down int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cur := s.currentLocked()
	cur.BytesUp += up
	cur.BytesDown += down
}

// SetFetchStatus records the last extraction result.
//
// The live values come from pool.Snapshot on every poll; this only exists to seed
// the persisted copy so a restart does not blank the panel's "last extraction"
// panel before the first refill completes.
func (s *Store) SetFetchStatus(at time.Time, errMsg string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lastFetch = at.Format(time.RFC3339)
	s.lastErrMsg = errMsg
}

// Series returns the last n buckets, oldest first. Missing minutes are filled
// with zeroes so charts do not show gaps.
func (s *Store) Series(minutes int) []Bucket {
	if minutes <= 0 || minutes > s.retain {
		minutes = s.retain
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now().Truncate(time.Minute).Unix()
	start := now - int64(minutes-1)*60
	byTS := make(map[int64]Bucket, len(s.buckets))
	for _, b := range s.buckets {
		byTS[b.TS] = b
	}
	out := make([]Bucket, 0, minutes)
	for ts := start; ts <= now; ts += 60 {
		if b, ok := byTS[ts]; ok {
			out = append(out, b)
			continue
		}
		out = append(out, Bucket{TS: ts})
	}
	return out
}

// Totals is the panel's header summary.
type Totals struct {
	LeasesAll int64  `json:"leases_total"`
	LeasesDay int64  `json:"leases_today"`
	DayKey    string `json:"day_key"`
	LastFetch string `json:"last_fetch_at"`
	LastErr   string `json:"last_fetch_err"`
}

// Totals returns the persisted counters.
func (s *Store) Totals() Totals {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.advanceDayLocked()
	return Totals{
		LeasesAll: s.leasesAll,
		LeasesDay: s.leasesDay,
		DayKey:    s.dayKey,
		LastFetch: s.lastFetch,
		LastErr:   s.lastErrMsg,
	}
}

// Processes returns per-process counters sorted by connection count.
func (s *Store) Processes() []procStat {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]procStat, 0, len(s.processes))
	for _, p := range s.processes {
		out = append(out, *p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Conns > out[j].Conns })
	return out
}
