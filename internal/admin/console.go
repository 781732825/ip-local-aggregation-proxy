package admin

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"ipproxy/internal/applog"

	"ipproxy/internal/config"
	"ipproxy/internal/fixed"
	"ipproxy/internal/pool"
	"ipproxy/internal/store"
	"ipproxy/internal/winproc"
)

// Console is the new-database-backed surface: setup, auth, rules, fixed pool.
//
// It is a separate type from Server so the existing pool/driver handlers stay
// untouched while the storage-backed ones are added. Server embeds it; the route
// table registers both.
type Console struct {
	st  *store.Store
	fx  *fixed.Store
	chk *fixed.Checker

	// reload pushes the current rules into the driver. Wired by main.
	applyRules func() error
	// applyFixed pushes the fixed list into the pool. Wired by main so the console
	// does not have to know how the pool stores entries.
	applyFixed func()
	// applyPoolMode switches the pool's mode.
	applyPoolMode func(string)
	// applyNameRules writes the persisted name rules into the live config and
	// pushes them to the driver. Set by main, which owns both.
	applyNameRules func(include, exclude []string) error
	// currentCfg returns the live config.
	currentCfg func() *config.Config
	// pids holds the transient PID rules (in memory, never persisted).
	pids *PidRules
	// log reports background failures (a removal that could not be written, a check
	// result that did not persist). Optional: the console still works without it, and
	// these paths used to discard their errors entirely, so a nil logger must not be
	// worse than the previous behaviour.
	log *applog.Logger
	// onRulesChanged is called after a rule edit lands, so the server can drop the
	// cached process enumeration.
	//
	// A callback rather than a *Server field: Console is constructed before the Server
	// that embeds it, and a back-pointer would be nil for the whole of New's body.
	onRulesChanged func()
}

// Pids exposes the transient rule set for main, which needs it to build driver
// options. Exported rather than reachable through a method that rebuilds the whole
// Options, because main owns that construction.
func (c *Console) Pids() *PidRules { return c.pids }

// SetLogger attaches a logger for background failures.
func (c *Console) SetLogger(l *applog.Logger) { c.log = l }

// warnf reports a background failure. Nil-safe: before a logger was attached these
// errors were discarded outright, so degrading to silence is not a regression.
func (c *Console) warnf(msg string, args ...any) {
	if c.log != nil {
		c.log.Warn(msg, args...)
	}
}

// errorf reports a failure that changed what the user sees.
//
// Calls Logger.Error, not itself. The previous body recursed: `c.errorf(msg, args...)`
// inside errorf, so any background failure that reached this helper (a hard removal
// that could not rewrite the file, a recycle-bin write that failed) crashed the
// process with a stack overflow instead of logging -- the very paths this report was
// added to make visible. It was unreachable in tests because no test attached a
// logger, and with a nil logger the recursion never happened.
// infof reports a decision the operator may want in the log (a proxy judged good after
// failing traffic, for instance). Not an error: nothing went wrong.
func (c *Console) infof(msg string, args ...any) {
	if c.log != nil {
		c.log.Info(msg, args...)
	}
}

func (c *Console) errorf(msg string, args ...any) {
	if c.log != nil {
		c.log.Error(msg, args...)
	}
}

// RunScheduledCheck performs the periodic pass with the live check settings.
func (c *Console) RunScheduledCheck(targets []fixed.Proxy) {
	if len(targets) == 0 || c.chk.Running() {
		return
	}
	c.runCheck(targets, c.checkConfig())
}

// PidRules is the in-memory transient PID rule set.
//
// Kept next to the console rather than in the store because a PID is recycled: a
// persisted PID rule is a promise to hijack whatever unrelated process inherits that
// number after the next reboot, which is a security problem rather than a
// convenience one. The panel labels these rules "临时" for the same reason.
//
// Guarded by a mutex because the two halves run on different goroutines. Writes come
// from the panel's HTTP handlers (POST /api/hijack/rules/pid and its delete); reads
// come from hijackOptions, which every settings save and every driver start calls,
// and from the driver's own connect callback. An unguarded map there is not a
// theoretical race: Go's runtime turns a concurrent map write into an unrecoverable
// fatal error, so the whole gateway dies, not just the request. Same defect shape as
// the fixed.Checker callback (audit ledger F-2), found the same way -- by asking which
// goroutines share the map rather than whether it "looks read-only".
type PidRules struct {
	mu      sync.RWMutex
	include map[uint32]struct{}
	exclude map[uint32]struct{}
}

// NewPidRules returns an empty set.
func NewPidRules() *PidRules {
	return &PidRules{include: map[uint32]struct{}{}, exclude: map[uint32]struct{}{}}
}

// AddInclude records a transient include rule, removing any exclude for the same PID
// so one PID never appears on both sides.
func (p *PidRules) AddInclude(pid uint32) {
	p.mu.Lock()
	p.include[pid] = struct{}{}
	delete(p.exclude, pid)
	p.mu.Unlock()
}

// AddExclude records a transient exclude rule, removing any include for the same PID.
func (p *PidRules) AddExclude(pid uint32) {
	p.mu.Lock()
	p.exclude[pid] = struct{}{}
	delete(p.include, pid)
	p.mu.Unlock()
}

// Remove deletes a PID from both sets.
func (p *PidRules) Remove(pid uint32) {
	p.mu.Lock()
	delete(p.include, pid)
	delete(p.exclude, pid)
	p.mu.Unlock()
}

// Snapshot returns the two PID lists, sorted so the panel, the driver options and the
// logs are all stable.
func (p *PidRules) Snapshot() (include, exclude []uint32) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	for pid := range p.include {
		include = append(include, pid)
	}
	for pid := range p.exclude {
		exclude = append(exclude, pid)
	}
	sort.Slice(include, func(i, j int) bool { return include[i] < include[j] })
	sort.Slice(exclude, func(i, j int) bool { return exclude[i] < exclude[j] })
	return
}

// RemoveOrphans drops PID rules whose process no longer exists.
//
// A PID rule is only meaningful while that process is alive. Without this sweep a
// session accumulates rules for exited processes, and the panel lists them as if they
// were doing something -- which is true only until the OS reuses the number, at which
// point the stale rule starts applying to a stranger.
//
// Called after each read of the process snapshot rather than from a timer: the
// snapshot is the authority on what is alive, and the panel already refreshes it.
func (p *PidRules) RemoveOrphans(alive map[uint32]struct{}) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	n := 0
	for pid := range p.include {
		if _, ok := alive[pid]; !ok {
			delete(p.include, pid)
			n++
		}
	}
	for pid := range p.exclude {
		if _, ok := alive[pid]; !ok {
			delete(p.exclude, pid)
			n++
		}
	}
	return n
}

// handleProcessList returns every running process for the picker.
func (s *Server) handleProcessList(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "需要 GET", http.StatusMethodNotAllowed)
		return
	}
	procs, err := winproc.List()
	if err != nil {
		writeJSONStatus(w, http.StatusInternalServerError, map[string]any{
			"ok": false, "err": "枚举进程失败: " + err.Error(),
		})
		return
	}
	// Mark which entries already have a rule, so the panel can grey them out
	// instead of letting the operator add a duplicate.
	names := map[string]struct{}{}
	pids := map[uint32]struct{}{}
	if s.deps != nil && s.deps.Cfg != nil {
		cfg := s.deps.Cfg()
		for _, n := range cfg.Transparent.IncludeNames {
			names[n] = struct{}{}
		}
		for _, n := range cfg.Transparent.ExcludeNames {
			names[n] = struct{}{}
		}
	}
	if s.console != nil && s.console.pids != nil {
		inc, exc := s.console.pids.Snapshot()
		for _, pid := range inc {
			pids[pid] = struct{}{}
		}
		for _, pid := range exc {
			pids[pid] = struct{}{}
		}
	}

	type row struct {
		winproc.Process
		HasRule bool `json:"has_rule"`
	}
	out := make([]row, 0, len(procs))
	for _, p := range procs {
		_, byName := names[strings.ToLower(p.Name)]
		_, byPID := pids[p.PID]
		out = append(out, row{Process: p, HasRule: byName || byPID})
	}
	writeJSON(w, map[string]any{"ok": true, "processes": out})
}

// ---- hijack rules CRUD ---- //

// handleRules dispatches GET/POST/PUT/DELETE on /api/hijack/rules.
func (s *Server) handleRules(w http.ResponseWriter, r *http.Request) {
	if s.console == nil {
		writeJSONStatus(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "err": "规则接口未就绪"})
		return
	}
	c := s.console
	switch r.Method {
	case http.MethodGet:
		list, err := c.st.ListRules()
		if err != nil {
			writeErr(w, err)
			return
		}
		// Transient PID rules are reported separately and flagged, so the panel can
		// label them and the operator cannot mistake them for persisted ones.
		inc, exc := c.pids.Snapshot()
		type pidRule struct {
			PID    uint32 `json:"pid"`
			Action string `json:"action"`
			Temp   bool   `json:"temp"`
		}
		var pidRules []pidRule
		for _, pid := range inc {
			pidRules = append(pidRules, pidRule{PID: pid, Action: "include", Temp: true})
		}
		for _, pid := range exc {
			pidRules = append(pidRules, pidRule{PID: pid, Action: "exclude", Temp: true})
		}
		writeJSON(w, map[string]any{"ok": true, "rules": list, "pid_rules": pidRules})
		return

	case http.MethodPost:
		if r.URL.Path == "/api/hijack/rules/pid" {
			s.handlePidRule(w, r)
			return
		}
		var rule store.Rule
		if err := decodeStrict(r, &rule); err != nil {
			writeJSONStatus(w, http.StatusBadRequest, map[string]any{"ok": false, "err": err.Error()})
			return
		}
		// PID rules are never persisted, even if a client asks: the browser has no
		// reason to want that and the outcome would be a hijack rule that changes
		// meaning after a reboot.
		if rule.Kind == store.RuleByPID {
			writeJSONStatus(w, http.StatusBadRequest, map[string]any{
				"ok": false, "err": "PID 规则不能持久化，请用 /api/hijack/rules/pid（重启后失效）",
			})
			return
		}
		saved, err := c.st.AddRule(rule)
		if err != nil {
			writeJSONStatus(w, http.StatusBadRequest, map[string]any{"ok": false, "err": err.Error()})
			return
		}
		if err := c.syncNameRules(); err != nil {
			// The rule is stored but the driver did not take it. Say so: reporting
			// success here is the "settings said applied but were not" defect the
			// project keeps hitting.
			writeJSONStatus(w, http.StatusInternalServerError, map[string]any{
				"ok": false, "err": "规则已保存，但应用到驱动失败: " + err.Error(), "rule": saved,
			})
			return
		}
		writeJSON(w, map[string]any{"ok": true, "rule": saved})

	case http.MethodDelete:
		idStr := r.URL.Query().Get("id")
		if idStr == "" {
			writeJSONStatus(w, http.StatusBadRequest, map[string]any{"ok": false, "err": "缺少 id"})
			return
		}
		id, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil {
			writeJSONStatus(w, http.StatusBadRequest, map[string]any{"ok": false, "err": "id 非法"})
			return
		}
		ok, err := c.st.DeleteRule(id)
		if err != nil {
			writeErr(w, err)
			return
		}
		if !ok {
			writeJSONStatus(w, http.StatusNotFound, map[string]any{"ok": false, "err": "规则不存在"})
			return
		}
		if err := c.syncNameRules(); err != nil {
			writeJSONStatus(w, http.StatusInternalServerError, map[string]any{
				"ok": false, "err": "规则已删除，但应用到驱动失败: " + err.Error(),
			})
			return
		}
		writeJSON(w, map[string]any{"ok": true})

	default:
		http.Error(w, "不支持的方法", http.StatusMethodNotAllowed)
	}
}

// handlePidRule adds or removes a transient PID rule.
func (s *Server) handlePidRule(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodDelete || r.Method == http.MethodPost && r.URL.Query().Get("delete") == "1" {
		pidStr := r.URL.Query().Get("pid")
		pid, err := strconv.ParseUint(pidStr, 10, 32)
		if err != nil || pid == 0 {
			writeJSONStatus(w, http.StatusBadRequest, map[string]any{"ok": false, "err": "pid 非法"})
			return
		}
		s.console.pids.Remove(uint32(pid))
		if err := s.console.reapplyRules(); err != nil {
			writeJSONStatus(w, http.StatusInternalServerError, map[string]any{"ok": false, "err": err.Error()})
			return
		}
		writeJSON(w, map[string]any{"ok": true})
		return
	}

	var body struct {
		PID    uint32 `json:"pid"`
		Action string `json:"action"`
	}
	if err := decodeStrict(r, &body); err != nil {
		writeJSONStatus(w, http.StatusBadRequest, map[string]any{"ok": false, "err": err.Error()})
		return
	}
	if body.PID == 0 {
		writeJSONStatus(w, http.StatusBadRequest, map[string]any{"ok": false, "err": "pid 必须是正整数"})
		return
	}
	if uint32(os.Getpid()) == body.PID {
		writeJSONStatus(w, http.StatusBadRequest, map[string]any{
			"ok": false, "err": "不能把本程序自己加入规则（会造成转发环路）",
		})
		return
	}
	// One PID is only ever on one side. AddInclude/AddExclude delete the opposite
	// entry themselves, so the two calls that used to follow them here were doing
	// the same thing outside the lock.
	switch body.Action {
	case "include":
		s.console.pids.AddInclude(body.PID)
	case "exclude":
		s.console.pids.AddExclude(body.PID)
	default:
		writeJSONStatus(w, http.StatusBadRequest, map[string]any{"ok": false, "err": "action 只能是 include / exclude"})
		return
	}
	if err := s.console.reapplyRules(); err != nil {
		writeJSONStatus(w, http.StatusInternalServerError, map[string]any{"ok": false, "err": err.Error()})
		return
	}
	writeJSON(w, map[string]any{"ok": true, "note": "PID 规则仅本次运行有效，重启后失效"})
}

// syncNameRules pushes the persisted name rules into the config and reloads the
// driver.
//
// The database is the source of truth for names, but the config object is what the
// driver filter is built from, so the two have to be reconciled on every change.
// Doing it in one place is what stops "the panel shows the rule, the driver does not".
func (c *Console) syncNameRules() error {
	rules, err := c.st.ListRules()
	if err != nil {
		return err
	}
	var include, exclude []string
	for _, r := range rules {
		if r.Kind != store.RuleByName {
			continue
		}
		if r.Action == store.ActionInclude {
			include = append(include, r.Pattern)
		} else {
			exclude = append(exclude, r.Pattern)
		}
	}
	if c.applyNameRules == nil {
		return errors.New("驱动接口未就绪")
	}
	return c.applyNameRules(include, exclude)
}

func (c *Console) reapplyRules() error {
	if c.applyRules == nil {
		return errors.New("驱动接口未就绪")
	}
	// The rule set just changed, and the process table exists to explain it. Keeping the
	// cached enumeration would show the pre-change table for up to its TTL, and the
	// operator reading it right after clicking "add" would conclude the rule did nothing.
	if c.onRulesChanged != nil {
		c.onRulesChanged()
	}
	return c.applyRules()
}

// ---- pool mode ---- //

func (s *Server) handlePoolMode(w http.ResponseWriter, r *http.Request) {
	if s.console == nil {
		writeJSONStatus(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "err": "接口未就绪"})
		return
	}
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, map[string]any{"ok": true, "mode": s.p.Mode()})
	case http.MethodPut, http.MethodPost:
		var body struct {
			Mode string `json:"mode"`
		}
		if err := decodeStrict(r, &body); err != nil {
			writeJSONStatus(w, http.StatusBadRequest, map[string]any{"ok": false, "err": err.Error()})
			return
		}
		if err := validatePoolMode(body.Mode); err != nil {
			// Named validation, not a silent fallback: an unknown mode that quietly
			// became fixed_first would change who gets billed.
			writeJSONStatus(w, http.StatusBadRequest, map[string]any{"ok": false, "err": err.Error()})
			return
		}
		s.p.SetMode(body.Mode)
		if s.console.applyPoolMode != nil {
			s.console.applyPoolMode(body.Mode)
		}
		writeJSON(w, map[string]any{"ok": true, "mode": body.Mode})
	default:
		http.Error(w, "不支持的方法", http.StatusMethodNotAllowed)
	}
}

// ---- fixed pool ---- //

// fixedRow is one line of the fixed-pool table: file data joined to metadata.
type fixedRow struct {
	Key    string `json:"key"`
	Scheme string `json:"scheme"`
	Addr   string `json:"addr"`
	// HasAuth says whether credentials exist. The password itself is never sent to
	// the browser: the panel only needs to know whether to show a key icon, and
	// shipping the secret would put it in every browser cache and devtools session.
	HasAuth    bool   `json:"has_auth"`
	User       string `json:"user,omitempty"`
	State      string `json:"state"`
	FailsInRow int    `json:"fails_consecutive"`
	FailsTotal int    `json:"fails_total"`
	OKTotal    int    `json:"ok_total"`
	LatencyMs  int64  `json:"latency_ms"`
	CheckedAt  int64  `json:"checked_at"`
	RemovedAt  int64  `json:"removed_at"`
	LastError  string `json:"last_error"`
}

// buildFixedRows joins the file to the metadata table.
//
// The join is by key and both directions matter: a file entry with no row is fresh
// (state ok), and a row whose key is no longer in the file is stale and must be
// reported as such rather than silently kept -- otherwise a deleted proxy keeps
// showing up in the panel forever.
func (c *Console) buildFixedRows(filter string) ([]fixedRow, error) {
	metas, err := c.st.ListFixedMeta()
	if err != nil {
		return nil, err
	}
	proxies := c.fx.List()
	rows := make([]fixedRow, 0, len(proxies))
	for _, p := range proxies {
		key := p.Key()
		m, ok := metas[strings.ToLower(key)]
		if !ok {
			m = store.FixedMeta{Key: key, Scheme: p.Scheme, State: store.FixedOK}
		}
		state := string(m.State)
		if state == "" {
			state = string(store.FixedOK)
		}
		if filter != "" && filter != "all" && state != filter {
			continue
		}
		rows = append(rows, fixedRow{
			Key:        key,
			Scheme:     p.Scheme,
			Addr:       p.Addr,
			HasAuth:    p.HasAuth(),
			User:       p.User,
			State:      state,
			FailsInRow: m.FailsInRow,
			FailsTotal: m.FailsTotal,
			OKTotal:    m.OKTotal,
			LatencyMs:  m.LatencyMs,
			CheckedAt:  m.CheckedAt,
			RemovedAt:  m.RemovedAt,
			LastError:  m.LastError,
		})
	}
	return rows, nil
}

func (s *Server) handleFixedProxies(w http.ResponseWriter, r *http.Request) {
	if s.console == nil {
		writeJSONStatus(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "err": "接口未就绪"})
		return
	}
	c := s.console
	switch r.Method {
	case http.MethodGet:
		rows, err := c.buildFixedRows(r.URL.Query().Get("state"))
		if err != nil {
			writeErr(w, err)
			return
		}
		writeJSON(w, map[string]any{"ok": true, "proxies": rows, "file": c.fx.Path()})

	case http.MethodDelete:
		key := r.URL.Query().Get("key")
		if key == "" {
			writeJSONStatus(w, http.StatusBadRequest, map[string]any{"ok": false, "err": "缺少 key"})
			return
		}
		if err := c.deleteFixed([]string{key}); err != nil {
			writeErr(w, err)
			return
		}
		writeJSON(w, map[string]any{"ok": true})

	default:
		http.Error(w, "不支持的方法", http.StatusMethodNotAllowed)
	}
}

// deleteFixed hard-deletes entries from the file and the metadata table.
// deleteFixed removes fixed proxies from the file and the database.
//
// Order matters and is the reverse of the obvious one. The file is the source of truth for
// the ADDRESSES while the database holds only per-entry metadata, so the two can drift --
// but only in one direction that is recoverable:
//
//   - metadata first (rolled back as a batch on failure), then the file. If the file write
//     fails, the addresses are still in the file and the metadata is gone: the panel
//     re-creates default metadata on the next list, so the entries look untouched. No loss.
//   - the other order (what it used to do) deleted the address from the file first, which
//     cannot be rolled back. A following metadata failure left a row whose address no
//     longer exists anywhere -- the operator sees "已删除" or an error, and either way the
//     credentials are gone from the only place they were stored.
func (c *Console) deleteFixed(keys []string) error {
	// Refuse early on a key set that matches nothing, so a stale tab does not report
	// success for work it did not do.
	found := 0
	current := c.fx.List()
	have := make(map[string]bool, len(current))
	for _, p := range current {
		have[p.Key()] = true
	}
	for _, k := range keys {
		if have[k] {
			found++
		}
	}
	if found == 0 {
		return errors.New("没有找到要删除的条目")
	}

	// Batch delete is transactional in the store: on error nothing was removed.
	if err := c.st.DeleteFixedMetaBatch(keys); err != nil {
		return fmt.Errorf("删除元数据失败，地址未改动: %w", err)
	}
	c.fx.Remove(keys)
	if err := c.fx.FlushNow(); err != nil {
		// The addresses are still on disk. Metadata is gone, which is the harmless
		// direction: buildFixedRows synthesises defaults for keys without metadata.
		return fmt.Errorf("删除写文件失败（地址仍在文件中，元数据已清理）: %w", err)
	}
	c.applyFixedToPool()
	return nil
}

func (s *Server) handleFixedImport(w http.ResponseWriter, r *http.Request) {
	if s.console == nil {
		writeJSONStatus(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "err": "接口未就绪"})
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "需要 POST", http.StatusMethodNotAllowed)
		return
	}
	var body struct {
		Text          string         `json:"text"`
		DefaultScheme string         `json:"default_scheme"`
		Columns       map[string]int `json:"columns"`
		Headerless    bool           `json:"headerless"`
		Commit        bool           `json:"commit"`
	}
	if err := decodeStrict(r, &body); err != nil {
		writeJSONStatus(w, http.StatusBadRequest, map[string]any{"ok": false, "err": err.Error()})
		return
	}
	if strings.TrimSpace(body.Text) == "" {
		writeJSONStatus(w, http.StatusBadRequest, map[string]any{"ok": false, "err": "内容为空"})
		return
	}

	res := fixed.Parse(body.Text, fixed.ParseOptions{
		DefaultScheme: body.DefaultScheme,
		Columns:       body.Columns,
		Headerless:    body.Headerless,
	})

	// Preview mode returns the parse result without touching anything, so the
	// operator sees the failure lines before committing.
	if !body.Commit {
		writeJSON(w, map[string]any{
			"ok":         true,
			"preview":    true,
			"parsed":     len(res.Proxies),
			"duplicates": res.Duplicates,
			"errors":     res.Errors,
			"sample":     previewSample(res.Proxies),
		})
		return
	}

	added, updated, err := s.console.commitParsed(res)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, map[string]any{
		"ok":         true,
		"added":      added,
		"updated":    updated,
		"duplicates": res.Duplicates,
		"errors":     res.Errors,
	})
}

// commitParsed is the single write path for both import and pull.
//
// Both entry points parse text into a fixed.ParseResult and then have to do exactly
// the same four things: add, flush, rebuild the pool's view, report counts. Keeping
// that in one function means the two cannot drift -- a second copy is how "pull
// updates the pool but import forgot to" bugs happen.
//
// Only adds and updates. Never deletes absent entries: a feed that temporarily
// returns fewer lines (a provider hiccup, a partial page) must not be read as "the
// operator deleted the rest".
func (c *Console) commitParsed(res fixed.ParseResult) (added, updated int, err error) {
	added, updated = c.fx.Add(res.Proxies)
	if err := c.fx.FlushNow(); err != nil {
		return added, updated, err
	}
	c.applyFixedToPool()
	return added, updated, nil
}

// previewSample renders the first few parsed proxies without credentials.
func previewSample(list []fixed.Proxy) []map[string]any {
	const max = 20
	if len(list) > max {
		list = list[:max]
	}
	out := make([]map[string]any, 0, len(list))
	for _, p := range list {
		out = append(out, map[string]any{
			"key": p.Key(), "scheme": p.Scheme, "addr": p.Addr, "has_auth": p.HasAuth(),
		})
	}
	return out
}

// handleFixedExport streams the file for backup.
func (s *Server) handleFixedExport(w http.ResponseWriter, r *http.Request) {
	if s.console == nil {
		http.Error(w, "接口未就绪", http.StatusServiceUnavailable)
		return
	}
	if r.Method != http.MethodGet {
		http.Error(w, "需要 GET", http.StatusMethodNotAllowed)
		return
	}
	// Re-serialised with state markers rather than copied byte for byte.
	//
	// The file on disk holds only addresses (the database owns the state), so a raw
	// copy would hand the operator a list that looks entirely healthy while half of it
	// is parked. The markers make the export self-describing, and the loader strips
	// them, so re-importing an export is lossless.
	rows, err := s.console.buildFixedRows("")
	if err != nil {
		writeErr(w, err)
		return
	}
	var b strings.Builder
	b.WriteString("# IPProxy 固定代理池导出\n")
	b.WriteString("# 行尾的 state= 标记是导出时的状态；重新导入时会被忽略（状态以数据库为准）。\n")
	b.WriteString("# 下面的地址里含账号密码，注意这个文件的存放位置。\n")
	b.WriteString("#\n")
	for _, row := range rows {
		p, ok := s.console.fx.Get(row.Key)
		if !ok {
			continue
		}
		line := p.String()
		if row.State != string(store.FixedOK) {
			line += "    # state=" + row.State
		}
		b.WriteString(line + "\n")
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="fixed_proxies.txt"`)
	_, _ = io.WriteString(w, b.String())
}

// handleCheckCancel aborts a running batch check.
//
// Cancelling is not the same as discarding: Checker.Cancel stops scheduling new
// probes and lets the in-flight ones finish, so every proxy already checked keeps
// its recorded state. A partially completed pass is still useful -- the operator
// usually cancels because a few hundred entries are slow, not because the results
// so far are wrong.
func (s *Server) handleCheckCancel(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "需要 POST", http.StatusMethodNotAllowed)
		return
	}
	if s.console == nil {
		writeJSONStatus(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "err": "接口未就绪"})
		return
	}
	if !s.console.chk.Running() {
		// 200 with cancelled:false rather than an error: the caller's intent ("stop
		// it") is already satisfied, and a 409 here would make the UI show a
		// failure for doing the right thing.
		writeJSON(w, map[string]any{"ok": true, "cancelled": false, "note": "当前没有正在进行的检测"})
		return
	}
	s.console.chk.Cancel()
	writeJSON(w, map[string]any{"ok": true, "cancelled": true, "note": "已中止，已完成的检测结果已保留"})
}

// handleFixedCheckOne probes a single proxy immediately.
//
// Deliberately does not go through Checker.Run. That function holds a process-wide
// `running` mutex so two full passes cannot double the outbound traffic; a one-off
// diagnostic has no such concern, and making it wait for (or abort) a running batch
// would be worse than useless -- the operator usually clicks it precisely because a
// batch is slow.
//
// On success the proxy is restored to usable, regardless of its previous state. That
// is the requested semantics: the operator asked "does this work?", the answer was
// yes, so leaving it parked would contradict the answer. On failure the counters move
// but the state does not -- one manual click must never delete or park a proxy; that
// belongs to the batch pass with its configurable N-consecutive-failures policy.
func (s *Server) handleFixedCheckOne(w http.ResponseWriter, r *http.Request) {
	if s.console == nil {
		writeJSONStatus(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "err": "接口未就绪"})
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "需要 POST", http.StatusMethodNotAllowed)
		return
	}
	var body struct {
		Key string `json:"key"`
	}
	if err := decodeStrict(r, &body); err != nil {
		writeJSONStatus(w, http.StatusBadRequest, map[string]any{"ok": false, "err": err.Error()})
		return
	}
	key := strings.TrimSpace(body.Key)
	if key == "" {
		writeJSONStatus(w, http.StatusBadRequest, map[string]any{"ok": false, "err": "缺少 key"})
		return
	}

	c := s.console
	p, ok := c.fx.Get(key)
	if !ok {
		writeJSONStatus(w, http.StatusNotFound, map[string]any{"ok": false, "err": "没有这个代理"})
		return
	}

	cfg := c.checkConfig()
	// The request context bounds the whole thing, but Check applies its own per-probe
	// timeout. The outer 20s only matters if the inner timeout is configured absurdly
	// high, and it must not be r.Context() alone: a browser closing the tab should not
	// leave a probe running forever.
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()

	res := fixed.Check(ctx, p, cfg)

	metas, err := c.st.ListFixedMeta()
	if err != nil {
		writeErr(w, err)
		return
	}
	m := metas[strings.ToLower(key)]
	m.Key = key
	m.Scheme = p.Scheme
	m.CheckedAt = time.Now().Unix()

	restored := false
	if res.OK {
		// "Re-check this one" is an explicit request, so a passing verdict may bring
		// back a row the CHECKER retired -- that is what the button is for.
		//
		// It may also bring back one from the recycle bin, whose whole purpose is
		// re-admission on demand. It does NOT bring back a row the OPERATOR parked:
		// state=disabled means "I do not want this used", and a single probe passing
		// is not a reason to overrule that. The operator can re-enable it explicitly.
		wasParked := m.RetiredByChecker() || m.State == store.FixedRemoved
		if m.ParkedByOperator() {
			// Probe it, report the latency, leave the state alone.
			m.OKTotal++
			m.LatencyMs = res.Latency.Milliseconds()
			if err := c.st.UpsertFixedMeta(m); err != nil {
				writeErr(w, err)
				return
			}
			c.applyFixedToPool()
			writeJSON(w, map[string]any{
				"ok":     true,
				"result": map[string]any{"key": res.Key, "ok": true, "error": ""},
				"state":  string(m.State),
				"note": "这个代理是你手动停用的，检测通过不会自动启用它。" +
					"要用它请点「启用」。",
				"restored":   false,
				"latency_ms": res.Latency.Milliseconds(),
			})
			return
		}
		m.FailsInRow = 0
		m.OKTotal++
		m.LatencyMs = res.Latency.Milliseconds()
		m.LastError = ""
		m.State = store.FixedOK
		m.RemovedAt = 0
		restored = wasParked
	} else {
		// A manual probe failing says nothing about the configured threshold: the
		// operator may be testing one flaky endpoint. Record it, do not act on it.
		m.FailsInRow++
		m.FailsTotal++
		m.LastError = res.Error
	}
	if err := c.st.UpsertFixedMeta(m); err != nil {
		writeErr(w, err)
		return
	}
	c.applyFixedToPool()

	resp := map[string]any{
		"ok":     res.OK,
		"result": map[string]any{"key": res.Key, "ok": res.OK, "error": res.Error},
		"state":  string(m.State),
		// restored distinguishes "it works" from "it works and I just un-parked it",
		// which is the difference the operator needs to see after clicking on a row
		// in the recycle bin.
		"restored":   restored,
		"latency_ms": res.Latency.Milliseconds(),
	}
	if res.OK {
		if restored {
			resp["note"] = "检测通过，已恢复为可用"
		} else {
			resp["note"] = "检测通过"
		}
	} else {
		// Says what happened and what to expect, not what the code refrained from doing.
		// "手工检测不触发自动剔除" described an internal rule; the operator's question is
		// "so is it still in the pool?".
		resp["note"] = fmt.Sprintf(
			"检测失败。这一个不会立刻被停用：连续失败要达到 %d 次（当前 %d 次）才会按你的失效处理设置自动处理。",
			c.failThreshold(), m.FailsInRow)
	}
	writeJSON(w, resp)
}

// handleFixedCheck starts a batch check.
func (s *Server) handleFixedCheck(w http.ResponseWriter, r *http.Request) {
	if s.console == nil {
		writeJSONStatus(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "err": "接口未就绪"})
		return
	}
	c := s.console
	switch r.Method {
	case http.MethodGet:
		// Progress polling doubles as the results endpoint: the panel needs both and
		// a separate route would let them disagree.
		writeJSON(w, map[string]any{
			"ok":       true,
			"progress": c.chk.Progress(),
			"results":  c.chk.Results(),
		})
		return
	case http.MethodPost:
	default:
		http.Error(w, "不支持的方法", http.StatusMethodNotAllowed)
		return
	}

	var body struct {
		// Scope selects which rows to probe.
		//
		//	all      every proxy, whatever its state
		//	ok       only rows currently in the active set
		//	failed   only rows that are not (parked, retired, recycled)
		//	selected the keys named below
		Scope string   `json:"scope"`
		Keys  []string `json:"keys"`
		Depth string   `json:"depth"`
	}
	if err := decodeStrict(r, &body); err != nil {
		writeJSONStatus(w, http.StatusBadRequest, map[string]any{"ok": false, "err": err.Error()})
		return
	}
	if body.Scope == "" {
		body.Scope = "all"
	}
	// Validated here rather than left to selectCheckTargets: an unrecognised scope fell
	// through the switch and matched everything, so a typo ("fialed") turned
	// "re-check the broken ones" into "probe every proxy I own" -- a different, and
	// much more expensive, action than the one asked for.
	switch body.Scope {
	case "all", "ok", "failed", "selected":
	default:
		writeJSONStatus(w, http.StatusBadRequest, map[string]any{
			"ok": false, "err": "scope 只能是 all / ok / failed / selected，收到 " + body.Scope,
		})
		return
	}
	cfg := c.checkConfig()
	if body.Depth != "" {
		d := fixed.Depth(body.Depth)
		if !d.Valid() {
			writeJSONStatus(w, http.StatusBadRequest, map[string]any{"ok": false, "err": "depth 只能是 protocol 或 tcp"})
			return
		}
		cfg.Depth = d
	}

	rows, err := c.buildFixedRows("")
	if err != nil {
		writeErr(w, err)
		return
	}
	targets := c.selectCheckTargets(rows, body.Scope, body.Keys)
	if len(targets) == 0 {
		writeJSONStatus(w, http.StatusBadRequest, map[string]any{
			"ok": false, "err": "没有可检测的代理（范围选择为空）",
		})
		return
	}

	if c.chk.Running() {
		writeJSONStatus(w, http.StatusConflict, map[string]any{"ok": false, "err": "已有检测在进行中"})
		return
	}

	go c.runCheck(targets, cfg)

	writeJSON(w, map[string]any{
		"ok": true, "started": len(targets),
		"note": "已在后台开始检测，可通过 GET 同一路径查看进度",
	})
}

// selectCheckTargets applies the scope to the rows.
func (c *Console) selectCheckTargets(rows []fixedRow, scope string, keys []string) []fixed.Proxy {
	want := map[string]struct{}{}
	for _, k := range keys {
		want[k] = struct{}{}
	}
	var out []fixed.Proxy
	for _, r := range rows {
		// all needs no filter, so it is not a case: a switch with an empty branch and
		// a `_ = r` to keep the compiler quiet reads as if something were being skipped.
		if scope != "" && scope != "all" {
			switch scope {
			case "failed":
				// Every non-ok state: the point of "重新检测失效的 IP" is to promote a
				// proxy back, so the recycle bin and both parked states are included.
				if r.State == string(store.FixedOK) {
					continue
				}
			case "ok":
				// Only proxies currently in the active set. This is what "all" used to
				// mean, kept as its own scope because it is a genuinely different
				// question: "are my good proxies still good?" as opposed to "which of
				// everything I own is dead?".
				if r.State != string(store.FixedOK) {
					continue
				}
			case "selected":
				if _, ok := want[r.Key]; !ok {
					continue
				}
			}
		}
		p, ok := c.fx.Get(r.Key)
		if !ok {
			continue
		}
		out = append(out, p)
	}
	return out
}

// VerifyFixed probes one fixed proxy on demand and applies the verdict.
//
// This is the second opinion the data path cannot produce for itself. A fixed proxy
// that keeps failing may be dead, or the target may refuse it while the proxy itself
// works -- and from inside a failed request those look identical. A probe against the
// canary answers the first question, and the two answers lead to different actions:
// a dead proxy is retired, a working proxy is kept and the failure is attributed to
// the target.
//
// Returns whether the probe ran at all, so the caller can log honestly instead of
// reporting a verdict it did not reach.
func (c *Console) VerifyFixed(key string) bool {
	if c.chk == nil || c.fx == nil {
		return false
	}
	p, ok := c.fx.Get(key)
	if !ok {
		return false
	}
	// The scheduled pass owns the checker; overlapping with it would double the traffic
	// and race on the results slice. A verification that cannot run is not a failure.
	if c.chk.Running() {
		return false
	}
	// Its own bounded context: this runs from a pool callback, which has no request
	// context to inherit and must not be able to hang.
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	res := fixed.Check(ctx, p, c.checkConfig())

	metas, err := c.st.ListFixedMeta()
	if err != nil {
		c.warnf("复核固定代理时读取元数据失败", "key", key, "err", err.Error())
		return false
	}
	m, known := metas[strings.ToLower(key)]
	m.Key = key
	m.Scheme = p.Scheme
	m.CheckedAt = time.Now().Unix()

	if res.OK {
		// The proxy works, so the data-path failures were about the target. Clearing the
		// counters here is what makes the distinction actionable: without it the probe
		// result would be recorded and the pool would still retire the proxy on the next
		// request.
		m.FailsInRow = 0
		m.OKTotal++
		m.LatencyMs = res.Latency.Milliseconds()
		m.LastError = ""
		if !m.ParkedByOperator() {
			m.State = store.FixedOK
			m.RemovedAt = 0
		}
		c.infof("固定代理复核通过，判定为目标站侧问题", "key", key,
			"latency_ms", res.Latency.Milliseconds())
	} else {
		m.FailsInRow++
		m.FailsTotal++
		m.LastError = res.Error
		c.infof("固定代理复核失败", "key", key, "err", res.Error)
	}
	_ = known
	if err := c.st.UpsertFixedMeta(m); err != nil {
		c.warnf("写入固定代理复核结果失败", "key", key, "err", err.Error())
		return false
	}
	c.applyFixedToPool()
	return true
}

// runCheck performs the batch and writes results back.
func (c *Console) runCheck(targets []fixed.Proxy, cfg fixed.CheckConfig) {
	// The check outlives the HTTP request that started it, so it gets its own
	// background context rather than r.Context(): cancelling on a page navigation
	// would abort a long pass. Cancellation comes from the explicit endpoint.
	//
	// The error must be handled, not discarded. On failure metas is nil, and the
	// results callback writes into it (metas[key] = m), so a failed read turned a
	// metadata problem into "assignment to entry in nil map" from a checker
	// goroutine -- a panic that takes the whole process down, not just the check.
	// This is reachable in practice: the database can be locked or the disk full,
	// and the failure would then look like a crash for no stated reason.
	metas, err := c.st.ListFixedMeta()
	if err != nil {
		c.errorf("读取固定代理元数据失败，本次检测跳过", "err", err.Error())
		return
	}
	if metas == nil {
		metas = map[string]store.FixedMeta{}
	}

	// Checker.Run invokes this callback from `concurrency` goroutines at once, and
	// the callback reads and writes the shared metas map. Without this mutex the
	// process dies with "concurrent map writes" the first time a real batch runs --
	// it reproduces reliably with a few dozen entries and the default concurrency of
	// 16, and it takes the whole panel down, not just the check.
	//
	// Keys are unique per run (Checker.Run de-duplicates them), so only the map
	// itself needs protecting, not the per-entry arithmetic.
	var mu sync.Mutex
	getMeta := func(key string) store.FixedMeta {
		mu.Lock()
		defer mu.Unlock()
		return metas[key]
	}
	putMeta := func(key string, m store.FixedMeta) {
		mu.Lock()
		metas[key] = m
		mu.Unlock()
	}

	results := c.chk.Run(context.Background(), targets, cfg, func(res fixed.Result) {
		// Persist per result rather than in one batch at the end: a run over a few
		// hundred proxies takes minutes, and a crash halfway through would lose
		// everything otherwise.
		key := strings.ToLower(res.Key)
		m := getMeta(key)
		m.Key = res.Key
		if p, ok := c.fx.Get(res.Key); ok {
			m.Scheme = p.Scheme
		}
		m.CheckedAt = time.Now().Unix()
		if res.OK {
			m.FailsInRow = 0
			m.OKTotal++
			m.LatencyMs = res.Latency.Milliseconds()
			m.LastError = ""
			// A passing proxy is re-admitted UNLESS the operator parked it.
			//
			// The operator's "off" has to outrank a probe even here, which is the same
			// rule pool.SetFixed applies on the data path. Rows reach this callback
			// only through an explicit request ("检测全部有效" skips non-ok rows; the
			// scheduled pass now includes cooldown rows but never disabled ones), so
			// re-admission is intended -- except for state=disabled, where it is not.
			if !m.ParkedByOperator() {
				m.State = store.FixedOK
				m.RemovedAt = 0
			}
		} else {
			m.FailsInRow++
			m.FailsTotal++
			m.LastError = res.Error
		}
		putMeta(key, m)
		if err := c.st.UpsertFixedMeta(m); err != nil {
			// Reporting is better than swallowing: a failed write here means the fail
			// counters on screen are not what the removal policy will act on next run,
			// so the two views diverge silently.
			c.warnf("写入固定代理检测结果失败", "key", res.Key, "err", err.Error())
		}
	})

	// Apply the removal policy after the pass: applying it per result would let a
	// threshold of 3 remove a proxy on the strength of two runs.
	//
	// Deliberately the same function for a scheduled pass and a manual one. A manual
	// button that disabled a proxy on ONE failed probe would silently ignore
	// check.fail_threshold -- the operator configured "three strikes" and clicking
	// "check now" is not a reason to use one. What a manual pass changes is only WHICH
	// proxies are probed; the verdict-to-action rule stays the configured one.
	c.applyRemovalPolicy(results)
	c.applyFixedToPool()
}

// applyRemovalPolicy decides what to do with proxies that crossed the threshold.
func (c *Console) applyRemovalPolicy(results []fixed.Result) {
	failThreshold := c.failThreshold()
	mode := c.removalMode()

	metas, err := c.st.ListFixedMeta()
	if err != nil {
		return
	}
	for _, res := range results {
		if res.OK {
			continue
		}
		m, ok := metas[strings.ToLower(res.Key)]
		if !ok || m.FailsInRow < failThreshold {
			continue
		}
		// A row already in cooldown that fails again gets its deadline PUSHED OUT.
		//
		// Without this branch it fell through (the old guard was State != FixedOK) and
		// its RemovedAt stayed at the original, already-expired value. The scheduler then
		// saw an expired deadline on every pass and re-probed the proxy every pass --
		// the cooldown silently degenerated into "no cooldown", while the panel kept
		// showing a timestamp from the past.
		if m.RetiredByChecker() {
			m.RemovedAt = time.Now().Add(c.retireCooldown()).Unix()
			if err := c.st.UpsertFixedMeta(m); err != nil {
				c.errorf("延长固定代理冷却失败", "key", res.Key, "err", err.Error())
			}
			continue
		}
		if m.State != store.FixedOK {
			// Operator-parked: their "off" is not overruled by a probe.
			continue
		}
		switch mode {
		case config.FixedRemovalHard:
			// A hard removal is two writes that can each fail partway: the metadata is
			// deleted first, then the file is rewritten. If the file write fails the
			// address survives on disk with no metadata, so the next load re-imports it
			// as a fresh proxy -- the removal silently did not happen while the caller
			// was told it did.
			//
			// Not recoverable from here (the failure is the filesystem's), so the
			// contract is: log it loudly and leave the metadata consistent with the
			// file rather than half-deleted.
			if err := c.deleteFixed([]string{res.Key}); err != nil {
				c.errorf("硬删除固定代理失败，条目仍在文件与池中",
					"key", res.Key, "err", err.Error())
			}
		case config.FixedRemovalRecycle:
			m.State = store.FixedRemoved
			m.RemovedAt = time.Now().Unix()
			if err := c.st.UpsertFixedMeta(m); err != nil {
				c.errorf("移入回收站失败", "key", res.Key, "err", err.Error())
			}
		default: // soft
			// FixedCooldown, not FixedDisabled: this retirement is the CHECKER's
			// decision, so it has to be reversible by the checker. Writing "disabled"
			// here is what made an automatically-retired proxy permanently
			// unreachable -- the scheduler skips disabled rows precisely so a probe
			// cannot undo the operator's intent, and the checker had no separate way
			// to say "mine, not the operator's".
			m.State = store.FixedCooldown
			m.RemovedAt = time.Now().Add(c.retireCooldown()).Unix()
			if err := c.st.UpsertFixedMeta(m); err != nil {
				c.errorf("停用固定代理失败", "key", res.Key, "err", err.Error())
			}
		}
	}
}

// handleFixedAction performs a batch state change: enable, disable, restore, purge.
func (s *Server) handleFixedAction(w http.ResponseWriter, r *http.Request) {
	if s.console == nil {
		writeJSONStatus(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "err": "接口未就绪"})
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "需要 POST", http.StatusMethodNotAllowed)
		return
	}
	var body struct {
		Action string   `json:"action"`
		Keys   []string `json:"keys"`
		// Scope addresses a whole selection without listing keys: "all" or
		// "state:ok" / "state:disabled" / "state:removed".
		//
		// Needed because the server cannot know which rows a browser tab has
		// filtered to, and a script doing "purge everything in the recycle bin" has
		// no reason to fetch and echo back hundreds of keys. The panel keeps sending
		// explicit keys -- it already knows them and the user saw exactly which rows
		// were ticked, which is worth preserving for a destructive action.
		Scope string `json:"scope"`
	}
	if err := decodeStrict(r, &body); err != nil {
		writeJSONStatus(w, http.StatusBadRequest, map[string]any{"ok": false, "err": err.Error()})
		return
	}

	c := s.console
	keys, err := c.resolveActionKeys(body.Keys, body.Scope)
	if err != nil {
		writeJSONStatus(w, http.StatusBadRequest, map[string]any{"ok": false, "err": err.Error()})
		return
	}
	if len(keys) == 0 {
		// Explicitly not a silent affected:0: an empty result means the operator's
		// selection and the server's view disagree, and reporting "success" would
		// leave them believing something happened.
		writeJSONStatus(w, http.StatusBadRequest, map[string]any{
			"ok": false, "err": "当前筛选下没有条目",
		})
		return
	}

	switch body.Action {
	case "enable", "restore":
		// Both mean "put it back in service". Kept as two names because the panel's
		// buttons read differently for "已禁用" and "回收站", and a single action
		// would force the UI to explain that they are the same thing.
		ms, err := c.st.ListFixedMeta()
		if err != nil {
			writeErr(w, err)
			return
		}
		n := 0
		for _, k := range keys {
			m := ms[strings.ToLower(k)]
			m.Key = k
			m.State = store.FixedOK
			// RemovedAt doubles as the cooldown deadline, so clearing it here is what
			// makes "启用" also mean "and drop the retry timer".
			m.RemovedAt = 0
			m.FailsInRow = 0
			if err := c.st.UpsertFixedMeta(m); err != nil {
				writeErr(w, err)
				return
			}
			n++
		}
		c.applyFixedToPool()
		writeJSON(w, map[string]any{"ok": true, "affected": n})

	case "disable":
		ms, err := c.st.ListFixedMeta()
		if err != nil {
			writeErr(w, err)
			return
		}
		for _, k := range keys {
			m := ms[strings.ToLower(k)]
			m.Key = k
			// Explicit operator parking. RemovedAt is cleared so a stale checker
			// deadline cannot make the scheduler start probing a row the operator has
			// since parked -- state=disabled already blocks it, but leaving a future
			// timestamp on a row that is not in cooldown is a trap for the next reader.
			m.State = store.FixedDisabled
			m.RemovedAt = 0
			if err := c.st.UpsertFixedMeta(m); err != nil {
				writeErr(w, err)
				return
			}
		}
		c.applyFixedToPool()
		writeJSON(w, map[string]any{"ok": true, "affected": len(keys)})

	case "delete", "purge":
		if err := c.deleteFixed(keys); err != nil {
			writeErr(w, err)
			return
		}
		writeJSON(w, map[string]any{"ok": true, "affected": len(keys)})

	default:
		writeJSONStatus(w, http.StatusBadRequest, map[string]any{
			"ok": false, "err": "action 只能是 enable / disable / restore / delete / purge",
		})
	}
}

// resolveActionKeys turns the request's selection into explicit keys.
//
// Precedence: explicit keys win over scope. A caller that sends both meant the keys
// (they are the more specific statement), and honouring scope instead could touch
// rows the caller never named.
func (c *Console) resolveActionKeys(keys []string, scope string) ([]string, error) {
	if len(keys) > 0 {
		// De-duplicate and drop empties: a caller building the list from a table may
		// include the same row twice, and "affected" should not count it twice.
		seen := make(map[string]struct{}, len(keys))
		out := make([]string, 0, len(keys))
		for _, k := range keys {
			k = strings.ToLower(strings.TrimSpace(k))
			if k == "" {
				continue
			}
			if _, dup := seen[k]; dup {
				continue
			}
			seen[k] = struct{}{}
			out = append(out, k)
		}
		return out, nil
	}

	scope = strings.ToLower(strings.TrimSpace(scope))
	if scope == "" {
		return nil, errors.New("没有选择条目（需要 keys 或 scope）")
	}

	state := ""
	switch {
	case scope == "all":
		state = "all"
	case strings.HasPrefix(scope, "state:"):
		state = strings.TrimPrefix(scope, "state:")
		switch state {
		case "ok", "disabled", "removed":
		default:
			return nil, fmt.Errorf("scope 里的状态 %q 无效，只能是 ok / disabled / removed", state)
		}
	default:
		return nil, fmt.Errorf("scope %q 无效，只能是 all 或 state:ok|disabled|removed", scope)
	}

	rows, err := c.buildFixedRows(state)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(rows))
	for _, r := range rows {
		out = append(out, strings.ToLower(r.Key))
	}
	return out, nil
}

// ---- helpers ---- //

func (c *Console) checkConfig() fixed.CheckConfig {
	cfg := c.currentCfg()
	if cfg == nil {
		return fixed.CheckConfig{Depth: fixed.DepthProtocol, Timeout: 8 * time.Second,
			Concurrency: 16, Canary: "www.gstatic.com:443", ProbeCanary: true}
	}
	return fixed.CheckConfig{
		Depth:       fixed.Depth(cfg.Check.Depth),
		Canary:      cfg.Check.Canary,
		Timeout:     cfg.Check.Timeout.Duration,
		Concurrency: cfg.Check.Concurrency,
		ProbeCanary: cfg.Check.CanaryProbe,
	}
}

func (c *Console) failThreshold() int {
	if cfg := c.currentCfg(); cfg != nil && cfg.Check.FailThreshold > 0 {
		return cfg.Check.FailThreshold
	}
	return 3
}

// retireCooldown is how long a checker-retired proxy waits before it is re-probed.
//
// check.cooldown was declared in the config, validated by Normalize, shown in the
// settings page -- and read by nobody, so a retired proxy waited for an operator to
// notice. This is its first consumer.
func (c *Console) retireCooldown() time.Duration {
	if cfg := c.currentCfg(); cfg != nil && cfg.Check.Cooldown.Duration > 0 {
		return cfg.Check.Cooldown.Duration
	}
	return 30 * time.Minute
}

func (c *Console) removalMode() string {
	if cfg := c.currentCfg(); cfg != nil && cfg.Fixed.RemovalMode != "" {
		return cfg.Fixed.RemovalMode
	}
	return config.FixedRemovalSoft
}

// applyFixedToPool pushes the file plus metadata into the pool.
func (c *Console) applyFixedToPool() {
	if c.applyFixed == nil {
		return
	}
	c.applyFixed()
}

// FixedList builds the pool's view of the fixed pool: the file's proxies plus the
// enabled/disabled decision from the metadata.
func (c *Console) FixedList() []pool.FixedProxy {
	metas, err := c.st.ListFixedMeta()
	if err != nil {
		// Returning no entries at all would silently empty the fixed pool on a
		// transient database error, which looks exactly like "the operator deleted
		// everything". Say so instead: FixedList has no error channel (it feeds a
		// push into the pool), so the log is the only honest place.
		c.warnf("读取固定代理元数据失败，本次不更新固定池", "err", err.Error())
		return nil
	}
	proxies := c.fx.List()
	out := make([]pool.FixedProxy, 0, len(proxies))
	for _, p := range proxies {
		m := metas[strings.ToLower(p.Key())]
		// Cooldown rows are out of rotation too; the pool does not care WHY an entry is
		// excluded, only the panel distinguishes the two.
		disabled := m.State == store.FixedDisabled || m.State == store.FixedCooldown ||
			m.State == store.FixedRemoved
		out = append(out, pool.FixedProxy{
			Addr: p.Addr, Scheme: p.Scheme, User: p.User, Pass: p.Pass, Disabled: disabled,
			// Only a checker verdict of ok counts. A "removed" or "disabled" state is
			// handled above and wins; an unchecked proxy has State == "" and must not
			// be treated as healthy.
			Healthy: m.State == store.FixedOK,
			// When that verdict was reached. The pool needs it to tell a fresh pass
			// from a stale "ok" row, because this function runs on every flush and
			// every unrelated save -- see pool.FixedProxy.HealthyAt.
			HealthyAt: m.CheckedAt,
		})
	}
	return out
}

// decodeStrict decodes a JSON body, rejecting unknown fields.
//
// Unknown-field rejection is not pedantry here: the settings API has a history of
// accepting a field it did not implement and answering "已生效", which is
// indistinguishable from a lie. A 400 naming the field is strictly better.
func decodeStrict(r *http.Request, dst any) error {
	dec := json.NewDecoder(io.LimitReader(r.Body, 4<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("请求体解析失败: %w", err)
	}
	return nil
}

// validatePoolMode rejects an unknown mode instead of falling back.
//
// config.Normalize replaces an unknown mode with the default, which is right for a
// stored payload (refusing to start over one bad field is worse) and wrong for an
// API call (the caller must learn it sent something invalid, or it will believe a
// mode was applied that never was).
func validatePoolMode(mode string) error {
	for _, m := range config.PoolModes() {
		if m == mode {
			return nil
		}
	}
	return fmt.Errorf("pool_mode 必须是 %s，收到 %q", strings.Join(config.PoolModes(), " / "), mode)
}

// PurgeExpiredRecycleBin deletes proxies that have been in the recycle bin longer
// than the configured retention.
//
// The retention window is read from the live config each pass rather than stored per
// entry, so shortening it takes effect for entries that are already parked. The
// store's query is driven by a duration for exactly that reason.
//
// retention <= 0 means "never auto-purge": an operator who set 0 asked to keep the
// bin forever, and treating 0 as "expire immediately" would delete the one safety
// net the removal policy relies on.
func (c *Console) PurgeExpiredRecycleBin(retention time.Duration) (int, error) {
	if c.st == nil || c.fx == nil || retention <= 0 {
		return 0, nil
	}
	keys, err := c.st.ExpiredRecycleBin(retention)
	if err != nil {
		return 0, err
	}
	if len(keys) == 0 {
		return 0, nil
	}
	if err := c.deleteFixed(keys); err != nil {
		return 0, err
	}
	return len(keys), nil
}
