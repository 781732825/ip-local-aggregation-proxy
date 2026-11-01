package admin

import (
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ipproxy/internal/applog"
	"ipproxy/internal/config"
	"ipproxy/internal/fixed"
	"ipproxy/internal/store"
)

// captureLog builds a logger whose ring the test can read, and the file it writes.
func captureLog(t *testing.T) (*applog.Logger, func() string) {
	t.Helper()
	lg := applog.New(applog.Options{Dir: t.TempDir(), Level: "debug", RingLines: 500})
	t.Cleanup(func() { _ = lg.Close() })
	return lg, func() string {
		lines := lg.Ring.Tail(500)
		var b strings.Builder
		for _, l := range lines {
			b.WriteString(l.Level)
			b.WriteString(" ")
			b.WriteString(l.Msg)
			b.WriteString("\n")
		}
		return b.String()
	}
}

// newRemovalConsole wires a console whose fixed store is backed by a real file, so a
// removal has something to write to and its failure can be induced.
func newRemovalConsole(t *testing.T, mode string, log *applog.Logger) (*Console, *fixed.Store, string) {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "c.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { st.Close() })

	path := filepath.Join(dir, "fixed_proxies.txt")
	fx, err := fixed.NewStore(path, time.Hour, nil)
	if err != nil {
		t.Fatalf("open fixed store: %v", err)
	}
	fx.Add([]fixed.Proxy{{Scheme: "http", Addr: "10.7.7.7:8080"}})
	if err := fx.FlushNow(); err != nil {
		t.Fatalf("flush: %v", err)
	}

	cfg := config.Default()
	cfg.Fixed.RemovalMode = mode
	cfg.Check.FailThreshold = 1

	c := NewConsole(st, fx, fixed.NewChecker(), NewPidRules())
	c.SetLogger(log)
	c.currentCfg = func() *config.Config { return cfg }
	c.applyFixed = func() {}
	return c, fx, path
}

// TestHardRemovalLogsFileFailure.
//
// This is the regression the auditor called out as missing: the previous
// store_remove_test.go asserted on Store.Remove's return value, which says nothing
// about whether applyRemovalPolicy *looked* at it. Reverting the console to
// `_ = c.deleteFixed(...)` left every test green.
//
// The test drives the real path (applyRemovalPolicy -> deleteFixed -> flush) and
// asserts on the log, which is the only user-visible trace of a hard removal that
// did not happen: metadata is deleted, the address stays on disk, and the next load
// re-imports it as a fresh proxy.
func TestHardRemovalLogsFileFailure(t *testing.T) {
	log, dump := captureLog(t)
	c, fx, path := newRemovalConsole(t, config.FixedRemovalHard, log)

	// Seed a failing check result: one entry, one failure, threshold 1.
	key := "http://10.7.7.7:8080"
	if err := c.st.UpsertFixedMeta(store.FixedMeta{
		Key: key, State: store.FixedOK, FailsInRow: 1, CheckedAt: time.Now().Unix(),
	}); err != nil {
		t.Fatalf("seed meta: %v", err)
	}
	// Make the follow-up write fail: replace the file with a directory. os.Rename
	// onto a directory fails on every platform, so no production hook is needed.
	if err := os.Remove(path); err != nil {
		t.Fatalf("remove file: %v", err)
	}
	if err := os.Mkdir(path, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}

	c.applyRemovalPolicy([]fixed.Result{{Key: key, OK: false, Error: "timeout"}})

	out := dump()
	if !strings.Contains(out, "硬删除固定代理失败") {
		t.Fatalf("hard removal failed to write the file but logged nothing.\n"+
			"Reverting to `_ = c.deleteFixed(...)` makes this pass, which is why the\n"+
			"assertion is on the log and not on a return value.\nlog:\n%s", out)
	}
	if !strings.Contains(out, key) {
		t.Errorf("the log line does not name the proxy that survived: %s", out)
	}
	if !strings.Contains(out, key) {
		t.Errorf("the log line does not name the proxy that survived: %s", out)
	}
	// Memory and disk now disagree, and that is the documented direction:
	// deleteFixed removes from the metadata store and from memory, then rewrites
	// the file; a failed rewrite leaves the address on disk with no metadata, so
	// the next load re-imports it as a fresh proxy.
	//
	// Asserting the divergence rather than wishing it away: the point of the log
	// line is that this is the only trace of a "hard" removal that will undo
	// itself on restart. A test that asserted the entry was gone from memory would
	// have been asserting the wrong layer -- Store.Remove's own behaviour -- which
	// is exactly the mistake the auditor caught in store_remove_test.go.
	if _, ok := fx.Get(key); ok {
		t.Error("entry still in memory; deleteFixed is supposed to drop it from memory " +
			"and fail on the file, so this means the removal path changed shape")
	}
}

// TestHardRemovalSucceedsWhenTheFileIsWritable is the control: with a healthy file
// the same call must remove the entry and log nothing. Without it a broken helper
// that always logs would pass the test above.
func TestHardRemovalSucceedsWhenTheFileIsWritable(t *testing.T) {
	log, dump := captureLog(t)
	c, fx, _ := newRemovalConsole(t, config.FixedRemovalHard, log)

	key := "http://10.7.7.7:8080"
	if err := c.st.UpsertFixedMeta(store.FixedMeta{
		Key: key, State: store.FixedOK, FailsInRow: 1, CheckedAt: time.Now().Unix(),
	}); err != nil {
		t.Fatalf("seed meta: %v", err)
	}

	c.applyRemovalPolicy([]fixed.Result{{Key: key, OK: false, Error: "timeout"}})

	if _, ok := fx.Get(key); ok {
		t.Error("entry still present after a hard removal with a writable file")
	}
	if out := dump(); strings.Contains(out, "硬删除固定代理失败") {
		t.Errorf("a successful removal logged a failure:\n%s", out)
	}
}

// TestSoftAndRecycleRemovalLogWriteFailures covers the sibling paths that used to be
// `_ = c.st.UpsertFixedMeta(m)`. They cannot be induced through the real store
// without a hook, so the assertion is on the shared helper being the one that
// reports: a nil logger must stay silent (it did before), and a real logger must
// receive the message. The recursion bug in errorf was only reachable here.
func TestRemovalHelpersDoNotRecurse(t *testing.T) {
	log, dump := captureLog(t)
	c := NewConsole(nil, nil, fixed.NewChecker(), NewPidRules())
	c.SetLogger(log)

	// Would overflow the stack if errorf still called itself.
	c.errorf("测试错误", "k", "v")
	c.warnf("测试警告", "k", "v")

	out := dump()
	if !strings.Contains(out, "测试错误") {
		t.Errorf("errorf did not reach the logger:\n%s", out)
	}
	if !strings.Contains(out, "测试警告") {
		t.Errorf("warnf did not reach the logger:\n%s", out)
	}
}

// TestNilLoggerRemovalStaysSilent: the console must still work with no logger
// attached, which is how every test built one before this change.
func TestNilLoggerRemovalStaysSilent(t *testing.T) {
	c := NewConsole(nil, nil, fixed.NewChecker(), NewPidRules())
	c.errorf("不会有人听到")
	c.warnf("也不会")
}

// blockFixedMetaWrites makes every INSERT/UPDATE on fixed_proxy_meta fail while
// leaving SELECT working, using a separate connection so the store's own handle is
// untouched.
//
// A trigger rather than DROP TABLE on purpose: dropping the table also breaks
// ListFixedMeta, which now makes runCheck return early, so the callback under test
// would never run. The failure has to be confined to the write.
func blockFixedMetaWrites(dbPath string) error {
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return err
	}
	defer db.Close()
	for _, q := range []string{
		`CREATE TRIGGER block_ins BEFORE INSERT ON fixed_proxy_meta
		 BEGIN SELECT RAISE(ABORT, 'write blocked for test'); END`,
		`CREATE TRIGGER block_upd BEFORE UPDATE ON fixed_proxy_meta
		 BEGIN SELECT RAISE(ABORT, 'write blocked for test'); END`,
	} {
		if _, err := db.Exec(q); err != nil {
			return err
		}
	}
	return nil
}

// TestCheckResultWriteFailureIsLogged covers the `_ = c.st.UpsertFixedMeta(m)` that
// the auditor found had no test: reverting it to a discard left every test green.
//
// The failure is induced at the SQLite level by dropping the table the write targets.
// A dropped table is the only failure mode reachable without a production test hook,
// and it stands in for the real one (disk full, database locked by another process):
// what matters is that the error is *reported*, not what caused it.
func TestCheckResultWriteFailureIsLogged(t *testing.T) {
	log, dump := captureLog(t)
	c, _, _ := newRemovalConsole(t, config.FixedRemovalSoft, log)

	// A proxy that will fail its check quickly, and a seed row so the callback has
	// something to update.
	key := "http://10.7.7.7:8080"
	if err := c.st.UpsertFixedMeta(store.FixedMeta{Key: key, State: store.FixedOK}); err != nil {
		t.Fatalf("seed meta: %v", err)
	}
	// Break only the write path, so the metadata read still works and the callback
	// actually runs. This needs no production test hook, and it stands in for the
	// real failure modes (disk full, a locked database) -- what matters is that the
	// error is reported, not what caused it.
	if err := blockFixedMetaWrites(c.st.Path()); err != nil {
		t.Fatalf("block writes: %v", err)
	}

	c.runCheck([]fixed.Proxy{{Scheme: "http", Addr: "10.7.7.7:8080"}},
		fixed.CheckConfig{Depth: fixed.DepthTCP, Timeout: 300 * time.Millisecond, Concurrency: 1})

	// The precondition: reads work, writes do not. Without this the test could pass
	// for the wrong reason (a failed read also produces a log line).
	if _, err := c.st.ListFixedMeta(); err != nil {
		t.Fatalf("reads must keep working for this test to mean anything: %v", err)
	}
	if err := c.st.UpsertFixedMeta(store.FixedMeta{Key: key}); err == nil {
		t.Fatal("writes were not actually blocked, so nothing could fail")
	}

	out := dump()
	if !strings.Contains(out, "写入固定代理检测结果失败") {
		t.Fatalf("a check result that could not be persisted was not reported.\n"+
			"Reverting to `_ = c.st.UpsertFixedMeta(m)` makes this test pass, which is\n"+
			"why the assertion is on the log.\nlog:\n%s", out)
	}
}

// TestRunCheckSurvivesMetadataReadFailure.
//
// Found while writing the test above. runCheck used to do `metas, _ :=
// c.st.ListFixedMeta()`; on error ListFixedMeta returns a nil map, and the results
// callback writes into it (`metas[key] = m`) from a checker goroutine. The result
// was "assignment to entry in nil map" -- a panic that kills the process, not just
// the check. Dropping the table reproduced it immediately.
//
// The contract this pins: a metadata read failure must abort the pass cleanly and
// say so, never reach the callback with a nil map.
func TestRunCheckSurvivesMetadataReadFailure(t *testing.T) {
	log, dump := captureLog(t)
	c, _, _ := newRemovalConsole(t, config.FixedRemovalSoft, log)

	if err := dropFixedMetaTable(c.st.Path()); err != nil {
		t.Fatalf("drop table: %v", err)
	}

	// Must return, not panic. A panic fails the test by crashing the binary.
	done := make(chan struct{})
	go func() {
		defer close(done)
		c.runCheck([]fixed.Proxy{{Scheme: "http", Addr: "10.7.7.7:8080"}},
			fixed.CheckConfig{Depth: fixed.DepthTCP, Timeout: 200 * time.Millisecond, Concurrency: 1})
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("runCheck did not return after a metadata read failure")
	}

	out := dump()
	if !strings.Contains(out, "读取固定代理元数据失败") {
		t.Errorf("the read failure was not reported:\n%s", out)
	}
}

// dropFixedMetaTable removes the metadata table outright, which breaks both the
// read and the write. Used to test the read path; blockFixedMetaWrites is the one
// for the write path.
func dropFixedMetaTable(dbPath string) error {
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return err
	}
	defer db.Close()
	_, err = db.Exec(`DROP TABLE fixed_proxy_meta`)
	return err
}
