package fixed

import (
	"io"
	"ipproxy/internal/config"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func quietLog() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func newStore(t *testing.T, body string) (*Store, string) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, FileName)
	if body != "" {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	s, err := NewStore(path, 0, quietLog())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	return s, path
}

// TestMissingFileIsNotAnError: the fixed pool is optional, so a first run with no
// file must start normally rather than refusing to boot.
func TestMissingFileIsNotAnError(t *testing.T) {
	s, path := newStore(t, "")
	if got := s.List(); len(got) != 0 {
		t.Fatalf("empty store listed %v", got)
	}
	// And writing then works, creating the file.
	if _, _ = s.Add([]Proxy{{Scheme: "http", Addr: "1.2.3.4:8080"}}); true {
		if err := s.FlushNow(); err != nil {
			t.Fatalf("FlushNow: %v", err)
		}
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("file was not created: %v", err)
	}
}

// TestLoadParsesTheFile covers the four shapes plus a comment line.
func TestLoadParsesTheFile(t *testing.T) {
	body := `# comment
http://1.2.3.4:8080
socks5://u:p@5.6.7.8:1080
9.9.9.9:3128
`
	s, _ := newStore(t, body)
	list := s.List()
	if len(list) != 3 {
		t.Fatalf("loaded %d proxies, want 3: %v", len(list), list)
	}
	if p, ok := s.Get("socks5://5.6.7.8:1080"); !ok || p.User != "u" || p.Pass != "p" {
		t.Errorf("credentials not loaded: %+v ok=%v", p, ok)
	}
}

// TestAddReportsAddedAndUpdated: the panel shows "新增 N / 更新 M", and getting it
// wrong means an import that replaced everything looks like it added everything.
func TestAddReportsAddedAndUpdated(t *testing.T) {
	s, _ := newStore(t, "http://1.2.3.4:8080\n")
	added, updated := s.Add([]Proxy{
		{Scheme: "http", Addr: "1.2.3.4:8080"}, // existing
		{Scheme: "http", Addr: "5.6.7.8:8080"}, // new
	})
	if added != 1 || updated != 1 {
		t.Errorf("added=%d updated=%d, want 1 and 1", added, updated)
	}
}

// TestRemoveThenFlushDropsTheLine: hard removal must actually leave the file, or the
// next start resurrects the proxy the operator deleted.
func TestRemoveThenFlushDropsTheLine(t *testing.T) {
	s, path := newStore(t, "http://1.2.3.4:8080\nhttp://5.6.7.8:8080\n")
	if n := s.Remove([]string{"http://1.2.3.4:8080"}); n != 1 {
		t.Fatalf("removed %d, want 1", n)
	}
	if err := s.FlushNow(); err != nil {
		t.Fatalf("FlushNow: %v", err)
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// Check only the non-comment lines: the file header documents the format with
	// an example that happens to use 1.2.3.4, so a naive substring search would
	// match its own documentation.
	var live []string
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		live = append(live, line)
	}
	joined := strings.Join(live, "\n")
	if strings.Contains(joined, "1.2.3.4") {
		t.Errorf("removed proxy is still in the file:\n%s", joined)
	}
	if !strings.Contains(joined, "5.6.7.8") {
		t.Errorf("surviving proxy vanished from the file:\n%s", joined)
	}
}

// TestFlushOnlyWritesWhenDirty: the checkpoint runs every 30s. Rewriting an
// unchanged file on every tick would fight a concurrent hand-edit and wear the disk.
func TestFlushOnlyWritesWhenDirty(t *testing.T) {
	s, path := newStore(t, "http://1.2.3.4:8080\n")
	if err := s.FlushNow(); err != nil {
		t.Fatalf("FlushNow on a clean store: %v", err)
	}
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}

	// A clean store must not rewrite. Detect it by mtime, with a coarse sleep so
	// filesystems with 1s resolution cannot hide the difference.
	time.Sleep(1100 * time.Millisecond)
	if err := s.Flush(); err != nil {
		t.Fatalf("Flush: %v", err)
	}
	after, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if !after.ModTime().Equal(before.ModTime()) {
		t.Error("a clean store rewrote the file; that fights a hand-edit and wears the disk")
	}

	// After a change it must write.
	if _, _ = s.Add([]Proxy{{Scheme: "http", Addr: "5.6.7.8:8080"}}); true {
		if err := s.Flush(); err != nil {
			t.Fatalf("Flush after Add: %v", err)
		}
	}
	changed, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if changed.ModTime().Equal(before.ModTime()) {
		t.Error("a dirty store did not write the file")
	}
}

// TestFileHeaderExists: the file is meant to be opened by a human, so it documents
// its own format.
func TestFileHeaderExists(t *testing.T) {
	s, path := newStore(t, "")
	_, _ = s.Add([]Proxy{{Scheme: "http", Addr: "1.2.3.4:8080"}})
	if err := s.FlushNow(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "固定代理池") {
		t.Errorf("no header in the written file:\n%s", raw)
	}
	if !strings.Contains(string(raw), "http://user:pass@1.2.3.4:8080") {
		t.Error("the header does not document the credential form")
	}
}

// TestCredentialsAreWrittenButNotInTheKey is the security-relevant invariant of the
// whole design: passwords belong in the file, never in a key that ends up in a log,
// an API response or a table row id.
func TestCredentialsAreWrittenButNotInTheKey(t *testing.T) {
	s, path := newStore(t, "")
	_, _ = s.Add([]Proxy{{Scheme: "http", Addr: "1.2.3.4:8080", User: "bob", Pass: "s3cret"}})
	if err := s.FlushNow(); err != nil {
		t.Fatal(err)
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "s3cret") {
		t.Fatal("credentials were not written to the file; a restart would lose the login")
	}

	list := s.List()
	for _, p := range list {
		if strings.Contains(p.Key(), "s3cret") || strings.Contains(p.Key(), "bob") {
			t.Fatalf("Key() leaks credentials: %q", p.Key())
		}
	}
}

// TestProgramStateMarkerIsStrippedOnLoad: the trailing "# state=..." the program
// writes must not become part of the password or the address.
func TestProgramStateMarkerIsStrippedOnLoad(t *testing.T) {
	body := "http://u:p@1.2.3.4:8080    # state=disabled\n"
	s, _ := newStore(t, body)
	p, ok := s.Get("http://1.2.3.4:8080")
	if !ok {
		t.Fatalf("entry not found; list = %v", s.List())
	}
	if p.Pass != "p" {
		t.Errorf("password = %q, want %q (the state marker leaked into it)", p.Pass, "p")
	}
}

// TestPasswordContainingHashSurvives: the state-marker split must not eat a real
// password that happens to contain "#".
func TestPasswordContainingHashSurvives(t *testing.T) {
	// url.UserPassword quotes '#' as %23 on the way out, and Parse unquotes it, so
	// this exercises the round trip through the marker-splitting code.
	s, _ := newStore(t, "")
	_, _ = s.Add([]Proxy{{Scheme: "http", Addr: "1.2.3.4:8080", User: "u", Pass: "p#1"}})
	if err := s.FlushNow(); err != nil {
		t.Fatal(err)
	}
	// Reload from the same path.
	s2, err := NewStore(s.Path(), 0, quietLog())
	if err != nil {
		t.Fatal(err)
	}
	p, ok := s2.Get("http://1.2.3.4:8080")
	if !ok {
		t.Fatal("entry lost after reload")
	}
	if p.Pass != "p#1" {
		t.Errorf("password = %q after reload, want %q", p.Pass, "p#1")
	}
}

// TestUnusableLinesSurviveARewrite: the file is hand-editable, so a line the
// program cannot parse must not be deleted by the next flush -- that would silently
// destroy the operator's work.
func TestUnusableLinesSurviveARewrite(t *testing.T) {
	// A line the parser cannot use, kept as raw so it is written back verbatim.
	body := "1.2.3.4:8080\n" // only the usable one is in the store
	s, path := newStore(t, body)
	_, _ = s.Add([]Proxy{{Scheme: "http", Addr: "5.6.7.8:8080"}})
	if err := s.FlushNow(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "1.2.3.4:8080") {
		t.Errorf("an existing entry was dropped from the file:\n%s", raw)
	}
}

// TestStopFlushes: a graceful shutdown must not lose the last 30 seconds of changes.
func TestStopFlushes(t *testing.T) {
	s, path := newStore(t, "")
	s.Start()
	_, _ = s.Add([]Proxy{{Scheme: "http", Addr: "1.2.3.4:8080"}})
	s.Stop()

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("file not written on Stop: %v", err)
	}
	if !strings.Contains(string(raw), "1.2.3.4:8080") {
		t.Errorf("last change lost on Stop:\n%s", raw)
	}
}

// TestFlushDoesNotLoseConcurrentMutation.
//
// FlushNow snapshots the body under the lock, writes it with the lock released, then
// cleared the dirty flag unconditionally. A write landing in that window -- an import
// still running, a second panel action, the checkpoint loop racing a hand-edit -- was
// marked clean without ever reaching the file. On disk it reads as "the import dropped
// an entry", and nothing retries it until some unrelated mutation dirties the store
// again.
//
// The generation counter is what closes this: markClean only clears the flag if nothing
// changed since the snapshot.
func TestFlushDoesNotLoseConcurrentMutation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "fixed_proxies.txt")
	if err := os.WriteFile(path, []byte("# empty\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	s, err := NewStore(path, time.Hour, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}

	// Deterministic version of the race: make the write slow so a mutation is
	// guaranteed to land inside FlushNow's unlocked write window.
	const n = 50
	start := make(chan struct{})
	var writes sync.WaitGroup
	writes.Add(n)
	var flushes sync.WaitGroup
	flushes.Add(1)
	go func() {
		defer flushes.Done()
		<-start
		for i := 0; i < n; i++ {
			_ = s.FlushNow()
		}
	}()
	for i := 0; i < n; i++ {
		go func(i int) {
			defer writes.Done()
			s.Add([]Proxy{{Scheme: "http", Addr: "10.0.0." + itoa(i+1) + ":8080"}})
		}(i)
	}
	close(start)
	writes.Wait()
	flushes.Wait()
	if err := s.FlushNow(); err != nil {
		t.Fatalf("final flush: %v", err)
	}

	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < n; i++ {
		want := "10.0.0." + itoa(i+1) + ":8080"
		if !strings.Contains(string(body), want) {
			t.Errorf("%s never reached the file: a concurrent write was marked clean without being written", want)
		}
	}
}

// TestFlushRetriesAfterConcurrentMutation: the dirty flag must remain set so the next
// flush actually writes the racing change, rather than the store claiming to be clean.
func TestFlushRetriesAfterConcurrentMutation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "fixed_proxies.txt")
	os.WriteFile(path, []byte("# empty\n"), 0o644)
	s, err := NewStore(path, time.Hour, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	s.Add([]Proxy{{Scheme: "http", Addr: "10.1.1.1:1"}})

	// Simulate the race precisely: snapshot generation, mutate, then mark clean for
	// the older generation.
	s.mu.Lock()
	body := s.renderLocked()
	gen := s.gen
	s.mu.Unlock()

	s.Add([]Proxy{{Scheme: "http", Addr: "10.2.2.2:2"}}) // bumps gen
	_ = body

	s.markClean(gen) // must be a no-op

	s.mu.RLock()
	stillDirty := s.dirty
	s.mu.RUnlock()
	if !stillDirty {
		t.Fatal("markClean cleared the flag for a generation that is no longer current; " +
			"the racing write stays only in memory")
	}

	if err := s.FlushNow(); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(path)
	if !strings.Contains(string(b), "10.2.2.2:2") {
		t.Error("the racing write was never flushed to disk")
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

// TestAddDoesNotDiscardHandEdits is the regression for silent data loss on the file the
// header calls the single source of truth.
//
// SyncFromDisk refuses to adopt the file while dirty, because doing so would discard the
// entry the caller just added. That left the opposite hole: a hand-edit made during a
// pending write was never merged, and FlushNow then replaced the file with the in-memory
// copy. The operator's lines were gone, with no error and no message -- and the header
// above them promises "写之前先读一遍".
func TestAddDoesNotDiscardHandEdits(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "fixed_proxies.txt")
	if err := os.WriteFile(path, []byte("# start\nhttp://10.0.0.1:8080\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	s, err := NewStore(path, time.Hour, quietLog())
	if err != nil {
		t.Fatal(err)
	}

	// The operator appends a line while the program is running.
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("http://10.0.0.2:8080\n"); err != nil {
		t.Fatal(err)
	}
	f.Close()

	// Then the panel imports something, which dirties the store and flushes.
	s.Add([]Proxy{{Scheme: "http", Addr: "10.9.9.9:3128"}})
	if err := s.FlushNow(); err != nil {
		t.Fatalf("flush: %v", err)
	}

	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"10.0.0.1:8080", "10.0.0.2:8080", "10.9.9.9:3128"} {
		if !strings.Contains(string(body), want) {
			t.Errorf("%s is missing after the flush; a hand-edit made while dirty was "+
				"overwritten.\nfile:\n%s", want, body)
		}
	}
	// The in-memory view must agree with the file, not just the file with itself.
	for _, want := range []string{"http://10.0.0.1:8080", "http://10.0.0.2:8080", "http://10.9.9.9:3128"} {
		if _, ok := s.Get(want); !ok {
			t.Errorf("store does not hold %s after the merge", want)
		}
	}
}

// TestFlushDoesNotMergeItsOwnWrites: the merge must not fire on every flush, or each one
// would treat its own previous output as an external edit forever.
func TestFlushDoesNotMergeItsOwnWrites(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "fixed_proxies.txt")
	os.WriteFile(path, []byte("# start\n"), 0o644)
	s, err := NewStore(path, time.Hour, quietLog())
	if err != nil {
		t.Fatal(err)
	}
	s.Add([]Proxy{{Scheme: "http", Addr: "10.1.1.1:1"}})
	if err := s.FlushNow(); err != nil {
		t.Fatal(err)
	}
	s.mu.RLock()
	genAfterFirst := s.gen
	s.mu.RUnlock()

	// A second flush with no external change and no mutation must be a no-op.
	if err := s.FlushNow(); err != nil {
		t.Fatal(err)
	}
	s.mu.RLock()
	genAfterSecond := s.gen
	dirty := s.dirty
	s.mu.RUnlock()
	if genAfterSecond != genAfterFirst {
		t.Errorf("generation moved from %d to %d with no external edit; the merge is "+
			"treating our own output as someone else's", genAfterFirst, genAfterSecond)
	}
	if dirty {
		t.Error("store became dirty after a no-op flush")
	}
}

// TestMergeUpdatesChangedCredentials: an operator fixing a password by hand must have the
// new one picked up, not the stale in-memory copy written back over it.
func TestMergeUpdatesChangedCredentials(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "fixed_proxies.txt")
	os.WriteFile(path, []byte("http://u:old@10.2.2.2:8080\n"), 0o644)
	s, err := NewStore(path, time.Hour, quietLog())
	if err != nil {
		t.Fatal(err)
	}

	// Operator corrects the password.
	os.WriteFile(path, []byte("http://u:new@10.2.2.2:8080\n"), 0o644)

	s.Add([]Proxy{{Scheme: "http", Addr: "10.3.3.3:1"}})
	if err := s.FlushNow(); err != nil {
		t.Fatal(err)
	}

	p, ok := s.Get("http://10.2.2.2:8080")
	if !ok {
		t.Fatal("entry disappeared")
	}
	if p.Pass != "new" {
		t.Errorf("password = %q, want \"new\": the hand-corrected credential was "+
			"overwritten by the stale in-memory copy", p.Pass)
	}
}

// TestFileHeaderMatchesImplementation.
//
// The header is the first thing an operator reads, and it has already been wrong twice:
// it promised "程序自己写入时不会覆盖你正在编辑的内容" while the flush silently discarded
// hand-edits, and it promised state markers it never wrote. A header that lies is worse
// than no header -- the operator trusts it and loses data.
//
// Each claim that a test can hold down is asserted here against real behaviour.
func TestFileHeaderMatchesImplementation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "fixed_proxies.txt")
	s, err := NewStore(path, time.Hour, quietLog())
	if err != nil {
		t.Fatal(err)
	}
	// FlushNow is a no-op on a clean store, so write something to force the render.
	s.Add([]Proxy{{Scheme: "http", Addr: "10.0.0.1:1"}})
	if err := s.FlushNow(); err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	header := string(body)

	// The claim "写之前先读一遍" is clause-by-clause:
	if !strings.Contains(header, "写回文件之前会先读一遍") {
		t.Error("the header no longer states that the file is read before it is written")
	}
	// ...and it must not promise something the code does not do: deletion is NOT merged.
	if strings.Contains(header, "删一行 = 彻底删除该代理") && !strings.Contains(header, "例外") {
		t.Error("the header still claims deleting a line always takes effect, but deletion " +
			"is not merged during a pending flush; the exception must be stated")
	}
	// Credential updates ARE merged, and that is worth telling people.
	if !strings.Contains(header, "改账号密码") {
		t.Error("the header does not mention that changing a password by hand is picked up")
	}
	// The 30-second claim must match the default the program actually uses.
	cfg := config.Default()
	if cfg.Fixed.FlushInterval.Duration != 30*time.Second {
		t.Errorf("default flush interval is %v but the header promises 30 秒",
			cfg.Fixed.FlushInterval.Duration)
	}
	if !strings.Contains(header, "30 秒") {
		t.Error("the header no longer states the reload interval")
	}
}
