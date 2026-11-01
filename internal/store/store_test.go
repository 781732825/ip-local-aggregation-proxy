package store

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// openTemp opens a store in a fresh temp directory.
func openTemp(t *testing.T) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "ipproxy.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

// TestSchemaIsIdempotent: running Open twice against the same file must not
// re-run the migration or fail. A migration that is not resumable turns a crash
// during upgrade into a permanently unopenable database.
func TestSchemaIsIdempotent(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "ipproxy.db")

	for i := 0; i < 3; i++ {
		s, err := Open(path)
		if err != nil {
			t.Fatalf("Open #%d: %v", i+1, err)
		}
		var v int
		if err := s.db.QueryRow(`PRAGMA user_version`).Scan(&v); err != nil {
			s.Close()
			t.Fatalf("user_version: %v", err)
		}
		if v != CurrentSchema {
			s.Close()
			t.Fatalf("user_version = %d, want %d", v, CurrentSchema)
		}
		s.Close()
	}
}

// TestNewerSchemaIsRefused: a database written by a newer build must be reported,
// not silently downgraded. Opening it anyway would let an old binary write
// columns the newer schema no longer has.
func TestNewerSchemaIsRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ipproxy.db")
	s, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if _, err := s.db.Exec(`PRAGMA user_version = 999`); err != nil {
		s.Close()
		t.Fatalf("bump: %v", err)
	}
	s.Close()

	if _, err := Open(path); err == nil {
		t.Fatal("opened a database from a newer schema; a downgrade must be refused")
	}
}

// TestSetupDoneIsOneWayAndAbsentByDefault is the guard for a specific real
// failure: if IsSetup reported true on an empty database, the process would skip
// the wizard and start with no saved listeners -- looking to the operator like a
// hang rather than a misconfiguration.
func TestSetupDoneIsOneWayAndAbsentByDefault(t *testing.T) {
	s := openTemp(t)

	done, err := s.IsSetup()
	if err != nil {
		t.Fatalf("IsSetup: %v", err)
	}
	if done {
		t.Fatal("a fresh database reported already set up")
	}
	if err := s.MarkSetupDone(); err != nil {
		t.Fatalf("MarkSetupDone: %v", err)
	}
	done, err = s.IsSetup()
	if err != nil {
		t.Fatalf("IsSetup: %v", err)
	}
	if !done {
		t.Fatal("setup_done did not stick")
	}
}

// TestSettingsRoundTrip covers the encode/decode path plus the distinction that
// matters: "never saved" and "saved but undecodable" must not be confused, since
// one is normal first-run and the other is data loss.
func TestSettingsRoundTrip(t *testing.T) {
	s := openTemp(t)

	type payload struct {
		A string `json:"a"`
		B int    `json:"b"`
	}

	var dst payload
	found, err := s.LoadSettings(&dst)
	if err != nil {
		t.Fatalf("LoadSettings on empty: %v", err)
	}
	if found {
		t.Fatal("empty database reported a saved config")
	}

	want := payload{A: "hello", B: 7}
	if err := s.SaveSettings(want); err != nil {
		t.Fatalf("SaveSettings: %v", err)
	}
	var got payload
	found, err = s.LoadSettings(&got)
	if err != nil {
		t.Fatalf("LoadSettings: %v", err)
	}
	if !found || got != want {
		t.Fatalf("loaded %+v found=%v, want %+v", got, found, want)
	}
}

// TestCorruptSettingsReportedNotReset: a payload that cannot be decoded must
// produce an error. Falling back to defaults would quietly erase every setting
// the operator ever made, which is the worst possible response to corruption.
func TestCorruptSettingsReportedNotReset(t *testing.T) {
	s := openTemp(t)
	if _, err := s.db.Exec(
		`INSERT INTO settings(section, payload, updated_at) VALUES(?, ?, ?)`,
		settingsSection, "{not json", time.Now().Unix()); err != nil {
		t.Fatalf("seed: %v", err)
	}

	var dst map[string]any
	found, err := s.LoadSettings(&dst)
	if err == nil {
		t.Fatalf("decoded a corrupt payload (found=%v); corruption must be reported", found)
	}
}

// TestWritableDir covers both directions, because the only visible symptom of a
// wrong answer here is a failure much later and much less legible.
func TestWritableDir(t *testing.T) {
	if err := WritableDir(t.TempDir()); err != nil {
		t.Fatalf("a temp dir was reported unwritable: %v", err)
	}
	// A path that cannot exist as a directory: its parent is a regular file.
	f := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := WritableDir(filepath.Join(f, "sub")); err == nil {
		t.Fatal("a directory under a regular file was reported writable")
	}
}

// TestRuleNormalize: process names are lower-cased and trimmed at the boundary.
// Storing them verbatim is how "Chrome.exe" silently matched nothing.
func TestRuleNormalize(t *testing.T) {
	r := Rule{Kind: RuleByName, Action: ActionInclude, Pattern: "  Chrome.EXE  "}
	if err := r.Normalize(); err != nil {
		t.Fatalf("Normalize: %v", err)
	}
	if r.Pattern != "chrome.exe" {
		t.Fatalf("Pattern = %q, want chrome.exe", r.Pattern)
	}

	bad := []Rule{
		{Kind: RuleByName, Action: ActionInclude, Pattern: "   "},
		{Kind: "nope", Action: ActionInclude, Pattern: "x"},
		{Kind: RuleByName, Action: "maybe", Pattern: "x"},
		{Kind: RuleByPID, Action: ActionInclude, Pattern: "abc"},
		{Kind: RuleByPID, Action: ActionInclude, Pattern: "0"},
	}
	for _, b := range bad {
		if err := b.Normalize(); err == nil {
			t.Errorf("%+v was accepted; it can never match anything", b)
		}
	}
}

// TestAddRuleIsIdempotent: adding a rule that already exists must update rather
// than duplicate. The panel adds rules from a list of running processes, where
// re-adding is the common case.
func TestAddRuleIsIdempotent(t *testing.T) {
	s := openTemp(t)

	first, err := s.AddRule(Rule{Kind: RuleByName, Action: ActionInclude, Pattern: "curl.exe"})
	if err != nil {
		t.Fatalf("AddRule: %v", err)
	}
	second, err := s.AddRule(Rule{Kind: RuleByName, Action: ActionInclude, Pattern: "CURL.EXE"})
	if err != nil {
		t.Fatalf("AddRule duplicate: %v", err)
	}
	if first.ID != second.ID {
		t.Fatalf("duplicate rule created a new row: %d vs %d", first.ID, second.ID)
	}
	rules, err := s.ListRules()
	if err != nil {
		t.Fatalf("ListRules: %v", err)
	}
	if len(rules) != 1 {
		t.Fatalf("got %d rules, want 1: %+v", len(rules), rules)
	}

	// The same pattern with the other action is a different rule, not a duplicate:
	// exclude wins over include, so holding both is meaningful.
	if _, err := s.AddRule(Rule{Kind: RuleByName, Action: ActionExclude, Pattern: "curl.exe"}); err != nil {
		t.Fatalf("AddRule exclude: %v", err)
	}
	rules, _ = s.ListRules()
	if len(rules) != 2 {
		t.Fatalf("got %d rules after adding the opposite action, want 2", len(rules))
	}
}

// TestReplaceNameRules drops the old set in one transaction.
func TestReplaceNameRules(t *testing.T) {
	s := openTemp(t)
	if _, err := s.AddRule(Rule{Kind: RuleByName, Action: ActionInclude, Pattern: "old.exe"}); err != nil {
		t.Fatal(err)
	}
	err := s.ReplaceNameRules([]Rule{
		{Kind: RuleByName, Action: ActionInclude, Pattern: "a.exe"},
		{Kind: RuleByName, Action: ActionInclude, Pattern: "A.EXE"}, // duplicate after lowering
		{Kind: RuleByName, Action: ActionExclude, Pattern: "b.exe"},
	})
	if err != nil {
		t.Fatalf("ReplaceNameRules: %v", err)
	}
	rules, err := s.ListRules()
	if err != nil {
		t.Fatal(err)
	}
	if len(rules) != 2 {
		t.Fatalf("got %d rules, want 2 (old dropped, duplicate collapsed): %+v", len(rules), rules)
	}
	for _, r := range rules {
		if r.Pattern == "old.exe" {
			t.Fatal("ReplaceNameRules did not remove the previous set")
		}
	}
}

// TestCompileSplitsActionsAndSkipsBadPIDs: one unparseable PID row must be
// skipped, not abort the whole set. Refusing to compile would leave the machine
// with no rules at all because of a single bad row.
func TestCompileSplitsActionsAndSkipsBadPIDs(t *testing.T) {
	rs := Compile([]Rule{
		{Kind: RuleByName, Action: ActionInclude, Pattern: "a.exe"},
		{Kind: RuleByName, Action: ActionExclude, Pattern: "b.exe"},
		{Kind: RuleByPID, Action: ActionInclude, Pattern: "1234"},
		{Kind: RuleByPID, Action: ActionExclude, Pattern: "5678"},
		{Kind: RuleByPID, Action: ActionInclude, Pattern: "not-a-pid"},
	})
	if len(rs.IncludeNames) != 1 || rs.IncludeNames[0] != "a.exe" {
		t.Errorf("IncludeNames = %v", rs.IncludeNames)
	}
	if len(rs.ExcludeNames) != 1 || rs.ExcludeNames[0] != "b.exe" {
		t.Errorf("ExcludeNames = %v", rs.ExcludeNames)
	}
	if len(rs.IncludePIDs) != 1 || rs.IncludePIDs[0] != 1234 {
		t.Errorf("IncludePIDs = %v", rs.IncludePIDs)
	}
	if len(rs.ExcludePIDs) != 1 || rs.ExcludePIDs[0] != 5678 {
		t.Errorf("ExcludePIDs = %v", rs.ExcludePIDs)
	}
}

// TestFixedMetaRoundTripAndAggregate covers the metadata table and the overview
// counters.
func TestFixedMetaRoundTripAndAggregate(t *testing.T) {
	s := openTemp(t)

	if err := s.SaveFixedMetaBatch([]FixedMeta{
		{Key: "http://1.2.3.4:8080", Scheme: "http", State: FixedOK, LatencyMs: 42},
		{Key: "http://5.6.7.8:8080", Scheme: "http", State: FixedDisabled, FailsInRow: 3},
		{Key: "socks5://9.9.9.9:1080", Scheme: "socks5", State: FixedRemoved, RemovedAt: time.Now().Unix()},
	}); err != nil {
		t.Fatalf("SaveFixedMetaBatch: %v", err)
	}

	meta, err := s.ListFixedMeta()
	if err != nil {
		t.Fatalf("ListFixedMeta: %v", err)
	}
	if len(meta) != 3 {
		t.Fatalf("got %d rows, want 3", len(meta))
	}
	// Lookup is by normalised key so a file entry in any case joins correctly.
	if m, ok := meta["http://1.2.3.4:8080"]; !ok || m.LatencyMs != 42 {
		t.Fatalf("row missing or wrong: %+v", m)
	}

	stats, err := s.CountFixedMeta()
	if err != nil {
		t.Fatalf("CountFixedMeta: %v", err)
	}
	if stats.Total != 3 || stats.OK != 1 || stats.Disabled != 1 || stats.Removed != 1 {
		t.Fatalf("stats = %+v", stats)
	}
}

// TestExpiredRecycleBinUsesRetentionNotAStoredDeadline: shortening retention must
// apply to entries already in the bin, so the query is driven by a duration.
func TestExpiredRecycleBinUsesRetentionNotAStoredDeadline(t *testing.T) {
	s := openTemp(t)

	old := time.Now().Add(-8 * 24 * time.Hour).Unix()
	fresh := time.Now().Add(-1 * time.Hour).Unix()
	if err := s.SaveFixedMetaBatch([]FixedMeta{
		{Key: "http://old:1", Scheme: "http", State: FixedRemoved, RemovedAt: old},
		{Key: "http://fresh:1", Scheme: "http", State: FixedRemoved, RemovedAt: fresh},
		{Key: "http://ok:1", Scheme: "http", State: FixedOK},
	}); err != nil {
		t.Fatal(err)
	}

	gone, err := s.ExpiredRecycleBin(7 * 24 * time.Hour)
	if err != nil {
		t.Fatalf("ExpiredRecycleBin: %v", err)
	}
	if len(gone) != 1 || gone[0] != "http://old:1" {
		t.Fatalf("expired = %v, want [http://old:1]", gone)
	}

	// Zero retention means "never auto-purge", not "purge everything".
	gone, err = s.ExpiredRecycleBin(0)
	if err != nil {
		t.Fatal(err)
	}
	if len(gone) != 0 {
		t.Fatalf("retention=0 purged %v; it must mean never", gone)
	}
}

// TestPruneOrphansCleansRowsForDeletedFileEntries: an operator deleting a line by
// hand must not leave a metadata row the panel reports forever.
func TestPruneOrphansCleansRowsForDeletedFileEntries(t *testing.T) {
	s := openTemp(t)
	if err := s.SaveFixedMetaBatch([]FixedMeta{
		{Key: "http://keep:1", Scheme: "http"},
		{Key: "http://gone:1", Scheme: "http"},
	}); err != nil {
		t.Fatal(err)
	}
	n, err := s.PruneOrphans(map[string]struct{}{"http://keep:1": {}})
	if err != nil {
		t.Fatalf("PruneOrphans: %v", err)
	}
	if n != 1 {
		t.Fatalf("pruned %d rows, want 1", n)
	}
	meta, _ := s.ListFixedMeta()
	if _, ok := meta["http://gone:1"]; ok {
		t.Fatal("orphan row survived")
	}
}

// TestMigrationIsResumable.
//
// migrate() sets PRAGMA user_version inside the same transaction as the CREATEs, so a
// kill between COMMIT and the version write cannot happen -- but a kill DURING the
// migration leaves the tables created and user_version at 0. Every statement is
// IF NOT EXISTS precisely so that state is resumable. Without a test, removing one of
// those clauses would turn a partial upgrade into a permanently unopenable database.
func TestMigrationIsResumable(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "t.db")

	st, err := Open(path)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	st.Close()

	// Reproduce "tables exist, version never written".
	raw, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := raw.db.Exec(`PRAGMA user_version = 0`); err != nil {
		t.Fatal(err)
	}
	raw.Close()

	st2, err := Open(path)
	if err != nil {
		t.Fatalf("re-open after a partial migration: %v (the migration is not re-entrant)", err)
	}
	defer st2.Close()
	if err := st2.SaveSettings(map[string]any{"probe": 1}); err != nil {
		t.Errorf("partially-migrated database is unusable: %v", err)
	}
}

// TestOpenExplainsUnwritableDirectory.
//
// "Permission denied" on a data path is the least actionable error this program can
// produce: the fix depends on which of a dozen things Windows blocked. The message must
// say what to do.
func TestOpenExplainsUnwritableDirectory(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("ACL behaviour is Windows-specific")
	}
	// A file where a directory is expected: MkdirAll fails deterministically and
	// without needing ACL manipulation.
	dir := t.TempDir()
	blocker := filepath.Join(dir, "blocked")
	if err := os.WriteFile(blocker, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := Open(filepath.Join(blocker, "sub", "ipproxy.db"))
	if err == nil {
		t.Fatal("opening a database under a regular file succeeded")
	}
	if !strings.Contains(err.Error(), "可写目录") {
		t.Errorf("error %q does not tell the operator to use a writable directory", err)
	}
}
