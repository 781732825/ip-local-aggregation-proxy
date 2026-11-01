package store

import (
	"path/filepath"
	"testing"
)

// TestMigrationV1ToV2PreservesFixedMeta covers the data-loss path of the v2 upgrade.
//
// The v2 migration does not ADD a state value -- SQLite cannot alter a CHECK constraint in
// place -- it CREATES a second table, copies into it, DROPs the original, and renames. Every
// step is individually correct and the order is the only thing keeping the data alive. A
// mistake there does not fail to open the database; it opens fine with an empty fixed pool,
// and the symptom is "all my proxies disappeared and the panel says the file has 200 lines".
//
// The existing resumability test only proves the migration can run twice. This proves it
// carries the rows, which is the part a refactor breaks silently.
func TestMigrationV1ToV2PreservesFixedMeta(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "v1.db")

	// Build a database in the v1 shape by hand: no 'cooldown' in the CHECK constraint and
	// user_version = 1. Written out rather than derived from the current schema, so this
	// test keeps describing v1 even after the current schema moves on.
	st, err := Open(path)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	st.Close()

	raw, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`DROP TABLE IF EXISTS fixed_proxy_meta`,
		`CREATE TABLE fixed_proxy_meta (
			key               TEXT PRIMARY KEY,
			scheme            TEXT NOT NULL,
			fails_consecutive INTEGER NOT NULL DEFAULT 0,
			fails_total       INTEGER NOT NULL DEFAULT 0,
			ok_total          INTEGER NOT NULL DEFAULT 0,
			latency_ms        INTEGER NOT NULL DEFAULT 0,
			state             TEXT NOT NULL DEFAULT 'ok'
				CHECK (state IN ('ok','disabled','removed')),
			removed_at        INTEGER NOT NULL DEFAULT 0,
			checked_at        INTEGER NOT NULL DEFAULT 0,
			last_error        TEXT NOT NULL DEFAULT ''
		)`,
		// One of each v1 state, with distinct values in every column so a positional copy
		// that swaps two of them is caught.
		`INSERT INTO fixed_proxy_meta VALUES
			('http://a:1','http',2,7,31,123,'ok',0,1700000000,'timeout'),
			('http://b:2','socks5',0,0,5,88,'disabled',1699999999,1700000001,''),
			('http://c:3','http',4,9,0,0,'removed',1700000123,1700000456,'refused')`,
		`PRAGMA user_version = 1`,
	} {
		if _, err := raw.db.Exec(q); err != nil {
			t.Fatalf("build v1 schema: %v", err)
		}
	}
	raw.Close()

	// Re-opening runs the migration.
	up, err := Open(path)
	if err != nil {
		t.Fatalf("open v1 database with the current build: %v", err)
	}
	defer up.Close()

	var version int
	if err := up.db.QueryRow(`PRAGMA user_version`).Scan(&version); err != nil {
		t.Fatal(err)
	}
	if version != CurrentSchema {
		t.Fatalf("user_version = %d, want %d", version, CurrentSchema)
	}

	meta, err := up.ListFixedMeta()
	if err != nil {
		t.Fatalf("ListFixedMeta: %v", err)
	}
	if len(meta) != 3 {
		t.Fatalf("v1 rows survived: %d of 3. The migration CREATE+COPY+DROP+RENAME order "+
			"lost them, and the failure mode is a silently empty fixed pool", len(meta))
	}

	a := meta["http://a:1"]
	if a.Scheme != "http" || a.FailsInRow != 2 || a.FailsTotal != 7 || a.OKTotal != 31 ||
		a.LatencyMs != 123 || a.State != FixedOK || a.CheckedAt != 1700000000 ||
		a.LastError != "timeout" {
		t.Errorf("row a came through the copy mangled: %+v", a)
	}
	b := meta["http://b:2"]
	if b.State != FixedDisabled || b.RemovedAt != 1699999999 {
		t.Errorf("row b: state=%q removed_at=%d, want a parked entry that is still parked "+
			"(the whole point of v2 is that disabled and cooldown are different)", b.State, b.RemovedAt)
	}
	c := meta["http://c:3"]
	if c.State != FixedRemoved || c.RemovedAt != 1700000123 {
		t.Errorf("row c: state=%q removed_at=%d", c.State, c.RemovedAt)
	}
}

// TestMigrationV2AcceptsCooldown proves the constraint was actually widened.
//
// A rebuild that copies correctly but forgets the new CHECK value would pass the
// preservation test above and then reject every automatic retirement at runtime -- which in
// the fixed-pool path means the checker cannot retire anything, so the pool never shrinks
// and never heals. Both halves have to be asserted.
func TestMigrationV2AcceptsCooldown(t *testing.T) {
	dir := t.TempDir()
	up, err := Open(filepath.Join(dir, "v2.db"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer up.Close()

	err = up.UpsertFixedMeta(FixedMeta{
		Key: "http://x:1", Scheme: "http", State: FixedCooldown, RemovedAt: 1700000999,
	})
	if err != nil {
		t.Fatalf("writing the cooldown state was rejected: %v. The CHECK constraint still "+
			"has the v1 value set, so the checker cannot retire a fixed proxy and the pool "+
			"only ever shrinks by hand", err)
	}
	meta, err := up.ListFixedMeta()
	if err != nil {
		t.Fatal(err)
	}
	if got := meta["http://x:1"]; got.State != FixedCooldown {
		t.Errorf("state = %q, want cooldown", got.State)
	}
	if got := meta["http://x:1"]; got.RemovedAt != 1700000999 {
		t.Errorf("removed_at = %d; it doubles as the retry deadline, so it must persist",
			got.RemovedAt)
	}
}
