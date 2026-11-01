// Package store persists the parts of the program that must survive a restart.
//
// What is deliberately NOT here:
//
//   - Dynamic proxy IPs. They live for about a minute; a restart invalidates the
//     whole batch, so writing them to disk would only produce stale rows.
//   - Fixed-pool addresses and credentials. Those belong to fixed_proxies.txt:
//     a plain text file the operator can edit, diff and back up without SQL. The
//     database keeps only per-proxy metadata (failure counters, state) joined to
//     the file by key.
//   - Hijack rules for a PID. A PID is recycled by the OS, so persisting one is
//     a promise to hijack some unrelated future process.
//   - The minute-by-minute time series. internal/stat already owns that and its
//     JSON file is append-shaped; moving it here would gain nothing.
//
// The database holds settings and the indices needed to reason about them. That
// keeps it small enough that "back up the folder" is a complete backup story.
package store

import (
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"
)

// CurrentSchema is the PRAGMA user_version this build expects.
//
// It is explicit rather than "run CREATE TABLE IF NOT EXISTS and hope": a future
// change that needs a column renamed has to be able to tell an empty database
// from an old one, and user_version is the only place that distinction survives.
const CurrentSchema = 2

// ErrNotSetup means the first-run wizard has not completed yet. The process must
// serve only the bootstrap page when this is returned.
var ErrNotSetup = errors.New("尚未完成初始化设置")

// Store is the SQLite-backed settings database.
type Store struct {
	db   *sql.DB
	path string

	// One writer. The program's write rate is a handful of rows per minute, so a
	// connection pool would only add lock contention and SQLITE_BUSY retries.
	// Reads go through the same handle, which is fine at this rate.
	mu sync.Mutex
}

// Open connects to (creating if needed) the database at path and applies the
// schema migrations.
func Open(path string) (*Store, error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("无法创建数据目录 %s: %w（请把程序放到可写目录，例如 D:\\ipproxy）", dir, err)
	}

	// WAL keeps readers from blocking on the writer, busy_timeout makes a
	// concurrent access wait instead of failing, and foreign_keys is off by
	// default in SQLite which we do not want.
	dsn := "file:" + filepath.ToSlash(path) +
		"?_pragma=journal_mode(WAL)" +
		"&_pragma=busy_timeout(5000)" +
		"&_pragma=foreign_keys(1)" +
		"&_pragma=synchronous(NORMAL)"

	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("打开数据库失败: %w", err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	db.SetConnMaxLifetime(0)

	if err := db.Ping(); err != nil {
		db.Close()
		return nil, fmt.Errorf("数据库不可用 %s: %w", path, err)
	}

	s := &Store{db: db, path: path}
	if err := s.migrate(); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

// Close releases the database handle.
func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

// Path reports the database file location (for the panel and logs).
func (s *Store) Path() string { return s.path }

// migrate brings the schema up to CurrentSchema.
func (s *Store) migrate() error {
	var version int
	if err := s.db.QueryRow(`PRAGMA user_version`).Scan(&version); err != nil {
		return fmt.Errorf("读取 schema 版本失败: %w", err)
	}
	if version > CurrentSchema {
		return fmt.Errorf("数据库 schema 版本 %d 高于本程序支持的 %d，请升级程序而不是降级数据", version, CurrentSchema)
	}
	if version == CurrentSchema {
		return nil
	}

	tx, err := s.db.Begin()
	if err != nil {
		return fmt.Errorf("开启迁移事务失败: %w", err)
	}
	defer tx.Rollback()

	// Every statement is IF NOT EXISTS: a partially applied migration (process
	// killed mid-upgrade) must be resumable rather than permanently wedged.
	stmts := []string{
		// One row per top-level config section, stored as JSON. A section is the
		// unit an operator saves, so a section-level row means a save is one
		// transaction and a rollback cannot leave half a section applied.
		`CREATE TABLE IF NOT EXISTS settings (
			section    TEXT PRIMARY KEY,
			payload    TEXT NOT NULL,
			updated_at INTEGER NOT NULL
		)`,

		// Hijack rules. kind='name' persists; kind='pid' is written here only by
		// tests, because the running program keeps PID rules in memory (see the
		// package comment). The uniqueness constraint is what makes "add the same
		// rule twice" a no-op instead of a duplicate row the panel then shows
		// twice.
		`CREATE TABLE IF NOT EXISTS hijack_rule (
			id         INTEGER PRIMARY KEY AUTOINCREMENT,
			kind       TEXT NOT NULL CHECK (kind IN ('name','pid')),
			pattern    TEXT NOT NULL,
			action     TEXT NOT NULL CHECK (action IN ('include','exclude')),
			note       TEXT NOT NULL DEFAULT '',
			created_at INTEGER NOT NULL
		)`,
		`CREATE UNIQUE INDEX IF NOT EXISTS idx_hijack_rule_uniq
			ON hijack_rule(kind, pattern, action)`,

		// Fixed-pool metadata, keyed by scheme://host:port. The address and
		// credentials themselves live in fixed_proxies.txt; this table must never
		// grow a password column.
		`CREATE TABLE IF NOT EXISTS fixed_proxy_meta (
			key              TEXT PRIMARY KEY,
			scheme           TEXT NOT NULL,
			fails_consecutive INTEGER NOT NULL DEFAULT 0,
			fails_total      INTEGER NOT NULL DEFAULT 0,
			ok_total         INTEGER NOT NULL DEFAULT 0,
			latency_ms       INTEGER NOT NULL DEFAULT 0,
			state            TEXT NOT NULL DEFAULT 'ok'
				CHECK (state IN ('ok','disabled','removed')),
			removed_at       INTEGER NOT NULL DEFAULT 0,
			checked_at       INTEGER NOT NULL DEFAULT 0,
			last_error       TEXT NOT NULL DEFAULT ''
		)`,
		// The cleanup pass scans for expired recycle-bin rows, so state must be
		// indexed rather than table-scanned on every tick.
		`CREATE INDEX IF NOT EXISTS idx_fixed_meta_state ON fixed_proxy_meta(state, removed_at)`,

		// Scalar odds and ends: setup_done, admin_user, admin_password_hash,
		// session_key. A key/value table because each of these is written once
		// and read on every request.
		`CREATE TABLE IF NOT EXISTS schema_meta (
			k TEXT PRIMARY KEY,
			v TEXT NOT NULL
		)`,
	}

	for _, q := range stmts {
		if _, err := tx.Exec(q); err != nil {
			return fmt.Errorf("迁移 schema 失败: %w", err)
		}
	}
	// v2: a fixed proxy that the CHECKER retired must be distinguishable from one the
	// operator parked.
	//
	// They shared the "disabled" value, and checkTargets skips every non-ok row on
	// purpose (a passing probe of a deliberately parked proxy would silently turn it
	// back on). The cost of that sharing was one-way: an automatic retirement could
	// only be undone by hand, so a fixed pool filled with publicly-sourced proxies
	// shrank monotonically as they died. "cooldown" is the automatic state, and
	// removed_at is reused as its retry deadline.
	//
	// SQLite cannot alter a CHECK constraint in place, so the table is rebuilt. The
	// copy is conditional on the column set being what v1 produced, so a database
	// that already has the new shape (a resumed migration) is left alone.
	if version < 2 {
		for _, q := range []string{
			`CREATE TABLE IF NOT EXISTS fixed_proxy_meta_v2 (
				key              TEXT PRIMARY KEY,
				scheme           TEXT NOT NULL,
				fails_consecutive INTEGER NOT NULL DEFAULT 0,
				fails_total      INTEGER NOT NULL DEFAULT 0,
				ok_total         INTEGER NOT NULL DEFAULT 0,
				latency_ms       INTEGER NOT NULL DEFAULT 0,
				state            TEXT NOT NULL DEFAULT 'ok'
					CHECK (state IN ('ok','disabled','cooldown','removed')),
				removed_at       INTEGER NOT NULL DEFAULT 0,
				checked_at       INTEGER NOT NULL DEFAULT 0,
				last_error       TEXT NOT NULL DEFAULT ''
			)`,
			// OR IGNORE, and DROP IF EXISTS, because the whole block must be resumable.
			//
			// The window between the copy and the rename is where a kill loses data if
			// the statements are not ordered for re-entry: on the way back in, the
			// CREATE above has already re-created an EMPTY fixed_proxy_meta, so a plain
			// INSERT would copy nothing over the rows the v2 table already holds. With
			// OR IGNORE the second pass is a no-op and the renamed table keeps them.
			`INSERT OR IGNORE INTO fixed_proxy_meta_v2
			   (key, scheme, fails_consecutive, fails_total, ok_total, latency_ms,
			    state, removed_at, checked_at, last_error)
			 SELECT key, scheme, fails_consecutive, fails_total, ok_total, latency_ms,
			        state, removed_at, checked_at, last_error
			 FROM fixed_proxy_meta`,
			`DROP TABLE IF EXISTS fixed_proxy_meta`,
			`ALTER TABLE fixed_proxy_meta_v2 RENAME TO fixed_proxy_meta`,
			`CREATE INDEX IF NOT EXISTS idx_fixed_meta_state ON fixed_proxy_meta(state, removed_at)`,
		} {
			if _, err := tx.Exec(q); err != nil {
				return fmt.Errorf("迁移到 v2 失败: %w", err)
			}
		}
	}

	// PRAGMA cannot be parameterised, and version is our own constant.
	if _, err := tx.Exec(fmt.Sprintf(`PRAGMA user_version = %d`, CurrentSchema)); err != nil {
		return fmt.Errorf("写入 schema 版本失败: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("提交迁移失败: %w", err)
	}
	return nil
}

// nowUnix is the single source of timestamps written to the database, so tests
// can reason about ordering without wall-clock races.
func nowUnix() int64 { return time.Now().Unix() }

// ---- schema_meta ---- //

// Meta reads a scalar. found=false means the key has never been written.
func (s *Store) Meta(key string) (string, bool, error) {
	var v string
	err := s.db.QueryRow(`SELECT v FROM schema_meta WHERE k = ?`, key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return v, true, nil
}

// SetMeta writes a scalar, overwriting any existing value.
func (s *Store) SetMeta(key, value string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(
		`INSERT INTO schema_meta(k, v) VALUES(?, ?)
		 ON CONFLICT(k) DO UPDATE SET v = excluded.v`,
		key, value)
	return err
}

// IsSetup reports whether the first-run wizard has completed.
//
// A corrupt or unreadable database must not be treated as "already set up":
// doing so would skip the wizard and start the process with zero listeners,
// which looks like a hang. Any error is returned so the caller can decide.
func (s *Store) IsSetup() (bool, error) {
	v, found, err := s.Meta(metaSetupDone)
	if err != nil {
		return false, err
	}
	return found && v == "1", nil
}

// MarkSetupDone flips the one-way flag that retires the bootstrap server.
//
// It is a separate call from writing the settings so the flag is only set once
// the settings are committed; the reverse order would leave a process that
// believes it is configured while the settings table is empty.
func (s *Store) MarkSetupDone() error {
	return s.SetMeta(metaSetupDone, "1")
}

// meta keys, kept as constants so a typo cannot silently create a second flag.
const (
	metaSetupDone         = "setup_done"
	metaAdminUser         = "admin_user"
	metaAdminPasswordHash = "admin_password_hash"
	metaSessionKey        = "session_key"
)

// WritableDir probes that dir may hold the database, and reports a message the
// operator can act on when it may not.
//
// The default data directory is next to the executable, which is exactly the
// place Windows likes to lock down (Program Files, a network share, a read-only
// USB stick). Without this check the failure surfaces much later as an opaque
// SQLite error.
func WritableDir(dir string) error {
	probe := filepath.Join(dir, ".write-probe")
	f, err := os.OpenFile(probe, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("数据目录 %s 不可写: %w（请把程序放到可写目录，例如 D:\\ipproxy，或用 --data 指定）", dir, err)
	}
	_ = f.Close()
	_ = os.Remove(probe)
	return nil
}

// normalizeKey trims a proxy key for comparison. Kept here so every caller that
// joins the file to the metadata table agrees on what "the same key" means.
func normalizeKey(k string) string {
	return strings.ToLower(strings.TrimSpace(k))
}
