package store

import (
	"fmt"
	"time"
)

// FixedState is the lifecycle of one fixed-pool proxy.
type FixedState string

const (
	// FixedOK is usable and participates in selection.
	FixedOK FixedState = "ok"
	// FixedDisabled is parked BY THE OPERATOR: still in the list and in the file,
	// shown greyed out, skipped when picking an upstream, and -- the defining
	// property -- never re-enabled by anything automatic.
	//
	// It is not the automatic retirement state; that is FixedCooldown. The two were
	// one value, and the scheduler skips every non-ok row so that a passing probe
	// cannot resurrect something the operator deliberately switched off. Correct for
	// the operator's intent, fatal for the checker's: a proxy the checker retired
	// could never come back on its own, so a fixed pool sourced from public proxy
	// lists only ever shrank.
	FixedDisabled FixedState = "disabled"
	// FixedCooldown is retired BY THE CHECKER, with a retry deadline in RemovedAt.
	//
	// Excluded from selection exactly like FixedDisabled, but re-entered into the
	// scheduled pass once the deadline passes -- an automatic decision must be
	// reversible automatically. RemovedAt is reused rather than adding a column
	// because it already means "the unix time this row left the active set" and is
	// already indexed alongside state.
	FixedCooldown FixedState = "cooldown"
	// FixedRemoved is in the recycle bin: retained until retention expires, then
	// physically deleted along with its metadata.
	FixedRemoved FixedState = "removed"
)

// FixedMeta is the per-proxy bookkeeping that is not part of the address.
//
// The address, scheme, username and password deliberately do NOT live here --
// they are in fixed_proxies.txt. This type is joined to that file by Key. If a
// password column ever appears below, the design has been violated: the whole
// point of the split is that the operator can read, diff and hand-edit the file
// without SQL, and that a database backup is not a credentials dump.
type FixedMeta struct {
	Key        string     `json:"key"`
	Scheme     string     `json:"scheme"`
	FailsInRow int        `json:"fails_consecutive"`
	FailsTotal int        `json:"fails_total"`
	OKTotal    int        `json:"ok_total"`
	LatencyMs  int64      `json:"latency_ms"`
	State      FixedState `json:"state"`
	RemovedAt  int64      `json:"removed_at"`
	CheckedAt  int64      `json:"checked_at"`
	LastError  string     `json:"last_error"`
}

// stateOrDefault fills in the initial state for a row that has never been
// checked. SQLite's CHECK constraint would otherwise reject the empty string,
// and the natural meaning of "no state yet" is "usable until proven otherwise".
func stateOrDefault(s FixedState) FixedState {
	if s == "" {
		return FixedOK
	}
	return s
}

// InActiveSet reports whether a row participates in upstream selection, i.e. state
// is ok. Everything else is excluded for one of three different reasons, and the
// difference matters to checkTargets (was it the operator or the checker?).
func (m FixedMeta) InActiveSet() bool { return m.State == FixedOK }

// ParkedByOperator reports a row the operator switched off. No automatic path may
// re-enable it: that is the whole difference from FixedCooldown.
func (m FixedMeta) ParkedByOperator() bool { return m.State == FixedDisabled }

// RetiredByChecker reports a row the checker took out of rotation. It re-enters the
// scheduled pass once the deadline passes, or immediately via an explicit re-check.
func (m FixedMeta) RetiredByChecker() bool { return m.State == FixedCooldown }

// CooldownUntil is the unix time at which a checker-retired row may be re-tested.
// Zero means "no deadline recorded" -- an old row, or one disabled by hand.
func (m FixedMeta) CooldownUntil() int64 {
	if !m.RetiredByChecker() {
		return 0
	}
	return m.RemovedAt
}

// ListFixedMeta returns all metadata rows keyed by proxy key.
func (s *Store) ListFixedMeta() (map[string]FixedMeta, error) {
	rows, err := s.db.Query(
		`SELECT key, scheme, fails_consecutive, fails_total, ok_total, latency_ms,
		        state, removed_at, checked_at, last_error
		 FROM fixed_proxy_meta`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := map[string]FixedMeta{}
	for rows.Next() {
		var m FixedMeta
		if err := rows.Scan(&m.Key, &m.Scheme, &m.FailsInRow, &m.FailsTotal, &m.OKTotal,
			&m.LatencyMs, &m.State, &m.RemovedAt, &m.CheckedAt, &m.LastError); err != nil {
			return nil, err
		}
		out[normalizeKey(m.Key)] = m
	}
	return out, rows.Err()
}

// UpsertFixedMeta inserts or replaces one row.
func (s *Store) UpsertFixedMeta(m FixedMeta) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(
		`INSERT INTO fixed_proxy_meta
		   (key, scheme, fails_consecutive, fails_total, ok_total, latency_ms,
		    state, removed_at, checked_at, last_error)
		 VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(key) DO UPDATE SET
		   scheme            = excluded.scheme,
		   fails_consecutive = excluded.fails_consecutive,
		   fails_total       = excluded.fails_total,
		   ok_total          = excluded.ok_total,
		   latency_ms        = excluded.latency_ms,
		   state             = excluded.state,
		   removed_at        = excluded.removed_at,
		   checked_at        = excluded.checked_at,
		   last_error        = excluded.last_error`,
		normalizeKey(m.Key), m.Scheme, m.FailsInRow, m.FailsTotal, m.OKTotal, m.LatencyMs,
		string(stateOrDefault(m.State)), m.RemovedAt, m.CheckedAt, m.LastError)
	return err
}

// SaveFixedMetaBatch writes many rows in one transaction.
//
// A check pass over a few hundred proxies produces a few hundred updates; one
// transaction keeps that from being a few hundred WAL commits.
func (s *Store) SaveFixedMetaBatch(metas []FixedMeta) error {
	if len(metas) == 0 {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	stmt, err := tx.Prepare(
		`INSERT INTO fixed_proxy_meta
		   (key, scheme, fails_consecutive, fails_total, ok_total, latency_ms,
		    state, removed_at, checked_at, last_error)
		 VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(key) DO UPDATE SET
		   scheme            = excluded.scheme,
		   fails_consecutive = excluded.fails_consecutive,
		   fails_total       = excluded.fails_total,
		   ok_total          = excluded.ok_total,
		   latency_ms        = excluded.latency_ms,
		   state             = excluded.state,
		   removed_at        = excluded.removed_at,
		   checked_at        = excluded.checked_at,
		   last_error        = excluded.last_error`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, m := range metas {
		if _, err := stmt.Exec(
			normalizeKey(m.Key), m.Scheme, m.FailsInRow, m.FailsTotal, m.OKTotal, m.LatencyMs,
			string(stateOrDefault(m.State)), m.RemovedAt, m.CheckedAt, m.LastError); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// DeleteFixedMeta removes one row (used by hard removal and by a purge of the
// recycle bin).
func (s *Store) DeleteFixedMeta(key string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`DELETE FROM fixed_proxy_meta WHERE key = ?`, normalizeKey(key))
	return err
}

// DeleteFixedMetaBatch removes several rows in one transaction.
func (s *Store) DeleteFixedMetaBatch(keys []string) error {
	if len(keys) == 0 {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	stmt, err := tx.Prepare(`DELETE FROM fixed_proxy_meta WHERE key = ?`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, k := range keys {
		if _, err := stmt.Exec(normalizeKey(k)); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ExpiredRecycleBin returns keys whose recycle-bin retention has elapsed.
//
// Retention is expressed in duration rather than as a stored deadline so the
// operator can shorten it and have the change apply to already-removed entries;
// storing "delete_at" would have frozen the policy of the day each proxy died.
func (s *Store) ExpiredRecycleBin(retention time.Duration) ([]string, error) {
	if retention <= 0 {
		return nil, nil
	}
	cutoff := time.Now().Add(-retention).Unix()
	rows, err := s.db.Query(
		`SELECT key FROM fixed_proxy_meta WHERE state = 'removed' AND removed_at > 0 AND removed_at <= ?`,
		cutoff)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var k string
		if err := rows.Scan(&k); err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

// PruneOrphans deletes metadata rows whose key is no longer in the given set.
//
// Called after the file is reloaded: a proxy an operator deleted by hand from
// fixed_proxies.txt must not leave a metadata row behind that the panel then
// reports as "removed" forever. Returns how many rows went.
func (s *Store) PruneOrphans(liveKeys map[string]struct{}) (int, error) {
	rows, err := s.db.Query(`SELECT key FROM fixed_proxy_meta`)
	if err != nil {
		return 0, err
	}
	var gone []string
	for rows.Next() {
		var k string
		if err := rows.Scan(&k); err != nil {
			rows.Close()
			return 0, err
		}
		if _, ok := liveKeys[normalizeKey(k)]; !ok {
			gone = append(gone, k)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	if len(gone) == 0 {
		return 0, nil
	}
	if err := s.DeleteFixedMetaBatch(gone); err != nil {
		return 0, err
	}
	return len(gone), nil
}

// FixedStats is a cheap aggregate for the overview card.
type FixedStats struct {
	Total int `json:"total"`
	OK    int `json:"ok"`
	// Disabled counts rows the OPERATOR parked; Cooldown counts rows the CHECKER
	// retired. Reported separately because they need different actions: one waits for
	// a human, the other resolves itself -- and a single "disabled" number told the
	// operator to go fix things that were already scheduled to fix themselves.
	Disabled int `json:"disabled"`
	Cooldown int `json:"cooldown"`
	Removed  int `json:"removed"`
}

// CountFixedMeta aggregates the metadata table without loading every row into Go.
func (s *Store) CountFixedMeta() (FixedStats, error) {
	var st FixedStats
	rows, err := s.db.Query(`SELECT state, COUNT(*) FROM fixed_proxy_meta GROUP BY state`)
	if err != nil {
		return st, err
	}
	defer rows.Close()
	for rows.Next() {
		var state string
		var n int
		if err := rows.Scan(&state, &n); err != nil {
			return st, err
		}
		st.Total += n
		switch FixedState(state) {
		case FixedOK:
			st.OK += n
		case FixedDisabled:
			st.Disabled += n
		case FixedCooldown:
			st.Cooldown += n
		case FixedRemoved:
			st.Removed += n
		}
	}
	return st, rows.Err()
}

// ensure the time import is used even if future edits drop the direct references.
var _ = fmt.Sprintf
