package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
)

// settingsSection is the single row that holds the whole configuration.
//
// The design called for one row per config section (server, pool, dial, ...).
// It is one row instead because a save has always been whole-config: the panel
// merges a patch into the live config, validates the result, then persists
// everything. Splitting the write into ten rows would have bought nothing --
// concurrent editors would still lose each other's changes, since the merge
// happens in memory from a single snapshot -- while making "the config" a
// multi-row read on every request and a multi-row transaction on every write.
//
// If a future feature needs to write one section from two places at once, the
// table is already generic enough to split then, with data to justify it.
const settingsSection = "config"

// LoadSettings decodes the stored configuration into dst.
//
// found=false means nothing has been saved yet; the caller then uses its
// defaults and runs the wizard. An error means the row exists but cannot be
// decoded -- a schema mismatch or hand-edited database -- and must be reported
// rather than silently replaced with defaults, because doing that would discard
// every setting the operator ever made.
func (s *Store) LoadSettings(dst any) (bool, error) {
	var payload string
	err := s.db.QueryRow(`SELECT payload FROM settings WHERE section = ?`, settingsSection).Scan(&payload)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if err := json.Unmarshal([]byte(payload), dst); err != nil {
		return true, fmt.Errorf("配置文件解析失败（数据库已损坏或版本不匹配）: %w", err)
	}
	return true, nil
}

// SaveSettings encodes src and writes it in one statement.
func (s *Store) SaveSettings(src any) error {
	payload, err := json.Marshal(src)
	if err != nil {
		return fmt.Errorf("序列化设置失败: %w", err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err = s.db.Exec(
		`INSERT INTO settings(section, payload, updated_at) VALUES(?, ?, ?)
		 ON CONFLICT(section) DO UPDATE SET payload = excluded.payload, updated_at = excluded.updated_at`,
		settingsSection, string(payload), nowUnix())
	if err != nil {
		return fmt.Errorf("写入设置失败: %w", err)
	}
	return nil
}
