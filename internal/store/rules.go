package store

import (
	"errors"
	"fmt"
	"sort"
	"strings"
)

// RuleKind distinguishes a persisted process-name rule from an in-memory PID rule.
type RuleKind string

const (
	RuleByName RuleKind = "name"
	RuleByPID  RuleKind = "pid"
)

// RuleAction is whether a matching process is hijacked or spared.
type RuleAction string

const (
	ActionInclude RuleAction = "include"
	ActionExclude RuleAction = "exclude"
)

// Rule is one hijack decision.
type Rule struct {
	ID        int64      `json:"id"`
	Kind      RuleKind   `json:"kind"`
	Pattern   string     `json:"pattern"`
	Action    RuleAction `json:"action"`
	Note      string     `json:"note"`
	CreatedAt int64      `json:"created_at"`
}

// Normalize lower-cases a name pattern and strips whitespace.
//
// Process names on Windows are case-insensitive, and the previous implementation
// compared a lower-cased actual name against entries the operator had typed by
// hand -- so "Chrome.exe" in the list silently matched nothing. Normalising at
// the boundary means the stored value is always comparable.
func (r *Rule) Normalize() error {
	r.Pattern = strings.TrimSpace(r.Pattern)
	if r.Kind == RuleByName {
		r.Pattern = strings.ToLower(r.Pattern)
	}
	if r.Pattern == "" {
		return errors.New("规则内容不能为空")
	}
	switch r.Kind {
	case RuleByName, RuleByPID:
	default:
		return fmt.Errorf("未知的规则类型 %q", r.Kind)
	}
	switch r.Action {
	case ActionInclude, ActionExclude:
	default:
		return fmt.Errorf("未知的规则动作 %q", r.Action)
	}
	if r.Kind == RuleByPID {
		// A PID rule must parse as a positive integer; storing "abc" would create
		// a rule that can never match and that the panel would show as active.
		var n uint64
		if _, err := fmt.Sscanf(r.Pattern, "%d", &n); err != nil || n == 0 || n > 1<<32-1 {
			return fmt.Errorf("PID 规则必须是正整数，收到 %q", r.Pattern)
		}
	}
	return nil
}

// ListRules returns every persisted rule, ordered so the panel is stable.
func (s *Store) ListRules() ([]Rule, error) {
	rows, err := s.db.Query(
		`SELECT id, kind, pattern, action, note, created_at FROM hijack_rule
		 ORDER BY kind ASC, action ASC, pattern ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []Rule{}
	for rows.Next() {
		var r Rule
		if err := rows.Scan(&r.ID, &r.Kind, &r.Pattern, &r.Action, &r.Note, &r.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// AddRule inserts a rule, ignoring an exact duplicate.
//
// "Ignoring" rather than erroring is deliberate: the panel lets an operator add
// a process from a list of running processes, and a process that already has a
// rule is the common case, not a mistake worth an error dialog.
func (s *Store) AddRule(r Rule) (Rule, error) {
	if err := r.Normalize(); err != nil {
		return Rule{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	now := nowUnix()
	res, err := s.db.Exec(
		`INSERT INTO hijack_rule(kind, pattern, action, note, created_at)
		 VALUES(?, ?, ?, ?, ?)
		 ON CONFLICT(kind, pattern, action) DO UPDATE SET note = excluded.note`,
		r.Kind, r.Pattern, r.Action, r.Note, now)
	if err != nil {
		return Rule{}, err
	}
	if id, err := res.LastInsertId(); err == nil && id > 0 {
		r.ID = id
	}
	// With ON CONFLICT DO UPDATE, LastInsertId may report the row it updated on
	// some SQLite builds; reading it back is the only reliable answer.
	err = s.db.QueryRow(
		`SELECT id, created_at FROM hijack_rule WHERE kind = ? AND pattern = ? AND action = ?`,
		r.Kind, r.Pattern, r.Action).Scan(&r.ID, &r.CreatedAt)
	if err != nil {
		return Rule{}, err
	}
	return r, nil
}

// DeleteRule removes one rule by id and reports whether it existed.
func (s *Store) DeleteRule(id int64) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	res, err := s.db.Exec(`DELETE FROM hijack_rule WHERE id = ?`, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

// ReplaceNameRules atomically replaces the whole persisted name-rule set.
//
// Used by the panel's "save rules" action, which sends the complete list. Doing
// it in one transaction is what keeps a save from being observed halfway through
// by the driver's next connect callback.
func (s *Store) ReplaceNameRules(rules []Rule) error {
	for i := range rules {
		rules[i].Kind = RuleByName
		if err := rules[i].Normalize(); err != nil {
			return err
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`DELETE FROM hijack_rule WHERE kind = 'name'`); err != nil {
		return err
	}
	now := nowUnix()
	for _, r := range rules {
		if _, err := tx.Exec(
			`INSERT INTO hijack_rule(kind, pattern, action, note, created_at)
			 VALUES('name', ?, ?, ?, ?)
			 ON CONFLICT(kind, pattern, action) DO NOTHING`,
			r.Pattern, r.Action, r.Note, now); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// RuleSet is the compiled form the driver consumes.
//
// Kept separate from the raw rows so the hijack package does not need to know
// about SQL, and so the include/exclude precedence lives in exactly one place
// (hijack.Filter) rather than being duplicated by every caller.
type RuleSet struct {
	IncludeNames []string
	ExcludeNames []string
	IncludePIDs  []uint32
	ExcludePIDs  []uint32
}

// Compile turns rules into a RuleSet, dropping malformed PID patterns.
//
// A PID rule that does not parse is skipped rather than aborting the whole set:
// one bad row must not leave the machine with no hijack rules at all.
func Compile(rules []Rule) RuleSet {
	var rs RuleSet
	for _, r := range rules {
		switch r.Kind {
		case RuleByName:
			if r.Action == ActionInclude {
				rs.IncludeNames = append(rs.IncludeNames, r.Pattern)
			} else {
				rs.ExcludeNames = append(rs.ExcludeNames, r.Pattern)
			}
		case RuleByPID:
			var n uint64
			if _, err := fmt.Sscanf(r.Pattern, "%d", &n); err != nil || n == 0 || n > 1<<32-1 {
				continue
			}
			if r.Action == ActionInclude {
				rs.IncludePIDs = append(rs.IncludePIDs, uint32(n))
			} else {
				rs.ExcludePIDs = append(rs.ExcludePIDs, uint32(n))
			}
		}
	}
	sort.Slice(rs.IncludeNames, func(i, j int) bool { return rs.IncludeNames[i] < rs.IncludeNames[j] })
	sort.Slice(rs.ExcludeNames, func(i, j int) bool { return rs.ExcludeNames[i] < rs.ExcludeNames[j] })
	sort.Slice(rs.IncludePIDs, func(i, j int) bool { return rs.IncludePIDs[i] < rs.IncludePIDs[j] })
	sort.Slice(rs.ExcludePIDs, func(i, j int) bool { return rs.ExcludePIDs[i] < rs.ExcludePIDs[j] })
	return rs
}
