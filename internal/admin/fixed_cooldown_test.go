package admin

import (
	"testing"
	"time"

	"ipproxy/internal/store"
)

// The two parked states exist because one of them may be undone automatically and
// the other may not. These tests pin that difference at the three places it is
// decided: what the operator's click writes, what the checker's verdict writes, and
// what the scheduler picks up.

func TestOperatorDisableIsPermanentWhileCheckerRetirementExpires(t *testing.T) {
	t.Run("operator parking is never auto-reversed", func(t *testing.T) {
		m := store.FixedMeta{State: store.FixedDisabled}
		if !m.ParkedByOperator() {
			t.Fatal("state=disabled is not reported as operator-parked")
		}
		if m.RetiredByChecker() {
			t.Error("state=disabled is being treated as an automatic retirement")
		}
		if until := m.CooldownUntil(); until != 0 {
			t.Errorf("CooldownUntil() = %d for an operator-parked row; a nonzero deadline "+
				"lets the scheduler start probing something the operator switched off", until)
		}
	})

	t.Run("checker retirement carries a deadline", func(t *testing.T) {
		deadline := time.Now().Add(30 * time.Minute).Unix()
		m := store.FixedMeta{State: store.FixedCooldown, RemovedAt: deadline}
		if !m.RetiredByChecker() {
			t.Fatal("state=cooldown is not reported as a checker retirement")
		}
		if m.ParkedByOperator() {
			t.Error("state=cooldown is being treated as an operator decision")
		}
		if got := m.CooldownUntil(); got != deadline {
			t.Errorf("CooldownUntil() = %d, want %d", got, deadline)
		}
	})

	t.Run("an expired deadline is in the past, so the row is selectable again", func(t *testing.T) {
		m := store.FixedMeta{State: store.FixedCooldown, RemovedAt: time.Now().Add(-time.Second).Unix()}
		if until := m.CooldownUntil(); until == 0 || until > time.Now().Unix() {
			t.Errorf("CooldownUntil() = %d, want a timestamp in the past", until)
		}
	})
}
