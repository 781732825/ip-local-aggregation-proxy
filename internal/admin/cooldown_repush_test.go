package admin

import (
	"path/filepath"
	"testing"
	"time"

	"ipproxy/internal/config"
	"ipproxy/internal/fixed"
	"ipproxy/internal/store"
)

// TestCooldownDeadlineIsPushedOutOnRefailure pins the loop that made the cooldown
// meaningless.
//
// applyRemovalPolicy used to skip every row that was not state=ok. A row already in
// cooldown therefore kept the RemovedAt written when it FIRST crossed the threshold --
// a timestamp that, once the deadline passed, stayed in the past forever. The scheduler
// saw an expired deadline on every pass and re-probed the proxy on every pass, so the
// "30 minute cooldown" became "probing every interval", and the panel displayed a
// timestamp from an hour ago.
func TestCooldownDeadlineIsPushedOutOnRefailure(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "c.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { st.Close() })
	c := &Console{
		st: st,
		currentCfg: func() *config.Config {
			cfg := config.Default()
			cfg.Check.FailThreshold = 1
			cfg.Check.Cooldown.Duration = 30 * time.Minute
			cfg.Fixed.RemovalMode = config.FixedRemovalSoft
			return cfg
		},
	}

	key := "http://10.0.0.9:8080"
	expired := time.Now().Add(-time.Hour).Unix()
	if err := st.UpsertFixedMeta(store.FixedMeta{
		Key: key, Scheme: "http", State: store.FixedCooldown,
		FailsInRow: 3, RemovedAt: expired,
	}); err != nil {
		t.Fatalf("seed: %v", err)
	}

	c.applyRemovalPolicy([]fixed.Result{{Key: key, OK: false, Error: "refused"}})

	metas, lerr := st.ListFixedMeta()
	if lerr != nil {
		t.Fatalf("read back: %v", lerr)
	}
	m := metas[key]
	if m.State != store.FixedCooldown {
		t.Fatalf("state = %q, want cooldown", m.State)
	}
	if m.RemovedAt <= expired {
		t.Fatalf("RemovedAt = %d (was %d): the deadline was not pushed out, so the next "+
			"scheduled pass sees it expired again and re-probes immediately", m.RemovedAt, expired)
	}
	if until := m.RemovedAt - time.Now().Unix(); until < 25*60 {
		t.Errorf("deadline is only %ds away, want ~30m", until)
	}
}
