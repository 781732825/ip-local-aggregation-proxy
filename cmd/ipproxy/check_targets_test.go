package main

import (
	"path/filepath"
	"testing"
	"time"

	"ipproxy/internal/config"
	"ipproxy/internal/fixed"
	"ipproxy/internal/store"
)

// TestCheckTargetsRetiresByCheckerNotByOperator pins the scheduler's selection,
// which is where the two parked states have to be told apart.
//
// The bug this prevents: both states used to be "disabled" and both were skipped, so
// a proxy retired by the checker -- an automatic decision -- could only ever come back
// through a manual click. On a pool sourced from public proxy lists that meant the
// usable set shrank every pass and never recovered.
func TestCheckTargetsRetiresByCheckerNotByOperator(t *testing.T) {
	rt := newTestRuntime(t)
	fx, err := fixed.NewStore(filepath.Join(t.TempDir(), "fixed_proxies.txt"), 30*time.Second, rt.log.Logger)
	if err != nil {
		t.Fatalf("fixed store: %v", err)
	}
	rt.fx = fx

	// Four proxies, one per state, all present in the file.
	var addrs []fixed.Proxy
	for _, addr := range []string{"10.0.0.1:8080", "10.0.0.2:8080", "10.0.0.3:8080", "10.0.0.4:8080"} {
		addrs = append(addrs, fixed.Proxy{Addr: addr, Scheme: "http"})
	}
	if added, _ := fx.Add(addrs); added != 4 {
		t.Fatalf("added %d proxies, want 4", added)
	}

	now := time.Now().Unix()
	metas := []store.FixedMeta{
		// ok: participates normally.
		{Key: "http://10.0.0.1:8080", Scheme: "http", State: store.FixedOK, CheckedAt: now},
		// parked by the operator: must never be probed by a scheduled pass.
		{Key: "http://10.0.0.2:8080", Scheme: "http", State: store.FixedDisabled},
		// retired by the checker, deadline in the future: not yet.
		{Key: "http://10.0.0.3:8080", Scheme: "http", State: store.FixedCooldown,
			RemovedAt: now + 600},
		// retired by the checker, deadline passed: time to retry.
		{Key: "http://10.0.0.4:8080", Scheme: "http", State: store.FixedCooldown,
			RemovedAt: now - 1},
	}
	for _, m := range metas {
		if err := rt.st.UpsertFixedMeta(m); err != nil {
			t.Fatalf("upsert %s: %v", m.Key, err)
		}
	}

	cfg := config.Default()
	// RetestValid=true so the ok row is in the target set: with the default (false) a
	// healthy row that already has a verdict is deliberately not re-probed, and that
	// policy would mask which states this test is about.
	cfg.Check.RetestValid = true

	got := map[string]bool{}
	for _, p := range rt.checkTargets(cfg) {
		got[p.Key()] = true
	}

	if !got["http://10.0.0.1:8080"] {
		t.Error("an ok proxy was not selected for the scheduled pass")
	}
	if got["http://10.0.0.2:8080"] {
		t.Error("a proxy the OPERATOR parked was scheduled for probing; a passing check " +
			"would silently switch it back on")
	}
	if got["http://10.0.0.3:8080"] {
		t.Error("a checker-retired proxy was scheduled BEFORE its cooldown deadline")
	}
	if !got["http://10.0.0.4:8080"] {
		t.Error("a checker-retired proxy whose deadline passed was NOT scheduled; " +
			"an automatic retirement would then be permanent")
	}
}
