package admin

import (
	"testing"
	"time"
)

// TestProcessSnapshotIsSharedAcrossCalls pins the caching that the 1s push ticker depends on.
//
// driverStatus embeds two full scans -- a toolhelp enumeration for the ancestor set and the
// driver's per-process table -- and it runs once per second per connection. Uncached, a panel
// with four tabs open cost four whole-machine process walks a second, forever, to answer a
// question whose answer changes on the order of seconds.
//
// The assertion is on identity: the slice must be the SAME one, not an equal copy. A cache
// that rebuilds and returns an equal value still pays the cost it exists to avoid.
func TestProcessSnapshotIsSharedAcrossCalls(t *testing.T) {
	srv := newWiredServer(t)

	now := time.Now()
	first := srv.processSnapshot(now)
	second := srv.processSnapshot(now.Add(procSnapshotTTL / 2))

	if len(first.protected) == 0 {
		t.Skip("no ancestors resolved on this machine")
	}
	if &first.protected[0] != &second.protected[0] {
		t.Error("two calls within the TTL returned different slices: the enumeration is " +
			"being redone every push tick, which is the cost this cache exists to remove")
	}
}

// TestProcessSnapshotRefreshesAfterTTL: the list explains "why is my rule not matching", so
// an answer that never updates points the operator at a process that has already exited.
func TestProcessSnapshotRefreshesAfterTTL(t *testing.T) {
	srv := newWiredServer(t)

	now := time.Now()
	first := srv.processSnapshot(now)
	second := srv.processSnapshot(now.Add(procSnapshotTTL + time.Millisecond))

	if len(first.protected) == 0 || len(second.protected) == 0 {
		t.Skip("no ancestors resolved on this machine")
	}
	if &first.protected[0] == &second.protected[0] {
		t.Error("the snapshot was not refreshed after the TTL: a stale process table makes " +
			"the hijack page explain the wrong thing")
	}
}

// TestInvalidateProcCacheForcesRefresh: a rule edit must be reflected immediately.
//
// The operator clicks "add this process" and looks at the table to confirm. Serving a cached
// table for up to two more seconds reads as "the rule did nothing".
func TestInvalidateProcCacheForcesRefresh(t *testing.T) {
	srv := newWiredServer(t)

	now := time.Now()
	first := srv.processSnapshot(now)
	srv.invalidateProcCache()
	second := srv.processSnapshot(now)

	if len(first.protected) == 0 || len(second.protected) == 0 {
		t.Skip("no ancestors resolved on this machine")
	}
	if &first.protected[0] == &second.protected[0] {
		t.Error("invalidateProcCache did not drop the cache; a just-added rule would keep " +
			"showing the pre-add table")
	}
}

// TestRuleChangeInvalidatesProcessCache is the wiring half: reapplyRules must call back.
//
// Testing invalidateProcCache directly proves the cache can be dropped. It does not prove
// anything drops it, and an invalidation nobody calls is indistinguishable from no cache at
// all except in cost.
func TestRuleChangeInvalidatesProcessCache(t *testing.T) {
	srv := newWiredServer(t)

	now := time.Now()
	first := srv.processSnapshot(now)
	if len(first.protected) == 0 {
		t.Skip("no ancestors resolved on this machine")
	}

	// The console's applyRules hook is the function reapplyRules calls; wire it the way main
	// does, then invoke the console path the rule handlers use.
	c := srv.console
	if c == nil {
		t.Fatal("server has no console")
	}
	c.applyRules = func() error { return nil }
	if err := c.reapplyRules(); err != nil {
		t.Fatalf("reapplyRules: %v", err)
	}

	second := srv.processSnapshot(now)
	if &first.protected[0] == &second.protected[0] {
		t.Error("reapplyRules did not invalidate the process cache: the panel would show " +
			"the pre-change table right after the operator added a rule")
	}
}
