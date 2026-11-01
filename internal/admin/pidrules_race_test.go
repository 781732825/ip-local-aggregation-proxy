package admin

import (
	"sync"
	"testing"
)

// TestPidRulesAreSafeUnderConcurrentUse is the regression test for a fatal data race.
//
// PidRules is written by the panel's HTTP handlers and read by hijackOptions on every
// settings save, every driver start, and every reconnect callback. They share a bare
// map, so a concurrent write is not a lost update -- Go's runtime raises
// "concurrent map writes" as an unrecoverable fatal error and the process exits,
// taking every live tunnel with it.
//
// The test only has to run both sides at once and let -race say so. It is written
// without sleeps so the race detector does not need luck to hit it: both goroutines
// spin on the same maps for thousands of iterations.
func TestPidRulesAreSafeUnderConcurrentUse(t *testing.T) {
	p := NewPidRules()

	var wg sync.WaitGroup
	start := make(chan struct{})

	// Writers: what POST/DELETE /api/hijack/rules/pid do.
	wg.Add(1)
	go func() {
		defer wg.Done()
		<-start
		for i := 0; i < 2000; i++ {
			pid := uint32(i%97) + 1
			switch i % 3 {
			case 0:
				p.AddInclude(pid)
			case 1:
				p.AddExclude(pid)
			default:
				p.Remove(pid)
			}
		}
	}()

	// Readers: what every settings save and every driver start do.
	for r := 0; r < 2; r++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for i := 0; i < 2000; i++ {
				inc, exc := p.Snapshot()
				// A PID must never be on both sides: they are contradictory
				// instructions and the filter would silently prefer one.
				for _, a := range inc {
					for _, b := range exc {
						if a == b {
							t.Errorf("PID %d is on both include and exclude", a)
							return
						}
					}
				}
			}
		}()
	}

	close(start)
	wg.Wait()
}

// TestPidRulesMoveOnePidBetweenSides pins the invariant the handler relies on.
func TestPidRulesMoveOnePidBetweenSides(t *testing.T) {
	p := NewPidRules()
	p.AddInclude(4242)
	p.AddExclude(4242)
	inc, exc := p.Snapshot()
	if len(inc) != 0 {
		t.Errorf("include still holds 4242 after AddExclude: %v", inc)
	}
	if len(exc) != 1 || exc[0] != 4242 {
		t.Errorf("exclude = %v, want [4242]", exc)
	}
}

// TestPidRulesRemoveOrphans drops rules for processes that no longer exist.
func TestPidRulesRemoveOrphans(t *testing.T) {
	p := NewPidRules()
	p.AddInclude(10)
	p.AddExclude(20)
	p.AddInclude(30)

	alive := map[uint32]struct{}{10: {}, 30: {}}
	if n := p.RemoveOrphans(alive); n != 1 {
		t.Errorf("removed %d rules, want 1 (only PID 20 is gone)", n)
	}
	inc, exc := p.Snapshot()
	if len(inc) != 2 || len(exc) != 0 {
		t.Errorf("after sweep: include=%v exclude=%v, want [10 30] and []", inc, exc)
	}
}
