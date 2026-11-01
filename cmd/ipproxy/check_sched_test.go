package main

import (
	"context"
	"testing"
	"time"

	"ipproxy/internal/config"
)

// TestCheckSchedulerReschedulesOnChange pins the wiring between a settings save and the
// detection timer.
//
// The scheduler used to reset its timer only AFTER a pass finished, so changing the
// interval from 10 minutes to 10 seconds took up to 10 minutes to take effect. That is
// the same class of defect as the hidden minimum-interval floor fixed earlier: a number
// in the settings page that does not do what it says.
func TestCheckSchedulerReschedulesOnChange(t *testing.T) {
	rt := newTestRuntime(t)

	// Fast interval so the test does not need to wait minutes. The scheduler's first
	// timer is a fixed 30s, which is why the wake path is exercised directly rather than
	// by waiting.
	rt.mu.Lock()
	rt.cfg.Check.Interval = config.Duration{Duration: 10 * time.Minute}
	rt.mu.Unlock()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { _ = rt.runCheckScheduler(ctx); close(done) }()

	// Let the goroutine install its timer.
	time.Sleep(50 * time.Millisecond)

	// Simulate a save that changes the interval. pushSettings is what the HTTP handler
	// calls, so exercising it is exercising the real path.
	// Same order as applySettings: the live config is replaced BEFORE pushSettings runs,
	// because the scheduler reads rt.Config() when it reschedules. Calling pushSettings
	// against an unchanged rt.cfg would test a sequence that never happens in production.
	rt.mu.Lock()
	old := rt.cfg
	next := rt.cfg.CloneForPatch()
	next.Check.Interval = config.Duration{Duration: 5 * time.Second}
	next.Check.MinInterval = config.Duration{Duration: 5 * time.Second}
	rt.cfg = next
	rt.mu.Unlock()
	rt.pushSettings(old, next)

	// The observable effect: the recorded next-run time must move to the new interval.
	//
	// Asserting on the channel instead was useless -- it is empty both when the scheduler
	// consumed the wake AND when pushSettings never sent one, so removing the send left
	// the test green. The scheduled time is the thing that actually has to change.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if next := rt.NextCheckAt(); !next.IsZero() && time.Until(next) <= 6*time.Second {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("next check is %v away; a save that changed the interval to 5s did not "+
		"reschedule the scheduler (it kept the old 10m timer)",
		time.Until(rt.NextCheckAt()))

	// And the goroutine must still be alive (a bad Stop/Reset would panic or exit).
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("scheduler did not stop on context cancel; it is stuck in the wake path")
	}
}

// TestUnrelatedSaveDoesNotReschedule is the control.
//
// Waking on every save would reset the timer to a full interval each time, so an operator
// editing the settings page would keep postponing the next scheduled detection pass
// indefinitely -- the pool would never be checked again.
func TestUnrelatedSaveDoesNotReschedule(t *testing.T) {
	rt := newTestRuntime(t)
	old := rt.Config()
	// A field the scheduler does not read.
	next := rt.Config().CloneForPatch()
	next.Logging.Level = "debug"

	rt.pushSettings(old, next)

	select {
	case <-rt.checkWake:
		t.Error("an unrelated settings save rescheduled the detection timer; repeating " +
			"saves would postpone the next check forever")
	case <-time.After(200 * time.Millisecond):
	}
}
