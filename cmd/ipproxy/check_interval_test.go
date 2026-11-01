package main

import (
	"testing"
	"time"

	"ipproxy/internal/config"
)

// TestCheckIntervalAppliesFloorOnce pins the arithmetic that the scheduler depends on.
//
// The original code applied jitter twice: once before the floor and once after. A 30s
// interval with 30s of jitter could land at 0s, be raised to the 60s floor, and then be
// jittered again -- reporting 30 seconds and running at a random 30-90. This test asserts
// the observable property instead of the formula: the result never drops below the floor.
func TestCheckIntervalAppliesFloorOnce(t *testing.T) {
	cfg := config.Default()
	cfg.Check.Interval = config.Duration{Duration: 30 * time.Second}
	cfg.Check.Jitter = config.Duration{Duration: 30 * time.Second}
	cfg.Check.MinInterval = config.Duration{Duration: time.Minute}

	// Many samples because jitter is random: with the double application the low tail
	// reaches 30s, which is below the floor.
	for i := 0; i < 200; i++ {
		if got := checkInterval(cfg); got < time.Minute {
			t.Fatalf("interval = %v, below the %v floor (sample %d); jitter is pulling "+
				"passes closer together than the configured minimum", got, time.Minute, i)
		}
	}
}

// TestCheckIntervalHonoursConfiguredFloor: the floor is a setting now, not a literal.
//
// It used to be a hardcoded minute, so an operator who set 10 seconds got 60 with no
// indication their number was ignored -- the setting appeared to work and the behaviour
// never changed.
func TestCheckIntervalHonoursConfiguredFloor(t *testing.T) {
	cfg := config.Default()
	cfg.Check.Interval = config.Duration{Duration: 10 * time.Second}
	cfg.Check.Jitter = config.Duration{Duration: 0}
	cfg.Check.MinInterval = config.Duration{Duration: 5 * time.Second}

	got := checkInterval(cfg)
	if got != 10*time.Second {
		t.Errorf("interval = %v, want 10s: a floor of 5s must not raise a 10s interval", got)
	}
}

// TestCheckIntervalRaisesToFloor: the floor still applies when it is the larger value.
func TestCheckIntervalRaisesToFloor(t *testing.T) {
	cfg := config.Default()
	cfg.Check.Interval = config.Duration{Duration: 5 * time.Second}
	cfg.Check.Jitter = config.Duration{Duration: 0}
	cfg.Check.MinInterval = config.Duration{Duration: 30 * time.Second}

	if got := checkInterval(cfg); got != 30*time.Second {
		t.Errorf("interval = %v, want the 30s floor", got)
	}
}

// TestCheckIntervalJitterIsBounded: jitter must not exceed half the interval, or a short
// interval could be pushed to the floor's double by pure chance.
func TestCheckIntervalJitterIsBounded(t *testing.T) {
	cfg := config.Default()
	cfg.Check.Interval = config.Duration{Duration: 10 * time.Minute}
	cfg.Check.Jitter = config.Duration{Duration: time.Hour} // absurd on purpose
	cfg.Check.MinInterval = config.Duration{Duration: time.Minute}

	for i := 0; i < 100; i++ {
		got := checkInterval(cfg)
		// 10m +/- 5m keeps it inside [5m, 15m].
		if got < 5*time.Minute || got > 15*time.Minute {
			t.Fatalf("interval = %v, outside [5m,15m]: jitter was not clamped to half the "+
				"interval", got)
		}
	}
}

// TestJitterSpreadIsActuallyRandom pins the defect that made fleet-wide jitter useless.
//
// The offset used to be time.Now().UnixNano()%j. That is not a random number: it is the
// current clock reading, so two machines that started at the same instant -- which is the
// entire population a fleet-wide jitter exists to spread out, since installs come up in the
// same maintenance window -- get the same offset and probe together forever. The value
// looked jittered because it changed from run to run of a single process, and the tests
// that should have caught it asserted only the bound, which the clock satisfies.
func TestJitterSpreadIsActuallyRandom(t *testing.T) {
	const span = time.Hour
	seen := map[time.Duration]struct{}{}
	for i := 0; i < 50; i++ {
		off := jitterSpread(span)
		if off < 0 || off >= span {
			t.Fatalf("offset %v outside [0, %v)", off, span)
		}
		seen[off] = struct{}{}
	}
	if len(seen) < 40 {
		t.Errorf("only %d distinct offsets in 50 draws over a %v window: the offset is "+
			"not random, so machines sharing a start time will probe at the same moment",
			len(seen), span)
	}
}
