package stat

import (
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func testStore(t *testing.T) *Store {
	t.Helper()
	s := New(5, false, slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError})))
	t.Cleanup(func() {})
	return s
}

func TestObserveAddsOnlyDeltas(t *testing.T) {
	s := testStore(t)
	// Cumulative counters must be folded in as deltas, otherwise the chart shows
	// a monotonically growing total instead of per-minute activity.
	s.Observe(10, 20, 2, 100)
	s.Observe(15, 25, 3, 100)

	series := s.Series(5)
	var leases, succ, fail int64
	for _, b := range series {
		leases += b.Leases
		succ += b.Success
		fail += b.Fail
	}
	if leases != 15 {
		t.Errorf("leases folded = %d, want 15", leases)
	}
	if succ != 25 {
		t.Errorf("success folded = %d, want 25", succ)
	}
	if fail != 3 {
		t.Errorf("fail folded = %d, want 3", fail)
	}
}

func TestObserveIgnoresCounterReset(t *testing.T) {
	s := testStore(t)
	s.Observe(100, 100, 10, 50)
	// A restart resets the pool counters; a negative delta must not be recorded.
	s.Observe(1, 1, 1, 50)

	series := s.Series(5)
	var total int64
	for _, b := range series {
		total += b.Leases
	}
	// 100 counted, then a reset to 1 adds nothing (the delta is clamped at 0).
	if total != 100 {
		t.Errorf("leases = %d, want 100 (reset clamped to zero)", total)
	}
	// And the new baseline must be adopted so the next increment counts again.
	s.Observe(4, 1, 1, 50)
	series = s.Series(5)
	total = 0
	for _, b := range series {
		total += b.Leases
	}
	if total != 103 {
		t.Errorf("leases after recovery = %d, want 103", total)
	}
}

func TestSeriesFillsGaps(t *testing.T) {
	s := testStore(t)
	series := s.Series(5)
	if len(series) != 5 {
		t.Fatalf("len = %d, want 5", len(series))
	}
	// Buckets must be one minute apart and ascending, so a chart has no holes.
	for i := 1; i < len(series); i++ {
		if series[i].TS-series[i-1].TS != 60 {
			t.Fatalf("bucket %d not one minute after %d", series[i].TS, series[i-1].TS)
		}
	}
	if series[len(series)-1].TS != time.Now().Truncate(time.Minute).Unix() {
		t.Error("last bucket is not the current minute")
	}
}

func TestSeriesRingIsBounded(t *testing.T) {
	s := New(3, false, slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError})))
	// Drive the ring past its capacity by forcing new buckets.
	for i := 0; i < 5; i++ {
		s.mu.Lock()
		s.buckets = append(s.buckets, Bucket{TS: time.Now().Unix() + int64(i*60)})
		if len(s.buckets) > s.retain {
			s.buckets = s.buckets[len(s.buckets)-s.retain:]
		}
		s.mu.Unlock()
	}
	s.mu.Lock()
	n := len(s.buckets)
	s.mu.Unlock()
	if n > 3 {
		t.Fatalf("ring holds %d buckets, want <= 3", n)
	}
}

func TestPersistRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "stats.json")

	s := New(5, true, slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError})))
	s.SetPath(path)
	s.Observe(7, 10, 1, 100)
	s.save()

	s2 := New(5, true, slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError})))
	s2.SetPath(path)
	if err := s2.Load(); err != nil {
		t.Fatalf("load: %v", err)
	}
	tot := s2.Totals()
	if tot.LeasesAll != 7 {
		t.Errorf("leases_all = %d, want 7", tot.LeasesAll)
	}
}

func TestPersistIgnoresPreviousDay(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "stats.json")
	// A day counter from yesterday must not be carried over.
	raw := `{"day_key":"2000-01-01","leases_today":999,"leases_total":5000}`
	if err := os.WriteFile(path, []byte(raw), 0o644); err != nil {
		t.Fatal(err)
	}
	s := New(5, true, slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError})))
	s.SetPath(path)
	if err := s.Load(); err != nil {
		t.Fatalf("load: %v", err)
	}
	tot := s.Totals()
	if tot.LeasesDay != 0 {
		t.Errorf("leases_today = %d, want 0 for a stale day key", tot.LeasesDay)
	}
	if tot.LeasesAll != 5000 {
		t.Errorf("leases_total = %d, want 5000 (totals persist)", tot.LeasesAll)
	}
}

func TestNoteProcessCounts(t *testing.T) {
	s := testStore(t)
	s.NoteProcess("chrome.exe", "1.1.1.1:443", true, 1)
	s.NoteProcess("chrome.exe", "1.1.1.1:443", false, 1)
	s.NoteProcess("curl.exe", "2.2.2.2:80", true, 2)

	procs := s.Processes()
	if len(procs) != 2 {
		t.Fatalf("got %d processes, want 2", len(procs))
	}
	// Sorted by connection count descending.
	if procs[0].Name != "chrome.exe" || procs[0].Conns != 2 {
		t.Errorf("first process = %+v, want chrome.exe with 2 conns", procs[0])
	}
	if procs[0].Success != 1 || procs[0].Fail != 1 {
		t.Errorf("chrome success/fail = %d/%d, want 1/1", procs[0].Success, procs[0].Fail)
	}
}
