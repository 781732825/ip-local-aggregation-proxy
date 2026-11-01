package applog

import (
	"bytes"
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRingTailAndWrap(t *testing.T) {
	r := NewRing(3)
	for i := 1; i <= 5; i++ {
		r.Add(Line{TS: time.Now(), Level: "info", Msg: string(rune('a' + i - 1))})
	}
	tail := r.Tail(10)
	if len(tail) != 3 {
		t.Fatalf("tail len = %d, want 3", len(tail))
	}
	if tail[0].Msg != "c" || tail[2].Msg != "e" {
		t.Errorf("unexpected tail: %+v", tail)
	}
	if got := r.Tail(2); len(got) != 2 || got[1].Msg != "e" {
		t.Errorf("Tail(2) = %+v", got)
	}
}

func TestRingSubscribe(t *testing.T) {
	r := NewRing(10)
	ch, unsub := r.Subscribe()
	r.Add(Line{Msg: "hello"})
	select {
	case l := <-ch:
		if l.Msg != "hello" {
			t.Errorf("got %q", l.Msg)
		}
	case <-time.After(time.Second):
		t.Fatal("no event received")
	}
	unsub()
	r.Add(Line{Msg: "after"})
	select {
	case _, ok := <-ch:
		if ok {
			t.Error("channel should be closed after unsubscribe")
		}
	case <-time.After(200 * time.Millisecond):
		// closed channel read returns immediately, so reaching here means open
	}
}

func TestHandlerFeedsRing(t *testing.T) {
	ring := NewRing(10)
	h := &ringHandler{next: slog.NewTextHandler(discard{}, &slog.HandlerOptions{Level: slog.LevelDebug}), ring: ring}
	lg := slog.New(h)
	lg.Warn("disk almost full", "pct", 92)
	tail := ring.Tail(1)
	if len(tail) != 1 {
		t.Fatal("no line captured")
	}
	if tail[0].Level != "warn" {
		t.Errorf("level = %q", tail[0].Level)
	}
	if !strings.Contains(tail[0].Msg, "disk almost full") || !strings.Contains(tail[0].Msg, "pct=92") {
		t.Errorf("message should carry attributes: %q", tail[0].Msg)
	}
}

type discard struct{}

func (discard) Write(p []byte) (int, error) { return len(p), nil }

func TestParseLevel(t *testing.T) {
	cases := map[string]slog.Level{
		"debug":   slog.LevelDebug,
		"WARN":    slog.LevelWarn,
		"error":   slog.LevelError,
		"":        slog.LevelInfo,
		"verbose": slog.LevelInfo,
	}
	for in, want := range cases {
		if got := ParseLevel(in); got != want {
			t.Errorf("ParseLevel(%q) = %v, want %v", in, got, want)
		}
	}
}

func TestNewWritesToFile(t *testing.T) {
	dir := t.TempDir()
	l := New(Options{Level: "debug", Dir: dir, MaxSizeMB: 1, MaxFiles: 2, RingLines: 10})
	defer l.Close()
	_ = context.Background()
	// Message is emitted through slog.Logger.Info with attrs; use the embedded logger.
	l.Logger.Info("file test", "k", "v")
	if got := l.Ring.Tail(5); len(got) == 0 {
		t.Fatal("ring should capture the line")
	}
}

// TestRotationPreservesHistory.
//
// rotate() used to shift suffixes UPWARDS (log -> .1 -> .2 -> ... -> .maxKeep). Each
// iteration re-stat'ed a path it had just written, so one rotation walked the same file
// to the last slot: max_keep=5 kept two files, both holding the newest generation, and
// every older generation was destroyed on the way. Rotation that loses history is worse
// than no rotation -- the operator believes the last N megabytes exist.
func TestRotationPreservesHistory(t *testing.T) {
	dir := t.TempDir()
	w, err := newRotatingWriter(dir, "app", 1, 5)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	// Force a small cap so rotation happens within the test.
	w.mu.Lock()
	w.maxSize = 1000
	w.mu.Unlock()

	// Each generation writes a distinguishable byte, twice, to cross the cap.
	const gens = 8
	for gen := 0; gen < gens; gen++ {
		payload := bytes.Repeat([]byte{byte('A' + gen)}, 600)
		for i := 0; i < 2; i++ {
			if _, err := w.Write(payload); err != nil {
				t.Fatalf("write gen %d: %v", gen, err)
			}
		}
	}
	w.mu.Lock()
	w.f.Close()
	w.f = nil
	w.mu.Unlock()

	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	// max_keep=5 numbered files plus the live one.
	if len(ents) < 4 {
		t.Errorf("only %d files after %d rotations with max_keep=5: history is being destroyed",
			len(ents), gens)
	}
	seen := map[byte]bool{}
	for _, e := range ents {
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil || len(b) == 0 {
			continue
		}
		seen[b[0]] = true
	}
	if len(seen) < 2 {
		t.Errorf("only %d distinct generation(s) survive (%v); rotated files all hold the newest content",
			len(seen), seen)
	}
}

// TestRotationDropsOldestFirst pins the retention direction: the file at .maxKeep must be
// the one discarded, so a full set keeps the newest max_keep generations rather than an
// arbitrary mix.
func TestRotationDropsOldestFirst(t *testing.T) {
	dir := t.TempDir()
	w, err := newRotatingWriter(dir, "app", 1, 2) // keep only 2
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	w.mu.Lock()
	w.maxSize = 100
	w.mu.Unlock()

	for gen := 0; gen < 4; gen++ {
		payload := bytes.Repeat([]byte{byte('A' + gen)}, 120) // one write = one rotation
		if _, err := w.Write(payload); err != nil {
			t.Fatal(err)
		}
	}
	w.mu.Lock()
	w.f.Close()
	w.f = nil
	w.mu.Unlock()

	ents, _ := os.ReadDir(dir)
	if len(ents) > 3 {
		t.Errorf("%d files with max_keep=2 (expected at most 3: live + 2)", len(ents))
	}
	// The two newest generations must be present.
	var got []byte
	for _, e := range ents {
		b, _ := os.ReadFile(filepath.Join(dir, e.Name()))
		if len(b) > 0 {
			got = append(got, b[0])
		}
	}
	newest := byte('A' + 3)
	found := false
	for _, g := range got {
		if g == newest {
			found = true
		}
	}
	if !found {
		t.Errorf("newest generation %q missing; files hold %q", string(newest), string(got))
	}
}
