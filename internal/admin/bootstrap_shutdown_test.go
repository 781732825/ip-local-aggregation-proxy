package admin

import (
	"context"
	"io"
	"log/slog"
	"net"
	"path/filepath"
	"testing"
	"time"

	"ipproxy/internal/config"
	"ipproxy/internal/store"
)

// freePort asks the OS for an unused port, then releases it.
//
// The wizard takes a concrete address, so a test cannot use "127.0.0.1:0" and
// discover the port afterwards. Binding and immediately closing is the usual
// race-tolerant trick; on Windows the released port is not instantly reusable by
// another process, which is enough here.
// newQuietLogger returns a *slog.Logger that discards everything. The wizard only
// logs a welcome line, so a silent logger keeps test output readable without
// touching the code under test.
func newQuietLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func freePort(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve port: %v", err)
	}
	addr := ln.Addr().String()
	if err := ln.Close(); err != nil {
		t.Fatalf("release port: %v", err)
	}
	return addr
}

// portIsFree reports whether addr can be bound right now.
func portIsFree(addr string) bool {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return false
	}
	_ = ln.Close()
	return true
}

// waitFree polls until addr is bindable or the deadline passes.
func waitFree(addr string, d time.Duration) bool {
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if portIsFree(addr) {
			return true
		}
		time.Sleep(20 * time.Millisecond)
	}
	return false
}

// waitBound polls until addr stops accepting a bind, i.e. someone is listening.
func waitBound(addr string, d time.Duration) bool {
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if !portIsFree(addr) {
			return true
		}
		time.Sleep(20 * time.Millisecond)
	}
	return false
}

// TestBootstrapShutdownReleasesThePort.
//
// This is the regression the auditor found missing: Bootstrap.Shutdown used to be
// an empty method, and no test constructed a Bootstrap at all, so restoring that
// bug left the whole suite green.
//
// The consequence is not cosmetic. The wizard's listener and the real console's
// listener can both bind 0.0.0.0:9000 on Windows, so after setup completed the
// wizard kept serving on the same port as the panel. A request then reached
// whichever listener the kernel picked, and /api/auth/state could return the
// wizard's HTML instead of JSON -- the panel appearing broken immediately after a
// successful first run.
//
// The assertion is on the observable effect (the port is bindable again), not on
// whether a field was set.
func TestBootstrapShutdownReleasesThePort(t *testing.T) {
	addr := freePort(t)

	st, err := store.Open(filepath.Join(t.TempDir(), "boot.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { st.Close() })

	b := NewBootstrap(st, newQuietLogger(), func(*config.Config) error { return nil })
	b.SetListen(addr)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan error, 1)
	go func() { done <- b.Serve(ctx) }()

	// Serve must reach the point of owning the port before the test can observe
	// anything, and it writes default settings first.
	if !waitBound(addr, 3*time.Second) {
		t.Fatal("the wizard never bound its listener")
	}

	b.Shutdown()

	if !waitFree(addr, 3*time.Second) {
		t.Fatalf("Shutdown returned but %s is still bound.\n"+
			"This is the empty-method bug: the wizard keeps the port after setup, so the\n"+
			"real panel cannot reliably take it over.", addr)
	}

	// Serve must also return, or the process cannot let go of the wizard.
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("Serve returned %v, want nil after Shutdown", err)
		}
	case <-time.After(3 * time.Second):
		t.Error("Serve did not return after Shutdown")
	}
}

// TestBootstrapShutdownBeforeServeIsSafe: main calls Shutdown on paths where the
// wizard never started (a second run when setup is already done). An empty-method
// implementation made this trivially safe; a real one must not panic.
func TestBootstrapShutdownBeforeServeIsSafe(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "boot2.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { st.Close() })

	b := NewBootstrap(st, newQuietLogger(), func(*config.Config) error { return nil })
	b.Shutdown() // must not panic, must not block
}

// TestBootstrapShutdownTwiceIsSafe: setup completes, Shutdown runs, and main may
// still call it again on the way out.
func TestBootstrapShutdownTwiceIsSafe(t *testing.T) {
	addr := freePort(t)
	st, err := store.Open(filepath.Join(t.TempDir(), "boot3.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { st.Close() })

	b := NewBootstrap(st, newQuietLogger(), func(*config.Config) error { return nil })
	b.SetListen(addr)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = b.Serve(ctx) }()

	waitBound(addr, 3*time.Second)

	b.Shutdown()
	b.Shutdown()
	if !waitFree(addr, 3*time.Second) {
		t.Fatal("port still bound after two Shutdown calls")
	}
}
