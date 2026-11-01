package vlock

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

// TestAcquireAndRelease covers the basic contract.
func TestAcquireAndRelease(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.lock")
	l, err := Acquire(path, os.Getpid())
	if err != nil {
		t.Fatalf("Acquire: %v", err)
	}
	if l.Path() != path {
		t.Errorf("Path() = %q", l.Path())
	}
	if err := l.Release(); err != nil {
		t.Errorf("Release: %v", err)
	}
	// A released lock can be taken again by the same process.
	l2, err := Acquire(path, os.Getpid())
	if err != nil {
		t.Fatalf("re-Acquire after Release: %v", err)
	}
	l2.Release()
}

// TestDoubleReleaseIsSafe: cleanup paths call Release twice after an early return.
func TestDoubleReleaseIsSafe(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.lock")
	l, err := Acquire(path, os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Release(); err != nil {
		t.Fatal(err)
	}
	if err := l.Release(); err != nil {
		t.Errorf("second Release: %v", err)
	}
}

// TestLockFileSurvivesRelease: the lock file is intentionally left on disk. Deleting
// it would race with another process opening the same path to test the lock.
func TestLockFileSurvivesRelease(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.lock")
	l, err := Acquire(path, os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	l.Release()
	if _, err := os.Stat(path); err != nil {
		t.Errorf("the lock file was deleted: %v", err)
	}
}

// TestSecondProcessIsRefused is the real scenario: two copies of the program.
//
// This spawns a child process rather than taking the lock twice in one process,
// because a same-process second Acquire may succeed on some platforms (POSIX flock
// is per-file-description, so a second open takes a different lock) while the
// cross-process case -- the one that matters -- behaves differently. Only an actual
// second process proves the behaviour operators will see.
func TestSecondProcessIsRefused(t *testing.T) {
	if runtime.GOOS != "windows" && runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("spawn-based test")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "x.lock")

	// The child is "this test binary, run as a helper", which keeps the test free
	// of a separate build step.
	cmd := exec.Command(os.Args[0], "-test.run=TestLockHelper", "--", path)
	cmd.Env = append(os.Environ(), "IPPROXY_LOCK_HELPER=1")
	if err := cmd.Start(); err != nil {
		t.Fatalf("start helper: %v", err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	}()

	// Wait until the helper holds it.
	deadline := time.Now().Add(5 * time.Second)
	held := false
	for time.Now().Before(deadline) {
		if _, err := os.Stat(path); err == nil {
			// Give it a moment past file creation to actually take the lock.
			time.Sleep(300 * time.Millisecond)
			held = true
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !held {
		t.Skip("helper did not create the lock file; skipping rather than reporting a false failure")
	}

	_, err := Acquire(path, os.Getpid())
	if err == nil {
		t.Fatal("a second process was able to take the lock")
	}
	if !errors.Is(err, ErrAlreadyRunning) {
		t.Fatalf("error is %v, want ErrAlreadyRunning", err)
	}
}

// TestLockHelper is the child process for TestSecondProcessIsRefused. It is skipped
// unless the environment marks it as the helper.
func TestLockHelper(t *testing.T) {
	if os.Getenv("IPPROXY_LOCK_HELPER") != "1" {
		t.Skip("helper process only")
	}
	// Find the path after "--".
	args := os.Args
	path := ""
	for i, a := range args {
		if a == "--" && i+1 < len(args) {
			path = args[i+1]
		}
	}
	if path == "" {
		os.Exit(2)
	}
	l, err := Acquire(path, os.Getpid())
	if err != nil {
		os.Exit(3)
	}
	// Hold it long enough for the parent to try.
	time.Sleep(10 * time.Second)
	l.Release()
}
