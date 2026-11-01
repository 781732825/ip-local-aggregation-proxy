package hijack

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// fakeConn is enough of a net.Conn for dispatch to hand to a handler.
type fakeConn struct {
	net.Conn
	closed bool
}

func (f *fakeConn) Close() error                { f.closed = true; return nil }
func (f *fakeConn) SetDeadline(time.Time) error { return nil }
func (f *fakeConn) Read([]byte) (int, error)    { return 0, nil }
func (f *fakeConn) Write(b []byte) (int, error) { return len(b), nil }

// newDispatchManager builds a Manager with an explicit cap and handler.
func newDispatchManager(cap int, h Handler) *Manager {
	m := NewManager()
	m.sem = make(chan struct{}, cap)
	if h != nil {
		m.handler = h
	}
	return m
}

// TestDispatchEnforcesConnectionCap: over the cap the connection must be closed
// immediately, not queued, so the client sees a prompt failure.
func TestDispatchEnforcesConnectionCap(t *testing.T) {
	gate := make(chan struct{})
	handled := make(chan struct{}, 4)

	m := newDispatchManager(1, func(ctx context.Context, c net.Conn, tg Target) {
		handled <- struct{}{}
		<-gate // hold the single slot
	})

	first := &fakeConn{}
	go m.dispatch(context.Background(), first, Target{PID: 1, ProcessName: "a.exe"})
	<-handled

	second := &fakeConn{}
	m.dispatch(context.Background(), second, Target{PID: 1, ProcessName: "a.exe"})
	if !second.closed {
		t.Error("connection over the cap was not closed")
	}
	close(gate)
}

// TestDispatchRecordsStats: per-process counters feed the driver page.
func TestDispatchRecordsStats(t *testing.T) {
	m := newDispatchManager(8, func(ctx context.Context, c net.Conn, tg Target) {
		// Leave stats observable while the connection is live.
	})

	c := &fakeConn{}
	m.dispatch(context.Background(), c, Target{PID: 42, ProcessName: "curl.exe", Addr: "1.2.3.4:80"})

	procs := m.Processes()
	if len(procs) != 1 {
		t.Fatalf("got %d processes, want 1", len(procs))
	}
	p := procs[0]
	if p.PID != 42 || p.Name != "curl.exe" {
		t.Errorf("process = %+v", p)
	}
	if p.Conns != 1 {
		t.Errorf("conns = %d, want 1", p.Conns)
	}
	if p.Active != 0 {
		t.Errorf("active = %d, want 0 after the handler returned", p.Active)
	}
	if p.LastDst != "1.2.3.4:80" {
		t.Errorf("last dst = %q", p.LastDst)
	}
}

// TestDispatchWithoutHandlerCloses: with no handler the connection must be
// closed rather than leaked.
func TestDispatchWithoutHandlerCloses(t *testing.T) {
	m := newDispatchManager(4, nil)
	c := &fakeConn{}
	m.dispatch(context.Background(), c, Target{PID: 7, ProcessName: "x.exe"})
	if !c.closed {
		t.Error("connection was not closed when no handler was installed")
	}
}

// TestReconfigureWithoutDriverIsHarmless: the settings page can push new rules
// before any driver is running.
func TestReconfigureWithoutDriverIsHarmless(t *testing.T) {
	m := NewManager()
	if err := m.Reconfigure(Options{MaxConnections: 10}); err != nil {
		t.Fatalf("Reconfigure returned %v, want nil", err)
	}
	name, st, reason := m.Status()
	if name != "" || st != StateStopped {
		t.Errorf("status = %q/%q, want stopped", name, st)
	}
	if reason == "" {
		t.Error("status reason should explain why nothing is running")
	}
	if err := m.Stop(); err != nil {
		t.Errorf("Stop on an idle manager = %v, want nil", err)
	}
}

// TestStartRejectsUnknownDriver: a typo in transparent.driver must produce an
// error the caller can log, not a silently disabled feature.
func TestStartRejectsUnknownDriver(t *testing.T) {
	m := NewManager()
	err := m.Start(context.Background(), "nope", Options{})
	if err == nil {
		t.Fatal("expected an error for an unknown driver")
	}
}

// TestStartAutoFallsBackOnUnavailableDriver: "auto" must try netfilter first and
// report a reason when neither is usable, instead of claiming success.
//
// This test must NOT call Start with a driver that can actually install itself.
// It used to, and on this machine that loaded netfilter2.sys and left it running
// after the test process exited: the driver intercepts loopback connections, so
// every subsequent `127.0.0.1` dial in every other test (and in unrelated local
// tooling) started timing out. A unit test must never mutate kernel state.
//
// What is verifiable without touching the kernel is the selection logic: an
// unknown driver name yields an error, and a nil driver from the factory is
// reported as unsupported rather than silently ignored.
func TestStartWithUnavailableDriverReportsReason(t *testing.T) {
	m := NewManager()

	if err := m.Start(context.Background(), "definitely-not-a-driver", Options{MaxConnections: 2}); err == nil {
		t.Fatal("expected an error for an unknown driver")
	}
	name, st, reason := m.Status()
	if name != "" || st != StateStopped {
		t.Errorf("after a failed Start: status %q/%q, want stopped", name, st)
	}
	if reason == "" {
		t.Error("failed Start left no explanation")
	}
	if m.Driver() != nil {
		t.Error("a failed Start left a driver installed")
	}

	// The same must hold when the factory itself declines (netfilter under
	// CGO_ENABLED=0). Asking for it directly must produce an error, not a panic
	// and not a half-started manager.
	if newDriver(DriverNetfilter) == nil {
		if err := m.Start(context.Background(), DriverNetfilter, Options{}); err == nil {
			t.Error("Start reported success for a driver the factory declined")
		}
	}
}

// TestDispatchedConnectionsAreIndependent: two connections from different
// processes must each get their own stats entry.
func TestDispatchedConnectionsAreIndependent(t *testing.T) {
	m := newDispatchManager(8, func(ctx context.Context, c net.Conn, tg Target) {})

	m.dispatch(context.Background(), &fakeConn{}, Target{PID: 1, ProcessName: "a.exe"})
	m.dispatch(context.Background(), &fakeConn{}, Target{PID: 2, ProcessName: "b.exe"})
	m.dispatch(context.Background(), &fakeConn{}, Target{PID: 1, ProcessName: "a.exe"})

	procs := m.Processes()
	if len(procs) != 2 {
		t.Fatalf("got %d processes, want 2", len(procs))
	}
	byName := map[string]int64{}
	for _, p := range procs {
		byName[p.Name] = p.Conns
	}
	if byName["a.exe"] != 2 || byName["b.exe"] != 1 {
		t.Errorf("counters = %v, want a.exe:2 b.exe:1", byName)
	}
}

// countingDriver is a Driver that records lifecycle calls, so the manager's bookkeeping
// can be tested without touching netfilter.
type countingDriver struct {
	starts    int
	stops     int
	opts      Options
	available bool
	stopErr   error
}

func (d *countingDriver) Name() string { return DriverNetfilter }
func (d *countingDriver) Available() (bool, string) {
	return d.available, ""
}
func (d *countingDriver) Start(ctx context.Context, o Options) error {
	d.starts++
	d.opts = o
	return nil
}
func (d *countingDriver) Stop() error { d.stops++; return d.stopErr }
func (d *countingDriver) Status() (State, string) {
	return StateRunning, ""
}
func (d *countingDriver) SetHandler(Handler)          {}
func (d *countingDriver) Reconfigure(o Options) error { d.opts = o; return nil }

// TestStartTwiceStopsThePreviousDriver.
//
// Manager.Start assigned m.drv = d without stopping whatever was already there. Two
// presses of "启动驱动" therefore left the first driver's kernel state installed while
// the manager only knew about the second -- callable twice, but only stoppable once. On
// the netfilter driver that means the WFP filters from the first install keep diverting
// traffic with no owner able to remove them.
func TestStartTwiceStopsThePreviousDriver(t *testing.T) {
	first := &countingDriver{available: true}
	m := &Manager{drv: first, sem: make(chan struct{}, 1)}

	m.mu.Lock()
	m.drv = first
	m.mu.Unlock()

	// Simulate the second Start discovering an already-running driver: the fix must
	// stop it before installing the replacement.
	second := &countingDriver{available: true}
	m.replaceDriver(second, Options{MaxConnections: 8})

	if first.stops != 1 {
		t.Errorf("previous driver stopped %d times, want 1: it stays installed with no owner", first.stops)
	}
	m.mu.Lock()
	got := m.drv
	m.mu.Unlock()
	if got != second {
		t.Errorf("active driver is %p, want the replacement %p", got, second)
	}
}

// TestReplaceDriverRecordsStopFailure: a failed teardown must not be swallowed. The
// manager has no logger, so Status must carry it -- otherwise "old kernel filters are
// still installed" is invisible.
func TestReplaceDriverRecordsStopFailure(t *testing.T) {
	first := &countingDriver{available: true, stopErr: errors.New("filters still present")}
	m := &Manager{}
	m.mu.Lock()
	m.drv = first
	m.mu.Unlock()

	m.replaceDriver(&countingDriver{available: true}, Options{MaxConnections: 4})

	m.mu.Lock()
	rec := m.stopErr
	m.mu.Unlock()
	if rec == "" {
		t.Error("stop failure was swallowed; nothing tells the operator the old filters survive")
	}
}

// TestStatusSurfacesStaleStopError: the recorded failure must be readable, not just
// stored. Status is the only surface the panel has.
func TestStatusSurfacesStaleStopError(t *testing.T) {
	m := &Manager{}
	m.mu.Lock()
	m.stopErr = "旧驱动 netfilter 停止失败"
	m.mu.Unlock()

	_, _, reason := m.Status()
	if !strings.Contains(reason, "停止失败") {
		t.Errorf("Status reason = %q, does not mention the recorded teardown failure", reason)
	}
}

// TestDispatchRecoversHandlerPanic.
//
// dispatch is entered from the driver. For netfilter that is a cgo callback, where Go
// cannot unwind a panic through the C frame: the runtime aborts the process. Exiting
// without Stop() leaves the WFP filters installed machine-wide with no owner, so a panic
// raised by one bad connection used to be a system-level failure.
//
// The test runs the panic in a SUBPROCESS so a regression is a failing assertion rather
// than the test binary dying.
func TestDispatchRecoversHandlerPanic(t *testing.T) {
	if os.Getenv("DISPATCH_PANIC_CHILD") == "1" {
		m := NewManager()
		m.SetHandler(func(context.Context, net.Conn, Target) { panic("handler exploded") })
		m.dispatch(context.Background(), nopConn{}, Target{PID: 4242, ProcessName: "boom.exe"})
		// Reaching here means the panic was recovered.
		fmt.Println("SURVIVED")
		os.Exit(0)
	}
	cmd := exec.Command(os.Args[0], "-test.run=TestDispatchRecoversHandlerPanic")
	cmd.Env = append(os.Environ(), "DISPATCH_PANIC_CHILD=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("dispatch panic killed the process (%v): a cgo callback panic aborts the "+
			"whole program and leaves the driver installed.\n%s", err, out)
	}
	if !strings.Contains(string(out), "SURVIVED") {
		t.Errorf("child did not reach the end of dispatch; output:\n%s", out)
	}
}

// TestDispatchPanicIsRecorded: recovering silently would hide a handler that panics on
// every connection.
func TestDispatchPanicIsRecorded(t *testing.T) {
	m := NewManager()
	m.SetHandler(func(context.Context, net.Conn, Target) { panic("boom") })
	m.dispatch(context.Background(), nopConn{}, Target{PID: 7, ProcessName: "p.exe"})

	m.mu.RLock()
	rec := m.lastPanic
	m.mu.RUnlock()
	if rec == "" {
		t.Fatal("panic recovered but not recorded; it would be invisible")
	}
	if !strings.Contains(rec, "p.exe") {
		t.Errorf("record %q does not identify the process", rec)
	}
	_, _, reason := m.Status()
	if !strings.Contains(reason, "panic") {
		t.Errorf("Status reason %q does not surface the panic", reason)
	}
}

// nopConn satisfies net.Conn without a socket, for dispatch tests.
type nopConn struct{ net.Conn }

func (nopConn) Close() error         { return nil }
func (nopConn) RemoteAddr() net.Addr { return nopAddr("127.0.0.1:1") }
func (nopConn) LocalAddr() net.Addr  { return nopAddr("127.0.0.1:2") }

type nopAddr string

func (a nopAddr) Network() string { return "tcp" }
func (a nopAddr) String() string  { return string(a) }
