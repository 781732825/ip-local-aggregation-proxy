package hijack

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// TestNewDriverNames: the config accepts exactly two driver names, matched
// case-insensitively, and anything else must return nil so Start reports an
// error instead of silently disabling the feature.
//
// Netfilter is conditional: it needs cgo, so netfilter_nocgo_windows.go returns
// nil for it rather than failing the build. That is why the expectation below
// depends on cgoAvailable() and not on the name alone.
//
// "auto" resolves to netfilter, which is what made it possible to keep the name
// after the second driver was removed: every shipped config and every panel write
// still says auto, and none of them needs migrating.
func TestNewDriverNames(t *testing.T) {
	cases := map[string]bool{
		DriverNetfilter: cgoAvailable(),
		"NETFILTER":     cgoAvailable(),
		DriverAuto:      cgoAvailable(),
		"AUTO":          cgoAvailable(),
		// The removed driver must not come back to life through the factory.
		// config.Normalize rewrites it to netfilter and the settings API rejects
		// it, so nothing reachable passes it here -- but if someone re-adds a
		// driver under this name, this line is what will notice.
		"proxifier":     false,
		"PROXIFIER":     false,
		"  netfilter  ": false, // whitespace is the config layer's job, not this one
		"nope":          false,
		"":              false,
	}
	for name, want := range cases {
		got := newDriver(name) != nil
		if got != want {
			t.Errorf("newDriver(%q) != nil = %v, want %v (cgo=%v)", name, got, want, cgoAvailable())
		}
	}
}

// TestSysDriverPathIsUnderSystem32: the driver must land where the SCM loader
// looks for it, otherwise sc create succeeds and the service fails to start.
func TestSysDriverPathIsUnderSystem32(t *testing.T) {
	t.Setenv("SystemRoot", `C:\Windows`)
	got := sysDriverPath()
	want := filepath.Join(`C:\Windows`, "System32", "drivers", driverFileName)
	if got != want {
		t.Errorf("sysDriverPath = %q, want %q", got, want)
	}
	if !strings.HasSuffix(got, ".sys") {
		t.Errorf("driver path %q does not end in .sys", got)
	}
}

// TestInstallDirIsUnderProgramData: assets are released to a fixed, writable,
// machine-wide location so a service running as SYSTEM can read them too.
func TestInstallDirIsUnderProgramData(t *testing.T) {
	t.Setenv("ProgramData", `C:\ProgramData`)
	got := installDir()
	if !strings.HasPrefix(got, `C:\ProgramData`) {
		t.Errorf("installDir = %q, want it under ProgramData", got)
	}
	if !strings.Contains(got, "ipproxy") {
		t.Errorf("installDir = %q, want an ipproxy-specific directory", got)
	}
}

// TestEmbeddedAssetsArePresent: the binary advertises single-file delivery, so
// both blobs must actually be embedded. A missing embed silently produces a
// binary that fails at runtime on a clean machine.
//
// It also pins down that the Proxifier payloads are gone. Those DLLs are
// components of a commercial product; shipping them inside our binary was an
// unattributed redistribution on top of a driver that never worked.
func TestEmbeddedAssetsArePresent(t *testing.T) {
	for _, name := range []string{assetSys, assetDLL} {
		raw, err := driverAssets.ReadFile(name)
		if err != nil {
			t.Errorf("%s is not embedded: %v", name, err)
			continue
		}
		if len(raw) == 0 {
			t.Errorf("%s is embedded but empty", name)
		}
	}
	for _, name := range []string{
		"assets/PrxerDrv.dll",
		"assets/PrxerNsp.dll",
		"assets/InstallLSP.exe",
	} {
		if _, err := driverAssets.ReadFile(name); err == nil {
			t.Errorf("%s is embedded again; the Proxifier driver was removed and its "+
				"commercial payloads must not ship inside this binary", name)
		}
	}
}

// TestDriverNameMatchesServiceName: the kernel service name must be unique to
// this product, otherwise loading it evicts another tool's driver (or fails).
func TestKernelServiceNameIsUnique(t *testing.T) {
	if nfServiceName == "" {
		t.Fatal("driver service name is empty")
	}
	if strings.Contains(strings.ToLower(nfServiceName), "netfilter") {
		t.Errorf("service name %q collides with the vendor's own name", nfServiceName)
	}
}

// TestLspLeftoversAreReported: an installation left behind by an earlier build
// must be visible, not silent.
//
// The driver that installed these DLLs is gone, but the files are not, and a
// stale Winsock catalog entry pointing at them sits in the networking path of
// every process on the machine. We deliberately do not delete them (editing
// %SystemRoot% is a bigger action than the problem), so the report is the entire
// remedy -- which makes it worth pinning down that both system directories are
// scanned and that the scan does not invent hits.
func TestLspLeftoversAreReported(t *testing.T) {
	root := t.TempDir()
	t.Setenv("SystemRoot", root)

	if got := LeftoverProxifierLSP(); len(got) != 0 {
		t.Fatalf("reported leftovers on an empty SystemRoot: %v", got)
	}

	dirs := systemDirs()
	if len(dirs) == 0 {
		t.Fatal("systemDirs returned nothing")
	}
	for _, dir := range dirs {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	// Only the native directory gets the LSP; SysWOW64 gets the NSP. Both must be
	// found: a 64-bit install does not imply the 32-bit copy was removed.
	if err := os.WriteFile(filepath.Join(dirs[0], leftLSPFiles[0]), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if len(dirs) > 1 {
		if err := os.WriteFile(filepath.Join(dirs[1], leftLSPFiles[1]), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	got := LeftoverProxifierLSP()
	if len(got) < 2 {
		t.Fatalf("leftovers = %v, want at least 2 paths", got)
	}
	for _, p := range got {
		if !filepath.IsAbs(p) {
			t.Errorf("reported a non-absolute path %q; the message is meant to be "+
				"copy-pasteable", p)
		}
	}
}

// TestSystemDirsCoversBothArchitectures: the scan must not quietly cover only
// what this process's Winsock reads. A 32-bit-only leftover still breaks 32-bit
// programs.
func TestSystemDirsCoversBothArchitectures(t *testing.T) {
	t.Setenv("SystemRoot", `C:\Windows`)
	dirs := systemDirs()
	if len(dirs) == 0 {
		t.Fatal("no system directories")
	}
	if runtime.GOARCH == "amd64" || runtime.GOARCH == "arm64" {
		if len(dirs) != 2 {
			t.Fatalf("systemDirs = %v, want System32 and SysWOW64 on %s", dirs, runtime.GOARCH)
		}
		var sawWOW, saw32 bool
		for _, d := range dirs {
			switch filepath.Base(d) {
			case "SysWOW64":
				sawWOW = true
			case "System32":
				saw32 = true
			}
		}
		if !sawWOW || !saw32 {
			t.Errorf("systemDirs = %v, want both System32 and SysWOW64", dirs)
		}
	}
}

// TestStartRefusesWithoutHandler.
//
// transparent.enabled=false means "do not hijack anything", but the panel's 「启动驱动」
// button had no idea: it called Start anyway. WFP filters went in, the transparent port was
// bound, whitelisted processes were diverted -- and dispatch, finding no handler, closed
// every redirected connection in ~11ms. The UI said 劫持生效中 and nothing was logged.
// Measured live through the panel before the fix.
//
// Intercepting traffic and then dropping it is strictly worse than not starting, so Start
// must refuse. This test asserts the sentinel and that no driver was installed (a started
// driver would keep filters installed even after the caller treats the call as failed).
func TestStartRefusesWithoutHandler(t *testing.T) {
	m := NewManager()
	if err := m.Start(context.Background(), DriverNetfilter, Options{Listen: "127.0.0.1:0"}); err == nil {
		m.Stop()
		t.Fatal("Start succeeded with no handler installed; hijacked connections would be " +
			"diverted and then silently dropped")
	} else if !errors.Is(err, ErrNoHandler) {
		t.Fatalf("Start error = %v, want ErrNoHandler", err)
	}
	if d := m.Driver(); d != nil {
		t.Error("a driver was installed despite the refusal; its filters would still be diverting traffic")
	}
}

// TestStartWithHandlerStillWorks: the guard must not block the normal path.
//
// This test used to call Start(DriverNetfilter) and pass either way -- including when it
// SUCCEEDED, in which case it left a real kernel driver installed and stopped the whole
// machine's network from being proxied. That is not a test artifact: running the full suite
// left ipproxy_nf RUNNING and made 15 unrelated tests fail with
// "connectex: An attempt was made to access a socket in a way forbidden by its access
// permissions" -- netfilter was diverting loopback traffic that every httptest server in the
// suite needed.
//
// A unit test must not install a kernel filter. The guard itself is asserted by
// TestStartRefusesWithoutHandler, which never reaches the driver; this one only proves the
// check does not fire when a handler is present, using an unsupported driver name so the
// real netfilter path is never entered.
func TestStartWithHandlerStillWorks(t *testing.T) {
	m := NewManager()
	m.SetHandler(func(context.Context, net.Conn, Target) {})
	// An unknown driver resolves to ErrUnsupported only AFTER the handler check, so a
	// non-ErrNoHandler failure is exactly what proves the guard let it through.
	err := m.Start(context.Background(), "definitely-not-a-driver", Options{Listen: "127.0.0.1:0"})
	defer m.Stop()
	if err == nil {
		t.Fatal("an unknown driver name started successfully")
	}
	if errors.Is(err, ErrNoHandler) {
		t.Fatalf("ErrNoHandler raised even though a handler was installed: %v", err)
	}
}

// TestDispatchRecordsMissingHandler.
//
// The silent drop is what made the bug undiagnosable: the panel said 劫持生效中, the
// process list filled with whitelisted PIDs, and every connection died in milliseconds with
// nothing in the log. Start now refuses the combination, so this path is defensive -- but if
// it is ever reached (a driver restarted underneath, a new caller), the reason must be
// discoverable instead of vanishing.
func TestDispatchRecordsMissingHandler(t *testing.T) {
	m := NewManager()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	// No SetHandler: dispatch must close the connection AND record why.
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	server, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}

	m.dispatch(context.Background(), server, Target{PID: 4242, ProcessName: "victim.exe"})

	_, _, reason := m.Status()
	if !strings.Contains(reason, "没有注册连接处理器") {
		t.Errorf("Status reason = %q, does not explain that no handler was registered; "+
			"the operator would see a running driver and no clue why nothing works", reason)
	}
	if !strings.Contains(reason, "victim.exe") {
		t.Errorf("Status reason = %q, does not name the process whose connection was dropped", reason)
	}
}

// TestStartRefusesWhenAlreadyRunning.
//
// Start builds a new driver without consulting the current one, so a second call had the
// new driver net.Listen the same transparent port and fail with
//
//	监听透明端口 127.0.0.1:8897 失败: bind: Only one usage of each socket address
//
// which reads like a leftover process or an environment problem. It actually means "it is
// already running" -- verified live against a real instance. The panel disables the button
// while running, but POST /api/driver/start is documented and a script hitting it deserves
// the true answer, especially because the pending options were NOT applied.
//
// Not idempotent by design: returning success would imply the new listen address or rules
// took effect, and they did not.
func TestStartRefusesWhenAlreadyRunning(t *testing.T) {
	m := NewManager()
	m.SetHandler(func(context.Context, net.Conn, Target) {})

	// Install a stub driver in the running state. A real netfilter driver cannot be used
	// here: it installs kernel filters, and a unit test that does that breaks every other
	// test in the suite (see TestStartWithHandlerStillWorks).
	stub := &fakeRunningDriver{name: DriverNetfilter}
	m.mu.Lock()
	m.drv = stub
	m.opts = Options{Listen: "127.0.0.1:8897"}
	m.mu.Unlock()

	err := m.Start(context.Background(), DriverNetfilter, Options{Listen: "127.0.0.1:8897"})
	if !errors.Is(err, ErrAlreadyRunning) {
		t.Fatalf("Start on a running manager = %v, want ErrAlreadyRunning.\n"+
			"A bind error here means the caller is told the port is taken, which sends "+
			"them looking for a leftover process instead of at their own second call.", err)
	}
	if m.Driver() != stub {
		t.Error("the running driver was replaced despite the refusal")
	}
}

// fakeRunningDriver reports itself as running so Start's precondition can be exercised
// without touching the kernel.
type fakeRunningDriver struct{ name string }

func (d *fakeRunningDriver) Name() string                         { return d.name }
func (d *fakeRunningDriver) Available() (bool, string)            { return true, "" }
func (d *fakeRunningDriver) Start(context.Context, Options) error { return nil }
func (d *fakeRunningDriver) Stop() error                          { return nil }
func (d *fakeRunningDriver) Status() (State, string)              { return StateRunning, "stub" }
func (d *fakeRunningDriver) SetHandler(Handler)                   {}
func (d *fakeRunningDriver) Reconfigure(Options) error            { return nil }
