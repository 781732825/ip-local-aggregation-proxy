//go:build windows && cgo

package hijack

/*
#cgo CFLAGS: -I${SRCDIR}/nfapi
*/
import "C"

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"ipproxy/internal/hijack/nfapi"
)

// netfilterDriver redirects via netfilter2.sys.
type netfilterDriver struct {
	mu      sync.Mutex
	opts    Options
	handler Handler
	filter  *Filter

	proc    *nfapi.Process
	running bool
	state   State
	reason  string

	// mapping is keyed by the client's local port. The driver rewrites the
	// destination to 127.0.0.1:transparentPort, so the only thing that survives
	// the rewrite is the client port; the original target lives here.
	mapMu   sync.Mutex
	mapping map[uint16]pendingTarget

	listener net.Listener
	conns    sync.WaitGroup
	closed   atomic.Bool
	started  atomic.Bool
}

type pendingTarget struct {
	addr    string
	pid     uint32
	process string
	at      time.Time
}

func newNetfilterDriver() Driver {
	return &netfilterDriver{state: StateStopped, reason: "未启动", mapping: map[uint16]pendingTarget{}}
}

func (d *netfilterDriver) Name() string { return DriverNetfilter }

func (d *netfilterDriver) SetHandler(h Handler) {
	d.mu.Lock()
	d.handler = h
	d.mu.Unlock()
}

// Available reports whether we can load the driver here.
func (d *netfilterDriver) Available() (bool, string) {
	if !isAdmin() {
		return false, "需要管理员权限才能加载内核驱动"
	}
	if _, err := os.Stat(sysDriverPath()); err != nil {
		// Not installed yet: still available, Start will install it.
		return true, "驱动待安装"
	}
	return true, ""
}

// Start installs the driver if needed, loads it, and begins accepting the
// redirected connections.
func (d *netfilterDriver) Start(ctx context.Context, opts Options) error {
	d.mu.Lock()
	d.opts = opts
	d.filter = NewFilter(opts)
	d.state = StateError
	d.mu.Unlock()

	ln, err := net.Listen("tcp", opts.Listen)
	if err != nil {
		d.setReason("监听透明端口失败: " + err.Error())
		return fmt.Errorf("监听透明端口 %s 失败: %w", opts.Listen, err)
	}
	d.listener = ln
	d.closed.Store(false)

	if err := d.install(); err != nil {
		ln.Close()
		d.setReason(err.Error())
		return err
	}

	proc, err := nfapi.Load(dllInstallPath())
	if err != nil {
		ln.Close()
		d.setReason(err.Error())
		return err
	}
	d.proc = proc

	if err := proc.RegisterDriver(); err != nil {
		ln.Close()
		d.setReason(err.Error())
		return err
	}

	nfapi.SetHandlers(
		func() { d.started.Store(true) },
		d.onConnect,
		d.onClosed,
	)
	if err := proc.Init(); err != nil {
		_ = proc.UnregisterDriver()
		ln.Close()
		d.setReason(err.Error())
		return err
	}
	if err := proc.AddTCPConnectRules(); err != nil {
		proc.Free()
		_ = proc.UnregisterDriver()
		ln.Close()
		d.setReason(err.Error())
		return err
	}

	d.mu.Lock()
	d.running = true
	d.state = StateRunning
	d.reason = fmt.Sprintf("已加载，劫持端口 %s", opts.Listen)
	d.mu.Unlock()

	d.conns.Add(1)
	go d.acceptLoop(ctx)
	return nil
}

// Stop unloads the driver. Established connections are left alone so in-flight
// downloads are not cut mid-stream.
func (d *netfilterDriver) Stop() error {
	d.closed.Store(true)
	if d.listener != nil {
		_ = d.listener.Close()
	}
	d.mu.Lock()
	proc := d.proc
	d.proc = nil
	d.running = false
	d.state = StateStopped
	d.reason = "已停止"
	d.mu.Unlock()

	if proc != nil {
		proc.DeleteRules()
		proc.Free()
		_ = proc.UnregisterDriver()
	}
	return nil
}

// Status reports the current state.
func (d *netfilterDriver) Status() (State, string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	// Loaded but nothing has hit it yet is not an error: the whitelist may simply
	// be empty, or the listed processes idle. The earlier form of this check
	// included `time.Since(time.Now()) >= 0`, which is always true and made the
	// condition meaningless.
	if d.running && d.opts.Rules.IsEmpty() {
		return d.state, "已加载，但还没有「劫持」规则，不会重定向任何连接"
	}
	return d.state, d.reason
}

// Reconfigure swaps the filter and listener settings that can change live.
func (d *netfilterDriver) Reconfigure(opts Options) error {
	d.mu.Lock()
	d.opts = opts
	d.filter = NewFilter(opts)
	d.mu.Unlock()
	return nil
}

func (d *netfilterDriver) setReason(s string) {
	d.mu.Lock()
	d.reason = s
	d.mu.Unlock()
}

// onConnect is called on a driver thread for every outgoing TCP connect.
// It must stay O(1): the driver blocks the client until we return.
func (d *netfilterDriver) onConnect(req nfapi.ConnRequest) (bool, uint16) {
	d.mu.Lock()
	f := d.filter
	proc := d.proc
	listen := d.opts.Listen
	selfPID := d.opts.SelfPID
	d.mu.Unlock()

	if f == nil || proc == nil || listen == "" {
		return false, 0
	}
	if req.PID == selfPID {
		proc.DisableFiltering(req.ID)
		return false, 0
	}
	host := req.Remote.IP.String()
	port := int(req.Remote.Port)
	name := proc.ProcessName(req.PID)
	if !f.Allows(req.PID, name, host, port) {
		proc.DisableFiltering(req.ID)
		return false, 0
	}

	_, portStr, err := net.SplitHostPort(listen)
	if err != nil {
		return false, 0
	}
	localPort, err := parsePort(portStr)
	if err != nil {
		return false, 0
	}

	d.mapMu.Lock()
	d.mapping[req.Local.Port] = pendingTarget{
		addr:    net.JoinHostPort(host, fmt.Sprint(port)),
		pid:     req.PID,
		process: name,
		at:      time.Now(),
	}
	d.mapMu.Unlock()
	return true, localPort
}

// onClosed drops the mapping when the driver reports the connection gone.
func (d *netfilterDriver) onClosed(id uint64, pid uint32, localPort uint16) {
	d.mapMu.Lock()
	delete(d.mapping, localPort)
	d.mapMu.Unlock()
}

// acceptLoop hands each redirected connection to the handler.
func (d *netfilterDriver) acceptLoop(ctx context.Context) {
	defer d.conns.Done()
	for {
		conn, err := d.listener.Accept()
		if err != nil {
			if d.closed.Load() {
				return
			}
			select {
			case <-ctx.Done():
				return
			default:
			}
			time.Sleep(50 * time.Millisecond)
			continue
		}
		go d.serve(ctx, conn)
	}
}

func (d *netfilterDriver) serve(ctx context.Context, conn net.Conn) {
	// The client port identifies the original destination. net.Conn's remote
	// address here is the driver's rewritten 127.0.0.1:port, so the local port
	// of the *client* is what we recorded.
	_, clientPort, err := net.SplitHostPort(conn.RemoteAddr().String())
	if err != nil {
		_ = conn.Close()
		return
	}
	p, err := parsePort(clientPort)
	if err != nil {
		_ = conn.Close()
		return
	}

	d.mapMu.Lock()
	t, ok := d.mapping[p]
	d.mapMu.Unlock()
	if !ok {
		// Unknown port: the connection was not one we redirected. Closing is
		// correct, otherwise the client would hang forever on a dead socket.
		_ = conn.Close()
		return
	}

	d.mu.Lock()
	h := d.handler
	d.mu.Unlock()
	if h == nil {
		_ = conn.Close()
		return
	}
	h(ctx, conn, Target{Addr: t.addr, PID: t.pid, ProcessName: t.process})
}

// install writes the driver and DLL to ProgramData and creates the service.
func (d *netfilterDriver) install() error {
	dir := installDir()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("创建驱动目录失败: %w", err)
	}
	if err := writeAsset(driverAssets, assetDLL, filepath.Join(dir, "nfapi.dll")); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(sysDriverPath()), 0o755); err != nil {
		return fmt.Errorf("创建驱动目录失败: %w", err)
	}
	if err := writeAsset(driverAssets, assetSys, sysDriverPath()); err != nil {
		return err
	}

	// An existing service is stopped and re-created so a stale copy cannot
	// shadow the freshly written driver file.
	if st := driverState(); st != "" {
		if st == "running" {
			_, _ = runSC("stop", nfServiceName)
		}
		_, _ = runSC("delete", nfServiceName)
	}
	if out, err := runSC("create", nfServiceName, "type=", "kernel", "start=", "demand",
		"binPath=", `System32\drivers\`+driverFileName); err != nil {
		return fmt.Errorf("创建驱动服务失败: %s", firstLine(out))
	}
	if out, err := runSC("start", nfServiceName); err != nil {
		return fmt.Errorf("启动驱动服务失败: %s", firstLine(out))
	}
	return nil
}

func parsePort(s string) (uint16, error) {
	var n int
	if _, err := fmt.Sscanf(s, "%d", &n); err != nil {
		return 0, err
	}
	if n < 1 || n > 65535 {
		return 0, fmt.Errorf("端口越界: %d", n)
	}
	return uint16(n), nil
}
