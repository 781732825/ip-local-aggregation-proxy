package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"math/rand"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"ipproxy/internal/admin"
	"ipproxy/internal/applog"
	"ipproxy/internal/config"
	"ipproxy/internal/dialer"
	"ipproxy/internal/entry"
	"ipproxy/internal/fixed"
	"ipproxy/internal/hijack"
	"ipproxy/internal/pool"
	"ipproxy/internal/probe"
	"ipproxy/internal/source"
	"ipproxy/internal/stat"
	"ipproxy/internal/store"
	"ipproxy/internal/vlock"
)

// version is bumped whenever the shipped feature set changes. 3.0.0 moves settings
// into SQLite, adds the fixed pool and drops the service mode.
const version = "3.0.0"

// Data file names, all inside the data directory (the executable's folder by
// default).
const (
	dbFileName   = "ipproxy.db"
	lockFileName = "ipproxy.lock"
)

type options struct {
	dataDir       string
	listenAdmin   string
	resetPassword bool
	selftest      bool
	selftestN     int
	selftestYes   bool
	showVersion   bool
	dev           bool
}

func main() {
	opts := parseFlags()

	if opts.showVersion {
		fmt.Printf("ipproxy %s (%s/%s, go)\n", version, runtime.GOOS, runtime.GOARCH)
		return
	}

	dataDir, err := resolveDataDir(opts.dataDir)
	if err != nil {
		fatal("无法确定数据目录", err)
	}
	if err := store.WritableDir(dataDir); err != nil {
		fatal("数据目录不可写", err)
	}

	lock, err := vlock.Acquire(filepath.Join(dataDir, lockFileName), os.Getpid())
	if err != nil {
		if errors.Is(err, vlock.ErrAlreadyRunning) {
			fmt.Fprintf(os.Stderr, "已有实例在运行（%s 被占用）。\n"+
				"如果确认没有其它实例，删掉这个文件后重试。\n", filepath.Join(dataDir, lockFileName))
			os.Exit(1)
		}
		fatal("获取实例锁失败", err)
	}
	defer lock.Release()

	st, err := store.Open(filepath.Join(dataDir, dbFileName))
	if err != nil {
		fatal("打开数据库失败", err)
	}
	defer st.Close()

	if opts.resetPassword {
		os.Exit(resetAdminPassword(st))
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if opts.selftest {
		os.Exit(runSelftest(ctx, st, opts))
	}

	setup, err := st.IsSetup()
	if err != nil {
		fatal("读取初始化状态失败", err)
	}

	if !setup {
		// The wizard runs in this process and hands the completed config straight
		// to the service loop, so the operator never has to relaunch.
		lg := applog.New(applog.Options{
			Level: "info", Dir: filepath.Join(dataDir, "logs"),
			MaxSizeMB: 16, MaxFiles: 3, RingLines: 2000, Console: true,
		})
		cfgCh := make(chan *config.Config, 1)
		boot := admin.NewBootstrap(st, lg.Logger, func(cfg *config.Config) error {
			cfgCh <- cfg
			return nil
		})
		boot.SetListen(opts.listenAdmin)

		bootDone := make(chan error, 1)
		go func() { bootDone <- boot.Serve(ctx) }()

		select {
		case <-ctx.Done():
			return
		case err := <-bootDone:
			if err != nil {
				lg.Close()
				fatal("引导页运行失败", err)
			}
			return
		case cfg := <-cfgCh:
			// The wizard server is still holding its port; the real console may want
			// the same one, so it must be released before run() binds. The sleep is
			// only a grace period for the socket to actually close -- Shutdown does
			// the real work, and without it a saved 0.0.0.0:9000 would fail to bind
			// with "address already in use" one moment after being accepted.
			boot.Shutdown()
			time.Sleep(150 * time.Millisecond)
			lg.Close()
			lg2 := applog.New(applog.Options{
				Level: cfg.Logging.Level, Dir: logDirFor(dataDir, cfg),
				MaxSizeMB: cfg.Logging.MaxSizeMB, MaxFiles: cfg.Logging.MaxFiles,
				RingLines: cfg.Logging.RingLines, Console: true,
			})
			if err := run(ctx, st, dataDir, cfg, lg2, opts.dev); err != nil {
				fatal("运行失败", err)
			}
			fmt.Println("已退出")
			return
		}
	}

	cfg := config.Default()
	found, err := st.LoadSettings(cfg)
	if err != nil {
		fatal("读取设置失败", err)
	}
	if !found {
		// setup_done is set but the settings row is gone (hand-edited database).
		// Starting with defaults would bind addresses nobody chose, so say so.
		fatal("数据库状态异常", errors.New("初始化标记为已完成，但设置内容缺失；请删除 ipproxy.db 重新初始化"))
	}
	cfg.Normalize()

	if opts.listenAdmin != "" {
		cfg.Server.Admin.Listen = opts.listenAdmin
	}

	// Refresh the derived password flag before the startup validation. Without
	// this, config.Validate's "non-loopback console needs a password" rule reads
	// a flag that is always false and refuses to start a panel that is in fact
	// password-protected.
	if err := admin.SyncAdminPasswordState(st, cfg); err != nil {
		// Fail loudly rather than guess: assuming "no password" refuses a good
		// start, assuming "has password" could expose a passwordless panel.
		fatal("读取面板密码状态失败", err)
	}

	lg := applog.New(applog.Options{
		Level: cfg.Logging.Level, Dir: logDirFor(dataDir, cfg),
		MaxSizeMB: cfg.Logging.MaxSizeMB, MaxFiles: cfg.Logging.MaxFiles,
		RingLines: cfg.Logging.RingLines, Console: true,
	})
	// Settings are the authority for name rules (that is what the driver is built
	// from), so mirror them into the rule table once at startup. Without this, a
	// database whose two stores drifted would start the driver on one list while the
	// rules page showed the other, and the first edit made from that page would push
	// the stale list back over the live config.
	if err := st.ReplaceNameRules(nameRulesOf(cfg)); err != nil {
		// Non-fatal: the driver still gets the right rules from cfg. Say so rather
		// than failing a start over a display inconsistency.
		lg.Warn("劫持规则表同步失败（驱动仍按设置生效，规则页可能显示旧值）", "err", err.Error())
	}
	if err := run(ctx, st, dataDir, cfg, lg, opts.dev); err != nil {
		fatal("运行失败", err)
	}
	fmt.Println("已退出")
}

func parseFlags() options {
	var o options
	flag.StringVar(&o.dataDir, "data", "", "数据目录（默认：程序所在目录）")
	flag.StringVar(&o.listenAdmin, "listen-admin", "", "本次运行临时覆盖面板监听地址（例如 127.0.0.1:9000）")
	flag.BoolVar(&o.resetPassword, "reset-admin-password", false, "重设面板密码后退出")
	flag.BoolVar(&o.selftest, "selftest", false, "真实拨号自检：验证提取与上游可用性（会计费，需配 --yes）")
	flag.IntVar(&o.selftestN, "n", 2, "自检时每个源提取的 IP 数量")
	flag.BoolVar(&o.selftestYes, "yes", false, "确认自检会计费")
	flag.BoolVar(&o.showVersion, "version", false, "打印版本")
	flag.BoolVar(&o.dev, "dev", false,
		"开发模式：额外排除 node.exe 等宿主进程，避免劫持到正在运行本程序的会话")
	flag.Parse()
	return o
}

// resolveDataDir decides where the database, logs and fixed-proxy file live.
//
// Default is next to the executable, not the working directory: the program is meant
// to be run from a folder (a double-click, a shortcut, a scheduled task), and the
// working directory in those cases is unpredictable. Putting the data where the exe
// is means "copy the folder" is a complete backup and "delete the folder" is a
// complete uninstall.
func resolveDataDir(explicit string) (string, error) {
	if explicit != "" {
		abs, err := filepath.Abs(explicit)
		if err != nil {
			return "", err
		}
		if err := os.MkdirAll(abs, 0o755); err != nil {
			return "", fmt.Errorf("无法创建 %s: %w", abs, err)
		}
		return abs, nil
	}
	exe, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("无法定位自身可执行文件: %w", err)
	}
	exe, err = filepath.Abs(exe)
	if err != nil {
		return "", err
	}
	return filepath.Dir(exe), nil
}

func logDirFor(dataDir string, cfg *config.Config) string {
	if cfg.Logging.Dir == "" {
		return filepath.Join(dataDir, "logs")
	}
	if filepath.IsAbs(cfg.Logging.Dir) {
		return cfg.Logging.Dir
	}
	return filepath.Join(dataDir, cfg.Logging.Dir)
}

func fatal(msg string, err error) {
	fmt.Fprintf(os.Stderr, "%s: %v\n", msg, err)
	os.Exit(1)
}

// resetAdminPassword is the lockout escape hatch.
//
// Without it, an operator who forgets the console password has no path back except
// deleting the database -- which discards the fixed pool metadata and every setting.
func resetAdminPassword(st *store.Store) int {
	fmt.Print("新的面板密码（直接回车取消）: ")
	r := bufio.NewReader(os.Stdin)
	line, err := r.ReadString('\n')
	if err != nil && line == "" {
		fmt.Fprintln(os.Stderr, "读取失败:", err)
		return 1
	}
	pw := strings.TrimSpace(line)
	if pw == "" {
		fmt.Println("已取消")
		return 0
	}
	// Same minimum as the panel and the wizard, so the three paths cannot disagree.
	if len(pw) < 6 {
		fmt.Fprintln(os.Stderr, "密码至少 6 位")
		return 1
	}
	if err := st.Auth().SetPassword("admin", pw); err != nil {
		fmt.Fprintln(os.Stderr, "设置密码失败:", err)
		return 1
	}
	fmt.Println("面板密码已更新，所有已登录会话已失效。")
	return 0
}

// appRuntime holds the pieces that can be hot-swapped within one process lifetime.
type appRuntime struct {
	dataDir string
	st      *store.Store
	fx      *fixed.Store
	chk     *fixed.Checker

	log    *applog.Logger
	pool   *pool.Pool
	dialer *dialer.Dialer
	hijack *hijack.Manager
	prober *probe.Prober
	stats  *stat.Store

	httpSrv        *entry.HTTPServer
	socks5Srv      *entry.Socks5Server
	transparentSrv *entry.TransparentServer

	// console is retained so the pid-rule set and the fixed-list push are reachable
	// from applySettings.
	console *admin.Console

	// devMode mirrors --dev: extra process exclusions so the session running the
	// program cannot be hijacked while developing.
	devMode bool

	// protected is this program plus its ancestor chain, resolved once at startup.
	//
	// Cached rather than recomputed because Options is rebuilt on every settings
	// save, and walking the process tree each time would put a toolhelp snapshot in
	// the middle of a settings request. The tree cannot change under a running
	// process: our own parent is fixed at exec time.
	protected []hijack.ProtectedProcess

	mu  sync.RWMutex
	cfg *config.Config

	// checkWake lets a settings save reschedule the detection timer immediately.
	//
	// The scheduler used to reset its timer only after a pass finished, so changing
	// check.interval from 10 minutes to 10 seconds took up to 10 minutes to take effect,
	// and changing it the other way ran several extra passes in between. Both are the
	// same defect as the hidden floor that was fixed earlier: a number in the settings
	// page that does not do what it says.
	//
	// Buffered depth 1 and a non-blocking send: a save that arrives while a pass is
	// already running must not stall the HTTP handler, and two saves in a row need only
	// one wakeup.
	checkWake chan struct{}

	// checkNextAt is when the scheduler will next run, as unix nanoseconds. Zero means
	// "not armed yet".
	//
	// Recorded because the interval is derived (floor, jitter) and reschedules on every
	// relevant save, so neither the settings page nor the operator can work out when the
	// next pass actually is. Without it, "I changed the interval" is unverifiable from
	// outside the process -- which is exactly how the scheduler kept its old timing for
	// up to a full interval after a save.
	checkNextAt atomic.Int64

	// bootCfg is the configuration the running components were built from at
	// process start. It never changes.
	//
	// need_restart was computed against the previous save instead of against this,
	// so a field that needs a restart reported it only once. Saving the same value
	// again compared the already-updated in-memory config, saw no change, and the
	// panel answered 「全部设置已生效」 while the runtime was still on the boot value --
	// measurably: enable transparent hijacking, save, press save again, and the
	// panel stops mentioning the restart while the driver is still stopped.
	//
	// A restart-needing field keeps needing one until the process restarts, so the
	// comparison has to be against something that does not move.
	bootCfg *config.Config
}

// Config returns the live configuration.
func (rt *appRuntime) Config() *config.Config {
	rt.mu.RLock()
	defer rt.mu.RUnlock()
	return rt.cfg
}

// adminDeps is the only place the panel's dependencies are wired.
func (rt *appRuntime) adminDeps() admin.Deps {
	return admin.Deps{
		Cfg:    rt.Config,
		Hijack: rt.hijack,
		Probe:  rt.prober,
		Stats:  rt.stats,
		Apply:  rt.applySettings,

		NextCheckAt: rt.NextCheckAt,
	}
}

// hijackOptions builds driver options from the live config plus the transient PID
// rules.
//
// The PID half is delegated to rt.pidRules so the server's own settings path
// (Server.hijackOptionsOf) cannot drift from this one. Two hand-assembled copies of
// this existed; the last time that happened the panel silently lost a field.
func (rt *appRuntime) hijackOptions(cfg *config.Config) hijack.Options {
	opts := hijack.OptionsFromConfigMode(cfg, rt.pidRules(), uint32(os.Getpid()), rt.devMode)
	// Overwrite the freshly walked chain with the one resolved at startup: same
	// content, one fewer snapshot per save. Recomputing here would also make the
	// protection silently degrade if the walk ever failed mid-session -- a
	// disappeared protection is exactly the failure mode this field exists to remove.
	if len(rt.protected) > 0 {
		opts.Protected = rt.protected
	}
	return opts
}

// pidRules returns the transient PID rules, or an empty set when the console is not
// built (self-test, tests).
func (rt *appRuntime) pidRules() hijack.Rules {
	if rt.console == nil {
		return hijack.Rules{}
	}
	inc, exc := rt.console.Pids().Snapshot()
	return hijack.Rules{IncludePIDs: inc, ExcludePIDs: exc}
}

func run(ctx context.Context, st *store.Store, dataDir string, cfg *config.Config, lg *applog.Logger, devMode bool) error {
	defer lg.Close()

	lg.Info("IPProxy 启动", "version", version, "data", dataDir, "db", st.Path())
	for _, w := range cfg.Warnings() {
		lg.Warn("配置提示: " + w)
	}
	for _, s := range cfg.EnabledSources() {
		lg.Info("提取源", "name", s.Name, "scheme", s.Scheme, "url", source.Redact(s.URL))
	}

	srcs, err := source.Compile(cfg.Sources)
	if err != nil {
		// A bad source must not stop the program when the fixed pool can still serve
		// traffic. Report it and continue with an empty dynamic source list.
		lg.Error("提取源编译失败，动态池将不可用", "err", err.Error())
		srcs = nil
	}

	pl := pool.New(cfg.Pool, cfg.Cost, srcs, lg.Logger)
	pl.SetRefresh(cfg.Refresh.Mode, cfg.Refresh.GenerationTTL.Duration,
		cfg.Refresh.PrefetchLead.Duration, cfg.Refresh.StrictWaitTimeout.Duration)
	pl.SetMode(cfg.PoolMode)
	pl.Start()
	defer pl.Stop()

	// fixed.flush_interval was a stored setting that nothing read: the interval was a
	// literal here, so changing it in the panel wrote a number that had no effect and
	// no restart notice either. The setting is the one that is configurable, so it is
	// the one that wins.
	fx, err := fixed.NewStore(filepath.Join(dataDir, fixed.FileName),
		cfg.Fixed.FlushInterval.Duration, lg.Logger)
	if err != nil {
		lg.Error("固定代理池文件读取失败，固定池将为空", "err", err.Error())
	}
	if fx != nil {
		fx.Start()
		defer fx.Stop()
	}
	chk := fixed.NewChecker()
	console := admin.NewConsole(st, fx, chk, admin.NewPidRules())
	console.SetLogger(lg)

	stt := stat.New(cfg.Stats.RetainMinutes, cfg.Stats.Persist, lg.Logger)
	// The stats file belongs in the data directory like everything else.
	//
	// It used to be hard-coded to %ProgramData%\ipproxy\stats.json, which broke the
	// one promise the README makes about layout: "copy the folder is a complete backup,
	// delete the folder is a complete uninstall". A --data D:\x run still wrote a file
	// to the system drive, and deleting the program's folder left it there.
	stt.SetPath(filepath.Join(dataDir, "stats.json"))
	if err := stt.Load(); err != nil {
		lg.Warn("统计文件读取失败，将从零开始", "err", err.Error())
	}
	prober := probe.New(probe.Mode(cfg.Probe.Mode), cfg.Probe.Timeout.Duration, cfg.Probe.Concurrency)
	dl := dialer.New(cfg.Dial, pl, lg.Logger)

	rt := &appRuntime{
		dataDir: dataDir, st: st, fx: fx, chk: chk, console: console,
		log: lg, pool: pl, dialer: dl, hijack: hijack.NewManager(),
		prober: prober, stats: stt, cfg: cfg, bootCfg: cfg.CloneForPatch(), devMode: devMode,
		checkWake: make(chan struct{}, 1),
		// Resolved once, from the live process tree. See appRuntime.protected.
		protected: hijack.ResolveProtected(uint32(os.Getpid())),
	}
	if names := protectedNames(rt.protected); len(names) > 0 {
		lg.Info("始终不劫持的进程（本程序及其上级）", "count", len(rt.protected),
			"names", names)
	}

	// Push the fixed pool in before the first request so fixed_first does not have to
	// fall back to a paid dynamic lease at startup.
	rt.pushFixed()
	if fx != nil {
		lg.Info("固定代理池已加载", "count", len(fx.List()), "file", fx.Path())
		// An external edit to fixed_proxies.txt must reach the pool, not just the
		// table. Without this the file is re-read into memory and the panel shows the
		// new addresses while the proxy path keeps using the old set until restart --
		// which is the same failure the reload exists to fix, one layer down.
		fx.OnReload = func() { rt.onFixedReload() }
	}

	// Warm the dynamic pool only when the mode actually uses it. Warming in
	// fixed_only would spend a billed lease the operator switched off.
	if cfg.NeedsDynamicPool() {
		warmCtx, cancelWarm := context.WithTimeout(ctx, 12*time.Second)
		if err := pl.ForceRefill(warmCtx); err != nil {
			lg.Warn("首次提取失败（将在后台继续重试）", "err", err.Error())
		}
		cancelWarm()
	}

	var wg sync.WaitGroup
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	start := func(name string, fn func() error) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := fn(); err != nil && !errors.Is(err, context.Canceled) {
				lg.Error(name+" 异常退出", "err", err.Error())
			}
		}()
	}

	// One reporter for all three entries. It feeds the time series the panel charts and
	// the per-process table on the hijack page -- both of which were permanently zero
	// because nothing ever called stat.Store's recording methods. See entry.EntryStats.
	statsHook := func(name, dst string, st entry.TunnelStats) {
		stt.NoteProcess(name, dst, st.Reason != "", 0)
		stt.AddBytes(st.Up, st.Down)
	}

	if cfg.Server.HTTP.Enabled {
		srv := entry.NewHTTPServer(cfg.Server, dl, pl, cfg.Pool, lg.Logger)
		srv.SetStatsHook(statsHook)
		rt.httpSrv = srv
		start("HTTP 入口", func() error { return srv.Serve(runCtx) })
	}
	if cfg.Server.Socks5.Enabled {
		srv := entry.NewSocks5Server(cfg.Server, dl, pl, cfg.Pool, lg.Logger)
		srv.SetStatsHook(statsHook)
		rt.socks5Srv = srv
		start("SOCKS5 入口", func() error { return srv.Serve(runCtx) })
	}
	if cfg.Transparent.Enabled {
		tsrv := entry.NewTransparentServerFromConfig(dl, pl, lg.Logger, *cfg,
			entry.TunnelTimeouts{
				Idle:      cfg.Pool.TunnelIdle.Duration,
				FirstByte: cfg.Pool.TunnelFirstByte.Duration,
				Stall:     cfg.Pool.TunnelStall.Duration,
			})
		tsrv.SetStatsHook(statsHook)
		rt.transparentSrv = tsrv

		rt.hijack.SetHandler(func(ctx context.Context, conn net.Conn, t hijack.Target) {
			ck := "tun:" + t.ProcessName
			tsrv.ServeConn(ctx, conn, t.Addr, ck)
		})
		opts := rt.hijackOptions(cfg)
		if err := rt.hijack.Start(runCtx, cfg.Transparent.Driver, opts); err != nil {
			lg.Error("透明劫持启动失败（代理功能不受影响）",
				"driver", cfg.Transparent.Driver, "err", err.Error())
		} else {
			name, state, reason := rt.hijack.Status()
			lg.Info("透明劫持已启用", "driver", name, "state", string(state), "detail", reason,
				"include_names", cfg.Transparent.IncludeNames)
		}
		defer rt.hijack.Stop()
	} else if len(cfg.Transparent.IncludeNames) > 0 {
		lg.Warn("已配置 include 规则但 transparent.enabled=false，不会劫持任何连接")
	}

	// Wire the console's callbacks before serving: the first request can arrive the
	// moment the listener is up, and a nil callback would answer 503 for a settings
	// change that actually worked.
	console.Configure(
		rt.Config,
		rt.applyNameRules,
		rt.reapplyDriver,
		rt.pushFixedSilently,
		rt.applyPoolMode,
	)

	// A fixed proxy that keeps failing on the data path gets a second opinion from the
	// checker.
	//
	// Only the pool can observe data-path failures and only the console can probe, so
	// the two have to be connected explicitly. Without this the pool retires a proxy
	// that may be perfectly good -- failure through this gateway is ambiguous between
	// "the proxy is dead" and "the target refuses it", and only a probe from outside
	// the failing request can tell them apart.
	pl.SetSuspectHandler(func(poolKey, addr, scheme string) {
		if console.VerifyFixed(poolKey) {
			return
		}
		// No verdict was reached (checker busy, address gone from the file, metadata
		// unreadable). Leaving the pool's own verdict in place is right: it acted on
		// what it saw, and a failed verification is not a reason to overrule it.
		lg.Debug("固定代理复核未进行", "key", poolKey, "addr", addr, "scheme", scheme)
	})

	if cfg.Server.Admin.Enabled {
		srv := admin.New(cfg.Server, pl, dl, lg, func() error { return nil })
		srv.Attach(rt.adminDeps())
		srv.WithConsole(console)
		srv.SetDevMode(devMode)
		start("管理面板", func() error { return srv.Serve(runCtx) })
	}

	start("统计落盘", func() error { return stt.Run(runCtx, &poolCounters{pl: pl}) })
	start("提取状态落盘", func() error { return rt.runFetchStatusSync(runCtx) })
	start("回收站清理", func() error { return rt.runRecyclePurge(runCtx) })
	start("检测调度", func() error { return rt.runCheckScheduler(runCtx) })

	printBanner(cfg)

	<-ctx.Done()
	cancel()
	wg.Wait()
	lg.Info("IPProxy 已停止")
	return nil
}

// nameRulesOf converts the config's name lists into rule rows.
//
// One conversion, used by both the startup sync and the settings handler: two
// hand-written loops over the same two slices is how they drift apart.
func nameRulesOf(cfg *config.Config) []store.Rule {
	out := make([]store.Rule, 0, len(cfg.Transparent.IncludeNames)+len(cfg.Transparent.ExcludeNames))
	for _, n := range cfg.Transparent.IncludeNames {
		out = append(out, store.Rule{Kind: store.RuleByName, Pattern: n, Action: store.ActionInclude})
	}
	for _, n := range cfg.Transparent.ExcludeNames {
		out = append(out, store.Rule{Kind: store.RuleByName, Pattern: n, Action: store.ActionExclude})
	}
	return out
}

// applyNameRules writes persisted name rules into the live config and pushes them to
// the driver.
//
// Not atomic with the database write on purpose: if the driver update fails, the rule
// is still saved and the operator learns the driver did not take it. The alternative
// -- rolling back the database -- would make a transient driver error lose a rule the
// operator typed.
func (rt *appRuntime) applyNameRules(include, exclude []string) error {
	rt.mu.Lock()
	cfg := rt.cfg.CloneForPatch()
	cfg.Transparent.IncludeNames = include
	cfg.Transparent.ExcludeNames = exclude
	cfg.Normalize()
	rt.cfg = cfg
	rt.mu.Unlock()

	// Persist so a restart keeps the rule. Settings are the whole config in one row,
	// so this is a full save rather than a section update.
	if err := rt.st.SaveSettings(cfg); err != nil {
		return fmt.Errorf("规则已写入配置但保存设置失败: %w", err)
	}
	// Keep the rule table in step as well: GET /api/rules reads it, so skipping this
	// leaves the page showing a list the driver is not enforcing.
	if err := rt.st.ReplaceNameRules(nameRulesOf(cfg)); err != nil {
		return fmt.Errorf("规则已生效但写入规则表失败: %w", err)
	}
	if err := rt.reapplyDriver(); err != nil {
		return err
	}
	return nil
}

// reapplyDriver pushes the current rules into a running driver.
func (rt *appRuntime) reapplyDriver() error {
	cfg := rt.Config()
	if rt.hijack == nil {
		return nil
	}
	if _, state, _ := rt.hijack.Status(); state != hijack.StateRunning {
		// Not an error: the operator may be editing rules with the driver stopped.
		// The next Start picks them up.
		return nil
	}
	return rt.hijack.Reconfigure(rt.hijackOptions(cfg))
}

// pushFixed rebuilds the pool's fixed entries from the file plus metadata.
func (rt *appRuntime) pushFixed() {
	if rt.pool == nil || rt.console == nil {
		return
	}
	rt.pool.SetFixed(rt.console.FixedList())
}

func (rt *appRuntime) pushFixedSilently() { rt.pushFixed() }

// onFixedReload runs after the fixed file was re-read because of an external edit.
//
// Two jobs, in this order:
//
//  1. prune metadata rows whose address no longer exists in the file. Deleting a line
//     by hand is documented as "彻底删除该代理", and leaving its enabled/disabled row
//     behind would resurrect it with a stale state if that address is imported again
//     later.
//  2. rebuild the pool's fixed view so the change takes effect without a restart.
func (rt *appRuntime) onFixedReload() {
	if rt.fx == nil || rt.st == nil {
		return
	}
	live := make(map[string]struct{}, len(rt.fx.List()))
	for _, p := range rt.fx.List() {
		live[strings.ToLower(p.Key())] = struct{}{}
	}
	if n, err := rt.st.PruneOrphans(live); err != nil {
		rt.log.Warn("清理孤立固定代理记录失败", "err", err.Error())
	} else if n > 0 {
		rt.log.Info("已清理文件中不再存在的固定代理记录", "count", n)
	}
	rt.pushFixed()
}

// applyPoolMode records the mode so a restart keeps it.
func (rt *appRuntime) applyPoolMode(mode string) {
	rt.mu.Lock()
	cfg := rt.cfg.CloneForPatch()
	cfg.PoolMode = mode
	rt.cfg = cfg
	rt.mu.Unlock()
	if err := rt.st.SaveSettings(cfg); err != nil {
		rt.log.Warn("池模式已生效但写入设置失败，重启后会还原", "err", err.Error())
	}
}

// runRecyclePurge deletes fixed proxies that have been parked longer than the
// configured retention.
//
// It runs on its own slow timer rather than inside the check scheduler: the recycle
// bin does not depend on probing, and tying deletion to a check pass would mean
// entries stay in the bin (and keep a removed-but-listed proxy around) whenever the
// scheduler is disabled.
func (rt *appRuntime) runRecyclePurge(ctx context.Context) error {
	// Hourly is fine: the retention unit is hours, and the first pass waits a minute
	// so a just-started program is not doing deletes before its listeners are up.
	timer := time.NewTimer(time.Minute)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-timer.C:
		}
		cfg := rt.Config()
		if rt.console != nil {
			n, err := rt.console.PurgeExpiredRecycleBin(cfg.Fixed.RecycleRetention.Duration)
			if err != nil {
				rt.log.Warn("回收站清理失败", "err", err.Error())
			} else if n > 0 {
				rt.log.Info("回收站已清理过期条目", "count", n,
					"retention", cfg.Fixed.RecycleRetention.Duration)
				rt.pushFixed()
			}
		}
		timer.Reset(time.Hour)
	}
}

// runFetchStatusSync copies the pool's "last extraction" state into the persisted
// counters.
//
// stat.Store.SetFetchStatus existed, was documented as "exists to seed the persisted
// copy so a restart does not blank the panel's last extraction panel", and had no
// caller -- so after a restart the overview showed an empty last_fetch_at until the
// first refill completed, which on a fixed_only install is never.
//
// Polled rather than pushed: the pool already exposes the values in its snapshot, and a
// callback from the refill path would run on whichever goroutine did the fetch.
func (rt *appRuntime) runFetchStatusSync(ctx context.Context) error {
	t := time.NewTicker(15 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
		if rt.stats == nil || rt.pool == nil {
			continue
		}
		c := rt.pool.Snapshot().Counters
		if c.LastFetchAt == "" {
			continue
		}
		// LastFetchAt is a wall-clock time-of-day string ("15:04:05"), not a date, so
		// it is re-anchored to today. Storing the raw value would make a file written
		// yesterday look like it was written at the same second today.
		at := time.Now()
		if parsed, err := time.ParseInLocation("15:04:05", c.LastFetchAt, time.Local); err == nil {
			at = time.Date(at.Year(), at.Month(), at.Day(),
				parsed.Hour(), parsed.Minute(), parsed.Second(), 0, time.Local)
		}
		rt.stats.SetFetchStatus(at, c.LastFetchErr)
	}
}

// NextCheckAt reports when the detection scheduler will next run, or the zero time.
func (rt *appRuntime) NextCheckAt() time.Time {
	if v := rt.checkNextAt.Load(); v != 0 {
		return time.Unix(0, v)
	}
	return time.Time{}
}

// armCheck records and schedules the next pass.
func (rt *appRuntime) armCheck(timer *time.Timer, d time.Duration) {
	rt.checkNextAt.Store(time.Now().Add(d).UnixNano())
	timer.Reset(d)
}

// runCheckScheduler drives the periodic fixed-pool check.
func (rt *appRuntime) runCheckScheduler(ctx context.Context) error {
	// A first pass shortly after start, then the configured interval. Detecting on
	// startup matters because the machine may have been off for days.
	timer := time.NewTimer(30 * time.Second)
	defer timer.Stop()
	rt.checkNextAt.Store(time.Now().Add(30 * time.Second).UnixNano())
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-timer.C:
		case <-rt.checkWake:
			// A save changed check.interval (or the check settings generally). Reschedule
			// without running a pass: the pass is due on the NEW interval, and running one
			// now would make "save" and "detect" look like the same action.
			//
			// Stop then drain before Reset: Reset on an already-fired timer leaves the old
			// value in the channel, so the next loop iteration would fire immediately and
			// the schedule would drift towards "always".
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			next := checkInterval(rt.Config())
			rt.armCheck(timer, next)
			rt.log.Info("检测间隔已按新设置重排", "next_in", next.String())
			continue
		}
		cfg := rt.Config()
		if cfg.Check.Enabled && rt.fx != nil && len(rt.fx.List()) > 0 {
			if !rt.chk.Running() {
				targets := rt.checkTargets(cfg)
				if len(targets) > 0 {
					go rt.console.RunScheduledCheck(targets)
				}
			}
		}
		rt.armCheck(timer, checkInterval(cfg))
	}
}

// checkInterval computes the wait before the next scheduled pass.
//
// Extracted so the arithmetic can be tested without a running scheduler, and because it
// had a real defect: jitter was applied twice, once before the floor and once after. A
// 30s interval with 30s of jitter could land at 0s, get raised to the 60s floor, and then
// be jittered again -- a pass that reported 30 seconds and ran at a random 30-90. The
// floor now comes first, on the configured value, and jitter is applied once inside it.
//
// The floor itself comes from check.min_interval. It used to be a literal minute, which
// meant an operator who set 10 seconds got 60 with no indication their number was
// ignored: the setting appeared to work and the behaviour never changed.
func checkInterval(cfg *config.Config) time.Duration {
	if cfg == nil {
		return 10 * time.Minute
	}
	interval := cfg.Check.Interval.Duration
	if interval <= 0 {
		interval = 10 * time.Minute
	}
	floor := cfg.Check.MinInterval.Duration
	if floor <= 0 {
		floor = time.Minute
	}
	if interval < floor {
		interval = floor
	}
	// Jitter only ever ADDS.
	//
	// Subtracting half the window is the obvious reading of "jitter", and it is wrong here:
	// the value being jittered is already at or above a minimum, so a negative offset pushes
	// the pass below it. With a 30s interval raised to the 60s floor and 30s of jitter, the
	// observable interval was 45-75 seconds -- the floor was not a floor. The window is
	// [floor, floor + interval/2) instead, which keeps the promise the setting makes.
	if j := cfg.Check.Jitter.Duration; j > 0 {
		if j > interval/2 {
			j = interval / 2
		}
		interval += jitterSpread(j)
	}
	return interval
}

// jitterSpread returns a value in [0, j).
func jitterSpread(j time.Duration) time.Duration {
	if j <= 0 {
		return 0
	}
	return time.Duration(rand.Int63n(int64(j)))
}

// checkTargets selects what the scheduled pass should probe.
func (rt *appRuntime) checkTargets(cfg *config.Config) []fixed.Proxy {
	metas, err := rt.st.ListFixedMeta()
	if err != nil {
		return nil
	}
	proxies := rt.fx.List()
	out := make([]fixed.Proxy, 0, len(proxies))
	for _, p := range proxies {
		m := metas[strings.ToLower(p.Key())]
		switch m.State {
		case store.FixedDisabled:
			// The OPERATOR parked this one. A scheduled pass must not touch it: a
			// passing check would write state=ok and silently switch it back on.
			continue
		case store.FixedCooldown:
			// The CHECKER retired this one, so the checker gets to retry it -- after its
			// own deadline. Without this branch an automatic retirement was permanent:
			// both states were "disabled", both were skipped here, and a fixed pool
			// sourced from public proxy lists only ever lost members.
			if until := m.CooldownUntil(); until > time.Now().Unix() {
				continue
			}
			// Deadline passed: probe it. A pass re-admits it; another failure pushes
			// the next attempt out again (applyRemovalPolicy re-stamps the deadline).
			out = append(out, p)
			continue
		case store.FixedRemoved:
			// The recycle bin is an explicit re-admission decision, not a schedule.
			continue
		}
		if !cfg.Check.RetestValid && m.CheckedAt > 0 {
			// Only entries whose health is unknown or stale-in-a-bad-way are worth
			// a request once they are known good.
			if m.FailsInRow > 0 {
				out = append(out, p)
			}
			continue
		}
		out = append(out, p)
	}
	return out
}

func printBanner(cfg *config.Config) {
	fmt.Printf("\nIPProxy %s —— 短效代理池转发网关\n", version)
	if cfg.Server.HTTP.Enabled {
		fmt.Printf("  HTTP   代理 : http://%s\n", cfg.Server.HTTP.Listen)
	}
	if cfg.Server.Socks5.Enabled {
		fmt.Printf("  SOCKS5 代理 : socks5://%s\n", cfg.Server.Socks5.Listen)
	}
	if cfg.Server.Admin.Enabled {
		url := "http://" + cfg.Server.Admin.Listen + "/"
		if !admin.IsLoopbackListen(cfg.Server.Admin.Listen) {
			url = "http://" + cfg.Server.Admin.Listen + "/（需要密码登录）"
		}
		fmt.Printf("  管理面板   : %s\n", url)
	}
	fmt.Printf("  池模式     : %s | 轮换 %s | 预算 %s（单次 %s）\n",
		poolModeText(cfg.PoolMode), cfg.Pool.Rotation,
		cfg.Dial.TotalTimeout.Duration, cfg.Dial.AttemptTimeout.Duration)
	// The strategy decides whether those attempts may overlap, which changes both the
	// cost and whether an origin sees duplicate requests. Printing max_attempts alone
	// implied the hedge behaviour unconditionally.
	if cfg.Dial.Strategy == config.StrategySequential {
		fmt.Printf("  拨号方式   : 顺序（同一时刻只用一个上游，最多尝试 %d 次）\n", cfg.Dial.MaxAttempts)
	} else {
		fmt.Printf("  拨号方式   : 并发择优（静默 %s 后并行下一个，最多 %d 个）\n",
			cfg.Dial.HedgeDelay.Duration, cfg.Dial.MaxAttempts)
	}
	fmt.Printf("  Ctrl+C 退出\n\n")
}

func poolModeText(m string) string {
	switch m {
	case config.PoolModeFixedFirst:
		return "固定优先"
	case config.PoolModeDynamicFirst:
		return "动态优先"
	case config.PoolModeFixedOnly:
		return "仅固定"
	case config.PoolModeDynamicOnly:
		return "仅动态"
	}
	return m
}

// poolCounters adapts *pool.Pool to stat.CounterSource without either package
// importing the other.
type poolCounters struct{ pl *pool.Pool }

func (p *poolCounters) Counters() stat.Counters {
	c := p.pl.Counters()
	return stat.Counters{
		LeasesTotal: c.LeasesTotal,
		Success:     c.Success,
		Fail:        c.Fail,
		P50DialMs:   c.P50DialMs,
	}
}

// applySettings persists and hot-applies a validated config. Anything that cannot
// change without a restart is reported back so the panel can tell the operator.
func (rt *appRuntime) applySettings(cfg *config.Config) []string {
	rt.mu.Lock()
	old := rt.cfg
	rt.cfg = cfg
	rt.mu.Unlock()

	if err := rt.st.SaveSettings(cfg); err != nil {
		rt.log.Error("设置已应用但写入数据库失败，重启后会丢失", "err", err.Error())
	} else {
		rt.log.Info("设置已写入数据库")
	}

	needRestart := rt.pushSettings(old, cfg)

	rt.log.Info("配置已应用",
		"pool_mode", cfg.PoolMode,
		"rotation", cfg.Pool.Rotation,
		"need_restart", needRestart)
	return needRestart
}

// pushSettings applies every hot-swappable setting to the component that owns it and
// returns the fields that genuinely need a restart.
//
// Listing a field in the UI without doing this is exactly how the panel used to
// report "全部设置已生效" while the pool kept using the old values.
func (rt *appRuntime) pushSettings(old, cfg *config.Config) []string {
	var needRestart []string

	// Reschedule the detection timer when anything that shapes its interval changed.
	//
	// Compared field by field rather than "always wake": a wake resets the timer to a
	// full interval, so waking on every unrelated save would postpone the next scheduled
	// pass indefinitely -- a pool that never gets checked again because the operator kept
	// editing the settings page.
	if old == nil ||
		old.Check.Interval != cfg.Check.Interval ||
		old.Check.Jitter != cfg.Check.Jitter ||
		old.Check.MinInterval != cfg.Check.MinInterval {
		select {
		case rt.checkWake <- struct{}{}:
		default:
			// Already pending; one wakeup is enough.
		}
	}

	rt.pool.SetRefresh(cfg.Refresh.Mode, cfg.Refresh.GenerationTTL.Duration,
		cfg.Refresh.PrefetchLead.Duration, cfg.Refresh.StrictWaitTimeout.Duration)
	// The connection caps are hot. Retuning here rather than listing them in restartFields:
	// turning a cap down while an entry is being flooded is the exact moment the operator
	// cannot restart, and "restart to apply" would make the setting useless.
	if rt.httpSrv != nil {
		rt.httpSrv.SetConnLimit(cfg.Server.HTTP.MaxConns)
	}
	if rt.socks5Srv != nil {
		rt.socks5Srv.SetConnLimit(cfg.Server.Socks5.MaxConns)
	}
	rt.pool.Configure(cfg.Pool)
	rt.pool.SetCost(cfg.Cost)
	rt.pool.SetMode(cfg.PoolMode)
	rt.dialer.Configure(cfg.Dial)
	if rt.prober != nil {
		rt.prober.Configure(probe.Mode(cfg.Probe.Mode), cfg.Probe.Timeout.Duration)
	}
	if rt.httpSrv != nil {
		rt.httpSrv.Configure(cfg.Server, cfg.Pool)
	}
	if rt.socks5Srv != nil {
		rt.socks5Srv.Configure(cfg.Server, cfg.Pool)
	}
	if rt.transparentSrv != nil {
		rt.transparentSrv.Configure(cfg.Transparent, cfg.Pool)
	}
	if rt.stats != nil {
		rt.stats.Configure(cfg.Stats.RetainMinutes, cfg.Stats.Persist)
	}
	if rt.log != nil && cfg.Logging.Level != old.Logging.Level {
		rt.log.SetLevel(cfg.Logging.Level)
	}

	// Sources are now hot-swappable: recompiling and swapping is cheaper than asking
	// the operator to restart for a corrected URL.
	if !sameSources(old.Sources, cfg.Sources) {
		if srcs, err := source.Compile(cfg.Sources); err != nil {
			rt.log.Warn("提取源编译失败，保留旧源", "err", err.Error())
			needRestart = append(needRestart, "sources（编译失败，请检查 URL 与解析规则）")
		} else {
			rt.pool.SetSources(srcs)
			rt.log.Info("提取源已热更新", "count", len(srcs))
		}
	}

	fields := restartFields(rt.bootCfg, cfg)
	needRestart = append(needRestart, fields...)
	if rt.hijack != nil {
		// Reconfigure only when the driver's own inputs are unchanged: pushing rules
		// into a driver that a restart is about to replace is work the next start
		// discards anyway.
		//
		// Only the driver's inputs count. Testing `len(fields) > 0` here swallowed
		// whitelist edits whenever an unrelated restart field differed (changing
		// server.http.listen was enough), which is the same class of bug as the
		// panel reporting a change it did not apply.
		hijackNeedsRestart := containsString(fields, "transparent.listen") ||
			containsString(fields, "transparent.driver") ||
			containsString(fields, "transparent.enabled")
		if !hijackNeedsRestart && cfg.Transparent.Enabled {
			if err := rt.hijack.Reconfigure(rt.hijackOptions(cfg)); err != nil {
				rt.log.Warn("透明劫持规则热更新失败", "err", err.Error())
			}
		}
	}
	return needRestart
}

func sameSources(a, b []config.Source) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].Name != b[i].Name || a[i].URL != b[i].URL ||
			a[i].IsEnabled() != b[i].IsEnabled() || a[i].Scheme != b[i].Scheme {
			return false
		}
	}
	return true
}

var _ = slog.LevelInfo

// restartFields reports which settings differ from the values the running
// components were built with.
//
// Pure and side-effect free on purpose. The comparison used to be inline against
// "the config before this save", which made a restart-requiring field report itself
// exactly once: the second identical save compared against the already-updated
// in-memory value, found no difference, and the panel answered 「全部设置已生效」
// while the runtime was still on the boot value. Being a function of
// (bootCfg, cfg) makes that property testable without constructing a whole runtime.
func restartFields(boot, cfg *config.Config) []string {
	if boot == nil || cfg == nil {
		return nil
	}
	var out []string
	add := func(differs bool, name string) {
		if differs {
			out = append(out, name)
		}
	}

	add(boot.Probe.Concurrency != cfg.Probe.Concurrency, "probe.concurrency")
	add(boot.Server.HTTP.Listen != cfg.Server.HTTP.Listen, "server.http.listen")
	add(boot.Server.HTTP.Enabled != cfg.Server.HTTP.Enabled, "server.http.enabled")
	add(boot.Server.Socks5.Listen != cfg.Server.Socks5.Listen, "server.socks5.listen")
	add(boot.Server.Socks5.Enabled != cfg.Server.Socks5.Enabled, "server.socks5.enabled")
	add(boot.Server.Admin.Listen != cfg.Server.Admin.Listen, "server.admin.listen")
	add(boot.Server.Admin.Enabled != cfg.Server.Admin.Enabled, "server.admin.enabled")
	add(boot.Transparent.MaxConnections != cfg.Transparent.MaxConnections,
		"transparent.max_connections")
	add(boot.Transparent.Listen != cfg.Transparent.Listen, "transparent.listen")
	add(boot.Transparent.Driver != cfg.Transparent.Driver, "transparent.driver")
	add(boot.Transparent.Enabled != cfg.Transparent.Enabled, "transparent.enabled")
	add(boot.Logging.Dir != cfg.Logging.Dir ||
		boot.Logging.MaxSizeMB != cfg.Logging.MaxSizeMB ||
		boot.Logging.MaxFiles != cfg.Logging.MaxFiles, "logging")
	add(boot.Logging.RingLines != cfg.Logging.RingLines, "logging.ring_lines")
	// The file's checkpoint loop is created with this interval and a ticker cannot be
	// resized, so a changed value needs a new store. It used to be a literal, which
	// meant the setting did nothing and was not reported either -- the worst of both.
	add(boot.Fixed.FlushInterval != cfg.Fixed.FlushInterval, "fixed.flush_interval")
	return out
}

// protectedNames renders the protected set for the startup log line.
//
// The log is the only place this is visible when the panel is not open, and "which
// processes am I not allowed to hijack" is the first question after a rule appears
// to do nothing.
func protectedNames(list []hijack.ProtectedProcess) []string {
	out := make([]string, 0, len(list))
	for _, p := range list {
		name := p.Name
		if name == "" {
			name = "pid:" + strconv.FormatUint(uint64(p.PID), 10)
		} else {
			name = name + "(" + strconv.FormatUint(uint64(p.PID), 10) + ")"
		}
		out = append(out, name)
	}
	return out
}

// containsString reports whether list holds want.
func containsString(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}
