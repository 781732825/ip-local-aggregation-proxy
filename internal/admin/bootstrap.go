package admin

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"ipproxy/internal/config"
	"ipproxy/internal/source"
	"ipproxy/internal/store"
)

// bootstrapListen is where the wizard binds before any settings exist.
//
// A fixed address rather than a configured one: there is no configuration yet, and
// "some port the program picked" would be unfindable for exactly the users who need
// the wizard.
const bootstrapListen = "127.0.0.1:9000"

// Bootstrap serves the first-run wizard.
//
// It is a separate server rather than a branch inside the normal console for a
// reason that shows up in the panel's own security model: the real console can be
// bound to the LAN and then requires a login. The wizard cannot require one (there
// is no password yet), so it must be reachable only from loopback and must exist
// only until setup completes.
type Bootstrap struct {
	st  *store.Store
	log *slog.Logger
	// done is invoked after the settings are committed. It runs in the same process;
	// the wizard does not ask the user to restart.
	done func(cfg *config.Config) error

	listen string
	// mu guards cancel, which Shutdown uses to release the listener's port.
	mu     sync.Mutex
	cancel func()
}

// NewBootstrap builds the wizard.
func NewBootstrap(st *store.Store, log *slog.Logger, done func(*config.Config) error) *Bootstrap {
	return &Bootstrap{st: st, log: log, done: done, listen: bootstrapListen}
}

// SetListen overrides the wizard address, for --listen-admin.
func (b *Bootstrap) SetListen(addr string) {
	if addr != "" {
		b.listen = addr
	}
}

// setupState is what the wizard renders.
type setupState struct {
	Done          bool   `json:"done"`
	DataDir       string `json:"data_dir"`
	DefaultHTTP   string `json:"default_http"`
	DefaultSocks5 string `json:"default_socks5"`
	DefaultAdmin  string `json:"default_admin"`
	Listen        string `json:"listen"`
}

// setupApply is the wizard's submission.
type setupApply struct {
	HTTPListen   string `json:"http_listen"`
	Socks5Listen string `json:"socks5_listen"`
	AdminListen  string `json:"admin_listen"`
	// Password is optional only when the console stays on loopback; the handler
	// enforces that pairing itself so a non-loopback console can never be created
	// without one.
	Password string `json:"password"`
	SniSniff *bool  `json:"sni_sniff"`

	// The first extraction source, optional but strongly prompted for.
	//
	// Without one the wizard produces a working process with no way to obtain an
	// upstream: the default pool_mode is fixed_first, the fixed pool is empty, and no
	// source exists. The proxy would accept connections and fail every one of them, and
	// the only hint was a startup warning printed after the wizard had already
	// congratulated the operator. Letting the source be created here means the first
	// run ends with something that works.
	Source *setupSource `json:"source"`
	// SkipSource records that the operator deliberately finished without a source.
	//
	// Not used to reject the request (a fixed-pool-only setup is legitimate), but it does
	// change the response: telling someone "no extraction source configured" after they
	// ticked "I know" is noise, and noise is what makes real warnings get ignored.
	SkipSource bool `json:"skip_source"`
}

// setupSource is the wizard's extraction source. Only the generic shape is offered:
// every provider this program supports is a URL that returns a proxy list, and a
// type-specific form would be a field that must be kept in step with source.Compile.
type setupSource struct {
	Name   string `json:"name"`
	URL    string `json:"url"`
	Scheme string `json:"scheme"`
}

// Serve runs the wizard until ctx ends or setup completes.
//
// The listener is closed as soon as setup succeeds, in the same process. Restarting
// would be safer for state but is a terrible first experience: the operator has just
// typed the address and password and would have to relaunch the program by hand.
func (b *Bootstrap) Serve(ctx context.Context) error {
	if err := b.st.SaveSettings(b.buildDefaults()); err != nil {
		// Writing defaults up front means the wizard page can show the real
		// addresses it will use, rather than inventing them in JavaScript.
		return err
	}
	defaults, _ := b.load()

	mux := http.NewServeMux()
	mux.HandleFunc("/api/setup/state", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "需要 GET", http.StatusMethodNotAllowed)
			return
		}
		setup, _ := b.st.IsSetup()
		writeJSON(w, setupState{
			Done:          setup,
			DataDir:       filepathDir(b.st.Path()),
			DefaultHTTP:   defaults.Server.HTTP.Listen,
			DefaultSocks5: defaults.Server.Socks5.Listen,
			DefaultAdmin:  defaults.Server.Admin.Listen,
			Listen:        b.listen,
		})
	})
	mux.HandleFunc("/api/setup/apply", b.handleApply)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		io.WriteString(w, bootstrapHTML)
	})

	ln, err := net.Listen("tcp", b.listen)
	if err != nil {
		return fmt.Errorf("引导页无法监听 %s: %w（可用 --listen-admin 换一个端口）", b.listen, err)
	}

	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
		// The wizard posts three fields; nothing here needs longer, and an abandoned
		// tab must not pin a connection for the life of the process.
		ReadTimeout:  30 * time.Second,
		WriteTimeout: 30 * time.Second,
		IdleTimeout:  120 * time.Second,
	}
	serveErr := make(chan error, 1)
	go func() { serveErr <- srv.Serve(ln) }()

	// Register a shutdown hook so Shutdown() can release the port. The context
	// passed to Serve is the process lifetime; this hook is per-server.
	b.mu.Lock()
	b.cancel = func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}
	b.mu.Unlock()

	b.log.Info("首次运行：请打开引导页完成设置", "url", "http://"+b.listen+"/")

	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
		return nil
	case err := <-serveErr:
		if err != nil && !strings.Contains(err.Error(), "closed") {
			return err
		}
		return nil
	}
}

// Shutdown stops the wizard server.
//
// It must actually stop: the operator can put the real console on the same address
// the wizard was using, and the wizard's listener would otherwise keep that port
// bound. Serve's select is short-circuited by shutdown, so cancelling is enough --
// but only if the cancel actually exists, which is why the server is tracked here
// instead of being a local inside Serve.
func (b *Bootstrap) Shutdown() {
	b.mu.Lock()
	cancel := b.cancel
	b.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (b *Bootstrap) buildDefaults() *config.Config {
	return config.Default()
}

func (b *Bootstrap) load() (*config.Config, error) {
	cfg := config.Default()
	if _, err := b.st.LoadSettings(cfg); err != nil {
		return cfg, err
	}
	return cfg, nil
}

// handleApply validates and commits the wizard.
func (b *Bootstrap) handleApply(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "需要 POST", http.StatusMethodNotAllowed)
		return
	}
	// The wizard is one-shot. Once it is done, the endpoint refuses rather than
	// silently overwriting a working configuration with wizard defaults.
	if setup, _ := b.st.IsSetup(); setup {
		writeJSONStatus(w, http.StatusConflict, map[string]any{
			"ok": false, "err": "初始化已完成；要修改设置请使用面板，或用 --reset-admin-password 重置密码",
		})
		return
	}

	var body setupApply
	dec := json.NewDecoder(io.LimitReader(r.Body, 64<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil {
		writeJSONStatus(w, http.StatusBadRequest, map[string]any{"ok": false, "err": "请求解析失败: " + err.Error()})
		return
	}

	cfg := config.Default()
	cfg.Server.HTTP.Listen = pickNonEmpty(body.HTTPListen, cfg.Server.HTTP.Listen)
	cfg.Server.Socks5.Listen = pickNonEmpty(body.Socks5Listen, cfg.Server.Socks5.Listen)
	cfg.Server.Admin.Listen = pickNonEmpty(body.AdminListen, cfg.Server.Admin.Listen)
	if body.SniSniff != nil {
		cfg.Transparent.SniSniff = *body.SniSniff
	}

	// The password rule is enforced here, at the one moment the console's address
	// and its password are decided together. Every later path only has to check
	// "non-loopback without a password" and refuse.
	//
	// A password that already exists counts: a re-run of the wizard (after the
	// settings row was lost) must not insist on typing it again.
	hasPw, err := b.st.Auth().IsPasswordSet()
	if err != nil {
		writeJSONStatus(w, http.StatusInternalServerError, map[string]any{"ok": false, "err": "读取面板密码状态失败: " + err.Error()})
		return
	}
	if !isLoopbackListen(cfg.Server.Admin.Listen) && strings.TrimSpace(body.Password) == "" && !hasPw {
		writeJSONStatus(w, http.StatusBadRequest, map[string]any{
			"ok":  false,
			"err": "面板监听在非回环地址时必须设置密码，否则同网段的任何人都能读到你上游代理的账号",
		})
		return
	}
	if pw := strings.TrimSpace(body.Password); pw != "" {
		if len(pw) < minPasswordLen {
			writeJSONStatus(w, http.StatusBadRequest, map[string]any{
				"ok": false, "err": "面板密码至少 " + strconv.Itoa(minPasswordLen) + " 位",
			})
			return
		}
		if err := b.st.Auth().SetPassword("admin", pw); err != nil {
			writeJSONStatus(w, http.StatusInternalServerError, map[string]any{"ok": false, "err": "保存密码失败: " + err.Error()})
			return
		}
	}

	// The password flag is derived from the database, not from this form. Sync it
	// before validating so the "non-loopback needs a password" rule sees the
	// password that was just written -- and so a pre-existing password (a re-run
	// of the wizard after deleting only the settings row) is recognised.
	if err := prepareForValidation(b.st, cfg); err != nil {
		writeJSONStatus(w, http.StatusInternalServerError, map[string]any{"ok": false, "err": "读取面板密码状态失败: " + err.Error()})
		return
	}
	// Validate now catches a bad listener address while the operator is still
	// looking at the form -- the one moment it is cheap to fix.
	if err := cfg.Validate(); err != nil {
		writeJSONStatus(w, http.StatusBadRequest, map[string]any{"ok": false, "err": err.Error()})
		return
	}
	// The source is optional, but a silent skip is the failure this field exists to
	// avoid: an operator who leaves it blank must know the proxy will have nothing to
	// route through.
	if body.Source != nil && strings.TrimSpace(body.Source.URL) != "" {
		src := config.Source{
			Name:   strings.TrimSpace(body.Source.Name),
			Type:   "generic",
			URL:    strings.TrimSpace(body.Source.URL),
			Scheme: strings.TrimSpace(body.Source.Scheme),
		}
		if src.Name == "" {
			src.Name = "默认提取源"
		}
		if src.Scheme == "" {
			src.Scheme = "http"
		}
		if src.Scheme != "http" && src.Scheme != "socks5" {
			writeJSONStatus(w, http.StatusBadRequest, map[string]any{
				"ok": false, "err": "提取源的 scheme 只能是 http 或 socks5",
			})
			return
		}
		// Normalize through a whole Config so the source gets the same defaults the rest
		// of the system applies (parse kind, timeout, TTL). Calling a per-source
		// normalizer would be a second copy of those rules.
		probe := config.Default()
		probe.Sources = []config.Source{src}
		probe.Normalize()
		src = probe.Sources[0]
		// Compile before saving: a URL that cannot be parsed would otherwise be stored
		// and then fail on every refill, where the cause is much harder to see than in
		// the wizard's own response.
		if _, err := source.Compile([]config.Source{src}); err != nil {
			writeJSONStatus(w, http.StatusBadRequest, map[string]any{
				"ok": false, "err": "提取源配置无效: " + err.Error(),
			})
			return
		}
		cfg.Sources = []config.Source{src}
	}

	if err := b.st.SaveSettings(cfg); err != nil {
		writeJSONStatus(w, http.StatusInternalServerError, map[string]any{"ok": false, "err": "保存设置失败: " + err.Error()})
		return
	}
	// The flag is set last: a process that believes it is configured while the
	// settings row is missing would start with zero listeners.
	if err := b.st.MarkSetupDone(); err != nil {
		writeJSONStatus(w, http.StatusInternalServerError, map[string]any{"ok": false, "err": "写入初始化标记失败: " + err.Error()})
		return
	}

	note := "设置已保存，正在启动服务（无需重启）"
	if len(cfg.Sources) == 0 && !body.SkipSource {
		// Said here rather than only in the startup log: the wizard is the last screen
		// the operator sees before the panel, and a warning printed to a console they
		// may never open is not a warning.
		note += "。注意：还没有配置提取源，动态池将始终为空；请到「设置 → 提取源」添加一个，" +
			"或改用固定代理池"
	}
	writeJSON(w, map[string]any{
		"ok":   true,
		"note": note,
		"listen": map[string]string{
			"http": cfg.Server.HTTP.Listen, "socks5": cfg.Server.Socks5.Listen,
			"admin": cfg.Server.Admin.Listen,
		},
	})

	if b.done != nil {
		// Run in the background: the response above has already been written, and a
		// slow startup must not look like a failed form submission.
		go func() {
			if err := b.done(cfg); err != nil {
				b.log.Error("初始化后启动失败", "err", err.Error())
			}
		}()
	}
}

func pickNonEmpty(a, b string) string {
	if strings.TrimSpace(a) == "" {
		return b
	}
	return a
}

// IsLoopbackListen reports whether addr only accepts local connections.
func IsLoopbackListen(addr string) bool { return isLoopbackListen(addr) }

// isLoopbackListen reports whether addr only accepts local connections.
func isLoopbackListen(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	switch host {
	case "localhost":
		return true
	case "", "0.0.0.0", "::", "[::]":
		return false
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	// A hostname other than localhost resolves to something we cannot verify
	// locally; treating it as non-loopback is the safe direction.
	return false
}

func filepathDir(p string) string {
	if i := strings.LastIndexAny(p, `\/`); i > 0 {
		return p[:i]
	}
	return p
}
