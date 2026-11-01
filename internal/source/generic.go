package source

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"ipproxy/internal/config"
)

// Generic fetches proxies from an arbitrary HTTP extraction endpoint.
type Generic struct {
	cfg    config.Source
	client *http.Client
	re     *regexp.Regexp
	errRes []*regexp.Regexp
}

func NewGeneric(s config.Source) (*Generic, error) {
	// Validate the URL at construction, not on first use.
	//
	// A URL that cannot even be parsed (no scheme, a stray space, an unescaped {num} in
	// the host) used to compile fine and then fail on every refill, where the error
	// arrives as "构造请求失败" minutes after the operator saved the setting. Checking here
	// turns it into an immediate, specific rejection at the one moment the form is still
	// on screen.
	if u := strings.TrimSpace(s.URL); u == "" {
		return nil, fmt.Errorf("source %q 没有提取地址", s.Name)
	} else if _, err := url.Parse(strings.ReplaceAll(u, "{num}", "10")); err != nil {
		return nil, fmt.Errorf("source %q 的提取地址无法解析: %w", s.Name, err)
	} else if !strings.HasPrefix(u, "http://") && !strings.HasPrefix(u, "https://") {
		// Only schemes net/http can actually dial. {num} may appear anywhere, including
		// in a query string, so this checks the prefix rather than parsing the scheme.
		return nil, fmt.Errorf("source %q 的提取地址必须以 http:// 或 https:// 开头，收到 %q",
			s.Name, Redact(u))
	}

	g := &Generic{cfg: s, client: newHTTPClient(s.Timeout.Duration)}
	if g.client.Timeout <= 0 {
		g.client.Timeout = 10 * time.Second
	}
	if s.Parse.Regex != "" {
		re, err := regexp.Compile(s.Parse.Regex)
		if err != nil {
			return nil, fmt.Errorf("source %q 的 parse.regex 非法: %w", s.Name, err)
		}
		g.re = re
	}
	for _, p := range s.Parse.ErrorPatterns {
		re, err := regexp.Compile(p)
		if err != nil {
			return nil, fmt.Errorf("source %q 的 error_patterns %q 非法: %w", s.Name, p, err)
		}
		g.errRes = append(g.errRes, re)
	}
	return g, nil
}

func (g *Generic) Name() string   { return g.cfg.Name }
func (g *Generic) Scheme() string { return g.cfg.Scheme }

// URLFor exposes the effective URL with {num} substituted (for logging/selftest).
func (g *Generic) URLFor(n int) string {
	return strings.ReplaceAll(g.cfg.URL, "{num}", strconv.Itoa(n))
}

func (g *Generic) Fetch(ctx context.Context, n int) ([]Proxy, error) {
	if n <= 0 {
		n = 1
	}
	endpoint := g.URLFor(n)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, &Error{Source: g.cfg.Name, Msg: "构造请求失败: " + RedactText(err.Error()), At: time.Now()}
	}
	for k, v := range g.cfg.Headers {
		req.Header.Set(k, v)
	}
	if req.Header.Get("User-Agent") == "" {
		req.Header.Set("User-Agent", "ipproxy/1.0")
	}

	resp, err := g.client.Do(req)
	if err != nil {
		return nil, &Error{Source: g.cfg.Name, Msg: "请求提取接口失败: " + RedactText(err.Error()),
			Hint: "检查本机网络与提取接口地址 " + Redact(endpoint), At: time.Now()}
	}
	defer resp.Body.Close()

	var body strings.Builder
	buf := make([]byte, 32*1024)
	for {
		size, rerr := resp.Body.Read(buf)
		if size > 0 {
			body.Write(buf[:size])
			if body.Len() > 1<<20 {
				break
			}
		}
		if rerr != nil {
			break
		}
	}
	text := body.String()

	if resp.StatusCode != http.StatusOK {
		return nil, &Error{Source: g.cfg.Name,
			Msg:  fmt.Sprintf("提取接口返回 HTTP %d: %s", resp.StatusCode, RedactText(truncate(text, 200))),
			Hint: buildHint(text), At: time.Now()}
	}
	if hit, line := g.matchError(text); hit {
		return nil, &Error{Source: g.cfg.Name, Msg: RedactText(truncate(line, 300)), Hint: buildHint(line), At: time.Now()}
	}

	addrs, err := g.parse(text)
	if err != nil {
		return nil, &Error{Source: g.cfg.Name, Msg: RedactText(err.Error()), Hint: buildHint(text), At: time.Now()}
	}
	if len(addrs) == 0 {
		return nil, &Error{Source: g.cfg.Name, Msg: "提取接口返回内容里没有可识别的 ip:port: " + RedactText(truncate(text, 200)), At: time.Now()}
	}

	expire := time.Now().Add(g.cfg.TTL.Duration)
	out := make([]Proxy, 0, len(addrs))
	for _, a := range addrs {
		out = append(out, Proxy{Addr: a, Scheme: g.cfg.Scheme, Source: g.cfg.Name, ExpireAt: expire})
	}
	return out, nil
}

func (g *Generic) matchError(text string) (bool, string) {
	for _, line := range splitLines(text) {
		for _, re := range g.errRes {
			if re.MatchString(line) {
				return true, strings.TrimSpace(line)
			}
		}
	}
	return false, ""
}

func (g *Generic) parse(text string) ([]string, error) {
	switch g.cfg.Parse.Kind {
	case "json":
		return g.parseJSON(text)
	case "regex", "lines":
		// fall through to text handling below
	default:
		return nil, fmt.Errorf("未知的 parse.kind %q", g.cfg.Parse.Kind)
	}

	var out []string
	seen := map[string]bool{}
	add := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" || seen[s] || !validAddr(s) {
			return
		}
		seen[s] = true
		out = append(out, s)
	}

	lines := splitLines(text)
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if g.re != nil {
			for _, m := range g.re.FindAllStringSubmatch(line, -1) {
				if len(m) >= 3 {
					add(m[1] + ":" + m[2])
				} else if len(m) == 2 {
					add(m[1])
				}
			}
			continue
		}
		add(line)
	}
	if g.re != nil && g.cfg.Parse.Kind == "regex" {
		// Also scan the whole document in case entries are separated unusually.
		for _, m := range g.re.FindAllStringSubmatch(text, -1) {
			if len(m) >= 3 {
				add(m[1] + ":" + m[2])
			}
		}
	}
	return out, nil
}

func (g *Generic) parseJSON(text string) ([]string, error) {
	var doc any
	if err := json.Unmarshal([]byte(text), &doc); err != nil {
		return nil, fmt.Errorf("提取接口返回的不是合法 JSON: %w", err)
	}
	spec := g.cfg.Parse.JSON
	if spec == nil {
		spec = &config.JSONParse{List: "data", IP: "ip", Port: "port"}
	}
	list := lookupPath(doc, spec.List)
	items, ok := list.([]any)
	if !ok {
		if single, ok2 := list.(map[string]any); ok2 {
			items = []any{single}
		} else {
			return nil, fmt.Errorf("JSON 路径 %q 不是数组", spec.List)
		}
	}
	var out []string
	for _, it := range items {
		m, ok := it.(map[string]any)
		if !ok {
			if s, ok2 := it.(string); ok2 && validAddr(strings.TrimSpace(s)) {
				out = append(out, strings.TrimSpace(s))
			}
			continue
		}
		if spec.Addr != "" {
			if v, ok := m[spec.Addr].(string); ok && validAddr(strings.TrimSpace(v)) {
				out = append(out, strings.TrimSpace(v))
				continue
			}
		}
		ip, _ := m[spec.IP].(string)
		port := ""
		switch pv := m[spec.Port].(type) {
		case string:
			port = pv
		case float64:
			port = strconv.Itoa(int(pv))
		case json.Number:
			port = pv.String()
		}
		if ip != "" && port != "" {
			addr := net.JoinHostPort(ip, port)
			if validAddr(addr) {
				out = append(out, addr)
			}
		}
	}
	return out, nil
}

// lookupPath supports "a.b" and "a.list[*]" style paths.
func lookupPath(doc any, path string) any {
	path = strings.TrimSpace(path)
	path = strings.TrimSuffix(path, "[*]")
	if path == "" {
		return doc
	}
	cur := doc
	for _, part := range strings.Split(path, ".") {
		part = strings.TrimSpace(part)
		if part == "" || part == "[*]" {
			continue
		}
		m, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur = m[part]
	}
	return cur
}

func splitLines(text string) []string {
	text = strings.ReplaceAll(text, "\r\n", "\n")
	text = strings.ReplaceAll(text, "\r", "\n")
	return strings.Split(text, "\n")
}

func validAddr(s string) bool {
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		return false
	}
	if host == "" || port == "" {
		return false
	}
	p, err := strconv.Atoi(port)
	if err != nil || p <= 0 || p > 65535 {
		return false
	}
	return true
}

func truncate(s string, n int) string {
	s = strings.TrimSpace(s)
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "..."
}

// Compile builds sources from config, skipping disabled ones.
func Compile(cfgs []config.Source) ([]Source, error) {
	var out []Source
	for _, s := range cfgs {
		if !s.IsEnabled() {
			continue
		}
		switch s.Type {
		case "", "generic":
			g, err := NewGeneric(s)
			if err != nil {
				return nil, err
			}
			out = append(out, g)
		default:
			return nil, fmt.Errorf("source %q 的 type %q 未支持（目前仅 generic）", s.Name, s.Type)
		}
	}
	return out, nil
}
