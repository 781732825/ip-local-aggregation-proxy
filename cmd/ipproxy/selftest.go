package main

import (
	"context"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"ipproxy/internal/config"
	"ipproxy/internal/dialer"
	"ipproxy/internal/source"
	"ipproxy/internal/store"
)

// runSelftest verifies every source end to end and reports HTTPS/CONNECT capability.
// Each successful upstream lease costs money, hence the --yes gate.
func runSelftest(_ context.Context, st *store.Store, opts options) int {
	if !opts.selftestYes {
		fmt.Println("自检会真实拨号，每次成功尝试都会计费。确认请加 --yes。")
		return 2
	}
	cfg := config.Default()
	if _, err := st.LoadSettings(cfg); err != nil {
		fmt.Fprintf(os.Stderr, "读取设置失败: %v\n", err)
		return 1
	}
	cfg.Normalize()
	srcs, err := source.Compile(cfg.Sources)
	if err != nil {
		fmt.Fprintf(os.Stderr, "编译提取源失败: %v\n", err)
		return 1
	}

	fmt.Printf("IPProxy 自检 —— 数据库 %s\n", st.Path())
	fmt.Printf("预算: 总 %s / 单次 %s / 最多 %d 次\n\n",
		cfg.Dial.TotalTimeout.Duration, cfg.Dial.AttemptTimeout.Duration, cfg.Dial.MaxAttempts)

	fail := 0
	for _, s := range srcs {
		fmt.Printf("=== 提取源 %s (%s) ===\n", s.Name(), s.Scheme())
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		list, err := s.Fetch(ctx, max(1, opts.selftestN))
		cancel()
		if err != nil {
			fmt.Printf("  提取失败: %v\n\n", err)
			fail++
			continue
		}
		fmt.Printf("  提取到 %d 个: %s\n", len(list), joinAddrs(list))

		var plainOK, connectOK bool
		for i, px := range list {
			fmt.Printf("  [%d] %-22s ", i+1, px.Addr)
			// Plain HTTP through the upstream.
			ctx1, c1 := context.WithTimeout(context.Background(), 12*time.Second)
			body, plainErr := probePlain(ctx1, px)
			c1()
			if plainErr == nil {
				plainOK = true
				fmt.Printf("明文✓(%-40s) ", trim(body, 40))
			} else {
				fmt.Printf("明文✗(%-40s) ", trim(plainErr.Error(), 40))
			}
			// HTTPS = CONNECT tunnel capability.
			ctx2, c2 := context.WithTimeout(context.Background(), 12*time.Second)
			connectErr := probeConnect(ctx2, px)
			c2()
			if connectErr == nil {
				connectOK = true
				fmt.Printf("CONNECT✓\n")
			} else {
				fmt.Printf("CONNECT✗(%s)\n", trim(connectErr.Error(), 60))
			}
		}
		fmt.Printf("  小结: 明文 HTTP %s，HTTPS(CONNECT) %s\n",
			yn(plainOK), yn(connectOK))
		switch {
		case connectOK && plainOK:
			fmt.Printf("  该源两种协议都可用。\n")
		case plainOK && !connectOK:
			fmt.Printf("  该源只能代理明文 HTTP，HTTPS 需要改用 SOCKS5 源（so=3）。\n")
		case !plainOK && connectOK:
			fmt.Printf("  该源 CONNECT 可用但明文转发失败，可用。\n")
		default:
			fmt.Printf("  该源当前完全不可用。\n")
			fail++
		}
		fmt.Println()
	}
	if fail > 0 {
		return 1
	}
	fmt.Println("自检完成。")
	return 0
}

func probePlain(ctx context.Context, px source.Proxy) (string, error) {
	target := "http://httpbin.org/ip"
	host, isTLS, err := dialer.ParseTarget(target, "80")
	if err != nil {
		return "", err
	}
	if isTLS {
		return "", fmt.Errorf("内部错误: 明文探测拿到 TLS 目标")
	}
	conn, err := openUpstream(ctx, px, host)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	h, _, _ := net.SplitHostPort(host)
	req := "GET /ip HTTP/1.1\r\nHost: " + h + "\r\nUser-Agent: ipproxy-selftest\r\nConnection: close\r\n\r\n"
	if _, err := conn.Write([]byte(req)); err != nil {
		return "", err
	}
	buf := make([]byte, 4096)
	n, _ := conn.Read(buf)
	text := string(buf[:n])
	if !strings.HasPrefix(text, "HTTP/1.") {
		return "", fmt.Errorf("非 HTTP 响应: %s", trim(text, 60))
	}
	if i := strings.Index(text, "\r\n\r\n"); i > 0 {
		body := strings.TrimSpace(text[i+4:])
		if body != "" {
			return body, nil
		}
	}
	return "已收到响应头", nil
}

func probeConnect(ctx context.Context, px source.Proxy) error {
	target := "https://httpbin.org"
	host, _, err := dialer.ParseTarget(target, "443")
	if err != nil {
		return err
	}
	conn, err := openUpstream(ctx, px, host)
	if err != nil {
		return err
	}
	conn.Close()
	return nil
}

func openUpstream(ctx context.Context, px source.Proxy, target string) (net.Conn, error) {
	if px.Scheme == "socks5" {
		return dialer.NewSocks5Upstream(ctx, px.Addr, target)
	}
	return dialer.NewHTTPConnectUpstream(ctx, px.Addr, target)
}

func joinAddrs(list []source.Proxy) string {
	parts := make([]string, 0, len(list))
	for _, p := range list {
		parts = append(parts, p.Addr)
	}
	return strings.Join(parts, ", ")
}

func trim(s string, n int) string {
	s = strings.TrimSpace(strings.ReplaceAll(s, "\n", " "))
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}

func yn(b bool) string {
	if b {
		return "可用"
	}
	return "不可用"
}

func max(a, b int) int {
	if a > b {
		return a
	}
	return b
}
