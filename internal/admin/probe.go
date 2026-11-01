package admin

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"ipproxy/internal/dialer"
)

// ProbeHTTP fetches target through the given upstream using the real dialer
// path (so it exercises exactly what traffic will do). Cost: 1 upstream lease.
func ProbeHTTP(ctx context.Context, scheme, addr, target string) (string, error) {
	targetHost, isTLS, err := dialer.ParseTarget(target, "80")
	if err != nil {
		return "", err
	}

	dctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()

	var conn net.Conn
	var derr error
	if scheme == "socks5" {
		conn, derr = dialer.NewSocks5Upstream(dctx, addr, targetHost)
	} else {
		conn, derr = dialer.NewHTTPConnectUpstream(dctx, addr, targetHost)
	}
	if derr != nil {
		return "", derr
	}
	defer conn.Close()

	if isTLS {
		// The probe deliberately speaks plain HTTP only; report that we reached the tunnel.
		return "tunnel established (TLS not verified by this probe)", nil
	}

	host, _, _ := net.SplitHostPort(targetHost)
	req := "GET /ip HTTP/1.1\r\nHost: " + host + "\r\nUser-Agent: ipproxy-probe\r\nConnection: close\r\n\r\n"
	if _, err := io.WriteString(conn, req); err != nil {
		return "", fmt.Errorf("写探测请求失败: %w", err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		return "", fmt.Errorf("读探测响应失败: %w", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	return fmt.Sprintf("HTTP %d, %s", resp.StatusCode, strings.TrimSpace(string(body))), nil
}
