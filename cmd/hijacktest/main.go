// Command hijacktest is a throwaway target for verifying transparent hijacking.
//
// Why a separate binary exists at all: the natural way to test a process-name hijack
// rule is to add the name of the process you already have open -- except that process
// is usually the terminal or the editor that is running the test, so a rule match
// redirects the very traffic carrying the results, and with an empty proxy pool those
// connections are dropped. That happened once with "node.exe". This program is
// deliberately the only process it affects: it makes its own connections, prints what
// happened, and touches nothing else.
//
// The rule to add is "hijacktest.exe". Nothing else needs to be included.
package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"sort"
	"strings"
	"time"
)

const version = "1.0.0"

type options struct {
	mode      string
	url       string
	addr      string
	repeat    int
	interval  time.Duration
	timeout   time.Duration
	loop      bool
	insecure  bool
	showLocal bool
}

func main() {
	var o options
	flag.StringVar(&o.mode, "mode", "http", "模式: http | tcp | udp | wait")
	flag.StringVar(&o.url, "url", "https://www.gstatic.com/generate_204",
		"http 模式要请求的地址；用 https 才能真正看到 TLS 是否被中间人破坏")
	flag.StringVar(&o.addr, "addr", "www.gstatic.com:443", "tcp 模式要连接的目标 host:port")
	flag.IntVar(&o.repeat, "n", 1, "重复次数")
	flag.DurationVar(&o.interval, "interval", 2*time.Second, "重复之间的间隔")
	flag.DurationVar(&o.timeout, "timeout", 10*time.Second, "单次操作的超时")
	flag.BoolVar(&o.loop, "loop", false, "持续输出本机地址（用于观察出口 IP 变化）")
	flag.BoolVar(&o.insecure, "insecure", false, "跳过 TLS 校验（仅用于确认证书内容）")
	flag.BoolVar(&o.showLocal, "local", true, "打印本机看到的地址（可能被代理掩盖，仅供参考）")
	flag.Parse()

	fmt.Printf("hijacktest %s  pid=%d  exe=%s\n", version, os.Getpid(), mustExeName())
	fmt.Printf("模式=%s\n\n", o.mode)

	switch o.mode {
	case "http":
		runHTTP(o)
	case "tcp":
		runTCP(o)
	case "udp":
		runUDP(o)
	case "wait":
		runWait(o)
	default:
		fmt.Fprintf(os.Stderr, "未知模式 %q（可用: http, tcp, udp, wait）\n", o.mode)
		os.Exit(2)
	}
}

// tlsName spells out the negotiated version; printing the raw uint16 ("772")
// is unreadable and makes people think the output is broken.
func tlsName(v uint16) string {
	switch v {
	case tls.VersionTLS10:
		return "TLS1.0"
	case tls.VersionTLS11:
		return "TLS1.1"
	case tls.VersionTLS12:
		return "TLS1.2"
	case tls.VersionTLS13:
		return "TLS1.3"
	}
	return fmt.Sprintf("TLS(0x%04x)", v)
}

func mustExeName() string {
	exe, err := os.Executable()
	if err != nil {
		return "?"
	}
	if i := strings.LastIndexAny(exe, `\/`); i >= 0 {
		return exe[i+1:]
	}
	return exe
}

// localAddrs prints every non-loopback address this process can see. It is not
// proof of the exit IP -- a proxy can be in the way -- so it is labelled as the
// local view rather than "your public IP".
func localAddrs() []string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []string
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok && ipn.IP.To4() != nil {
				out = append(out, ipn.IP.String())
			}
		}
	}
	sort.Strings(out)
	return out
}

func runHTTP(o options) {
	client := &http.Client{
		Timeout: o.timeout,
		Transport: &http.Transport{
			// No proxy from the environment: this is testing the transparent driver,
			// and a stale HTTP_PROXY would make every result meaningless.
			Proxy: nil,
			DialContext: (&net.Dialer{
				Timeout: o.timeout,
			}).DialContext,
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: o.insecure, //nolint:gosec // explicit opt-in for inspection
			},
			DisableKeepAlives: o.repeat > 1,
		},
	}

	for i := 0; i < o.repeat; i++ {
		if i > 0 {
			time.Sleep(o.interval)
		}
		start := time.Now()
		req, err := http.NewRequest(http.MethodGet, o.url, nil)
		if err != nil {
			fmt.Printf("[%d] 请求构造失败: %v\n", i+1, err)
			continue
		}
		// A distinctive UA so the request is identifiable in the proxy's logs.
		req.Header.Set("User-Agent", "ipproxy-hijacktest/1.0")
		resp, err := client.Do(req)
		elapsed := time.Since(start)
		if err != nil {
			fmt.Printf("[%d] 失败 (%s): %v\n", i+1, elapsed.Round(time.Millisecond), err)
			if o.repeat == 1 {
				fmt.Println("\n如果代理池里没有可用上游，透明劫持会把这条连接直接断掉，" +
					"所以这里失败既可能是网络问题，也可能是刻意的“代理不可用”行为。")
			}
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		resp.Body.Close()
		fmt.Printf("[%d] %s  status=%d  耗时=%s\n", i+1, o.url, resp.StatusCode,
			elapsed.Round(time.Millisecond))
		if resp.TLS != nil {
			// The negotiated protocol and certificate subject are what tell a real
			// connection apart from a proxy that answered for the target.
			fmt.Printf("     TLS: %s  证书签发者=%s\n", tlsName(resp.TLS.Version),
				resp.TLS.PeerCertificates[0].Issuer.CommonName)
			if resp.TLS.PeerCertificates[0].Issuer.CommonName != "" {
				fmt.Printf("     证书主体=%s\n", resp.TLS.PeerCertificates[0].Subject.CommonName)
			}
		}
		if len(body) > 0 && len(body) < 200 {
			fmt.Printf("     响应体: %q\n", strings.TrimSpace(string(body)))
		}
		if o.showLocal {
			fmt.Printf("     本机地址（不代表出口 IP）: %s\n", strings.Join(localAddrs(), ", "))
		}
	}
}

func runTCP(o options) {
	for i := 0; i < o.repeat; i++ {
		if i > 0 {
			time.Sleep(o.interval)
		}
		start := time.Now()
		conn, err := net.DialTimeout("tcp", o.addr, o.timeout)
		if err != nil {
			fmt.Printf("[%d] 连接 %s 失败 (%s): %v\n", i+1, o.addr,
				time.Since(start).Round(time.Millisecond), err)
			continue
		}
		local := conn.LocalAddr().String()
		fmt.Printf("[%d] 已连接 %s  本地=%s  耗时=%s\n", i+1, o.addr, local,
			time.Since(start).Round(time.Millisecond))
		conn.Close()
	}
}

func runUDP(o options) {
	// UDP is expected to be unaffected: the driver intercepts TCP connects only.
	// Printing the failure explicitly documents that, rather than leaving the
	// operator to wonder whether UDP is broken.
	addr, err := net.ResolveUDPAddr("udp", o.addr)
	if err != nil {
		fmt.Printf("解析 %s 失败: %v\n", o.addr, err)
		return
	}
	conn, err := net.DialUDP("udp", nil, addr)
	if err != nil {
		fmt.Printf("UDP 连接失败: %v\n", err)
		return
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(o.timeout))
	if _, err := conn.Write([]byte{0}); err != nil {
		fmt.Printf("UDP 发送失败: %v\n", err)
		return
	}
	buf := make([]byte, 256)
	n, err := conn.Read(buf)
	if err != nil {
		fmt.Printf("UDP 未收到回应（正常：目标可能不响应 0 字节探测）: %v\n", err)
		return
	}
	fmt.Printf("UDP 收到 %d 字节：UDP 未被劫持（符合预期，驱动只处理 TCP）\n", n)
}

// runWait holds the process open so the panel's "被劫持的进程" table has something
// to show while other tests run, and prints a heartbeat so a hung process is visible
// rather than silent.
func runWait(o options) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go func() {
		// Any byte on stdin ends the loop; that is enough for a headless test.
		sc := bufio.NewScanner(os.Stdin)
		sc.Scan()
		cancel()
	}()

	fmt.Println("保持运行中（stdin 回车或 Ctrl+C 退出）。这个进程的存在会让面板“被劫持的进程”里出现 hijacktest.exe。")
	tick := time.NewTicker(o.interval)
	defer tick.Stop()
	start := time.Now()
	for {
		select {
		case <-ctx.Done():
			fmt.Println("退出")
			return
		case <-tick.C:
			fmt.Printf("仍然运行 %s，本机地址=%s\n",
				time.Since(start).Round(time.Second), strings.Join(localAddrs(), ", "))
		}
	}
}
