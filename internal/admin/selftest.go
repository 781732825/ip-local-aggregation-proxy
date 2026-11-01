package admin

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"ipproxy/internal/pool"

	"ipproxy/internal/dialer"
)

// SelfTest drives one real request through the whole gateway and reports what happened.
//
// This exists because none of the aggregate numbers answer the question an operator
// actually asks when traffic is failing: "is this thing working at all, right now, for a
// real request?" The detection scheduler answers it for the canary, on its own schedule,
// with the probe path; a pool snapshot answers it for the bookkeeping. Neither exercises
// the client-facing entry, the dial budget, the upstream handshake and the response relay
// together.
//
// It costs one lease -- the same as one client request -- and says so in the response.
type SelfTestResult struct {
	OK bool `json:"ok"`
	// Target is what was requested.
	Target string `json:"target"`
	// ElapsedMs is wall time from acquire to the first response byte.
	ElapsedMs int64 `json:"elapsed_ms"`
	// Upstream is the address the lease was taken from, empty when Direct.
	Upstream string `json:"upstream"`
	Scheme   string `json:"scheme"`
	// Direct means the request bypassed every proxy (fallback: direct), which is a
	// success for the client and a failure for the gateway's reason for existing.
	Direct bool `json:"direct"`
	// StatusCode is the origin's status.
	StatusCode int `json:"status_code"`
	// BodyPreview is the first bytes of the response, for a human to eyeball.
	BodyPreview string `json:"body_preview"`
	// Cost is how many billed leases this used.
	Cost int `json:"cost"`
	// Err is the human-readable failure, empty on success.
	Err string `json:"err"`
	// Stage names where it broke, so "it failed" comes with a where.
	Stage string `json:"stage"`
}

// selfTestStages is the vocabulary of Stage.
//
// Named after what the operator can act on, not after the code path: "acquire" means the
// pool had nothing to give (extraction or fixed-pool problem), "upstream" means the IP was
// unusable (a bad batch), "origin" means the proxy worked and the target did not.
const (
	stageAcquire  = "acquire"
	stageUpstream = "upstream"
	stageOrigin   = "origin"
)

// runSelfTest performs the check.
func (s *Server) runSelfTest(ctx context.Context, target string) SelfTestResult {
	res := SelfTestResult{Target: target, Cost: 1}
	start := time.Now()

	// A plain HTTP GET so the assertion is about the gateway, not about TLS. The client
	// path for a CONNECT tunnel is a different code path (and is covered by the pool's
	// own use), but a self-test that fails because a TLS target is unreachable would
	// blame the proxy for the test's choice of target.
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		res.Err = "目标地址无法解析: " + err.Error()
		res.Stage = stageOrigin
		return res
	}
	req.Header.Set("User-Agent", "ipproxy/selftest")

	// Built by hand rather than via http.Client so the dialer is the thing under test.
	// The absolute-URI form is what a forward proxy receives.
	head := fmt.Sprintf("GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: ipproxy/selftest\r\n"+
		"Accept: */*\r\nConnection: close\r\n\r\n", target, req.URL.Host)

	out, err := s.d.Forward(ctx, "selftest", dialer.ForwardRequest{
		Target:    req.URL.Host,
		Head:      []byte(head),
		Retryable: true,
	})
	if err != nil {
		res.ElapsedMs = time.Since(start).Milliseconds()
		res.Err = err.Error()
		// Classified from the pool's exported error values, not from the message text.
		//
		// The first version matched words in the error string and got it wrong on the
		// first real run: an empty pool reported "总预算内没有可用的上游代理: 代理池不可用"
		// and was filed as "upstream", sending the operator to look at proxies when the
		// actual problem was that nothing was ever extracted. Substring matching on
		// human-facing Chinese text cannot be a classifier -- the text is written to be
		// read, and it changes.
		switch {
		case errors.Is(err, pool.ErrDegraded),
			errors.Is(err, pool.ErrExhausted),
			errors.Is(err, pool.ErrCostCap),
			errors.Is(err, pool.ErrFixedPoolEmpty):
			res.Stage = stageAcquire
		default:
			res.Stage = stageUpstream
		}
		return res
	}
	defer out.Conn.Close()

	res.ElapsedMs = time.Since(start).Milliseconds()
	if out.Lease != nil {
		res.Upstream = out.Lease.Proxy.Addr
		res.Scheme = out.Lease.Proxy.Scheme
	}
	res.Direct = out.Direct
	if out.Resp != nil {
		res.StatusCode = out.Resp.StatusCode
		// Bounded: the response could be megabytes, and the point is to show a human
		// whether the content looks like the target rather than a proxy error page.
		body, _ := io.ReadAll(io.LimitReader(out.Resp.Body, 512))
		res.BodyPreview = strings.TrimSpace(string(body))
	}
	res.OK = res.StatusCode >= 200 && res.StatusCode < 400
	if !res.OK {
		res.Err = fmt.Sprintf("上游可用，但目标返回 %d", res.StatusCode)
		res.Stage = stageOrigin
	}
	return res
}

// handleSelfTest is the RPC/HTTP endpoint.
func (s *Server) handleSelfTest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "需要 POST", http.StatusMethodNotAllowed)
		return
	}
	if s.d == nil {
		writeJSONStatus(w, http.StatusServiceUnavailable, map[string]any{
			"ok": false, "err": "拨号器未就绪",
		})
		return
	}
	var body struct {
		Target string `json:"target"`
	}
	// An empty body is the normal case: the caller just wants "test it". A body with an
	// unknown field is a typo, and must not be silently treated as empty -- the same rule
	// handleTest learned: decoding into the zero value made a misspelled field look like
	// "probe the default target", so a caller believed it had tested what it sent.
	dec := json.NewDecoder(io.LimitReader(r.Body, 4096))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil && err != io.EOF {
		writeJSONStatus(w, http.StatusBadRequest, map[string]any{
			"ok": false, "err": "请求体不是合法 JSON: " + err.Error(),
		})
		return
	}
	target := strings.TrimSpace(body.Target)
	if target == "" {
		// Deliberately a target that echoes the caller's address: it proves the request
		// left through an upstream (the body shows the upstream's IP, not ours) with one
		// short response and no redirect.
		target = "http://httpbin.org/ip"
	}
	if !strings.HasPrefix(target, "http://") {
		// HTTPS would need a CONNECT tunnel, a different path. Saying so beats a
		// confusing TLS-through-plaintext failure.
		writeJSONStatus(w, http.StatusBadRequest, map[string]any{
			"ok": false, "err": "自检只支持 http:// 目标（https 走 CONNECT 隧道，是另一条路径）",
		})
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	writeJSON(w, s.runSelfTest(ctx, target))
}
