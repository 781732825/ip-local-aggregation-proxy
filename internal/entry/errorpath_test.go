package entry

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"ipproxy/internal/dialer"
	"ipproxy/internal/pool"
)

// The three mappings below are the client-facing contract for a failed request.
// They had no tests at all, which is how the cap branches came to be unreachable
// for months: the code said 503 / rep=0x02, and every client saw 502 / 0x04.
//
// Each case asserts the exact code, because "an error was returned" is not the
// contract -- the difference between 502 (retry may help) and 503 (the cap is
// spent, retrying cannot help) is the whole point.

func TestWriteProxyErrorMapping(t *testing.T) {
	cases := []struct {
		name string
		err  error
		code int
		// msg must appear in the body; it is what the operator reads.
		msg string
	}{
		{
			name: "cost cap",
			err:  fmt.Errorf("%w：本小时已租 7 个（上限 7）", pool.ErrCostCap),
			code: http.StatusServiceUnavailable,
			msg:  "计费上限",
		},
		{
			name: "plain cost cap",
			err:  pool.ErrCostCap,
			code: http.StatusServiceUnavailable,
			msg:  "计费上限",
		},
		{
			name: "budget exhausted",
			err:  fmt.Errorf("%w: 上游连接超时", dialer.ErrBudget),
			code: http.StatusBadGateway,
			msg:  "预算内未建立连接",
		},
		{
			// The client must be told the pool has nothing, and that the cause is
			// extraction failing -- that is actionable for the operator, and it tells
			// a client that an immediate retry will also fail.
			name: "degraded pool",
			err:  pool.ErrDegraded,
			code: http.StatusBadGateway,
			msg:  "连续提取失败",
		},
		{
			// The explicit requirement: a client must be able to tell "no IPs
			// available" from "your target is down".
			name: "exhausted pool",
			err:  pool.ErrExhausted,
			code: http.StatusBadGateway,
			msg:  "代理池当前没有可用 IP",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			writeProxyError(rec, c.err)
			if rec.Code != c.code {
				t.Errorf("status = %d, want %d (the contract clients branch on)",
					rec.Code, c.code)
			}
			if body := rec.Body.String(); !strings.Contains(body, c.msg) {
				t.Errorf("body = %q, want it to mention %q", body, c.msg)
			}
			if got := rec.Header().Get("X-IPProxy-Error"); got == "" {
				t.Error("X-IPProxy-Error header missing; the full cause is the only " +
					"place the operator can see why")
			}
		})
	}
}

// TestWriteProxyErrorCapTakesPrecedence pins the ordering. A cap error can also be
// wrapped in ErrBudget by older call sites; if the budget branch ran first the
// client would get 502 and retry forever against a cap that will not clear.
func TestWriteProxyErrorCapTakesPrecedence(t *testing.T) {
	// Deliberately both: the switch must check the cap before the budget.
	err := fmt.Errorf("%w: %w", dialer.ErrBudget, pool.ErrCostCap)
	rec := httptest.NewRecorder()
	writeProxyError(rec, err)
	if rec.Code != http.StatusServiceUnavailable {
		t.Errorf("status = %d, want 503: a budget wrap must not mask the cap",
			rec.Code)
	}
}

func TestWriteProxyErrorHijackedMapping(t *testing.T) {
	// The hijacked path writes the raw response by hand, so it has its own copy
	// of the mapping and can drift from writeProxyError independently.
	cases := []struct {
		name   string
		err    error
		status string
		msg    string
	}{
		{"cost cap", pool.ErrCostCap, "503", "计费上限"},
		{"budget", fmt.Errorf("%w: 超时", dialer.ErrBudget), "502", "预算内未建立连接"},
		{"generic", errors.New("boom"), "502", "上游代理不可用"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cw := &captureConn{}
			writeProxyErrorHijacked(cw, c.err)
			out := cw.String()
			if !strings.Contains(out, "HTTP/1.1 "+c.status) {
				t.Errorf("status line = %q, want HTTP/1.1 %s\nfull: %s", firstLine(out), c.status, out)
			}
			if !strings.Contains(out, c.msg) {
				t.Errorf("body missing %q: %s", c.msg, out)
			}
		})
	}
}

func TestReplyForMapping(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want byte
	}{
		// 0x02 = connection not allowed by ruleset. This is the SOCKS5 answer the
		// README documents for a spent cap, and it was unreachable.
		{"cost cap", fmt.Errorf("%w：上限 7", pool.ErrCostCap), 0x02},
		{"budget", fmt.Errorf("%w: 超时", dialer.ErrBudget), 0x04},
		{"degraded", pool.ErrDegraded, 0x04},
		{"exhausted", pool.ErrExhausted, 0x04},
		{"unknown", errors.New("boom"), 0x01},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := replyFor(c.err); got != c.want {
				t.Errorf("replyFor = 0x%02x, want 0x%02x", got, c.want)
			}
		})
	}
}

// TestReplyForCapIsNotHostUnreachable makes the user-visible consequence explicit:
// the two codes mean different things to a SOCKS5 client, and only 0x02 says
// "do not retry".
func TestReplyForCapIsNotHostUnreachable(t *testing.T) {
	capReply := replyFor(pool.ErrCostCap)
	budgetReply := replyFor(dialer.ErrBudget)
	if capReply == budgetReply {
		t.Fatalf("cap and budget both map to 0x%02x; a client cannot distinguish "+
			"'retrying may help' from 'the cap is spent'", capReply)
	}
}

func firstLine(s string) string {
	for i := 0; i < len(s); i++ {
		if s[i] == '\r' || s[i] == '\n' {
			return s[:i]
		}
	}
	return s
}

// captureConn records everything written, for the hijacked path.
type captureConn struct {
	buf bytes.Buffer
}

func (c *captureConn) Write(p []byte) (int, error)      { return c.buf.Write(p) }
func (c *captureConn) Read([]byte) (int, error)         { return 0, io.EOF }
func (c *captureConn) Close() error                     { return nil }
func (c *captureConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (c *captureConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (c *captureConn) SetDeadline(time.Time) error      { return nil }
func (c *captureConn) SetReadDeadline(time.Time) error  { return nil }
func (c *captureConn) SetWriteDeadline(time.Time) error { return nil }
func (c *captureConn) String() string                   { return c.buf.String() }

// TestExhaustedBodyTellsClientThePoolMayBeEmpty is the requirement made explicit:
// an empty pool must not be reported as a dead upstream, because the two want
// different client reactions.
func TestExhaustedBodyTellsClientThePoolMayBeEmpty(t *testing.T) {
	_, body := proxyErrorStatusAndBody(pool.ErrExhausted)
	for _, want := range []string{"代理池", "没有可用 IP"} {
		if !strings.Contains(body, want) {
			t.Errorf("body %q does not mention %q", body, want)
		}
	}
	if strings.Contains(body, "上游代理不可用") {
		t.Error("an empty pool is still reported as a generic dead upstream")
	}
}

// TestDegradedBodyIsDistinctFromExhausted: "out of stock" and "extraction is broken"
// are different problems with different operator actions, so the client must be able
// to tell them apart from the response alone.
func TestDegradedBodyIsDistinctFromExhausted(t *testing.T) {
	codeE, bodyE := proxyErrorStatusAndBody(pool.ErrExhausted)
	codeD, bodyD := proxyErrorStatusAndBody(pool.ErrDegraded)

	if codeE != codeD {
		t.Errorf("status codes differ (%d vs %d); both are server-side unavailability", codeE, codeD)
	}
	if bodyE == bodyD {
		t.Fatal("degraded and exhausted produce the same message")
	}
	if !strings.Contains(bodyD, "提取") {
		t.Errorf("the degraded message does not point at extraction: %q", bodyD)
	}
}

// TestBudgetBodyIsDistinctFromExhausted: ErrBudget means candidates existed and all
// failed, which is worth an immediate retry; ErrExhausted means there was nothing to
// try. Collapsing them would tell a client to retry when retrying is pointless, or
// vice versa.
func TestBudgetBodyIsDistinctFromExhausted(t *testing.T) {
	_, bodyE := proxyErrorStatusAndBody(pool.ErrExhausted)
	_, bodyB := proxyErrorStatusAndBody(fmt.Errorf("%w: 超时", dialer.ErrBudget))
	if bodyE == bodyB {
		t.Fatal("budget and exhausted produce the same message")
	}
}

// TestBothWritersAgree is the cross-check that was missing.
//
// The two writers were separate hand-written copies and had already drifted once (one
// documented 503 for a spent cap while the other always answered 502). This asserts the
// shared table is actually used by both, by driving each writer and comparing.
func TestBothWritersAgree(t *testing.T) {
	cases := []struct {
		name string
		err  error
	}{
		{"exhausted", pool.ErrExhausted},
		{"degraded", pool.ErrDegraded},
		{"budget", fmt.Errorf("%w: 超时", dialer.ErrBudget)},
		{"costcap", pool.ErrCostCap},
		{"generic", errors.New("boom")},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			writeProxyError(rec, c.err)
			plainBody := strings.TrimSuffix(rec.Body.String(), "\r\n")
			plainCode := rec.Code

			cw := &captureConn{}
			writeProxyErrorHijacked(cw, c.err)
			raw := cw.String()

			if !strings.Contains(raw, fmt.Sprintf("HTTP/1.1 %d", plainCode)) {
				t.Errorf("hijacked status does not match plain writer's %d:\n%s", plainCode, raw)
			}
			if !strings.Contains(raw, plainBody) {
				t.Errorf("hijacked body does not contain the plain writer's message %q:\n%s",
					plainBody, raw)
			}
		})
	}
}

// TestStrictWaitHasItsOwnMessage.
//
// ErrStrictWait is the most common strict-mode outcome and had no mapping at all: it
// fell through to the generic "上游代理不可用", which tells the operator nothing about
// why the request failed or what to do.
func TestStrictWaitHasItsOwnMessage(t *testing.T) {
	status, body := proxyErrorStatusAndBody(fmt.Errorf("wrap: %w", pool.ErrStrictWait))
	if status != http.StatusBadGateway {
		t.Errorf("status = %d, want 502", status)
	}
	if !strings.Contains(body, "新一批") {
		t.Errorf("body = %q, want it to mention waiting for a new batch", body)
	}
	// And it must be distinguishable from the empty-pool message, since the remedy
	// differs (wait for the batch vs. fix the pool).
	_, empty := proxyErrorStatusAndBody(pool.ErrExhausted)
	if body == empty {
		t.Error("strict-wait and empty-pool render the same body")
	}
}

// TestStrictWaitSocksReplyIsUnreachableNotGeneral.
//
// SOCKS5 has one byte for a reply, so the code is the whole message. 0x01 (general
// failure) reads as "something is broken"; 0x04 (host unreachable) reads as "nothing to
// reach right now", which is what a strict-mode wait timeout actually means.
func TestStrictWaitSocksReplyIsUnreachableNotGeneral(t *testing.T) {
	if got := replyFor(pool.ErrStrictWait); got != 0x04 {
		t.Errorf("replyFor(ErrStrictWait) = %#x, want 0x04", got)
	}
}
