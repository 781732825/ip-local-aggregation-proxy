package ws

import (
	"bufio"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// magicGUID is the constant from RFC 6455 section 1.3. Together with the client's key it
// produces Sec-WebSocket-Accept, which is what proves to the browser that the server
// actually understood the handshake rather than echoing a 101 status.
const magicGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

// Opcodes from RFC 6455 section 5.2.
const (
	OpContinuation = 0x0
	OpText         = 0x1
	OpBinary       = 0x2
	OpClose        = 0x8
	OpPing         = 0x9
	OpPong         = 0xA
)

// Accept computes Sec-WebSocket-Accept for a client key.
func Accept(key string) string {
	h := sha1.New()
	io.WriteString(h, key)
	io.WriteString(h, magicGUID)
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}

// ErrClosed means the peer completed a close handshake.
var ErrClosed = errors.New("websocket: 连接已关闭")

// ErrProtocol means the peer sent something RFC 6455 does not allow.
var ErrProtocol = errors.New("websocket: 协议错误")

// Conn is one accepted WebSocket connection.
//
// Writes are serialised with a mutex: a push from the metrics ticker and a reply from an
// RPC handler can be concurrent, and interleaving two frames on one socket corrupts the
// stream in a way the peer cannot recover from.
type Conn struct {
	conn net.Conn
	br   *bufio.Reader

	wmu  sync.Mutex
	dead time.Time // absolute write deadline, refreshed per frame

	// closeOnce guards sending exactly one close frame.
	closeOnce sync.Once
	closeSent bool
}

// Upgrader validates and completes the handshake.
//
// CheckOrigin defaults to requiring the Origin header to be absent or equal to the Host.
// That is the rule a same-origin admin console wants: the panel is served from the same
// address it calls, so a cross-origin WebSocket attempt is either a mistake or an attack,
// and a console that reads upstream proxy credentials is not a place to be permissive.
// It is a field rather than a constant so a test can drive a handshake from a fake Origin.
type Upgrader struct {
	CheckOrigin func(r *http.Request) bool
}

// Upgrade takes over the connection and returns it as a Conn.
//
// It hijacks the socket, so after a successful call nothing may write to the
// http.ResponseWriter. Every failure before the hijack is reported as an HTTP error, which
// is the only way a browser learns why its upgrade was refused.
func (u Upgrader) Upgrade(w http.ResponseWriter, r *http.Request) (*Conn, error) {
	if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") ||
		!headerHasToken(r.Header.Get("Connection"), "upgrade") {
		http.Error(w, "需要 WebSocket 升级请求", http.StatusUpgradeRequired)
		return nil, fmt.Errorf("不是 websocket 升级请求")
	}
	if r.Method != http.MethodGet {
		http.Error(w, "WebSocket 需要 GET", http.StatusMethodNotAllowed)
		return nil, fmt.Errorf("方法不是 GET")
	}
	if v := r.Header.Get("Sec-WebSocket-Version"); v != "13" {
		w.Header().Set("Sec-WebSocket-Version", "13")
		http.Error(w, "只支持 WebSocket 版本 13", http.StatusUpgradeRequired)
		return nil, fmt.Errorf("websocket 版本 %q", v)
	}
	key := strings.TrimSpace(r.Header.Get("Sec-WebSocket-Key"))
	if key == "" {
		http.Error(w, "缺少 Sec-WebSocket-Key", http.StatusBadRequest)
		return nil, fmt.Errorf("缺少 key")
	}
	check := u.CheckOrigin
	if check == nil {
		check = DefaultOriginCheck
	}
	if !check(r) {
		http.Error(w, "WebSocket 来源不被允许", http.StatusForbidden)
		return nil, fmt.Errorf("origin %q 被拒绝", r.Header.Get("Origin"))
	}

	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "服务器不支持连接劫持", http.StatusInternalServerError)
		return nil, fmt.Errorf("不支持 hijack")
	}
	netConn, brw, err := hj.Hijack()
	if err != nil {
		http.Error(w, "劫持连接失败", http.StatusInternalServerError)
		return nil, err
	}

	// The 101 must be written by hand: net/http will not do it after a hijack, and the
	// buffered writer may already hold bytes the client pipelined.
	var resp strings.Builder
	resp.WriteString("HTTP/1.1 101 Switching Protocols\r\n")
	resp.WriteString("Upgrade: websocket\r\n")
	resp.WriteString("Connection: Upgrade\r\n")
	resp.WriteString("Sec-WebSocket-Accept: " + Accept(key) + "\r\n\r\n")
	if _, err := io.WriteString(netConn, resp.String()); err != nil {
		netConn.Close()
		return nil, err
	}
	_ = netConn.SetDeadline(time.Time{})

	// Any bytes already buffered by net/http belong to the first frame; dropping them
	// would lose the client's first message.
	rd := io.Reader(netConn)
	if n := brw.Reader.Buffered(); n > 0 {
		head, _ := brw.Reader.Peek(n)
		rd = io.MultiReader(strings.NewReader(string(head)), netConn)
	}
	return &Conn{conn: netConn, br: bufio.NewReaderSize(rd, 32*1024)}, nil
}

// DefaultOriginCheck accepts a missing Origin, or an Origin whose host equals the
// request's Host.
//
// Origin is set by browsers and cannot be forged from JavaScript, so comparing it to Host
// is a same-origin policy that works without knowing the deployment's hostname. A missing
// Origin is allowed because non-browser clients (this project's own tests, curl) do not
// send one, and they cannot be a CSRF vector: an attacker's page always sends it.
func DefaultOriginCheck(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true
	}
	// Trim the scheme so http://host and ws://host compare equal.
	rest := origin
	if i := strings.Index(rest, "://"); i >= 0 {
		rest = rest[i+3:]
	}
	return strings.EqualFold(rest, r.Host)
}

// headerHasToken reports whether a comma-separated header contains a token.
func headerHasToken(v, want string) bool {
	for _, tok := range strings.Split(v, ",") {
		if strings.EqualFold(strings.TrimSpace(tok), want) {
			return true
		}
	}
	return false
}

// SetWriteDeadline bounds subsequent writes.
func (c *Conn) SetWriteDeadline(t time.Time) {
	c.wmu.Lock()
	c.dead = t
	c.wmu.Unlock()
}

// WriteText sends one unfragmented text frame.
func (c *Conn) WriteText(p []byte) error { return c.writeFrame(OpText, p) }

func (c *Conn) writeFrame(op byte, p []byte) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if c.closeSent {
		return ErrClosed
	}
	if c.dead.IsZero() {
		_ = c.conn.SetWriteDeadline(time.Time{})
	} else {
		_ = c.conn.SetWriteDeadline(c.dead)
	}

	head := make([]byte, 0, 10)
	head = append(head, 0x80|op) // FIN, no RSV bits

	n := len(p)
	switch {
	case n < 126:
		head = append(head, byte(n))
	case n <= 0xffff:
		head = append(head, 126, byte(n>>8), byte(n))
	default:
		head = append(head, 127)
		var l [8]byte
		binary.BigEndian.PutUint64(l[:], uint64(n))
		head = append(head, l[:]...)
	}
	// Server-to-client frames are never masked (RFC 6455 5.1).
	if _, err := c.conn.Write(head); err != nil {
		return err
	}
	if n > 0 {
		if _, err := c.conn.Write(p); err != nil {
			return err
		}
	}
	return nil
}

// WritePing sends a ping, used as a keepalive so a dead TCP connection is noticed by the
// write failing rather than by the client disappearing silently behind a NAT.
func (c *Conn) WritePing() error { return c.writeFrame(OpPing, nil) }

// Close sends a close frame (if one has not been sent) and closes the socket.
func (c *Conn) Close() error {
	c.closeOnce.Do(func() {
		c.wmu.Lock()
		c.closeSent = true
		c.wmu.Unlock()
		// Best effort: the peer may already be gone, and failing to tell it so is not
		// something the caller can act on.
		_ = c.writeFrameRaw(OpClose, []byte{0x03, 0xe8}) // 1000 normal closure
	})
	return c.conn.Close()
}

// writeFrameRaw writes a frame without consulting closeSent, so Close can use it after
// marking the connection closed to further writes.
func (c *Conn) writeFrameRaw(op byte, p []byte) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if c.dead.IsZero() {
		_ = c.conn.SetWriteDeadline(time.Time{})
	}
	head := make([]byte, 0, 10)
	head = append(head, 0x80|op)
	if len(p) < 126 {
		head = append(head, byte(len(p)))
	} else {
		head = append(head, 126, byte(len(p)>>8), byte(len(p)))
	}
	if _, err := c.conn.Write(head); err != nil {
		return err
	}
	if len(p) > 0 {
		_, err := c.conn.Write(p)
		return err
	}
	return nil
}

// RemoteAddr reports the peer address, for logging.
func (c *Conn) RemoteAddr() net.Addr { return c.conn.RemoteAddr() }
