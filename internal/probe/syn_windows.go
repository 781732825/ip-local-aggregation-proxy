//go:build windows

package probe

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand"
	"net"
	"syscall"
	"time"
)

// Winsock constants that the syscall package does not expose.
const (
	ipprotoRaw = 255 // IPPROTO_RAW
	ipHdrIncl  = 2   // IP_HDRINCL
	soRcvTimeo = 0x1006
)

// dialSYN sends one hand-built SYN and waits for SYN/ACK or RST without ever
// completing the handshake.
//
// This is the only pre-check that cannot possibly look like a forwarding
// request, which is why it exists at all. Its verdict is still only
// reachability: a proxy that accepts TCP and then answers CONNECT with 503 looks
// perfectly healthy here.
//
// Windows raw sockets need administrator rights. When they are unavailable the
// error is returned as-is so the caller can treat it as "no information" instead
// of retiring the IP.
// dialSYNImpl is the package-level hook. Tests replace it to simulate a machine without
// raw sockets; nothing in production writes to it.
var dialSYNImpl = dialSYN

func dialSYN(ctx context.Context, dstIP net.IP, dstPort uint16, timeout time.Duration) (net.Conn, error) {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW, ipprotoRaw)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrSYNUnsupported, err)
	}
	if err := syscall.SetsockoptInt(fd, syscall.IPPROTO_IP, ipHdrIncl, 1); err != nil {
		syscall.Close(fd)
		return nil, fmt.Errorf("%w: %w", ErrSYNUnsupported, err)
	}

	rx, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW, syscall.IPPROTO_TCP)
	if err != nil {
		syscall.Close(fd)
		return nil, fmt.Errorf("%w: %w", ErrSYNUnsupported, err)
	}

	srcIP, srcPort, err := localIdentity(dstIP)
	if err != nil {
		syscall.Close(fd)
		syscall.Close(rx)
		return nil, err
	}

	pkt := buildSYN(srcIP, dstIP.To4(), srcPort, dstPort)
	var to syscall.SockaddrInet4
	copy(to.Addr[:], dstIP.To4())
	if err := syscall.Sendto(fd, pkt, 0, &to); err != nil {
		syscall.Close(fd)
		syscall.Close(rx)
		return nil, fmt.Errorf("发送 SYN 失败: %w", err)
	}

	deadline := time.Now().Add(timeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	tv := syscall.NsecToTimeval(time.Until(deadline).Nanoseconds())
	_ = syscall.SetsockoptTimeval(rx, syscall.SOL_SOCKET, soRcvTimeo, &tv)

	buf := make([]byte, 1500)
	for {
		n, from, err := syscall.Recvfrom(rx, buf, 0)
		if err != nil {
			syscall.Close(fd)
			syscall.Close(rx)
			if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
				return nil, errors.New("SYN 无应答（超时）")
			}
			return nil, err
		}
		sa, ok := from.(*syscall.SockaddrInet4)
		if !ok || sa.Port != int(dstPort) || sa.Addr != to.Addr {
			continue
		}
		verdict, ok := classifyTCPResponse(buf[:n], srcPort, dstPort)
		if !ok {
			continue
		}
		syscall.Close(fd)
		syscall.Close(rx)
		if verdict == tcpReset {
			return nil, errors.New("SYN 被 RST 拒绝（端口未开放）")
		}
		// SYN/ACK received: the port is listening. We deliberately send no ACK,
		// so the peer's half-open connection times out on its own.
		return &synConn{}, nil
	}
}

// synConn is a placeholder net.Conn: the probe never carries data, and the
// underlying sockets are already closed. It exists so callers can defer Close
// without a nil check.
type synConn struct{}

func (synConn) Read([]byte) (int, error)         { return 0, errors.New("关闭") }
func (synConn) Write(b []byte) (int, error)      { return 0, errors.New("关闭") }
func (synConn) Close() error                     { return nil }
func (synConn) LocalAddr() net.Addr              { return nil }
func (synConn) RemoteAddr() net.Addr             { return nil }
func (synConn) SetDeadline(time.Time) error      { return nil }
func (synConn) SetReadDeadline(time.Time) error  { return nil }
func (synConn) SetWriteDeadline(time.Time) error { return nil }

type tcpVerdict int

const (
	tcpSYNACK tcpVerdict = iota
	tcpReset
)

// classifyTCPResponse inspects an IP packet and reports whether it is a SYN/ACK
// or a RST for the connection we opened.
func classifyTCPResponse(pkt []byte, srcPort, dstPort uint16) (tcpVerdict, bool) {
	if len(pkt) < 20 {
		return 0, false
	}
	ihl := int(pkt[0]&0x0f) * 4
	if ihl < 20 || len(pkt) < ihl+20 {
		return 0, false
	}
	if pkt[9] != syscall.IPPROTO_TCP {
		return 0, false
	}
	tcp := pkt[ihl:]
	if binary.BigEndian.Uint16(tcp[0:2]) != dstPort { // source must be our target
		return 0, false
	}
	if binary.BigEndian.Uint16(tcp[2:4]) != srcPort { // destination is our source port
		return 0, false
	}
	flags := tcp[13]
	switch {
	case flags&0x12 == 0x12: // SYN + ACK
		return tcpSYNACK, true
	case flags&0x04 != 0: // RST
		return tcpReset, true
	}
	return 0, false
}

// buildSYN assembles an IPv4 + TCP SYN packet with correct checksums.
func buildSYN(src, dst net.IP, srcPort, dstPort uint16) []byte {
	const ipLen, tcpLen = 20, 20
	pkt := make([]byte, ipLen+tcpLen)

	pkt[0] = 0x45 // IPv4, IHL 5
	pkt[1] = 0
	binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
	binary.BigEndian.PutUint16(pkt[4:6], uint16(rand.Intn(0xffff)))
	pkt[6] = 0x40 // DF
	pkt[8] = 64   // TTL
	pkt[9] = syscall.IPPROTO_TCP
	copy(pkt[12:16], src.To4())
	copy(pkt[16:20], dst.To4())
	binary.BigEndian.PutUint16(pkt[10:12], checksum(pkt[:ipLen]))

	tcp := pkt[ipLen:]
	binary.BigEndian.PutUint16(tcp[0:2], srcPort)
	binary.BigEndian.PutUint16(tcp[2:4], dstPort)
	binary.BigEndian.PutUint32(tcp[4:8], uint32(rand.Int31()))
	tcp[12] = 5 << 4 // data offset
	tcp[13] = 0x02   // SYN
	binary.BigEndian.PutUint16(tcp[14:16], 64240)
	binary.BigEndian.PutUint16(tcp[16:18], checksum(pseudoHeader(src, dst, tcp)))
	return pkt
}

func pseudoHeader(src, dst net.IP, tcp []byte) []byte {
	ph := make([]byte, 12+len(tcp))
	copy(ph[0:4], src.To4())
	copy(ph[4:8], dst.To4())
	ph[9] = syscall.IPPROTO_TCP
	binary.BigEndian.PutUint16(ph[10:12], uint16(len(tcp)))
	copy(ph[12:], tcp)
	return ph
}

// checksum is the standard internet checksum (RFC 1071).
func checksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

// localIdentity picks the source IP the OS would use for dst, plus a random
// high source port.
func localIdentity(dst net.IP) (net.IP, uint16, error) {
	// A UDP "connect" costs no packets: it only asks the routing table which
	// local address would be used.
	c, err := net.Dial("udp", net.JoinHostPort(dst.String(), "9"))
	if err != nil {
		return nil, 0, fmt.Errorf("无法确定出口地址: %w", err)
	}
	defer c.Close()
	la, ok := c.LocalAddr().(*net.UDPAddr)
	if !ok || la.IP == nil {
		return nil, 0, errors.New("无法确定出口地址")
	}
	return la.IP.To4(), uint16(20000 + rand.Intn(40000)), nil
}
