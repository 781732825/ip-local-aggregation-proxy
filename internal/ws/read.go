package ws

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// maxMessage bounds a single assembled message.
//
// The console sends JSON commands of a few hundred bytes. A limit is not about memory
// paranoia -- it is what stops a client from making the panel allocate without bound, and
// 1 MiB is two orders of magnitude above anything the protocol needs.
const maxMessage = 1 << 20

// Message is one complete inbound message.
type Message struct {
	// Type is OpText or OpBinary.
	Type byte
	Data []byte
}

// ReadMessage returns the next complete message, handling control frames internally
// (pong replies, ping answers, close handshakes) and reassembling fragments.
//
// Fragmentation is not exotic: a browser splits a message when its own buffer fills, and
// a control frame may legally arrive between two fragments. Ignoring either would make the
// console work in testing and fail on a large payload.
func (c *Conn) ReadMessage() (Message, error) {
	var (
		buf     []byte
		msgType byte
		started bool
	)
	for {
		fin, op, payload, err := c.readFrame()
		if err != nil {
			return Message{}, err
		}
		switch op {
		case OpPing:
			// Answer immediately, as RFC 6455 5.5.2 requires.
			if err := c.writeFrame(OpPong, payload); err != nil {
				return Message{}, err
			}
			continue
		case OpPong:
			continue
		case OpClose:
			// Echo the close and report a clean shutdown. Not echoing leaves the peer
			// waiting for the handshake to complete.
			code := []byte{0x03, 0xe8}
			if len(payload) >= 2 {
				code = payload[:2]
			}
			_ = c.writeFrame(OpClose, code)
			return Message{}, ErrClosed
		case OpContinuation:
			if !started {
				return Message{}, fmt.Errorf("%w: 收到续帧但没有起始帧", ErrProtocol)
			}
		case OpText, OpBinary:
			if started {
				return Message{}, fmt.Errorf("%w: 上一条消息尚未结束就开始了新的", ErrProtocol)
			}
			started = true
			msgType = op
		default:
			return Message{}, fmt.Errorf("%w: 未知 opcode %#x", ErrProtocol, op)
		}

		if len(buf)+len(payload) > maxMessage {
			return Message{}, fmt.Errorf("%w: 消息超过 %d 字节", ErrProtocol, maxMessage)
		}
		buf = append(buf, payload...)
		if fin {
			return Message{Type: msgType, Data: buf}, nil
		}
	}
}

// readFrame decodes exactly one frame, unmasking the payload.
//
// Every length form and the mask bit are checked rather than assumed: a client is required
// to mask (RFC 6455 5.1), and a server that accepts unmasked frames is accepting traffic
// that a cache-poisoning proxy could have injected.
func (c *Conn) readFrame() (fin bool, op byte, payload []byte, err error) {
	var h [2]byte
	if _, err := io.ReadFull(c.br, h[:]); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return false, 0, nil, ErrClosed
		}
		return false, 0, nil, err
	}
	fin = h[0]&0x80 != 0
	if h[0]&0x70 != 0 {
		// RSV bits are only legal with a negotiated extension, and none is negotiated.
		return false, 0, nil, fmt.Errorf("%w: RSV 位非零（未协商扩展）", ErrProtocol)
	}
	op = h[0] & 0x0f
	masked := h[1]&0x80 != 0
	length := int64(h[1] & 0x7f)

	switch length {
	case 126:
		var ext [2]byte
		if _, err := io.ReadFull(c.br, ext[:]); err != nil {
			return false, 0, nil, err
		}
		length = int64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err := io.ReadFull(c.br, ext[:]); err != nil {
			return false, 0, nil, err
		}
		v := binary.BigEndian.Uint64(ext[:])
		if v > maxMessage {
			return false, 0, nil, fmt.Errorf("%w: 帧长度 %d 超过上限", ErrProtocol, v)
		}
		length = int64(v)
	}
	if length < 0 || length > maxMessage {
		return false, 0, nil, fmt.Errorf("%w: 帧长度 %d 非法", ErrProtocol, length)
	}
	if !masked {
		return false, 0, nil, fmt.Errorf("%w: 客户端帧未加掩码", ErrProtocol)
	}
	// Control frames must not be fragmented and must be tiny (RFC 6455 5.5).
	if op >= 0x8 && (length > 125 || !fin) {
		return false, 0, nil, fmt.Errorf("%w: 控制帧被分片或过长", ErrProtocol)
	}

	var mask [4]byte
	if _, err := io.ReadFull(c.br, mask[:]); err != nil {
		return false, 0, nil, err
	}
	payload = make([]byte, length)
	if _, err := io.ReadFull(c.br, payload); err != nil {
		return false, 0, nil, err
	}
	for i := range payload {
		payload[i] ^= mask[i%4]
	}
	return fin, op, payload, nil
}
