// Package ws is a small RFC 6455 server-side implementation.
//
// Why not a library: this project ships as one binary built with GOPROXY=off, and its
// whole dependency list is golang.org/x/sys plus the pure-Go SQLite driver. A WebSocket
// implementation for a single same-origin admin console needs four things -- the
// handshake, frame decoding, frame encoding, and close/ping handling -- and everything
// else a library provides (client mode, extensions, subprotocol negotiation, permessage
// deflate) would be dead weight in a binary that is copied onto a Windows desktop.
//
// The parts that are easy to get wrong, and are therefore written once and tested:
//
//   - the Sec-WebSocket-Accept hash (SHA-1 of key + GUID, base64)
//   - the client-mask requirement (frames from a client MUST be masked, ours MUST NOT)
//   - the 7/16/64-bit payload length forms
//   - continuation frames, and control frames that may arrive between them
//   - the distinction between a clean close and a dropped TCP connection
package ws
