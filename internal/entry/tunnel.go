package entry

import (
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// TunnelTimeouts bounds a blind tunnel after it has been established.
//
// A short-lived upstream can complete the CONNECT handshake and then never
// deliver a byte. Without these bounds the client would sit until its own
// timeout, which is exactly the stall this gateway must never cause.
type TunnelTimeouts struct {
	// Idle closes the tunnel when neither direction moves for this long.
	Idle time.Duration
	// FirstByte closes the tunnel when the client already sent a request but the
	// upstream delivered nothing back within this long. Zero disables the check.
	FirstByte time.Duration
	// FirstByteDeadline is an absolute version of FirstByte, used when a caller
	// has already spent part of the client's budget connecting. It wins when
	// earlier than FirstByte would be.
	FirstByteDeadline time.Time
	// HardDeadline is the absolute moment by which the client must be answered
	// or disconnected, regardless of the per-check timers below. It is what makes
	// the total_timeout promise hold even when dialing consumed most of it.
	HardDeadline time.Time
	// Stall closes a tunnel that started moving and then stopped mid-handshake.
	// Shorter than Idle because a client in the middle of a TLS handshake is
	// blocked, not politely idle.
	Stall time.Duration
	// ExpectTLS rejects a tunnel whose first upstream byte is not a TLS record.
	// This provider's HTTP upstreams answer "200 Connection Established" and then
	// inject a Squid error page; without this check the client fails with an
	// opaque TLS error and, worse, retries into the same dead IP.
	ExpectTLS bool
	// OnBadProxy is called when ExpectTLS rejects the upstream, so the caller can
	// retire the IP and let the client's retry land somewhere else.
	OnBadProxy func(reason string)
}

// TunnelStats reports what flowed through a tunnel and why it ended.
type TunnelStats struct {
	// Up is client→upstream bytes; Down is upstream→client bytes.
	Up, Down int64
	Reason   string
}

// EntryStats is what the time-series store needs from an entry point.
//
// A function type rather than an interface: the three entries share no other shape, and
// an interface would force one on them. Nil by default, so every existing constructor
// call keeps working and a nil callback records nothing -- exactly the behaviour before
// this existed.
//
// It exists because stat.Store.NoteProcess and AddBytes were written, tested, and never
// called: the panel's per-process table, the bytes_up/bytes_down series and the
// "requests" counter in every chart were therefore permanently zero. A counter nobody
// increments is indistinguishable from a counter that is always zero, which is how it
// survived a green suite for a whole audit round.
type EntryStats func(entry, dst string, st TunnelStats)

// liveFirstByteTimers counts armed first-byte timers that have not been stopped yet.
//
// Exists so a test can prove the timer is released when a tunnel ends quickly. It is the
// only externally observable consequence of stopping the timer: a pending time.AfterFunc
// keeps its closure (and therefore both sockets) alive until it fires, which no amount of
// goroutine counting reveals because a timer is not a goroutine. Nothing reads it in
// production.
var liveFirstByteTimers atomic.Int64

// pipeTunnel shuttles bytes both ways until one side is done, the tunnel goes
// idle, or the upstream fails to answer the first request. It always closes
// both connections before returning.
func pipeTunnel(client net.Conn, clientReader io.Reader, up net.Conn, t TunnelTimeouts) TunnelStats {
	var (
		upBytes      int64
		downBytes    int64
		lastActivity int64

		reasonOnce sync.Once
		reason     string

		upCloseOnce     sync.Once
		clientCloseOnce sync.Once
		wg              sync.WaitGroup
	)
	setReason := func(s string) { reasonOnce.Do(func() { reason = s }) }
	touch := func() { atomic.StoreInt64(&lastActivity, time.Now().UnixNano()) }
	stallStop := make(chan struct{})
	defer close(stallStop)
	closeUp := func() { upCloseOnce.Do(func() { _ = up.Close() }) }
	closeClient := func() { clientCloseOnce.Do(func() { _ = client.Close() }) }

	// firstByteTimer closes the upstream once the client has spoken and nothing
	// came back. A timer is used instead of a read deadline because the read may
	// already be blocked with the idle deadline when the client's first byte
	// arrives, and a deadline cannot be revised from another goroutine safely.
	var firstByteFired int32
	// firstByteTimer is kept so it can be stopped when the tunnel ends.
	//
	// time.AfterFunc's return value used to be discarded, which left one live timer per
	// established tunnel for up to the full FirstByte window even after a fast, entirely
	// successful exchange. Each pending timer pins its closure, and the closure pins this
	// connection and the upstream socket: at 256 concurrent connections with an 8s
	// first-byte window that is a bounded but real retention that grows with churn, and it
	// is pure waste -- the tunnel it was guarding is already gone.
	var firstByteTimer *time.Timer
	defer func() {
		// Stop reports false when the timer already fired; in that case its callback has
		// run and the counter was never incremented for it in this defer.
		if firstByteTimer != nil && firstByteTimer.Stop() {
			liveFirstByteTimers.Add(-1)
		}
	}()
	armFirstByte := func() {
		// FirstByte == 0 disables the check entirely.
		if t.FirstByte <= 0 {
			return
		}
		d := t.FirstByte
		// Hard ceiling from the client's own patience: whatever the config says,
		// the request must be answered or dropped inside the budget.
		if !t.HardDeadline.IsZero() {
			if left := time.Until(t.HardDeadline); left < d {
				d = left
			}
		}
		if !t.FirstByteDeadline.IsZero() {
			if left := time.Until(t.FirstByteDeadline); left < d {
				d = left
			}
			// If the whole window was spent dialing, still give the client a
			// short one: hanging up instantly looks like a broken proxy rather
			// than a dead upstream.
			if d <= 0 {
				d = 2 * time.Second
			}
		}
		liveFirstByteTimers.Add(1)
		firstByteTimer = time.AfterFunc(d, func() {
			liveFirstByteTimers.Add(-1)
			atomic.StoreInt32(&firstByteFired, 1)
			if atomic.LoadInt64(&upBytes) == 0 {
				setReason("upstream_first_byte_timeout")
				closeUp()
			}
		})
	}

	// Hard ceiling, enforced independently of every other timer: whatever the
	// tunnel is doing, the client gets an answer or a disconnect within the
	// budget it was promised.
	go func() {
		if t.HardDeadline.IsZero() {
			return
		}
		d := time.Until(t.HardDeadline)
		if d <= 0 {
			setReason("budget_exhausted")
			closeUp()
			closeClient()
			return
		}
		timer := time.NewTimer(d)
		defer timer.Stop()
		select {
		case <-stallStop:
			return
		case <-timer.C:
			setReason("budget_exhausted")
			closeUp()
			closeClient()
		}
	}()

	// The stall watchdog closes a tunnel that produced some bytes and then went
	// quiet mid-handshake. tunnel_idle covers "politely idle after the
	// conversation"; this covers "started answering but never finished", which a
	// client experiences as an indefinite wait. It is reset by any byte in either
	// direction and polls at a bounded interval so detection is not late.
	go func() {
		if t.Stall <= 0 {
			return
		}
		tick := t.Stall / 4
		if tick > 200*time.Millisecond {
			tick = 200 * time.Millisecond
		}
		if tick < 20*time.Millisecond {
			tick = 20 * time.Millisecond
		}
		ticker := time.NewTicker(tick)
		defer ticker.Stop()
		for {
			select {
			case <-stallStop:
				return
			case <-ticker.C:
				last := atomic.LoadInt64(&lastActivity)
				if last == 0 {
					continue
				}
				if time.Since(time.Unix(0, last)) > t.Stall {
					setReason("upstream_stalled")
					closeUp()
					return
				}
			}
		}
	}()

	// upstream -> client
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer setReason("upstream_closed")
		buf := make([]byte, 32*1024)
		for {
			if t.Idle > 0 {
				if err := up.SetReadDeadline(time.Now().Add(t.Idle)); err != nil {
					return
				}
			}
			n, err := up.Read(buf)
			if n > 0 {
				if t.ExpectTLS && atomic.LoadInt64(&upBytes) == 0 && buf[0] != 0x16 {
					setReason("upstream_not_tls")
					if t.OnBadProxy != nil {
						t.OnBadProxy(reason)
					}
					// Do not forward the bogus payload.
					break
				}
				atomic.AddInt64(&upBytes, int64(n))
				touch()
				if _, werr := client.Write(buf[:n]); werr != nil {
					setReason("client_write_error")
					break
				}
			}
			if err != nil {
				if isTimeout(err) && atomic.LoadInt32(&firstByteFired) == 0 {
					setReason("idle_timeout")
				}
				break
			}
		}
		// Upstream side is finished; unblock the other direction.
		closeUp()
		closeClient()
	}()

	// client -> upstream
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer setReason("client_closed")
		buf := make([]byte, 32*1024)
		for {
			if t.Idle > 0 {
				if err := client.SetReadDeadline(time.Now().Add(t.Idle)); err != nil {
					return
				}
			}
			n, err := clientReader.Read(buf)
			if n > 0 {
				if atomic.AddInt64(&downBytes, int64(n)) == int64(n) {
					armFirstByte() // very first client byte: start the answer clock
				}
				if _, werr := up.Write(buf[:n]); werr != nil {
					setReason("upstream_write_error")
					break
				}
			}
			if err != nil {
				if isTimeout(err) {
					setReason("client_idle_timeout")
				}
				break
			}
		}
		closeUp()
		closeClient()
	}()

	wg.Wait()
	closeUp()
	closeClient()
	return TunnelStats{
		Up:     atomic.LoadInt64(&downBytes),
		Down:   atomic.LoadInt64(&upBytes),
		Reason: reason,
	}
}

func isTimeout(err error) bool {
	ne, ok := err.(net.Error)
	return ok && ne.Timeout()
}
