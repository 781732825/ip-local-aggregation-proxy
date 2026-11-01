package applog

import (
	"sync"
	"testing"
	"time"
)

// TestUnsubscribeConcurrentWithAddIsSafe.
//
// Subscribe used to close the channel in its unsubscribe func. Add snapshots the
// subscriber list under the lock, releases it, and then sends -- so a concurrent
// unsubscribe-and-close turned the send into either "send on closed channel" (panic)
// or a data race, depending on timing. It showed up as a one-in-five failure of an
// unrelated admin SSE test under -race, which is exactly how such a bug reaches
// production: no single test owned it.
//
// The contract now: unsubscribe only unregisters. Nothing closes the channel, so a
// sender that snapshotted the list earlier just drops the line.
//
// Run with -race to catch a regression as a race; without it the old code panics.
func TestUnsubscribeConcurrentWithAddIsSafe(t *testing.T) {
	r := NewRing(64)

	stop := make(chan struct{})
	var wg sync.WaitGroup

	// One producer, hammering Add.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			r.Add(Line{TS: time.Now(), Level: "info", Msg: "x"})
			if i%64 == 0 {
				time.Sleep(time.Millisecond)
			}
		}
	}()

	// Many subscribe/unsubscribe cycles racing with it.
	for w := 0; w < 4; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 2000; i++ {
				ch, unsub := r.Subscribe()
				// Drain a little so a full buffer never delays the producer.
				select {
				case <-ch:
				default:
				}
				unsub()
				// Calling it twice must also be safe: handlers defer it and may also
				// call it on an early return.
				unsub()
			}
		}()
	}

	time.Sleep(150 * time.Millisecond)
	close(stop)
	wg.Wait()

	// The ring must still be usable afterwards.
	r.Add(Line{TS: time.Now(), Level: "info", Msg: "after"})
	if got := r.LastSeq(); got == 0 {
		t.Fatal("ring stopped accepting lines")
	}
}

// TestUnsubscribedSubscriberReceivesNothingMore pins the observable half: after
// unsubscribe, new lines must not be delivered to that channel.
func TestUnsubscribedSubscriberReceivesNothingMore(t *testing.T) {
	r := NewRing(16)
	ch, unsub := r.Subscribe()
	unsub()

	r.Add(Line{TS: time.Now(), Level: "info", Msg: "after-unsub"})

	select {
	case l := <-ch:
		t.Fatalf("received %q after unsubscribing", l.Msg)
	case <-time.After(50 * time.Millisecond):
	}
}

// TestLiveSubscriberStillReceives is the control: the change must not stop delivery
// to subscribers that are still registered, or the log panel goes silent.
func TestLiveSubscriberStillReceives(t *testing.T) {
	r := NewRing(16)
	ch, unsub := r.Subscribe()
	defer unsub()

	r.Add(Line{TS: time.Now(), Level: "info", Msg: "live"})

	select {
	case l := <-ch:
		if l.Msg != "live" {
			t.Fatalf("got %q, want live", l.Msg)
		}
	case <-time.After(time.Second):
		t.Fatal("a live subscriber received nothing")
	}
}
