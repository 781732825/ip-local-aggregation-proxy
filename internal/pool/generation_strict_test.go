package pool

import (
	"context"
	"testing"
	"time"

	srcpkg "ipproxy/internal/source"
)

// TestStrictDynamicOnlyWaitsDespiteHealthyFixed is the mode/blindness regression.
//
// awaitGeneration asked usableLocked() whether the pool was stocked. That count
// ignores the pool mode, so a healthy FIXED entry satisfied it in dynamic_only --
// strict mode skipped the wait, Acquire then found nothing selectable, and the request
// failed immediately with "pool empty". Strict mode exists precisely to wait there.
func TestStrictDynamicOnlyWaitsDespiteHealthyFixed(t *testing.T) {
	p := testPool(t)
	p.SetMode("dynamic_only")
	p.mu.Lock()
	p.refresh.mode = "strict"
	p.refresh.strictWaitTimeout = 300 * time.Millisecond
	p.entries["http://9.9.9.9:9"] = &Entry{
		Proxy:    srcpkg.Proxy{Scheme: "http", Addr: "9.9.9.9:9"},
		Kind:     KindFixed,
		State:    StateFresh,
		ExpireAt: time.Now().Add(time.Hour),
	}
	p.mu.Unlock()

	start := time.Now()
	_, err := p.Acquire(context.Background(), AcquireOpts{ClientKey: "c"})
	elapsed := time.Since(start)
	t.Logf("RESULT elapsed=%v err=%v", elapsed.Round(time.Millisecond), err)
	if elapsed < 250*time.Millisecond {
		t.Errorf("returned in %v; strict mode skipped the wait because a fixed entry "+
			"counted as usable", elapsed)
	}
}
