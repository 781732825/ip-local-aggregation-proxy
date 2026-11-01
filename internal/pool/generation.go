package pool

import (
	"context"
	"errors"
	"fmt"
	"time"

	"ipproxy/internal/config"
)

// Generation-based refresh.
//
// A "generation" is one extracted batch. The refresh policy decides how the next
// batch is obtained when the current one runs out:
//
//	prefetch: fetch the replacement before the current batch expires, so the pool
//	          always has a warm set of IPs and requests never wait. Old and new
//	          briefly coexist; whichever has the later deadline wins the pick.
//	strict:   the whole batch dies at once and requests block until the
//	          replacement arrives, bounded by strict_wait_timeout, then fail fast.
//
// Two invariants hold in both modes:
//
//   - an expiring generation only affects new connections. Established tunnels
//     keep their lease until the client closes, so a 60s TTL never kills a
//     download that is already running.
//   - each extracted batch gets its own deadline (now + generation_ttl). A batch
//     acquired mid-generation by the low-watermark refill is the exception: it is
//     clamped to the current generation's deadline so one generation stays one
//     coherent window.

// GenState is the panel projection of the current generation.
type GenState struct {
	// Gen is the newest generation number, from 1 up.
	Gen int64 `json:"gen"`
	// Mode mirrors refresh.mode.
	Mode string `json:"mode"`
	// ExpiresIn is seconds until the newest generation expires, negative when
	// already expired.
	ExpiresIn int64 `json:"expires_in_secs"`
	// TTL is the configured generation lifetime in seconds.
	TTL int64 `json:"ttl_secs"`
	// Waiting is how many requests are currently blocked on a new generation.
	Waiting int `json:"waiting"`
	// Prefetching is true while the replacement batch is being fetched.
	Prefetching bool `json:"prefetching"`
	// NextReady is true when the replacement was acquired before the previous
	// generation expired, i.e. the prefetch actually overlapped.
	NextReady bool `json:"next_ready"`
}

// ErrStrictWait is returned when a strict-mode request waited past
// strict_wait_timeout without a fresh generation.
var ErrStrictWait = errors.New("等待新一批代理 IP 超时")

// refreshCfg is the subset of refresh settings the pool needs. Kept separate
// from config so the pool does not import the config package's full schema.
type refreshCfg struct {
	mode              string
	generationTTL     time.Duration
	prefetchLead      time.Duration
	strictWaitTimeout time.Duration
}

// SetRefresh swaps the refresh policy at runtime (settings page). Entries already
// in the pool keep their own deadline; only the next generation is affected.
func (p *Pool) SetRefresh(mode string, ttl, prefetchLead, strictWait time.Duration) {
	if mode != "prefetch" && mode != "strict" {
		mode = "prefetch"
	}
	if ttl <= 0 {
		ttl = 60 * time.Second
	}
	if prefetchLead < 0 {
		prefetchLead = 0
	}
	p.mu.Lock()
	p.refresh = refreshCfg{
		mode:              mode,
		generationTTL:     ttl,
		prefetchLead:      prefetchLead,
		strictWaitTimeout: strictWait,
	}
	p.signalLocked()
	p.mu.Unlock()
}

// Generation returns a snapshot of the current generation for the panel.
func (p *Pool) Generation() GenState {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.genStateLocked()
}

func (p *Pool) genStateLocked() GenState {
	gs := GenState{
		Gen:         p.gen,
		Mode:        p.refresh.mode,
		TTL:         int64(p.refresh.generationTTL.Seconds()),
		Waiting:     p.genWaiters,
		Prefetching: p.genFetching,
		NextReady:   p.genNextReady,
	}
	if gs.Mode == "" {
		gs.Mode = "prefetch"
	}
	if !p.genExpire.IsZero() {
		gs.ExpiresIn = int64(time.Until(p.genExpire).Seconds())
	}
	return gs
}

// rotationPointLocked reports the moment the replacement should be fetched.
// Prefetch pulls it in early; strict waits until the batch is actually dead.
func (p *Pool) rotationPointLocked() time.Time {
	lead := p.refresh.prefetchLead
	if p.refresh.mode == "strict" {
		// Strict mode never pre-fetches: doing so would defeat the hard cutover
		// and make the two modes indistinguishable.
		lead = 0
	}
	return p.genExpire.Add(-lead)
}

// stampBatchLocked assigns expiry to a freshly extracted batch and reports the
// generation it belongs to.
//
// A batch that arrives at or past the rotation point opens a new generation with
// its own full TTL. A batch that arrives earlier (the low-watermark top-up) joins
// the current generation and is clamped to the current deadline, so one
// generation remains one coherent window.
func (p *Pool) stampBatchLocked(list []sourceProxy, now time.Time) int64 {
	ttl := p.refresh.generationTTL
	if ttl <= 0 {
		ttl = 60 * time.Second
	}

	openNew := p.gen == 0 || !now.Before(p.rotationPointLocked())
	if openNew {
		p.gen++
		p.genExpire = now.Add(ttl)
		p.genFetching = false
	}

	deadline := p.genExpire
	for i := range list {
		// An IP must never outlive the window it was extracted for.
		if list[i].ExpireAt.IsZero() || list[i].ExpireAt.After(deadline) {
			list[i].ExpireAt = deadline
		}
	}
	return p.gen
}

// awaitGeneration blocks until the pool has something usable, or the wait budget
// runs out.
//
// Only strict mode blocks, and only when there is genuinely nothing to hand out.
// In prefetch mode a usable batch is always on hand, so a request must never be
// delayed here.
func (p *Pool) awaitGeneration(ctx context.Context) error {
	p.mu.Lock()
	// selectableLocked, not usableLocked: the wait is for a batch this request can
	// actually lease. usableLocked ignores the pool mode, so in dynamic_only a
	// healthy FIXED entry made the pool look stocked and strict mode skipped the
	// wait entirely -- then Acquire found nothing selectable and failed at once,
	// which is the opposite of what strict means.
	if p.refresh.mode != "strict" || p.selectableLocked() > 0 {
		p.mu.Unlock()
		return nil
	}
	timeout := p.refresh.strictWaitTimeout
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	p.genWaiters++
	notify := p.notify
	p.mu.Unlock()

	defer func() {
		p.mu.Lock()
		p.genWaiters--
		p.mu.Unlock()
	}()

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
			return fmt.Errorf("%w（已等待 %s）", ErrStrictWait, timeout)
		case <-notify:
		}

		p.mu.Lock()
		ready := p.selectableLocked() > 0
		// Waiting out the full timeout while extraction keeps failing helps
		// nobody: report the failure as soon as the pool declares itself
		// degraded.
		degraded := p.degraded
		notify = p.notify
		p.mu.Unlock()

		if ready {
			return nil
		}
		if degraded {
			return errors.New("提取持续失败，无法获得新一批代理 IP")
		}
	}
}

// generationTick is called by the background loop. It fetches the replacement
// batch once the rotation point is reached.
func (p *Pool) generationTick() {
	now := time.Now()

	p.mu.Lock()
	if p.gen == 0 || p.genFetching {
		p.mu.Unlock()
		return
	}
	// fixed_only selects nothing dynamic, so rotating a generation here would call
	// the billed extraction API for IPs that can never answer. Measured: one billed
	// Fetch per rotation, purely wasted.
	if p.mode == config.PoolModeFixedOnly {
		p.mu.Unlock()
		return
	}
	if now.Before(p.rotationPointLocked()) {
		p.mu.Unlock()
		return
	}
	previousExpired := now.After(p.genExpire)
	p.genFetching = true
	prevGen := p.gen
	p.signalLocked()
	p.mu.Unlock()

	ctx, cancel := context.WithTimeout(p.ctx, 15*time.Second)
	err := p.Refill(ctx)
	cancel()

	p.mu.Lock()
	p.genFetching = false
	advanced := p.gen > prevGen
	if advanced && !previousExpired {
		// The replacement landed while the old batch was still valid: the
		// prefetch overlapped as intended.
		p.genNextReady = true
	}
	p.signalLocked()
	gen := p.gen
	p.mu.Unlock()

	switch {
	case err != nil && !errors.Is(err, ErrRefillThrottled):
		p.log.Warn("代次刷新失败", "expired", previousExpired, "err", err.Error())
	case advanced:
		p.log.Info("新一代代理 IP 已就绪", "gen", gen)
	}
}

// generationExpiringSoonLocked reports whether the current generation ends within
// d. Refilling close to the boundary would acquire IPs that live only a few
// seconds, so the low-watermark refill skips that and lets the rotation handle it.
// Must be called with p.mu held.
func (p *Pool) generationExpiringSoonLocked(d time.Duration) bool {
	if p.gen == 0 || p.genExpire.IsZero() {
		return false
	}
	return time.Until(p.genExpire) < d
}
