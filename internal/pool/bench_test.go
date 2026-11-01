package pool

import (
	"context"
	"log/slog"
	"os"
	"testing"

	"ipproxy/internal/config"
)

// benchPool builds a fixed-only pool with n entries and no extraction, which is the
// cheapest deterministic setup for measuring pure bookkeeping cost.
func benchPool(b *testing.B, n int) *Pool {
	b.Helper()
	pc := config.Default().Pool
	pc.Refill.MinInterval = config.Duration{Duration: 0}
	pc.AcquireTimeout = config.Duration{Duration: 0}
	p := New(pc, config.Cost{}, nil,
		slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError})))
	b.Cleanup(p.Stop)

	fixed := make([]FixedProxy, 0, n)
	for i := 0; i < n; i++ {
		fixed = append(fixed, FixedProxy{
			Addr:   "10.0.0." + itoaBench(i%250) + ":" + itoaBench(1000+i),
			Scheme: "http",
		})
	}
	p.SetMode(config.PoolModeFixedOnly)
	p.SetFixed(fixed)
	return p
}

func itoaBench(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [8]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}

// BenchmarkAcquireRelease measures the hot path: every proxied connection goes through
// Acquire and returns through Release.
func BenchmarkAcquireRelease(b *testing.B) {
	p := benchPool(b, 8)
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		l, err := p.Acquire(ctx, AcquireOpts{ClientKey: "c"})
		if err != nil {
			b.Fatal(err)
		}
		p.Release(l)
	}
}

// BenchmarkAcquireReleaseSticky exercises lease reuse, which skips grantLocked.
func BenchmarkAcquireReleaseSticky(b *testing.B) {
	p := benchPool(b, 8)
	ctx := context.Background()
	// Warm the sticky binding so the measured loop takes the reuse path.
	if l, err := p.Acquire(ctx, AcquireOpts{ClientKey: "c"}); err == nil {
		p.Release(l)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		l, err := p.Acquire(ctx, AcquireOpts{ClientKey: "c"})
		if err != nil {
			b.Fatal(err)
		}
		p.Release(l)
	}
}

// BenchmarkAcquireParallel measures the same path under contention, which is what the real
// program does: one Acquire per concurrent client connection.
func BenchmarkAcquireParallel(b *testing.B) {
	p := benchPool(b, 16)
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			l, err := p.Acquire(ctx, AcquireOpts{ClientKey: "c"})
			if err != nil {
				continue
			}
			p.Release(l)
		}
	})
}

// BenchmarkReportFailure measures the failure path, which runs for every dead IP the
// hedge touches.
func BenchmarkReportFailure(b *testing.B) {
	p := benchPool(b, 8)
	ctx := context.Background()
	l, err := p.Acquire(ctx, AcquireOpts{ClientKey: "c"})
	if err != nil {
		b.Fatal(err)
	}
	errBoom := errBench{}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		p.Report(l, 0, errBoom)
	}
}

type errBench struct{}

func (errBench) Error() string { return "dial failed" }

// BenchmarkTypicalDialTime covers the hedge-delay sizing call, which runs once per attempt.
func BenchmarkTypicalDialTime(b *testing.B) {
	p := benchPool(b, 8)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = p.TypicalDialTime()
	}
}
