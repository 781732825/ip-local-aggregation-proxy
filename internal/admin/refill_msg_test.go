package admin

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"ipproxy/internal/applog"
	"ipproxy/internal/config"
	"ipproxy/internal/pool"
	"ipproxy/internal/source"
)

// slowSource occupies the pool's fetching gate for as long as the test needs.
type slowSource struct {
	started chan struct{}
	release chan struct{}
}

func (s *slowSource) Name() string   { return "slow" }
func (s *slowSource) Scheme() string { return "http" }
func (s *slowSource) Fetch(context.Context, int) ([]source.Proxy, error) {
	close(s.started)
	<-s.release
	return nil, nil
}

// TestManualRefillWhileBackgroundIsRunningIsNotAnError.
//
// The background top-up loop runs every 500ms and the panel's 「立即提取」 button calls
// the same ForceRefill, so a click routinely collides with it. The collision used to be
// reported as HTTP 400 with the text "补货被限频跳过", which reads as an accusation -- the
// operator did nothing wrong and something IS happening. It must come back as success
// with a note saying a run is already in progress, otherwise people click it repeatedly
// and conclude the button is broken.
func TestManualRefillWhileBackgroundIsRunningIsNotAnError(t *testing.T) {
	cfg := config.Default()
	p := pool.New(cfg.Pool, cfg.Cost, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	t.Cleanup(p.Stop)
	s := &Server{
		cfg:    cfg.Server,
		p:      p,
		log:    applog.New(applog.Options{Level: "info", RingLines: 10, Console: false}),
		logins: newLoginLimiter(),
	}
	t.Cleanup(func() { _ = s.log.Close() })

	src := &slowSource{started: make(chan struct{}), release: make(chan struct{})}
	p.SetSources([]source.Source{src})
	p.SetMode("dynamic_only")

	// Start a refill and hold it.
	done := make(chan error, 1)
	go func() { done <- s.p.Refill(context.Background()) }()
	select {
	case <-src.started:
	case <-time.After(2 * time.Second):
		t.Fatal("background refill never started")
	}

	// The operator clicks the button now.
	req := httptest.NewRequest(http.MethodPost, "/api/actions/refill", nil)
	rec := httptest.NewRecorder()
	s.handleRefill(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("manual refill during a background run = %d, want 200 (body: %s)",
			rec.Code, rec.Body.String())
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if body["ok"] != true {
		t.Errorf("ok = %v, want true", body["ok"])
	}
	note, _ := body["note"].(string)
	if note == "" {
		t.Error("no note explaining that a run is already in progress")
	}
	// The old text must be gone: it names a throttle the operator did not cause.
	if contains(note, "限频") || contains(note, "跳过") {
		t.Errorf("note %q still blames a throttle", note)
	}
	if body["in_progress"] != true {
		t.Errorf("in_progress = %v, want true so the panel can show a spinner", body["in_progress"])
	}

	close(src.release)
	<-done
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
