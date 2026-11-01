package admin

import (
	"crypto/subtle"
	"fmt"
	"net/http"
	"strings"

	"ipproxy/internal/config"
)

// cutPrefixFold is strings.CutPrefix with a case-insensitive prefix, for the auth
// scheme name (RFC 7235 makes "Bearer" case-insensitive).
func cutPrefixFold(s, prefix string) (string, bool) {
	if len(s) < len(prefix) || !strings.EqualFold(s[:len(prefix)], prefix) {
		return s, false
	}
	return s[len(prefix):], true
}

// handleMetrics exposes a Prometheus text endpoint.
//
// Hand-rolled on purpose: for a handful of gauges and counters the text
// exposition format is trivial, and a client library would add a dependency
// (and its transitive ones) for no functional gain.
// handleMetricsGuarded is the route /metrics is registered on.
//
// Three outcomes, and the middle one is the interesting one:
//
//   - disabled (the default)    -> 404, and the same 404 for every path that is not a
//     real route. Answering 403 would confirm the endpoint exists, which is
//     information the operator chose not to publish.
//   - enabled, no token set     -> 404 as well. An enabled endpoint that nobody can
//     authenticate to is the defect this setting removes; serving it "because it is
//     on" would reproduce it.
//   - enabled with a token      -> 401 unless the request carries it.
func (s *Server) handleMetricsGuarded(w http.ResponseWriter, r *http.Request) {
	// Live config, not the startup snapshot: metrics_enabled is a hot setting, and
	// reading s.cfg would keep the endpoint dead until a restart.
	var cfg *config.Config
	if d := s.dependencies(); d != nil && d.Cfg != nil {
		cfg = d.Cfg()
	}
	if cfg == nil || !cfg.Server.Admin.MetricsEnabled {
		http.NotFound(w, r)
		return
	}
	want := cfg.Server.Admin.MetricsToken
	if want == "" {
		// Misconfigured: enabled with nothing to check against.
		http.NotFound(w, r)
		return
	}
	if !metricsTokenOK(r, want) {
		// WWW-Authenticate so `curl -u` and Prometheus' basic-auth config both work.
		w.Header().Set("WWW-Authenticate", `Basic realm="ipproxy metrics"`)
		http.Error(w, "需要指标访问令牌", http.StatusUnauthorized)
		return
	}
	s.handleMetrics(w, r)
}

// metricsTokenOK accepts the token as a bearer header, as a basic-auth password, or as
// a `token` query parameter.
//
// Three forms because the three consumers differ: Prometheus is usually configured with
// basic auth, `curl -H` is easiest for a human, and some collectors can only be given a
// URL. All comparisons are constant-time -- a token compared with == leaks its prefix
// through timing, and this endpoint is reachable without any other credential.
func metricsTokenOK(r *http.Request, want string) bool {
	if h := r.Header.Get("Authorization"); h != "" {
		if rest, ok := cutPrefixFold(h, "Bearer "); ok {
			return subtle.ConstantTimeCompare([]byte(strings.TrimSpace(rest)), []byte(want)) == 1
		}
		if _, pass, ok := r.BasicAuth(); ok {
			return subtle.ConstantTimeCompare([]byte(pass), []byte(want)) == 1
		}
	}
	if q := r.URL.Query().Get("token"); q != "" {
		return subtle.ConstantTimeCompare([]byte(q), []byte(want)) == 1
	}
	return false
}

// handleMetrics writes the Prometheus text exposition. Callers must have authorised the
// request; it does no checking of its own.
func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	snap := s.p.Snapshot()
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")

	var fresh, active, bad int
	for _, e := range snap.Entries {
		switch e.State {
		case "fresh":
			fresh++
		case "active":
			active++
		case "bad":
			bad++
		}
	}
	degraded := 0
	if snap.Degraded {
		degraded = 1
	}

	metric := func(name, kind, help string, value any, labels ...string) {
		fmt.Fprintf(w, "# HELP %s %s\n", name, help)
		fmt.Fprintf(w, "# TYPE %s %s\n", name, kind)
		if len(labels) == 2 {
			fmt.Fprintf(w, "%s{%s=%q} %v\n", name, labels[0], labels[1], value)
			return
		}
		fmt.Fprintf(w, "%s %v\n", name, value)
	}

	metric("ipproxy_leases_total", "counter",
		"Upstream proxy leases issued; each one is a potential billing event.",
		snap.Counters.LeasesTotal)
	metric("ipproxy_leases_today", "gauge",
		"Leases issued since local midnight.", snap.Counters.LeasesToday)
	metric("ipproxy_dial_success_total", "counter",
		"Successful upstream dials.", snap.Counters.Success)
	metric("ipproxy_dial_fail_total", "counter",
		"Failed upstream dials.", snap.Counters.Fail)
	metric("ipproxy_retries_total", "counter",
		"Additional upstream IPs tried for a single client request.",
		snap.Counters.Retries)
	metric("ipproxy_pool_entries", "gauge",
		"Pool entries by state.", fresh, "state", "fresh")
	metric("ipproxy_pool_entries", "gauge",
		"Pool entries by state.", active, "state", "active")
	metric("ipproxy_pool_entries", "gauge",
		"Pool entries by state.", bad, "state", "bad")
	metric("ipproxy_degraded", "gauge",
		"1 when consecutive extractions failed and the pool cannot refill.", degraded)
	metric("ipproxy_dial_latency_p50_ms", "gauge",
		"Median observed upstream dial latency in milliseconds.",
		snap.Counters.P50DialMs)
	metric("ipproxy_dial_latency_p95_ms", "gauge",
		"95th percentile upstream dial latency in milliseconds.",
		snap.Counters.P95DialMs)
}
