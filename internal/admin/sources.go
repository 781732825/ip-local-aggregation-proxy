package admin

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"ipproxy/internal/config"
	"ipproxy/internal/source"
)

// settingsSources is the panel's view of the extraction sources.
//
// A pointer in settingsView means "not supplied": a patch that touches another
// section must not silently blank the list, and an explicit empty array must be
// able to clear it. Those two are indistinguishable with a non-pointer slice.
type settingsSources []settingsSource

type settingsSource struct {
	Name string `json:"name"`
	// Type is generic for every current source; it exists because the config has
	// it and the panel echoes the whole object back.
	Type string `json:"type"`
	// Enabled is a pointer so a patch can omit it and keep the stored value.
	Enabled *bool  `json:"enabled"`
	Scheme  string `json:"scheme"`
	URL     string `json:"url"`
	// Headers carries provider-specific keys (an auth token, usually). Kept as a
	// map so the form can add arbitrary rows.
	Headers map[string]string `json:"headers"`
	// TimeoutSecs and TTLSecs are seconds on the wire; the config stores Durations.
	TimeoutSecs *int          `json:"timeout_secs"`
	TTLSecs     *int          `json:"ttl_secs"`
	Parse       settingsParse `json:"parse"`
}

type settingsParse struct {
	Kind          string             `json:"kind"`
	Regex         string             `json:"regex"`
	ErrorPatterns []string           `json:"error_patterns"`
	JSON          *settingsParseJSON `json:"json"`
}

type settingsParseJSON struct {
	List string `json:"list"`
	IP   string `json:"ip"`
	Port string `json:"port"`
	Addr string `json:"addr"`
}

// viewSources converts the stored sources into the panel shape.
func viewSources(srcs []config.Source) settingsSources {
	out := make(settingsSources, 0, len(srcs))
	for _, s := range srcs {
		v := settingsSource{
			Name:    s.Name,
			Type:    s.Type,
			Enabled: boolPtr(enabledOr(s.Enabled, true)),
			Scheme:  s.Scheme,
			URL:     s.URL,
			Headers: s.Headers,
			Parse: settingsParse{
				Kind:          s.Parse.Kind,
				Regex:         s.Parse.Regex,
				ErrorPatterns: s.Parse.ErrorPatterns,
			},
		}
		if s.Timeout.Duration != 0 {
			v.TimeoutSecs = intPtr(int(s.Timeout.Duration / time.Second))
		}
		if s.TTL.Duration != 0 {
			v.TTLSecs = intPtr(int(s.TTL.Duration / time.Second))
		}
		if s.Parse.JSON != nil {
			v.Parse.JSON = &settingsParseJSON{
				List: s.Parse.JSON.List, IP: s.Parse.JSON.IP,
				Port: s.Parse.JSON.Port, Addr: s.Parse.JSON.Addr,
			}
		}
		out = append(out, v)
	}
	return out
}

// buildSources converts the panel shape back into config sources.
//
// Missing fields are filled with the same defaults the rest of the config uses, so
// a form that only typed a name and a URL still produces a working source rather
// than one that fails validation for an unmentioned reason.
func buildSources(in settingsSources) []config.Source {
	out := make([]config.Source, 0, len(in))
	for _, v := range in {
		s := config.Source{
			Name:    strings.TrimSpace(v.Name),
			Type:    pickNonEmpty(v.Type, "generic"),
			Enabled: v.Enabled,
			Scheme:  strings.ToLower(strings.TrimSpace(v.Scheme)),
			URL:     strings.TrimSpace(v.URL),
			Headers: v.Headers,
			Parse: config.Parse{
				Kind:          strings.ToLower(strings.TrimSpace(v.Parse.Kind)),
				Regex:         v.Parse.Regex,
				ErrorPatterns: v.Parse.ErrorPatterns,
			},
		}
		if s.Scheme == "" {
			s.Scheme = "http"
		}
		if s.Parse.Kind == "" {
			s.Parse.Kind = "lines"
		}
		if v.TimeoutSecs != nil {
			s.Timeout = config.Duration{Duration: time.Duration(*v.TimeoutSecs) * time.Second}
		}
		if v.TTLSecs != nil {
			s.TTL = config.Duration{Duration: time.Duration(*v.TTLSecs) * time.Second}
		}
		if v.Parse.JSON != nil {
			s.Parse.JSON = &config.JSONParse{
				List: v.Parse.JSON.List, IP: v.Parse.JSON.IP,
				Port: v.Parse.JSON.Port, Addr: v.Parse.JSON.Addr,
			}
		}
		out = append(out, s)
	}
	return out
}

func intPtr(v int) *int { return &v }

func boolPtr(b bool) *bool { return &b }

func enabledOr(p *bool, def bool) bool {
	if p == nil {
		return def
	}
	return *p
}

// handleSources serves /api/sources.
//
// A dedicated endpoint rather than a field on PUT /api/settings: the panel's form
// submits the whole array at once (replace semantics), which is simple and
// reliable, while the settings endpoint is a partial patch. Mixing "replace this
// array" into a patch-type endpoint is how a stale tab ends up deleting sources it
// never rendered.
func (s *Server) handleSources(w http.ResponseWriter, r *http.Request) {
	if s.deps == nil || s.deps.Cfg == nil {
		writeJSONStatus(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "err": "接口未就绪"})
		return
	}
	cur := s.deps.Cfg()
	if cur == nil {
		writeJSONStatus(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "err": "配置未就绪"})
		return
	}

	switch r.Method {
	case http.MethodGet:
		writeJSON(w, map[string]any{"ok": true, "sources": viewSources(cur.Sources)})

	case http.MethodPost, http.MethodPut:
		// Both verbs replace the list: the form edits the whole array, so there
		// is no meaningful single-item POST.
		var body struct {
			Sources settingsSources `json:"sources"`
		}
		if err := decodeStrict(r, &body); err != nil {
			writeJSONStatus(w, http.StatusBadRequest, map[string]any{"ok": false, "err": err.Error()})
			return
		}
		srcs := buildSources(body.Sources)
		needRestart, err := s.applySources(srcs)
		if err != nil {
			writeSettingsError(w, err)
			return
		}
		writeJSON(w, map[string]any{
			"ok":           true,
			"sources":      viewSources(s.deps.Cfg().Sources),
			"need_restart": needRestart,
		})

	case http.MethodDelete:
		// ?name= for one entry, or no name to clear the list.
		name := strings.TrimSpace(r.URL.Query().Get("name"))
		if name == "" {
			// Clear everything. Written as a separate branch because the filtering
			// loop below matches nothing when name is empty, which previously left
			// `keep` holding every entry while reporting that all were removed.
			if len(cur.Sources) == 0 {
				writeJSONStatus(w, http.StatusNotFound, map[string]any{"ok": false, "err": "当前没有提取源"})
				return
			}
			n := len(cur.Sources)
			needRestart, err := s.applySources(nil)
			if err != nil {
				writeSettingsError(w, err)
				return
			}
			writeJSON(w, map[string]any{
				"ok":           true,
				"removed":      n,
				"sources":      viewSources(s.deps.Cfg().Sources),
				"need_restart": needRestart,
			})
			return
		}

		keep := make([]config.Source, 0, len(cur.Sources))
		removed := 0
		for _, src := range cur.Sources {
			if strings.EqualFold(src.Name, name) {
				removed++
				continue
			}
			keep = append(keep, src)
		}
		if removed == 0 {
			writeJSONStatus(w, http.StatusNotFound, map[string]any{"ok": false, "err": "没有找到提取源 " + name})
			return
		}
		needRestart, err := s.applySources(keep)
		if err != nil {
			writeSettingsError(w, err)
			return
		}
		writeJSON(w, map[string]any{
			"ok":           true,
			"removed":      removed,
			"sources":      viewSources(s.deps.Cfg().Sources),
			"need_restart": needRestart,
		})

	default:
		http.Error(w, "不支持的方法", http.StatusMethodNotAllowed)
	}
}

// applySources validates and commits a new source list through the normal settings
// path, so persistence and the pool hot-swap behave identically to any other save.
//
// It returns the settings that could NOT be applied live, exactly as PUT /api/settings
// does. Discarding them made this endpoint lie: when source.Compile fails (a bad regex, an
// unsupported parse kind) the settings row is still written, the pool keeps the OLD
// sources, and the panel printed a hardcoded 「提取源已保存并生效」. The operator then saw
// the previous URL in the pool's error messages while the form showed the new one, which
// is the most confusing shape this failure can take.
func (s *Server) applySources(srcs []config.Source) ([]string, error) {
	cur := s.deps.Cfg().CloneForPatch()
	cur.Sources = srcs
	// Field names are reported per source so the panel can point at the row that
	// is wrong, rather than showing a message about "sources" in general.
	if err := prepareForValidation(s.store(), cur); err != nil {
		return nil, err
	}
	if err := cur.Validate(); err != nil {
		return nil, err
	}
	if s.deps.Apply == nil {
		return nil, errors.New("热应用未就绪")
	}
	return s.deps.Apply(cur), nil
}

// writeSettingsError reports an error with the field prefix callers expect.
func writeSettingsError(w http.ResponseWriter, err error) {
	writeJSONStatus(w, http.StatusBadRequest, map[string]any{
		"ok":     false,
		"errors": []settingsError{{Field: "sources", Msg: err.Error()}},
	})
}

// handleSourceTest performs one real extraction with a temporary, unsaved source.
//
// This endpoint exists because the typical extraction failure is invisible from a
// "saved successfully" message: the provider answers 200 with "DB1.请先添加白名单"
// or silently changes its response shape. Running the real fetch and echoing the
// raw response is the only way to see that without reading the log.
//
// It costs one billable extraction, which the response states plainly. It never
// touches the pool or the database.
func (s *Server) handleSourceTest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "需要 POST", http.StatusMethodNotAllowed)
		return
	}
	var body struct {
		Source settingsSource `json:"source"`
		// Count is how many proxies to request; extraction providers usually
		// round to their own batch size.
		Count int `json:"count"`
	}
	if err := decodeStrict(r, &body); err != nil {
		writeJSONStatus(w, http.StatusBadRequest, map[string]any{"ok": false, "err": err.Error()})
		return
	}
	srcs := buildSources(settingsSources{body.Source})
	if len(srcs) == 0 {
		writeJSONStatus(w, http.StatusBadRequest, map[string]any{"ok": false, "err": "缺少 source"})
		return
	}
	cfg := srcs[0]
	if cfg.URL == "" {
		writeJSONStatus(w, http.StatusBadRequest, map[string]any{"ok": false, "err": "URL 不能为空"})
		return
	}

	// Validate the single source with the same rules the save path uses, so a test
	// cannot pass for a source that would be rejected on save.
	probe := config.Default()
	probe.Sources = []config.Source{cfg}
	on := true
	probe.Sources[0].Enabled = &on
	probe.Normalize()
	if err := prepareForValidation(s.store(), probe); err != nil {
		writeJSONStatus(w, http.StatusInternalServerError, map[string]any{"ok": false, "err": err.Error()})
		return
	}
	if err := probe.Validate(); err != nil {
		writeSettingsError(w, err)
		return
	}

	g, err := source.NewGeneric(cfg)
	if err != nil {
		writeJSONStatus(w, http.StatusBadRequest, map[string]any{"ok": false, "err": err.Error()})
		return
	}
	n := body.Count
	if n <= 0 {
		n = 1
	}

	// A short, generous timeout: the operator is watching a spinner, and an
	// upstream that takes longer than this is itself the finding.
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()

	started := time.Now()
	proxies, ferr := g.Fetch(ctx, n)
	elapsed := time.Since(started)

	resp := map[string]any{
		"ok":         ferr == nil,
		"elapsed_ms": elapsed.Milliseconds(),
		"count":      len(proxies),
		"note":       "本次测试会真实调用提取接口，可能产生一次计费",
	}
	sample := make([]map[string]any, 0, 3)
	for i, p := range proxies {
		if i >= 3 {
			break
		}
		sample = append(sample, map[string]any{
			"key": p.Key(), "scheme": p.Scheme, "addr": p.Addr,
		})
	}
	resp["sample"] = sample

	if ferr != nil {
		resp["error"] = ferr.Error()
		var serr *source.Error
		if errors.As(ferr, &serr) {
			// The provider's own words, unmodified, plus the actionable hint the
			// source layer derived from them.
			resp["raw"] = serr.Msg
			resp["hint"] = serr.Hint
		}
		// A failing extraction is a successful test: the operator learns what is
		// wrong. 200 with ok:false avoids every client treating it as a crash.
		writeJSON(w, resp)
		return
	}
	writeJSON(w, resp)
}
