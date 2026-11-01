package admin

import (
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"

	"ipproxy/internal/config"
)

// ExportableConfig is what config.export returns: a settings document with every secret
// replaced by a marker.
//
// The reason this is not simply the stored config:
//
//   - server.auth.password and server.admin.metrics_token are credentials. An exported file
//     gets copied to other machines, pasted into tickets, and committed to repositories.
//   - source URLs commonly carry the provider's API key in a query string (vkey=...,
//     key=..., token=...). Those are the ones the redaction exists for, and they are NOT
//     fields called "password" -- they are whatever the provider chose.
//   - store.Auth holds a password hash, which is not exported at all: the panel password
//     stays on the machine that owns it.
//
// An import therefore cannot restore a working install on its own. That is the intended
// trade: a file that restores credentials is a file that leaks them, and re-entering two
// secrets once per machine is cheap next to committing them.
type ExportableConfig struct {
	// Version is the schema of this document, so a future format can be recognised rather
	// than misparsed.
	Version int `json:"version"`
	// Redacted lists the field paths whose values were replaced, so the importer (and the
	// operator reading the file) knows what has to be typed in again.
	Redacted []string `json:"redacted"`
	// Config is the settings with secrets blanked.
	Config *config.Config `json:"config"`
}

// exportVersion is the current document version.
const exportVersion = 1

// redactedMarker replaces every secret.
//
// A marker rather than an empty string: an empty password is a valid configuration (proxy
// auth disabled), so "" cannot be told apart from "stripped". Import skips any field still
// holding the marker, which is what makes a round trip safe -- exporting, editing an
// unrelated field, and importing must not silently turn off proxy authentication.
const redactedMarker = "__REDACTED__"

// RedactForExport returns a copy safe to write to a file.
func RedactForExport(cfg *config.Config) ExportableConfig {
	out := cfg.CloneForPatch()
	var redacted []string

	if out.Server.Auth.Password != "" {
		out.Server.Auth.Password = redactedMarker
		redacted = append(redacted, "server.auth.password")
	}
	if out.Server.Admin.MetricsToken != "" {
		out.Server.Admin.MetricsToken = redactedMarker
		redacted = append(redacted, "server.admin.metrics_token")
	}
	for i := range out.Sources {
		if redactURLSecrets(&out.Sources[i]) {
			redacted = append(redacted, "sources["+out.Sources[i].Name+"].url")
		}
		for k := range out.Sources[i].Headers {
			// Any header on an extraction request is almost certainly a credential
			// (Authorization, X-Api-Key, Cookie). Blanket-redacting beats guessing which
			// header names are safe.
			out.Sources[i].Headers[k] = redactedMarker
			redacted = append(redacted, "sources["+out.Sources[i].Name+"].headers."+k)
		}
	}
	if out.Transparent.Enabled && out.Transparent.DevExcludeNames != nil {
		// Dev-only, and it encodes a developer's local process layout. Not a secret, but
		// noise in a shared file.
		out.Transparent.DevExcludeNames = nil
	}
	return ExportableConfig{Version: exportVersion, Redacted: redacted, Config: out}
}

// secretQueryKeys are query parameters whose values are credentials.
//
// Matched case-insensitively as a substring so "vkey", "api_key", "apiKey", "access_token"
// and "auth" all hit. Erring towards redacting an innocent parameter is correct here: the
// cost is a value the operator retypes, the cost of missing one is a leaked key in a file
// they believe is safe to share.
var secretQueryKeys = []string{
	"key", "token", "secret", "pass", "pwd", "auth", "sign", "credential",
}

// redactURLSecrets blanks credential-looking query values in place. Returns whether it
// changed anything.
func redactURLSecrets(src *config.Source) bool {
	u := src.URL
	q := strings.IndexByte(u, '?')
	if q < 0 {
		return false
	}
	base, query := u[:q+1], u[q+1:]
	parts := strings.Split(query, "&")
	changed := false
	for i, part := range parts {
		if part == "" {
			continue
		}
		kv := strings.SplitN(part, "=", 2)
		if len(kv) != 2 {
			continue
		}
		lower := strings.ToLower(kv[0])
		for _, needle := range secretQueryKeys {
			if strings.Contains(lower, needle) {
				if kv[1] != redactedMarker {
					parts[i] = kv[0] + "=" + redactedMarker
					changed = true
				}
				break
			}
		}
	}
	if changed {
		src.URL = base + strings.Join(parts, "&")
	}
	return changed
}

// MergeImported overlays an imported document onto a live config.
//
// Fields still holding the redaction marker are LEFT AT THEIR CURRENT VALUE. That is the
// whole contract: importing a shared settings file must never blank a credential the
// receiving machine already has, and must never write the literal "__REDACTED__" into a
// password field where it would look like a password and fail every login.
func MergeImported(base *config.Config, imported *config.Config) {
	if imported == nil {
		return
	}
	cp := imported.CloneForPatch()

	// Credentials: skip when still redacted.
	if cp.Server.Auth.Password == redactedMarker {
		cp.Server.Auth.Password = base.Server.Auth.Password
	}
	if cp.Server.Admin.MetricsToken == redactedMarker {
		cp.Server.Admin.MetricsToken = base.Server.Admin.MetricsToken
	}
	for i := range cp.Sources {
		if strings.Contains(cp.Sources[i].URL, redactedMarker) {
			// A partially redacted URL cannot be reconstructed (which parameter was it?).
			// Fall back to the current source with the same name, and if there is none,
			// keep the redacted text so the operator can see and fix it rather than
			// getting a silently broken source.
			if cur := findSourceByName(base.Sources, cp.Sources[i].Name); cur != nil {
				cp.Sources[i].URL = cur.URL
			}
		}
		for k, v := range cp.Sources[i].Headers {
			if v == redactedMarker {
				if cur := findSourceByName(base.Sources, cp.Sources[i].Name); cur != nil {
					if curV, ok := cur.Headers[k]; ok {
						cp.Sources[i].Headers[k] = curV
						continue
					}
				}
				delete(cp.Sources[i].Headers, k)
			}
		}
	}
	// Dev exclusions are machine-specific and were dropped on export; keep the local ones.
	cp.Transparent.DevExcludeNames = base.Transparent.DevExcludeNames
	// The panel password is not part of the document at all.
	cp.Admin = base.Admin

	*base = *cp
}

func findSourceByName(list []config.Source, name string) *config.Source {
	for i := range list {
		if list[i].Name == name {
			return &list[i]
		}
	}
	return nil
}

// handleConfigExport streams the redacted settings as a downloadable JSON file.
func (s *Server) handleConfigExport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "需要 GET", http.StatusMethodNotAllowed)
		return
	}
	var cfg *config.Config
	if d := s.dependencies(); d != nil && d.Cfg != nil {
		cfg = d.Cfg()
	}
	if cfg == nil {
		writeJSONStatus(w, http.StatusServiceUnavailable, map[string]any{
			"ok": false, "err": "配置未就绪",
		})
		return
	}
	doc := RedactForExport(cfg)
	body, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		writeErr(w, err)
		return
	}
	// A file download, like fixed/export: the browser needs a URL and
	// Content-Disposition, which a WebSocket frame cannot provide.
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="ipproxy-config.json"`)
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(body)
}

// handleConfigImport applies a document produced by handleConfigExport.
//
// It goes through the same validation and the same Apply path as a settings save, so an
// imported file cannot put the process into a state the settings page could not.
func (s *Server) handleConfigImport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "需要 POST", http.StatusMethodNotAllowed)
		return
	}
	d := s.dependencies()
	if d == nil || d.Cfg == nil || d.Apply == nil {
		writeJSONStatus(w, http.StatusServiceUnavailable, map[string]any{
			"ok": false, "err": "配置热加载未就绪",
		})
		return
	}
	var doc ExportableConfig
	dec := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		writeJSONStatus(w, http.StatusBadRequest, map[string]any{
			"ok": false, "err": "文件不是合法的配置导出: " + err.Error(),
		})
		return
	}
	if doc.Version > exportVersion {
		writeJSONStatus(w, http.StatusBadRequest, map[string]any{
			"ok": false,
			"err": "这份配置来自更新版本的程序（version=" + strconv.Itoa(doc.Version) +
				"），请先升级程序再导入",
		})
		return
	}
	if doc.Config == nil {
		writeJSONStatus(w, http.StatusBadRequest, map[string]any{"ok": false, "err": "文件里没有配置"})
		return
	}

	cur := d.Cfg().CloneForPatch()
	MergeImported(cur, doc.Config)
	if err := cur.Validate(); err != nil {
		writeJSONStatus(w, http.StatusBadRequest, map[string]any{
			"ok": false, "err": "导入的配置没有通过校验: " + err.Error(),
		})
		return
	}
	needRestart := d.Apply(cur)
	writeJSON(w, map[string]any{
		"ok": true,
		// Echoed so the operator sees exactly which fields the file could not carry.
		"redacted":     doc.Redacted,
		"need_restart": needRestart,
		"note": "已导入。被脱敏的字段（密码、令牌、提取地址里的密钥）保留了本机原有的值，" +
			"请在设置页确认后再保存一次",
	})
}
