package admin

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"time"

	"ipproxy/internal/fixed"
	"ipproxy/internal/source"
)

// Limits for a fixed-pool pull.
//
// The file is the same one an operator can paste into the import box, so the size
// ceiling matches the import endpoint's 4MB. A pull is a one-shot: a feed that takes
// longer than pullTimeout is itself the finding, and the operator is watching a
// spinner.
const (
	pullTimeout     = 30 * time.Second
	pullMaxBytes    = 4 << 20
	pullErrorSuffix = 200
)

// pullText fetches url and returns the body as text.
//
// Separate from the source package's Generic because a fixed-pool feed is a plain
// list, not an extraction API: there is no {num} substitution, no error_patterns, no
// JSON column mapping to configure. It takes the text and hands it to the same parser
// the import box uses.
func pullText(url string) (string, error) {
	u, err := parsePullURL(url)
	if err != nil {
		return "", err
	}

	client := &http.Client{Timeout: pullTimeout}
	req, err := http.NewRequest(http.MethodGet, u.String(), nil)
	if err != nil {
		return "", fmt.Errorf("构造请求失败: %s", source.RedactText(err.Error()))
	}
	req.Header.Set("User-Agent", "ipproxy/1.0")

	resp, err := client.Do(req)
	if err != nil {
		// The URL commonly carries an API key and *url.Error embeds the full URL, so
		// this message must be redacted before it reaches the panel.
		return "", fmt.Errorf("拉取失败: %s", source.RedactText(err.Error()))
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, pullMaxBytes+1))
	if err != nil {
		return "", fmt.Errorf("读取响应失败: %s", source.RedactText(err.Error()))
	}
	if len(body) > pullMaxBytes {
		return "", fmt.Errorf("响应超过 %d MB，拒绝导入（确认这个地址返回的是代理列表）", pullMaxBytes>>20)
	}
	text := string(body)

	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		// Echo a slice of the body: the usual failure is an HTML error page or a JSON
		// error object, and that text is what tells the operator whether the URL is
		// wrong, the token expired, or the feed changed shape.
		return "", fmt.Errorf("拉取返回 HTTP %d: %s",
			resp.StatusCode, source.RedactText(truncateRunes(text, pullErrorSuffix)))
	}
	return text, nil
}

// parsePullURL validates the scheme.
//
// http and https only. Anything else (file://, ftp://) would make this endpoint a way
// to read local files through the panel. The host is not restricted: putting the list
// on a machine on the LAN is a normal thing to do, and the panel already requires a
// login.
func parsePullURL(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, errors.New("没有拉取地址：请在设置里填写 fixed.fetch_url，或在请求里带上 url")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("拉取地址无法解析: %s", source.RedactText(raw))
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		// Deliberately does not echo the URL: a rejected scheme is often a typo like
		// "htp://", and the whole point of the error is that the URL may be wrong.
		return nil, fmt.Errorf("拉取地址必须是 http:// 或 https://（收到 %q）", u.Scheme)
	}
	if u.Host == "" {
		return nil, errors.New("拉取地址缺少主机名")
	}
	return u, nil
}

// truncateRunes cuts s to at most n runes, appending an ellipsis when it cut.
//
// Rune-aware because provider error pages are frequently Chinese: cutting at a byte
// offset would split a character and produce a replacement glyph in the panel.
func truncateRunes(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}

// handleFixedFetch pulls a proxy list over HTTP and imports it.
//
// Same request and response shape as handleFixedImport on purpose: the panel's
// preview step, the error rendering and the "新增 N / 更新 M" message are identical,
// and the only difference is where the text came from.
func (s *Server) handleFixedFetch(w http.ResponseWriter, r *http.Request) {
	if s.console == nil {
		writeJSONStatus(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "err": "接口未就绪"})
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "需要 POST", http.StatusMethodNotAllowed)
		return
	}

	var body struct {
		// URL overrides the saved one for this call, so the operator can preview a feed
		// before committing it to the settings row.
		URL           string `json:"url"`
		DefaultScheme string `json:"default_scheme"`
		Headerless    bool   `json:"headerless"`
		Commit        bool   `json:"commit"`
	}
	if err := decodeStrict(r, &body); err != nil {
		writeJSONStatus(w, http.StatusBadRequest, map[string]any{"ok": false, "err": err.Error()})
		return
	}

	c := s.console
	target := strings.TrimSpace(body.URL)
	if target == "" {
		cfg := c.currentCfg()
		if cfg == nil {
			writeJSONStatus(w, http.StatusBadRequest, map[string]any{"ok": false, "err": "没有拉取地址"})
			return
		}
		target = strings.TrimSpace(cfg.Fixed.FetchURL)
	}
	if target == "" {
		writeJSONStatus(w, http.StatusBadRequest, map[string]any{
			"ok": false, "err": "没有拉取地址：请在设置里填写 fixed.fetch_url，或在请求里带上 url",
		})
		return
	}
	if _, err := parsePullURL(target); err != nil {
		writeJSONStatus(w, http.StatusBadRequest, map[string]any{"ok": false, "err": err.Error()})
		return
	}

	text, err := pullText(target)
	if err != nil {
		// A failed pull is a reportable result, not a server error: the operator needs
		// the provider's own words, and a 5xx would make clients show a generic crash.
		writeJSON(w, map[string]any{
			"ok":    false,
			"err":   err.Error(),
			"url":   source.Redact(target),
			"note":  "拉取失败；错误信息里的地址已隐去密钥",
			"stage": "fetch",
		})
		return
	}

	defScheme := strings.TrimSpace(body.DefaultScheme)
	if defScheme == "" {
		if cfg := c.currentCfg(); cfg != nil {
			defScheme = cfg.Fixed.DefaultScheme
		}
	}

	res := fixed.Parse(text, fixed.ParseOptions{
		DefaultScheme: defScheme,
		Headerless:    body.Headerless,
	})

	if !body.Commit {
		writeJSON(w, map[string]any{
			"ok":         true,
			"preview":    true,
			"url":        source.Redact(target),
			"bytes":      len(text),
			"parsed":     len(res.Proxies),
			"duplicates": res.Duplicates,
			"errors":     res.Errors,
			"sample":     previewSample(res.Proxies),
		})
		return
	}

	added, updated, err := c.commitParsed(res)
	if err != nil {
		writeErr(w, err)
		return
	}

	// Remember the address that actually worked, but only when it came from the
	// settings (or the caller explicitly wants it saved). A preview URL typed once
	// should not silently become the permanent setting.
	if body.URL != "" {
		if err := s.saveFetchURL(body.URL); err != nil {
			// The import already succeeded; failing the whole request now would report
			// a failure for work that landed. Report it as a warning instead.
			writeJSON(w, map[string]any{
				"ok": true, "added": added, "updated": updated,
				"duplicates": res.Duplicates, "errors": res.Errors,
				"warning": "导入成功，但保存拉取地址失败: " + err.Error(),
			})
			return
		}
	}

	writeJSON(w, map[string]any{
		"ok":         true,
		"url":        source.Redact(target),
		"added":      added,
		"updated":    updated,
		"duplicates": res.Duplicates,
		"errors":     res.Errors,
	})
}

// saveFetchURL persists the pull address through the normal settings path so it is
// validated and hot-applied like any other field.
//
// Goes through applySettingsView rather than writing the store directly: writing the
// row here would bypass validation and the "all settings applied" accounting, and the
// two paths would disagree about what is in effect.
//
// Returns an error only for the cases the operator must know about. The response
// recorder is local and discarded: this is an internal save, the caller reports its
// own success, and the import has already landed by the time it runs.
func (s *Server) saveFetchURL(raw string) error {
	d := s.dependencies()
	if d == nil || d.Cfg == nil || d.Apply == nil {
		return errors.New("设置接口未就绪")
	}
	patchURL := strings.TrimSpace(raw)
	patch := settingsView{}
	patch.Fixed.FetchURL = &patchURL

	rec := httptest.NewRecorder()
	s.applySettingsView(rec, *d, &patch)
	if rec.Code != http.StatusOK {
		// Surface the server's own field-level message rather than a bare status: the
		// usual cause is a malformed URL, and re-typing it blind is annoying.
		msg := strings.TrimSpace(rec.Body.String())
		if msg == "" {
			return fmt.Errorf("保存拉取地址失败（HTTP %d）", rec.Code)
		}
		return fmt.Errorf("保存拉取地址失败: %s", msg)
	}
	return nil
}
