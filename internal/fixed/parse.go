// Package fixed owns the fixed proxy pool: the text file that is its durable
// copy, the parser that gets entries into it, and the store that joins the file
// to the database's per-proxy metadata.
//
// The split matters and is deliberate:
//
//	fixed_proxies.txt   addresses, schemes, usernames, passwords
//	fixed_proxy_meta    failure counters, state, last error, latency
//
// Credentials live in the file because the operator has to be able to read, diff,
// hand-edit and back up what they paid for without opening SQL, and because a
// database backup should not be a credentials dump. Everything the program
// computes lives in the database because rewriting the file on every check would
// turn a readable list into a churn of counter updates.
package fixed

import (
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
)

// jsonUnmarshal is a thin alias so the JSON handling reads the same everywhere in
// this file and a future switch to a streaming decoder has one call site.
func jsonUnmarshal(b string, v any) error { return json.Unmarshal([]byte(b), v) }

// Proxy is one upstream proxy as it appears in the file.
type Proxy struct {
	Scheme string `json:"scheme"`
	Addr   string `json:"addr"`
	User   string `json:"-"`
	Pass   string `json:"-"`
}

// Key is the identity used to join the file to the metadata table and to the
// pool's entry map.
//
// Credentials are excluded on purpose: the same endpoint with a corrected password
// is the same upstream, and putting a password in a string that gets logged, shown
// in a table, or used as a map key is how secrets leak.
func (p Proxy) Key() string { return p.Scheme + "://" + p.Addr }

// String renders the proxy back into the file format, credentials included.
//
// This is the only place credentials are ever concatenated into a string, and the
// result goes straight to the file, never to a log or a JSON response.
func (p Proxy) String() string {
	if p.User == "" && p.Pass == "" {
		return p.Key()
	}
	// url.UserPassword quotes characters that would otherwise break the URL form
	// (an "@" or ":" in a password is common).
	u := url.UserPassword(p.User, p.Pass)
	return p.Scheme + "://" + u.String() + "@" + p.Addr
}

// HasAuth reports whether credentials are set.
func (p Proxy) HasAuth() bool { return p.User != "" || p.Pass != "" }

// LineError is one line the parser could not use.
//
// Unrecognised lines are returned rather than dropped: an import of two thousand
// addresses that silently keeps fourteen is worse than useless, because the
// operator believes the pool is populated.
type LineError struct {
	LineNo int    `json:"line_no"`
	Raw    string `json:"raw"`
	Reason string `json:"reason"`
}

func (e LineError) String() string {
	return fmt.Sprintf("第 %d 行: %s（%s）", e.LineNo, e.Reason, truncate(e.Raw, 60))
}

// ParseResult is the outcome of one import.
type ParseResult struct {
	Proxies []Proxy     `json:"proxies"`
	Errors  []LineError `json:"errors"`
	// Duplicates counts entries that parsed but repeated an earlier key.
	Duplicates int `json:"duplicates"`
}

// ParseOptions tune the parser for one import.
type ParseOptions struct {
	// DefaultScheme applies to bare "host:port" lines. http when empty.
	DefaultScheme string
	// Columns maps a CSV layout for files without a header, e.g. {"ip":0,"port":1}.
	// When empty, a header row or the per-line URL forms are expected.
	Columns map[string]int
	// Headerless forces CSV interpretation even without a header row, using
	// Columns (or the default ip,port order).
	Headerless bool
}

// Parse reads whatever the operator pasted or uploaded.
//
// The supported shapes, tried per line in this order:
//
//	scheme://user:pass@host:port      full URL, the canonical form
//	scheme://host:port                no credentials
//	user:pass@host:port               credentials, scheme from the options
//	host:port                         bare address, scheme from the options
//
// plus whole-document JSON and CSV-with-header handling. Order matters: the URL
// form must be tried before the bare-address form, or "http://1.2.3.4:8080" is
// parsed as a host named "http".
func Parse(text string, opts ParseOptions) ParseResult {
	var res ParseResult
	defScheme := strings.ToLower(strings.TrimSpace(opts.DefaultScheme))
	if defScheme != "http" && defScheme != "socks5" {
		defScheme = "http"
	}

	seen := map[string]struct{}{}
	add := func(p Proxy) {
		k := p.Key()
		if _, dup := seen[k]; dup {
			res.Duplicates++
			return
		}
		seen[k] = struct{}{}
		res.Proxies = append(res.Proxies, p)
	}

	lines := splitLines(text)

	// JSON document: a leading '[' or '{' is unambiguous, so it is worth a single
	// attempt at the whole body rather than line-by-line failure messages.
	if trimmed := strings.TrimSpace(text); strings.HasPrefix(trimmed, "[") || strings.HasPrefix(trimmed, "{") {
		proxies, err := parseJSON(trimmed, defScheme)
		if err == nil {
			for _, p := range proxies {
				add(p)
			}
			return res
		}
		// A body that starts with a bracket but is not usable JSON must not be
		// retried as CSV: the header heuristic would then report "the header names
		// no port column" for what is really a malformed JSON document, sending
		// the operator to fix the wrong thing. Report the JSON error itself.
		res.Errors = append(res.Errors, LineError{LineNo: 1, Raw: truncate(trimmed, 120), Reason: err.Error()})
		return res
	}

	// CSV with a header, or a headerless column mapping.
	if opts.Headerless || hasCSVHeader(lines) {
		return parseCSV(lines, opts, defScheme)
	}

	for i, raw := range lines {
		// Trailing comments are stripped before parsing, not just whole-line ones.
		//
		// The export writes "# state=disabled" after the address so a hand-inspected
		// dump says what each row was doing. Its own header promises "重新导入时会被忽略",
		// but the parser only skipped lines that START with "#", so the marker made the
		// URL unparsable: "invalid port \":3128    \" after host". Export -> import was
		// therefore not lossless for exactly the rows the marker was added for.
		line := stripTrailingComment(strings.TrimSpace(raw))
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") {
			continue
		}
		p, err := parseLine(line, defScheme)
		if err != nil {
			res.Errors = append(res.Errors, LineError{LineNo: i + 1, Raw: line, Reason: err.Error()})
			continue
		}
		add(p)
	}
	return res
}

// stripTrailingComment removes a "  # ..." suffix from an address line.
//
// Only a whitespace-preceded "#" counts, so a "#" inside a password survives. Addresses
// never contain spaces, which is what makes the rule safe here.
func stripTrailingComment(line string) string {
	if i := strings.Index(line, " #"); i >= 0 {
		return strings.TrimSpace(line[:i])
	}
	if i := strings.Index(line, "	#"); i >= 0 {
		return strings.TrimSpace(line[:i])
	}
	return line
}

// parseLine handles the single-entry forms.
func parseLine(line, defScheme string) (Proxy, error) {
	if strings.Contains(line, "://") {
		u, err := url.Parse(line)
		if err != nil {
			return Proxy{}, fmt.Errorf("URL 格式非法: %w", err)
		}
		scheme := strings.ToLower(u.Scheme)
		if scheme != "http" && scheme != "socks5" {
			return Proxy{}, fmt.Errorf("不支持的协议 %q（只支持 http / socks5）", u.Scheme)
		}
		if u.Port() == "" {
			return Proxy{}, fmt.Errorf("缺少端口")
		}
		if !validPort(u.Port()) {
			return Proxy{}, fmt.Errorf("端口 %q 非法", u.Port())
		}
		p := Proxy{Scheme: scheme, Addr: net.JoinHostPort(u.Hostname(), u.Port())}
		if u.User != nil {
			p.User = u.User.Username()
			p.Pass, _ = u.User.Password()
		}
		if err := validateHostPort(p.Addr); err != nil {
			return Proxy{}, err
		}
		return p, nil
	}

	// user:pass@host:port -- split on the LAST '@' so a password containing '@'
	// still parses. Splitting on the first would reject the common case of a
	// password that contains one.
	addrPart := line
	var user, pass string
	if at := strings.LastIndex(line, "@"); at >= 0 {
		cred := line[:at]
		addrPart = line[at+1:]
		if c := strings.Index(cred, ":"); c >= 0 {
			user, pass = cred[:c], cred[c+1:]
		} else {
			user = cred
		}
	}
	if err := validateHostPort(addrPart); err != nil {
		return Proxy{}, err
	}
	return Proxy{Scheme: defScheme, Addr: addrPart, User: user, Pass: pass}, nil
}

func validateHostPort(s string) error {
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		return fmt.Errorf("地址格式应为 host:port（%w）", err)
	}
	if host == "" {
		return fmt.Errorf("缺少主机")
	}
	if !validPort(port) {
		return fmt.Errorf("端口 %q 非法", port)
	}
	return nil
}

func validPort(s string) bool {
	n, err := strconv.Atoi(s)
	return err == nil && n > 0 && n <= 65535
}

// hasCSVHeader reports whether the first non-comment line looks like a header.
//
// The test is "contains a letter and no digits after the first comma-group", which
// separates "ip,port,scheme" from "1.2.3.4,8080". It is heuristic on purpose: a
// strict rule would reject real-world headers like "IP 地址,端口".
func hasCSVHeader(lines []string) bool {
	for _, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") {
			continue
		}
		if !strings.Contains(line, ",") {
			return false
		}
		// A header names columns; a data row contains an address. The distinction
		// that matters is "is this line's first field a host:port or a column
		// name", so test the fields themselves rather than substrings -- the old
		// substring test matched "ip" inside a JSON document and turned a malformed
		// payload into a confusing CSV error.
		fields := splitCSV(line)
		named := 0
		for _, f := range fields {
			name := strings.ToLower(strings.TrimSpace(f))
			name = strings.NewReplacer(" ", "", "	", "", "\"", "", "'", "").Replace(name)
			switch name {
			case "ip", "host", "hostname", "addr", "address", "url", "proxy",
				"port", "scheme", "type", "protocol", "user", "username",
				"pass", "password", "pwd",
				"地址", "主机", "端口", "协议", "用户名", "账号", "密码":
				named++
			}
		}
		return named > 0
	}
	return false
}

// parseCSV reads comma-separated rows, mapping columns either from the header or
// from opts.Columns.
func parseCSV(lines []string, opts ParseOptions, defScheme string) ParseResult {
	var res ParseResult
	seen := map[string]struct{}{}
	add := func(p Proxy) {
		k := p.Key()
		if _, dup := seen[k]; dup {
			res.Duplicates++
			return
		}
		seen[k] = struct{}{}
		res.Proxies = append(res.Proxies, p)
	}

	cols := opts.Columns
	startAt := 0
	if !opts.Headerless {
		// Find the header row and derive the mapping from it.
		for i, raw := range lines {
			line := strings.TrimSpace(raw)
			if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") {
				continue
			}
			cols = headerMap(line)
			startAt = i + 1
			break
		}
	}
	if cols == nil {
		// Headerless with no explicit mapping: assume ip,port.
		cols = map[string]int{"ip": 0, "port": 1}
	}

	ipIdx, hasIP := cols["ip"]
	portIdx, hasPort := cols["port"]
	addrIdx, hasAddr := cols["addr"]
	// A single combined address column is the most natural export shape --
	// "addr,user,pass" -- and it was rejected: the check demanded ip AND port even
	// when addr carried both. Verified against a real import: header "addr,user,pass"
	// produced "无法从表头识别 IP 与端口列" and imported nothing, while the same rows
	// without a header worked. The combined column is now sufficient on its own.
	if !hasAddr && (!hasIP || !hasPort) {
		res.Errors = append(res.Errors, LineError{
			LineNo: 1, Raw: "（表头）",
			Reason: "无法从表头识别地址列（addr/地址/url）或 IP+端口列，请手动指定列位置",
		})
		return res
	}
	schemeIdx, hasScheme := cols["scheme"]
	userIdx, hasUser := cols["user"]
	passIdx, hasPass := cols["pass"]

	for i := startAt; i < len(lines); i++ {
		raw := lines[i]
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") {
			continue
		}
		fields := splitCSV(line)
		get := func(idx int, ok bool) string {
			if !ok || idx < 0 || idx >= len(fields) {
				return ""
			}
			return strings.TrimSpace(fields[idx])
		}

		p := Proxy{
			Scheme: defScheme,
			User:   get(userIdx, hasUser),
			Pass:   get(passIdx, hasPass),
		}
		if s := strings.ToLower(get(schemeIdx, hasScheme)); s == "http" || s == "socks5" {
			p.Scheme = s
		}
		if addr := get(addrIdx, hasAddr); addr != "" {
			// An address column may or may not include the port. When it does not and
			// separate ip/port columns exist, combine them; taking the bare host as the
			// whole address would fail validation with a message about a missing port
			// while the port sat in the next column.
			if _, _, err := net.SplitHostPort(addr); err != nil && hasIP && hasPort {
				if ip, port := get(ipIdx, hasIP), get(portIdx, hasPort); ip != "" && port != "" {
					addr = net.JoinHostPort(ip, port)
				}
			}
			p.Addr = addr
		} else {
			ip := get(ipIdx, hasIP)
			port := get(portIdx, hasPort)
			if ip == "" || port == "" {
				res.Errors = append(res.Errors, LineError{LineNo: i + 1, Raw: line, Reason: "缺少 IP 或端口"})
				continue
			}
			p.Addr = net.JoinHostPort(ip, port)
		}
		if err := validateHostPort(p.Addr); err != nil {
			res.Errors = append(res.Errors, LineError{LineNo: i + 1, Raw: line, Reason: err.Error()})
			continue
		}
		add(p)
	}
	return res
}

// headerMap turns a header row into column indices.
//
// Matching is loose because provider exports use whatever wording they like:
// "IP"/"ip"/"地址"/"host" all mean the same column.
func headerMap(header string) map[string]int {
	out := map[string]int{}
	for i, raw := range splitCSV(header) {
		name := strings.ToLower(strings.TrimSpace(raw))
		name = strings.NewReplacer(" ", "", "\t", "", "\"", "", "'", "").Replace(name)
		switch {
		case containsAny(name, "addr", "address", "url", "proxy"):
			out["addr"] = i
		case name == "ip" || name == "host" || name == "hostname" || containsAny(name, "地址", "主机"):
			out["ip"] = i
			// 地址/主机 is ambiguous: it may be a bare host with a separate 端口 column,
			// or a full host:port in one cell. Record it as an address candidate as well;
			// parseCSV decides per row whether the cell already carries a port.
			//
			// Without this, "地址,用户名,密码" matched ip but had no port column, so the
			// header was rejected even though every row held a complete address.
			if containsAny(name, "地址", "主机") {
				out["addr"] = i
			}
		case name == "port" || name == "端口":
			out["port"] = i
		case name == "scheme" || name == "type" || name == "protocol" || containsAny(name, "协议"):
			out["scheme"] = i
		case name == "user" || name == "username" || name == "user_name" || containsAny(name, "用户名", "账号"):
			out["user"] = i
		case name == "pass" || name == "password" || name == "pwd" || containsAny(name, "密码"):
			out["pass"] = i
		}
	}
	return out
}

func containsAny(s string, subs ...string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

// splitCSV splits on commas while honouring double quotes.
//
// A real CSV escape ("" inside a quoted field) is handled because passwords
// containing a comma are common enough that not handling it turns one bad row into
// a mystifying import failure.
func splitCSV(line string) []string {
	var out []string
	var cur strings.Builder
	inQuotes := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case c == '"':
			if inQuotes && i+1 < len(line) && line[i+1] == '"' {
				cur.WriteByte('"')
				i++
			} else {
				inQuotes = !inQuotes
			}
		case c == ',' && !inQuotes:
			out = append(out, cur.String())
			cur.Reset()
		default:
			cur.WriteByte(c)
		}
	}
	out = append(out, cur.String())
	return out
}

// parseJSON accepts an array of objects with flexible key names.
func parseJSON(body, defScheme string) ([]Proxy, error) {
	// Three shapes are tried in order of specificity. The subtlety: unmarshalling
	// `{"data":[...]}` into a []map succeeds *as an error* but yields nothing, so a
	// "did it unmarshal" test is not enough -- an empty result must also try the
	// next shape, otherwise a perfectly ordinary API envelope is reported as
	// "no proxy entries".
	var raw []map[string]any
	if err := jsonUnmarshal(body, &raw); err != nil || len(raw) == 0 {
		var single map[string]any
		if err2 := jsonUnmarshal(body, &single); err2 == nil && len(single) > 0 {
			// Distinguish "one proxy object" from "an envelope": an object with a
			// data/list array is the latter.
			if _, hasList := single["data"]; !hasList {
				if _, hasList2 := single["list"]; !hasList2 {
					raw = []map[string]any{single}
				}
			}
			if raw == nil {
				var wrapped struct {
					Data []map[string]any `json:"data"`
					List []map[string]any `json:"list"`
				}
				if err3 := jsonUnmarshal(body, &wrapped); err3 == nil {
					raw = append(raw, wrapped.Data...)
					raw = append(raw, wrapped.List...)
				}
			}
		}
	}

	// Key aliases: provider exports disagree on all of these, and demanding one
	// spelling turns a working import into a support question.
	pick := func(m map[string]any, keys ...string) string {
		for _, k := range keys {
			if v, ok := m[k]; ok {
				switch tv := v.(type) {
				case string:
					if tv != "" {
						return tv
					}
				case float64:
					// A JSON number is a float64 after decoding; a port must not be
					// rendered as "8080.000000".
					return strconv.FormatInt(int64(tv), 10)
				}
			}
		}
		return ""
	}

	out := make([]Proxy, 0, len(raw))
	for _, m := range raw {
		p := Proxy{
			Scheme: strings.ToLower(pick(m, "scheme", "type", "protocol")),
			User:   pick(m, "username", "user", "login"),
			Pass:   pick(m, "password", "pass", "pwd"),
		}
		if p.Scheme != "http" && p.Scheme != "socks5" {
			p.Scheme = defScheme
		}
		if addr := pick(m, "addr", "address", "url", "proxy"); addr != "" {
			// A full URL in the addr field: reuse the line parser so credentials
			// embedded there are not lost.
			if strings.Contains(addr, "://") {
				if parsed, err := parseLine(addr, defScheme); err == nil {
					if p.User == "" && p.Pass == "" {
						p.User, p.Pass = parsed.User, parsed.Pass
					}
					if p.Scheme == defScheme {
						p.Scheme = parsed.Scheme
					}
					addr = parsed.Addr
				}
			}
			p.Addr = addr
		} else {
			ip := pick(m, "ip", "host", "hostname")
			port := pick(m, "port")
			if ip == "" || port == "" {
				continue
			}
			p.Addr = net.JoinHostPort(ip, port)
		}
		if validateHostPort(p.Addr) != nil {
			continue
		}
		out = append(out, p)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("JSON 里没有可识别的代理条目")
	}
	return out, nil
}

// splitLines normalises every line ending, including the lone \r a Windows paste
// from some tools produces.
func splitLines(text string) []string {
	text = strings.ReplaceAll(text, "\r\n", "\n")
	text = strings.ReplaceAll(text, "\r", "\n")
	return strings.Split(text, "\n")
}

func truncate(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "..."
}
