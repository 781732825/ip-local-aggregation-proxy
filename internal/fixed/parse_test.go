package fixed

import (
	"strings"
	"testing"
)

// names is a compact assertion helper: the parsed keys, in order.
func keysOf(res ParseResult) []string {
	out := make([]string, 0, len(res.Proxies))
	for _, p := range res.Proxies {
		out = append(out, p.Key())
	}
	return out
}

func has(res ParseResult, key string) bool {
	for _, p := range res.Proxies {
		if p.Key() == key {
			return true
		}
	}
	return false
}

// TestParseAllSingleLineForms covers the four shapes the import dialog promises.
// A miss in any of them is not cosmetic: the line lands in the error list and the
// operator has to hand-convert their export.
func TestParseAllSingleLineForms(t *testing.T) {
	cases := []struct {
		name string
		line string
		opts ParseOptions
		want string
		user string
		pass string
	}{
		{
			name: "full url with credentials",
			line: "socks5://bob:s3cret@5.6.7.8:1080",
			want: "socks5://5.6.7.8:1080", user: "bob", pass: "s3cret",
		},
		{
			name: "full url without credentials",
			line: "http://1.2.3.4:8080",
			want: "http://1.2.3.4:8080",
		},
		{
			name: "credentials without scheme",
			line: "bob:s3cret@1.2.3.4:8080",
			want: "http://1.2.3.4:8080", user: "bob", pass: "s3cret",
		},
		{
			name: "bare address uses the default scheme",
			line: "1.2.3.4:8080",
			opts: ParseOptions{DefaultScheme: "socks5"},
			want: "socks5://1.2.3.4:8080",
		},
		{
			// The URL form must be tried first; otherwise "http" is read as a host.
			name: "scheme is not mistaken for a host",
			line: "http://1.2.3.4:8080",
			want: "http://1.2.3.4:8080",
		},
		{
			name: "password containing @",
			line: "user:p@ss@1.2.3.4:8080",
			want: "http://1.2.3.4:8080", user: "user", pass: "p@ss",
		},
		{
			name: "password containing colon",
			line: "http://user:a:b@1.2.3.4:8080",
			want: "http://1.2.3.4:8080", user: "user", pass: "a:b",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := Parse(tc.line, tc.opts)
			if len(res.Errors) > 0 {
				t.Fatalf("line rejected: %v", res.Errors)
			}
			if len(res.Proxies) != 1 {
				t.Fatalf("got %d proxies, want 1", len(res.Proxies))
			}
			p := res.Proxies[0]
			if p.Key() != tc.want {
				t.Errorf("key = %q, want %q", p.Key(), tc.want)
			}
			if p.User != tc.user || p.Pass != tc.pass {
				t.Errorf("credentials = %q/%q, want %q/%q", p.User, p.Pass, tc.user, tc.pass)
			}
		})
	}
}

// TestParseReportsBadLinesWithLineNumbers: an import that silently keeps 14 of 2000
// addresses is worse than useless, because the operator believes the pool is full.
func TestParseReportsBadLinesWithLineNumbers(t *testing.T) {
	body := strings.Join([]string{
		"# comment line",
		"1.2.3.4:8080",          // line 2, ok
		"",                      // line 3, blank
		"not-an-address",        // line 4, bad
		"1.2.3.4:99999",         // line 5, bad port
		"ftp://1.2.3.4:21",      // line 6, bad scheme
		"socks5://5.6.7.8:1080", // line 7, ok
	}, "\n")

	res := Parse(body, ParseOptions{})
	if len(res.Proxies) != 2 {
		t.Fatalf("got %d proxies, want 2: %v", len(res.Proxies), keysOf(res))
	}
	if len(res.Errors) != 3 {
		t.Fatalf("got %d errors, want 3: %v", len(res.Errors), res.Errors)
	}
	wantLines := []int{4, 5, 6}
	for i, e := range res.Errors {
		if e.LineNo != wantLines[i] {
			t.Errorf("error %d on line %d, want %d (%s)", i, e.LineNo, wantLines[i], e.Reason)
		}
		if e.Raw == "" {
			t.Errorf("error %d did not include the offending line", i)
		}
	}
}

// TestParseDeduplicatesByKey: the same endpoint twice must collapse, or the pool
// would report double the proxies it has and hand out duplicate leases.
func TestParseDeduplicatesByKey(t *testing.T) {
	body := "http://1.2.3.4:8080\nhttp://1.2.3.4:8080\n1.2.3.4:8080\n"
	res := Parse(body, ParseOptions{DefaultScheme: "http"})
	if len(res.Proxies) != 1 {
		t.Fatalf("got %d proxies, want 1: %v", len(res.Proxies), keysOf(res))
	}
	if res.Duplicates != 2 {
		t.Errorf("Duplicates = %d, want 2", res.Duplicates)
	}
}

// TestParseCSVWithHeader: provider exports are usually CSV with whatever column
// names the vendor chose.
func TestParseCSVWithHeader(t *testing.T) {
	body := "ip,port,scheme,username,password\n" +
		"1.2.3.4,8080,http,u1,p1\n" +
		"5.6.7.8,1080,socks5,u2,p2\n"
	res := Parse(body, ParseOptions{})
	if len(res.Proxies) != 2 {
		t.Fatalf("got %d proxies, want 2: %v (errors: %v)", len(res.Proxies), keysOf(res), res.Errors)
	}
	if !has(res, "http://1.2.3.4:8080") || !has(res, "socks5://5.6.7.8:1080") {
		t.Errorf("keys = %v", keysOf(res))
	}
	if res.Proxies[0].User != "u1" || res.Proxies[0].Pass != "p1" {
		t.Errorf("credentials not mapped: %+v", res.Proxies[0])
	}
}

// TestParseCSVHeaderColumnOrderIsIrrelevant: the header decides, not the position.
func TestParseCSVHeaderColumnOrderIsIrrelevant(t *testing.T) {
	body := "port,password,ip,username,scheme\n" +
		"8080,p1,1.2.3.4,u1,http\n"
	res := Parse(body, ParseOptions{})
	if len(res.Proxies) != 1 {
		t.Fatalf("got %d proxies: %v", len(res.Proxies), res.Errors)
	}
	p := res.Proxies[0]
	if p.Key() != "http://1.2.3.4:8080" || p.User != "u1" || p.Pass != "p1" {
		t.Errorf("mapped wrongly: %+v", p)
	}
}

// TestParseCSVHeaderlessWithExplicitColumns: files without a header need the
// operator to name the layout, and that mapping must be honoured exactly.
func TestParseCSVHeaderlessWithExplicitColumns(t *testing.T) {
	body := "1.2.3.4,8080,u1,p1\n5.6.7.8,1080,u2,p2\n"
	res := Parse(body, ParseOptions{
		Headerless: true,
		Columns:    map[string]int{"ip": 0, "port": 1, "user": 2, "pass": 3},
	})
	if len(res.Proxies) != 2 {
		t.Fatalf("got %d proxies: %v", len(res.Proxies), res.Errors)
	}
	if res.Proxies[0].User != "u1" || res.Proxies[0].Pass != "p1" {
		t.Errorf("columns not honoured: %+v", res.Proxies[0])
	}
}

// TestParseCSVWithoutPortColumnIsAnError: a header that names no port must fail
// loudly, because the alternative is importing addresses with no port at all.
func TestParseCSVWithoutPortColumnIsAnError(t *testing.T) {
	res := Parse("ip,user\n1.2.3.4,bob\n", ParseOptions{})
	if len(res.Proxies) != 0 {
		t.Fatalf("parsed %d proxies from a header with no port", len(res.Proxies))
	}
	if len(res.Errors) == 0 {
		t.Fatal("no error reported")
	}
	// The message must tell the operator what to do, not just that it failed.
	if !strings.Contains(res.Errors[0].Reason, "列位置") {
		t.Errorf("unhelpful reason: %q", res.Errors[0].Reason)
	}
}

// TestParseJSON covers the array, single-object and wrapped shapes.
func TestParseJSON(t *testing.T) {
	cases := []struct {
		name string
		body string
		want int
	}{
		{
			name: "array of objects",
			body: `[{"ip":"1.2.3.4","port":8080,"scheme":"http","username":"u","password":"p"},
			        {"ip":"5.6.7.8","port":1080,"scheme":"socks5"}]`,
			want: 2,
		},
		{
			name: "single object",
			body: `{"ip":"1.2.3.4","port":8080}`,
			want: 1,
		},
		{
			name: "wrapped in data",
			body: `{"data":[{"ip":"1.2.3.4","port":8080}]}`,
			want: 1,
		},
		{
			name: "port as string",
			body: `[{"ip":"1.2.3.4","port":"8080"}]`,
			want: 1,
		},
		{
			name: "addr key instead of ip/port",
			body: `[{"addr":"1.2.3.4:8080"}]`,
			want: 1,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := Parse(tc.body, ParseOptions{})
			if len(res.Proxies) != tc.want {
				t.Fatalf("got %d proxies, want %d: %v", len(res.Proxies), tc.want, res.Errors)
			}
		})
	}
}

// TestParseJSONKeepsEmbeddedCredentials: an addr field holding a full URL must not
// lose the login inside it.
func TestParseJSONKeepsEmbeddedCredentials(t *testing.T) {
	res := Parse(`[{"addr":"http://bob:s3cret@1.2.3.4:8080"}]`, ParseOptions{})
	if len(res.Proxies) != 1 {
		t.Fatalf("got %d proxies: %v", len(res.Proxies), res.Errors)
	}
	p := res.Proxies[0]
	if p.Key() != "http://1.2.3.4:8080" || p.User != "bob" || p.Pass != "s3cret" {
		t.Errorf("credentials lost: %+v", p)
	}
}

// TestParseIgnoresCommentsAndBlankLines is what makes a hand-maintained file
// workable.
func TestParseIgnoresCommentsAndBlankLines(t *testing.T) {
	body := "# a comment\n\n// another\n1.2.3.4:8080\n"
	res := Parse(body, ParseOptions{})
	if len(res.Proxies) != 1 {
		t.Fatalf("got %d proxies, want 1: %v", len(res.Proxies), res.Errors)
	}
	if len(res.Errors) != 0 {
		t.Errorf("comments were reported as errors: %v", res.Errors)
	}
}

// TestParseHandlesCRLF: a Windows paste must not leave \r on the address, which
// would make every port fail to parse.
func TestParseHandlesCRLF(t *testing.T) {
	res := Parse("1.2.3.4:8080\r\n5.6.7.8:1080\r\n", ParseOptions{})
	if len(res.Proxies) != 2 {
		t.Fatalf("got %d proxies: %v", len(res.Proxies), res.Errors)
	}
}

// TestProxyStringRoundTrips: what is written to the file must parse back to the
// same proxy, or a restart silently loses credentials.
func TestProxyStringRoundTrips(t *testing.T) {
	cases := []Proxy{
		{Scheme: "http", Addr: "1.2.3.4:8080"},
		{Scheme: "http", Addr: "1.2.3.4:8080", User: "u", Pass: "p"},
		// Characters that need quoting in a URL.
		{Scheme: "socks5", Addr: "5.6.7.8:1080", User: "u@x", Pass: "p:ss/word"},
	}
	for _, in := range cases {
		line := in.String()
		res := Parse(line, ParseOptions{})
		if len(res.Proxies) != 1 {
			t.Fatalf("%q did not parse back: %v", line, res.Errors)
		}
		got := res.Proxies[0]
		if got.Key() != in.Key() {
			t.Errorf("%q -> key %q, want %q", line, got.Key(), in.Key())
		}
		if in.HasAuth() && (got.User != in.User || got.Pass != in.Pass) {
			t.Errorf("%q -> %q/%q, want %q/%q", line, got.User, got.Pass, in.User, in.Pass)
		}
	}
}

// TestKeyExcludesCredentials: the key is used as a map key, a log field and a table
// row header, so a password must never be part of it.
func TestKeyExcludesCredentials(t *testing.T) {
	p := Proxy{Scheme: "http", Addr: "1.2.3.4:8080", User: "bob", Pass: "s3cret"}
	if strings.Contains(p.Key(), "s3cret") || strings.Contains(p.Key(), "bob") {
		t.Fatalf("Key() = %q leaks credentials", p.Key())
	}
}

// TestParseAcceptsExportStateMarker.
//
// The export appends "    # state=disabled" to rows that are not ok, and its own header
// says "重新导入时会被忽略". It was not ignored: the parser only skipped lines STARTING with
// "#", so the marker became part of the address and the line failed with
// `invalid port ":3128    " after host`. Export -> import lost exactly the rows the marker
// existed for, and the operator saw a per-line error telling them the URL was malformed
// when the URL was fine.
func TestParseAcceptsExportStateMarker(t *testing.T) {
	text := `# IPProxy 固定代理池导出
# 行尾的 state= 标记是导出时的状态；重新导入时会被忽略（状态以数据库为准）。
#
http://user:pass@10.1.1.1:8080
http://10.1.1.3:3128    # state=disabled
socks5://u2:p2@10.1.1.2:1080    # state=removed
http://10.2.2.2:8081	# state=disabled
`
	res := Parse(text, ParseOptions{DefaultScheme: "http"})
	if len(res.Errors) != 0 {
		t.Fatalf("export markers produced %d errors; the header promises they are ignored:\n%+v",
			len(res.Errors), res.Errors)
	}
	if len(res.Proxies) != 4 {
		t.Fatalf("parsed %d proxies, want 4", len(res.Proxies))
	}
	// The address must be intact, not the marker or the whitespace.
	for _, p := range res.Proxies {
		if strings.Contains(p.Addr, "#") || strings.Contains(p.Addr, " ") {
			t.Errorf("addr %q still carries the comment or padding", p.Addr)
		}
	}
	// Credentials must survive both forms.
	var found bool
	for _, p := range res.Proxies {
		if p.Addr == "10.1.1.1:8080" && p.User == "user" && p.Pass == "pass" {
			found = true
		}
	}
	if !found {
		t.Error("the row with credentials did not parse correctly")
	}
}

// TestStripTrailingCommentKeepsHashInPassword: only a whitespace-preceded "#" starts a
// comment, so a password containing "#" is not truncated.
func TestStripTrailingCommentKeepsHashInPassword(t *testing.T) {
	cases := map[string]string{
		"http://u:pa#ss@1.2.3.4:8080":              "http://u:pa#ss@1.2.3.4:8080",
		"http://u:p@1.2.3.4:8080    # state=ok":    "http://u:p@1.2.3.4:8080",
		"http://u:p@1.2.3.4:8080\t# state=removed": "http://u:p@1.2.3.4:8080",
		"http://u:p@1.2.3.4:8080":                  "http://u:p@1.2.3.4:8080",
	}
	for in, want := range cases {
		if got := stripTrailingComment(in); got != want {
			t.Errorf("stripTrailingComment(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestCSVHeaderWithCombinedAddrColumn.
//
// "addr,user,pass" is the most natural CSV export shape, and it was rejected: parseCSV
// demanded BOTH an ip column and a port column, so a header whose single address column
// already carries host:port fell into "无法从表头识别 IP 与端口列" and imported nothing.
//
// Verified against a real import before the fix: the same rows imported fine with no
// header and failed with this one. A user exporting from their own spreadsheet hits the
// failing shape first.
func TestCSVHeaderWithCombinedAddrColumn(t *testing.T) {
	cases := []struct {
		name   string
		header string
		row    string
		want   string
	}{
		{"addr only", "addr,user,pass", "10.3.3.1:8080,u1,p1", "10.3.3.1:8080"},
		{"address synonym", "address,user,pass", "10.3.3.2:8080,u2,p2", "10.3.3.2:8080"},
		{"url", "url,user,pass", "10.3.3.3:8080,u3,p3", "10.3.3.3:8080"},
		{"ip+port still works", "ip,port,user", "10.3.3.4,8080,u4", "10.3.3.4:8080"},
		{"chinese addr", "地址,用户名,密码", "10.3.3.5:8080,u5,p5", "10.3.3.5:8080"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			text := c.header + "\n" + c.row + "\n"
			res := Parse(text, ParseOptions{DefaultScheme: "http"})
			if len(res.Errors) != 0 {
				t.Fatalf("header %q produced errors: %+v", c.header, res.Errors)
			}
			if len(res.Proxies) != 1 {
				t.Fatalf("parsed %d proxies, want 1", len(res.Proxies))
			}
			if res.Proxies[0].Addr != c.want {
				t.Errorf("addr = %q, want %q", res.Proxies[0].Addr, c.want)
			}
		})
	}
}

// TestCSVHeaderWithoutAnyAddressColumnStillErrors: the relaxed check must not accept a
// header that carries no address information at all.
func TestCSVHeaderWithoutAnyAddressColumnStillErrors(t *testing.T) {
	res := Parse("name,user,pass\nfoo,u,p\n", ParseOptions{DefaultScheme: "http"})
	if len(res.Errors) == 0 {
		t.Fatal("a header with no address column was accepted; the import would silently " +
			"drop every row")
	}
}

// TestCSVHeaderAddrColumnWithoutPort.
//
// 地址/主机 is ambiguous: it can be a full host:port or a bare host with a separate 端口
// column. Mapping it to the address column alone covered only the first shape -- the
// second produced "address 10.3.3.6: missing port in address" while the port sat in the
// next column, which reads like the user's file is broken when the parser simply did not
// look.
func TestCSVHeaderAddrColumnWithoutPort(t *testing.T) {
	cases := []struct{ header, row, want string }{
		{"地址,端口,用户名,密码", "10.3.3.6,8080,u,p", "10.3.3.6:8080"},
		{"主机,端口", "10.3.3.7,9090", "10.3.3.7:9090"},
		// The combined shape must keep working in the same header vocabulary.
		{"地址,用户名", "10.3.3.8:8080,u", "10.3.3.8:8080"},
	}
	for _, c := range cases {
		res := Parse(c.header+"\n"+c.row+"\n", ParseOptions{DefaultScheme: "http"})
		if len(res.Errors) != 0 {
			t.Errorf("header %q row %q -> errors %+v", c.header, c.row, res.Errors)
			continue
		}
		if len(res.Proxies) != 1 || res.Proxies[0].Addr != c.want {
			t.Errorf("header %q row %q -> %+v, want addr %q", c.header, c.row, res.Proxies, c.want)
		}
	}
}
