package source

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// Proxy is one upstream proxy endpoint handed out by a source.
type Proxy struct {
	Addr   string `json:"addr"`   // host:port
	Scheme string `json:"scheme"` // http | socks5
	Source string `json:"source"`
	// User and Pass are the upstream's own credentials, for proxies that require
	// authentication. Extraction sources always leave them empty (the provider
	// authenticates by IP); fixed-pool proxies may carry them, because a paid
	// static proxy usually needs a login.
	//
	// They are deliberately NOT part of Key(): the same endpoint with different
	// credentials is the same upstream for health and cooldown purposes, and
	// putting a password in a map key that gets logged would leak it.
	User     string    `json:"-"`
	Pass     string    `json:"-"`
	ExpireAt time.Time `json:"expire_at"`
}

func (p Proxy) Key() string { return p.Scheme + "://" + p.Addr }

// HasAuth reports whether this upstream requires credentials.
func (p Proxy) HasAuth() bool { return p.User != "" || p.Pass != "" }

// Source produces batches of upstream proxies.
type Source interface {
	Name() string
	Scheme() string
	Fetch(ctx context.Context, n int) ([]Proxy, error)
}

// Error is a structured extraction failure that should be shown verbatim to the operator.
type Error struct {
	Source string
	Msg    string // provider text, unmodified
	Hint   string // actionable hint for the operator, may be empty
	At     time.Time
}

func (e *Error) Error() string {
	if e.Hint != "" {
		return fmt.Sprintf("[%s] %s (%s)", e.Source, e.Msg, e.Hint)
	}
	return fmt.Sprintf("[%s] %s", e.Source, e.Msg)
}

var cidrHintRe = regexp.MustCompile(`(\d{1,3}(?:\.\d{1,3}){3})`)

// buildHint turns a provider error line into an operator hint.
func buildHint(text string) string {
	if strings.Contains(text, "白名单") {
		if m := cidrHintRe.FindStringSubmatch(text); len(m) == 2 {
			return "请把 " + m[1] + " 加入提取白名单"
		}
		return "请检查提取白名单"
	}
	if strings.Contains(text, "过期") || strings.Contains(text, "额度") {
		return "账号已过期或额度用尽，请到供应商后台续费"
	}
	if strings.HasPrefix(text, "Err:") {
		return "提取参数被供应商拒绝，检查 url 里 uid/vkey/type 是否与产品一致"
	}
	return ""
}

// newHTTPClient builds a client for talking to the extraction API.
func newHTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{Timeout: timeout}
}

// sensitiveKeyFragments are substrings that mark a query parameter or header as a
// credential.
//
// This is a deny-list by fragment rather than the previous exact-match list of five
// names, because providers name their keys freely: `vkey`, `key`, `api_key`,
// `appkey`, `secretkey`, `accesskey`, `access_token`, `sign`, `sig`, `auth`,
// `password` and `pwd` are all in use by real suppliers. Enumerating them was
// always going to miss the next one, and missing one publishes a live credential in
// the panel and the log.
//
// A fragment match over-redacts a harmless parameter called, say, `monkey`. That
// trade is accepted: a masked non-secret costs nothing, while an unmasked secret
// costs the account.
var sensitiveKeyFragments = []string{
	"key", "token", "secret", "pass", "pwd", "auth", "sign", "sig", "credential",
}

// isSensitiveKey reports whether a parameter or header name looks like a credential.
func isSensitiveKey(name string) bool {
	lower := strings.ToLower(name)
	for _, frag := range sensitiveKeyFragments {
		if strings.Contains(lower, frag) {
			return true
		}
	}
	return false
}

// redactedValue is what replaces any sensitive value.
const redactedValue = "***"

// Redact hides credential-bearing query values and the password in the URL's
// userinfo so the URL can be logged or shown in an error message.
//
// The username is preserved: an operator diagnosing "wrong account" needs to see
// which account, and a username is not the secret.
func Redact(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		// The URL could not be parsed, so no part of it can be shown safely: the
		// query may well be where the key is, and the parse failure means this
		// function cannot tell which value that is.
		return "<unparsable url>"
	}
	if u.User != nil {
		if _, hasPass := u.User.Password(); hasPass {
			u.User = url.UserPassword(u.User.Username(), redactedValue)
		}
	}
	q := u.Query()
	for k := range q {
		if isSensitiveKey(k) {
			q.Set(k, redactedValue)
		}
	}
	u.RawQuery = q.Encode()
	return u.String()
}

// urlInTextRe finds http(s) URLs embedded in arbitrary text.
//
// It stops at whitespace, quotes and angle brackets, which is where a URL ends
// inside the two places this matters: net/http's *url.Error ("Get \"URL\": ...")
// and a hand-written error message.
var urlInTextRe = regexp.MustCompile(`https?://[^\s"'<>]+`)

// bareParamRe matches a query-style name=value pair anywhere in text, with or
// without a preceding URL.
//
// The URL pass alone was not enough: a provider that echoes the *relative* path
// back in its error page (`denied: /get?num=1&secretkey=...`) produces no scheme,
// so urlInTextRe never matched and the key went out verbatim. Redacting only
// well-formed absolute URLs assumes the attacker (or the careless provider) always
// writes one.
var bareParamRe = regexp.MustCompile(`([?&]([A-Za-z0-9_.\-]+)=)([^&\s"'<>]*)`)

// RedactText redacts credentials found inside free text.
//
// Needed because the leak that motivated this was not a URL handed to a logger, it
// was err.Error(): net/http's *url.Error prints the full request URL, and that
// string was concatenated into a message that reached pool.last_fetch_err and the
// browser. Redacting only at call sites that know they hold a URL misses every
// error path that does not.
//
// Two passes because the shapes differ: absolute URLs carry userinfo as well as a
// query, while a relative path or a bare `&key=value` fragment carries only the
// pair. The first pass handles whole URLs, the second catches what the first could
// not recognise as a URL at all.
func RedactText(s string) string {
	if !strings.Contains(s, "=") {
		return s
	}

	if strings.Contains(s, "://") {
		s = urlInTextRe.ReplaceAllStringFunc(s, func(m string) string {
			// A URL at the end of a sentence can pick up trailing punctuation.
			trimmed := strings.TrimRight(m, ".,;:)")
			suffix := m[len(trimmed):]
			return Redact(trimmed) + suffix
		})
	}

	// Second pass: mask any remaining sensitive name=value, whatever it is nested in.
	return bareParamRe.ReplaceAllStringFunc(s, func(m string) string {
		sub := bareParamRe.FindStringSubmatch(m)
		if sub == nil {
			return m
		}
		name, value := sub[2], sub[3]
		if !isSensitiveKey(name) || value == redactedValue || value == "" {
			return m
		}
		return sub[1] + redactedValue
	})
}
