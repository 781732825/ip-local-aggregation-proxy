package entry

import (
	"crypto/subtle"
	"encoding/base64"
	"net"
	"net/http"
	"net/netip"
	"strings"
)

// CIDRs gates connections by client source address.
type CIDRs struct {
	prefixes []netip.Prefix
}

func NewCIDRs(list []string) *CIDRs {
	c := &CIDRs{}
	for _, s := range list {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if p, err := netip.ParsePrefix(s); err == nil {
			c.prefixes = append(c.prefixes, p)
		}
	}
	return c
}

// Allowed reports whether ip is inside the configured prefixes.
// An empty list means allow-all.
func (c *CIDRs) Allowed(ip netip.Addr) bool {
	if c == nil || len(c.prefixes) == 0 {
		return true
	}
	ip = ip.Unmap()
	for _, p := range c.prefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// AllowedAddr is a helper for string addresses.
func (c *CIDRs) AllowedAddr(hostport string) bool {
	host, _, err := net.SplitHostPort(hostport)
	if err != nil {
		host = hostport
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return true
	}
	return c.Allowed(addr)
}

// Auth implements username/password checks for both entry protocols.
type Auth struct {
	Enabled  bool
	Username string
	Password string
}

func (a *Auth) Check(user, pass string) bool {
	if !a.Enabled {
		return true
	}
	uOK := subtle.ConstantTimeCompare([]byte(user), []byte(a.Username)) == 1
	pOK := subtle.ConstantTimeCompare([]byte(pass), []byte(a.Password)) == 1
	return uOK && pOK
}

// CheckHTTP extracts Basic credentials from Proxy-Authorization (preferred)
// or Authorization (some clients only set the latter).
func (a *Auth) CheckHTTP(r *http.Request) (user string, ok bool) {
	if !a.Enabled {
		return "", true
	}
	for _, h := range []string{"Proxy-Authorization", "Authorization"} {
		v := r.Header.Get(h)
		if v == "" {
			continue
		}
		const prefix = "Basic "
		if len(v) < len(prefix) || !strings.EqualFold(v[:len(prefix)], prefix) {
			continue
		}
		raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(v[len(prefix):]))
		if err != nil {
			continue
		}
		u, p, found := strings.Cut(string(raw), ":")
		if !found {
			continue
		}
		if a.Check(u, p) {
			return u, true
		}
		return "", false
	}
	return "", false
}

// hopByHop are headers that must not be forwarded end-to-end (RFC 7230 6.1).
var hopByHop = []string{
	"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate",
	"Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade",
}

// stripHopByHop removes hop-by-hop headers, honouring the Connection header's
// own token list. WebSocket upgrades are preserved.
func stripHopByHop(h http.Header) {
	isUpgrade := strings.EqualFold(h.Get("Upgrade"), "websocket")
	for _, v := range h.Values("Connection") {
		for _, tok := range strings.Split(v, ",") {
			tok = strings.TrimSpace(tok)
			if tok == "" || strings.EqualFold(tok, "close") || strings.EqualFold(tok, "keep-alive") {
				continue
			}
			if isUpgrade && strings.EqualFold(tok, "upgrade") {
				continue
			}
			h.Del(tok)
		}
	}
	for _, k := range hopByHop {
		if isUpgrade && (k == "Upgrade" || k == "Connection") {
			continue
		}
		h.Del(k)
	}
}
