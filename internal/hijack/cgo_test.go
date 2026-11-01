package hijack

// cgoAvailable reports whether this build can run the Netfilter driver.
//
// Both build configurations are still supported: without cgo the binary builds and
// the HTTP/SOCKS5 entries work fully, only transparent hijacking is missing. What
// this used to say -- that Proxifier covers the no-cgo case -- stopped being true
// when that driver was removed, so a CGO_ENABLED=0 build now has no hijack driver
// at all. The tests below use this to skip driver-presence assertions instead of
// hardcoding one build's answer.
func cgoAvailable() bool { return cgoEnabled }
