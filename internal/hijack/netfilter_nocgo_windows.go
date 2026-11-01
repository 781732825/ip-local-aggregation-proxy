//go:build windows && !cgo

package hijack

// newNetfilterDriver is the stub used when cgo is unavailable.
//
// The Netfilter driver cannot exist without cgo: nf_init hands the driver 14 C
// function pointers, and NF_RULE/NF_TCP_CONN_INFO must be defined in C because
// netfilter2.h uses #pragma pack(push, 1). Returning nil makes Manager.Start
// report "unsupported" instead of failing to compile at all.
//
// This used to say "falls through to Proxifier under auto", which is why a
// CGO_ENABLED=0 build looked like it still had a working hijack driver. It does
// not: after the Proxifier driver was removed there is nothing to fall through
// to, and a pure-Go build has no transparent hijacking at all. Say so plainly
// rather than leaving a comment that promises a fallback which no longer exists.
func newNetfilterDriver() Driver { return nil }
