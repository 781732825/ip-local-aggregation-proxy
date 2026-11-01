//go:build windows

package hijack

import (
	"embed"
	"fmt"
	"net/netip"
	"os"
	"strings"
)

// driverAssets holds every driver binary this package can install, embedded so
// the shipped executable stays a single file.
//
// This used to live in netfilter_windows.go (which is windows && cgo), so asset
// handling depended on a cgo file being compiled. Embedding is not a cgo
// concern, so the declaration belongs in the untagged windows file.
//
// PrxerDrv.dll / PrxerNsp.dll / InstallLSP.exe used to be embedded here for the
// Proxifier LSP driver. They are gone with that driver, and deliberately not
// merely unlinked from the embed: those blobs are components of a commercial
// product, and shipping them inside our binary was a licensing problem on top of
// a functional one.
//
//go:embed assets/netfilter2_amd64.sys assets/nfapi_amd64.dll
var driverAssets embed.FS

const (
	assetSys = "assets/netfilter2_amd64.sys"
	assetDLL = "assets/nfapi_amd64.dll"
)

// writeAsset releases one embedded binary to dst, skipping the write when the
// file on disk already matches. Drivers are locked while loaded, so avoiding
// needless rewrites also avoids spurious "file in use" failures.
func writeAsset(fs embed.FS, name, dst string) error {
	data, err := fs.ReadFile(name)
	if err != nil {
		return fmt.Errorf("读取内置驱动失败: %w", err)
	}
	if cur, err := os.ReadFile(dst); err == nil && len(cur) == len(data) {
		return nil // already the same file
	}
	if err := os.WriteFile(dst, data, 0o644); err != nil {
		return fmt.Errorf("写入 %s 失败: %w", dst, err)
	}
	return nil
}

// firstLine trims a multi-line sc.exe output down to the part worth logging.
func firstLine(s string) string {
	if i := strings.IndexAny(s, "\r\n"); i >= 0 {
		return s[:i]
	}
	return s
}

// PrefixesFromStrings compiles config strings into prefixes, skipping bad ones.
//
// Validation already rejects invalid entries, so reaching here with one means a
// caller built the list itself; skipping rather than panicking keeps a typo in
// exclude_targets from taking the whole driver down. It lives in the untagged
// file because both drivers and the admin API use it, and netfilter_windows.go
// is windows && cgo -- which is how it ended up compiled out under CGO_ENABLED=0.
func PrefixesFromStrings(in []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(in))
	for _, s := range in {
		if p, err := netip.ParsePrefix(strings.TrimSpace(s)); err == nil {
			out = append(out, p)
		}
	}
	return out
}
