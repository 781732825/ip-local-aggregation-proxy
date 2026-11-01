//go:build windows

package hijack

import (
	"os"
	"path/filepath"
	"runtime"
)

// leftLSPFiles are the winsock layered-provider payloads the removed Proxifier
// driver used to stage into the system directories.
//
// The driver is gone, but an installation performed by an earlier build is not:
// the DLLs live in System32/SysWOW64 and the Winsock catalog may still hold
// entries that point at them. That is not harmless debris. An LSP is loaded into
// every process that creates a socket, so a stale or dangling entry sits in the
// networking path of everything on the machine -- and a catalog entry whose file
// has been deleted makes socket creation fail outright.
//
// We do not clean this up automatically. Editing %SystemRoot% and the Winsock
// catalog behind the operator's back is a bigger, riskier action than the problem
// it fixes, and after a proper uninstall it is unnecessary. What we do is report
// it, so an operator whose network broke after trying the old driver has a name
// to search for.
var leftLSPFiles = []string{"PrxerDrv.dll", "PrxerNsp.dll"}

// LeftoverProxifierLSP lists absolute paths of Proxifier LSP payloads still
// present in the system directories this machine would load them from.
//
// Empty means nothing found (or a non-Windows build), which is the normal case.
func LeftoverProxifierLSP() []string {
	var out []string
	for _, dir := range systemDirs() {
		for _, name := range leftLSPFiles {
			p := filepath.Join(dir, name)
			if _, err := os.Stat(p); err == nil {
				out = append(out, p)
			}
		}
	}
	return out
}

// systemDirs is System32 plus SysWOW64 when it exists.
//
// Both are listed regardless of this process's bitness: the leftovers can belong
// to either architecture, and a 64-bit install does not mean the 32-bit copy was
// ever removed. SysWOW64 is absent on 32-bit Windows, hence the existence check
// rather than a hardcoded pair.
func systemDirs() []string {
	root := os.Getenv("SystemRoot")
	if root == "" {
		root = `C:\Windows`
	}
	dirs := []string{filepath.Join(root, "System32")}
	// On a 32-bit build System32 is already the WOW64 view, so appending SysWOW64
	// would report the same directory twice under two names.
	if runtime.GOARCH == "amd64" || runtime.GOARCH == "arm64" {
		dirs = append(dirs, filepath.Join(root, "SysWOW64"))
	}
	return dirs
}
