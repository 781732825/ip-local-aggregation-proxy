//go:build windows

package hijack

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/windows"
)

const (
	nfServiceName  = "ipproxy_nf"
	driverFileName = "ipproxy_nf.sys"
	nfDLLName      = "nfapi.dll"
)

// programDataDir is where drivers and persistent stats live. ProgramData is used
// rather than the install directory so a service running as LocalSystem and a
// console run as an administrator see the same files.
func programDataDir() string {
	base := os.Getenv("ProgramData")
	if base == "" {
		base = `C:\ProgramData`
	}
	return filepath.Join(base, "ipproxy")
}

func installDir() string { return filepath.Join(programDataDir(), "driver") }

// sysDriverPath is the fixed location Windows loads kernel drivers from.
func sysDriverPath() string {
	root := os.Getenv("SystemRoot")
	if root == "" {
		root = `C:\Windows`
	}
	return filepath.Join(root, "System32", "drivers", driverFileName)
}

// dllInstallPath is where nfapi.dll is placed for LoadLibrary to find.
func dllInstallPath() string { return filepath.Join(installDir(), nfDLLName) }

// isAdmin reports whether the current process can load a kernel driver.
func isAdmin() bool {
	var sid *windows.SID
	err := windows.AllocateAndInitializeSid(
		&windows.SECURITY_NT_AUTHORITY, 2,
		windows.SECURITY_BUILTIN_DOMAIN_RID,
		windows.DOMAIN_ALIAS_RID_ADMINS,
		0, 0, 0, 0, 0, 0, &sid,
	)
	if err != nil {
		return false
	}
	defer windows.FreeSid(sid)
	token := windows.Token(0)
	member, err := token.IsMember(sid)
	if err != nil {
		return false
	}
	return member
}

// runSC shells out to sc.exe. Driving the SCM through x/sys is possible, but
// sc.exe keeps the exact command lines and its localised diagnostics available
// for the log when something fails.
func runSC(args ...string) (string, error) {
	cmd := exec.Command("sc.exe", args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := cmd.CombinedOutput()
	return decodeConsole(out), err
}

// decodeConsole converts sc.exe output from the OEM code page to UTF-8 so log
// lines are readable. Full mapping would need a lookup table; the common case
// (ASCII service names and state tokens) survives a byte-preserving copy, and
// anything else at least stays printable.
func decodeConsole(b []byte) string {
	return strings.TrimSpace(string(b))
}

// driverState reports the SCM state of our driver service, or "" when absent.
func driverState() string {
	out, err := runSC("query", nfServiceName)
	up := strings.ToUpper(out)
	switch {
	case err != nil && !strings.Contains(up, "SERVICE_NAME"):
		return ""
	case strings.Contains(up, "RUNNING"):
		return "running"
	case strings.Contains(up, "STOPPED"):
		return "stopped"
	case strings.Contains(up, "START_PENDING"):
		return "start_pending"
	}
	if strings.Contains(up, "SERVICE_NAME") {
		return "installed"
	}
	return ""
}

// IsAdmin reports whether the current process can install drivers and services.
//
// Exported because the admin API needs it: the panel's is_admin field was declared
// but never assigned, so it always read false even under an elevated process. The
// UI uses it to decide whether to offer the "install driver" button at all, so a
// permanent false silently hid that affordance.
func IsAdmin() bool { return isAdmin() }
