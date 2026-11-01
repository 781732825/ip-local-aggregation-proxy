//go:build windows

package winproc

import (
	"path/filepath"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// PROCESSENTRY32 layout (tlhelp32.h).
//
// Declared by hand rather than via golang.org/x/sys because the package exposes
// Process32First/Process32Next only through the raw syscall table; the struct
// itself is not exported. The fields before szExeFile are not read, but they must
// be present and correctly sized or the kernel writes past the buffer.
type processEntry32 struct {
	Size            uint32
	CntUsage        uint32
	ProcessID       uint32
	DefaultHeapID   uintptr
	ModuleID        uint32
	CntThreads      uint32
	ParentProcessID uint32
	PriClassBase    int32
	Flags           uint32
	SzExeFile       [windows.MAX_PATH]uint16
}

const th32csSnapProcess = 0x00000002

var (
	modkernel32                    = windows.NewLazySystemDLL("kernel32.dll")
	procProcess32FirstW            = modkernel32.NewProc("Process32FirstW")
	procProcess32NextW             = modkernel32.NewProc("Process32NextW")
	procQueryFullProcessImageNameW = modkernel32.NewProc("QueryFullProcessImageNameW")
)

// list walks the toolhelp snapshot.
//
// CreateToolhelp32Snapshot rather than EnumProcesses+GetModuleFileNameEx because
// the snapshot needs no per-process handle to enumerate, so it still works for
// other users' processes when not elevated. The full path is a second, optional
// step per process (see imagePath).
//
// selfIncluded is not a parameter: the caller decides. This function returns every
// process including this one, because Ancestors needs to resolve a chain that
// starts here; List filters it out at the end so the panel never offers a rule
// that can only ever be ignored.
func list() ([]Process, error) {
	snap, err := windows.CreateToolhelp32Snapshot(th32csSnapProcess, 0)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(snap)

	var entry processEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))

	r, _, err := procProcess32FirstW.Call(uintptr(snap), uintptr(unsafe.Pointer(&entry)))
	if r == 0 {
		if err == syscall.ERROR_NO_MORE_FILES {
			return nil, nil
		}
		return nil, err
	}

	out := make([]Process, 0, 256)
	for {
		name := windows.UTF16ToString(entry.SzExeFile[:])
		pid := entry.ProcessID
		if pid != 0 {
			p := Process{PID: pid, Name: name, ParentPID: entry.ParentProcessID}
			// Session ID and the full image path both need a process handle, which
			// needs rights this process may not have. Each is best-effort: a name
			// alone is still enough for the panel to offer "add this process".
			if h, herr := windows.OpenProcess(
				windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid); herr == nil {
				p.Path = imagePath(h)
				var session uint32
				if serr := windows.ProcessIdToSessionId(pid, &session); serr == nil {
					p.Session = session
				}
				windows.CloseHandle(h)
			}
			out = append(out, p)
		}

		entry.Size = uint32(unsafe.Sizeof(entry))
		// The error is deliberately discarded: r == 0 is the documented "walk finished"
		// signal, and the only error it can carry at this point is ERROR_NO_MORE_FILES.
		// Reporting it would turn a normal end-of-enumeration into a failure.
		r, _, _ = procProcess32NextW.Call(uintptr(snap), uintptr(unsafe.Pointer(&entry)))
		if r == 0 {
			break
		}
	}
	return out, nil
}

// imagePath resolves the full executable path of an open process handle.
func imagePath(h windows.Handle) string {
	buf := make([]uint16, windows.MAX_PATH)
	size := uint32(len(buf))
	r, _, _ := procQueryFullProcessImageNameW.Call(
		uintptr(h),
		0, // dwFlags: 0 = Win32 path format
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&size)),
	)
	if r == 0 {
		return ""
	}
	return windows.UTF16ToString(buf[:size])
}

// BaseName strips the directory from a path so callers that only have a full path
// can still compare it against a rule.
func BaseName(p string) string {
	if p == "" {
		return ""
	}
	return filepath.Base(p)
}
