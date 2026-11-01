// Package winproc enumerates the machine's processes for the console.
//
// Why not read the driver instead: nf_getProcessNameA only answers "what is the
// exe name of this PID", and only for a connection that has already happened. The
// console needs the opposite -- a list of what is running right now, with full
// paths, so an operator can pick a process instead of typing its name from memory
// and getting it wrong.
package winproc

import (
	"os"
	"sort"
	"strings"
)

// Process is one running process as the panel shows it.
type Process struct {
	PID  uint32 `json:"pid"`
	Name string `json:"name"`
	Path string `json:"path"`
	// Session is 0 for services, non-zero for interactive sessions. Surfaced
	// because a service process and a user process can share a name, and
	// hijacking "the one the operator is looking at" is the common mistake.
	Session uint32 `json:"session"`
	// ParentPID is the creator's PID, from the same toolhelp snapshot.
	//
	// Populated for one reason: the process chain that leads to this one has to be
	// protected from hijacking. A name rule for node.exe matches the agent's own
	// host, and with an empty pool those redirected connections are dropped -- which
	// is how the session reading the output goes dark.
	ParentPID uint32 `json:"parent_pid"`
}

// List returns every process visible to this user except this program, sorted by
// name then PID.
//
// An error means the snapshot could not be taken at all. Individual processes that
// cannot be opened are skipped rather than failing the call: a non-elevated run
// cannot read other users' image paths, and the panel must still list the names.
func List() ([]Process, error) {
	out, err := list()
	if err != nil {
		return nil, err
	}
	// Our own process is never a hijack candidate, and offering it in the picker
	// invites a rule that can only ever be ignored.
	self := uint32(os.Getpid())
	kept := out[:0]
	for _, p := range out {
		if p.PID != self {
			kept = append(kept, p)
		}
	}
	out = kept
	sort.SliceStable(out, func(i, j int) bool {
		if !strings.EqualFold(out[i].Name, out[j].Name) {
			return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
		}
		return out[i].PID < out[j].PID
	})
	return out, nil
}

// Find returns the first process whose name matches (case-insensitively) and
// whether it was found.
func Find(procs []Process, name string) (Process, bool) {
	for _, p := range procs {
		if strings.EqualFold(p.Name, name) {
			return p, true
		}
	}
	return Process{}, false
}

// maxAncestorDepth bounds the walk. A parent chain is a handful of entries in
// practice; the bound exists so a corrupt snapshot cannot make this loop forever.
const maxAncestorDepth = 64

// Ancestors returns self and every parent up to the root of the process tree,
// nearest first.
//
// This is what makes "a process-name rule cannot take down the session running the
// program" true rather than aspirational. Matching by name cannot distinguish
// identity: the agent's host process is frequently node.exe or python.exe, exactly
// the names an operator adds when testing. A rule that redirects the host's traffic
// is a rule that makes the program's own output unreachable, and with an empty pool
// those connections are simply dropped.
//
// The protection is by PID, deliberately: a PID rule cannot be written by accident
// (the panel refuses to persist one), it covers the exe name, and it disappears when
// the process does.
//
// Returns nil when the snapshot cannot be taken. Callers must treat that as "no
// protection available" and still start, because failing to derive an exclusion list
// is not a reason to refuse to run a proxy.
func Ancestors(pid uint32) []Process {
	if pid == 0 {
		return nil
	}
	procs, err := list()
	if err != nil {
		return nil
	}
	byPID := make(map[uint32]Process, len(procs))
	for _, p := range procs {
		byPID[p.PID] = p
	}
	out := make([]Process, 0, 4)
	cur := pid
	seen := make(map[uint32]struct{}, maxAncestorDepth)
	for i := 0; i < maxAncestorDepth && cur != 0; i++ {
		if _, loop := seen[cur]; loop {
			break
		}
		seen[cur] = struct{}{}
		p, ok := byPID[cur]
		if !ok {
			break
		}
		out = append(out, p)
		cur = p.ParentPID
	}
	return out
}
