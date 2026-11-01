package winproc

import (
	"os"
	"runtime"
	"strings"
	"testing"
)

// TestListExcludesSelfAndIsNotEmpty pins two properties at once.
//
// Not empty: an empty snapshot is what a mis-sized PROCESSENTRY32 looks like --
// the kernel writes past a short buffer and every name comes back blank, which the
// panel would render as "nothing is running" rather than as a bug. Roughly 200
// processes is normal on Windows.
//
// Self excluded: the program's own PID can never be a hijack candidate, and
// offering it in the picker invites a rule that will only ever be ignored.
func TestListExcludesSelfAndIsNotEmpty(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("process snapshot is Windows-only")
	}
	procs, err := List()
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(procs) < 2 {
		t.Fatalf("snapshot returned %d processes; a working snapshot lists the whole machine", len(procs))
	}
	self := os.Getpid()
	for _, p := range procs {
		if int(p.PID) == self {
			t.Errorf("the snapshot includes our own PID %d (%q)", self, p.Name)
		}
		if p.PID == 0 {
			t.Errorf("entry with PID 0: %+v", p)
		}
	}
}

// TestListIsSortedAndNamed: the panel renders this directly, so a stable order and
// non-empty names are part of the contract.
func TestListIsSortedAndNamed(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("process snapshot is Windows-only")
	}
	procs, err := List()
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	for i := 1; i < len(procs); i++ {
		a := strings.ToLower(procs[i-1].Name)
		b := strings.ToLower(procs[i].Name)
		if a > b {
			t.Fatalf("not sorted by name at %d: %q then %q", i, procs[i-1].Name, procs[i].Name)
		}
	}
	for _, p := range procs {
		if p.Name == "" {
			t.Fatalf("entry %d has an empty name; the buffer layout is probably wrong", p.PID)
		}
	}
}

// TestFind is case-insensitive, matching how the driver matches rule names.
func TestFind(t *testing.T) {
	procs := []Process{{PID: 1, Name: "Curl.EXE"}, {PID: 2, Name: "node.exe"}}
	if p, ok := Find(procs, "curl.exe"); !ok || p.PID != 1 {
		t.Errorf("Find(curl.exe) = %+v, %v", p, ok)
	}
	if _, ok := Find(procs, "missing.exe"); ok {
		t.Error("Find reported a match for an absent process")
	}
}

// TestBaseName covers the fallback path used when a rule is compared against a full
// image path.
func TestBaseName(t *testing.T) {
	cases := map[string]string{
		`C:\Program Files\x\chrome.exe`: "chrome.exe",
		`/usr/bin/node`:                 "node",
		"":                              "",
		"just.exe":                      "just.exe",
	}
	for in, want := range cases {
		if got := BaseName(in); got != want {
			t.Errorf("BaseName(%q) = %q, want %q", in, got, want)
		}
	}
}
