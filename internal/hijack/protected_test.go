package hijack

import (
	"os"
	"testing"

	"ipproxy/internal/config"
)

// TestProtectedBeatsIncludeByName is the regression test for the failure mode the
// Protected set exists to prevent.
//
// A name rule cannot distinguish identity. The process hosting this program is
// frequently node.exe or python.exe -- exactly the names an operator adds while
// testing -- and an include for that name also matches the host. Once hijacked, the
// host's upstream connections go through a pool that may be empty, so they are
// dropped, and the session that would report the problem has no network left.
//
// The precedence has to be: protected beats everything, including an explicit PID
// include. "More specific wins" is the right rule for include-vs-exclude; it is the
// wrong rule here, because an include cannot say "a different process with this
// name", so honouring it would silently disable the protection.
func TestProtectedBeatsIncludeByName(t *testing.T) {
	cfg := config.Default()
	cfg.Transparent.IncludeNames = []string{"node.exe"}
	cfg.Normalize()

	const hostPID = uint32(4242)
	opts := OptionsFromConfigMode(cfg, Rules{IncludePIDs: []uint32{hostPID}}, 1, false)
	opts.Protected = []ProtectedProcess{{PID: hostPID, Name: "node.exe", Reason: "test"}}

	f := NewFilter(opts)
	if f.Allows(hostPID, "node.exe", "93.184.216.34", 443) {
		t.Fatal("a protected process was hijacked: the name include matched the " +
			"program's own host, so its connections would be redirected into the pool " +
			"and dropped when the pool is empty -- taking away the log that explains it")
	}
	// And a *different* process with the same name must still be hijackable: the
	// protection is by PID, not by name, or the feature would be unusable.
	if !f.Allows(9999, "node.exe", "93.184.216.34", 443) {
		t.Error("the protection leaked onto an unrelated process with the same name; " +
			"it must be keyed by PID, otherwise including a name for testing stops " +
			"working entirely")
	}
}

// TestProtectedBeatsPIDInclude pins the same guarantee against the strongest rule a
// client can express.
func TestProtectedBeatsPIDInclude(t *testing.T) {
	cfg := config.Default()
	cfg.Normalize()
	const pid = uint32(777)
	opts := OptionsFromConfigMode(cfg, Rules{IncludePIDs: []uint32{pid}}, 1, false)
	opts.Protected = []ProtectedProcess{{PID: pid, Name: "python.exe"}}
	if NewFilter(opts).Allows(pid, "python.exe", "1.1.1.1", 443) {
		t.Error("an explicit transient PID include overrode the protected set")
	}
}

// TestResolveProtectedIncludesSelfAndAncestors checks the set is actually derived
// from this process rather than being empty.
//
// The interesting assertion is not "len > 0" but "our own PID is in it": the driver
// closes the self-loop through SelfPID as well, and a ResolveProtected that forgot
// the starting PID would leave a hole that only shows up when the parent chain is
// what matched.
func TestResolveProtectedIncludesSelfAndAncestors(t *testing.T) {
	self := uint32(os.Getpid())
	list := ResolveProtected(self)
	if len(list) == 0 {
		t.Fatal("ResolveProtected returned nothing, so no process is protected at all")
	}
	found := false
	for _, p := range list {
		if p.PID == self {
			found = true
			if p.Reason == "" {
				t.Error("the self entry has no reason; the panel shows this list, and " +
					"an unexplained row is what makes an operator distrust the whole page")
			}
		}
	}
	if !found {
		t.Errorf("our own PID %d is not in the protected set: %v", self, list)
	}
	if got := ProtectedPIDs(list); len(got) != len(list) {
		t.Errorf("ProtectedPIDs returned %d of %d entries", len(got), len(list))
	}
}
