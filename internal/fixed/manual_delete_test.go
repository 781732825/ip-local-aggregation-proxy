package fixed

import (
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestManualDeletionIsPropagated covers the promise the file header makes.
//
//	"删一行   = 彻底删除该代理"
//
// The old mergeExternalEdits only folded additions and updates back in, so a line the
// operator deleted by hand was re-added from memory on the next flush -- the edit
// visibly undid itself within 30 seconds, which reads as "the program keeps restoring
// the entry".
//
// The subtlety is why it was not fixed before: while dirty, a key absent from disk is
// ambiguous. LastWritten resolves it -- a key that was in the body we last wrote and is
// no longer on disk was deleted by a human; a key that was never written is our own
// pending addition.
func TestManualDeletionIsPropagated(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, FileName)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	st, err := NewStore(path, 0, log)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Stop()

	// Two proxies, flushed so lastWritten reflects them.
	st.Add([]Proxy{
		{Scheme: "http", Addr: "1.1.1.1:1111"},
		{Scheme: "http", Addr: "2.2.2.2:2222"},
	})
	if err := st.FlushNow(); err != nil {
		t.Fatal(err)
	}
	if len(st.List()) != 2 {
		t.Fatalf("precondition: %d proxies in memory, want 2", len(st.List()))
	}

	// The operator opens the file and deletes one line.
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var kept []string
	for _, line := range strings.Split(string(body), "\n") {
		if strings.Contains(line, "1.1.1.1:1111") {
			continue
		}
		kept = append(kept, line)
	}
	if err := os.WriteFile(path, []byte(strings.Join(kept, "\n")), 0o644); err != nil {
		t.Fatal(err)
	}

	// Make the store dirty, which is what used to protect the deleted line: a pending
	// write is exactly the state in which the old code refused to look at the file.
	st.Add([]Proxy{{Scheme: "http", Addr: "3.3.3.3:3333"}})

	if err := st.FlushNow(); err != nil {
		t.Fatal(err)
	}

	addrs := map[string]bool{}
	for _, p := range st.List() {
		addrs[p.Addr] = true
	}
	if addrs["1.1.1.1:1111"] {
		t.Error("a proxy deleted by hand is still in memory after a flush: the file " +
			"header promises that deleting a line deletes the proxy, and the old " +
			"merge folded it back in from memory")
	}
	if !addrs["2.2.2.2:2222"] {
		t.Error("the untouched proxy disappeared")
	}
	if !addrs["3.3.3.3:3333"] {
		t.Error("the newly added proxy was lost, so pending additions are being " +
			"mistaken for deletions")
	}

	// And the file on disk must agree with memory, not resurrect the line.
	final, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(final), "1.1.1.1:1111") {
		t.Error("the deleted line was written back to the file")
	}
	if !strings.Contains(string(final), "3.3.3.3:3333") {
		t.Error("the new proxy never reached the file")
	}
}

// TestPendingAdditionIsNotMistakenForDeletion is the opposite side of the same
// distinction. Without it, a fix for the test above could delete every import.
func TestPendingAdditionIsNotMistakenForDeletion(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, FileName)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	st, err := NewStore(path, 0, log)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Stop()

	st.Add([]Proxy{{Scheme: "http", Addr: "1.1.1.1:1111"}})
	if err := st.FlushNow(); err != nil {
		t.Fatal(err)
	}

	// A pure in-memory addition, not yet flushed.
	st.Add([]Proxy{{Scheme: "http", Addr: "9.9.9.9:9999"}})

	// A flush has to read the file first (mergeExternalEdits). The new key is absent
	// from disk *and* absent from lastWritten, so it must survive.
	if err := st.FlushNow(); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, p := range st.List() {
		if p.Addr == "9.9.9.9:9999" {
			found = true
		}
	}
	if !found {
		t.Fatal("an unflushed addition was treated as a hand-deletion and dropped")
	}
	_ = time.Now
}
