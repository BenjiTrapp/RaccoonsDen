package audit

// AN AUDIT LOG THAT CAN GO SILENT IS WORSE THAN NONE, because decisions get
// made on it.
//
// json.Encoder.Encode returns an error and this package used to discard it. A
// full disk, a read-only mount or a closed descriptor would stop the durable
// file while the in-memory ring kept filling — so the console went on showing
// entries, Total() went on counting them as durable, and the Loot card went on
// telling the operator "this reveal is in the audit log" on the strength of
// nothing.
//
// These tests force a real write failure rather than describing one.

import (
	"os"
	"path/filepath"
	"testing"
)

// forceWriteFailure closes the logger's file underneath it, which is the
// cheapest way to make a real write fail: every subsequent Encode hits a closed
// descriptor and returns an error.
func forceWriteFailure(t *testing.T, l *Logger) {
	t.Helper()
	l.mu.Lock()
	f := l.file
	l.mu.Unlock()
	if f == nil {
		t.Fatal("the logger has no file, so this test cannot fail a write")
	}
	if err := f.Close(); err != nil {
		t.Fatalf("closing the log file: %v", err)
	}
}

func TestAWriteFailureIsRecordedAndNotDiscarded(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := New(path)
	if err != nil {
		t.Fatal(err)
	}

	l.Log(EventSessionStart, "", "", "")
	if e, lost := l.WriteFailure(); e != nil || lost != 0 {
		t.Fatalf("a healthy log reports a failure: %v, %d", e, lost)
	}
	healthyTotal := l.Total()
	if healthyTotal != 1 {
		t.Fatalf("Total()=%d after one entry", healthyTotal)
	}

	forceWriteFailure(t, l)
	l.Log(EventCommandSent, "peer", "loot reveal: password for tywin", "loot")

	e, lost := l.WriteFailure()
	if e == nil {
		t.Fatal("a write to a closed file was reported as success; the durable log " +
			"can now go silent while the console keeps promising entries are in it")
	}
	if lost != 1 {
		t.Errorf("lost=%d, want 1 — an entry that never reached the file has to be "+
			"counted, or the gap has no size", lost)
	}

	// TOTAL MUST NOT COUNT IT. Total() is documented as the count in the
	// durable file, and it is the one number an operator could check against
	// the file itself.
	if l.Total() != healthyTotal {
		t.Errorf("Total()=%d after a FAILED write, was %d — the count claims an entry "+
			"the file does not have, which makes it uncheckable",
			l.Total(), healthyTotal)
	}

	// The entry is still in the ring, because showing it is better than
	// pretending the command never ran — the ring just must not be mistaken
	// for the durable record, which is what WriteFailure is for.
	if l.Len() < 2 {
		t.Errorf("the failed entry vanished from the ring too (Len=%d); the operator "+
			"then has no idea the command happened at all", l.Len())
	}

	// And the file really does lack it, so this test is about a real gap.
	b, rerr := os.ReadFile(path)
	if rerr != nil {
		t.Fatal(rerr)
	}
	if n := countLines(b); n != 1 {
		t.Errorf("the file has %d entries; the failed write must not be in it", n)
	}
}

// REOPENING CLEARS THE FAILURE. A new file is a new attempt, and carrying the
// old error forward would report a healthy log as broken for the rest of the
// process — which would push an operator to distrust a log that is fine.
func TestReopeningAfterAFailureClearsIt(t *testing.T) {
	dir := t.TempDir()
	l, err := New(filepath.Join(dir, "a.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	forceWriteFailure(t, l)
	l.Log(EventCommandSent, "", "x", "")
	if e, _ := l.WriteFailure(); e == nil {
		t.Fatal("the forced failure did not register, so this test proves nothing")
	}

	newPath := filepath.Join(dir, "engagement", "audit.jsonl")
	if err := os.MkdirAll(filepath.Dir(newPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := l.Reopen(newPath); err != nil {
		t.Fatalf("Reopen: %v", err)
	}
	if e, lost := l.WriteFailure(); e != nil || lost != 0 {
		t.Errorf("a freshly reopened log still reports the old failure: %v, %d", e, lost)
	}
	l.Log(EventCommandSent, "", "after reopen", "")
	if e, _ := l.WriteFailure(); e != nil {
		t.Errorf("writing to the reopened log failed: %v", e)
	}
	b, _ := os.ReadFile(newPath)
	if countLines(b) == 0 {
		t.Error("the reopened log wrote nothing")
	}
}

func countLines(b []byte) int {
	n := 0
	for _, c := range b {
		if c == '\n' {
			n++
		}
	}
	return n
}
