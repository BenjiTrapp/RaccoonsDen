package audit

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNewCreatesFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()

	if _, err := os.Stat(path); err != nil {
		t.Fatalf("audit file not created: %v", err)
	}
}

func TestNewFailsOnBadPath(t *testing.T) {
	_, err := New(filepath.Join(t.TempDir(), "no", "such", "dir", "audit.jsonl"))
	if err == nil {
		t.Fatal("expected error for nonexistent directory")
	}
}

func TestLogWritesJSONL(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := New(path)
	if err != nil {
		t.Fatal(err)
	}

	l.Log(EventSessionStart, "", "", "")
	l.Log(EventCommandSent, "12D3KooWTest", "ls /tmp", "")
	l.Log(EventCommandResult, "12D3KooWTest", "ls /tmp", "file1\nfile2")
	l.Log(EventSessionEnd, "", "", "")
	l.Close()

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 4 {
		t.Fatalf("expected 4 lines, got %d", len(lines))
	}

	var entry Entry
	if err := json.Unmarshal([]byte(lines[0]), &entry); err != nil {
		t.Fatalf("line 0 not valid JSON: %v", err)
	}
	if entry.Event != EventSessionStart {
		t.Errorf("expected session_start, got %s", entry.Event)
	}
	if entry.Timestamp == "" {
		t.Error("timestamp should not be empty")
	}

	if err := json.Unmarshal([]byte(lines[1]), &entry); err != nil {
		t.Fatalf("line 1 not valid JSON: %v", err)
	}
	if entry.Event != EventCommandSent {
		t.Errorf("expected cmd_sent, got %s", entry.Event)
	}
	if entry.Peer != "12D3KooWTest" {
		t.Errorf("expected peer 12D3KooWTest, got %s", entry.Peer)
	}
	if entry.Command != "ls /tmp" {
		t.Errorf("expected command 'ls /tmp', got %s", entry.Command)
	}

	if err := json.Unmarshal([]byte(lines[2]), &entry); err != nil {
		t.Fatalf("line 2 not valid JSON: %v", err)
	}
	if entry.Detail != "file1\nfile2" {
		t.Errorf("detail should preserve newlines, got %q", entry.Detail)
	}
}

func TestLogAppendsToExisting(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")

	l1, _ := New(path)
	l1.Log(EventSessionStart, "", "", "")
	l1.Close()

	l2, _ := New(path)
	l2.Log(EventSessionEnd, "", "", "")
	l2.Close()

	data, _ := os.ReadFile(path)
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 lines after reopen, got %d", len(lines))
	}
}

func TestLogFilePermissions(t *testing.T) {
	if os.Getenv("OS") == "Windows_NT" {
		t.Skip("file permission check not meaningful on Windows")
	}
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, _ := New(path)
	l.Close()

	info, _ := os.Stat(path)
	perm := info.Mode().Perm()
	if perm&0077 != 0 {
		t.Errorf("audit file should be 0600, got %o", perm)
	}
}

func TestLogConcurrentSafe(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, _ := New(path)
	defer l.Close()

	done := make(chan struct{})
	for i := 0; i < 10; i++ {
		go func() {
			for j := 0; j < 100; j++ {
				l.Log(EventCommandSent, "peer", "cmd", "detail")
			}
			done <- struct{}{}
		}()
	}
	for i := 0; i < 10; i++ {
		<-done
	}

	data, _ := os.ReadFile(path)
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 1000 {
		t.Fatalf("expected 1000 lines from concurrent writes, got %d", len(lines))
	}

	for i, line := range lines {
		var entry Entry
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			t.Fatalf("line %d not valid JSON: %v", i, err)
		}
	}
}

func TestOmitEmptyFields(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, _ := New(path)
	l.Log(EventSessionStart, "", "", "")
	l.Close()

	data, _ := os.ReadFile(path)
	line := strings.TrimSpace(string(data))

	if strings.Contains(line, `"peer"`) {
		t.Error("empty peer field should be omitted from JSON")
	}
	if strings.Contains(line, `"cmd"`) {
		t.Error("empty cmd field should be omitted from JSON")
	}
	if strings.Contains(line, `"detail"`) {
		t.Error("empty detail field should be omitted from JSON")
	}
}

func TestAllEventTypes(t *testing.T) {
	events := []EventType{
		EventSessionStart, EventSessionEnd, EventSignIn,
		EventCommandSent, EventCommandResult,
		EventPeerConnected, EventPeerDisconnected,
		EventFileUpload, EventFileDownload,
	}

	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, _ := New(path)
	for _, ev := range events {
		l.Log(ev, "peer", "cmd", "detail")
	}
	l.Close()

	data, _ := os.ReadFile(path)
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != len(events) {
		t.Fatalf("expected %d lines, got %d", len(events), len(lines))
	}

	for i, line := range lines {
		var entry Entry
		json.Unmarshal([]byte(line), &entry)
		if entry.Event != events[i] {
			t.Errorf("line %d: expected event %s, got %s", i, events[i], entry.Event)
		}
	}
}

func TestRecentNewestFirstAndBounded(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, _ := New(path)
	defer l.Close()

	// Nothing logged yet.
	if got := l.Recent(10); len(got) != 0 {
		t.Fatalf("expected empty ring, got %d", len(got))
	}

	l.Log(EventSignIn, "op", "", "first")
	l.Log(EventCommandSent, "peerA", "whoami", "")
	l.Log(EventCommandResult, "peerA", "whoami", "system")

	got := l.Recent(0) // 0 → everything retained
	if len(got) != 3 {
		t.Fatalf("expected 3 entries, got %d", len(got))
	}
	// Newest first.
	if got[0].Event != EventCommandResult || got[2].Event != EventSignIn {
		t.Errorf("Recent must be newest-first: %s .. %s", got[0].Event, got[2].Event)
	}
	// limit caps the count, still newest-first.
	if lim := l.Recent(1); len(lim) != 1 || lim[0].Event != EventCommandResult {
		t.Errorf("Recent(1) should return only the newest, got %+v", lim)
	}
}

func TestTechniqueMapperAutoTags(t *testing.T) {
	// Wire a stub mapper; restore afterwards so other tests see the default nil.
	prev := TechniqueMapper
	t.Cleanup(func() { TechniqueMapper = prev })
	TechniqueMapper = func(cmd string) []string {
		if strings.HasPrefix(cmd, "spray") {
			return []string{"T1110.003"}
		}
		return nil
	}

	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, _ := New(path)
	defer l.Close()

	l.Log(EventCommandSent, "peerA", "spray corp users.txt Winter2026", "")
	l.Log(EventCommandSent, "peerA", "peers", "") // no mapping
	l.Log(EventSessionStart, "", "", "")          // empty command: mapper skipped

	got := l.Recent(0) // newest-first: [session_start, peers, spray]
	if len(got) != 3 {
		t.Fatalf("expected 3 entries, got %d", len(got))
	}
	if len(got[0].Techniques) != 0 {
		t.Errorf("empty command should not be tagged, got %v", got[0].Techniques)
	}
	if len(got[1].Techniques) != 0 {
		t.Errorf("unmapped command should not be tagged, got %v", got[1].Techniques)
	}
	if len(got[2].Techniques) != 1 || got[2].Techniques[0] != "T1110.003" {
		t.Errorf("spray should be tagged T1110.003, got %v", got[2].Techniques)
	}

	// The tag is persisted to the durable file under the "ttps" key.
	data, _ := os.ReadFile(path)
	if !strings.Contains(string(data), `"ttps":["T1110.003"]`) {
		t.Errorf("technique tag not persisted to file:\n%s", data)
	}
}

func TestTechniquesOmittedWhenEmpty(t *testing.T) {
	prev := TechniqueMapper
	t.Cleanup(func() { TechniqueMapper = prev })
	TechniqueMapper = nil // default: no mapper wired

	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, _ := New(path)
	l.Log(EventCommandSent, "peer", "whoami", "")
	l.Close()

	data, _ := os.ReadFile(path)
	if strings.Contains(string(data), "ttps") {
		t.Errorf("ttps should be omitted when unmapped, got:\n%s", data)
	}
}

// TestLogTechniquesIgnoresTechniqueMapper is LogTechniques' own contract
// (Task 15, pkg/persist's catalogue-driven tagging): the explicit techniques
// argument is what lands on the entry, and TechniqueMapper is never
// consulted — even when one is wired and would otherwise match the command
// string. A caller that already resolved a technique (e.g. a persist
// install) must not have that overridden, or silently duplicated, by the
// weaker command-string mapper Log() uses.
func TestLogTechniquesIgnoresTechniqueMapper(t *testing.T) {
	prev := TechniqueMapper
	t.Cleanup(func() { TechniqueMapper = prev })
	TechniqueMapper = func(cmd string) []string {
		// If this were consulted, "persist install" would come back tagged
		// with this fixture ID instead of the one passed explicitly below.
		return []string{"T1000.000"}
	}

	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, _ := New(path)
	defer l.Close()

	l.LogTechniques(EventCommandSent, "peerA", "persist install", "systemd-user", []string{"T1543.002"})
	l.LogTechniques(EventCommandSent, "peerA", "persist discover", "", nil)

	got := l.Recent(0) // newest-first: [discover, install]
	if len(got) != 2 {
		t.Fatalf("expected 2 entries, got %d", len(got))
	}
	if len(got[1].Techniques) != 1 || got[1].Techniques[0] != "T1543.002" {
		t.Errorf("explicit techniques not recorded, got %v", got[1].Techniques)
	}
	if len(got[0].Techniques) != 0 {
		t.Errorf("nil techniques should record no tags, got %v (TechniqueMapper must not have been consulted)", got[0].Techniques)
	}

	data, _ := os.ReadFile(path)
	if strings.Contains(string(data), "T1000.000") {
		t.Errorf("TechniqueMapper's fixture tag leaked into the file — it must not be consulted by LogTechniques:\n%s", data)
	}
	if !strings.Contains(string(data), `"ttps":["T1543.002"]`) {
		t.Errorf("explicit technique tag not persisted to file:\n%s", data)
	}
}

func TestActorFromOperatorVar(t *testing.T) {
	// Operator is a package-level var (like TechniqueMapper) stamped onto every
	// entry inside Log — one wiring point attributes all call sites. Restore it so
	// other tests see the default empty value.
	prev := Operator
	t.Cleanup(func() { Operator = prev })
	Operator = "alice"

	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	l.Log(EventCommandSent, "peerA", "whoami", "")
	l.Log(EventSessionStart, "", "", "")
	l.Close()

	got := l.Recent(0) // newest-first
	for _, e := range got {
		if e.Actor != "alice" {
			t.Errorf("entry %s: Actor = %q, want alice", e.Event, e.Actor)
		}
	}
	// Persisted to the durable file under the "actor" key.
	data, _ := os.ReadFile(path)
	if !strings.Contains(string(data), `"actor":"alice"`) {
		t.Errorf("actor not persisted to file:\n%s", data)
	}
}

func TestActorOmittedWhenNoOperator(t *testing.T) {
	prev := Operator
	t.Cleanup(func() { Operator = prev })
	Operator = "" // lone / unnamed operator

	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, _ := New(path)
	l.Log(EventCommandSent, "peer", "whoami", "")
	l.Close()

	data, _ := os.ReadFile(path)
	if strings.Contains(string(data), "actor") {
		t.Errorf("actor should be omitted when no operator handle is set, got:\n%s", data)
	}
}

func TestNewSeedsRingFromExistingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")

	// First session writes some history and closes.
	l1, _ := New(path)
	l1.Log(EventSessionStart, "", "", "")
	l1.Log(EventCommandSent, "peerA", "whoami", "")
	l1.Log(EventCommandResult, "peerA", "whoami", "system")
	l1.Close()

	// A restart mid-engagement must NOT blank the Operator Log: the ring is
	// seeded from the file tail, newest-first, and Total reflects the history.
	l2, _ := New(path)
	defer l2.Close()
	if l2.Total() != 3 {
		t.Fatalf("Total after reload = %d, want 3", l2.Total())
	}
	got := l2.Recent(0)
	if len(got) != 3 {
		t.Fatalf("expected 3 reloaded entries, got %d", len(got))
	}
	if got[0].Event != EventCommandResult || got[2].Event != EventSessionStart {
		t.Errorf("reloaded ring must be newest-first: %s .. %s", got[0].Event, got[2].Event)
	}

	// New writes continue to append and bump Total past the reloaded count.
	l2.Log(EventSessionEnd, "", "", "")
	if l2.Total() != 4 {
		t.Errorf("Total after one new entry = %d, want 4", l2.Total())
	}
}

func TestLoadTailToleratesCorruptLines(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	// Mix valid JSONL with a corrupt line and a blank line.
	content := `{"ts":"2026-01-01T00:00:00Z","event":"session_start"}
this is not json
{"ts":"2026-01-01T00:01:00Z","event":"cmd_sent","peer":"p","cmd":"whoami"}

{"ts":"2026-01-01T00:02:00Z","event":"session_end"}
`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	l, _ := New(path)
	defer l.Close()
	// Three well-formed entries; the corrupt and blank lines are skipped.
	if l.Total() != 3 {
		t.Errorf("Total = %d, want 3 (corrupt/blank skipped)", l.Total())
	}
	if l.Len() != 3 {
		t.Errorf("ring Len = %d, want 3", l.Len())
	}
}

func TestReopenSwapsFileAndReloadsRing(t *testing.T) {
	dir := t.TempDir()
	pathA := filepath.Join(dir, "engA.jsonl")
	pathB := filepath.Join(dir, "engB.jsonl")

	// Engagement B already has prior history on disk.
	seed, _ := New(pathB)
	seed.Log(EventSessionStart, "", "", "")
	seed.Log(EventCommandSent, "peerB", "recon", "")
	seed.Close()

	// Operator boots on engagement A, then switches to B at runtime.
	l, _ := New(pathA)
	defer l.Close()
	l.Log(EventCommandSent, "peerA", "scan 10.0.0.0/24", "")
	if l.Total() != 1 {
		t.Fatalf("engA Total = %d, want 1", l.Total())
	}

	if err := l.Reopen(pathB); err != nil {
		t.Fatalf("Reopen: %v", err)
	}
	// After the swap the ring and Total reflect engagement B's history.
	if l.Total() != 2 {
		t.Errorf("after Reopen Total = %d, want 2 (engB history)", l.Total())
	}
	got := l.Recent(0)
	if len(got) != 2 || got[0].Event != EventCommandSent || got[0].Peer != "peerB" {
		t.Errorf("ring not reloaded from engB: %+v", got)
	}

	// New writes now land in engagement B's file, not A's.
	l.Log(EventSessionEnd, "", "", "")
	dataB, _ := os.ReadFile(pathB)
	if n := strings.Count(strings.TrimSpace(string(dataB)), "\n") + 1; n != 3 {
		t.Errorf("engB file should hold 3 lines, got %d", n)
	}
	dataA, _ := os.ReadFile(pathA)
	if n := len(strings.Split(strings.TrimSpace(string(dataA)), "\n")); n != 1 {
		t.Errorf("engA file must be untouched after switch, got %d lines", n)
	}
}

func TestReopenFailureKeepsOldLogger(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.jsonl")
	l, _ := New(path)
	defer l.Close()
	l.Log(EventCommandSent, "peerA", "whoami", "")

	// Reopen to an impossible path must fail and leave the logger writable.
	if err := l.Reopen(filepath.Join(dir, "no", "such", "dir", "x.jsonl")); err == nil {
		t.Fatal("expected Reopen to fail on nonexistent directory")
	}
	// Still writing to the original file.
	l.Log(EventSessionEnd, "", "", "")
	if l.Total() != 2 {
		t.Errorf("Total after failed Reopen = %d, want 2", l.Total())
	}
	data, _ := os.ReadFile(path)
	if n := len(strings.Split(strings.TrimSpace(string(data)), "\n")); n != 2 {
		t.Errorf("original file should have 2 lines, got %d", n)
	}
}

func TestRingEviction(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, _ := New(path)
	defer l.Close()
	l.ringMax = 5 // shrink for the test

	for i := 0; i < 20; i++ {
		l.Log(EventCommandSent, "peer", "cmd", "")
	}
	if l.Len() != 5 {
		t.Fatalf("ring should be capped at 5, got %d", l.Len())
	}
	if got := l.Recent(0); len(got) != 5 {
		t.Fatalf("Recent should honor the cap, got %d", len(got))
	}
	// File still holds all 20 (durable record unaffected by the ring cap).
	data, _ := os.ReadFile(path)
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 20 {
		t.Fatalf("file should hold all 20 entries, got %d", len(lines))
	}
}
