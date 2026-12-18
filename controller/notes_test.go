package main

import (
	"net"
	"strings"
	"testing"
)

// resetMState clears the controller-side session globals the Module M helpers
// read, so each test starts from a known posture.
func resetMState(t *testing.T) {
	t.Helper()
	mu.Lock()
	peerNotes = map[string]string{}
	loudOps = nil
	graphServer = nil
	auditLog = nil
	peerCount = 0
	mu.Unlock()
	t.Setenv("MESH_PSK", "")
}

func TestPeerNotes_SetShowClear(t *testing.T) {
	resetMState(t)
	const p = "12D3KooWPeerA"

	if got := notesReport(p); !strings.Contains(got, "No note") {
		t.Errorf("empty note report = %q, want 'No note'", got)
	}
	setPeerNote(p, "jump box, prod DMZ")
	if got := notesReport(p); !strings.Contains(got, "jump box, prod DMZ") {
		t.Errorf("note report = %q, want the saved text", got)
	}
	// Global listing (no peer selected) includes the annotated peer.
	if got := notesReport(""); !strings.Contains(got, p) || !strings.Contains(got, "jump box") {
		t.Errorf("global listing = %q, want peer + note", got)
	}
	setPeerNote(p, "")
	if got := notesReport(p); !strings.Contains(got, "No note") {
		t.Errorf("after clear = %q, want 'No note'", got)
	}
}

func TestPeerNotes_GlobalEmpty(t *testing.T) {
	resetMState(t)
	if got := notesReport(""); !strings.Contains(got, "No peer notes yet") {
		t.Errorf("empty global listing = %q", got)
	}
}

func TestStealthStatus_CleanPosture(t *testing.T) {
	resetMState(t)
	report, score := stealthStatusReport()
	if score != 100 {
		t.Errorf("clean score = %d, want 100", score)
	}
	if !strings.Contains(report, "GOOD") {
		t.Errorf("clean report rating = %q, want GOOD", report)
	}
	for _, want := range []string{"Graph UI: not running", "Loud actions this session: none", "operator surface only"} {
		if !strings.Contains(report, want) {
			t.Errorf("report missing %q:\n%s", want, report)
		}
	}
}

func TestStealthStatus_LoudPenaltyCaps(t *testing.T) {
	resetMState(t)
	mu.Lock()
	loudOps = []string{"a", "b", "c", "d", "e"} // 5 * 10 = 50, capped at 40
	mu.Unlock()

	report, score := stealthStatusReport()
	if score != 60 {
		t.Errorf("score with 5 loud ops = %d, want 60 (penalty capped at 40)", score)
	}
	if !strings.Contains(report, "FAIR") {
		t.Errorf("rating = %q, want FAIR", report)
	}
	if !strings.Contains(report, "Loud actions this session: 5") {
		t.Errorf("report missing loud count:\n%s", report)
	}
}

func TestStealthStatus_GraphLoopbackNoPenalty(t *testing.T) {
	resetMState(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	mu.Lock()
	graphServer = ln
	mu.Unlock()

	report, score := stealthStatusReport()
	if score != 100 {
		t.Errorf("loopback graph score = %d, want 100 (loopback is not exposure)", score)
	}
	if !strings.Contains(report, "loopback") {
		t.Errorf("report should note loopback binding:\n%s", report)
	}
}
