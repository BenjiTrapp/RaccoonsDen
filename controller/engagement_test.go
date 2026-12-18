package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"internal/sync-mesh/pkg/audit"
	"internal/sync-mesh/pkg/engagement"
)

// hermeticEngagements points the engagements root at a temp dir and resets the
// controller-side globals the switch logic touches.
func hermeticEngagements(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	t.Setenv(engagement.EnvRoot, root)
	mu.Lock()
	peerNotes = map[string]string{}
	activeEngagement = ""
	auditLog = nil
	blueCheck = nil
	mu.Unlock()
	commandQueue.replace(nil)
	return root
}

func TestSwitchEngagementPersistsAndReloads(t *testing.T) {
	hermeticEngagements(t)

	if _, err := engagement.New("alpha", []string{"10.0.0.0/24"}); err != nil {
		t.Fatal(err)
	}
	if _, err := engagement.New("bravo", nil); err != nil {
		t.Fatal(err)
	}

	// Boot into alpha: wire an audit log at alpha's path (mirrors main()).
	ap, _ := engagement.AuditPath("alpha")
	if err := os.MkdirAll(filepath.Dir(ap), 0o700); err != nil {
		t.Fatal(err)
	}
	l, err := audit.New(ap)
	if err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	auditLog = l
	activeEngagement = "alpha"
	mu.Unlock()

	// Operator activity under alpha: a peer note and a queued command.
	setPeerNote("12D3KooWAlpha", "jump box")
	commandQueue.register("cmd-alpha-1", "scan 10.0.0.0/24", "12D3KooWAlpha", "web")
	auditLog.Log(audit.EventCommandSent, "12D3KooWAlpha", "scan 10.0.0.0/24", "")

	// Switch to bravo.
	if err := switchEngagement("bravo"); err != nil {
		t.Fatalf("switch to bravo: %v", err)
	}
	if getActiveEngagement() != "bravo" {
		t.Fatalf("active = %q, want bravo", getActiveEngagement())
	}
	// Bravo starts clean: alpha's note and queue must not bleed across.
	if got := notesReport("12D3KooWAlpha"); !strings.Contains(got, "No note") {
		t.Errorf("bravo should have no alpha note, got %q", got)
	}
	if len(commandQueue.list()) != 0 {
		t.Errorf("bravo queue should be empty, got %d", len(commandQueue.list()))
	}

	// Alpha's peer-notes.json and queue.json were persisted on switch-out.
	np, _ := peerNotesPath("alpha")
	if _, err := os.Stat(np); err != nil {
		t.Errorf("alpha peer-notes not persisted: %v", err)
	}
	qp, _ := queuePath("alpha")
	if _, err := os.Stat(qp); err != nil {
		t.Errorf("alpha queue not persisted: %v", err)
	}

	// Switch back to alpha: the note and queued command reappear.
	if err := switchEngagement("alpha"); err != nil {
		t.Fatalf("switch back to alpha: %v", err)
	}
	mu.RLock()
	note := peerNotes["12D3KooWAlpha"]
	mu.RUnlock()
	if note != "jump box" {
		t.Errorf("reloaded alpha note = %q, want 'jump box'", note)
	}
	if _, ok := commandQueue.get("cmd-alpha-1"); !ok {
		t.Error("alpha queued command not reloaded")
	}
}

func TestSwitchEngagementRefusesClosed(t *testing.T) {
	hermeticEngagements(t)
	if _, err := engagement.New("shut", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := engagement.Close("shut"); err != nil {
		t.Fatal(err)
	}
	if err := switchEngagement("shut"); err == nil {
		t.Error("switching to a closed engagement must fail")
	}
}

func TestSwitchEngagementUnknownFails(t *testing.T) {
	hermeticEngagements(t)
	if err := switchEngagement("ghost"); err == nil {
		t.Error("switching to a nonexistent engagement must fail")
	}
}
