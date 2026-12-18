package main

// THE REVEAL'S AUDIT CLAIM MUST BE A FACT, NOT A HABIT.
//
// The Loot card tells the operator "this reveal is in the audit log", and that
// sentence used to be unconditional: it was printed whatever the log was doing,
// including when the controller ran without --audit at all, and including when
// writes to the file had started failing. A promise about a record is worth
// exactly as much as the record.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"internal/sync-mesh/pkg/audit"
)

// WITH NO AUDIT LOG, THE CLAIM IS WITHDRAWN. This is the common case in a quick
// local run — the controller is started without --audit — and it is the case in
// which the old sentence was simply false.
func TestWithNoAuditLogTheRevealSaysSoInsteadOfPromising(t *testing.T) {
	saved := auditLog
	auditLog = nil
	defer func() { auditLog = saved }()

	claim := revealAuditClaim()
	if strings.Contains(claim, "is in the audit log, with the item") {
		t.Errorf("with no audit log at all the reveal still promises a record: %q", claim)
	}
	if !strings.Contains(claim, "NOT IN ANY AUDIT LOG") {
		t.Errorf("the withdrawal is not stated plainly: %q", claim)
	}
	// It says WHY, so the operator can fix it rather than wonder.
	if !strings.Contains(claim, "--audit") {
		t.Errorf("the claim does not name the missing flag: %q", claim)
	}
}

// WITH A BROKEN LOG, THE CLAIM IS WITHDRAWN AND SIZED. "Writing failed" without
// a count leaves the operator unable to tell one lost entry from a thousand.
func TestWithABrokenAuditLogTheRevealWithdrawsTheClaim(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := audit.New(path)
	if err != nil {
		t.Fatal(err)
	}
	saved := auditLog
	auditLog = l
	defer func() { auditLog = saved }()

	// Healthy first, so the test proves a change rather than a constant.
	if c := revealAuditClaim(); !strings.Contains(c, "is in the audit log") {
		t.Fatalf("a healthy log does not produce the plain claim: %q", c)
	}

	l.Close() // the file descriptor is now closed; every write fails
	l.Log(audit.EventCommandSent, "p", "loot reveal: password for tywin", "loot")
	if e, _ := l.WriteFailure(); e == nil {
		t.Fatal("closing the log did not make writes fail, so this test proves nothing")
	}

	claim := revealAuditClaim()
	if strings.Contains(claim, "This reveal is in the audit log, with the item") {
		t.Errorf("a broken log still produces the unconditional promise: %q", claim)
	}
	if !strings.Contains(claim, "NOT IN THE DURABLE AUDIT LOG") {
		t.Errorf("the withdrawal is not stated: %q", claim)
	}
	// Sized, and it says where what the operator can still see comes from.
	if !strings.Contains(claim, "lost") {
		t.Errorf("the claim does not say how many entries were lost: %q", claim)
	}
	if !strings.Contains(claim, "memory") {
		t.Errorf("the claim does not say the audit view is now memory-only: %q", claim)
	}
}

// THE LIST'S HONESTY USES THE SAME CHECKED CLAIM.
//
// The list's first line told the operator "every reveal is written to the audit
// log with the operator who asked" — an unconditional promise, printed even with
// no audit log at all. Two places making the same promise is two places to get
// it wrong, so both go through revealAuditClaim().
func TestTheListHonestyDoesNotPromiseAnAuditLogItHasNotChecked(t *testing.T) {
	b, err := os.ReadFile("lootapi.go")
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	if strings.Contains(src, "every reveal is written to the ") {
		t.Error("the list still carries the unconditional promise; with no --audit it " +
			"is simply false, and a credential list that lies about its own audit " +
			"trail is worse than one that says nothing")
	}
	i := strings.Index(src, "THE LIST NEVER CARRIES A SECRET")
	if i < 0 {
		t.Fatal("the list honesty is gone")
	}
	if !strings.Contains(src[i:i+420], "revealAuditClaim()") {
		t.Error("the list honesty does not use the checked claim, so the two places " +
			"that make this promise can drift apart")
	}
}

// THE AUDIT VIEW ITSELF REPORTS THE FAILURE, because the ring fills from memory
// and a broken file looks identical to a working one in that response.
func TestTheAuditStatusReportsAWriteFailure(t *testing.T) {
	saved := auditLog
	defer func() { auditLog = saved }()

	auditLog = nil
	if auditWriteStatus() != nil {
		t.Error("with no logger a failure is reported")
	}

	l, err := audit.New(filepath.Join(t.TempDir(), "a.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	auditLog = l
	// NIL WHEN HEALTHY, not false: a client cannot then mistake "no failure"
	// for "no information".
	if st := auditWriteStatus(); st != nil {
		t.Errorf("a healthy log reports %+v", st)
	}

	l.Close()
	l.Log(audit.EventCommandSent, "", "x", "")
	st := auditWriteStatus()
	if st == nil {
		t.Fatal("a broken durable log is not reported in the audit view, so the list " +
			"from memory looks exactly like a durable record")
	}
	if _, ok := st["error"]; !ok {
		t.Error("the status carries no error")
	}
	if n, _ := st["lost"].(int); n < 1 {
		t.Errorf("lost=%v, so the gap has no size", st["lost"])
	}
	meaning, _ := st["meaning"].(string)
	if !strings.Contains(meaning, "not") {
		t.Errorf("the status does not say what stops being true: %q", meaning)
	}
}
