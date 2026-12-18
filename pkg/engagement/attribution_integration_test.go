package engagement

import (
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"internal/sync-mesh/pkg/audit"
	"internal/sync-mesh/pkg/ipc"
)

// TestOperatorAttributionIntegration exercises the full attribution seam end to
// end, in-process, without building the rascal/controller binaries:
//
//	daemon (IPC handler, mirrors rascal's `op-name` case)
//	  → real unix-socket IPC roundtrip
//	    → controller (fetch handle once, set audit.Operator)
//	      → audit log (Actor auto-stamped) + engagement notes (Operator stamped)
//	        → report (handle surfaces in timeline + notes)
//
// Only the two controller glue lines (Send("op-name"); audit.Operator = handle)
// are inlined here — they live in controller/main.go's package main and cannot be
// imported. Everything else is the production code path of each package.
//
// This is the practical ceiling for an in-process integration test: a truly
// end-to-end run (real handleCommand switch + a live libp2p node behind opchat)
// would require spawning the built binaries and a mesh, which is a heavier
// black-box test left as a follow-up. The seam that matters — IPC transport +
// attribution wiring — is covered here.
func TestOperatorAttributionIntegration(t *testing.T) {
	withHermeticRoot(t)

	// A private, per-test control socket so this never collides with a real daemon
	// or a parallel test.
	prevSock := ipc.SocketPath
	ipc.SetSocketPath(fmt.Sprintf("/tmp/.raccoons-attr-%d.sock", os.Getpid()))
	t.Cleanup(func() { ipc.SetSocketPath(prevSock) })

	// Daemon side: a rascal IPC server whose `op-name` reply mirrors the real
	// handler (return opChat.Name()). "carol" stands in for --op-name carol.
	srv, err := ipc.NewRascalServer(func(cmd string, args []string) string {
		if cmd == "op-name" {
			return "carol"
		}
		return ""
	})
	if err != nil {
		t.Fatalf("start IPC server: %v", err)
	}
	defer srv.Stop()
	time.Sleep(100 * time.Millisecond) // let the accept loop come up

	// Controller side: connect and learn the handle once (as controller/main.go
	// does at startup), then wire it into the audit package.
	client, err := ipc.NewControllerClient()
	if err != nil {
		t.Fatalf("connect controller client: %v", err)
	}
	defer client.Close()

	handle, err := client.Send("op-name")
	if err != nil {
		t.Fatalf("op-name IPC: %v", err)
	}
	if handle != "carol" {
		t.Fatalf("op-name = %q, want carol", handle)
	}
	prevOp := audit.Operator
	t.Cleanup(func() { audit.Operator = prevOp })
	audit.Operator = handle

	// Now do real work under that identity.
	if _, err := New("engage", []string{"10.0.0.0/24"}); err != nil {
		t.Fatal(err)
	}
	apath, _ := AuditPath("engage")
	log, err := audit.New(apath)
	if err != nil {
		t.Fatal(err)
	}
	log.Log(audit.EventCommandSent, "12D3KooWImplant", "whoami", "")
	log.Close()

	// The durable audit entry is attributed without any per-call-site change.
	got := log.Recent(0)
	if len(got) == 0 || got[0].Actor != "carol" {
		t.Fatalf("audit entry not attributed to carol: %+v", got)
	}

	if _, err := AddNote("engage", Note{Text: "carol pivoted to the DC", Operator: handle}); err != nil {
		t.Fatal(err)
	}

	// The exported report carries the handle in both the timeline and the notes.
	md, err := Generate("engage", "markdown")
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	if !strings.Contains(md, "@carol") {
		t.Errorf("report did not attribute activity to carol:\n%s", md)
	}
	if strings.Count(md, "carol") < 2 {
		t.Errorf("expected carol in both timeline and notes, report:\n%s", md)
	}
}
