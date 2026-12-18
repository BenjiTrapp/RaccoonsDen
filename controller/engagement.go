package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"internal/sync-mesh/pkg/audit"
	"internal/sync-mesh/pkg/engagement"
	"internal/sync-mesh/pkg/engsync"
	"internal/sync-mesh/pkg/tui"
)

// Runtime engagement switching + per-engagement state persistence.
//
// The controller can be launched with -engagement <name> (audit routes into that
// engagement at boot) OR switched between engagements live from the Settings UI.
// A multi-week engagement must survive controller restarts, so besides the audit
// log (loaded by pkg/audit on open) we persist the operator's peer-notes, the
// command queue, and the BlueCheck config+verdicts into the engagement tree:
//
//	<engagement>/notes/peer-notes.json   operator per-peer annotations
//	<engagement>/queue.json              recent command queue (redacted)
//	<engagement>/bluecheck.json          BlueCheck config + burn verdicts
//
// The audit log's own file swap is atomic under its mutex (audit.Logger.Reopen);
// everything else here is best-effort and never blocks a switch.

// getActiveEngagement returns the active engagement name ("" = ad-hoc audit).
func getActiveEngagement() string {
	mu.RLock()
	defer mu.RUnlock()
	return activeEngagement
}

// setActiveEngagement records the active engagement name under the lock.
func setActiveEngagement(name string) {
	mu.Lock()
	activeEngagement = name
	mu.Unlock()
}

// ---- peer-notes persistence ------------------------------------------------

func peerNotesPath(name string) (string, error) {
	return engagement.Path(name, filepath.Join("notes", "peer-notes.json"))
}

// writePeerNotes persists snap into engagement `name`'s notes dir. It touches no
// globals so the caller may hold (or not hold) mu freely.
func writePeerNotes(name string, snap map[string]string) error {
	if name == "" {
		return nil
	}
	p, err := peerNotesPath(name)
	if err != nil {
		return err
	}
	b, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	return os.WriteFile(p, append(b, '\n'), 0o600)
}

// savePeerNotes snapshots the current in-memory peerNotes and writes them into
// engagement `name`.
func savePeerNotes(name string) error {
	if name == "" {
		return nil
	}
	mu.RLock()
	snap := make(map[string]string, len(peerNotes))
	for k, v := range peerNotes {
		snap[k] = v
	}
	mu.RUnlock()
	return writePeerNotes(name, snap)
}

// loadPeerNotes replaces the in-memory peerNotes with engagement `name`'s
// persisted notes (empty map if none / ad-hoc).
func loadPeerNotes(name string) error {
	next := map[string]string{}
	if name != "" {
		p, err := peerNotesPath(name)
		if err != nil {
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil {
			if !os.IsNotExist(err) {
				return err
			}
		} else {
			var m map[string]string
			if json.Unmarshal(b, &m) == nil && m != nil {
				next = m
			}
		}
	}
	mu.Lock()
	peerNotes = next
	mu.Unlock()
	return nil
}

// ---- command-queue persistence ---------------------------------------------

func queuePath(name string) (string, error) {
	return engagement.Path(name, "queue.json")
}

// saveQueue persists the current command queue (redacted, with output bodies)
// into engagement `name`.
func saveQueue(name string) error {
	if name == "" {
		return nil
	}
	p, err := queuePath(name)
	if err != nil {
		return err
	}
	b, err := json.MarshalIndent(commandQueue.export(), "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	return os.WriteFile(p, append(b, '\n'), 0o600)
}

// loadQueue replaces the in-memory command queue with engagement `name`'s
// persisted queue (empties it for ad-hoc / no file).
func loadQueue(name string) error {
	if name == "" {
		commandQueue.replace(nil)
		return nil
	}
	p, err := queuePath(name)
	if err != nil {
		return err
	}
	b, err := os.ReadFile(p)
	if err != nil {
		if os.IsNotExist(err) {
			commandQueue.replace(nil)
			return nil
		}
		return err
	}
	var items []queuedCmd
	if json.Unmarshal(b, &items) != nil {
		return nil // tolerate a corrupt queue file rather than fail the switch
	}
	commandQueue.replace(items)
	return nil
}

// ---- engagement-head sync (pkg/engsync via daemon IPC) ---------------------

// pushEngagementHead hands the active engagement's identity to the daemon's
// engagement-sync plane so it stays in step with the other operator's
// controller. Only Name/Status/Operator/Scope travel — never the `keys/` dir or
// any secret (OpSec leitplanke #4). Best-effort: a daemon without engsync wired
// returns an error string we ignore. An empty name clears the remote head.
func pushEngagementHead(name string) {
	if client == nil {
		return
	}
	head := struct {
		Name     string   `json:"name"`
		Status   string   `json:"status"`
		Operator string   `json:"operator"`
		Scope    []string `json:"scope"`
	}{Name: name}
	if name != "" {
		if cfg, err := engagement.Open(name); err == nil {
			head.Status = string(cfg.Status)
			head.Operator = cfg.Operator
			head.Scope = cfg.Scope
		}
	}
	b, err := json.Marshal(head)
	if err != nil {
		return
	}
	_, _ = client.Send("eng-set-head", string(b))
}

// printEngSyncStatus renders the daemon's engagement-sync view: the local head
// plus each peer operator's engagement and how it compares (in-sync / different
// engagement / owner conflict). Read-only.
func printEngSyncStatus() {
	if client == nil {
		fmt.Println(tui.Err("not connected to a daemon"))
		return
	}
	raw, err := client.Send("eng-sync-status")
	if err != nil {
		fmt.Println(tui.Err("eng-sync: " + err.Error()))
		return
	}
	var st engsync.Status
	if err := json.Unmarshal([]byte(raw), &st); err != nil {
		fmt.Println(tui.Err("eng-sync: bad response: " + err.Error()))
		return
	}

	fmt.Println(tui.Header("Engagement sync"))
	if !st.SignedIn {
		fmt.Println("  " + tui.Warn("not signed in — heads are not exchanged until you `sign`"))
	}
	if st.HasLocal {
		fmt.Printf("  local: %s  owner %s  v%d  %s\n",
			st.Local.Name, shortKID(st.Local.OwnerKID), st.Local.Version, st.Local.Status)
		if len(st.Local.Scope) > 0 {
			fmt.Printf("  scope: %v\n", st.Local.Scope)
		}
	} else {
		fmt.Println("  local: " + tui.Info("(no active engagement)"))
	}

	if len(st.Peers) == 0 {
		fmt.Println("  peers: none seen yet")
		return
	}
	for _, p := range st.Peers {
		who := p.SenderName
		if who == "" {
			who = shortKID(p.SenderKID)
		}
		line := fmt.Sprintf("  %s: %s  owner %s  v%d  [%s]",
			who, p.Engagement, shortKID(p.OwnerKID), p.Version, p.Class)
		switch p.Class {
		case engsync.ClassInSync:
			fmt.Println(tui.Info(line))
		case engsync.ClassOwnerConflict, engsync.ClassDifferentEng:
			fmt.Println(tui.Warn(line))
		default:
			fmt.Println(line)
		}
	}
	if st.Mismatch {
		fmt.Println("  " + tui.Warn("⚠ engagement mismatch — operators are not on the same fixed state"))
	} else if st.InSync > 0 {
		fmt.Printf("  %s\n", tui.Info(fmt.Sprintf("✓ %d operator(s) in sync", st.InSync)))
	}
}

// adoptEngagement joins the engagement a peer operator owns: it tells the daemon
// to adopt that peer's head (inheriting the owner — reaching the shared fixed
// state), then materialises the engagement locally (creating the on-disk tree
// with the adopted scope if absent) and activates it. switchEngagement's re-push
// preserves the adopted OwnerKID (SetLocal keeps it on a same-name update).
//
// It returns the adopted head; callers (REPL / web UI) render the outcome. Any
// failure is returned as an error rather than printed so the HTTP handler can
// surface it as JSON.
func adoptEngagement(name string) (engsync.Head, error) {
	if client == nil {
		return engsync.Head{}, fmt.Errorf("not connected to a daemon")
	}
	if name == "" {
		return engsync.Head{}, fmt.Errorf("usage: eng-adopt <engagement-name>")
	}
	raw, err := client.Send("eng-adopt", name)
	if err != nil {
		return engsync.Head{}, err
	}
	if strings.HasPrefix(raw, "error:") || strings.HasPrefix(raw, "usage:") {
		return engsync.Head{}, fmt.Errorf("%s", strings.TrimSpace(raw))
	}
	var head engsync.Head
	if err := json.Unmarshal([]byte(raw), &head); err != nil {
		return engsync.Head{}, fmt.Errorf("bad response: %w", err)
	}
	// Materialise locally so this operator's on-disk session joins it.
	if _, oerr := engagement.Open(name); oerr != nil {
		if _, nerr := engagement.New(name, head.Scope); nerr != nil {
			return engsync.Head{}, fmt.Errorf("create local engagement: %w", nerr)
		}
	}
	if err := switchEngagement(name); err != nil {
		return engsync.Head{}, fmt.Errorf("activate: %w", err)
	}
	return head, nil
}

// shortKID trims a 16-hex-char operator KID for display.
func shortKID(kid string) string {
	if len(kid) > 8 {
		return kid[:8]
	}
	if kid == "" {
		return "?"
	}
	return kid
}

// ---- boot + runtime switch -------------------------------------------------

// initEngagementState wires the per-engagement side state (BlueCheck dir, peer
// notes, queue) for the engagement selected at boot via -engagement. The audit
// log is already routed to the engagement's audit file by main(), so it is not
// re-pointed here. No-op for an ad-hoc session.
func initEngagementState() {
	name := getActiveEngagement()
	if name == "" {
		return
	}
	if dir, err := engagement.Dir(name); err == nil && blueCheck != nil {
		_ = blueCheck.Relocate(dir)
	}
	_ = loadPeerNotes(name)
	_ = loadQueue(name)
	openEngagementStore(name) // open the boot engagement's encrypted store
	pushEngagementHead(name)  // seed the sync plane with the boot engagement
}

// switchEngagement makes `name` the active engagement at runtime: it flushes the
// outgoing engagement's peer-notes + queue, re-points the audit log at the new
// engagement's file (the pivot — aborts on failure so the audit channel is never
// lost), updates the .active pointer, then relocates BlueCheck and loads the new
// engagement's notes + queue. Everything after the audit reopen is best-effort.
func switchEngagement(name string) error {
	cfg, err := engagement.Open(name)
	if err != nil {
		return err
	}
	if cfg.Status == engagement.StatusClosed {
		return fmt.Errorf("engagement %q is closed; reopen or pick another", name)
	}
	ap, err := engagement.AuditPath(name)
	if err != nil {
		return err
	}
	engDir, err := engagement.Dir(name)
	if err != nil {
		return err
	}

	prev := getActiveEngagement()
	if prev == name {
		return nil // already active — nothing to do
	}

	// Flush the outgoing engagement's live state before we swap anything.
	if prev != "" {
		_ = savePeerNotes(prev)
		_ = saveQueue(prev)
	}
	// Close the outgoing engagement's encrypted store (plain switch → no vacuum).
	closeEngagementStore(false)

	// Pivot: re-point the durable audit channel. On failure keep the old file and
	// abort the whole switch — we never want writes going to two engagements.
	if auditLog != nil {
		if err := auditLog.Reopen(ap); err != nil {
			return fmt.Errorf("switch audit log: %w", err)
		}
	}
	if err := engagement.Use(name); err != nil {
		// Audit is already re-pointed; record the pointer failure but continue so
		// the runtime state stays consistent with where the audit log now writes.
		if auditLog != nil {
			auditLog.Log(audit.EventSessionStart, "", "", "warning: .active pointer not updated: "+err.Error())
		}
	}
	setActiveEngagement(name)

	// Best-effort: relocate BlueCheck and load the incoming engagement's state.
	if blueCheck != nil {
		_ = blueCheck.Relocate(engDir)
	}
	_ = loadPeerNotes(name)
	_ = loadQueue(name)
	openEngagementStore(name) // open the incoming engagement's encrypted store

	if auditLog != nil {
		auditLog.Log(audit.EventSessionStart, "", "", "engagement switched to "+name)
	}
	pushEngagementHead(name) // propagate the new head to the other operator
	return nil
}
