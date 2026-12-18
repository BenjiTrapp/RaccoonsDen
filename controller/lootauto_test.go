package main

// AUTOMATIC COLLECTION IS THE DANGEROUS HALF.
//
// A credential store that fills itself has three ways to be worse than no
// store at all, and each is pinned below:
//
//  1. FILING INTO A SHUT GATE. pkg/store drops cleartext unless SetPersistFull
//     is on. Automatic collection that ignored that would fill the list with
//     rows that have nothing behind them — the exact failure the manual add
//     path had and reported as success.
//  2. FILING FROM A FAILED COMMAND. An error message is prose, and prose is
//     where a pattern finds things that are not there.
//  3. FILING EVERYTHING A CHATTY TOOL SAYS. The MITM workbench can emit a
//     megabyte of headers a second; a store that takes every Set-Cookie from a
//     live session becomes that session's log.

import (
	"os"
	"strings"
	"testing"
	"time"
)

func lootAutoSource(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("lootauto.go")
	if err != nil {
		t.Fatalf("cannot read lootauto.go: %v", err)
	}
	return string(b)
}

// THE HOOK IS IN THE ONE FUNNEL EVERY RESULT PASSES THROUGH. Hooking each tool
// instead means every tool added later has to remember, and the tool that
// mattered most (harvest) did not.
func TestAutomaticCollectionHooksTheCommandQueueAndNotEachTool(t *testing.T) {
	b, err := os.ReadFile("cmdqueue.go")
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	i := strings.Index(src, "func (q *cmdQueue) complete")
	if i < 0 {
		t.Fatal("cmdQueue.complete is gone")
	}
	body := src[i:]
	if j := strings.Index(body, "\nfunc "); j > 0 {
		body = body[:j]
	}
	if !strings.Contains(body, "autoFileLoot(") {
		t.Error("completed results are not offered to the loot collector, so every tool " +
			"has to remember to file what it found — and pkg/harvest did not")
	}
	// ONLY SUCCESSFUL RESULTS. An error message is prose.
	if !strings.Contains(body, "status == cmdDone") {
		t.Error("the collector runs on failed commands too; an error message is prose " +
			"and prose is where a pattern finds things that are not there")
	}
	// NOT UNDER THE LOCK. Every peer's results come through here, and filing
	// touches a disk.
	if !strings.Contains(body, "go autoFileLoot(") {
		t.Error("filing runs inline, so a slow disk holds the command queue's mutex " +
			"while every peer's results queue up behind it")
	}
}

// THE SHUT GATE IS RESPECTED AND EXPLAINED ONCE.
func TestAutomaticCollectionRefusesToFileIntoAShutGate(t *testing.T) {
	src := lootAutoSource(t)
	i := strings.Index(src, "func autoFileLoot")
	if i < 0 {
		t.Fatal("autoFileLoot is gone")
	}
	body := src[i:]
	if j := strings.Index(body, "\nfunc noteWithRealm"); j > 0 {
		body = body[:j]
	}

	gateAt := strings.Index(body, "s.PersistFull()")
	recAt := strings.Index(body, "loot.Recognise(")
	if gateAt < 0 {
		t.Fatal("the gate is not checked at all")
	}
	if recAt >= 0 && gateAt > recAt {
		t.Error("the output is scanned before the gate is checked, so work is done for " +
			"items that cannot be stored")
	}
	if !strings.Contains(body, "gateWarned") {
		t.Error("the gate notice is not rate-limited, so a shut gate produces one audit " +
			"line per command for the whole engagement")
	}
	if !strings.Contains(body, "would") || !strings.Contains(body, "empty value") {
		t.Error("the notice does not say what would have happened — that items would be " +
			"filed with nothing behind them")
	}
}

// THE RATE LIMIT IS A JUDGEMENT AND IS WRITTEN DOWN AS ONE.
func TestTheRateLimitIsPerPeerAndArguedFor(t *testing.T) {
	if autoLootMinInterval <= 0 {
		t.Fatal("there is no rate limit")
	}
	// Short enough that a human-paced sequence of commands is never skipped.
	if autoLootMinInterval > time.Minute {
		t.Errorf("the interval is %s; a sequence of commands typed by a human would be "+
			"skipped, and a missed credential is worse than a noisy store",
			autoLootMinInterval)
	}
	src := lootAutoSource(t)
	if !strings.Contains(src, "lastRun[peer]") {
		t.Error("the limit is global rather than per peer, so one chatty peer silences " +
			"collection from every other")
	}
	// The reasoning is at the constant, not in a commit message.
	i := strings.Index(src, "autoLootMinInterval =")
	if i < 0 {
		t.Fatal("the constant is gone")
	}
	before := src[:i]
	k := strings.LastIndex(before, "// autoLootMinInterval")
	if k < 0 || !strings.Contains(strings.ToLower(src[k:i]), "judgement") {
		t.Error("the interval is not argued for where it is defined; a number with no " +
			"reasoning beside it cannot be argued with")
	}
	// And the output is bounded, or a regex runs over a 50 MiB file listing.
	if autoLootMaxOutput <= 0 || autoLootMaxOutput > 8<<20 {
		t.Errorf("the scanned output is bounded at %d bytes", autoLootMaxOutput)
	}
}

// THE STATUS REPORTS WHAT IT LOOKED AT, NOT JUST WHAT IT TOOK.
//
// "3 items collected" invites "out of how many results", and the answer has to
// exist — otherwise a collector that silently stopped working looks the same as
// one with nothing to find.
func TestTheAutoStatusReportsSeenAndNotJustFiled(t *testing.T) {
	st := autoLootStatus()
	for _, k := range []string{"enabled", "results_seen", "items_filed", "min_interval"} {
		if _, ok := st[k]; !ok {
			t.Errorf("the status has no %q field", k)
		}
	}
	// With no engagement open the collector is off, and it says why rather than
	// reporting zero items as if it had looked.
	if en, _ := st["enabled"].(bool); !en {
		why, _ := st["why_off"].(string)
		if why == "" {
			t.Error("the collector is off and does not say why; zero items collected " +
				"then looks identical to nothing being there to collect")
		}
		if !strings.Contains(why, "SetPersistFull") {
			t.Errorf("the reason does not name the gate: %q", why)
		}
	}
}

// A PATTERN-MATCHED ITEM IS COUNTED SEPARATELY IN THE AUDIT LINE, because a
// guess and an assertion must be distinguishable by whoever reads the log
// afterwards.
func TestTheAuditLineSeparatesGuessesFromAssertions(t *testing.T) {
	src := lootAutoSource(t)
	i := strings.Index(src, "auto-filed")
	if i < 0 {
		t.Fatal("nothing is audited when loot is filed automatically")
	}
	body := src[i : i+700]
	if !strings.Contains(body, "PATTERN-MATCHED rather than reported") {
		t.Error("the audit line does not say how many items were guessed at")
	}
	if !strings.Contains(body, "looked at and not taken") {
		t.Error("the audit line does not say how many candidates were skipped")
	}
	// It names the command, so a reader can find the run that filed it.
	if !strings.Contains(body, "firstWordOf(command)") {
		t.Error("the audit line does not name the command that produced the loot")
	}
}
