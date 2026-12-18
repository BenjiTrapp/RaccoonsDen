package main

// AUTOMATIC LOOT COLLECTION — what a tool found, filed where it can be used.
//
// WHY IT HOOKS THE COMMAND QUEUE AND NOT EACH TOOL. cmdQueue.complete is the
// single funnel every result passes through: a BOF, a harvest run, the MITM
// workbench, an LDAP query. One hook covers every tool that exists and every
// tool added later, instead of each one remembering to file what it found —
// which is exactly what did not happen: pkg/harvest walks a host for DPAPI
// blobs, SSH keys, browser stores and cloud tokens, and NOTHING persisted them.
//
// WHAT THIS DELIBERATELY DOES NOT DO.
//
// It does not open the persistence gate. pkg/store refuses to write cleartext
// unless SetPersistFull is on, and that is the right default: a disk full of
// plaintext domain credentials is a liability that outlives the engagement. So
// when the gate is shut, automatic collection files NOTHING and says so once —
// rather than filing rows with empty values, which is the failure the manual
// add path already had and reported as success.
//
// It does not run on a failed command. An error message is prose, and prose is
// where a pattern finds things that are not there.
//
// It is RATE-LIMITED PER PEER. The MITM workbench can emit a megabyte of
// headers a second; a credential store that files every Set-Cookie from a live
// session is a store nobody can read, and the writes would be the dominant
// cost of running the tool.

import (
	"fmt"
	"sync"
	"time"

	"internal/sync-mesh/pkg/audit"
	"internal/sync-mesh/pkg/loot"
	"internal/sync-mesh/pkg/store"
)

// autoLootState keeps what the collector must remember between results.
var autoLootState = struct {
	mu sync.Mutex
	// lastRun is the last time a peer's output was scanned, so a chatty tool
	// cannot turn the store into its log.
	lastRun map[string]time.Time
	// gateWarned ensures the "the gate is shut" notice is logged once per
	// process rather than once per command.
	gateWarned bool
	// filed counts what this process has filed, for the status line.
	filed int
	// seen counts results examined, so "filed 3" can be read against it.
	seen int
}{lastRun: map[string]time.Time{}}

// autoLootMinInterval is the floor between scans of one peer's output.
//
// FIFTEEN SECONDS IS A JUDGEMENT, NOT A MEASUREMENT, and it is written here so
// it can be argued with: a harvest run produces one result and is never
// throttled, while a MITM session streaming headers is. The cost of being wrong
// in the generous direction is a store full of one session's cookies; in the
// strict direction, a missed credential — so the interval is short enough that
// a human-paced sequence of commands is never skipped.
const autoLootMinInterval = 15 * time.Second

// autoLootMaxOutput bounds what is scanned. A 50 MiB file listing does not
// contain credentials in its tail, and regexes over it would hold a CPU.
const autoLootMaxOutput = 1 << 20 // 1 MiB

// autoFileLoot is called for every completed command result.
func autoFileLoot(command, peer, output string) {
	s := getStore()
	if s == nil {
		return // no engagement open: nothing to file into, and nothing to say
	}

	autoLootState.mu.Lock()
	autoLootState.seen++
	// THE GATE FIRST. Filing into a store that drops values produces rows with
	// nothing behind them — the exact failure the manual path had.
	if !s.PersistFull() {
		warn := !autoLootState.gateWarned
		autoLootState.gateWarned = true
		autoLootState.mu.Unlock()
		if warn && auditLog != nil {
			auditLog.Log(audit.EventCommandSent, "",
				"automatic loot collection is OFF: the engagement store is not "+
					"persisting cleartext (SetPersistFull), so anything recognised would "+
					"be filed with an empty value. Nothing is being collected.", "loot")
		}
		return
	}
	if last, ok := autoLootState.lastRun[peer]; ok &&
		time.Since(last) < autoLootMinInterval {
		autoLootState.mu.Unlock()
		return
	}
	autoLootState.lastRun[peer] = time.Now()
	autoLootState.mu.Unlock()

	if len(output) > autoLootMaxOutput {
		output = output[:autoLootMaxOutput]
	}

	rec := loot.Recognise(command, output, loot.Provenance{
		Peer:      peer,
		Collector: "auto",
		Command:   command,
		When:      time.Now().UTC().Format(time.RFC3339),
	})
	if len(rec.Items) == 0 {
		return
	}

	var filed int
	for _, it := range rec.Items {
		if err := s.AddFinding(store.Finding{
			Peer:      it.Source.Peer,
			Collector: it.Source.Collector,
			Type:      string(it.Kind),
			Path:      it.Source.Path,
			Preview:   it.User,
			Detail:    lootDetailField(it),
			Value:     it.Secret,
			Source:    lootSourceField(it),
		}); err == nil {
			filed++
		}
	}
	if filed == 0 {
		return
	}

	autoLootState.mu.Lock()
	autoLootState.filed += filed
	autoLootState.mu.Unlock()

	// ONE AUDIT LINE PER RESULT, naming the command. An operator reading the
	// log has to be able to see which run put a credential in the store — and a
	// pattern-matched item is a guess, so the line says how many were guesses.
	if auditLog != nil {
		guessed := 0
		for _, it := range rec.Items {
			if containsPatternNote(it.Note) {
				guessed++
			}
		}
		msg := fmt.Sprintf("auto-filed %d loot item(s) from %q", filed, firstWordOf(command))
		if guessed > 0 {
			msg += fmt.Sprintf(" — %d of them PATTERN-MATCHED rather than reported by "+
				"the tool", guessed)
		}
		if rec.Skipped > 0 {
			msg += fmt.Sprintf(", %d candidate(s) looked at and not taken", rec.Skipped)
		}
		auditLog.Log(audit.EventCommandSent, peer, msg, "loot")
	}
}

// noteWithRealm keeps the realm and the note together in the one field a
// Finding has for them, rather than dropping either.
func noteWithRealm(it loot.Item) string {
	switch {
	case it.Realm != "" && it.Note != "":
		return it.Realm + " · " + it.Note
	case it.Realm != "":
		return it.Realm
	default:
		return it.Note
	}
}

// lootDetailField is the Detail a filed item carries: its realm and note, and
// for a cookie the attributes recorded when it was collected, which
// store.Finding has no other field for (loot.WithCookieAttrs).
func lootDetailField(it loot.Item) string {
	if it.Kind == loot.KindCookie {
		return loot.WithCookieAttrs(noteWithRealm(it), it)
	}
	return noteWithRealm(it)
}

// lootSourceField carries a cookie's domain, which is the one thing the export
// cannot work without.
func lootSourceField(it loot.Item) string {
	if it.Kind == loot.KindCookie && it.Domain != "" {
		return it.Domain
	}
	return it.Source.Host
}

func containsPatternNote(note string) bool {
	return note != "" && len(note) >= len(loot.PatternNote) &&
		stringsContains(note, loot.PatternNote)
}

// stringsContains is here rather than importing strings for one call in a file
// whose other uses are all fmt/time — kept tiny and obvious.
func stringsContains(haystack, needle string) bool {
	for i := 0; i+len(needle) <= len(haystack); i++ {
		if haystack[i:i+len(needle)] == needle {
			return true
		}
	}
	return false
}

func firstWordOf(s string) string {
	for i := 0; i < len(s); i++ {
		if s[i] == ' ' || s[i] == '\t' {
			return s[:i]
		}
	}
	return s
}

// autoLootStatus is what the Loot card shows about the collector itself.
//
// IT REPORTS seen AS WELL AS filed, because "3 items collected" invites the
// question "out of how many results" and the answer has to exist.
func autoLootStatus() map[string]any {
	autoLootState.mu.Lock()
	defer autoLootState.mu.Unlock()
	s := getStore()
	gate := false
	if s != nil {
		gate = s.PersistFull()
	}
	out := map[string]any{
		"enabled":      gate,
		"results_seen": autoLootState.seen,
		"items_filed":  autoLootState.filed,
		"min_interval": autoLootMinInterval.String(),
	}
	if !gate {
		out["why_off"] = "the engagement store is not persisting cleartext " +
			"(SetPersistFull is off), so anything recognised would be filed with an " +
			"empty value. Automatic collection is therefore doing nothing rather than " +
			"filling the list with rows that have nothing behind them."
	}
	return out
}
