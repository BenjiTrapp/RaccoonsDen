package main

// Five places name the loader/sc injection techniques, and until this file
// nothing asserted they agree:
//
//	loader/sc/build.sh         VALID_TECH="…"                          the CLI accept-list
//	loader/sc/inject.nim       when/elif technique == "…"              the compile-time dispatch
//	controller/buildengine.go  validSCTechniques                       the driver's fail-closed gate
//	static/evasion.gohtml      <option value="…"> under sc-technique   what an operator can pick
//	pkg/scfit/scfit.go         the `exe` row's prose inventory         the honesty table
//
// Drift between them is CLAUDE.md pitfall 60 — "a hardcoded list beside the
// markup that declares it will drift" — which this repository has shipped five
// times. Its shape here is specific and silent: the UI offers a technique the
// Go driver refuses (a build that fails only after the operator picked it), or
// build.sh accepts one inject.nim cannot compile (a `{.error:.}` out of the Nim
// compiler mid-build), or the driver accepts one the UI never offers (reachable
// only by hand-posting JSON). Each of those looks finished on the surface that
// was edited, which is why nobody caught the previous five by reading.
//
// Pitfall 60's own fix is to derive the list once and delete the copies. That
// is not available across a shell script, Nim, Go and HTML, so the second-best
// fix is this test: the list stays written down five times, and a partial
// addition stops being green.
//
// The four machine-readable lists are compared for SET EQUALITY — each is
// consumed by a program, so a miscount in any of them is a bug, and the failure
// names the differing member together with the lists that do and do not carry
// it. The fifth is English prose and gets a deliberately weaker containment
// check (TestTheScfitExeEntryNamesEveryTechnique): prose can be checked for an
// omission, not for a miscount.

import (
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// The four files this test reads by path, relative to this package directory —
// `go test ./controller/` runs with this directory as the working directory, as
// kitgen/sigma_vscode_writer_exclusion_test.go relies on for its rule file. The
// fifth list, validSCTechniques, is a variable in this very package and is read
// directly rather than parsed back out of buildengine.go.
const (
	scBuildShPath   = "../loader/sc/build.sh"
	scInjectNimPath = "../loader/sc/inject.nim"
	scEvasionUIPath = "../static/evasion.gohtml"
	scfitGoPath     = "../pkg/scfit/scfit.go"
)

// scTechniqueNamePattern matches one technique name. All five lists write them
// in lower snake case and this class encodes that convention. A name outside it
// goes unmatched, which reads as "MISSING from this list" — a failure, not a
// false pass, so the direction is safe — and the fix is to widen the class here.
const scTechniqueNamePattern = `[a-z_]+`

// scTechniqueInventory is one accept-list: a name for the failure message, the
// file it was read out of, and the set of technique names it holds.
type scTechniqueInventory struct {
	name  string
	where string
	set   map[string]bool
}

// readSCTechniqueSource reads one of the files that names the techniques. A
// missing file is a Fatalf rather than a skip: every one of them lives in this
// repository, so a renamed or moved source must break this guard loudly rather
// than quietly turn it into a test of nothing.
func readSCTechniqueSource(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v — this guard compares the technique accept-lists across the tree, so a moved or renamed source means it must be repointed, not deleted", path, err)
	}
	return string(b)
}

// sortedSCTechniques returns a set's members in a stable order, so a failure
// message reads the same on every run.
func sortedSCTechniques(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for v := range set {
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}

// buildShSCTechniques parses `VALID_TECH="a b c"` out of loader/sc/build.sh.
// Exactly one assignment must match: zero means the variable was renamed and
// this parse would silently return the empty set, and two means build.sh
// reassigns it somewhere this test does not look.
func buildShSCTechniques(t *testing.T) map[string]bool {
	t.Helper()
	src := readSCTechniqueSource(t, scBuildShPath)
	re := regexp.MustCompile(`VALID_TECH="([^"]*)"`)
	m := re.FindAllStringSubmatch(src, -1)
	if len(m) != 1 {
		t.Fatalf("%s: want exactly 1 `VALID_TECH=\"…\"` assignment, found %d — the accept-list this guard reads is gone or duplicated", scBuildShPath, len(m))
	}
	set := map[string]bool{}
	for _, f := range strings.Fields(m[0][1]) {
		set[f] = true
	}
	return set
}

// injectNimSCTechniques parses the compile-time dispatch chain at the end of
// loader/sc/inject.nim. BOTH keywords are matched: the chain is a Nim `when`
// block, so its first branch (local_mapping, the default) reads
// `when technique == "…"` and only the remaining branches read `elif`. A regex
// matching `elif` alone finds one fewer technique than the file defines and
// fails on a correct tree — the kind of broken guard that gets deleted instead
// of fixed.
func injectNimSCTechniques(t *testing.T) map[string]bool {
	t.Helper()
	src := readSCTechniqueSource(t, scInjectNimPath)
	re := regexp.MustCompile(`(?:when|elif) technique == "(` + scTechniqueNamePattern + `)"`)
	set := map[string]bool{}
	for _, m := range re.FindAllStringSubmatch(src, -1) {
		set[m[1]] = true
	}
	return set
}

// uiSCTechniques parses the `<option value="…">` entries of the injection
// picker in static/evasion.gohtml, scoped to the `sc-technique` select and its
// closing tag. The scoping is the point: `<select id="sc-format">` sits
// immediately above it, so a file-wide `<option value="…">` sweep would pull in
// dll/xll/cpl and report three output formats as missing techniques.
func uiSCTechniques(t *testing.T) map[string]bool {
	t.Helper()
	src := readSCTechniqueSource(t, scEvasionUIPath)

	const marker = `id="sc-technique"`
	if n := strings.Count(src, marker); n != 1 {
		t.Fatalf("%s: want exactly 1 occurrence of %s, found %d — the injection picker was renamed or duplicated, and this parse can no longer be scoped to it", scEvasionUIPath, marker, n)
	}
	start := strings.Index(src, marker)
	rest := src[start:]
	end := strings.Index(rest, "</select>")
	if end < 0 {
		t.Fatalf("%s: found %s but no closing </select> after it", scEvasionUIPath, marker)
	}

	re := regexp.MustCompile(`<option value="(` + scTechniqueNamePattern + `)"`)
	set := map[string]bool{}
	for _, m := range re.FindAllStringSubmatch(rest[:end], -1) {
		set[m[1]] = true
	}
	return set
}

// controllerSCTechniques copies validSCTechniques (buildengine.go), keeping only
// the enabled entries — it is a map[string]bool, so a `false` value is a
// technique the driver refuses and does not belong in the accept-list.
func controllerSCTechniques() map[string]bool {
	set := map[string]bool{}
	for k, enabled := range validSCTechniques {
		if enabled {
			set[k] = true
		}
	}
	return set
}

// scTechniqueInventories parses all four machine-readable accept-lists and
// fails if any of them came back empty. That check is what keeps this guard
// from degrading into a tautology: four empty sets are set-equal, so a regex
// broken by an unrelated reformat would otherwise report a clean pass while
// asserting nothing at all.
func scTechniqueInventories(t *testing.T) []scTechniqueInventory {
	t.Helper()
	invs := []scTechniqueInventory{
		{name: `build.sh VALID_TECH`, where: scBuildShPath, set: buildShSCTechniques(t)},
		{name: `inject.nim when/elif dispatch`, where: scInjectNimPath, set: injectNimSCTechniques(t)},
		{name: `controller validSCTechniques`, where: "buildengine.go (this package)", set: controllerSCTechniques()},
		{name: `UI <select id="sc-technique">`, where: scEvasionUIPath, set: uiSCTechniques(t)},
	}
	for _, inv := range invs {
		if len(inv.set) == 0 {
			t.Fatalf("%s (%s) parsed to ZERO techniques — the parse is broken, not the tree; empty sets compare equal, so this guard would pass having checked nothing",
				inv.name, inv.where)
		}
	}
	return invs
}

// scTechniqueUnion is every name any of the accept-lists carries. Comparing
// each list against the union, rather than against one list chosen as
// authoritative, is what lets a failure name the direction of the drift: no
// list is privileged, so a technique added to one and a technique dropped from
// three read the same way and both point at the files that need editing.
func scTechniqueUnion(invs []scTechniqueInventory) map[string]bool {
	union := map[string]bool{}
	for _, inv := range invs {
		for v := range inv.set {
			union[v] = true
		}
	}
	return union
}

// TestEveryShellcodeTechniqueAppearsInEveryAcceptList asserts the four machine-
// readable technique lists are set-equal. A technique added to some of them is
// reachable from one surface and refused by another — the failure shape of
// CLAUDE.md pitfall 60. Compared as SETS, not sequences: the UI deliberately
// orders remote_mapping before remote_thread to group the local techniques
// first, and that ordering is a presentation choice this guard must not pin.
func TestEveryShellcodeTechniqueAppearsInEveryAcceptList(t *testing.T) {
	invs := scTechniqueInventories(t)
	union := scTechniqueUnion(invs)

	var drift []string
	for _, tech := range sortedSCTechniques(union) {
		var have, missing []string
		for _, inv := range invs {
			if inv.set[tech] {
				have = append(have, inv.name)
			} else {
				missing = append(missing, fmt.Sprintf("%s (%s)", inv.name, inv.where))
			}
		}
		if len(missing) > 0 {
			drift = append(drift, fmt.Sprintf("  %q is present in %s\n      but MISSING from %s",
				tech, strings.Join(have, ", "), strings.Join(missing, "; ")))
		}
	}

	if len(drift) > 0 {
		var parsed []string
		for _, inv := range invs {
			parsed = append(parsed, fmt.Sprintf("  %-32s %v", inv.name, sortedSCTechniques(inv.set)))
		}
		t.Fatalf("the loader/sc technique accept-lists disagree (CLAUDE.md pitfall 60): a technique one surface offers, another refuses.\n%s\n\nwhat each list holds today:\n%s\n\nadd the name to every list above, or to none of them.",
			strings.Join(drift, "\n"), strings.Join(parsed, "\n"))
	}

	t.Logf("%d techniques, agreed by all 4 accept-lists: %v", len(union), sortedSCTechniques(union))
}

// TestTheScfitExeEntryNamesEveryTechnique asserts every technique name appears
// in pkg/scfit/scfit.go, whose `exe` row enumerates them in prose as the
// techniques that format was executed with. Weaker than the four above by
// design: it catches an omission, not a miscount, and it is scoped to the whole
// file rather than to the `exe` row so that moving the sentence to a
// neighbouring row is not a failure. What it does catch is a technique nothing
// in the honesty table ever claims to have run — that table is this
// repository's tier/gap record, and a technique silently absent from it ships
// with no evidence either way.
func TestTheScfitExeEntryNamesEveryTechnique(t *testing.T) {
	// Driven by the union of the four accept-lists, not by one of them: any
	// name a surface accepts has to be accounted for in the honesty table,
	// whichever surface was edited first.
	union := scTechniqueUnion(scTechniqueInventories(t))

	src := readSCTechniqueSource(t, scfitGoPath)
	var unnamed []string
	for _, tech := range sortedSCTechniques(union) {
		if !strings.Contains(src, tech) {
			unnamed = append(unnamed, tech)
		}
	}
	if len(unnamed) > 0 {
		t.Fatalf("%s names no %v — accepted by the loader/sc accept-lists %v but absent from the format honesty table, so the `exe` row's prose claims a set of techniques the build no longer matches",
			scfitGoPath, unnamed, sortedSCTechniques(union))
	}

	t.Logf("all %d techniques are named in %s: %v", len(union), scfitGoPath, sortedSCTechniques(union))
}
