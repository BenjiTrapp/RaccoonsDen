package main

// Ruling R81's own guard (persist_verb_surfaces_test.go) has now missed a
// stale persist verb list EIGHT times: four surfaces found and fixed one
// at a time before the guard existed, the five-surface guard itself (which
// R81's comment block above enrolled by hand), then THREE MORE found live
// by humans reading code after the guard was already green —
// ATTACK_TACTICS (I-1, commit c762a94), renderHelpCli (commit 86fe9f6),
// and cmdhelp.go's own `tagline` field three lines from the `required`
// array the guard DOES read (finding I-7, this file's own sibling fix).
// Every one of those eight sites shares the SAME shape being enrolled by
// hand never caught: a human wrote out the console's verb list a second
// time, in prose or in a completion table, instead of deriving it from
// persistConsoleVerbs/persistLegacyVerbs (persist_ops.go).
//
// NINTH AND TENTH: final-review finding I-6 named three more — all in
// docs/wiki/*.md, all outside this file's original scope. This sweep was
// deliberately written path-agnostic (persistVerbSweepScan takes a plain
// string and now a bool saying whether that string is markdown) so the
// seat closing I-6 could extend it to docs/ once the prose itself was
// fixed, rather than adding an eleventh hand-enrolled surface. It now
// does: persistVerbSweepFiles also globs ../docs/wiki/*.md.
//
// docs/ needs a DIFFERENT rule than code, and it is the same
// equality-vs-membership question persistVerbSweepCanonicalSets' own
// comment already answers for comments vs. completion tables, applied to
// prose vs. markdown TABLES instead. A markdown table row (e.g.
// Command-Reference.md's `| persist | install | remove | ... |`) plays
// the exact role a completion table plays in code — it promises the
// COMPLETE verb set — so it is checked by the same set-EQUALITY a
// non-comment code site gets. Prose (a sentence that happens to name three
// or more verbs, the way Persistence.md and Web-UI.md now do) makes no
// such promise — it is sampling, not enumerating — so it gets the same
// MEMBERSHIP check a code comment gets. The two are told apart the same
// way a code comment is told apart from a completion table: by the shape
// of the LINE itself. A markdown line is a table row, for this purpose, if
// its trimmed text starts with `|`; everything else in a .md file is prose.
//
// This file does not add a ninth hand-enrolled surface. It sweeps
// controller/*.go (excluding _test.go — see below), static/*.gohtml and
// docs/wiki/*.md for the textual SHAPE every one of the eight shared: the
// literal word
// `persist` or `persistence`, sitting close enough to a run of three or
// more lowercase-kebab tokens joined by one consistent delimiter (|, , or
// /) that a human reading the source would read them as "persist's verb
// list" — and checks that run against the four lists that are legitimately
// "the complete persist verb set" (persistAdvertisedVerbs,
// persistConsoleVerbs, persistLegacyVerbs, and their union, which is what
// runPersistMesh's own switch case-labels against) rather than trusting
// that whoever wrote the ninth copy transcribed it correctly.
//
// _test.go files are excluded from the sweep on purpose, not by oversight:
// a sweep that reads test files risks exactly the "guard greens on a
// pattern that also sits in the test's own expectation" trap this branch's
// shared fix brief calls out by name. A test file asserting what the
// eight stale strings USED TO say (as this one now does, to prove the
// sweep catches them) is not a surface an operator reads "what can persist
// do" from, and must not count as one.
//
// Running this sweep against the current tree by itself, before any
// canonical-set or allowlist filtering, produced 7 candidate sites across
// controller/*.go, static/*.gohtml and docs/wiki/*.md combined (see
// TestPersistVerbSweepFalsePositiveRateIsLow below, which pins that count
// so a future loosening of the shape rules does not silently make this
// noisy again). Six of the seven equal a canonical verb set or (for one
// comment) clear the membership bar and pass cleanly; the seventh —
// `persist adopt /etc/systemd/system/found-it.service`, a worked
// EXAMPLE's filesystem path, which also reads as a `/`-delimited run of
// three-plus lowercase tokens — is a false positive the shape rules
// cannot structurally rule out, and it is exactly the cost the allowlist
// is supposed to charge: one entry, one reason, below. Extending the sweep
// to docs/wiki/*.md did not change the count — that extension's own catch
// (Feature-Tour.md:748's stale `persist install|remove|status`, a now-
// corrected transcript the live mesh itself had outgrown) was fixed at the
// source rather than left for the count to carry; see this seat's own
// commit log, not this comment, for that fix's detail.
//
// What this sweep provably CANNOT see, and why, is documented on
// TestPersistVerbSweepCatchesAReintroducedStaleEnumeration's own skipped
// sub-test: three of R81's original five surfaces (cmdhelp.go's own
// `required` field, static/graph.gohtml's and static/filebrowser.gohtml's
// ⌘-palette `enum:` args), ATTACK_TACTICS' single-token hints, and —
// docs/'s own structural blind spot — a markdown TABLE row where the
// command name and its verb enum sit in separate columns (docs/wiki/
// Command-Reference.md's `| persist | ... |`), which needs a parser built
// for tables rather than this sweep's word-proximity shape. Those five
// stay protected ONLY by the six assertSameVerbSet calls, the one
// membership test, and docs/doccontract_test.go's own table-row check —
// none of which this file touches or duplicates.

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// persistVerbSweepFiles returns every file the sweep reads: controller's
// own *.go sources (excluding _test.go, for the reason the file comment
// above gives), static's *.gohtml templates, and docs/wiki's *.md pages —
// which is where I-6's three stale wiki pages lived, outside this sweep's
// original scope. Fails loudly, rather than silently scanning nothing, if
// any glob comes back empty — the same "this guard is now blind" habit
// every parser in persist_verb_surfaces_test.go already follows.
func persistVerbSweepFiles(t *testing.T) []string {
	t.Helper()
	goFiles, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatalf("persist verb sweep: glob controller/*.go: %v", err)
	}
	var files []string
	for _, f := range goFiles {
		if !strings.HasSuffix(f, "_test.go") {
			files = append(files, f)
		}
	}
	if len(files) == 0 {
		t.Fatal("persist verb sweep found zero non-test .go files in controller/ — this guard is now blind")
	}
	htmlFiles, err := filepath.Glob("../static/*.gohtml")
	if err != nil {
		t.Fatalf("persist verb sweep: glob static/*.gohtml: %v", err)
	}
	if len(htmlFiles) == 0 {
		t.Fatal("persist verb sweep found zero .gohtml files in static/ — this guard is now blind")
	}
	files = append(files, htmlFiles...)
	mdFiles, err := filepath.Glob("../docs/wiki/*.md")
	if err != nil {
		t.Fatalf("persist verb sweep: glob docs/wiki/*.md: %v", err)
	}
	if len(mdFiles) == 0 {
		t.Fatal("persist verb sweep found zero .md files in docs/wiki/ — this guard is now blind")
	}
	files = append(files, mdFiles...)
	sort.Strings(files)
	return files
}

// persistVerbSweepIsMarkdown reports whether file is one of the docs/wiki/
// pages the sweep now reads, which is the one piece of context
// persistVerbSweepScan needs to pick equality (a markdown table row, which
// promises a COMPLETE verb set the way a code completion table does) over
// membership (prose, which samples) — see the file comment's own
// equality-vs-membership section.
func persistVerbSweepIsMarkdown(file string) bool {
	return strings.HasSuffix(file, ".md")
}

// persistWordRe matches the literal word `persist` or `persistence`
// case-insensitively, with real word boundaries on both sides — so it
// finds `persist` and `Persistence` but not `persistLegacyPeerCmd` or
// `persistEntryMITRE`, which share the letters but not the word.
var persistWordRe = regexp.MustCompile(`(?i)\bpersist(?:ence)?\b`)

// persistSweepGapChars is every punctuation character allowed to sit
// between the word `persist`/`persistence` and the start of a verb-list
// token run: a closing quote, a colon, more quoting, an opening angle
// bracket/brace/bracket, or plain whitespace. It is deliberately NOT \s —
// it excludes newline, which is what keeps this sweep from reading a
// comment's own continuation line as if it were adjacent to a `persist`
// occurrence on the line above (see persist_ops.go's own R57 comment,
// which the sweep must not and does not flag).
const persistSweepGapChars = " \t:'\"<[{"

// persistSweepMaxGap bounds how far past the word the gap may run before
// giving up — long enough for `'persist':  ['` (the JS array mirror) and
// `persist <` (renderHelpCli's cmd field), nowhere near long enough to
// reach across an unrelated field (graph.gohtml's ⌘-palette `enum:` arg
// sits hundreds of bytes after `name: 'persist'`, inside the same giant
// one-line object literal — deliberately out of this sweep's reach; see
// the file comment above).
const persistSweepMaxGap = 10

// persistSweepDelims is tried in this fixed order for every candidate
// position; whichever delimiter yields the longest token run wins (no
// current site produces more than one valid run from the same position,
// but ties are broken this way rather than left to map order).
var persistSweepDelims = []byte{'|', ',', '/'}

// persistSweepTokenRun parses, starting at s[0], a run of three or more
// lowercase-kebab tokens joined by delim, optionally quoted
// ('install'/"install") the way static/graph.gohtml's JS array literals
// are. It returns ok=false on fewer than three tokens.
//
// A token is rejected — ending the run right there rather than just
// skipping it — if the byte immediately after its lowercase/digit/hyphen
// run (before any closing quote) is itself a letter or digit. That is not
// a clean token boundary; it is this scanner having read only the
// lowercase PREFIX of a longer identifier. Without this check, `persist
// remove", id, persistEntryMITRE(id))` (controller/persist_ops.go's own
// audit-log calls) reads as the three-token run `remove, id, persist` —
// the exact false positive this function exists to refuse. Proven by
// TestPersistVerbSweepRejectsIdentifierPrefixes below: delete this check
// and that test goes red.
func persistSweepTokenRun(s string, delim byte) ([]string, bool) {
	var tokens []string
	i := 0
	for {
		// An optional leading quote on every token (not just the first):
		// static/graph.gohtml's JS array mirror quotes each element
		// ('install', 'remove', …) individually, and persistSweepGapChars
		// already stripped the very first token's own leading quote as
		// part of the gap, so this only fires for token 2+ in that shape.
		if i < len(s) && (s[i] == '\'' || s[i] == '"') {
			i++
		}
		start := i
		for i < len(s) && (s[i] == '-' || (s[i] >= 'a' && s[i] <= 'z') || (s[i] >= '0' && s[i] <= '9')) {
			i++
		}
		if i == start || i-start < 2 || s[start] < 'a' || s[start] > 'z' {
			return nil, false
		}
		if i < len(s) {
			c := s[i]
			if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
				return nil, false // identifier-prefix false positive, not a clean token
			}
		}
		tok := s[start:i]
		if i < len(s) && (s[i] == '\'' || s[i] == '"') {
			i++ // optional trailing quote, independent of whether a leading one was seen
		}
		tokens = append(tokens, tok)
		j := i
		for j < len(s) && (s[j] == ' ' || s[j] == '\t') {
			j++
		}
		if j < len(s) && s[j] == delim {
			j++
			for j < len(s) && (s[j] == ' ' || s[j] == '\t') {
				j++
			}
			i = j
			continue
		}
		break
	}
	if len(tokens) < 3 {
		return nil, false
	}
	return tokens, true
}

// persistVerbSweepSite is one place persistVerbSweepScan found a candidate
// persist-verb-list run.
type persistVerbSweepSite struct {
	file           string
	line           int
	raw            string // comma-joined tokens as found — the allowlist's key
	verbs          []string
	membershipOnly bool // true: every token must be a real verb. false: the set must equal a canonical one. See persistVerbSweepScan's own comment on why a .go/.gohtml comment and a .md PROSE line get this, while a completion table — code or markdown — does not.
}

// persistVerbSweepScan finds every candidate site in one file's source.
// Bounded to one physical line per candidate (see persistSweepGapChars'
// own comment on why), so a file is scanned line-by-line rather than as
// one blob — correct even for static/graph.gohtml's giant single-line
// array entries, where "the rest of this line" can still be thousands of
// bytes but a persist occurrence's own gap+token-run is checked from
// exactly where that occurrence ends.
//
// isMarkdown is the one piece of per-file context this function needs
// (threaded by the caller, not sniffed from content) to classify a site as
// membership-only or equality-required — see the file comment's own
// equality-vs-membership section. For a .go/.gohtml file that classification
// is "is this line a `//` comment"; for a .md file it is "is this line a
// markdown table row" (trimmed text starts with `|`) — a table row promises
// a COMPLETE verb set the same way a non-comment code site does, while
// everything else in a wiki page is prose sampling a few verbs, the same
// as a code comment.
func persistVerbSweepScan(src string, isMarkdown bool) []persistVerbSweepSite {
	var sites []persistVerbSweepSite
	for _, m := range persistWordRe.FindAllStringIndex(src, -1) {
		end := m[1]
		lineStart := strings.LastIndexByte(src[:end], '\n') + 1
		lineEndRel := strings.IndexByte(src[end:], '\n')
		lineEnd := len(src)
		if lineEndRel >= 0 {
			lineEnd = end + lineEndRel
		}
		line := src[lineStart:lineEnd]
		tail := line[end-lineStart:]

		g := 0
		for g < len(tail) && g < persistSweepMaxGap && strings.IndexByte(persistSweepGapChars, tail[g]) >= 0 {
			g++
		}
		rest := tail[g:]

		var best []string
		for _, d := range persistSweepDelims {
			if toks, ok := persistSweepTokenRun(rest, d); ok && len(toks) > len(best) {
				best = toks
			}
		}
		if best == nil {
			continue
		}
		lineNo := 1 + strings.Count(src[:lineStart], "\n")
		trimmed := strings.TrimSpace(line)
		membershipOnly := strings.HasPrefix(trimmed, "//")
		if isMarkdown {
			membershipOnly = !strings.HasPrefix(trimmed, "|")
		}
		sites = append(sites, persistVerbSweepSite{
			line:           lineNo,
			raw:            strings.Join(best, ","),
			verbs:          best,
			membershipOnly: membershipOnly,
		})
	}
	return sites
}

// persistVerbSweepCanonicalSets is every token SET that legitimately is
// "the complete persist verb list" somewhere in this codebase, derived
// from persist_ops.go's own persistConsoleVerbs/persistLegacyVerbs rather
// than written out a fourth time:
//   - persistAdvertisedVerbs() — what every operator-facing completion
//     table and palette must show (R81's own target).
//   - persistConsoleVerbs alone — the catalogue-driven verbs without the
//     two legacy ones folded in (ATTACK_TACTICS' Terminal hint and the
//     REPL's own R57 comment both write exactly this set).
//   - persistLegacyVerbs alone — the implant-side verbs (persist.go's own
//     header comment names a 5-verb subset of this, which is why that
//     comment gets membership checking, not equality, below).
//   - their union — what runPersistMesh's switch actually case-labels.
func persistVerbSweepCanonicalSets() [][]string {
	return [][]string{
		persistAdvertisedVerbs(),
		append([]string{}, persistConsoleVerbs...),
		append([]string{}, persistLegacyVerbs...),
		append(append([]string{}, persistConsoleVerbs...), persistLegacyVerbs...),
	}
}

func persistVerbSetsEqual(a, b []string) bool {
	return strings.Join(sortedCopy(a), ",") == strings.Join(sortedCopy(b), ",")
}

// persistVerbUniverse is every token that has EVER been a real persist
// verb — the membership bar a comment (not a completeness bar; see the
// file comment on persistVerbSweepCanonicalSets) must clear.
func persistVerbUniverse() map[string]bool {
	u := map[string]bool{}
	for _, v := range persistConsoleVerbs {
		u[v] = true
	}
	for _, v := range persistLegacyVerbs {
		u[v] = true
	}
	return u
}

// persistVerbSweepAllow is one deliberate exception: a real candidate site
// the sweep finds that is NOT a drifted verb list, with the reason it
// isn't. file+raw together are the key — raw is the EXACT token text this
// entry was written against, so a change to that site's text (a fix, or a
// new drift) makes the entry stop matching and the sweep falls through to
// either passing cleanly (if the new text now equals a canonical set) or
// failing loudly as unlisted drift (if it does not) — never silently
// covering different text than it was written for. A listed entry whose
// site has stopped existing entirely is caught separately, at the end of
// TestPersistVerbSweepFindsUnguardedPersistVerbLists.
type persistVerbSweepAllow struct {
	file   string
	raw    string
	reason string
}

// persistVerbSweepAllowlist. Keep this list short on purpose: the whole
// point of the sweep is that enrolling surfaces by hand is what has failed
// eight times. An entry here costs a reason AND a standing promise that if
// the site's text ever changes, this entry goes stale and the sweep says
// so — it is not a quieter way to enroll by hand.
var persistVerbSweepAllowlist = []persistVerbSweepAllow{
	{
		file: "cmdhelp.go",
		raw:  "adopt,etc,systemd,system,found-it",
		reason: "`persist adopt /etc/systemd/system/found-it.service` in the `adopt` example is a " +
			"worked EXAMPLE's filesystem path, not a verb enumeration — the sweep's `/` delimiter " +
			"also matches path separators and cannot structurally tell a path from a list; `adopt` " +
			"is a real verb, `etc/systemd/system/found-it` is where it would be pointed, not four " +
			"more verbs.",
	},
}

// TestPersistVerbSweepFindsUnguardedPersistVerbLists is this file's own
// R81 guard, inverted: instead of a human telling it where the five (now
// six, now seven, now eight) surfaces are, it finds every place the word
// `persist`/`persistence` sits next to a verb-shaped token run and checks
// it itself. A non-comment site must equal one of
// persistVerbSweepCanonicalSets(); a comment only needs every token to be
// a real verb (persistVerbUniverse) — completeness in a comment is not
// promised the way it is in a completion table, by design (see
// persistVerbSweepCanonicalSets' own comment on persist.go's 5-of-8
// comment).
func TestPersistVerbSweepFindsUnguardedPersistVerbLists(t *testing.T) {
	files := persistVerbSweepFiles(t)
	canon := persistVerbSweepCanonicalSets()
	universe := persistVerbUniverse()

	allow := map[string]string{}
	for _, a := range persistVerbSweepAllowlist {
		allow[a.file+"|"+a.raw] = a.reason
	}
	seenAllow := map[string]bool{}

	totalSites := 0
	for _, file := range files {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatalf("persist verb sweep could not read %s: %v — this guard is now blind", file, err)
		}
		base := filepath.Base(file)
		md := persistVerbSweepIsMarkdown(file)
		for _, site := range persistVerbSweepScan(string(data), md) {
			totalSites++

			if site.membershipOnly {
				for _, v := range site.verbs {
					if !universe[v] {
						t.Errorf("%s:%d: comment/prose names `persist %s`, and %q has never been a real "+
							"persist verb (persistConsoleVerbs/persistLegacyVerbs) — the same stale-"+
							"verb defect as the eight historical drifts, just in a comment or a wiki "+
							"sentence instead of a completion table", file, site.line, strings.Join(site.verbs, ","), v)
					}
				}
				continue
			}

			ok := false
			for _, want := range canon {
				if persistVerbSetsEqual(site.verbs, want) {
					ok = true
					break
				}
			}
			if ok {
				continue
			}

			key := base + "|" + site.raw
			if reason, listed := allow[key]; listed {
				if strings.TrimSpace(reason) == "" {
					t.Errorf("%s:%d: persistVerbSweepAllowlist entry for %q has an empty reason — "+
						"that is not a reason, it is a bare path, exactly what this allowlist exists "+
						"to refuse", file, site.line, site.raw)
				}
				seenAllow[key] = true
				continue
			}

			t.Errorf("%s:%d: `persist` sits next to %v, which is not persistAdvertisedVerbs(), "+
				"persistConsoleVerbs, persistLegacyVerbs, nor their union (want one of %v) — this is "+
				"either the ninth copy of the Ruling R81 stale-verb-list defect (fix the surface) or "+
				"a deliberate exception that needs an entry on persistVerbSweepAllowlist with a reason",
				file, site.line, site.verbs, canon)
		}
	}

	if totalSites == 0 {
		t.Fatal("the sweep found zero persist-verb-list candidate sites across controller/*.go, " +
			"static/*.gohtml and docs/wiki/*.md — it is blind, not confirming a clean tree")
	}

	for _, a := range persistVerbSweepAllowlist {
		key := a.file + "|" + a.raw
		if !seenAllow[key] {
			t.Errorf("persistVerbSweepAllowlist has a stale entry for %s %q (reason: %q) — the site "+
				"it names no longer matches what the sweep finds there; either that text changed (drop "+
				"or update the entry) or the sweep itself regressed (fix the sweep). A stale allowlist "+
				"entry is the same rot in a new place.", a.file, a.raw, a.reason)
		}
	}
}

// TestPersistVerbSweepFalsePositiveRateIsLow pins the exact candidate
// count the sweep finds on this tree, measured by hand while writing it:
// 7 sites, of which 6 are real persist-verb-advertising surfaces (and
// pass cleanly — 5 by exact canonical-set equality, 1 comment by
// membership) and exactly 1 is the documented path false positive on the
// allowlist. If this number grows, something started looking like a verb
// list that isn't — the shape got looser, not the tree noisier — and a
// human needs to look at what changed before just raising the number.
func TestPersistVerbSweepFalsePositiveRateIsLow(t *testing.T) {
	files := persistVerbSweepFiles(t)
	total := 0
	for _, file := range files {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatalf("read %s: %v", file, err)
		}
		total += len(persistVerbSweepScan(string(data), persistVerbSweepIsMarkdown(file)))
	}
	const want = 7
	if total != want {
		t.Errorf("persist verb sweep found %d candidate sites, want %d — if this grew because a new, "+
			"real surface showed up, update this count; if it grew because the shape rules loosened, "+
			"that is the noise this test exists to catch", total, want)
	}
}

// TestPersistVerbSweepRejectsIdentifierPrefixes is the failing-test proof
// for persistSweepTokenRun's own identifier-boundary check, run in
// isolation from the whole-tree sweep above so it survives even if the
// specific audit-log call sites it was written against are refactored
// away. Without the boundary check, `persist remove", id,
// persistEntryMITRE(id))` reads as the three-token run `remove, id,
// persist` — a real false positive this sweep hit on this tree while it
// was being written (controller/persist_ops.go's audit-log calls).
func TestPersistVerbSweepRejectsIdentifierPrefixes(t *testing.T) {
	src := `	auditLog.LogTechniques(audit.EventCommandSent, peer, "persist remove", id, persistEntryMITRE(id))`
	sites := persistVerbSweepScan(src, false)
	for _, s := range sites {
		t.Errorf("expected no candidate site in an audit-log call with an MITRE-suffixed identifier, "+
			"got %v — persistSweepTokenRun's identifier-boundary check regressed", s.verbs)
	}
}

// TestPersistVerbSweepCatchesAReintroducedStaleEnumeration is this file's
// own "make it fail first" proof, run as part of the suite rather than by
// hand each time: it feeds the scanner the EXACT text Ruling R81's five
// original surfaces, ATTACK_TACTICS, renderHelpCli and cmdhelp.go's
// tagline advertised before each was fixed, and asserts the scanner finds
// a candidate whose verb set does not equal any canonical set — i.e. that
// reintroducing any of them would turn TestPersistVerbSweepFindsUnguarded-
// PersistVerbLists red. Four sites this sweep structurally cannot see
// (and therefore cannot prove here) are named in the skipped case, with
// the pre-existing specific test that still protects each one named
// alongside — not silently dropped from the claim.
func TestPersistVerbSweepCatchesAReintroducedStaleEnumeration(t *testing.T) {
	cases := []struct {
		name       string
		line       string
		isMarkdown bool
	}{
		{
			name: "R81 surface 4 — complete_flags.go subcommandTable, pre-R83 literal",
			line: `	"persist":   {"install", "remove", "status"},`,
		},
		{
			name: "R81 surface 5 — graph.gohtml subcommands JS mirror",
			line: `        'persist':  ['install', 'remove', 'status'],`,
		},
		{
			name: "I-1 — ATTACK_TACTICS' post-fix Terminal hint, de-synced back to the stale three",
			line: `            { name: 'Terminal', run: 'hint', desc: 'persist install|remove|status' },`,
		},
		{
			name: "renderHelpCli's pre-86fe9f6 CLI help entry",
			line: `            { cmd: 'persist install|remove|status|probe', desc: 'x' },`,
		},
		{
			name: "cmdhelp.go's pre-fix tagline (I-7)",
			line: `		tagline: "Catalogue-driven host persistence: install / remove / reconfigure / discover / adopt / verify-callback / inspect / probe",`,
		},
		{
			name: "controller/main.go's printHelp() persist line, pre-fix (the ninth instance this seat found)",
			line: `		helpLine("persist install|remove|status|probe", "OS persistence (systemd/schtask/launchd); probe = read-only feasibility")`,
		},
	}

	canon := persistVerbSweepCanonicalSets()
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			sites := persistVerbSweepScan(c.line, c.isMarkdown)
			if len(sites) == 0 {
				t.Fatalf("expected the sweep to find a candidate site in the reintroduced stale text, found none at all")
			}
			for _, s := range sites {
				for _, want := range canon {
					if persistVerbSetsEqual(s.verbs, want) {
						t.Fatalf("expected %v to be stale (not equal to any canonical verb set), but it matched one — "+
							"this reintroduction case no longer describes a drift", s.verbs)
					}
				}
			}
		})
	}

	t.Run("sites this sweep cannot see — protected only by the pre-existing specific tests", func(t *testing.T) {
		t.Skip("documented, not asserted: reintroducing these turns OTHER tests red, not this sweep. " +
			"(1) cmdhelp.go's `required` enum sits several lines below the `\"persist\":` map key, not " +
			"on the same line as the word persist — caught only by parseCmdHelpPersistVerbs via " +
			"TestPersistAdvertisedVerbSurfacesStayInSync. " +
			"(2,3) graph.gohtml's and filebrowser.gohtml's ⌘-palette `enum:` args sit hundreds of bytes " +
			"after `name: 'persist'` inside one giant one-line object literal — caught only by " +
			"parseEnumAfterName via the same test. " +
			"(4) ATTACK_TACTICS' `cron`/`launchd`/`systemd` hints are three SEPARATE single-token " +
			"`persist <word>` occurrences, not a delimited run — caught only by " +
			"TestAttackTacticsPersistenceHintsAreRealVerbs's membership check. " +
			"(5) docs/wiki/Command-Reference.md's `| persist | install \\| remove \\| ... |` row — " +
			"I-6's seventh stale copy — puts the command name and the verb enum in SEPARATE table " +
			"columns, separated by the table's own ` | ` column boundary. Widening persistSweepGapChars " +
			"to skip over `|` so this sweep could see across a column boundary would make every `|` in " +
			"every Go bitwise-or expression and every other table row in this same file a potential gap " +
			"character too — loosening the shape rules sitewide to see one row, exactly what " +
			"TestPersistVerbSweepFalsePositiveRateIsLow exists to catch. This row needs a parser built " +
			"for markdown tables, not a word-proximity sweep stretched to cover one — caught only by " +
			"docs/doccontract_test.go's TestCommandReferencePersistRowMatchesTheConsolesAdvertisedVerbs.")
	})
}
