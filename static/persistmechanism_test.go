package static

// Task 11: the mechanism diagram for the proxy-library families — Mermaid,
// in the `persist` command card's `flow` field (spec §7.5). The ladder
// (Tasks 9/10) answers "which position is takeable" — this diagram answers
// "what happens when the loader picks it up".
//
// FIX ROUND 1: the first diagram drew ONE mechanism (marker, forwarders,
// backup-suffix, genuine) for all four proxy catalogue rows, but `apply`
// REFUSES that exact mechanism on the phantom rows (`dll-proxy-phantom`,
// `dylib-proxy-weak`) — the rows the search-order ladder actually marks
// takeable (§7.5a: writable=yes AND measured absent, i.e. a phantom
// position). `inspectDllProxyLibrary`/its darwin twin reject ANY forwarder
// on those rows ("there is no renamed-aside original to forward to …
// build this one with --mode stub"), and `proxyDiscreteParams`
// (pkg/persist/technique.go) declares no `genuine` and no `backup-suffix`
// param at all for them. The diagram now branches on the axis that
// actually diverges in the code: KindDiscrete/ModeStub (no forwarders —
// `pkg/proxylib/proxylib.go`'s own doc: "forwarded == 0 is what a correct
// build looks like, not a failure") versus KindSlot/ModeForward (the
// forwarders/backup-suffix/genuine tail). The one genuinely shared
// mechanism — the load-time hook (DllMain vs a Mach-O
// __attribute__((constructor))) launching the payload — is one labelled
// edge on both branches, not a second diagram.
//
// FIX ROUND 1, Critical 2: the original guard only checked for node-label
// KEYWORDS, which a reviewer falsified eight different ways while the
// full `./static/` suite stayed green — including, together in one
// break, syntactically invalid Mermaid, the terminal `genuine` node
// deleted, and the whole chain reversed. Two guards close that:
//
//  1. TestEveryCommandFlowFieldIsValidMermaid runs the REAL mermaid.parse
//     (the exact CDN version static/graph.gohtml loads, 10.9.1) over
//     EVERY `flow:` field in the page, node-gated the same way
//     static/inlinejs_test.go already is. `renderCardFlow` degrades
//     SILENTLY to the `mermaid-failed` fallback on a parse error — the
//     wiki's pandoc-rendered `<pre class="mermaid">` degrades just as
//     silently — so an unparseable diagram fails invisibly in both media
//     with nothing to catch it before this guard.
//  2. pmAssertOrderedSubstrings pins DIRECTION and ATTACHMENT as ordered
//     substrings (e.g. "L --> E[forwarders", "E --> F[backup-suffix",
//     "F --> G[genuine"), not vocabulary — a reversed, re-attached or
//     terminal-node-deleted chain cannot reproduce these exact
//     substrings in this exact sequence.
//
// FIX ROUND 2: round 1's picture was right but UNHELD. Three more
// defects, all green against round 1's guards:
//
//  1. (Critical 1, back in the shipped picture) The two decision arms'
//     TARGETS were swappable — "-->|no: --mode stub|" rewired to the
//     node whose OWN label says "forwards every export of genuine" —
//     because round 1's ordered list never tied a node's label content
//     to the specific edge that reaches it. Fixed by making every
//     ordered-list entry the FULL edge-plus-destination-node text, which
//     also closes item 2 below for free.
//  2. (C2's own "reword labels to say the opposite" miss, never actually
//     closed) Six of round 1's fourteen ordered entries were bare
//     keywords ("library" twice, "[payload", "B --> ") with no label
//     prose at all, so inverting a label's MEANING survived. Same fix as
//     item 1: full node text, not keywords.
//  3. The wiki-side M-1 guard (docs/doccontract_test.go) gated on the
//     substring "generates" — the verbatim M-1 phrase is "the rule it
//     would generate", no trailing s. Fixed there to a proximity-bounded
//     stem match that cannot false-positive on this subsection's own
//     legitimate, far-apart uses of "generate" and "rule".
//  4. This file's own Mermaid version was a literal "10.9.1" hardcoded in
//     five places, never read from graph.gohtml's own <script src> — the
//     exact same hardcoded-literal shape as round 1's Important 4,
//     reproduced inside the test written to fix round 1's Critical 2.
//     Fixed: read from the page, verified against the installed
//     package's own declared version, FAILING (not skipping) on a
//     mismatch.
//
// FIX ROUND 3: round 2's full-text ordered-substring fix held the swap
// and the reword — but the brief's own prescribed fix had a SECOND
// assertion ("the stub-arm id is the source of no edge other than the
// payload and marker edges") that was never built, and it is the one
// that actually keeps Critical 1 out. Two more defects, both green
// against round 2's guards, both the SAME underlying hole: "present and
// ordered, but nothing about absence".
//
//  1. (Critical 1, AGAIN) Appending one edge, `S --> E`, in both shipped
//     media routes the phantom/ModeStub arm straight into the forwarders
//     tail. Every round-2 ordered substring still matches — none of them
//     say the stub arm's node (S) must NOT also reach `E`.
//  2. The two bare-id entries (`L -->|DllMain / constructor| P` and
//     `L -.->|.rdmark marker| M`) are vulnerable to the exact prefix
//     trick `strings.Index` cannot refuse: rewiring either edge to a
//     SECOND node with an inverted meaning (`P2[payload\nnever launched
//     on this arm]`) still contains the required "...| P" as a prefix of
//     "...| P2[...]".
//
// Both were ENUMERATED in round 2's own property table and recorded as
// acceptable residuals without asking what each one's cheapest exploit
// was — Critical 1 itself, in item 1's case.
//
// FIX, one change for all of it: pmExpectedPersistFlow pins the WHOLE
// flow text verbatim (TestPersistCommandFlowMatchesVerbatimFixture),
// alongside — not instead of — the semantic guards above. An appended
// edge, a swapped arm, a reworded label, or a renamed node ALL change the
// flow string, and a string that has to equal a fixture exactly has no
// room left for "present but not exclusively attached" or "present but
// with something extra appended". The semantic guards stay because they
// independently verify properties the fixture does not explain WHY it
// requires (catalogue vocabulary via persist.Catalogue(), the M-1 ban,
// marker attribution) — a fixture alone would also go green if someone
// updated BOTH the diagram and the fixture to the same wrong text; the
// semantic guards do not trust the fixture, they check the source facts
// directly.

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"internal/sync-mesh/pkg/persist"
	"internal/sync-mesh/pkg/persistwire"
	"internal/sync-mesh/pkg/proxylib"
)

// pmCommandEntryLine returns the single source line declaring the named
// commandRegistry entry. Every entry in graph.gohtml's `const
// commandRegistry = [...]` is written on exactly one physical line (any
// `\n`/`\\n` inside a `flow:`/`desc:` field is a JS template-literal escape,
// never a real newline byte in the file) — see dllhunt/bootstage/clipboard's
// own flow fields for the same convention this file's new entry must match.
// That makes a plain line scan both correct and far simpler than balancing
// braces across a desc string that itself contains literal '{'/'}' (the
// args sub-objects).
func pmCommandEntryLine(t *testing.T, name string) string {
	t.Helper()
	page := string(GraphHTML)
	marker := "{ name: '" + name + "',"
	for _, line := range strings.Split(page, "\n") {
		if strings.Contains(line, marker) {
			return line
		}
	}
	t.Fatalf("commandRegistry has no entry line for %q", name)
	return ""
}

// pmCommandFlow extracts a commandRegistry entry's flow field — the text
// between the backticks after "flow: " — from its line, or "" if the entry
// carries no flow field at all (which is persist's starting state before
// this task).
func pmCommandFlow(t *testing.T, name string) string {
	t.Helper()
	line := pmCommandEntryLine(t, name)
	i := strings.Index(line, "flow: `")
	if i < 0 {
		return ""
	}
	rest := line[i+len("flow: `"):]
	j := strings.Index(rest, "`")
	if j < 0 {
		t.Fatalf("%s entry's flow literal is never closed with a backtick: %s", name, line)
	}
	return rest[:j]
}

// pmCommandDesc extracts a commandRegistry entry's desc field — the text
// between the single quotes after "desc: " — from its line. The desc is a
// single-quoted JS string containing backslash-escaped quotes of its own
// (`entry\'s params`), so the closing quote is the first `'` NOT preceded
// by a backslash, not simply the first `'`.
func pmCommandDesc(t *testing.T, name string) string {
	t.Helper()
	line := pmCommandEntryLine(t, name)
	i := strings.Index(line, "desc: '")
	if i < 0 {
		t.Fatalf("%s entry has no desc field: %s", name, line)
	}
	rest := line[i+len("desc: '"):]
	for j := 0; j < len(rest); j++ {
		if rest[j] == '\\' {
			j++
			continue
		}
		if rest[j] == '\'' {
			return rest[:j]
		}
	}
	t.Fatalf("%s entry's desc literal is never closed with an unescaped quote: %s", name, line)
	return ""
}

// pmFunctionBody returns the source of a top-level function in
// graph.gohtml — from its `function <name>(` declaration to the first
// line that is a bare closing brace at column 0, the file's own
// convention for every function in its inline <script>.
func pmFunctionBody(t *testing.T, name string) string {
	t.Helper()
	page := string(GraphHTML)
	i := strings.Index(page, "\nfunction "+name+"(")
	if i < 0 {
		t.Fatalf("graph.gohtml has no top-level `function %s(` — this guard's own "+
			"extraction is blind, not the page actually lacking the function", name)
	}
	body := page[i+1:]
	if j := strings.Index(body, "\n}\n"); j >= 0 {
		body = body[:j+len("\n}\n")]
	}
	return body
}

// pmAssertOrderedSubstrings asserts every substring in want appears in
// haystack, IN ORDER, each one found strictly after the previous match's
// end — not merely present anywhere. This is what pins DIRECTION and
// ATTACHMENT (an edge written backwards, re-attached to the wrong node, or
// a node deleted outright all break one of these exact substrings) rather
// than vocabulary (a substring like "genuine" surviving inside a
// completely different node's label, the Critical 2 miss this replaces).
func pmAssertOrderedSubstrings(t *testing.T, haystack string, want []string) {
	t.Helper()
	pos := 0
	for _, w := range want {
		i := strings.Index(haystack[pos:], w)
		if i < 0 {
			t.Errorf("mechanism flow does not contain %q at or after position %d "+
				"(direction/attachment check) — flow: %s", w, pos, haystack)
			continue
		}
		pos += i + len(w)
	}
}

// pmProxyParamNames collects every Param.Name on the two proxy families'
// catalogue rows (dll-proxy-phantom/replace, dylib-proxy-weak/replace) —
// read from pkg/persist.Catalogue() itself, never a hand copy of the
// strings, so a rename in pkg/persist/technique.go (the source of truth)
// makes this set disagree with what the test below expects to find named
// in the diagram, rather than the two silently drifting apart. This
// necessarily includes `genuine`/`backup-suffix` (slot-only) alongside
// `position`/`host-binary`/`library`/`payload` (shared) because it unions
// across ALL FOUR catalogue rows, discrete and slot alike — fix round 1,
// Important 4, folds every one of them into this single catalogue-backed
// set instead of the three that used to live here as separate hardcoded
// literals.
func pmProxyParamNames(t *testing.T) map[string]bool {
	t.Helper()
	names := map[string]bool{}
	for _, tq := range persist.Catalogue() {
		if tq.Family != persist.FamilyDllProxy && tq.Family != persist.FamilyDylibProxy {
			continue
		}
		for _, p := range tq.Params {
			names[p.Name] = true
		}
	}
	return names
}

// TestPersistCommandCardHasAMechanismFlow is this task's guard (spec §7.5,
// plan Task 11 step 1). It requires: a non-empty Mermaid flowchart; every
// one of the proxy catalogue's SIX param names — position, host-binary,
// library, payload, genuine, backup-suffix, read from
// pkg/persist.Catalogue() itself (fix round 1, Important 4: three of these
// used to be bare literals a catalogue rename could silently outrun) —
// named in the diagram text; and no claim that the card itself generates a
// detection rule — the M-1 mistake
// (.superpowers/sdd/2026-11-04-persistence-card/final-review-1a25263..cfd37a0.md:119)
// this repo already made once and fixed in the Tools menu tooltip
// ("the rule it would generate" -> "the paired detection rule this project
// ships for it"). A diagram that quietly reintroduces that phrasing would
// be the same mistake in a second place.
//
// FIX ROUND 4, item 3: the M-1 half now covers the entry's `desc` as well
// as its `flow` — see the comment at that check for why the two fields
// are held to different bars.
func TestPersistCommandCardHasAMechanismFlow(t *testing.T) {
	flow := pmCommandFlow(t, "persist")
	if strings.TrimSpace(flow) == "" {
		t.Fatal("the persist commandRegistry entry has no flow field — the mechanism diagram is missing")
	}
	if !strings.HasPrefix(strings.TrimSpace(flow), "flowchart") {
		t.Errorf("persist's flow field is not a Mermaid flowchart source: %q", flow)
	}

	wantNames := pmProxyParamNames(t)
	for _, want := range []string{"position", "host-binary", "library", "payload", "genuine", "backup-suffix"} {
		if !wantNames[want] {
			t.Fatalf("pkg/persist.Catalogue() no longer has a proxy-family param named %q — "+
				"this test's expectations are stale, not just the diagram's", want)
		}
		if !strings.Contains(flow, want) {
			t.Errorf("persist's flow diagram does not name %q, which pkg/persist.Catalogue() "+
				"still uses as the real param name for this exact mechanism: %s", want, flow)
		}
	}

	low := strings.ToLower(flow)
	if strings.Contains(low, "detection") || strings.Contains(low, "sigma") || strings.Contains(low, "rule") {
		t.Errorf("persist's flow diagram mentions a detection rule at all — this diagram's job "+
			"is the mechanism (host-binary -> position -> proxy -> forwarders -> backup -> "+
			"genuine), not the paired Sigma rule, and ANY mention risks restating the M-1 "+
			"mistake (\"the rule it would generate\"): %s", flow)
	}

	// FIX ROUND 4, item 3: the ban above reads cmd.flow, and the wiki-side
	// ban read one subsection of one file — so the claim was restatable
	// one line outside both. Its cheapest instance is this very entry's
	// own `desc`, the text the card renders IMMEDIATELY ABOVE the diagram:
	// `desc: 'The Workflow diagram below is the detection rule it would
	// generate. Catalogue-driven host persistence…'` passed the full
	// `./static/`, `./docs/` and `./scripts/...` suites, because nothing
	// read cmd.desc at all.
	//
	// The flow field can afford a vocabulary ban — a mechanism diagram has
	// no business saying "rule" in any sense. A 2,000-character desc
	// describing fourteen verbs cannot: it may one day legitimately
	// mention the catalogue's paired Sigma rule, and banning the word
	// there would fail with a misdiagnosis ("restating M-1") for a
	// correct sentence — the exact shape rounds 2 and 3 kept finding. So
	// the desc is held to the CLAIM's shape instead, the same proximity
	// regex docs/doccontract_test.go applies to the wiki prose.
	if m := pmGenerateRuleClaimRe.FindString(strings.Join(strings.Fields(pmCommandDesc(t, "persist")), " ")); m != "" {
		t.Errorf("the persist card's own desc in static/graph.gohtml — rendered directly above "+
			"the Workflow diagram in the same card — pairs a \"generat-\" word with \"rule\" "+
			"within %d characters (%q), which is the M-1 mistake in the one place a reader "+
			"meets the diagram", len(m), m)
	}
}

// pmGenerateRuleClaimRe is the M-1 mistake's SHAPE — any inflection of
// "generat-" within ~60 characters of the word "rule", in either order —
// applied here to the persist card's `desc`. It is a byte-for-byte mirror
// of docs/doccontract_test.go's own pmGenerateRuleClaimRe, including the
// `[\s\S]` that crosses newlines (fix round 3, item 3): `static` and
// `docs` are separate packages with no shared non-test code to hold one
// copy, so this is a second hand-written literal of the kind round 1's
// Important 4 closed for the catalogue names by reading
// persist.Catalogue(). There is no equivalent source to read for a
// regex — recorded as a residual rather than hidden. A drift between the
// two copies weakens one medium's guard silently.
var pmGenerateRuleClaimRe = regexp.MustCompile(`(?i)generat\w*[\s\S]{0,60}\brule\b|\brule\b[\s\S]{0,60}generat\w*`)

// TestPersistCommandFlowBranchesOnArtefactKind is fix round 1's Critical 1
// guard: the picture must draw TWO different mechanisms for the two
// artefact kinds `apply` actually enforces (pkg/command/
// persist_apply_dllproxy_windows.go / persist_apply_dylibproxy_darwin.go),
// not one mechanism that is only correct for half the catalogue.
//
//   - The phantom/ModeStub arm (the one the search-order ladder marks
//     takeable, §7.5a) must say the position is checked for occupancy and
//     that a stub library carries NO forwarders.
//   - The replace/ModeForward arm must carry the forwarders ->
//     backup-suffix -> genuine tail Critical 1 found missing from the
//     phantom rows.
//
// FIX ROUND 2: round 1's ordered list pinned direction/attachment as bare
// tokens ("--> E[forwarders", "library" twice, "[payload") — enough to
// catch a reversed chain or a deleted node, NOT enough to catch two
// distinct defects the round-2 re-review found, both still green against
// that list:
//
//   - the two decision arms' TARGETS swapped (`-->|no: --mode stub|`
//     rewired to the node whose own label says "forwards every export of
//     genuine", and vice versa) — the old list never tied a node's own
//     label content to the SPECIFIC edge label that reaches it, so it
//     could not tell the stub arm from the forward arm by content; and
//   - "reword labels to say the opposite" (C2's own finding, never
//     actually closed): `E[forwarders\nre-export every export of genuine]`
//     reworded to `E[forwarders\nnothing to do with exports at all]` —
//     the bare token "forwarders" survives a change that inverts its
//     meaning.
//
// Both close with the SAME fix: every entry below is the FULL edge-plus-
// destination-node text, not a bare keyword, so a swap (the node reached
// by "no: --mode stub" no longer matches the required "S[library\n
// forwarded=0 is correct here]" substring at that position) and a reword
// (the required "...re-export every export of genuine]" substring stops
// existing at all) both break an ordered-substring match rather than
// surviving inside it.
// FIX ROUND 3, item 7: `--mode stub`/`--mode forward` and `.rdmark` are
// now checked against the REAL vocabulary — `proxylib.ModeStub`/
// `proxylib.ModeForward` (pkg/proxylib/proxylib.go) and
// `persistwire.ProxyMarkerSection` — rather than a second hand-copy of
// the same literals, the exact shape round 1's Important 4 already
// closed for the six catalogue names. `DllMain`/`constructor` are
// deliberately NOT bound the same way: they name a Windows/Mach-O
// PLATFORM API contract (DllMain is a reserved export name the OS itself
// requires; __attribute__((constructor)) is a compiler feature), not a
// string this project declares and could rename — there is no Go
// identifier whose value IS "DllMain" for a test to read instead of
// hand-typing it.
func TestPersistCommandFlowBranchesOnArtefactKind(t *testing.T) {
	flow := pmCommandFlow(t, "persist")

	if !strings.Contains(flow, "occupied") {
		t.Errorf("persist's flow diagram does not branch on whether the position is already "+
			"occupied — the exact axis (KindDiscrete/ModeStub vs KindSlot/ModeForward) apply "+
			"itself enforces: %s", flow)
	}
	wantStub := "--mode " + string(proxylib.ModeStub)
	wantForward := "--mode " + string(proxylib.ModeForward)
	if !strings.Contains(flow, wantStub) {
		t.Errorf("persist's flow diagram does not name %q (proxylib.ModeStub) — the phantom-row "+
			"build apply actually accepts (a stub library with zero forwarders): %s", wantStub, flow)
	}
	if !strings.Contains(flow, wantForward) {
		t.Errorf("persist's flow diagram does not name %q (proxylib.ModeForward) — the "+
			"replace-row build apply actually accepts: %s", wantForward, flow)
	}
	if !strings.Contains(flow, persistwire.ProxyMarkerSection) {
		t.Errorf("persist's flow diagram does not name %q (persistwire.ProxyMarkerSection) for "+
			"the marker: %s", persistwire.ProxyMarkerSection, flow)
	}

	// Direction, attachment AND meaning, ordered, as FULL edge+node text
	// (fix round 2): host-binary -> position -> the occupancy decision ->
	// the stub arm's OWN node, by its own content, reached ONLY by
	// "no: --mode stub" -> the forward arm's OWN node, by its own content,
	// reached ONLY by "yes: --mode forward" -> both arms into payload via
	// the shared DllMain/constructor hook -> both arms into the dashed
	// marker branch -> and ONLY the forward arm's node id (L) continues
	// into forwarders -> backup-suffix -> genuine, each with its own
	// descriptive clause intact. A reversed chain, a deleted terminal
	// node, the two arms' targets swapped, or either arm's label reworded
	// to say the opposite cannot reproduce this exact ordered sequence.
	pmAssertOrderedSubstrings(t, flow, []string{
		`A[host-binary\\nasks the loader for a name] --> B[position\\nthe search-order slot taken]`,
		`B --> Q{position already occupied?}`,
		`Q -->|no: --mode stub| S[library\\nforwarded=0 is correct here]`,
		`Q -->|yes: --mode forward| L[library\\nforwards every export of genuine]`,
		`S -->|DllMain / constructor| P[payload\\nlaunched, fire-and-forget]`,
		`L -->|DllMain / constructor| P`,
		`S -.->|.rdmark marker| M[marker\\nread back by persist discover]`,
		`L -.->|.rdmark marker| M`,
		`L --> E[forwarders\\nre-export every export of genuine]`,
		`E --> F[backup-suffix\\nbasename of genuine + suffix]`,
		`F --> G[genuine\\nstill reachable through forwarders]`,
	})
}

// pmExpectedPersistFlow is the persist commandRegistry entry's flow field,
// pinned VERBATIM. Fix round 3, items 1 and 2's single prescribed fix:
// every entry in TestPersistCommandFlowBranchesOnArtefactKind's ordered
// list proves its own substring is PRESENT, in ORDER — it proves nothing
// about what ELSE the string contains. Three falsifications all passed
// every ordered-substring check unchanged because of exactly that gap:
//
//   - appending one edge, `S --> E[forwarders...]`, routes the phantom/
//     ModeStub arm into the forwarders tail (Critical 1, again) — nothing
//     says S must be the source of no edge other than the payload and
//     marker hooks;
//   - rewiring `L -->|DllMain / constructor| P` to a SECOND node,
//     `P2[payload\nnever launched on this arm]`, still contains the
//     required "...| P" as a bare prefix of "...| P2[...]";
//   - the identical prefix trick on `L -.->|.rdmark marker| M` /
//     `M2[...]`.
//
// A fixture that must match EXACTLY leaves no room for any of the three:
// an appended edge, a widened prefix, or a renamed shared node all change
// the string. This is additive, not a replacement — see
// TestPersistCommandFlowBranchesOnArtefactKind's own doc comment for why
// the semantic, source-reading checks stay alongside it.
const pmExpectedPersistFlow = `flowchart LR\n  A[host-binary\\nasks the loader for a name] --> B[position\\nthe search-order slot taken]\n  B --> Q{position already occupied?}\n  Q -->|no: --mode stub| S[library\\nforwarded=0 is correct here]\n  Q -->|yes: --mode forward| L[library\\nforwards every export of genuine]\n  S -->|DllMain / constructor| P[payload\\nlaunched, fire-and-forget]\n  L -->|DllMain / constructor| P\n  S -.->|.rdmark marker| M[marker\\nread back by persist discover]\n  L -.->|.rdmark marker| M\n  L --> E[forwarders\\nre-export every export of genuine]\n  E --> F[backup-suffix\\nbasename of genuine + suffix]\n  F --> G[genuine\\nstill reachable through forwarders]`

// TestPersistCommandFlowMatchesVerbatimFixture is fix round 3's closing
// guard for items 1 and 2: exact string equality against
// pmExpectedPersistFlow. When this test itself needs updating (a real,
// reviewed change to the diagram), the new text belongs in BOTH
// pmExpectedPersistFlow and static/graph.gohtml's persist entry in the
// same commit — this guard cannot tell a legitimate update from the
// defects it exists to catch, which is why the semantic guards above it
// remain the ones that explain WHAT must be true and WHY.
//
// FIX ROUND 4, item 5: it used to print `got` and `want` whole — each one
// a single ~900-character line with literal `\n` escapes in it, so a
// one-character difference was INVISIBLE. That matters more here than in
// an ordinary test: a snapshot fires on every legitimate edit too, and
// the cheapest way to make it pass is to paste the new text into the
// fixture WITHOUT READING IT. A message nobody can read makes that the
// path of least resistance. It now reports the first differing LINE, by
// number, with a caret under the first differing character — see
// pmFlowLineDiff.
func TestPersistCommandFlowMatchesVerbatimFixture(t *testing.T) {
	flow := pmCommandFlow(t, "persist")
	if flow != pmExpectedPersistFlow {
		t.Errorf("persist's flow field does not match the pinned fixture exactly — an appended "+
			"edge, a swapped arm, a reworded label, or a renamed shared node all land here even "+
			"when every ordered-substring check above still passes.\n%s\nIf this is a "+
			"legitimate change, READ the difference above before copying anything: the same "+
			"text has to land in static/graph.gohtml, pmExpectedPersistFlow, "+
			"docs/wiki/Persistence.md, pmExpectedPersistenceWikiMechanismSection and "+
			"docs/wiki/raccoons-den-wiki.html.",
			pmFlowLineDiff(flow, pmExpectedPersistFlow))
	}
}

// pmSplitEscapedLines splits a commandRegistry flow field into its
// LOGICAL Mermaid statements: the field is one physical source line in
// which `\n` (backslash, n) separates statements and `\\n` (backslash,
// backslash, n) is a forced line break INSIDE a node label. So the split
// is on a `\n` escape that is not itself the tail of a `\\n` — splitting
// on the bare two characters, as pmDashedEdgeLines does for its coarser
// purpose, would also cut labels in half.
func pmSplitEscapedLines(s string) []string {
	var out []string
	start := 0
	for i := 0; i+1 < len(s); i++ {
		if s[i] != '\\' || s[i+1] != 'n' {
			continue
		}
		if i > 0 && s[i-1] == '\\' {
			continue // the "\n" tail of a "\\n" in-label break
		}
		out = append(out, s[start:i])
		start = i + 2
		i++
	}
	return append(out, s[start:])
}

// pmFlowLineDiff renders the FIRST difference between two flow fields as
// a line number, the two lines, and a caret under the first differing
// character. Fix round 4, item 5: "paste `got` into the fixture" has to
// be more expensive than reading what changed, and a 900-character
// single-line dump of each side makes it cheaper.
func pmFlowLineDiff(got, want string) string {
	g := pmSplitEscapedLines(got)
	w := pmSplitEscapedLines(want)
	n := len(g)
	if len(w) < n {
		n = len(w)
	}
	for i := 0; i < n; i++ {
		if g[i] == w[i] {
			continue
		}
		col := 0
		for col < len(g[i]) && col < len(w[i]) && g[i][col] == w[i][col] {
			col++
		}
		return fmt.Sprintf("first difference: line %d of %d, column %d\n  got:  %s\n  want: %s\n        %s^",
			i+1, len(w), col+1, g[i], w[i], strings.Repeat(" ", col))
	}
	if len(g) > len(w) {
		return fmt.Sprintf("the first %d lines are identical; the flow field has %d EXTRA "+
			"line(s) the fixture does not have, beginning at line %d:\n  got:  %s",
			n, len(g)-len(w), n+1, g[n])
	}
	if len(w) > len(g) {
		return fmt.Sprintf("the first %d lines are identical; the flow field is MISSING the "+
			"fixture's last %d line(s), beginning at line %d:\n  want: %s",
			n, len(w)-len(g), n+1, w[n])
	}
	return fmt.Sprintf("every logical line matches, so the two differ only in a line "+
		"separator or trailing text:\n  got:  %q\n  want: %q", got, want)
}

// TestTheCardActuallyRendersTheFlowItCarries is fix round 4, item 2 — and
// it is the first guard in this task to ask anything about the CARD rather
// than about the TEXT of the flow field. Every guard rounds 1-3 built,
// the verbatim fixture included, reads `cmd.flow` as a string; none of
// them says the card USES it. So deleting one line — the `flowHtml +`
// operand in createCmdCard's `card.innerHTML` concatenation — left the
// whole `./static/`, `./docs/` and `./scripts/...` suites green while the
// persist card rendered NO DIAGRAM AT ALL: renderCardFlow's
// `querySelector` returns null, the function early-returns silently, and
// the deliverable is gone from the medium this task is named for.
// static/reachable_test.go already states the principle: "A capability
// nobody can invoke is indistinguishable from one that does not exist."
//
// Three things, all read out of graph.gohtml's own source:
//
//  1. `flowHtml` is an operand of the `card.innerHTML` concatenation —
//     the holder reaches the DOM at all.
//  2. createCmdCard calls renderCardFlow(card) — something turns the
//     holder into a diagram rather than leaving escaped source in a div.
//  3. The class tokens createCmdCard puts ON the holder are EXACTLY the
//     ones renderCardFlow's selector asks FOR. These are two hand-written
//     literals in two functions ~45 lines apart, and a rename on either
//     side alone reproduces the same silent early-return — so the
//     producer is read, the consumer is read, and they are compared,
//     rather than both being hardcoded a third time in here.
//
// LIMIT, stated rather than implied: this reads source text, so it proves
// the wiring exists, not that a browser paints a diagram. The repository
// has a real headless-Chrome harness (newDockBrowser, static/
// dock_browser_test.go) that could render the card and query
// `.cmd-card-flow-diagram.mermaid` on the live DOM — it skips under
// -short and wherever no Chrome is installed, so it would be a guard that
// disappears silently on the machines most likely to need it. The
// source-level version always runs; the stronger one is named here so the
// choice is visible.
func TestTheCardActuallyRendersTheFlowItCarries(t *testing.T) {
	create := pmFunctionBody(t, "createCmdCard")
	render := pmFunctionBody(t, "renderCardFlow")

	// 1. The innerHTML concatenation, as a statement: from the
	// `card.innerHTML` line to the first line ending in `;`.
	lines := strings.Split(create, "\n")
	start := -1
	for i, l := range lines {
		if strings.Contains(l, "card.innerHTML") {
			start = i
			break
		}
	}
	if start < 0 {
		t.Fatal("createCmdCard no longer assigns card.innerHTML — this guard's own " +
			"extraction is blind, not the card actually being built some other way")
	}
	end := start
	for end < len(lines) && !strings.HasSuffix(strings.TrimRight(lines[end], " \t"), ";") {
		end++
	}
	if end >= len(lines) {
		t.Fatal("createCmdCard's card.innerHTML assignment is never terminated — this " +
			"guard's own statement extraction is blind")
	}
	stmt := strings.Join(lines[start:end+1], "\n")
	if !strings.Contains(stmt, "flowHtml") {
		t.Errorf("createCmdCard builds flowHtml from cmd.flow and then does NOT concatenate "+
			"it into card.innerHTML, so the Workflow diagram never reaches the card's DOM at "+
			"all — renderCardFlow's querySelector returns null and it early-returns in "+
			"silence, which is exactly how deleting one line removed this task's deliverable "+
			"from the console with every text-reading guard still green:\n%s", stmt)
	}

	// 2. Something renders it.
	if !strings.Contains(create, "renderCardFlow(card)") {
		t.Error("createCmdCard never calls renderCardFlow(card), so the holder is appended " +
			"with escaped Mermaid source in it and nothing ever turns that source into a " +
			"diagram")
	}

	// 3. The classes written and the classes queried are the same set.
	sel := regexp.MustCompile(`card\.querySelector\('([^']*)'\)`).FindStringSubmatch(render)
	if sel == nil {
		t.Fatal("renderCardFlow no longer looks its holder up with card.querySelector('...') " +
			"— this guard can no longer read which classes it requires")
	}
	wantTokens := strings.Split(strings.TrimPrefix(sel[1], "."), ".")
	flowBlock := create
	if i := strings.Index(flowBlock, "let flowHtml"); i >= 0 {
		flowBlock = flowBlock[i:]
	}
	if j := strings.Index(flowBlock, "card.innerHTML"); j >= 0 {
		flowBlock = flowBlock[:j]
	}
	found := false
	for _, m := range regexp.MustCompile(`class="([^"]*)"`).FindAllStringSubmatch(flowBlock, -1) {
		if pmSameTokenSet(strings.Fields(m[1]), wantTokens) {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("renderCardFlow looks the diagram holder up as %q, but the flowHtml block in "+
			"createCmdCard builds no element whose class list is exactly %v — the two are "+
			"hand-written literals ~45 lines apart and a rename on either side alone makes "+
			"querySelector return null, which renderCardFlow handles by returning silently:\n%s",
			sel[1], wantTokens, flowBlock)
	}
}

// pmSameTokenSet reports whether two class-token lists hold the same set,
// order-independent (a CSS class list is a set; `querySelector`'s compound
// selector `.a.b` matches `class="b a"` just as well).
func pmSameTokenSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	seen := map[string]bool{}
	for _, s := range a {
		seen[s] = true
	}
	for _, s := range b {
		if !seen[s] {
			return false
		}
	}
	return true
}

// TestPersistCommandFlowAttributesTheMarkerToDiscoverNotScan is fix round
// 1's M2 guard. `scan` is the implant-side verb that returns the marker's
// raw bytes (the persist commandRegistry entry's own desc says
// "probe/status/apply/revert/verify/probe-locator/scan/facts remain the
// older, IMPLANT-SIDE verbs"); the console-side comparison against
// Marker(engagementKey, techniqueID, target) happens in `persist discover`
// (pkg/persist/discover.go). The diagram must attribute the read-back to
// the side that actually judges it.
//
// FIX ROUND 2, "also worth one line each": banning the bare substring
// "scan" would fail with a misdiagnosed message ("blaming implant-side
// verb attribution") the day this diagram, or any future one in the same
// file, legitimately mentions e.g. `dylibscan` for an unrelated reason.
// Narrowed to the literal two-word phrase that was the actual mistake
// ("persist scan"), not the bare word.
//
// FIX ROUND 3, item 6: narrowing to "persist scan" made the negative half
// INERT — the diagram would never contain that exact two-word phrase, so
// it can no longer fail for the stated reason at all. The property this
// test is named for is now carried in TWO independent places: the
// positive "discover" check directly below, and — scoped specifically to
// the marker's OWN dashed edges, not the whole flow string — a check that
// neither of them names "scan". pmDashedEdgeLines extracts exactly the
// lines this diagram marks as "read back later, off the loader's chain"
// (its own `-.->` convention), so a future, unrelated, legitimate mention
// of `dylibscan` elsewhere in the diagram cannot trip this check — only a
// rewording of the marker edges themselves can.
func TestPersistCommandFlowAttributesTheMarkerToDiscoverNotScan(t *testing.T) {
	flow := pmCommandFlow(t, "persist")
	if !strings.Contains(flow, "discover") {
		t.Errorf("persist's flow diagram does not name persist discover as the marker's "+
			"console-side reader: %s", flow)
	}
	dashed := pmDashedEdgeLines(flow)
	if len(dashed) == 0 {
		t.Fatal("this guard's own dashed-edge extraction found no \"-.->\" lines in persist's " +
			"flow — the guard is blind, not the diagram actually lacking a marker branch")
	}
	for _, line := range dashed {
		if strings.Contains(line, "scan") {
			t.Errorf("persist's flow diagram's marker edge names \"scan\", but scan is the "+
				"IMPLANT-SIDE verb (persist's own desc); the console-side comparison is "+
				"persist discover (pkg/persist/discover.go): %s", line)
		}
	}
}

// pmDashedEdgeLines returns every statement in a Mermaid flow source using
// a dashed edge (`-.->`) — this diagram's own convention for "read back
// later by a side channel, not part of the chain the loader walks" (the
// marker branches). A scoped extraction, not a whole-flow substring check
// — see TestPersistCommandFlowAttributesTheMarkerToDiscoverNotScan's own
// doc comment for why the whole-flow version went inert.
func pmDashedEdgeLines(flow string) []string {
	var out []string
	for _, line := range strings.Split(flow, `\n`) {
		if strings.Contains(line, "-.->") {
			out = append(out, line)
		}
	}
	return out
}

// flowFieldExtractRe mirrors the Node-side regex below byte for byte, used
// only as this guard's OWN blind-check: if the two disagree on how many
// `flow:` fields exist, the Node extraction (and therefore the parse
// check) is not looking at what this count says it should be.
const pmFlowFieldMarker = "flow: `"

// pmCountFlowFieldMarkers is the independent, dependency-free count this
// guard cross-checks the Node-side extraction against — the same
// "a guard with a zero-result escape hatch is blind, not confirming an
// empty set" discipline persistParseStringSliceLiteral (docs/
// doccontract_test.go) already applies to its own slice-literal parse.
func pmCountFlowFieldMarkers(page string) int {
	return strings.Count(page, pmFlowFieldMarker)
}

// pmMermaidCheckResult is one `flow:` field's outcome from the Node script
// below.
type pmMermaidCheckResult struct {
	Index int    `json:"index"`
	OK    bool   `json:"ok"`
	Stage string `json:"stage"`
	Error string `json:"error"`
	Flow  string `json:"flow"`
}

// pmMermaidVersionRe extracts the pinned Mermaid version from the exact
// CDN <script src> tag the console loads
// (static/graph.gohtml: `<script src="https://cdn.jsdelivr.net/npm/mermaid@<version>/dist/mermaid.min.js">`).
//
// FIX ROUND 2: the version used to be the literal "10.9.1", hardcoded in
// five places in this file and never read from the page at all. The
// re-reviewer changed graph.gohtml's own <script src> to mermaid@11.4.0
// and this guard kept installing and parsing against 10.9.1 — a DIFFERENT
// grammar than the one the browser actually loads — and passed, silently.
// That is the exact same hardcoded-literal shape fix round 1's Important 4
// found in the catalogue names, reproduced inside the very test written to
// fix round 1's Critical 2.
var pmMermaidVersionRe = regexp.MustCompile(`mermaid@([0-9][0-9.]*)/dist/mermaid\.min\.js`)

// pmMermaidVersionFromPage returns the version graph.gohtml pins, or fails
// (this guard going blind to its own version is not a skip-worthy
// environment limit — it is a defect in the guard itself).
func pmMermaidVersionFromPage(t *testing.T, page string) string {
	t.Helper()
	m := pmMermaidVersionRe.FindStringSubmatch(page)
	if m == nil {
		t.Fatal("could not find a pinned mermaid@<version> CDN <script src> in graph.gohtml — " +
			"this guard's own version extraction is blind, not the page actually carrying none")
	}
	return m[1]
}

// pmMermaidCheckScript extracts every flow field's contents (the text
// between the backticks after "flow: ") from the page passed as argv[1],
// decodes each exactly as a browser's own JS engine would evaluate the
// surrounding template literal (`new Function` on the identical
// backtick-quoted source — not a hand-rolled escape decoder that could
// itself drift from real JS semantics), and runs the REAL mermaid parser
// — whichever version pmMermaidVersionFromPage read out of graph.gohtml's
// own <script src>, installed by the caller into pmMermaidCacheDir(version)
// — over the decoded text. jsdom supplies the minimal window/document
// mermaid.parse touches even for a pure syntax check (verified: without
// it, mermaid.parse throws "document is not defined" before ever reaching
// the grammar).
const pmMermaidCheckScript = `
import fs from 'node:fs';
import { JSDOM } from 'jsdom';

const page = fs.readFileSync(process.argv[2], 'utf8');
const re = /flow:\s*` + "`" + `([\s\S]*?)` + "`" + `/g;
const raws = [];
let m;
while ((m = re.exec(page))) raws.push(m[1]);

const dom = new JSDOM('<!DOCTYPE html><div id="holder"></div>');
globalThis.window = dom.window;
globalThis.document = dom.window.document;

const mermaid = (await import('mermaid')).default;
mermaid.initialize({ startOnLoad: false, securityLevel: 'strict', theme: 'dark' });

const results = [];
for (let i = 0; i < raws.length; i++) {
  let flow;
  try {
    flow = new Function('return ` + "`" + `' + raws[i] + '` + "`" + `')();
  } catch (e) {
    results.push({ index: i, ok: false, stage: 'decode', error: String(e.message || e) });
    continue;
  }
  try {
    await mermaid.parse(flow);
    results.push({ index: i, ok: true, stage: '', error: '', flow: '' });
  } catch (e) {
    results.push({ index: i, ok: false, stage: 'parse', error: String(e.message || e), flow });
  }
}
process.stdout.write(JSON.stringify(results));
`

// pmMermaidCacheDir is a stable, reusable location OUTSIDE this repo for
// the npm-installed mermaid + jsdom this check needs to call the real
// parser, named for the EXACT version pmMermaidVersionFromPage read out of
// graph.gohtml (fix round 2 — see pmMermaidVersionRe's own doc comment for
// why this can no longer be a fixed literal). Deliberately not vendored
// into the repo: design doc §5 says "No charting library. Nothing gets
// vendored" — mermaid is CDN-loaded for the operator's own browser only.
// This is a TEST-TIME syntax check, installed into the OS temp directory,
// not a shipped dependency; reused across runs so repeat `go test`
// invocations do not re-fetch anything already present — and a version
// bump in graph.gohtml lands in a FRESH cache dir rather than silently
// reusing a stale install for the old version.
func pmMermaidCacheDir(version string) string {
	return filepath.Join(os.TempDir(), "raccoons-den-mermaid-parse-check-"+version)
}

// pmNpmContentDefectRe matches npm's own distinguishing signal for "the
// requested package version does not exist on the registry" (confirmed
// against a real `npm install mermaid@10.9.199`: "npm error code ETARGET"
// / "npm error notarget No matching version found for ..."). Fix round 3,
// item 4: this is the SAME "wrong diagnosis waiting to happen" shape
// item 6 named for the bare "scan" ban — a page pinning a version that
// does not exist on the CDN is a DEFECT IN THE PAGE (every diagram would
// 404 and fall back silently in a real browser), not an unreachable
// registry, and conflating the two reported a real content defect as
// "environment limit — not a content failure" with a SKIP.
//
// FIX ROUND 4, item 4, recorded limit: this regex reads npm's signal, and
// npm says ETARGET/notarget for TWO different situations it does not
// distinguish — a version that genuinely does not exist (a page defect)
// and a reachable but INCOMPLETE registry, e.g. a corporate mirror that
// simply does not carry the pinned version. On such a mirror this guard
// `Fatal`s and reports a real environment limit as a defect in the page.
// Narrowing it further would need a second source of truth for "does
// this version exist upstream" — a network call to the public registry,
// which is exactly what an air-gapped or mirrored machine cannot make —
// so the misdiagnosis is accepted here and stated rather than hidden.
var pmNpmContentDefectRe = regexp.MustCompile(`(?i)ETARGET|notarget|No matching version found`)

// pmInstalledMermaidVersion reads the version the installed mermaid
// package ACTUALLY declares (node_modules/mermaid/package.json's own
// "version" field), rather than trusting that asking npm for a specific
// version produced it. Fix round 2's fail-not-skip half: a stale or
// otherwise wrong package sitting in a version-named cache directory is a
// disagreement THIS GUARD can resolve for itself by reading the file that
// is already on disk — it is not an environment limit like a missing
// `node`/`npm` or an unreachable registry, so a mismatch found here must
// fail the test, never skip it.
func pmInstalledMermaidVersion(dir string) (string, error) {
	b, err := os.ReadFile(filepath.Join(dir, "node_modules", "mermaid", "package.json"))
	if err != nil {
		return "", err
	}
	var pkg struct {
		Version string `json:"version"`
	}
	if err := json.Unmarshal(b, &pkg); err != nil {
		return "", err
	}
	if pkg.Version == "" {
		return "", fmt.Errorf("node_modules/mermaid/package.json has no \"version\" field")
	}
	return pkg.Version, nil
}

// pmEnsureMermaidParser npm-installs mermaid@<version> (whichever version
// graph.gohtml's own <script src> currently pins — never a literal, fix
// round 2) and jsdom into pmMermaidCacheDir(version), reusing an existing
// install. Returns "" on success or a skip reason — missing node, missing
// npm, or no reachable registry are environment limits, never a content
// failure, the same posture this codebase already gives
// ErrZigNotFound/ErrClangNotFound/pandoc. A version MISMATCH between what
// was asked for and what is actually installed is different: that is
// verified, not trusted, and FAILS the test outright (see
// pmInstalledMermaidVersion).
//
// FIX ROUND 3, item 4, three residuals:
//
//  1. `npm` used to be required even on a fully warm cache
//     (exec.LookPath("npm") ran BEFORE the cache check) — a machine with
//     a complete, correct node_modules/mermaid+jsdom for this exact
//     version lost the guard the moment npm left PATH, for no reason:
//     nothing was ever going to be installed. npm is now looked up only
//     inside the needInstall branch.
//  2. A page pinning a NONEXISTENT version (e.g. a typo'd
//     "mermaid@10.9.199") used to report "environment limit — no
//     network/registry reachable … not a content failure" and SKIP.
//     That is backwards: a version that does not exist on the CDN is a
//     defect in the page itself (every real browser would 404 the
//     script and fall back silently) — pmNpmContentDefectRe distinguishes
//     npm's own ETARGET/notarget signal from an actually-unreachable
//     registry, and a content defect now FAILS.
//  3. An unreadable node_modules/mermaid/package.json AFTER npm reported
//     a successful install used to return a skip reason. A successful
//     install with nothing readable afterward is this guard's own
//     integrity failure, not an environment limit — it now FAILS.
//
// FIX ROUND 4, item 4: residual 3's fail-not-skip was asked for after a
// SUCCESSFUL INSTALL, and was applied to the cache-hit path too — where
// nothing was installed this run, so "a successful install with nothing
// readable afterward" is simply false. Verified by moving the cached
// package.json aside on a warm cache: the guard `Fatal`ed and called a
// pruned OS temp directory a content/integrity defect, which turns a
// plain `go test ./...` red after any temp-dir cleaner or interrupted
// earlier install. The cache is this guard's own scratch space, not part
// of the deliverable: an incomplete one is now treated as a STALE CACHE
// — re-installed once into the same directory, and skipped (environment
// limit) if that re-install cannot reach a registry. Only an install
// that REPORTED SUCCESS and still left nothing readable fails.
func pmEnsureMermaidParser(t *testing.T, version string) string {
	t.Helper()
	if _, err := exec.LookPath("node"); err != nil {
		return "node not on PATH"
	}
	dir := pmMermaidCacheDir(version)
	mermaidDir := filepath.Join(dir, "node_modules", "mermaid")
	jsdomDir := filepath.Join(dir, "node_modules", "jsdom")
	needInstall := true
	if st, err := os.Stat(mermaidDir); err == nil && st.IsDir() {
		if st2, err2 := os.Stat(jsdomDir); err2 == nil && st2.IsDir() {
			needInstall = false
		}
	}
	installed := false
	if needInstall {
		if reason := pmNpmInstallMermaid(t, dir, version); reason != "" {
			return reason
		}
		installed = true
	}

	got, err := pmInstalledMermaidVersion(dir)
	if err != nil && !installed {
		// Cache hit, nothing readable: the directory this guard created
		// on an earlier run has been pruned or truncated underneath it.
		// Nothing was installed this run, so there is no "successful
		// install" to contradict and nothing in the repository is
		// defective — re-install once, and treat a registry we cannot
		// reach exactly as the cold-cache path does.
		if reason := pmNpmInstallMermaid(t, dir, version); reason != "" {
			return fmt.Sprintf("the cached mermaid@%s under %s is incomplete (%v) and could "+
				"not be re-installed: %s", version, dir, err, reason)
		}
		installed = true
		got, err = pmInstalledMermaidVersion(dir)
	}
	if err != nil {
		t.Fatalf("npm reported a SUCCESSFUL install of mermaid@%s under %s in this very run, "+
			"but its package.json could not be read afterward (%v) — a successful install "+
			"with nothing readable afterward is a content/integrity defect, not an "+
			"environment limit (a merely pruned cache is re-installed above, not reported "+
			"here)", version, dir, err)
	}
	if got != version {
		t.Fatalf("node_modules/mermaid/package.json under %s reports version %q, but "+
			"graph.gohtml's own <script src> pins mermaid@%s — this guard would be parsing "+
			"with a DIFFERENT grammar than the one the browser actually loads, which is "+
			"exactly the defect fix round 2 found (version hardcoded instead of read, trusted "+
			"instead of verified)", dir, got, version)
	}
	return ""
}

// pmNpmInstallMermaid runs the one `npm install` both of
// pmEnsureMermaidParser's paths need — the cold cache and fix round 4's
// re-install of a pruned one. Returns "" on success or a skip reason
// (missing npm, unreachable registry); a version that does not exist on
// the registry is a defect in the page and fails outright, see
// pmNpmContentDefectRe.
func pmNpmInstallMermaid(t *testing.T, dir, version string) string {
	t.Helper()
	npm, err := exec.LookPath("npm")
	if err != nil {
		return "npm not on PATH"
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Sprintf("could not create %s: %v", dir, err)
	}
	cmd := exec.Command(npm, "install", "--no-audit", "--no-fund", "--no-save", "mermaid@"+version, "jsdom")
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		if pmNpmContentDefectRe.Match(out) {
			t.Fatalf("npm install mermaid@%s failed because that version does not exist on "+
				"the registry — graph.gohtml's own <script src> pins a version that would "+
				"404 in a real browser and silently fall back, which is a DEFECT IN THE "+
				"PAGE, not an environment limit:\n%s", version, out)
		}
		return fmt.Sprintf("npm install mermaid@%s+jsdom failed (environment limit — no "+
			"network/registry reachable from this machine, not a content failure): %v\n%s", version, err, out)
	}
	return ""
}

// TestEveryCommandFlowFieldIsValidMermaid is fix round 1's Critical 2 guard
// (half 1 of 2): the real mermaid.parse, over EVERY `flow:` field in
// graph.gohtml, not just persist's. `renderCardFlow` (graph.gohtml)
// degrades SILENTLY to the `mermaid-failed` code-block fallback on any
// parse error, and the wiki's pandoc-rendered `<pre class="mermaid">` does
// the identical silent thing — an unparseable diagram fails invisibly in
// both media with nothing before this guard to catch it. The reviewer's
// own falsification (syntactically invalid Mermaid, shipped alongside a
// reversed chain and a deleted terminal node) passed the keyword-only
// guard this replaces; it cannot pass a real parse.
//
// FIX ROUND 2: this guard's availability depends on `npm install` reaching
// a registry, one step beyond the bare `node`-on-PATH dependency the
// original finding sanctioned — on a network-less machine, a plain
// `go test ./...` loses this guard with the word "ok", and with no CI on
// this repository, nothing else repeats the check. Recorded, not fixed:
// narrowing this guard to skip network entirely would mean hand-rolling a
// second Mermaid grammar to check against, which is the exact "guard
// parsing with a different grammar than the browser loads" defect this
// round exists to close, in a new place. The version-mismatch half of
// that same defect (a stale/wrong cached install, independent of
// network) IS fixed below, and FAILS rather than skips.
func TestEveryCommandFlowFieldIsValidMermaid(t *testing.T) {
	page := string(GraphHTML)
	version := pmMermaidVersionFromPage(t, page)

	if reason := pmEnsureMermaidParser(t, version); reason != "" {
		t.Skip("cannot obtain a real Mermaid parser for this check: " + reason)
	}
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not on PATH")
	}

	wantCount := pmCountFlowFieldMarkers(page)
	if wantCount == 0 {
		t.Fatal("this guard's own marker count found zero `flow:` fields in graph.gohtml — " +
			"the guard is blind, not the page actually carrying none (persist's alone proves " +
			"otherwise)")
	}

	dir := pmMermaidCacheDir(version)
	scriptPath := filepath.Join(dir, "check.mjs")
	if err := os.WriteFile(scriptPath, []byte(pmMermaidCheckScript), 0o644); err != nil {
		t.Fatalf("writing the Node check script: %v", err)
	}
	pagePath := filepath.Join(t.TempDir(), "graph.gohtml")
	if err := os.WriteFile(pagePath, []byte(page), 0o644); err != nil {
		t.Fatalf("writing a copy of the page for Node to read: %v", err)
	}

	cmd := exec.Command(node, scriptPath, pagePath)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("node %s failed: %v\n%s", scriptPath, err, out)
	}

	var results []pmMermaidCheckResult
	if err := json.Unmarshal(out, &results); err != nil {
		t.Fatalf("could not parse the Node check's JSON output: %v\nraw: %s", err, out)
	}
	if len(results) != wantCount {
		t.Fatalf("the Node-side regex extracted %d `flow:` fields but this guard's own marker "+
			"count found %d — the extraction is blind to some shape, not the count actually "+
			"differing", len(results), wantCount)
	}
	for _, r := range results {
		if !r.OK {
			t.Errorf("flow field #%d failed at the %s stage: %s\nflow: %s", r.Index, r.Stage, r.Error, r.Flow)
		}
	}
}
