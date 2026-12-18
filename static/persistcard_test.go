package static

// Task 11: the persistence card SHELL — markup, chrome, menu entry, and the
// banner that does not lie. No fetch, no /api/exec call, no catalogue/ledger
// rendering lives here; that is Tasks 12-14. These tests only check that the
// shell exists, is wired into the window dock, sets its own width, and that
// the one named anti-goal of the whole design — "a card that claims
// locality" (proof item 11) — does not happen.

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"internal/sync-mesh/pkg/persist"
)

// pcCardTag returns the #pc-card opening tag so its attributes (style=...)
// can be inspected without the rest of the card's markup getting in the way.
func pcCardTag(t *testing.T) string {
	t.Helper()
	page := string(GraphHTML)
	i := strings.Index(page, `id="pc-card"`)
	if i < 0 {
		t.Fatal(`no id="pc-card" in the page`)
	}
	start := strings.LastIndex(page[:i], "<div")
	if start < 0 {
		t.Fatal("could not find the opening <div for #pc-card")
	}
	end := strings.Index(page[start:], ">")
	if end < 0 {
		t.Fatal("unterminated #pc-card opening tag")
	}
	return page[start : start+end+1]
}

// pcBanner returns the markup of the card's own banner (#pc-banner), the
// thing TestPersistCardBannerDoesNotClaimLocality is about.
//
// Bounded on the NEXT id="..." rather than the first "</div>": the banner's
// prose today nests only <b>/<code> tags, none of which carry an id, so the
// first "</div>" happens to close the banner correctly — but that is an
// assumption about today's markup, not a guarantee. A future edit that wraps
// part of the banner's own text in a plain <div> (no id) would end this
// region at THAT div's close and let wording added after it escape every
// check below — the same way static/toolsmenu_test.go's extraction once
// silently counted 17 of 18 tools with no failure. Scanning for the next
// id="..." instead means the region only ever shrinks when it hits another
// element that is itself identifiable (today, #pc-body), which fails loud
// rather than silently narrowing.
func pcBanner(t *testing.T) string {
	t.Helper()
	page := string(GraphHTML)
	i := strings.Index(page, `id="pc-banner"`)
	if i < 0 {
		t.Fatal(`no id="pc-banner" in the page`)
	}
	start := strings.LastIndex(page[:i], "<div")
	if start < 0 {
		t.Fatal("could not find the opening <div for #pc-banner")
	}
	afterOwnID := i + len(`id="pc-banner"`)
	next := strings.Index(page[afterOwnID:], `id="`)
	if next < 0 {
		t.Fatal("could not find the element after #pc-banner to bound it")
	}
	return page[start : afterOwnID+next]
}

// Proof item 11 of the spine spec: "A card that claims locality. Initial
// Access carries 'Local only — nothing egresses.' This card does the
// opposite: it mutates a third-party host through the selected peer." The
// banner must carry NONE of the three phrasings Initial Access uses for its
// (true, for IA) local-only posture, and it MUST name the selected peer as
// the path this card acts through.
//
// Scoped to the BANNER, deliberately: this is the surface that has to
// STATE the posture, so it checks both halves — the absent claim and the
// present peer. TestPersistCardNeverClaimsLocality (bottom of this file,
// added by plan 2's task 7) is the wider half of the same guard: the
// absent claim alone, over the card's whole markup and JS, where there is
// no peer sentence to require. Its own comment names
// static/vscodeexttab_test.go's TestIACardStillClaimsLocality as the
// deliberate inverse of both.
func TestPersistCardBannerDoesNotClaimLocality(t *testing.T) {
	banner := pcBanner(t)
	low := strings.ToLower(banner)

	for _, bad := range []string{"nothing egresses", "local only", "no peer is contacted"} {
		if strings.Contains(low, bad) {
			t.Errorf("the persistence banner still carries %q — that is Initial Access's "+
				"local-only wording, and this card is the opposite of it: %s", bad, banner)
		}
	}

	if !strings.Contains(low, "selected peer") {
		t.Errorf("the banner does not name the selected peer as the path this card acts "+
			"through: %s", banner)
	}
	// It also has to say WHAT happens through that peer: a third-party host is
	// mutated, not merely "contacted" in the abstract.
	if !strings.Contains(low, "third-party") {
		t.Errorf("the banner does not say it acts on a THIRD-PARTY host: %s", banner)
	}
}

// DOCK_WINDOWS is what dockInit() walks to inject a minimise button into every
// registered card's header. A card absent from it is, per cardchrome_browser_
// test.go's own history (the AD Breaker card), "a panel with an ×" and nothing
// more: no minimise, no restore, no window chrome at all.
func TestPersistCardIsRegisteredForWindowChrome(t *testing.T) {
	page := string(GraphHTML)

	i := strings.Index(page, "const DOCK_WINDOWS = [")
	if i < 0 {
		t.Fatal("no DOCK_WINDOWS registry in the page")
	}
	j := strings.Index(page[i:], "\n];")
	if j < 0 {
		t.Fatal("could not find the end of DOCK_WINDOWS")
	}
	reg := page[i : i+j]

	k := strings.Index(reg, `id: 'pc-card'`)
	if k < 0 {
		t.Fatal("'pc-card' is not registered in DOCK_WINDOWS")
	}
	row := reg[k:]
	if e := strings.Index(row, "\n"); e >= 0 {
		row = row[:e]
	}
	if !strings.Contains(row, "open:") || !strings.Contains(row, "function () {") {
		t.Errorf("pc-card's DOCK_WINDOWS row has no open() function, so dockInit()'s "+
			"minimise chip would have nothing to call to bring it back: %s", row)
	}
	// Not just AN open function — THIS card's own opener. Asserting only
	// "some function" would pass just as well if the row opened the wrong
	// card entirely.
	if !strings.Contains(row, "openPersistCard()") {
		t.Errorf("pc-card's DOCK_WINDOWS row does not call openPersistCard(), so the "+
			"minimise chip would reopen the wrong card: %s", row)
	}
}

// The "In · foothold" heading's tooltip has, until this task, named persistence
// among the phases it covers while admitting "its card is still to come" — a
// true statement right up until this task ships the card and leaves the
// sentence unchanged, which turns it into the interface lying in the OTHER
// direction.
func TestFootholdTooltipNoLongerSaysTheCardIsToCome(t *testing.T) {
	page := string(GraphHTML)

	i := strings.Index(page, `id="tools-menu"`)
	if i < 0 {
		t.Fatal("no Tools menu in the page")
	}
	j := strings.Index(page[i:], `id="crackcoon-btn"`)
	if j < 0 {
		t.Fatal("could not find the end of the Tools menu")
	}
	block := page[i : i+j]

	hi := strings.Index(block, `class="hdr-menu-head"`)
	if hi < 0 {
		t.Fatal(`no "In · foothold" heading found`)
	}
	tagStart := strings.LastIndex(block[:hi], "<div")
	if tagStart < 0 {
		t.Fatal(`could not find the opening <div for the "In · foothold" heading`)
	}
	tagEnd := strings.Index(block[tagStart:], ">")
	if tagEnd < 0 {
		t.Fatal(`unterminated "In · foothold" heading tag`)
	}
	heading := block[tagStart : tagStart+tagEnd+1]

	if strings.Contains(heading, "its card is still to come") {
		t.Errorf("the In · foothold tooltip still says the persistence card is still to "+
			"come, even though it now ships: %s", heading)
	}
	if !strings.Contains(heading, "persistence") {
		t.Errorf(`the "In" heading no longer names persistence among its phases: %s`, heading)
	}
	// The distinguishing words of the REWRITE, not just "Persistence" — that
	// word was already present in the stale clause ("Persistence itself runs
	// from the console terminal…"), so asserting it alone would pass on the
	// unrewritten text too. M-2's own fix: the clause now names the card AND
	// the terminal as two ways to reach the SAME lifecycle, rather than
	// describing the terminal alone and leaving the card as an afterthought.
	if !strings.Contains(heading, "its own card") {
		t.Errorf("the tooltip's clause does not point at the Persistence card as a real way "+
			"to reach persistence (M-2): %s", heading)
	}
}

// .vc-card defaults to 860×600 (TestPersistCardSetsItsOwnWidth's own name says
// what that cannot hold): three columns side by side need the widest shell
// this console has, the one #ad-card already uses.
func TestPersistCardSetsItsOwnWidth(t *testing.T) {
	tag := pcCardTag(t)
	if !strings.Contains(tag, `style="width:1320px;height:820px"`) {
		t.Errorf("#pc-card does not set style=\"width:1320px;height:820px\" inline, so it "+
			"would fall back to .vc-card's 860×600 default, which cannot hold three "+
			"columns: %s", tag)
	}
}

// The × promises "Close (Esc)". Modeled on static/pretextcard_test.go's and
// static/hookcard_test.go's own guard for the identical claim: the global
// Escape handler is an explicit per-card chain with no generic ".vc-card.open"
// fallback, so a card can carry the "(Esc)" promise on its × and still never
// be reachable by the key — exactly the "interface says something that is not
// true of what shipped" defect class this task exists to prevent.
func TestPersistCardEscClosesIt(t *testing.T) {
	page := string(GraphHTML)
	if !strings.Contains(page, "closePersistCard(); e.stopPropagation(); return;") {
		t.Error(`the × claims "Close (Esc)" but Esc does not close the card`)
	}
}

// ─────────────────────────────────────────────────────────────────────────
// Task 12: the catalogue column — OS tabs and three-state feasibility.
// ─────────────────────────────────────────────────────────────────────────

// pcDivTagRe matches every <div ...> open tag or </div> close tag, used by
// pcBalancedDivBlock to find the one that actually closes a given element.
var pcDivTagRe = regexp.MustCompile(`(?i)<div\b[^>]*>|</div\s*>`)

// pcBalancedDivBlock returns the full element whose opening <div ...> tag
// carries attr (e.g. `id="pc-card"`), matched by DIV NESTING DEPTH rather
// than by scanning forward for the next id="...".
//
// #pc-card nests many of its OWN ids (pc-banner, pc-body, pc-col-catalogue,
// pc-os-tabs, ...), so a next-id scan would stop at the very first one —
// static/toolsmenu_test.go's own history names the shape exactly ("17 of 18
// counted, no failure"): a region-finder that silently narrows to less than
// the real element is worse than no test, because it still reports green.
// Depth-matching instead only ever stops where the markup itself closes this
// element, so a future edit that adds MORE nested ids only makes the region
// grow, never silently shrink.
func pcBalancedDivBlock(t *testing.T, page, attr string) string {
	t.Helper()
	i := strings.Index(page, attr)
	if i < 0 {
		t.Fatalf("no %s in the page", attr)
	}
	start := strings.LastIndex(page[:i], "<div")
	if start < 0 {
		t.Fatalf("could not find the opening <div for %s", attr)
	}
	depth := 0
	for _, m := range pcDivTagRe.FindAllStringIndex(page[start:], -1) {
		tok := page[start+m[0] : start+m[1]]
		if strings.HasPrefix(strings.ToLower(tok), "<div") {
			depth++
		} else {
			depth--
		}
		if depth == 0 {
			return page[start : start+m[1]]
		}
	}
	t.Fatalf("%s's opening <div never returns to nesting depth 0 — the markup is malformed", attr)
	return ""
}

// pcCardJS isolates the catalogue column's own JS, bounded by two markers:
// the comment this task adds right before its first declaration, and the
// Teams External Phishing card's section comment that was already the very
// next thing in the file before this task touched it. Either marker going
// missing is a t.Fatal, not a silently narrower region — the same failure
// mode toolsmenu_test.go's own history warns about.
func pcCardJS(t *testing.T, page string) string {
	t.Helper()
	const startMarker = "// ══ Persistence card (Tools ▾) — catalogue column (Task 12) ══"
	const endMarker = "// ── Teams External Phishing card (Tools ▾)"
	start := strings.Index(page, startMarker)
	if start < 0 {
		t.Fatalf("the catalogue column's JS start marker is gone (%q)", startMarker)
	}
	end := strings.Index(page[start:], endMarker)
	if end < 0 {
		t.Fatalf("could not find the end of the catalogue column's JS (%q)", endMarker)
	}
	return page[start : start+end]
}

// Proof item 10's client half, and the anti-goal "a JavaScript copy of the
// catalogue": five separate surfaces once carried a stale `install, remove,
// status` verb list, and four of them were found one at a time before a
// structural guard was added. This is that guard for the catalogue column.
//
// Scoped to #pc-card's own markup and the catalogue column's own JS — NOT
// the whole page — because the page already carries several of these
// literals elsewhere on purpose: commandRegistry's `persist` entry
// describes `bashrc`/`zshrc` slot artefacts in prose, and that description
// is correct and is not this guard's to touch. A page-wide search would
// fail on code this task did not write; the two scoped regions above are
// what the card actually promises not to hardcode.
//
// RANGES OVER persist.Catalogue()'s OWN IDs AND FAMILIES, not a
// hand-written list of four. Plan 2's task 7 widened it to IDs: the
// hand-written list named the four Linux techniques that existed when it
// was written, so it could never have failed on a hardcoded
// `vscode-extension-linux` — and its sibling tests below lean on this guard
// to argue the three new rows needed no card code at all, which is only an
// argument if the guard actually covers them.
//
// The fix round added FAMILIES, because the review found the ID loop alone
// still blind to the likelier shape: a branch keyed on
// `t.family === 'vscode-extension'` names no ID at all and passed the
// ID-only version — demonstrated by planting exactly that branch in
// pcTechniqueRow and watching this test stay green.
//
// NARROWED, because the parenthetical this replaced overstated the reach of
// the family half: it said an ID-PREFIX branch is caught too, "since every
// ID in this catalogue is prefixed by or equal to its family's own name".
// That is false for four of the eleven IDs — systemd-user and
// systemd-system belong to family systemd-unit, bashrc and zshrc to family
// shell-profile, and none of the four shares a prefix with its family at
// all. What holds, and is all that is claimed here now: for the
// vscode-extension rows specifically (and the two proxy families), the
// family string IS an ID prefix, so a branch keyed on either shape is
// caught for them. A branch keyed on the prefix "systemd-" is caught by
// neither half of this guard, because "systemd-" is not an ID and not a
// family — named as the cheapest shape that still evades this test rather
// than papered over by a universal that is not true. That is the shape of
// the per-technique form branch the sibling count test caught instead, so
// the guard was relying on a neighbour to cover its own hole.
//
// THE JS HALF LOOKS FOR A QUOTED LITERAL, THE MARKUP HALF FOR THE BARE
// STRING, and the asymmetry is measured rather than stylistic. Adding
// families to a raw substring search over the JS went red immediately on
// two COMMENTS — "systemd-unit description field" in pcRenderForm's own
// prose, and "The vscode-extension family writes two from one apply" in
// pcRecordRow's — neither of which is a JavaScript copy of the catalogue;
// they are the documentation this house requires. A hardcoded catalogue
// fact in JS is, in every shape this card actually contains and every
// shape the planting experiments above used, a quoted string literal
// (`=== 'vscode-extension'`, `indexOf('vscode-extension')`), so that is
// what this half looks for, and the card carries NOT ONE such literal
// today. WHAT IT DOES NOT COVER, named rather than left inside an "always":
// two other JavaScript spellings of the same hardcoded fact carry no
// single- or double-quote around the string and so evade the JS half
// entirely — a REGEX literal (`/vscode-extension/.test(t.id)`) and a
// TEMPLATE literal (backtick-quoted). The measurement that motivated
// quoted-only is sound — a raw substring search goes red on two correct
// comments — but it motivates "not a raw substring search", not
// "quoted string literals are the only shape"; closing those two would
// mean matching three quote characters rather than two plus a regex
// delimiter whose own false-positive behaviour (a `/` in a URL, the
// kitgen bug below) is the reason this file distrusts naive scanning in
// the first place. Stripping comments first
// was the alternative and was rejected: a naive stripper eats real code
// (this plan's own kitgen YARA brace-check bug was exactly that, a `//`
// inside a URL string literal), and a string-aware stripper is more
// machinery than the quoted-literal check needs. The MARKUP half stays a
// bare-string search because a hand-written row's technique name can sit
// in element TEXT with no quotes around it at all (`<span>bashrc</span>`,
// which is what plan 1's original four-literal version caught) — measured
// clean: the card's markup contains none of the catalogue's ID or family
// strings in any form. No count here on purpose: the loop below ranges
// over persist.Catalogue(), so the quantifier the code enforces is "every
// one of them", and a number written beside it is one more thing that
// silently stops being true when a row lands. (It had: this said "the
// eight ID or family strings" when the catalogue already yielded more than
// eight, and the correction written in its place went stale too — the
// replacement figures were wrong by the time the vscode-extension rows
// landed. So the figures are gone rather than corrected a third time; the
// quantifier below is what holds. Guard B-2,
// docs/guardb_counts_test.go, is where a count about this catalogue is
// derived when one is actually load-bearing.)
//
// Ranging over the catalogue means a row or family added tomorrow is
// covered with no edit here, which is the same property
// TestOSTabsNameEveryPlatformTheCatalogueTypeKnows gets from
// persist.Platform and TestJSKnownKindsConstantMatchesTheKindType gets
// from persist.Kinds().
func TestCatalogueColumnHasNoTechniqueIdentifiersInTheMarkup(t *testing.T) {
	page := string(GraphHTML)
	markup := pcBalancedDivBlock(t, page, `id="pc-card"`)
	js := pcCardJS(t, page)
	cat := persist.Catalogue()
	if len(cat) < 4 {
		t.Fatalf("persist.Catalogue() has %d rows — too few for this guard to be checking "+
			"anything", len(cat))
	}
	// IDs and families both: an ID identifies one row, a family identifies
	// a whole set of them, and a hand-written branch can be keyed on
	// either. Deduplicated because several rows share a family.
	identifiers := map[string]string{}
	for _, tq := range cat {
		identifiers[tq.ID] = "technique id"
		identifiers[string(tq.Family)] = "family"
	}
	for forbidden, kind := range identifiers {
		if strings.Contains(markup, forbidden) {
			t.Errorf("#pc-card's markup contains the %s literal %q — a JavaScript copy of the "+
				"catalogue is the exact anti-goal this task exists to prevent; every "+
				"technique fact must come from persist catalogue --json", kind, forbidden)
		}
		for _, quoted := range []string{"'" + forbidden + "'", `"` + forbidden + `"`} {
			if strings.Contains(js, quoted) {
				t.Errorf("the persistence card's own JS contains the %s string literal %s — a "+
					"JavaScript copy of the catalogue is the exact anti-goal this task exists "+
					"to prevent; every technique fact must come from persist catalogue --json",
					kind, quoted)
			}
		}
	}
}

// Five tabs, parsed straight out of #pc-os-tabs, must match persist.Platform's
// five constants exactly — so adding a sixth platform to the catalogue type
// and forgetting its tab fails HERE, not as a silent gap an operator finds by
// noticing a technique with nowhere to show up.
func TestOSTabsNameEveryPlatformTheCatalogueTypeKnows(t *testing.T) {
	page := string(GraphHTML)
	block := pcBalancedDivBlock(t, page, `id="pc-os-tabs"`)

	got := map[string]bool{}
	for _, m := range regexp.MustCompile(`data-os="([a-z]+)"`).FindAllStringSubmatch(block, -1) {
		got[m[1]] = true
	}

	want := map[persist.Platform]bool{
		persist.PlatformLinux: true, persist.PlatformWindows: true, persist.PlatformDarwin: true,
		persist.PlatformKubernetes: true, persist.PlatformDocker: true,
	}
	if len(got) != len(want) {
		t.Fatalf("found %d OS tabs %v in #pc-os-tabs, want exactly %d matching persist.Platform's "+
			"own constants", len(got), got, len(want))
	}
	for p := range want {
		if !got[string(p)] {
			t.Errorf("no OS tab names platform %q — persist.Platform knows a platform this card's "+
				"tabs do not", p)
		}
	}
}

// C2's instruction, as a test: the probed-but-uncatalogued label says this
// host supports the technique and this tool cannot do it yet, and must NEVER
// say "plan 2" — those are OTHER PLATFORMS, not more Linux (the OS tabs'
// OWN zero-count labels are allowed to say "plan 2"; that is a different,
// true statement about a different thing, and this test is scoped to the
// one function responsible for the uncatalogued label specifically so the
// two cannot be confused with one another).
func TestProbedButUncataloguedLabelDoesNotMentionPlan2(t *testing.T) {
	page := string(GraphHTML)
	// I-4: the label text itself lives in pcUncataloguedLabel now (picked
	// from p.feasible rather than a fixed string pcUncataloguedRow used to
	// inline) — both functions are read so a future refactor that moves
	// the string again cannot silently drop it out of this guard's view.
	fn := extractJSFunc(t, page, "pcUncataloguedRow") + "\n" + extractJSFunc(t, page, "pcUncataloguedLabel")
	low := strings.ToLower(fn)
	if strings.Contains(low, "plan 2") {
		t.Errorf("the probed-but-uncatalogued label says %q — those are OTHER PLATFORMS, not "+
			"more Linux: %s", "plan 2", fn)
	}
	if !strings.Contains(low, "this host supports it") || !strings.Contains(low, "this tool cannot do it yet") {
		t.Errorf("the probed-but-uncatalogued row does not carry C2's own label: %s", fn)
	}
}

// I-4: pcUncataloguedRow used to print a FIXED label regardless of
// p.feasible, so a probe that found the technique infeasible on this very
// host (Feasible:false) still printed "this host supports it" right above
// its own contradicting reason. This pins all three states the wire can
// carry — true, false, and the reserved-but-unshipped null (Ruling
// R112) — against the REAL shipped pcUncataloguedLabel, run in node, so a
// future `if (p.feasible)` regression (which folds null into false) fails
// here rather than only in the catalogued-row test next to it.
func TestUncataloguedRowLabelMatchesFeasibility(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not on PATH")
	}
	page := string(GraphHTML)
	fn := extractJSFunc(t, page, "pcUncataloguedLabel")

	script := fn + `
console.log(JSON.stringify({
  feasible:   pcUncataloguedLabel(true),
  infeasible: pcUncataloguedLabel(false),
  unknown:    pcUncataloguedLabel(null)
}));
`
	out := pcRunNode(t, node, script)

	feasible, _ := out["feasible"].(string)
	infeasible, _ := out["infeasible"].(string)
	unknown, _ := out["unknown"].(string)

	if !strings.Contains(feasible, "this host supports it") || !strings.Contains(feasible, "this tool cannot do it yet") {
		t.Errorf("feasible=true label = %q, want C2's own label", feasible)
	}
	if strings.Contains(infeasible, "this host supports it") {
		t.Errorf("feasible=false label = %q, still claims the host supports it — the exact "+
			"contradiction I-4 found on the rc-local lab host", infeasible)
	}
	if infeasible == feasible {
		t.Errorf("feasible=false label equals the feasible=true label (%q) — the two must say "+
			"opposite things", infeasible)
	}
	if unknown == feasible || unknown == infeasible {
		t.Errorf("feasible=null label (%q) collapsed into one of its neighbours (feasible=%q, "+
			"infeasible=%q) — null is a THIRD state, not either of the other two", unknown, feasible, infeasible)
	}
	// pcUncataloguedRow itself must be the one calling pcUncataloguedLabel,
	// not re-deciding the text a second time — a textual check, not a DOM
	// one, because pcStubDOM's appendChild discards children so a row's
	// label text cannot be read back through it.
	rowFn := extractJSFunc(t, page, "pcUncataloguedRow")
	if !strings.Contains(rowFn, "pcUncataloguedLabel(") {
		t.Error("pcUncataloguedRow no longer calls pcUncataloguedLabel — did a fixed string come back?")
	}
}

// The renderer must emit a DIFFERENT class for each of the three feasibility
// states, and the "not probed" state must never collapse into either
// neighbour — row ABSENCE (no probedRow at all) is the real carrier of "not
// probed" (Ruling R112), and a present row with feasible === null is folded
// into that SAME state, never read as a fourth thing.
//
// Runs the REAL shipped pcTechniqueRow (extracted straight out of the page)
// against a stub DOM in node, rather than re-describing the logic in Go —
// a Go-side reimplementation could pass while the shipped function drifted
// from it with nothing failing.
func TestCatalogueColumnRendersThreeFeasibilityStates(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not on PATH")
	}
	page := string(GraphHTML)
	fn := strings.Join([]string{
		extractJSConst(t, page, "PC_TIERS"),
		extractJSFunc(t, page, "pcBadge"),
		extractJSFunc(t, page, "pcTierBadge"),
		extractJSFunc(t, page, "pcTechniqueRow"),
	}, "\n")

	script := pcStubDOM + "\n" + fn + `
function run(probedRow) {
  var row = pcTechniqueRow(
    { id: 'systemd-user', family: 'systemd-unit', kind: 'discrete', scope: 'user',
      mitre: ['T1543.002'], tier: 'unrated', bof: '' },
    probedRow
  );
  return row.className;
}
console.log(JSON.stringify({
  feasible:        run({ name: 'systemd-user', feasible: true,  reason: '',          risk: 'low', in_catalogue: true }),
  infeasible:      run({ name: 'systemd-user', feasible: false, reason: 'no systemd', risk: 'low', in_catalogue: true }),
  notProbedAbsent: run(undefined),
  notProbedNull:   run({ name: 'systemd-user', feasible: null,  reason: '',          risk: 'low', in_catalogue: true })
}));
`
	out := pcRunNode(t, node, script)

	for state, mustHave := range map[string]string{
		"feasible":        "pc-feasible",
		"infeasible":      "pc-infeasible",
		"notProbedAbsent": "pc-not-probed",
		"notProbedNull":   "pc-not-probed",
	} {
		cls, ok := out[state].(string)
		if !ok {
			t.Fatalf("no class string returned for %s: %v", state, out)
		}
		if !strings.Contains(cls, mustHave) {
			t.Errorf("%s row's class %q does not contain %q", state, cls, mustHave)
		}
		for _, other := range []string{"pc-feasible", "pc-infeasible", "pc-not-probed"} {
			if other == mustHave {
				continue
			}
			if strings.Contains(cls, other) {
				t.Errorf("%s row's class %q ALSO carries %q — the three feasibility states must "+
					"be mutually exclusive", state, cls, other)
			}
		}
	}
}

// pcCatalogueStubDOM is the DOM TestCatalogueColumnReadsServerStatedPeerPlatformNotAGuess
// needs to run the REAL pcRenderCatalogue end to end outside a browser.
// Unlike pcStubDOM (below), createElement/appendChild here actually STORE
// children — the only way a test can read back what pcRenderCatalogue put
// in #pc-cat-rows — and getElementById is backed by a registry filled by
// an `id` setter, the same pattern pcFormStubDOM (Task 13's own stub) uses.
// #pc-os-tabs' five tabs are pre-built with their own dataset.os, so
// pcPlatformTabs() (document.querySelectorAll('#pc-os-tabs .rx-tab')) and
// the per-tab document.querySelector(...'[data-os="..."]') lookup both
// resolve the same way the real markup's #pc-os-tabs block does.
const pcCatalogueStubDOM = `
var pcCatRegistry = {};
function pcMakeCatEl(tag) {
  var el = { tagName: String(tag || 'div').toUpperCase(), _classes: [], children: [], dataset: {}, title: '' };
  var _text = '';
  Object.defineProperty(el, 'className', {
    get: function () { return el._classes.join(' '); },
    set: function (v) { el._classes = String(v).split(/\s+/).filter(Boolean); }
  });
  Object.defineProperty(el, 'textContent', {
    get: function () { return _text; },
    set: function (v) { _text = String(v); el.children = []; }
  });
  Object.defineProperty(el, 'id', {
    get: function () { return el._id || ''; },
    set: function (v) { el._id = v; pcCatRegistry[v] = el; }
  });
  el.classList = {
    add: function (c) { if (el._classes.indexOf(c) < 0) el._classes.push(c); },
    contains: function (c) { return el._classes.indexOf(c) >= 0; },
    toggle: function (c, v) {
      if (v === undefined) v = !this.contains(c);
      if (v) this.add(c); else el._classes = el._classes.filter(function (x) { return x !== c; });
    }
  };
  el.appendChild = function (c) { el.children.push(c); return c; };
  el.addEventListener = function () {};
  el.querySelector = function () { return null; };
  el.querySelectorAll = function () { return []; };
  return el;
}
var pcCatTabs = ['linux', 'windows', 'darwin', 'kubernetes', 'docker'].map(function (p) {
  var t = pcMakeCatEl('button');
  t.className = 'rx-tab';
  t.dataset.os = p;
  return t;
});
pcMakeCatEl('div').id = 'pc-cat-status';
pcMakeCatEl('div').id = 'pc-cat-rows';
['linux', 'windows', 'darwin', 'kubernetes', 'docker'].forEach(function (p) {
  pcMakeCatEl('span').id = 'pc-os-count-' + p;
});
globalThis.document = {
  createElement: pcMakeCatEl,
  getElementById: function (id) { return pcCatRegistry[id] || null; },
  querySelector: function (sel) {
    var m = /^#pc-os-tabs \.rx-tab\[data-os="([^"]+)"\]$/.exec(sel);
    if (!m) return null;
    for (var i = 0; i < pcCatTabs.length; i++) {
      if (pcCatTabs[i].dataset.os === m[1]) return pcCatTabs[i];
    }
    return null;
  },
  querySelectorAll: function (sel) { return sel === '#pc-os-tabs .rx-tab' ? pcCatTabs.slice() : []; }
};
`

// TestCatalogueColumnReadsServerStatedPeerPlatformNotAGuess is final-review
// I-2/I-3's own regression. pcPeerOS() used to be a best-effort SUBSTRING
// guess at the peer's platform, read off node.os/details.os — both absent
// on a peer the console has not yet gathered facts from, or just plain
// stale. This script gives pcRenderCatalogue NONE of the globals the old
// pcPeerOS() needed (no selectedNodeId, no topoData, no tabs) — only
// data.peer_platform, the field the server now derives from the SAME probe
// reply Probed already comes from (persistwire's platform= line,
// EncodeProbeReply/ParseProbeReply). If pcRenderCatalogue still called
// pcPeerOS() internally, this script would throw a ReferenceError the
// moment it ran (selectedNodeId is never declared) rather than merely
// resolve the wrong tab — which is deliberate: it proves the OLD mechanism
// is gone, not merely unused, the same way a missing global crashed this
// test before pcPeerOS was wired out.
//
// The scripted data also reproduces I-2's own shape: "zshrc" is a real
// Linux-only catalogue technique (platform: 'linux') that a darwin peer's
// own probe also names (persist_probe_darwin.go's "zshrc" row) — scripted
// here with the CORRECT, post-fix in_catalogue:false (controller/
// persist_json_test.go's TestCatalogueJSONDoesNotMarkADifferentPlatformsTechniqueInCatalogue
// pins that the server computes this value correctly; this test pins that
// the CARD, given that correct value and the server's own peer_platform,
// renders the row somewhere rather than vanishing from both lists).
func TestCatalogueColumnReadsServerStatedPeerPlatformNotAGuess(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not on PATH")
	}
	page := string(GraphHTML)
	if strings.Contains(page, "function pcPeerOS(") {
		t.Fatal("pcPeerOS still exists — final-review I-3's whole point is to delete the client-side platform guess")
	}
	fn := strings.Join([]string{
		extractJSConst(t, page, "PC_TIERS"),
		extractJSFunc(t, page, "pcBadge"),
		extractJSFunc(t, page, "pcTierBadge"),
		extractJSFunc(t, page, "pcTechniqueRow"),
		extractJSFunc(t, page, "pcPlatformTabs"),
		extractJSFunc(t, page, "pcUncataloguedLabel"),
		extractJSFunc(t, page, "pcUncataloguedRow"),
		extractJSFunc(t, page, "pcUnknownPlatformHeader"),
		extractJSFunc(t, page, "pcSelectTechnique"),
		extractJSFunc(t, page, "pcReconcileSelection"),
		extractJSFunc(t, page, "pcRenderCatalogue"),
	}, "\n")

	script := pcCatalogueStubDOM + `
var pcCatalogue = null;
var pcActiveOS = null;
var pcUserPickedOS = false;
var pcSelectedTechnique = null;
` + fn + `

var data = {
  peer: 'peer1',
  peer_platform: 'darwin',
  probe_error: '',
  techniques: [
    { id: 'zshrc', platform: 'linux', family: 'shell-profile', kind: 'slot', scope: 'user', mitre: [], tier: 'unrated', bof: '' },
    { id: 'dylib-proxy-weak', platform: 'darwin', family: 'dylib-proxy', kind: 'discrete', scope: 'user', mitre: [], tier: 'unrated', bof: '' }
  ],
  probed: [
    { name: 'zshrc', feasible: true, reason: '~/.zshrc writable/creatable', risk: 'medium', in_catalogue: false },
    { name: 'dylib-proxy-weak', feasible: false, reason: 'needs a dylibscan finding; feasibility is per-position', risk: 'medium', in_catalogue: true }
  ]
};
pcRenderCatalogue(data);

function allText(el) {
  var s = (el && el.textContent) || '';
  var kids = (el && el.children) || [];
  for (var i = 0; i < kids.length; i++) s += ' ' + allText(kids[i]);
  return s;
}

console.log(JSON.stringify({
  activeOS: pcActiveOS,
  rowsText: allText(pcCatRegistry['pc-cat-rows'])
}));
`
	out := pcRunNode(t, node, script)

	if got, _ := out["activeOS"].(string); got != "darwin" {
		t.Errorf("pcActiveOS = %q, want %q — the tab preselection must come from data.peer_platform, "+
			"the server's own authoritative answer, with nothing here to guess from", got, "darwin")
	}
	rowsText, _ := out["rowsText"].(string)
	if !strings.Contains(rowsText, "zshrc") {
		t.Errorf("the rendered darwin tab never mentions %q — it vanished: neither a catalogued row "+
			"(its own platform is linux, not darwin) nor an uncatalogued one, which is final-review "+
			"I-2's exact defect: rowsText=%q", "zshrc", rowsText)
	}
	if strings.Contains(rowsText, "platform unknown") {
		t.Errorf("the uncatalogued rows were filed under the UNKNOWN-platform fallback even though "+
			"data.peer_platform explicitly named %q: %q", "darwin", rowsText)
	}
}

// TestCatalogueColumnFilesUnknownPlatformRowsUnderTheirOwnHeaderNotAGuess
// is the re-review's own proof that the THIRD state — "the implant did
// not say" (persistwire.ParseProbeReply's own doc; an implant built
// before the platform= line existed) — survives the card's render path,
// not just the resolved-"darwin" case
// TestCatalogueColumnReadsServerStatedPeerPlatformNotAGuess already pins.
// data.peer_platform: `""` is the exact wire shape controller/persist_json.go
// sends for that implant (persistCatalogueJSON.PeerPlatform, echoed
// straight from ParseProbeReply's own platform return). The comment
// directly above pcRenderCatalogue's uncatalogued-row block calls a
// false platform claim on this row class "the feature, not the defect":
// this drives peer_platform: `""` through the real pcRenderCatalogue and
// asserts the one probed, uncatalogued technique is filed under
// pcUnknownPlatformHeader's own "platform unknown" group, never under a
// guessed tab such as 'linux'.
func TestCatalogueColumnFilesUnknownPlatformRowsUnderTheirOwnHeaderNotAGuess(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not on PATH")
	}
	page := string(GraphHTML)
	fn := strings.Join([]string{
		extractJSConst(t, page, "PC_TIERS"),
		extractJSFunc(t, page, "pcBadge"),
		extractJSFunc(t, page, "pcTierBadge"),
		extractJSFunc(t, page, "pcTechniqueRow"),
		extractJSFunc(t, page, "pcPlatformTabs"),
		extractJSFunc(t, page, "pcUncataloguedLabel"),
		extractJSFunc(t, page, "pcUncataloguedRow"),
		extractJSFunc(t, page, "pcUnknownPlatformHeader"),
		extractJSFunc(t, page, "pcSelectTechnique"),
		extractJSFunc(t, page, "pcReconcileSelection"),
		extractJSFunc(t, page, "pcRenderCatalogue"),
	}, "\n")

	script := pcCatalogueStubDOM + `
var pcCatalogue = null;
var pcActiveOS = null;
var pcUserPickedOS = false;
var pcSelectedTechnique = null;
` + fn + `

var data = {
  peer: 'peer1',
  peer_platform: '',
  probe_error: '',
  techniques: [
    { id: 'bashrc', platform: 'linux', family: 'shell-profile', kind: 'slot', scope: 'user', mitre: [], tier: 'unrated', bof: '' }
  ],
  probed: [
    { name: 'rc-local', feasible: true, reason: 'requires root + writable /etc/rc.local', risk: 'medium', in_catalogue: false }
  ]
};
pcRenderCatalogue(data);

function allText(el) {
  var s = (el && el.textContent) || '';
  var kids = (el && el.children) || [];
  for (var i = 0; i < kids.length; i++) s += ' ' + allText(kids[i]);
  return s;
}

console.log(JSON.stringify({
  activeOS: pcActiveOS,
  rowsText: allText(pcCatRegistry['pc-cat-rows'])
}));
`
	out := pcRunNode(t, node, script)

	rowsText, _ := out["rowsText"].(string)
	if !strings.Contains(rowsText, "platform unknown") {
		t.Errorf(`peer_platform: '' (the implant-did-not-say third state) must file its uncatalogued `+
			`rows under pcUnknownPlatformHeader's own "platform unknown" group, not under a guessed `+
			"tab: rowsText=%q", rowsText)
	}
	if !strings.Contains(rowsText, "rc-local") {
		t.Errorf(`"rc-local" never appears in the rendered output — an unknown-platform probe reply `+
			"must not make a probed, uncatalogued technique vanish from the card entirely: rowsText=%q",
			rowsText)
	}
}

// pcCardCSS isolates the catalogue column's own CSS, the same bounded-by-
// markers approach pcCardJS uses for the JS: starting at the comment this
// task adds right before its first rule, ending at the pre-existing
// `.vc-input {` rule that was already the very next thing in the stylesheet
// before this task touched it. Review finding 6: this is the one region
// neither pcBalancedDivBlock (the MARKUP) nor pcCardJS (the JS) inspects, so
// it needs its own scoped guard rather than being silently uncovered.
func pcCardCSS(t *testing.T, page string) string {
	t.Helper()
	const startMarker = "/* ══ Persistence card (Tools ▾) — catalogue column CSS (Task 12) ══"
	const endMarker = ".vc-input {"
	start := strings.Index(page, startMarker)
	if start < 0 {
		t.Fatalf("the catalogue column's CSS start marker is gone (%q)", startMarker)
	}
	end := strings.Index(page[start:], endMarker)
	if end < 0 {
		t.Fatalf("could not find the end of the catalogue column's CSS (%q)", endMarker)
	}
	return page[start : start+end]
}

// Review finding 6: a fourth persist.Tier value added to the Go type and
// forgotten in CSS renders unstyled with nothing failing — the same drift
// class TestOSTabsNameEveryPlatformTheCatalogueTypeKnows guards against for
// persist.Platform, one region over (the CSS, not the markup). This is that
// same guard shape applied to the tier vocabulary.
// Review finding 6/R116: ranges over persist.Tiers() — the package's own
// canonical slice — rather than hand-enumerating the three constants a
// second time in this test, which was itself the residual drift the first
// round's version of this test could not catch (a fourth Tier added to the
// Go type AND this hand-list would still pass; a fourth tier added to the
// Go type alone now fails here because Tiers() changed and this test did
// not have to).
func TestTierClassesCoverEveryTierTheOpsecTypeKnows(t *testing.T) {
	page := string(GraphHTML)
	css := pcCardCSS(t, page)
	for _, tier := range persist.Tiers() {
		sel := ".pc-tier-" + string(tier)
		if !strings.Contains(css, sel) {
			t.Errorf("no CSS rule for %s — a technique at persist.Tier %q renders unstyled, "+
				"with nothing failing", sel, tier)
		}
	}
}

// Review finding 6/R116, the JS half: PC_TIERS (static/graph.gohtml) is
// itself a hardcoded copy of the tier vocabulary — Finding 7 needs SOME
// known set to map an untrusted wire value through, so the copy cannot be
// removed the way PC_PLATFORMS was, but nothing pinned it against
// persist.Tiers() before this test. A fourth tier added to the Go type and
// forgotten in PC_TIERS used to be worse than unstyled: pcTierBadge
// (finding 7) falls back to 'unrated' for any value PC_TIERS does not
// recognise, so the new tier would be MISLABELLED as the weakest evidence
// tier rather than merely unstyled — this test is what catches that.
func TestJSTierConstantMatchesTheOpsecType(t *testing.T) {
	page := string(GraphHTML)
	decl := extractJSConst(t, page, "PC_TIERS")
	re := regexp.MustCompile(`'([^']+)'`)
	got := map[string]bool{}
	for _, m := range re.FindAllStringSubmatch(decl, -1) {
		got[m[1]] = true
	}
	want := persist.Tiers()
	if len(got) != len(want) {
		t.Fatalf("PC_TIERS %v has %d entries, want %d matching persist.Tiers(): %v", got, len(got), len(want), want)
	}
	for _, tier := range want {
		if !got[string(tier)] {
			t.Errorf("PC_TIERS does not list persist.Tier %q", tier)
		}
	}
}

// Review finding (d), round 2: the test above drives pcReconcileSelection
// DIRECTLY, so it would stay green even if pcRenderCatalogue stopped
// calling it — which would silently reopen finding 3's own disagreement on
// every real render. This pins the wiring itself: pcRenderCatalogue's own
// body must still call it.
func TestCatalogueColumnRenderCallsReconcileSelection(t *testing.T) {
	page := string(GraphHTML)
	fn := extractJSFunc(t, page, "pcRenderCatalogue")
	if !strings.Contains(fn, "pcReconcileSelection(rowsEl)") {
		t.Errorf("pcRenderCatalogue no longer calls pcReconcileSelection(rowsEl) — a previously "+
			"selected technique's highlight can now silently disagree with pcSelectedTechnique "+
			"on every real render, which is exactly what finding 3 closed: %s", fn)
	}
}

// Review finding 3: pcSelectedTechnique and the DOM's own pc-selected class
// must never be allowed to disagree. Runs the REAL shipped pcSelectTechnique
// and pcReconcileSelection against a stub #pc-cat-rows that can be swapped
// out between calls (simulating a tab switch or a catalogue refresh), the
// same way the real #pc-cat-rows is rebuilt from scratch on every
// pcRenderCatalogue.
//
// Review finding 1 (round 2): pcReconcileSelection's clearing branch now
// also calls the real pcRenderForm() to drive the builder form back to its
// own empty state — this test's own stub supplies a MOCK pcRenderForm
// (counting calls) rather than the real one, so it stays scoped to the
// coupling itself (is the call made, and only on the branch that should
// make it) without pulling in Task 13's rendering internals, which
// TestFormCannotDisagreeWithTheSelectedTechnique below exercises for real
// against the shipped function.
func TestCatalogueColumnSelectionCannotDisagreeWithTheDOM(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not on PATH")
	}
	page := string(GraphHTML)
	fn := strings.Join([]string{
		extractJSFunc(t, page, "pcSelectTechnique"),
		extractJSFunc(t, page, "pcReconcileSelection"),
	}, "\n")

	script := `
var pcSelectedTechnique = null;
var pcRows = [];
var pcRenderFormCalls = 0;
function pcRenderForm() { pcRenderFormCalls++; }

function pcMakeRow(id) {
  var el = { dataset: { pcTech: id }, _classes: ['pc-tech'] };
  el.classList = {
    contains: function (c) { return el._classes.indexOf(c) >= 0; },
    toggle: function (c, v) {
      if (v === undefined) v = !this.contains(c);
      if (v) { if (el._classes.indexOf(c) < 0) el._classes.push(c); }
      else { el._classes = el._classes.filter(function (x) { return x !== c; }); }
    }
  };
  return el;
}
globalThis.document = {
  querySelectorAll: function (sel) {
    return sel === '#pc-cat-rows .pc-tech' ? pcRows.slice() : [];
  }
};
var pcRowsEl = {
  querySelector: function (sel) {
    var m = /\[data-pc-tech="([^"]*)"\]/.exec(sel);
    if (!m) return null;
    for (var i = 0; i < pcRows.length; i++) {
      if (pcRows[i].dataset.pcTech === m[1]) return pcRows[i];
    }
    return null;
  }
};
` + fn + `
var results = {};

// A row click selects exactly that row.
pcRows = [pcMakeRow('systemd-user'), pcMakeRow('bashrc')];
pcSelectTechnique('systemd-user');
results.clickSelectsOnlyThatRow =
  pcRows[0].classList.contains('pc-selected') === true &&
  pcRows[1].classList.contains('pc-selected') === false;

// The rows are rebuilt (fresh objects, same ids) — the selected technique's
// row SURVIVES. The highlight must be re-applied, and the variable kept.
// pcRenderForm must NOT be called here: the form was not stale, and a call
// on every harmless re-render would wipe any value the operator had typed.
pcRows = [pcMakeRow('systemd-user'), pcMakeRow('bashrc')];
pcReconcileSelection(pcRowsEl);
results.presentVarAfter = pcSelectedTechnique;
results.presentRowReapplied = pcRows[0].classList.contains('pc-selected');
results.renderFormCallsAfterSurvive = pcRenderFormCalls;

// The rows are rebuilt again — this time the selected technique's row does
// NOT survive (e.g. a tab switch to a platform that does not have it). The
// variable must be cleared, nothing should carry the class, AND the form
// must be driven back to its own empty state (review finding 1, round 2).
pcRows = [pcMakeRow('bashrc')];
pcReconcileSelection(pcRowsEl);
results.absentVarAfter = pcSelectedTechnique;
results.absentNoRowSelected = pcRows.some(function (r) { return r.classList.contains('pc-selected'); });
results.renderFormCallsAfterClear = pcRenderFormCalls;

console.log(JSON.stringify(results));
`
	out := pcRunNode(t, node, script)

	if v, _ := out["clickSelectsOnlyThatRow"].(bool); !v {
		t.Errorf("a row click did not select exactly that row: %v", out)
	}
	if v, _ := out["presentVarAfter"].(string); v != "systemd-user" {
		t.Errorf("pcSelectedTechnique was not kept across a render where its row survives: got %v", out["presentVarAfter"])
	}
	if v, _ := out["presentRowReapplied"].(bool); !v {
		t.Errorf("the highlight was not re-applied to the surviving row after a render: %v", out)
	}
	if v, _ := out["renderFormCallsAfterSurvive"].(float64); v != 0 {
		t.Errorf("pcReconcileSelection called pcRenderForm on a render where the selected row "+
			"SURVIVED — that would wipe any value the operator had already typed for no reason: %v", v)
	}
	if out["absentVarAfter"] != nil {
		t.Errorf("pcSelectedTechnique was not cleared when its row no longer exists — it still names %v "+
			"while no row carries the class, which is exactly the disagreement this test exists to catch",
			out["absentVarAfter"])
	}
	if v, _ := out["absentNoRowSelected"].(bool); v {
		t.Errorf("a row still carries pc-selected after the selected technique's own row was removed: %v", out)
	}
	if v, _ := out["renderFormCallsAfterClear"].(float64); v != 1 {
		t.Errorf("pcReconcileSelection's clearing branch did not call pcRenderForm() exactly once "+
			"to drive the builder form back to its empty state: %v", v)
	}
}

// pcStubDOM is the minimal DOM pcTechniqueRow/pcBadge/pcTierBadge need to run
// outside a browser: createElement returns an element whose className stays
// in sync with classList.add/toggle (a plain string field would desync the
// moment code does both `el.className = '...'` and `el.classList.add(...)`,
// which pcTechniqueRow does).
const pcStubDOM = `
function pcMakeEl() {
  var el = { _classes: [], textContent: '', title: '', dataset: {} };
  Object.defineProperty(el, 'className', {
    get: function () { return el._classes.join(' '); },
    set: function (v) { el._classes = String(v).split(/\s+/).filter(Boolean); }
  });
  el.classList = {
    add: function (c) { if (el._classes.indexOf(c) < 0) el._classes.push(c); },
    contains: function (c) { return el._classes.indexOf(c) >= 0; },
    toggle: function (c, v) {
      if (v === undefined) v = !this.contains(c);
      if (v) this.add(c); else el._classes = el._classes.filter(function (x) { return x !== c; });
    }
  };
  el.appendChild = function (c) { return c; };
  el.addEventListener = function () {};
  el.querySelectorAll = function () { return []; };
  return el;
}
globalThis.document = {
  createElement: function () { return pcMakeEl(); },
  getElementById: function () { return null; },
  querySelector: function () { return null; },
  querySelectorAll: function () { return []; }
};
`

// pcRunNode executes script with plain `node <file>` (not `node --check`,
// which only validates syntax without running it) and parses its one line
// of JSON stdout.
func pcRunNode(t *testing.T, node, script string) map[string]interface{} {
	t.Helper()
	f := filepath.Join(t.TempDir(), "pc.js")
	if err := os.WriteFile(f, []byte(script), 0o600); err != nil {
		t.Fatalf("write temp js: %v", err)
	}
	out, err := exec.Command(node, f).CombinedOutput()
	if err != nil {
		t.Fatalf("node run failed: %v\n%s", err, out)
	}
	var result map[string]interface{}
	if err := json.Unmarshal(out, &result); err != nil {
		t.Fatalf("could not parse node output as JSON: %v\n%s", err, out)
	}
	return result
}

// ─────────────────────────────────────────────────────────────────────────
// Task 13: the builder form, generated from the Param schema.
// ─────────────────────────────────────────────────────────────────────────

// pcFormStubDOM is the DOM Task 13's form functions need to run in node.
// Unlike pcStubDOM (above), createElement's appendChild here actually
// STORES children rather than discarding them — the only way a test can
// count how many rows pcRenderForm produced from how many params it was
// given, which is what tells "iterates the params array" apart from a
// vacuous strings.Contains(js, "params") that would pass on a comment.
// getElementById is backed by a registry that grows every time code
// assigns `el.id = '...'` — the same way pcRenderParamField's own
// `input.id = 'pc-param-' + p.name` makes pcPersistCommandParts' later
// `getElementById('pc-param-' + p.name)` lookup succeed in the real
// browser, with nothing hand-wired between the two functions here either.
//
// pcCatalogue / pcSelectedTechnique are declared here (review finding 1,
// round 2) because pcRenderForm and pcTechniqueByID now read them directly,
// rather than being handed a technique object — every test below that uses
// this stub can set either and call pcRenderForm() with no argument, the
// same way the real card does.
const pcFormStubDOM = `
var pcFormRegistry = {};
var pcCatalogue = null;
var pcSelectedTechnique = null;
function pcMakeFormEl(tag) {
  var el = {
    tagName: String(tag || 'div').toUpperCase(),
    _classes: [], children: [], style: {}, dataset: {},
    disabled: false, checked: false, value: '', type: ''
  };
  var _text = '';
  Object.defineProperty(el, 'className', {
    get: function () { return el._classes.join(' '); },
    set: function (v) { el._classes = String(v).split(/\s+/).filter(Boolean); }
  });
  Object.defineProperty(el, 'textContent', {
    get: function () { return _text; },
    set: function (v) { _text = String(v); el.children = []; }
  });
  Object.defineProperty(el, 'id', {
    get: function () { return el._id || ''; },
    set: function (v) { el._id = v; pcFormRegistry[v] = el; }
  });
  el.classList = {
    add: function (c) { if (el._classes.indexOf(c) < 0) el._classes.push(c); },
    contains: function (c) { return el._classes.indexOf(c) >= 0; },
    toggle: function (c, v) {
      if (v === undefined) v = !this.contains(c);
      if (v) this.add(c); else el._classes = el._classes.filter(function (x) { return x !== c; });
    }
  };
  el.appendChild = function (c) { el.children.push(c); return c; };
  el.addEventListener = function () {};
  el.querySelectorAll = function () { return []; };
  return el;
}
function pcSeedForm() {
  pcFormRegistry = {};
  ['pc-form-empty', 'pc-form-body', 'pc-form-title', 'pc-form-fields',
   'pc-install-result', 'pc-staged', 'pc-accept-no-callback', 'pc-install-btn'].forEach(function (id) {
    var el = pcMakeFormEl('div');
    el.id = id;
  });
}
globalThis.document = {
  createElement: pcMakeFormEl,
  getElementById: function (id) { return pcFormRegistry[id] || null; },
  querySelector: function () { return null; },
  querySelectorAll: function () { return []; }
};
`

// pcFormFns bundles every function Task 13's form added, in dependency
// order, for the node tests below to run as one script.
func pcFormFns(t *testing.T, page string) string {
	t.Helper()
	return strings.Join([]string{
		extractJSConst(t, page, "PC_KNOWN_KINDS"),
		extractJSFunc(t, page, "pcKindUnit"),
		extractJSFunc(t, page, "pcRenderParamField"),
		extractJSFunc(t, page, "pcTechniqueByID"),
		extractJSFunc(t, page, "pcRenderForm"),
		extractJSFunc(t, page, "pcPersistCommandParts"),
		extractJSFunc(t, page, "pcEncode"),
	}, "\n")
}

// Proof item 10's headline guard. Two halves, matching the brief's own test
// comment exactly:
//
//  1. No catalogue ID literal anywhere in the card's JS — but, unlike Task
//     12's own version of this check (TestCatalogueColumnHasNoTechniqueIdentifiersInTheMarkup),
//     NOT against a hardcoded four-string denylist. That hardcoded list is
//     itself the exact kind of drift this plan exists to close: a FIFTH
//     technique added to persist.Catalogue() and then hardcoded into a
//     per-technique branch here would not contain any of Task 12's four
//     literals, so Task 12's own test would stay green on it. This test
//     instead reads the id list straight off persist.Catalogue() — the
//     same wire source of truth Task 9 put on the wire — so EVERY current
//     technique id is checked, not just the four that existed when Task 12
//     was written.
//  2. pcRenderForm's body genuinely ITERATES technique.params, proven by
//     running the real shipped function against two stub techniques with a
//     DIFFERENT number of params and checking the rendered row count tracks
//     the difference — not a strings.Contains(js, "params") check, which
//     passes on a comment and proves nothing about what the code does.
func TestFormHasNoPerTechniqueBranch(t *testing.T) {
	page := string(GraphHTML)
	js := pcCardJS(t, page)

	for _, tq := range persist.Catalogue() {
		if strings.Contains(js, tq.ID) {
			t.Errorf("the card's JS contains the literal catalogue id %q — proof item 10's own "+
				"anti-goal is a per-technique branch, and a literal id in the source is what one "+
				"looks like", tq.ID)
		}
	}

	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not on PATH")
	}
	fn := pcFormFns(t, page)
	script := pcFormStubDOM + "\n" + fn + `
function countRows(nParams) {
  pcSeedForm();
  var params = [];
  for (var i = 0; i < nParams; i++) {
    params.push({ name: 'p' + i, kind: 'path', required: false, randomize: false, secret: false, default: '' });
  }
  pcCatalogue = { techniques: [{ id: 'does-not-matter', params: params }] };
  pcSelectedTechnique = 'does-not-matter';
  pcRenderForm();
  return pcFormRegistry['pc-form-fields'].children.length;
}
console.log(JSON.stringify({ two: countRows(2), five: countRows(5), zero: countRows(0) }));
`
	out := pcRunNode(t, node, script)
	two, _ := out["two"].(float64)
	five, _ := out["five"].(float64)
	zero, _ := out["zero"].(float64)
	if two != 2 {
		t.Errorf("pcRenderForm given 2 params rendered %v rows, want 2 — it does not iterate the params array", two)
	}
	if five != 5 {
		t.Errorf("pcRenderForm given 5 params rendered %v rows, want 5 — it does not iterate the params array", five)
	}
	if zero != 0 {
		t.Errorf("pcRenderForm given 0 params rendered %v rows, want 0", zero)
	}
	if two == five {
		t.Errorf("pcRenderForm rendered the SAME row count (%v) for 2 and 5 params — the row count "+
			"does not track the params array's own length, which is what a hardcoded form would do", two)
	}
}

// Review finding 1 (round 2): pcFormTechnique was a THIRD source of truth
// for "which technique is selected", able to disagree with pcSelectedTechnique
// and the DOM's own pc-selected class — the exact class of defect Task 12's
// own review (TestCatalogueColumnSelectionCannotDisagreeWithTheDOM) existed
// to remove, reintroduced one layer up. The fix removes the cache entirely:
// pcRenderForm and the action layer (pcInstall) both look the technique up
// out of pcCatalogue by pcSelectedTechnique (pcTechniqueByID), so nothing is
// left able to disagree with it.
//
// This test runs the REAL shipped pcSelectTechnique, pcReconcileSelection,
// pcRenderForm and pcTechniqueByID — Task 12's own instrument, applied to
// the coupling finding 1 named — against a stub simulating an OS tab switch
// that makes the selected row vanish, and checks BOTH layers: the rendered
// DOM (the form must go back to its empty state, not keep showing a stale
// technique's fields and Install button) AND the lookup pcInstall itself
// uses at action time (pcTechniqueByID(pcSelectedTechnique) must also
// return null, so a click at that point cannot build a command for a
// technique nothing is highlighting).
func TestFormCannotDisagreeWithTheSelectedTechnique(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not on PATH")
	}
	page := string(GraphHTML)
	fn := pcFormFns(t, page)

	script := pcFormStubDOM + `
pcCatalogue = { techniques: [
  { id: 'systemd-user', params: [{ name: 'payload', kind: 'path', required: true, randomize: false, secret: false, default: '' }] }
] };
var pcRows = [];

function pcMakeCatalogueRow(id) {
  var el = { dataset: { pcTech: id }, _classes: ['pc-tech'] };
  el.classList = {
    contains: function (c) { return el._classes.indexOf(c) >= 0; },
    toggle: function (c, v) {
      if (v === undefined) v = !this.contains(c);
      if (v) { if (el._classes.indexOf(c) < 0) el._classes.push(c); }
      else { el._classes = el._classes.filter(function (x) { return x !== c; }); }
    }
  };
  return el;
}
var pcRowsEl = {
  querySelector: function (sel) {
    var m = /\[data-pc-tech="([^"]*)"\]/.exec(sel);
    if (!m) return null;
    for (var i = 0; i < pcRows.length; i++) { if (pcRows[i].dataset.pcTech === m[1]) return pcRows[i]; }
    return null;
  }
};
// document.querySelectorAll must serve the catalogue rows here, on top of
// what pcFormStubDOM's own document object already provides.
document.querySelectorAll = function (sel) {
  return sel === '#pc-cat-rows .pc-tech' ? pcRows.slice() : [];
};
` + extractJSFunc(t, page, "pcSelectTechnique") + "\n" +
		extractJSFunc(t, page, "pcReconcileSelection") + "\n" + fn + `
pcSeedForm();
pcRows = [pcMakeCatalogueRow('systemd-user')];
pcSelectTechnique('systemd-user');
pcRenderForm();
var afterSelect = {
  bodyDisplay: pcFormRegistry['pc-form-body'].style.display,
  emptyDisplay: pcFormRegistry['pc-form-empty'].style.display,
  fieldsChildren: pcFormRegistry['pc-form-fields'].children.length,
  selected: pcSelectedTechnique,
  lookupFound: pcTechniqueByID(pcSelectedTechnique) !== null
};

// Simulate an OS tab switch: the catalogue is re-rendered and this
// technique's row no longer exists.
pcRows = [];
pcReconcileSelection(pcRowsEl);
var afterClear = {
  bodyDisplay: pcFormRegistry['pc-form-body'].style.display,
  emptyDisplay: pcFormRegistry['pc-form-empty'].style.display,
  fieldsChildren: pcFormRegistry['pc-form-fields'].children.length,
  selected: pcSelectedTechnique,
  lookupFound: pcTechniqueByID(pcSelectedTechnique) !== null
};
console.log(JSON.stringify({ afterSelect: afterSelect, afterClear: afterClear }));
`
	out := pcRunNode(t, node, script)
	afterSelect, _ := out["afterSelect"].(map[string]interface{})
	afterClear, _ := out["afterClear"].(map[string]interface{})

	if v, _ := afterSelect["bodyDisplay"].(string); v != "" {
		t.Errorf("after selecting a technique with a surviving row, the form body is not shown: %v", afterSelect)
	}
	if v, _ := afterSelect["fieldsChildren"].(float64); v != 1 {
		t.Errorf("after selecting a technique, the form did not render its one param: %v", afterSelect)
	}
	if v, _ := afterSelect["lookupFound"].(bool); !v {
		t.Errorf("pcTechniqueByID could not find the selected technique right after selecting it: %v", afterSelect)
	}

	if v := afterClear["selected"]; v != nil {
		t.Errorf("pcSelectedTechnique was not cleared when its row vanished from a re-render: %v", afterClear)
	}
	if v, _ := afterClear["bodyDisplay"].(string); v != "none" {
		t.Errorf("after the selected technique's row vanished, the form body is still shown — it is "+
			"offering to act on a technique nothing is highlighting: %v", afterClear)
	}
	if v, _ := afterClear["emptyDisplay"].(string); v != "" {
		t.Errorf("after the selected technique's row vanished, the empty-state hint is not shown: %v", afterClear)
	}
	if v, _ := afterClear["fieldsChildren"].(float64); v != 0 {
		t.Errorf("after the selected technique's row vanished, the form still shows %v stale field(s)", v)
	}
	if v, _ := afterClear["lookupFound"].(bool); v {
		t.Errorf("pcTechniqueByID still finds a technique after the selection was cleared — the "+
			"action layer (pcInstall) would still be able to build a command for it: %v", afterClear)
	}
}

// Every persist.Kind constant must be handled by its own branch, rendering
// a text input unless it is 'enum' (a <select>) or 'bool' (a checkbox) —
// and an UNHANDLED kind must fall back to a text input too, but carry a
// visible "unrecognised kind" label rather than being silently rendered as
// if it were a path. Both halves matter: the brief's own trap warning says
// the second is the one that gets skipped.
//
// Review finding 2 (round 2): ranges over persist.Kinds() — pkg/persist's
// own canonical enumerator (ruling R117, mirroring ruling R116's Tiers()) —
// rather than a hand-written Go-side slice of the seven constants. The
// earlier version's hand slice meant "adding a Kind and forgotten the card"
// could never fail here: an eighth constant added only to the TYPE is still
// not caught (Go has no reflection over a const block — the same inherent
// limit persist.Kinds()'s own test documents), but an eighth constant added
// to Kinds() itself — the step Tiers() already requires for a new tier — IS
// picked up automatically here, with no edit to this test file, and fails
// if PC_KNOWN_KINDS (the JS side) was not updated to match. That is a
// strictly stronger property than the rename-only compile-failure the old
// hand slice gave.
//
// Also folds in two Minors the review asked kept as assertions here rather
// than new test functions: Required marks the label (finding 8), and the
// duration/schedule unit shown is now the KIND NAME, not a guessed concrete
// unit (finding 7).
func TestFormRendersAnInputPerParamKind(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not on PATH")
	}
	page := string(GraphHTML)
	fn := pcFormFns(t, page)
	kinds := persist.Kinds()

	script := pcFormStubDOM + "\n" + fn + `
function render(kind, extra) {
  var p = Object.assign({ name: 'x', kind: kind, required: false, randomize: false, secret: false, default: '' }, extra || {});
  var row = pcRenderParamField(p);
  var label = row.children[0];
  var input = label && label.children && label.children[1];
  var nameEl = label && label.children && label.children[0];
  return {
    rowChildren: row.children.length,
    tag: input ? input.tagName : '',
    type: input ? input.type : '',
    labelText: nameEl ? nameEl.textContent : ''
  };
}
var out = {};
` + func() string {
		var b strings.Builder
		for _, k := range kinds {
			b.WriteString("out['" + string(k) + "'] = render('" + string(k) + "');\n")
		}
		return b.String()
	}() + `
out['bogus'] = render('bogus-future-kind');
out['pathRequired'] = render('path', { required: true });
console.log(JSON.stringify(out));
`
	out := pcRunNode(t, node, script)

	wantTag := map[persist.Kind]string{
		persist.KindPath: "INPUT", persist.KindName: "INPUT", persist.KindTrigger: "INPUT",
		persist.KindSchedule: "INPUT", persist.KindEnum: "SELECT", persist.KindBool: "INPUT",
		persist.KindDuration: "INPUT", persist.KindWinPath: "INPUT", persist.KindText: "INPUT",
	}
	wantType := map[persist.Kind]string{
		persist.KindPath: "text", persist.KindName: "text", persist.KindTrigger: "text",
		persist.KindSchedule: "text", persist.KindBool: "checkbox", persist.KindDuration: "text",
		persist.KindWinPath: "text", persist.KindText: "text",
	}
	// Finding 7: the unit shown for duration/schedule is the kind's own
	// name, not a guessed concrete unit the backend cannot resolve anyway.
	wantUnitSubstr := map[persist.Kind]string{
		persist.KindDuration: "(duration)",
		persist.KindSchedule: "(schedule)",
	}
	bannedGuessedUnit := []string{"seconds", "cron"}

	for _, k := range kinds {
		res, ok := out[string(k)].(map[string]interface{})
		if !ok {
			t.Fatalf("no result for kind %q: %v", k, out)
		}
		if got := res["tag"]; got != wantTag[k] {
			t.Errorf("kind %q rendered tag %v, want %v", k, got, wantTag[k])
		}
		if wt, has := wantType[k]; has {
			if got := res["type"]; got != wt {
				t.Errorf("kind %q rendered input type %v, want %v", k, got, wt)
			}
		}
		// A RECOGNISED kind must carry no "unrecognised" warning row — row
		// children is exactly 1 (the label) for every handled kind.
		if rc, _ := res["rowChildren"].(float64); rc != 1 {
			t.Errorf("kind %q rendered %v row children, want exactly 1 (the label only) — a "+
				"recognised kind must not carry the unrecognised-kind warning", k, rc)
		}
		if wantSub, has := wantUnitSubstr[k]; has {
			labelText, _ := res["labelText"].(string)
			if !strings.Contains(labelText, wantSub) {
				t.Errorf("kind %q's label %q does not name the kind itself as its own unit "+
					"(want it to contain %q)", k, labelText, wantSub)
			}
			for _, banned := range bannedGuessedUnit {
				if strings.Contains(strings.ToLower(labelText), banned) {
					t.Errorf("kind %q's label %q still shows a GUESSED concrete unit (%q) the "+
						"backend cannot resolve for this kind at all today", k, labelText, banned)
				}
			}
		}
	}

	// Finding 8: Required marks the label.
	pathRequired, ok := out["pathRequired"].(map[string]interface{})
	if !ok {
		t.Fatalf("no result for a required path param: %v", out)
	}
	if labelText, _ := pathRequired["labelText"].(string); !strings.Contains(labelText, "required") {
		t.Errorf("a Required param's label %q does not mark it as required", labelText)
	}

	// The unhandled kind: falls back to a text input (same as path/name)...
	bogus, ok := out["bogus"].(map[string]interface{})
	if !ok {
		t.Fatalf("no result for the unrecognised kind: %v", out)
	}
	if bogus["tag"] != "INPUT" || bogus["type"] != "text" {
		t.Errorf("an unrecognised kind did not fall back to a text input: %v", bogus)
	}
	// ...AND is visibly labelled as unrecognised, not silently rendered as
	// if it were a path. This is the half the brief's own trap warns gets
	// skipped: row children must be 2 (label + warning), not 1.
	if rc, _ := bogus["rowChildren"].(float64); rc != 2 {
		t.Errorf("an unrecognised kind rendered %v row children, want 2 (label + a visible "+
			"unrecognised-kind warning) — it is being rendered silently, as if it were a "+
			"recognised kind", rc)
	}
}

// Review finding 2's JS half, mirroring TestJSTierConstantMatchesTheOpsecType:
// PC_KNOWN_KINDS (static/graph.gohtml) is itself a hardcoded JS copy of the
// Kind vocabulary — pcRenderParamField needs SOME known set to decide
// "handled" from "unrecognised", so the copy cannot be removed the way, say,
// the OS tab list was, but nothing pinned it against persist.Kinds() before
// this test. A Kind added to persist.Kinds() and forgotten in PC_KNOWN_KINDS
// would be worse than unstyled: pcRenderParamField falls back to the
// unrecognised-kind branch for any value PC_KNOWN_KINDS does not recognise,
// so the new kind would be VISIBLY FLAGGED as unrecognised rather than
// quietly mishandled — a safe failure mode, but still a drift this test
// catches before an operator does.
func TestJSKnownKindsConstantMatchesTheKindType(t *testing.T) {
	page := string(GraphHTML)
	decl := extractJSConst(t, page, "PC_KNOWN_KINDS")
	re := regexp.MustCompile(`'([^']+)'`)
	got := map[string]bool{}
	for _, m := range re.FindAllStringSubmatch(decl, -1) {
		got[m[1]] = true
	}
	want := persist.Kinds()
	if len(got) != len(want) {
		t.Fatalf("PC_KNOWN_KINDS %v has %d entries, want %d matching persist.Kinds(): %v", got, len(got), len(want), want)
	}
	for _, k := range want {
		if !got[string(k)] {
			t.Errorf("PC_KNOWN_KINDS does not list persist.Kind %q", k)
		}
	}
}

// The two refusal overrides, each stated with the sentence explaining the
// refusal it answers, in the FORM's own static markup — visible before any
// click, so a correct refusal never reads as a bug.
// The two refusal overrides, each stated with the sentence explaining the
// refusal it answers, in the FORM's own static markup — visible before any
// click, so a correct refusal never reads as a bug.
//
// Review finding 3 (round 2): the original version of this test only
// checked the CONDITION phrases ("built via the staged cmd/stub path",
// "never going to call home") — neither of which says install/reconfigure
// actually REFUSES without one of them being true. This now also requires
// the plain rx-hint stating the refusal itself, and why it is the common
// case: sanitizeArgs() strips --psk from every persisted definition, and
// the baked key exists only for the staged cmd/stub path.
func TestFormExposesStagedAndAcceptNoCallbackWithTheirReasons(t *testing.T) {
	page := string(GraphHTML)
	form := pcBalancedDivBlock(t, page, `id="pc-col-form"`)

	if !strings.Contains(form, "--staged") {
		t.Errorf("the form does not expose --staged: %s", form)
	}
	if !strings.Contains(form, "built via the staged") || !strings.Contains(form, "cmd/stub") ||
		!strings.Contains(form, "baked PSK") {
		t.Errorf("--staged is exposed with no sentence explaining the refusal it answers: %s", form)
	}
	if !strings.Contains(form, "--accept-no-callback") {
		t.Errorf("the form does not expose --accept-no-callback: %s", form)
	}
	if !strings.Contains(form, "never going to call home") {
		t.Errorf("--accept-no-callback is exposed with no sentence explaining the refusal it "+
			"answers: %s", form)
	}
	// The refusal itself, not just the two conditions it turns on.
	if !strings.Contains(form, "refuses to run") {
		t.Errorf("the form never states that install/reconfigure REFUSES without one of the two "+
			"checkboxes — only the condition each checkbox asserts, which is not the same "+
			"thing an operator needs to predict the refusal BEFORE clicking: %s", form)
	}
	if !strings.Contains(form, "sanitizeArgs()") || !strings.Contains(form, "no baked key") {
		t.Errorf("the refusal sentence does not say WHY a stageless build has no baked key "+
			"(sanitizeArgs() strips --psk from every persisted definition): %s", form)
	}
}

// Review Focus 1's client half: the install path calls pcEncode for every
// filled param value. Two halves: (1) exactly one place in the card's OWN
// JS builds a persist command's argument array; (2) running the REAL
// pcPersistCommandParts + pcEncode against a stub form with filled values
// proves the values that reach the command string are genuinely
// b64:-encoded, not merely concatenated — and (review finding 6, round 2)
// that an unchecked bool sends an explicit 'false' rather than being
// dropped as empty.
//
// Review finding 5 (round 2): (1) used to be a PAGE-WIDE substring count of
// "pcEncode(", which cannot tell a call from a comment — it had already
// red-flagged a doc comment quoting the brief's own phrasing, and the "fix"
// was to reword production documentation to appease the test, which is
// backwards. This instead scopes to pcCardJS(t, page) (the card's own JS
// region, not the whole page, so unrelated code elsewhere using a similar
// shape cannot false-positive) and counts the STRUCTURAL shape of a persist
// command's argument array (`['persist', `) rather than a token that also
// appears in prose. Exactly one such array literal may exist in that
// region, and it must be the one inside pcPersistCommandParts, and that
// same function must also call pcEncode.
func TestFormSendsEncodedValues(t *testing.T) {
	page := string(GraphHTML)
	js := pcCardJS(t, page)

	commandArrayRe := regexp.MustCompile(`\[\s*'persist'\s*,`)
	if n := len(commandArrayRe.FindAllString(js, -1)); n != 1 {
		t.Errorf("found %d persist-command argument-array literals in the card's JS, want "+
			"exactly 1 — a second one means a second place builds a persist command string", n)
	}
	builder := extractJSFunc(t, page, "pcPersistCommandParts")
	if !commandArrayRe.MatchString(builder) {
		t.Errorf("pcPersistCommandParts does not itself build the persist command argument "+
			"array — the one structural occurrence found above lives somewhere else: %s", builder)
	}
	if !strings.Contains(builder, "pcEncode(") {
		t.Errorf("pcPersistCommandParts does not call pcEncode at all: %s", builder)
	}

	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not on PATH")
	}
	fn := strings.Join([]string{
		extractJSFunc(t, page, "pcEncode"),
		extractJSFunc(t, page, "pcPersistCommandParts"),
	}, "\n")
	script := pcFormStubDOM + "\n" + fn + `
pcSeedForm();
var payloadEl = pcMakeFormEl('input'); payloadEl.id = 'pc-param-payload'; payloadEl.value = '/opt/.rascal/x';
var nameEl = pcMakeFormEl('input'); nameEl.id = 'pc-param-name'; nameEl.value = 'should-not-be-sent';
var boolEl = pcMakeFormEl('input'); boolEl.id = 'pc-param-notify'; boolEl.type = 'checkbox'; boolEl.checked = false;
pcFormRegistry['pc-staged'].checked = false;
pcFormRegistry['pc-accept-no-callback'].checked = true;
var technique = { id: 'systemd-user', params: [
  { name: 'payload', kind: 'path', required: true, randomize: false, secret: false, default: '' },
  { name: 'name', kind: 'name', required: false, randomize: true, secret: false, default: '' },
  { name: 'notify', kind: 'bool', required: false, randomize: false, secret: false, default: 'true' }
] };
var parts = pcPersistCommandParts(technique, 'install', technique.id);
console.log(JSON.stringify({ parts: parts, encoded: pcEncode('/opt/.rascal/x'), encodedFalse: pcEncode('false') }));
`
	out := pcRunNode(t, node, script)
	partsRaw, ok := out["parts"].([]interface{})
	if !ok {
		t.Fatalf("no parts array returned: %v", out)
	}
	var parts []string
	for _, p := range partsRaw {
		parts = append(parts, p.(string))
	}
	cmd := strings.Join(parts, " ")
	encoded, _ := out["encoded"].(string)
	encodedFalse, _ := out["encodedFalse"].(string)

	if !strings.HasPrefix(encoded, "b64:") {
		t.Fatalf("pcEncode did not produce a b64: value: %q", encoded)
	}
	if !strings.Contains(cmd, "--payload="+encoded) {
		t.Errorf("the built command %q does not carry the filled param pcEncode-d, want "+
			"--payload=%s", cmd, encoded)
	}
	if strings.Contains(cmd, "should-not-be-sent") || strings.Contains(cmd, "--name=") {
		t.Errorf("the built command %q sent the Randomize param's value — it must be omitted "+
			"entirely, not merely left blank", cmd)
	}
	if !strings.Contains(cmd, "--accept-no-callback") {
		t.Errorf("the built command %q does not carry --accept-no-callback even though its "+
			"checkbox was checked", cmd)
	}
	if strings.Contains(cmd, "--staged") {
		t.Errorf("the built command %q carries --staged even though its checkbox was left "+
			"unchecked", cmd)
	}
	if !strings.HasPrefix(cmd, "persist install systemd-user ") {
		t.Errorf("the built command %q does not start with the expected verb and technique id", cmd)
	}
	// Finding 6: an UNCHECKED bool with a truthy Default must still send an
	// explicit 'false' — dropping it as "empty" would let resolve.go's own
	// Default fallback turn the click back into 'true', making the bool
	// impossible to switch off from this card.
	if !strings.Contains(cmd, "--notify="+encodedFalse) {
		t.Errorf("the built command %q does not send an explicit 'false' for the unchecked "+
			"bool param (want --notify=%s) — an unchecked bool with a truthy Default would be "+
			"impossible to turn off from this card", cmd, encodedFalse)
	}
}

// Randomize renders DISABLED with a "generated per engagement" value — never
// a prefilled Default, and never operator-editable — and pcPersistCommandParts
// never sends a value for it even if some other code path manages to put one
// on the element, so "cannot type into it" is enforced at both the control
// and the command-building layer, not merely by styling.
func TestRandomizedParamsAreNotOperatorEditable(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not on PATH")
	}
	page := string(GraphHTML)
	fn := pcFormFns(t, page)

	script := pcFormStubDOM + "\n" + fn + `
pcSeedForm();
var p = { name: 'name', kind: 'name', required: false, randomize: true, secret: false, default: 'should-never-appear' };
var row = pcRenderParamField(p);
var label = row.children[0];
var input = label.children[1];

// Simulate an operator forcing a value onto the disabled element anyway
// (e.g. via devtools) to prove the command builder refuses it independent
// of the disabled attribute actually being honoured by a browser.
input.disabled = false;
input.value = 'operator-typed-value';

var technique = { id: 't', params: [p] };
var parts = pcPersistCommandParts(technique, 'install', technique.id);
console.log(JSON.stringify({
  disabledByDefault: (function () {
    var p2 = { name: 'name', kind: 'name', required: false, randomize: true, secret: false, default: '' };
    var row2 = pcRenderParamField(p2);
    return row2.children[0].children[1].disabled;
  })(),
  valueByDefault: (function () {
    var p3 = { name: 'name', kind: 'name', required: false, randomize: true, secret: false, default: '' };
    var row3 = pcRenderParamField(p3);
    return row3.children[0].children[1].value;
  })(),
  defaultIgnored: input.value !== 'should-never-appear',
  parts: parts
}));
`
	out := pcRunNode(t, node, script)

	if v, _ := out["disabledByDefault"].(bool); !v {
		t.Errorf("a Randomize param's input is not disabled by default: %v", out)
	}
	generated, _ := out["valueByDefault"].(string)
	if generated == "" || generated == "should-never-appear" {
		t.Errorf("a Randomize param's input does not show a generated-per-engagement value, "+
			"and/or shows Param.Default instead: %q", generated)
	}
	if v, _ := out["defaultIgnored"].(bool); !v {
		t.Errorf("a Randomize param's rendered value echoed Param.Default instead of the " +
			"generated-per-engagement marker")
	}
	partsRaw, _ := out["parts"].([]interface{})
	var parts []string
	for _, p := range partsRaw {
		parts = append(parts, p.(string))
	}
	cmd := strings.Join(parts, " ")
	if strings.Contains(cmd, "--name=") || strings.Contains(cmd, "operator-typed-value") {
		t.Errorf("the built command %q sent a value for a Randomize param even after an "+
			"operator forced one onto the (supposedly disabled) element — the omission must "+
			"not depend on the browser actually honouring `disabled`", cmd)
	}
}

// Review finding 9 (round 2): #pc-install-btn was never disabled during the
// fetch, so a double-click could fire two installs whose replies race each
// other into the same result element — against a ledger-mutating action
// with a 30s timeout, the operator could end up with two entries and see
// only one reply. pcRunPersistAction is an async function, so it runs
// SYNCHRONOUSLY up to its first `await` — calling it without awaiting the
// returned promise and checking the button's own `disabled` property
// immediately afterwards observes exactly the window between "the click
// happened" and "the fetch resolved", which is the window a double-click
// would otherwise land in.
func TestInstallButtonIsDisabledForTheDurationOfTheRequest(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not on PATH")
	}
	page := string(GraphHTML)
	fn := strings.Join([]string{
		extractJSFunc(t, page, "pcEncode"),
		extractJSFunc(t, page, "pcPersistCommandParts"),
		extractJSFunc(t, page, "pcAfterPersistMutation"),
		extractJSFunc(t, page, "pcRunPersistAction"),
	}, "\n")
	script := pcFormStubDOM + "\n" + fn + `
pcSeedForm();
var selectedNodeId = 'peer1';
var fetchCalled = false;
var fetch = function () {
  fetchCalled = true;
  return Promise.reject(new Error('boom (deliberate, this test never needs a real reply)'));
};
var technique = { id: 'systemd-user', params: [] };
var btn = pcFormRegistry['pc-install-btn'];

(async function () {
  var p = pcRunPersistAction('install', technique.id, technique);
  // pcRunPersistAction has already run synchronously up to its first
  // 'await fetch(...)' by the time the call expression above returns.
  var duringDisabled = btn.disabled;
  var fetchCalledDuring = fetchCalled;
  await p;
  var afterDisabled = btn.disabled;
  console.log(JSON.stringify({
    duringDisabled: duringDisabled,
    fetchCalledDuring: fetchCalledDuring,
    afterDisabled: afterDisabled
  }));
})();
`
	out := pcRunNode(t, node, script)
	if v, _ := out["fetchCalledDuring"].(bool); !v {
		t.Fatalf("the fetch was not reached before the synchronous check ran — the test harness "+
			"itself is wrong, not what it is testing: %v", out)
	}
	if v, _ := out["duringDisabled"].(bool); !v {
		t.Errorf("#pc-install-btn is not disabled while a request is in flight — a double-click "+
			"could fire a second install before the first one's reply arrives: %v", out)
	}
	if v, _ := out["afterDisabled"].(bool); v {
		t.Errorf("#pc-install-btn is still disabled after the request finished (even though it "+
			"failed) — the operator would be locked out of the form: %v", out)
	}
}

// ─────────────────────────────────────────────────────────────────────────
// Task 14: the record column — state-matched actions and unclaimable
// findings. THE CARD SHIPS WITH THIS TASK.
// ─────────────────────────────────────────────────────────────────────────

// pcRecordStubDOM is the DOM Task 14's record-column functions need to run
// in node. Unlike pcFormStubDOM's own addEventListener (a silent no-op —
// Task 13 never needed to fire a click from a test), elements built here
// remember their listener as `_on<type>` so a test can invoke
// `el._onclick()` directly to simulate an operator's click — required by
// the reconfigure-guard test below, which must prove the guard runs INSIDE
// the handler itself (trap a), not merely via the `disabled` attribute
// (the same defense-in-depth shape Task 13's TestRandomizedParamsAreNotOperatorEditable
// already proves for Randomize params).
const pcRecordStubDOM = `
var pcRecordRegistry = {};
function pcMakeRecordEl(tag) {
  var el = {
    tagName: String(tag || 'div').toUpperCase(),
    _classes: [], children: [], style: {}, dataset: {},
    disabled: false, checked: false, value: '', type: '', title: ''
  };
  var _text = '';
  Object.defineProperty(el, 'className', {
    get: function () { return el._classes.join(' '); },
    set: function (v) { el._classes = String(v).split(/\s+/).filter(Boolean); }
  });
  Object.defineProperty(el, 'textContent', {
    get: function () { return _text; },
    set: function (v) { _text = String(v); el.children = []; }
  });
  Object.defineProperty(el, 'id', {
    get: function () { return el._id || ''; },
    set: function (v) { el._id = v; pcRecordRegistry[v] = el; }
  });
  el.classList = {
    add: function (c) { if (el._classes.indexOf(c) < 0) el._classes.push(c); },
    contains: function (c) { return el._classes.indexOf(c) >= 0; },
    toggle: function (c, v) {
      if (v === undefined) v = !this.contains(c);
      if (v) this.add(c); else el._classes = el._classes.filter(function (x) { return x !== c; });
    }
  };
  el.appendChild = function (c) { el.children.push(c); return c; };
  el.addEventListener = function (type, fn) { el['_on' + type] = fn; };
  el.querySelectorAll = function () { return []; };
  el.querySelector = function () { return null; };
  return el;
}
globalThis.document = {
  createElement: pcMakeRecordEl,
  getElementById: function (id) { return pcRecordRegistry[id] || null; },
  querySelector: function () { return null; },
  querySelectorAll: function () { return []; }
};
`

// pcFindActionsJS defines pcFindActions(row), which locates a row's
// action bar by its own className ('rx-actbar') rather than by position
// (Task 14 review Minor 9: `row.children[row.children.length - 1]` would
// keep passing TestRemovedRowsOfferNoActions for the wrong reason — "the
// last child has no buttons" — if anything were ever appended to a row
// AFTER the action bar; selecting by class only ever finds the actbar
// itself, wherever it sits).
const pcFindActionsJS = `
function pcFindActions(row) {
  for (var i = 0; i < row.children.length; i++) {
    if (row.children[i].className === 'rx-actbar') return row.children[i];
  }
  return null;
}
`

// pcRecordFns bundles the record column's own functions, in dependency
// order, for the node tests below — mirroring pcFormFns' own role for
// Task 13's functions.
func pcRecordFns(t *testing.T, page string) string {
	t.Helper()
	return strings.Join([]string{
		extractJSConst(t, page, "PC_STATE_ACTIONS"),
		extractJSFunc(t, page, "pcActionsForState"),
		extractJSConst(t, page, "PC_FOREIGN_COURTESY_NOTE"),
		extractJSConst(t, page, "PC_ADOPTABLE_OWNERSHIPS"),
		extractJSFunc(t, page, "pcBadge"),
		extractJSFunc(t, page, "pcRecordRow"),
		extractJSFunc(t, page, "pcRecordHostHeader"),
		extractJSFunc(t, page, "pcSimpleRowActionButton"),
		extractJSFunc(t, page, "pcReconfigureRowButton"),
		extractJSFunc(t, page, "pcFindingRow"),
	}, "\n")
}

// persist.StateRemoved offers NONE — a removed row must render zero action
// elements, never a greyed-out set and never a row indistinguishable from
// one that simply failed to render its actions.
func TestRemovedRowsOfferNoActions(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not on PATH")
	}
	page := string(GraphHTML)
	fn := pcRecordFns(t, page)
	script := pcRecordStubDOM + "\n" + fn + "\n" + pcFindActionsJS + `
var entry = { id: 'e1', technique_id: 'systemd-user', family: 'systemd-unit', state: 'removed' };
var row = pcRecordRow(entry, {});
var actions = pcFindActions(row);
console.log(JSON.stringify({ buttons: actions.children.length }));
`
	out := pcRunNode(t, node, script)
	if v, _ := out["buttons"].(float64); v != 0 {
		t.Errorf("a removed row rendered %v action button(s), want 0 — persist.StateRemoved "+
			"offers NONE per the per-state table", v)
	}
}

// TestUnknownStateExplainsItselfRatherThanLookingLikeRemoved is Task 14
// review Minor 11: a State this build's PC_STATE_ACTIONS has no entry for
// at all (TestEveryLedgerStateHasARenderedActionSet's own test-time
// concern) must not silently render AT RUNTIME exactly like a legitimate
// removed row — zero actions, nothing said. It must say so.
func TestUnknownStateExplainsItselfRatherThanLookingLikeRemoved(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not on PATH")
	}
	page := string(GraphHTML)
	fn := pcRecordFns(t, page)
	script := pcRecordStubDOM + "\n" + fn + "\n" + pcFindActionsJS + `
var entry = { id: 'e5', technique_id: 'systemd-user', family: 'systemd-unit', state: 'quantum-superposed' };
var row = pcRecordRow(entry, {});
var actions = pcFindActions(row);
console.log(JSON.stringify({ buttons: actions.children.length, rowText: row.textContent + row.children.map(function(c){return c.textContent;}).join('') }));
`
	out := pcRunNode(t, node, script)
	if v, _ := out["buttons"].(float64); v != 0 {
		t.Errorf("an unrecognised state rendered %v action button(s), want 0: %v", v, out)
	}
	text, _ := out["rowText"].(string)
	if !strings.Contains(text, "does not know the state") || !strings.Contains(text, "quantum-superposed") {
		t.Errorf("an unrecognised state did not explain itself on the row — it would read "+
			"identically to a genuine removed row: %q", text)
	}
}

// TestReconfigurePreconditionIsVisibleOnTheRowNotOnlyInATooltip is Task
// 14 review Minor 12: the dispatch's own wording for trap (a)'s option
// was "refusing the action unless the row's technique is the one the
// form is showing (and SAYING SO ON THE ROW)" — a `title` attribute is
// discoverable only on hover, which is not "on the row". Asserts the row
// carries the precondition as plain, always-visible text (not merely as
// the button's own title), for a state (installed) that offers
// reconfigure at all.
func TestReconfigurePreconditionIsVisibleOnTheRowNotOnlyInATooltip(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not on PATH")
	}
	page := string(GraphHTML)
	fn := pcRecordFns(t, page)
	script := pcRecordStubDOM + "\n" + fn + "\n" + pcDumpTextJS + `
var entry = { id: 'e6', technique_id: 'systemd-user', family: 'systemd-unit', state: 'installed' };
var row = pcRecordRow(entry, {});
console.log(JSON.stringify({ text: pcDumpText(row) }));
`
	out := pcRunNode(t, node, script)
	text, _ := out["text"].(string)
	if !strings.Contains(text, "reconfigure refuses unless the catalogue") || !strings.Contains(text, "systemd-user") {
		t.Errorf("the reconfigure precondition is not present as VISIBLE row text (only "+
			"checking textContent, which excludes title attributes): %q", text)
	}
}

// persist.StateUnknown offers verify-callback AND remove — never
// reconfigure (that is StateInstalled's own addition) — because the
// implant never answered, and teardown must treat the artefact as
// possibly present rather than reading silence as absence.
func TestUnknownRowsOfferVerifyAndRemove(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not on PATH")
	}
	page := string(GraphHTML)
	fn := pcRecordFns(t, page)
	script := pcRecordStubDOM + "\n" + fn + "\n" + pcFindActionsJS + `
var entry = { id: 'e2', technique_id: 'bashrc', family: 'shell-profile', state: 'unknown' };
var row = pcRecordRow(entry, {});
var actions = pcFindActions(row);
var ids = actions.children.map(function (b) { return b.id; });
console.log(JSON.stringify({ ids: ids }));
`
	out := pcRunNode(t, node, script)
	idsRaw, _ := out["ids"].([]interface{})
	var ids []string
	for _, v := range idsRaw {
		ids = append(ids, v.(string))
	}
	want := []string{"pc-row-action-verify-e2", "pc-row-action-remove-e2"}
	if len(ids) != len(want) {
		t.Fatalf("an unknown-state row rendered action ids %v, want exactly %v", ids, want)
	}
	for i, w := range want {
		if ids[i] != w {
			t.Errorf("an unknown-state row's action %d = %q, want %q (full set %v)", i, ids[i], w, ids)
		}
	}
	for _, id := range ids {
		if strings.Contains(id, "reconfigure") {
			t.Errorf("an unknown-state row offers a reconfigure action (%q) — persist.StateUnknown's "+
				"own row in the per-state table is verify-callback+remove only", id)
		}
	}
}

// TestUnknownThirdPartyFindingsHaveNoAction: B4/D2/R68. Assert the renderer
// attaches no action element on that ownership class, and that its Why is
// rendered in full.
func TestUnknownThirdPartyFindingsHaveNoAction(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not on PATH")
	}
	page := string(GraphHTML)
	fn := pcRecordFns(t, page)
	const why = "no engagement marker matched and no ledger row exists for this locator, so ownership cannot be established"
	script := pcRecordStubDOM + "\n" + fn + `
function hasButton(el) {
  if (el.tagName === 'BUTTON') return true;
  return (el.children || []).some(hasButton);
}
function dumpText(el) {
  var s = el.textContent || '';
  (el.children || []).forEach(function (c) { s += dumpText(c); });
  return s;
}
var finding = { locator: '/etc/cron.d/weird', ownership: 'unknown-third-party', techniqueId: '', why: '` + why + `', hasLedgerRow: false };
var row = pcFindingRow(finding);
console.log(JSON.stringify({ hasButton: hasButton(row), text: dumpText(row) }));
`
	out := pcRunNode(t, node, script)
	if v, _ := out["hasButton"].(bool); v {
		t.Errorf("an unknown-third-party finding's row carries an action element — B4/D2/Ruling "+
			"R68 requires none, ever: %v", out)
	}
	text, _ := out["text"].(string)
	if !strings.Contains(text, why) {
		t.Errorf("an unknown-third-party finding's Why is not rendered in full: got %q, want it "+
			"to contain %q", text, why)
	}
}

// TestFindingRowOnlyAdoptsTheTwoNamedOwnershipClasses is Task 14 review
// Finding 4: pcFindingRow's own guard used to be a BLACKLIST
// (`!== 'unknown-third-party'`), which is fail-OPEN — a fourth,
// weaker Ownership class added to pkg/persist later would get an adopt
// button by default. This ranges over persist.Ownerships() (a live Go
// call, test-only import of pkg/persist — the same pattern
// TestEveryLedgerStateHasARenderedActionSet already uses for
// persist.States()) rather than a hand-written two-item list, and
// requires: the two named classes (ours-confirmed, ours-likely) WITH no
// ledger row get an action element; unknown-third-party gets none; and —
// the property a blacklist could never prove — a FOURTH, HYPOTHETICAL
// class this allowlist does not name also gets none, simulating exactly
// the "Ownership grows a constant" scenario the dispatch is about.
func TestFindingRowOnlyAdoptsTheTwoNamedOwnershipClasses(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not on PATH")
	}
	page := string(GraphHTML)
	fn := pcRecordFns(t, page)

	var b strings.Builder
	b.WriteString("var out = {};\n")
	for _, o := range persist.Ownerships() {
		b.WriteString("out['" + string(o) + "'] = hasButton(pcFindingRow({ locator: '/x', ownership: '" +
			string(o) + "', techniqueId: '', why: 'because', hasLedgerRow: false }));\n")
	}
	// The hypothetical fourth class a blacklist would have gotten wrong.
	b.WriteString("out['hypothetical-fourth-class'] = hasButton(pcFindingRow({ locator: '/x', ownership: 'hypothetical-fourth-class', techniqueId: '', why: 'because', hasLedgerRow: false }));\n")
	b.WriteString("console.log(JSON.stringify(out));\n")

	script := pcRecordStubDOM + "\n" + fn + `
function hasButton(el) {
  if (el.tagName === 'BUTTON') return true;
  return (el.children || []).some(hasButton);
}
` + b.String()
	out := pcRunNode(t, node, script)

	want := map[persist.Ownership]bool{
		persist.OwnOursConfirmed:     true,
		persist.OwnOursLikely:        true,
		persist.OwnUnknownThirdParty: false,
	}
	for _, o := range persist.Ownerships() {
		got, _ := out[string(o)].(bool)
		if got != want[o] {
			t.Errorf("ownership %q: hasButton = %v, want %v", o, got, want[o])
		}
	}
	if got, _ := out["hypothetical-fourth-class"].(bool); got {
		t.Errorf("a hypothetical fourth Ownership class not named in PC_ADOPTABLE_OWNERSHIPS got " +
			"an adopt button — the allowlist must fail CLOSED on an unrecognised class, not " +
			"open it by default")
	}
}

// TestForeignRowDisablingIsLabelledAsCourtesyNotSafety: B1's wording
// requirement — the card's own text must not present the disable as the
// protection, because a reader who believes that will build the next
// surface without the lifecycle check.
//
// Scoped to PC_FOREIGN_COURTESY_NOTE's own extracted VALUE — the literal
// string the operator actually reads off a disabled button's title — not
// the whole pcCardJS region (which also contains this file's doc comments
// ABOUT that string). A first version of this test scanned the whole
// region and stayed green through a falsification that changed only the
// string's own wording, because an explanatory comment a few lines above
// the constant still said "courtesy" and "never the guard" — comments are
// not what an operator reads. Extracting just the one line closes that.
func TestForeignRowDisablingIsLabelledAsCourtesyNotSafety(t *testing.T) {
	page := string(GraphHTML)
	note := extractJSConst(t, page, "PC_FOREIGN_COURTESY_NOTE")
	low := strings.ToLower(note)

	if !strings.Contains(low, "courtesy") {
		t.Errorf("the foreign-row disable text never says it is a COURTESY: %s", note)
	}
	if !strings.Contains(note, "ErrWrongHost") {
		t.Errorf("the foreign-row disable text does not name persist.ErrWrongHost as the real guard: %s", note)
	}
	if !strings.Contains(low, "never the guard") {
		t.Errorf("the foreign-row disable text does not explicitly say the disable is NEVER the guard: %s", note)
	}
	// Task 14 review Minor 7: this list is a BLACKLIST of phrasings known
	// to present the disable as the protection, not an exhaustive grammar
	// of every way that could be said — "this disable prevents..." or a
	// novel rewording not on this list would slip through uncaught. The
	// three POSITIVE checks above ("courtesy", "never the guard",
	// ErrWrongHost named) are what actually carries the property this
	// test exists for; this blacklist only catches the specific regression
	// this task's own falsification reproduced (see the report), and is
	// kept as a second layer, not the primary guarantee.
	for _, bad := range []string{
		"disabled to prevent", "disabling this prevents", "this prevents",
		"protects against", "stops it from", "this blocks", "which prevents",
	} {
		if strings.Contains(low, bad) {
			t.Errorf("the foreign-row disable text presents the DISABLE ITSELF as the protection "+
				"(found %q) — design decision B1 requires the opposite: the disable is a courtesy, "+
				"never the guard: %s", bad, note)
		}
	}
}

// TestEveryLedgerStateHasARenderedActionSet requires a test-only import of
// pkg/persist so that adding a State and forgetting the card fails HERE
// rather than rendering a row with no actions at all — which would look
// identical to `removed`. Ranges over persist.States() rather than a
// hand-written []persist.State literal (see the report for why: it is
// persist.States(), not a hand enumeration, per the dispatch's own
// instruction to prefer it the moment a test would otherwise hand-list
// State's constants).
func TestEveryLedgerStateHasARenderedActionSet(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not on PATH")
	}
	page := string(GraphHTML)
	fn := strings.Join([]string{
		extractJSConst(t, page, "PC_STATE_ACTIONS"),
		extractJSFunc(t, page, "pcActionsForState"),
	}, "\n")
	states := persist.States()

	var b strings.Builder
	b.WriteString("var out = {};\n")
	for _, s := range states {
		b.WriteString("out['" + string(s) + "'] = pcActionsForState('" + string(s) + "');\n")
	}
	b.WriteString("console.log(JSON.stringify(out));\n")

	out := pcRunNode(t, node, fn+"\n"+b.String())

	want := map[persist.State][]string{
		persist.StateIntent:    {"verify", "remove"},
		persist.StateInstalled: {"verify", "reconfigure", "remove"},
		persist.StateUnknown:   {"verify", "remove"},
		persist.StateRemoved:   {},
	}
	for _, s := range states {
		raw, present := out[string(s)]
		if !present {
			t.Errorf("pcActionsForState(%q) is undefined — this persist.State has NO entry in "+
				"PC_STATE_ACTIONS at all, which would render identically to a legitimate "+
				"StateRemoved row (zero actions) rather than failing here", s)
			continue
		}
		arrRaw, _ := raw.([]interface{})
		var got []string
		for _, a := range arrRaw {
			got = append(got, a.(string))
		}
		wantVerbs := want[s]
		if len(got) != len(wantVerbs) {
			t.Errorf("state %q: actions = %v, want %v", s, got, wantVerbs)
			continue
		}
		for i := range wantVerbs {
			if got[i] != wantVerbs[i] {
				t.Errorf("state %q: actions = %v, want %v", s, got, wantVerbs)
				break
			}
		}
	}
}

// TestReconfigureRefusesToSendAnotherTechniquesValues closes trap (a)
// (Task 14 dispatch): pcPersistCommandParts reads param VALUES off column
// two's own form elements by NAME alone, and every catalogue technique
// shares at least one param name ('payload' here) — so a reconfigure that
// just forwarded whatever column two shows could silently send one
// technique's typed values under a DIFFERENT technique's id. This
// exercises the REAL shipped pcReconfigureRowButton, with the catalogue
// showing a technique ('bashrc') OTHER than the row's own ('systemd-user')
// and deliberately leaving bashrc's own distinguishing param ('name')
// present in the DOM with a value, so a wrong send would be easy to prove
// wrong, not merely absent for lack of a stray element to misread.
func TestReconfigureRefusesToSendAnotherTechniquesValues(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not on PATH")
	}
	page := string(GraphHTML)
	fn := strings.Join([]string{
		pcRecordFns(t, page),
		extractJSFunc(t, page, "pcTechniqueByID"),
		extractJSFunc(t, page, "pcEncode"),
		extractJSFunc(t, page, "pcPersistCommandParts"),
		extractJSFunc(t, page, "pcRunPersistAction"),
		extractJSFunc(t, page, "pcReconfigure"),
	}, "\n")

	script := pcRecordStubDOM + "\n" + fn + `
function pcAfterPersistMutation() {}
var selectedNodeId = 'peer1';
var pcCatalogue = null;
var pcSelectedTechnique = null;
var fetchCalls = [];
var fetch = function (url, opts) {
  fetchCalls.push(opts);
  return Promise.resolve({ json: function () { return Promise.resolve({ output: 'reconfigured' }); } });
};

pcCatalogue = { techniques: [
  { id: 'systemd-user', params: [
      { name: 'payload', kind: 'path', required: true, randomize: false, secret: false, default: '' },
      { name: 'scope', kind: 'enum', required: false, randomize: false, secret: false, default: '' }
  ] },
  { id: 'bashrc', params: [
      { name: 'payload', kind: 'path', required: true, randomize: false, secret: false, default: '' },
      { name: 'name', kind: 'name', required: false, randomize: false, secret: false, default: '' }
  ] }
] };

// Column two's form is CURRENTLY showing 'bashrc' while this ROW's own
// technique is 'systemd-user' — trap (a)'s exact hazard.
pcSelectedTechnique = 'bashrc';
var payloadEl = document.createElement('input'); payloadEl.id = 'pc-param-payload'; payloadEl.value = '/home/x/.bashrc-evil';
var nameEl = document.createElement('input'); nameEl.id = 'pc-param-name'; nameEl.value = 'whatever-bashrc-typed';
var recordResult = document.createElement('div'); recordResult.id = 'pc-record-result';

var entry = { id: 'e9', technique_id: 'systemd-user' };
var btn = pcReconfigureRowButton(entry);

// Mismatched click: must refuse synchronously, write the refusal to
// #pc-record-result, and never reach fetch at all.
btn._onclick();
var afterMismatch = { fetchCalls: fetchCalls.length, result: recordResult.textContent };

// The operator now ACTUALLY selects this row's own technique in the
// catalogue — bashrc's stale 'name' element is deliberately LEFT in the
// DOM (never removed) to prove pcPersistCommandParts only reads the
// MATCHED technique's own params array, not every element that happens
// to exist.
pcSelectedTechnique = 'systemd-user';
var scopeEl = document.createElement('select'); scopeEl.id = 'pc-param-scope'; scopeEl.value = 'user';
btn._onclick();

console.log(JSON.stringify({
  mismatchFetchCalls: afterMismatch.fetchCalls,
  mismatchResult: afterMismatch.result,
  matchFetchCalls: fetchCalls.length,
  sentCommand: fetchCalls.length ? JSON.parse(fetchCalls[fetchCalls.length - 1].body).command : ''
}));
`
	out := pcRunNode(t, node, script)

	if v, _ := out["mismatchFetchCalls"].(float64); v != 0 {
		t.Errorf("a reconfigure click while the catalogue showed a DIFFERENT technique still "+
			"reached fetch (%v calls) — trap (a) requires it refuse before building anything", v)
	}
	mismatchResult, _ := out["mismatchResult"].(string)
	if !strings.Contains(mismatchResult, "systemd-user") || !strings.Contains(strings.ToLower(mismatchResult), "refus") {
		t.Errorf("the mismatched click's refusal message %q does not explain which technique "+
			"the catalogue must show first", mismatchResult)
	}

	if v, _ := out["matchFetchCalls"].(float64); v != 1 {
		t.Fatalf("a reconfigure click after the catalogue genuinely showed this row's own "+
			"technique did not reach fetch exactly once: %v", v)
	}
	cmd, _ := out["sentCommand"].(string)
	if !strings.HasPrefix(cmd, "persist reconfigure e9 ") {
		t.Errorf("the sent command %q does not start with the expected verb and entry id", cmd)
	}
	if !strings.Contains(cmd, "--scope=") {
		t.Errorf("the sent command %q does not carry systemd-user's OWN param (--scope) — it "+
			"was not built from the matched technique's own schema: %q", cmd, cmd)
	}
	if strings.Contains(cmd, "--name=") {
		t.Errorf("the sent command %q carries bashrc's own distinguishing param (--name) even "+
			"though the matched technique is systemd-user — this is the exact wrong-value "+
			"hazard trap (a) exists to close: %q", cmd, cmd)
	}
}

// TestAdoptEncodesALocatorContainingASpace is Task 14 review Finding 5:
// `pcPersistCommandParts` built the positional argument raw, so a
// locator with a space in it — which the findings panel's own hint tells
// the operator to paste VERBATIM from the discover sweep — would split
// into two positionals at /api/exec's own strings.Fields before
// persistDecodeArgsFlagValues (controller/persist_encode.go, Ruling
// R113's own comment names this exact call site) ever had a chance to
// decode it, arriving at persistAdoptCmd truncated to pos[0]. Runs the
// REAL shipped pcAdopt end to end (through pcRunPersistAction and
// pcPersistCommandParts, with only `fetch` mocked) and decodes the
// SENT command's own positional with the same base64.RawURLEncoding
// pcEncode itself uses, rather than merely checking for a "b64:" prefix,
// so the test also proves nothing was lost or corrupted in the
// encode — not just that encoding happened at all.
func TestAdoptEncodesALocatorContainingASpace(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not on PATH")
	}
	page := string(GraphHTML)
	fn := strings.Join([]string{
		extractJSFunc(t, page, "pcEncode"),
		extractJSFunc(t, page, "pcPersistCommandParts"),
		extractJSFunc(t, page, "pcRunPersistAction"),
		extractJSFunc(t, page, "pcAdopt"),
	}, "\n")

	const locator = "/home/user/My Documents/.bashrc"
	script := pcRecordStubDOM + "\n" + fn + `
function pcAfterPersistMutation() {}
var selectedNodeId = 'peer1';
var fetchCalls = [];
var fetch = function (url, opts) {
  fetchCalls.push(opts);
  return Promise.resolve({ json: function () { return Promise.resolve({ output: 'adopted' }); } });
};
var btn = document.createElement('button'); btn.id = 'pc-adopt-btn';
var resultEl = document.createElement('div'); resultEl.id = 'pc-findings-result';
pcAdopt('` + locator + `');
console.log(JSON.stringify({ sent: fetchCalls.length ? JSON.parse(fetchCalls[0].body).command : '' }));
`
	out := pcRunNode(t, node, script)
	cmd, _ := out["sent"].(string)
	parts := strings.Fields(cmd)
	if len(parts) != 3 || parts[0] != "persist" || parts[1] != "adopt" {
		t.Fatalf("the sent command %q is not the expected 3-token 'persist adopt <positional>' shape", cmd)
	}
	enc := parts[2]
	if !strings.HasPrefix(enc, "b64:") {
		t.Fatalf("the locator positional %q was not encoded at all — a space in it would have "+
			"split across two positionals before the server ever saw it: full command %q", enc, cmd)
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(enc, "b64:"))
	if err != nil {
		t.Fatalf("the encoded locator %q did not decode as base64.RawURLEncoding (pcEncode's own "+
			"alphabet): %v", enc, err)
	}
	if string(raw) != locator {
		t.Errorf("decoding the sent locator gave %q, want the original %q — the encode/decode "+
			"round trip corrupted the value", raw, locator)
	}
}

// TestColumnThreeActionsNeverDisableColumnTwosInstallButton is Task 14
// review Finding 2 (folding in the report's own concern 3 / Minor 10):
// pcRemove/pcVerify pass btnEl explicitly, but nothing registered
// `pc-install-btn` in any test, so if a regression dropped that
// argument, pcRunPersistAction's own default-to-`#pc-install-btn`
// fallback would quietly grey out column two's own Install button in
// the browser while this test's stub — which never defines that id —
// would see `getElementById` return null and pass anyway. This registers
// `pc-install-btn` explicitly and asserts it is untouched (never
// disabled) across a pcRemove call, while the ROW's own button IS
// disabled mid-flight and re-enabled after — and, folding in the
// report's own concern 3, that the --staged/--accept-no-callback
// checkboxes (left checked in the DOM, exactly as they would be if the
// operator had just used column two) do not leak into the built
// `persist remove` command at all.
//
// Re-review item 2: a second scenario calls pcRunPersistAction directly
// with an EXPLICIT null for btnEl — simulating a missed `getElementById`
// lookup (not an omitted argument) — and asserts #pc-install-btn stays
// untouched across THAT call too. Before this fix, `btnEl ||
// document.getElementById('pc-install-btn')` could not tell "omitted"
// from "looked up and found nothing" apart (both are falsy), so a missed
// lookup would have fallen through to disabling column two's own
// button — trap (b)'s exact effect, reachable through a different route
// than the one the first scenario above closes.
func TestColumnThreeActionsNeverDisableColumnTwosInstallButton(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not on PATH")
	}
	page := string(GraphHTML)
	fn := strings.Join([]string{
		extractJSFunc(t, page, "pcEncode"),
		extractJSFunc(t, page, "pcPersistCommandParts"),
		extractJSFunc(t, page, "pcRunPersistAction"),
		extractJSFunc(t, page, "pcRemove"),
	}, "\n")

	script := pcRecordStubDOM + "\n" + fn + `
function pcAfterPersistMutation() {}
var selectedNodeId = 'peer1';
var pcInstallBtn = document.createElement('button'); pcInstallBtn.id = 'pc-install-btn';
var rowBtn = document.createElement('button'); rowBtn.id = 'pc-row-action-remove-e1';
var resultEl = document.createElement('div'); resultEl.id = 'pc-record-result';
var stagedEl = document.createElement('input'); stagedEl.id = 'pc-staged'; stagedEl.checked = true;
var acceptEl = document.createElement('input'); acceptEl.id = 'pc-accept-no-callback'; acceptEl.checked = false;
var lastBody = '';
var fetch = function (url, opts) {
  lastBody = opts.body;
  return Promise.resolve({ json: function () { return Promise.resolve({ output: 'removed' }); } });
};
(async function () {
  var p = pcRemove('e1');
  var duringInstallDisabled = pcInstallBtn.disabled;
  var duringRowDisabled = rowBtn.disabled;
  await p;
  var afterInstallDisabled = pcInstallBtn.disabled;
  var afterRowDisabled = rowBtn.disabled;
  var sentCommand = JSON.parse(lastBody).command;

  // Re-review item 2: a caller that passed an explicit null button (a
  // MISSED getElementById lookup, not an omitted argument) must disable
  // NOTHING, never fall back to #pc-install-btn. pcInstallBtn must stay
  // untouched across this call too.
  var nullBtnDuring, nullBtnAfter;
  var p2 = pcRunPersistAction('remove', 'e2', null, resultEl, null);
  nullBtnDuring = pcInstallBtn.disabled;
  await p2;
  nullBtnAfter = pcInstallBtn.disabled;

  console.log(JSON.stringify({
    duringInstallDisabled: duringInstallDisabled,
    duringRowDisabled: duringRowDisabled,
    afterInstallDisabled: afterInstallDisabled,
    afterRowDisabled: afterRowDisabled,
    sentCommand: sentCommand,
    nullBtnDuring: nullBtnDuring,
    nullBtnAfter: nullBtnAfter
  }));
})();
`
	out := pcRunNode(t, node, script)
	if v, _ := out["duringInstallDisabled"].(bool); v {
		t.Errorf("#pc-install-btn was disabled by a COLUMN THREE action (pcRemove) — trap (b) "+
			"requires it never be touched from this column: %v", out)
	}
	if v, _ := out["afterInstallDisabled"].(bool); v {
		t.Errorf("#pc-install-btn is disabled AFTER a pcRemove call completed, though it was never "+
			"supposed to be touched at all: %v", out)
	}
	if v, _ := out["duringRowDisabled"].(bool); !v {
		t.Errorf("the row's OWN remove button is not disabled while the request is in flight — "+
			"double-click protection on the wrong element (or none at all): %v", out)
	}
	if v, _ := out["afterRowDisabled"].(bool); v {
		t.Errorf("the row's own remove button is still disabled after the request completed — the "+
			"operator would be locked out of retrying: %v", out)
	}
	if v, _ := out["nullBtnDuring"].(bool); v {
		t.Errorf("#pc-install-btn was disabled when pcRunPersistAction was called with an EXPLICIT "+
			"null button (a missed lookup, not an omitted argument) — a missed lookup must disable "+
			"NOTHING, never fall back to column two's own control: %v", out)
	}
	if v, _ := out["nullBtnAfter"].(bool); v {
		t.Errorf("#pc-install-btn is disabled after a null-button call completed: %v", out)
	}
	cmd, _ := out["sentCommand"].(string)
	if strings.Contains(cmd, "--staged") || strings.Contains(cmd, "--accept-no-callback") {
		t.Errorf("the built `persist remove` command carries --staged/--accept-no-callback even "+
			"though they are column two's own install/reconfigure overrides, not remove's: %q", cmd)
	}
}

// pcStripHTMLComments removes `<!-- ... -->` blocks from s — used by tests
// that must check the OPERATOR-VISIBLE text of a region, not this file's
// own developer comments embedded inside the same markup block. Without
// this, a test could stay green through a falsification that removed the
// visible sentence entirely, because an explanatory HTML comment sitting
// right next to it in the same element still contained the words being
// searched for — exactly what a first version of
// TestRecordColumnExplainsHostUnreachableFailureIsNotProofOfAbsence (then
// named TestOrphanedRowsExplainWhyRemoveMayFailOnHostGone) did.
var pcHTMLCommentRe = regexp.MustCompile(`(?s)<!--.*?-->`)

func pcStripHTMLComments(s string) string {
	return pcHTMLCommentRe.ReplaceAllString(s, "")
}

// TestRecordColumnExplainsHostUnreachableFailureIsNotProofOfAbsence was
// TestOrphanedRowsExplainWhyRemoveMayFailOnHostGone until I-8 (final
// review) deleted persist.StateOrphaned: nothing in this codebase ever
// wrote it, so a card offering an actionable Remove for a state that could
// never actually appear on a real ledger row was a worse promise than
// removing the state entirely (MarkRemoved refused it on both backends,
// and the spine's own intent for it was superseded by Ruling C4 before it
// shipped). Ruling R91's own consequence — remove/reconfigure read a LIVE
// `persist facts` round trip before touching anything, which can fail for
// ANY row whose host is unreachable right now, regardless of that row's
// own recorded state — still needs saying; it is just no longer tied to a
// named ledger state the card can offer a dead-end action for. Checked
// once, statically, in #pc-col-record's own VISIBLE markup (not per-row —
// the explanation does not depend on which row's host is unreachable;
// HTML comments stripped first, see pcStripHTMLComments's own doc for why
// that matters here specifically).
func TestRecordColumnExplainsHostUnreachableFailureIsNotProofOfAbsence(t *testing.T) {
	page := string(GraphHTML)
	record := pcStripHTMLComments(pcBalancedDivBlock(t, page, `id="pc-col-record"`))
	// The markup wraps this sentence across lines for source readability;
	// a browser collapses that run of whitespace before anyone reads it,
	// so the VISIBLE-text check below does too — matching raw source
	// whitespace would make "not proof" (two words split across a line
	// break in the template) invisible to this guard for a reason that
	// has nothing to do with what the sentence actually says.
	low := strings.ToLower(strings.Join(strings.Fields(record), " "))
	if !strings.Contains(low, "host") || !strings.Contains(low, "fail") {
		t.Errorf("#pc-col-record's VISIBLE text does not explain that remove/reconfigure can FAIL "+
			"when the HOST cannot be reached (Ruling R91's consequence): %s", record)
	}
	// M-10: "is not" dropped — it is a fallback almost any prose
	// satisfies (including, trivially, "is not reachable" two sentences
	// earlier), which would let a future rewrite of this sentence green
	// this guard without actually saying a host-facts failure is not
	// proof of absence.
	if !strings.Contains(low, "not proof") && !strings.Contains(low, "does not mean") {
		t.Errorf("#pc-col-record's VISIBLE text does not say that a host-facts failure is NOT "+
			"proof the artefact is gone — a bare failure here would read as more certain than it "+
			"is: %s", record)
	}
	// I-8's own regression guard: this text must not come back to naming
	// "orphaned" as if persist.State still had a dedicated member for
	// "the host is gone" — it does not, deliberately, any more.
	if strings.Contains(low, "orphaned") {
		t.Errorf("#pc-col-record's VISIBLE text still names \"orphaned\" — persist.StateOrphaned "+
			"was deleted (I-8, final review) because nothing ever wrote it, so this text must not "+
			"imply a dedicated ledger state exists for \"the host is gone\": %s", record)
	}
}

// TestClaimedSlotRowsWarnAboutTheStrandedTeardownCaveat: Ruling R106's row
// half — a claimed KindSlot artefact is reachable by teardown but not
// removable by this tool; the row must say so. Runs the real
// pcRecordRow against a slot-kind entry and checks the caveat is present,
// and ABSENT for a discrete-kind entry (the caveat must not leak onto
// artefacts it does not apply to).
// TestClaimedSlotRowsWarnAboutTheStrandedTeardownCaveat is Ruling R106's
// row half, re-gated per Task 14 review Finding 3 / Ruling R118: on
// entry.unrestorable_slot (persistEntryToJSON's own provenance
// projection), never on Kind alone. Proves THREE cases: an unrestorable
// claim (Kind=slot, unrestorable_slot=true) carries the caveat; a
// HEALTHY installed slot (Kind=slot, unrestorable_slot=false — the
// shape Ruling R108 says must NOT get this sentence) does not; and a
// KindDiscrete row does not either.
func TestClaimedSlotRowsWarnAboutTheStrandedTeardownCaveat(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not on PATH")
	}
	page := string(GraphHTML)
	fn := pcRecordFns(t, page)
	script := pcRecordStubDOM + "\n" + fn + `
function dumpText(el) {
  var s = el.textContent || '';
  (el.children || []).forEach(function (c) { s += dumpText(c); });
  return s;
}
var unrestorableEntry = { id: 'e3', technique_id: 'bashrc', family: 'shell-profile', state: 'installed', kind: 'slot', unrestorable_slot: true, locator: '/home/u/.bashrc' };
var healthySlotEntry = { id: 'e3b', technique_id: 'bashrc', family: 'shell-profile', state: 'installed', kind: 'slot', unrestorable_slot: false, locator: '/home/u/.bashrc' };
var discreteEntry = { id: 'e4', technique_id: 'systemd-user', family: 'systemd-unit', state: 'installed', kind: 'discrete', locator: '/home/u/.config/systemd/user/x.service' };
console.log(JSON.stringify({
  unrestorableText: dumpText(pcRecordRow(unrestorableEntry, {})),
  healthySlotText: dumpText(pcRecordRow(healthySlotEntry, {})),
  discreteText: dumpText(pcRecordRow(discreteEntry, {}))
}));
`
	out := pcRunNode(t, node, script)
	unrestorableText, _ := out["unrestorableText"].(string)
	healthySlotText, _ := out["healthySlotText"].(string)
	discreteText, _ := out["discreteText"].(string)
	low := strings.ToLower(unrestorableText)
	if !strings.Contains(low, "strand") {
		t.Errorf("an unrestorable_slot:true row does not warn it may be reported STRANDED on remove: %s", unrestorableText)
	}
	if !strings.Contains(low, "by hand") {
		t.Errorf("an unrestorable_slot:true row's caveat does not say the operator must remove the "+
			"line by hand at the locator: %s", unrestorableText)
	}
	if strings.Contains(strings.ToLower(healthySlotText), "strand") {
		t.Errorf("a HEALTHY installed slot row (Kind=slot, unrestorable_slot=false) carries the "+
			"stranded caveat — gating on Kind alone is the exact opposite error Ruling R108 "+
			"forbids: %s", healthySlotText)
	}
	if strings.Contains(strings.ToLower(discreteText), "strand") {
		t.Errorf("a KindDiscrete row ALSO carries the slot/stranded caveat — it must not leak "+
			"onto an artefact shape it does not apply to: %s", discreteText)
	}
}

// pcRenderFns bundles pcRenderRecord's own dependency chain, for the two
// Finding-1 tests below that drive pcRenderRecord directly rather than
// only its leaf pieces (pcRecordRow, pcFindingRow, ...) — Task 14 review
// Finding 1: pcRenderRecord, pcRecordHostHeader and pcRenderRecordError
// were never loaded into any test at all, so a refactor rewriting
// `!== false` as `=== true`, or dropping the `!data.host_scoped` branch,
// could red nothing in the whole suite.
func pcRenderFns(t *testing.T, page string) string {
	t.Helper()
	return strings.Join([]string{
		pcRecordFns(t, page),
		extractJSFunc(t, page, "pcRenderRecordError"),
		extractJSFunc(t, page, "pcRenderRecord"),
	}, "\n")
}

// pcDumpText recursively concatenates every element's own textContent —
// used by the tests below to read a rendered row's full text without
// caring exactly which child element a given sentence landed on.
const pcDumpTextJS = `
function pcDumpText(el) {
  var s = el.textContent || '';
  (el.children || []).forEach(function (c) { s += pcDumpText(c); });
  return s;
}
`

// TestRecordStatusNamesUnscopedListAndFingerprintError is Task 14 review
// Finding 1, half 1: HostScoped false is the exact false-scope shape
// Ruling R59 was issued over, and SelectedFingerprintError says WHY the
// foreignness comparison could not be made at all — both must reach the
// operator through #pc-record-status's own rendered text, not merely
// through this renderer's branching. Runs the REAL shipped pcRenderRecord
// against a stub `#pc-record-status`/`#pc-record-hosts` pair.
func TestRecordStatusNamesUnscopedListAndFingerprintError(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not on PATH")
	}
	page := string(GraphHTML)
	fn := pcRenderFns(t, page)
	const fpErr = "could not read host facts for peer1: dispatch timeout"
	script := pcRecordStubDOM + "\n" + fn + `
var status = document.createElement('div'); status.id = 'pc-record-status';
var hostsEl = document.createElement('div'); hostsEl.id = 'pc-record-hosts';
pcRenderRecord({ host_scoped: false, engagement: '', selected_fingerprint_error: '` + fpErr + `', hosts: [] });
console.log(JSON.stringify({ statusClass: status.className, statusText: status.textContent }));
`
	out := pcRunNode(t, node, script)
	statusText, _ := out["statusText"].(string)
	statusClass, _ := out["statusClass"].(string)
	if !strings.Contains(strings.ToLower(statusText), "every host") {
		t.Errorf("host_scoped:false did not render a sentence naming EVERY host's rows: %q", statusText)
	}
	if !strings.Contains(statusText, fpErr) {
		t.Errorf("the status text does not carry SelectedFingerprintError verbatim: got %q, want it "+
			"to contain %q", statusText, fpErr)
	}
	if statusClass != "rx-err" {
		t.Errorf("an unscoped (host_scoped:false) status renders with class %q, want rx-err — this "+
			"is the false-scope shape Ruling R59 was issued over, and must not read as an ordinary hint", statusClass)
	}
}

// TestRecordRowsRenderForeignnessInThreeDistinctWays is Task 14 review
// Finding 1, half 2: ForeignToSelectedPeer's three states (true / false /
// null) must render three DISTINCT things, and null — "the comparison
// could not be made at all" — must not read as the operator's own host
// (the false case) either. Runs the REAL shipped pcRenderRecord against
// one host carrying three rows, one per state.
func TestRecordRowsRenderForeignnessInThreeDistinctWays(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not on PATH")
	}
	page := string(GraphHTML)
	fn := pcRenderFns(t, page)
	script := pcRecordStubDOM + "\n" + fn + "\n" + pcDumpTextJS + `
var status = document.createElement('div'); status.id = 'pc-record-status';
var hostsEl = document.createElement('div'); hostsEl.id = 'pc-record-hosts';
pcRenderRecord({
  host_scoped: true, engagement: 'eng1', hosts: [
    { fingerprint: 'fp1', target: 't1', entries: [
      { id: 'r-true',  technique_id: 'systemd-user', family: 'systemd-unit', state: 'intent', foreign_to_selected_peer: true },
      { id: 'r-false', technique_id: 'systemd-user', family: 'systemd-unit', state: 'intent', foreign_to_selected_peer: false },
      { id: 'r-null',  technique_id: 'systemd-user', family: 'systemd-unit', state: 'intent', foreign_to_selected_peer: null }
    ] }
  ]
});
// hostsEl.children[0] is the host header; rows follow in order.
var rows = hostsEl.children.slice(1);
console.log(JSON.stringify({
  trueText: pcDumpText(rows[0]),
  falseText: pcDumpText(rows[1]),
  nullText: pcDumpText(rows[2])
}));
`
	out := pcRunNode(t, node, script)
	trueText, _ := out["trueText"].(string)
	falseText, _ := out["falseText"].(string)
	nullText, _ := out["nullText"].(string)

	if !strings.Contains(trueText, "foreign to the selected peer") {
		t.Errorf("foreign_to_selected_peer:true did not render the foreign courtesy note: %q", trueText)
	}
	if strings.Contains(falseText, "foreign to the selected peer") || strings.Contains(falseText, "could not be compared") {
		t.Errorf("foreign_to_selected_peer:false rendered a caveat it should not carry at all: %q", falseText)
	}
	if !strings.Contains(nullText, "could not be compared") {
		t.Errorf("foreign_to_selected_peer:null did not render the 'could not be compared' caveat: %q", nullText)
	}
	if strings.Contains(nullText, "foreign to the selected peer") {
		t.Errorf("foreign_to_selected_peer:null rendered the TRUE case's own wording — the two must "+
			"read as distinct facts: %q", nullText)
	}
	if nullText == falseText {
		t.Errorf("foreign_to_selected_peer:null rendered IDENTICALLY to :false — null ('the "+
			"comparison could not be made at all') must not read as the operator's own host: "+
			"null=%q false=%q", nullText, falseText)
	}
	if !strings.Contains(nullText, "not shown as the operator") {
		t.Errorf("foreign_to_selected_peer:null does not explicitly say it is NOT shown as the "+
			"operator's own host: %q", nullText)
	}
}

// TestLedgerRowNamesBothArtefacts is design decision B7's deferred
// follow-up seen from the operator's side. controller/persist_json.go
// used to project a ledger row's locator and kind from Artefacts[0] and
// nothing else — complete for every family that existed then, since each
// writes exactly one artefact, and a half-truth the moment the
// vscode-extension family's rows became reachable: its apply writes a
// KindSlot entry in extensions.json at [0] AND the planted KindDiscrete
// directory at [1], and a row built from [0] alone named the index file
// while never mentioning the directory `persist remove` has to delete.
//
// The chosen shape is "render every artefact": the wire gained an
// `artefacts` list (persistArtefactJSON) and `locator`/`kind` kept their
// old meaning as the GOVERNING artefact, so this row now renders one line
// per artefact. Runs the REAL shipped pcRecordRow, because the fault
// being pinned was a rendering one — a Go-side restatement of the rule
// could stay green while the shipped function went back to one line.
func TestLedgerRowNamesBothArtefacts(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not on PATH")
	}
	page := string(GraphHTML)
	fn := pcRecordFns(t, page)
	script := pcRecordStubDOM + "\n" + fn + "\n" + pcDumpTextJS + `
var composite = {
  id: 'e-vsx', technique_id: 'vscode-extension-linux', family: 'vscode-extension',
  state: 'installed', kind: 'slot',
  locator: '/home/u/.vscode/extensions/extensions.json',
  artefacts: [
    { kind: 'slot',     locator: '/home/u/.vscode/extensions/extensions.json' },
    { kind: 'discrete', locator: '/home/u/.vscode/extensions/pub.name-1.0.0' }
  ],
  foreign_to_selected_peer: false
};
var single = {
  id: 'e-unit', technique_id: 'systemd-user', family: 'systemd-unit',
  state: 'installed', kind: 'discrete',
  locator: '/home/u/.config/systemd/user/x.service',
  artefacts: [ { kind: 'discrete', locator: '/home/u/.config/systemd/user/x.service' } ],
  foreign_to_selected_peer: false
};
var removedComposite = Object.assign({}, composite, { id: 'e-vsx-gone', state: 'removed' });
console.log(JSON.stringify({
  compositeText: pcDumpText(pcRecordRow(composite, {})),
  singleText: pcDumpText(pcRecordRow(single, {})),
  removedText: pcDumpText(pcRecordRow(removedComposite, {}))
}));
`
	out := pcRunNode(t, node, script)
	compositeText, _ := out["compositeText"].(string)
	singleText, _ := out["singleText"].(string)

	if !strings.Contains(compositeText, "/home/u/.vscode/extensions/extensions.json") {
		t.Errorf("a composite row does not name the index file it modified: %q", compositeText)
	}
	if !strings.Contains(compositeText, "/home/u/.vscode/extensions/pub.name-1.0.0") {
		t.Errorf("a composite row does not name the PLANTED DIRECTORY at artefacts[1] — this is "+
			"the artefact `persist remove` has to delete, and the one B7 recorded as missing "+
			"from the operator's own teardown view: %q", compositeText)
	}
	// Each line has to say WHICH artefact it is, or a composite row reads
	// as one known path next to an unexplained second one.
	if !strings.Contains(compositeText, "slot") || !strings.Contains(compositeText, "discrete") {
		t.Errorf("a composite row does not name each artefact's own kind beside its locator, so "+
			"the two lines cannot be told apart: %q", compositeText)
	}
	// A single-artefact row — every other family in this catalogue — must
	// not have lost its locator, and must not have gained a plural reading
	// of a list with one thing in it.
	if !strings.Contains(singleText, "/home/u/.config/systemd/user/x.service") {
		t.Errorf("a single-artefact row no longer names its locator at all: %q", singleText)
	}

	// Fix-round review Minor 5: a REMOVED composite row offers no actions
	// at all (PC_STATE_ACTIONS), so the multi-artefact line must not tell
	// its reader to go and confirm a teardown that is already recorded as
	// done. It must still LIST both artefacts — a removed row is the
	// teardown record, and the two paths are what it recorded — and must
	// still say remove was handed both rather than only the first.
	removedText, _ := out["removedText"].(string)
	for _, loc := range []string{
		"/home/u/.vscode/extensions/extensions.json",
		"/home/u/.vscode/extensions/pub.name-1.0.0",
	} {
		if !strings.Contains(removedText, loc) {
			t.Errorf("a REMOVED composite row stopped naming %q — a removed row is the teardown "+
				"record and must still show what it recorded: %q", loc, removedText)
		}
	}
	if strings.Contains(removedText, "when confirming teardown by hand") {
		t.Errorf("a REMOVED composite row still carries the live row's pending-teardown wording "+
			"while offering zero actions: %q", removedText)
	}
	if !strings.Contains(removedText, "was handed every one of them") {
		t.Errorf("a REMOVED composite row no longer says remove was handed every artefact, not "+
			"only the first — which is the fact a reader of a teardown record needs: %q", removedText)
	}
}

// pcWireTechnique is the subset of controller/persist_json.go's
// persistTechniqueJSON that the card's own render path actually reads
// (pcTechniqueRow, pcRenderForm, pcRenderCatalogue). It exists so the two
// tests below can drive those functions with the REAL persist.Catalogue()
// rather than a hand-written list of rows: a test that retypes the three
// vscode-extension rows into its own fixture would still pass if the
// catalogue dropped them.
//
// It deliberately does NOT re-declare the whole wire struct. The static
// package cannot import controller/ (package main), and a second full copy
// of that struct here would be exactly the duplication proof item 10 is
// about; the fields below are the ones the card reads, and
// controller/persist_json_test.go is where the wire shape itself is pinned.
type pcWireTechnique struct {
	ID       string        `json:"id"`
	Platform string        `json:"platform"`
	Family   string        `json:"family"`
	Scope    string        `json:"scope"`
	Kind     string        `json:"kind"`
	MITRE    []string      `json:"mitre"`
	BOF      string        `json:"bof"`
	Tier     string        `json:"tier"`
	Params   []pcWireParam `json:"params"`
}

type pcWireParam struct {
	Name      string   `json:"name"`
	Kind      string   `json:"kind"`
	Default   string   `json:"default"`
	Required  bool     `json:"required"`
	Randomize bool     `json:"randomize"`
	Secret    bool     `json:"secret"`
	Enum      []string `json:"enum,omitempty"`
	Note      string   `json:"note,omitempty"`
}

// pcWireCatalogue projects the WHOLE of persist.Catalogue() the way the
// server does, so a render driven by it sees the real neighbours of the
// rows under test rather than an isolated fixture.
func pcWireCatalogue() []pcWireTechnique {
	out := make([]pcWireTechnique, 0, len(persist.Catalogue()))
	for _, tq := range persist.Catalogue() {
		w := pcWireTechnique{
			ID: tq.ID, Platform: string(tq.Platform), Family: string(tq.Family),
			Scope: string(tq.Scope), Kind: string(tq.Kind), MITRE: tq.MITRE,
			BOF: tq.BOF, Tier: string(persist.EvidenceFor(tq.ID).Tier),
		}
		for _, p := range tq.Params {
			w.Params = append(w.Params, pcWireParam{
				Name: p.Name, Kind: string(p.Kind), Default: p.Default,
				Required: p.Required, Randomize: p.Randomize, Secret: p.Secret,
				Enum: p.Enum, Note: p.Note,
			})
		}
		out = append(out, w)
	}
	return out
}

// pcVSCodeExtensionRows is every FamilyVSCodeExtension row the catalogue
// actually ships, read from the catalogue itself.
func pcVSCodeExtensionRows(t *testing.T) []persist.Technique {
	t.Helper()
	var rows []persist.Technique
	for _, tq := range persist.Catalogue() {
		if tq.Family == persist.FamilyVSCodeExtension {
			rows = append(rows, tq)
		}
	}
	if len(rows) == 0 {
		t.Fatalf("persist.Catalogue() ships no %q row at all — there is nothing for the card to "+
			"show, and the two tests below would pass vacuously", persist.FamilyVSCodeExtension)
	}
	return rows
}

// TestPersistCardShowsTheVSCodeExtensionRows: plan 2's three new catalogue
// rows have to REACH the card. They need no card-side code to do it —
// pcRenderCatalogue iterates whatever `techniques` the wire carries — so
// this is the test that pins that, rather than code that would be the
// design's own named anti-goal ("a card with thirty hand-written forms",
// proof item 10). Two guards share that job and neither covers it alone:
// TestCatalogueColumnHasNoTechniqueIdentifiersInTheMarkup refuses a
// catalogue ID or family written into the card's markup or quoted in its
// JS, and the sibling form test below refuses a per-technique branch by
// counting generated fields — a hand-written row that names no identifier
// at all (keyed on `params.length`, say) would pass the first and fail the
// second. The first was widened twice for this: from four Linux ID
// literals to every catalogue ID (so it covers THESE rows at all), then to
// families (so it covers a `t.family === '…'` branch, which the review
// found it blind to).
//
// Driven by the REAL persist.Catalogue(), projected the way the server
// projects it, through the REAL shipped pcRenderCatalogue: each row must
// appear under ITS OWN platform tab, carrying its MITRE technique id
// (proof item 14's card half — the tag comes from Technique.MITRE off the
// wire, never a client-side lookup), and must NOT appear under another
// platform's tab, which is how a three-platform family would silently
// collapse into one.
func TestPersistCardShowsTheVSCodeExtensionRows(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not on PATH")
	}
	page := string(GraphHTML)
	rows := pcVSCodeExtensionRows(t)

	wire, err := json.Marshal(map[string]interface{}{
		"peer": "peer1", "probe_error": "", "probed": []interface{}{},
		"techniques": pcWireCatalogue(),
	})
	if err != nil {
		t.Fatalf("marshalling the catalogue for the wire: %v", err)
	}

	fn := strings.Join([]string{
		extractJSConst(t, page, "PC_TIERS"),
		extractJSFunc(t, page, "pcBadge"),
		extractJSFunc(t, page, "pcTierBadge"),
		extractJSFunc(t, page, "pcTechniqueRow"),
		extractJSFunc(t, page, "pcPlatformTabs"),
		extractJSFunc(t, page, "pcUncataloguedLabel"),
		extractJSFunc(t, page, "pcUncataloguedRow"),
		extractJSFunc(t, page, "pcUnknownPlatformHeader"),
		extractJSFunc(t, page, "pcSelectTechnique"),
		extractJSFunc(t, page, "pcReconcileSelection"),
		extractJSFunc(t, page, "pcRenderCatalogue"),
	}, "\n")

	for _, tq := range rows {
		platform := string(tq.Platform)
		script := pcCatalogueStubDOM + `
var pcCatalogue = null;
var pcActiveOS = null;
var pcUserPickedOS = false;
var pcSelectedTechnique = null;
` + fn + `
var data = ` + string(wire) + `;
data.peer_platform = ` + jsStringLiteral(platform) + `;
pcRenderCatalogue(data);

function allText(el) {
  var s = (el && el.textContent) || '';
  var kids = (el && el.children) || [];
  for (var i = 0; i < kids.length; i++) s += ' ' + allText(kids[i]);
  return s;
}
var rowsEl = pcCatRegistry['pc-cat-rows'];
console.log(JSON.stringify({
  activeOS: pcActiveOS,
  ids: rowsEl.children.map(function (c) { return c.dataset.pcTech || ''; }),
  text: allText(rowsEl),
  tabCount: (pcCatRegistry['pc-os-count-' + ` + jsStringLiteral(platform) + `] || {}).textContent
}));
`
		out := pcRunNode(t, node, script)
		if got, _ := out["activeOS"].(string); got != platform {
			t.Fatalf("%s: pcActiveOS = %q, want the row's own platform %q", tq.ID, got, platform)
		}

		var ids []string
		for _, v := range out["ids"].([]interface{}) {
			s, _ := v.(string)
			ids = append(ids, s)
		}
		if !pcContains(ids, tq.ID) {
			t.Errorf("%s does not render under the %q tab at all — the catalogue ships the row and "+
				"the card never shows it: rows=%v", tq.ID, platform, ids)
		}
		// Each row belongs to exactly one tab: a second vscode row showing
		// up here would mean the platform filter had stopped working, which
		// is how three rows for three platforms silently become one list.
		for _, other := range rows {
			if other.ID == tq.ID {
				continue
			}
			if pcContains(ids, other.ID) {
				t.Errorf("%s renders under the %q tab, which belongs to %s — the platform filter "+
					"is not holding: rows=%v", other.ID, platform, tq.ID, ids)
			}
		}

		text, _ := out["text"].(string)
		for _, m := range tq.MITRE {
			if !strings.Contains(text, m) {
				t.Errorf("%s's row does not carry its MITRE id %q — proof item 14's tagging comes "+
					"off Technique.MITRE on the wire, so a missing badge means the card dropped "+
					"it: %q", tq.ID, m, text)
			}
		}
		if !strings.Contains(text, string(tq.Family)) {
			t.Errorf("%s's row does not name its family %q: %q", tq.ID, tq.Family, text)
		}
		if count, _ := out["tabCount"].(string); count == "0" || count == "" {
			t.Errorf("the %q tab's own count reads %q while it renders %s — an operator reading the "+
				"tab strip would not know the row is there", platform, count, tq.ID)
		}
	}
}

// pcContains is strings.Contains for a slice, local to these two tests.
func pcContains(hay []string, needle string) bool {
	for _, s := range hay {
		if s == needle {
			return true
		}
	}
	return false
}

// jsStringLiteral quotes s for embedding in the node scripts above. json.Marshal
// of a Go string is a valid JS string literal and escapes the quotes.
func jsStringLiteral(s string) string {
	b, err := json.Marshal(s)
	if err != nil {
		return `""`
	}
	return string(b)
}

// TestPersistCardGeneratesTheVSCodeExtensionFormFromTheCatalogueParams is
// proof item 10 ("no hand-written form for a catalogue technique") applied
// to plan 2's own rows. The persistence design names "a card with thirty
// hand-written forms" as a failure outright, so the three new rows had to
// need NO new form code — and the way to show that is to run the REAL
// shipped pcRenderForm against the REAL catalogue row and count the fields
// it generated against the row's own Params. If someone ever special-cases
// this family in the form, the count stops matching.
func TestPersistCardGeneratesTheVSCodeExtensionFormFromTheCatalogueParams(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not on PATH")
	}
	page := string(GraphHTML)
	fn := pcFormFns(t, page)

	for _, tq := range pcVSCodeExtensionRows(t) {
		wire, err := json.Marshal(map[string]interface{}{"techniques": pcWireCatalogue()})
		if err != nil {
			t.Fatalf("marshalling the catalogue for the wire: %v", err)
		}
		script := pcFormStubDOM + "\n" + fn + `
pcCatalogue = ` + string(wire) + `;
pcSelectedTechnique = ` + jsStringLiteral(tq.ID) + `;
pcSeedForm();
pcRenderForm();
function allText(el) {
  var s = (el && el.textContent) || '';
  var kids = (el && el.children) || [];
  for (var i = 0; i < kids.length; i++) s += ' ' + allText(kids[i]);
  return s;
}
console.log(JSON.stringify({
  fields: pcFormRegistry['pc-form-fields'].children.length,
  bodyDisplay: pcFormRegistry['pc-form-body'].style.display,
  text: allText(pcFormRegistry['pc-form-fields'])
}));
`
		out := pcRunNode(t, node, script)
		if v, _ := out["fields"].(float64); int(v) != len(tq.Params) {
			t.Errorf("%s: the form generated %v field(s) for a catalogue row with %d param(s) — "+
				"the form is driven by the Param schema, never a per-technique branch (proof "+
				"item 10)", tq.ID, v, len(tq.Params))
		}
		if v, _ := out["bodyDisplay"].(string); v != "" {
			t.Errorf("%s: the form body is hidden (%q) for a technique the catalogue does ship", tq.ID, v)
		}
		text, _ := out["text"].(string)
		for _, p := range tq.Params {
			if !strings.Contains(text, p.Name) {
				t.Errorf("%s: the generated form has no field named %q: %q", tq.ID, p.Name, text)
			}
		}
	}
}

// TestPersistCardNeverClaimsLocality is the deliberate INVERSE of
// static/vscodeexttab_test.go's TestIACardStillClaimsLocality, and the pair
// is the point: that test fails if the Initial Access card ever STOPS
// saying "nothing egresses" (true for it — its builders only write local
// bytes), this one fails if the persistence card ever STARTS claiming
// anything of the kind. Every technique this card builds, applies or
// removes executes on a third-party host reached through the selected
// peer, so proof item 11 of the persistence design names "a card that
// claims locality" as an anti-goal outright. Neither half is meaningful
// read alone; do not delete either as redundant.
//
// Wider than TestPersistCardBannerDoesNotClaimLocality above, on purpose:
// that one guards the BANNER, which is where the posture is stated and
// where it has to keep being stated. This one sweeps the card's whole
// markup AND the card's own JS — the column copy, the hints, the runtime
// notes — because a locality claim added three columns away from the
// banner would be just as false and would pass that test untouched. The
// plan-2 rows this task brings to the card are the specific reason to
// widen it now: they are the first catalogue rows whose artefacts sit in
// a developer's own home directory, which is exactly the shape that
// tempts a "nothing leaves this machine" sentence.
func TestPersistCardNeverClaimsLocality(t *testing.T) {
	page := string(GraphHTML)
	markup := pcBalancedDivBlock(t, page, `id="pc-card"`)
	js := pcCardJS(t, page)

	// FOUR phrasings: the three TestPersistCardBannerDoesNotClaimLocality
	// checks the banner against ("nothing egresses", "local only", "no peer
	// is contacted") plus the hyphenated "local-only", which the banner
	// test's list does not carry. Strictly wider than that list, not "the
	// same list" — review Minor 3 caught the comment here claiming three
	// above a list of four, which was a false statement about the line
	// below it even though the extra entry only makes the guard stricter.
	for _, bad := range []string{"nothing egresses", "local only", "local-only", "no peer is contacted"} {
		if strings.Contains(strings.ToLower(markup), bad) {
			t.Errorf("#pc-card's markup carries %q — this card mutates a third-party host through "+
				"the selected peer, and that is Initial Access's wording, not this card's "+
				"(proof item 11)", bad)
		}
		if strings.Contains(strings.ToLower(js), bad) {
			t.Errorf("the persistence card's own JS carries %q — a claim of locality rendered at "+
				"runtime is the same false claim as one written into the markup (proof item 11)", bad)
		}
	}
}
