package static

// Structural guards for the Initial Access card's VS Code extension tab
// (Task 5). Follows buildertabs_test.go's own rule for why: match on
// ATTRIBUTES rather than whole tags, because an earlier guard in this
// codebase broke when a new attribute moved the literal it searched for.

import (
	"strings"
	"testing"
)

// The tab button and its pane must both exist, wired to each other the way
// iaTab() expects (see iatabs_test.go for the general pane/tab guard — this
// one pins the specific tab this task adds).
func TestIACardHasAVSCodeExtTab(t *testing.T) {
	page := string(GraphHTML)

	if !strings.Contains(page, `data-tab="vscodeext"`) {
		t.Error(`no tab button carries data-tab="vscodeext"`)
	}
	if !strings.Contains(page, `onclick="iaTab('vscodeext')"`) {
		t.Error("the vscodeext tab button does not call iaTab('vscodeext')")
	}
	if !strings.Contains(page, `id="ia-pane-vscodeext"`) {
		t.Error(`no pane carries id="ia-pane-vscodeext"`)
	}
}

// Ruling F5 / the controller's own note: this is the deliberate INVERSE of
// static/persistcard_test.go's TestPersistCardNeverClaimsLocality (and of
// TestPersistCardBannerDoesNotClaimLocality beside it), which assert that
// card NEVER claims "nothing egresses" (because it dials out to the
// implant's own peer). Both of those now exist — plan 2's task 7 wrote the
// wider of the two — so this comment names them rather than describing a
// test a later plan will add. This card still deserves the promise — the
// vscodeext tab it just gained contacts no peer either, it only writes
// local bytes — so this guard pins the warning staying true rather than
// silently eroding the next time a tab is added here. Do not delete this as
// vacuous: the pair (this test here, the persistence-card tests there) is
// the point, and each half is only meaningful while compared against its
// sibling.
func TestIACardStillClaimsLocality(t *testing.T) {
	page := string(GraphHTML)
	i := strings.Index(page, `id="ia-warn"`)
	if i < 0 {
		t.Fatal(`#ia-warn not found`)
	}
	end := strings.Index(page[i:], "</div>")
	if end < 0 {
		t.Fatal("could not find the end of #ia-warn")
	}
	warn := page[i : i+end]
	if !strings.Contains(warn, "nothing egresses") {
		t.Error(`#ia-warn no longer says "nothing egresses" — the Initial Access card's ` +
			"builders (including the new vscodeext tab) are still local-only, and this " +
			"card should keep saying so")
	}
}

// The artefact is useless without the lure URI, so the pane must carry a
// field the operator can copy it from, and the build function must actually
// write the response's lureUri into it.
func TestVSCodeExtPaneShowsTheLureURI(t *testing.T) {
	page := string(GraphHTML)

	start := strings.Index(page, `id="ia-pane-vscodeext"`)
	if start < 0 {
		t.Fatal(`#ia-pane-vscodeext not found`)
	}
	end := strings.Index(page[start:], `id="ia-pane-clickfix"`)
	if end < 0 {
		t.Fatal("could not bound the vscodeext pane")
	}
	pane := page[start : start+end]

	if !strings.Contains(pane, `id="ia-vsx-lure"`) {
		t.Error("the pane has no #ia-vsx-lure field for the operator to copy the lure URI from")
	}
	if !strings.Contains(pane, `readonly`) {
		t.Error("the lure field is not read-only — it is a copy target, not an input")
	}

	fn := page[strings.Index(page, "async function iaBuildVSCodeExt()"):]
	fn = fn[:strings.Index(fn, "\n}")]
	if !strings.Contains(fn, "ia-vsx-lure") {
		t.Error("iaBuildVSCodeExt() never writes into #ia-vsx-lure, so the lure URI never reaches the operator")
	}
	if !strings.Contains(fn, "d.lureUri") {
		t.Error("iaBuildVSCodeExt() never reads lureUri off the response")
	}
}

// vscodeExtPane returns the pane's markup, bounded by the next pane's id.
func vscodeExtPane(t *testing.T, page string) string {
	t.Helper()
	start := strings.Index(page, `id="ia-pane-vscodeext"`)
	if start < 0 {
		t.Fatal(`#ia-pane-vscodeext not found`)
	}
	end := strings.Index(page[start:], `id="ia-pane-clickfix"`)
	if end < 0 {
		t.Fatal("could not bound the vscodeext pane")
	}
	return page[start : start+end]
}

// Important finding I3 of the whole-branch review, the half about the card:
// Review Focus 5 asked for the icon byte cap to be "exported for the card to
// show", and MaxIconBytes was exported but surfaced nowhere — an operator
// with a 1 MB PNG learned it from a 400. webweapon.MaxLogoBytes is the
// sibling that does this right: the number travels on the capability's own
// API entry AND the cap is named in the copy beside the file input.
func TestVSCodeExtPaneNamesTheIconCap(t *testing.T) {
	page := string(GraphHTML)
	pane := vscodeExtPane(t, page)

	// 512 KiB is pkg/vscodeext.MaxIconBytes. The literal is what an operator
	// reads before uploading, so it has to be in the markup.
	if !strings.Contains(pane, "512 KiB") {
		t.Error("the pane never names the icon byte cap, so the operator meets it as a 400")
	}

	fn := page[strings.Index(page, "async function iaBuildVSCodeExt()"):]
	fn = fn[:strings.Index(fn, "\n}")]
	if !strings.Contains(fn, "iaVsxLoadIconCap") {
		t.Error("iaBuildVSCodeExt() does not consult the server's own maxIconBytes before posting")
	}
	loader := page[strings.Index(page, "async function iaVsxLoadIconCap()"):]
	loader = loader[:strings.Index(loader, "\n}")]
	if !strings.Contains(loader, "maxIconBytes") {
		t.Error("iaVsxLoadIconCap() does not read maxIconBytes off /api/initaccess/info — the cap would be a second, drifting copy")
	}
}

// The icon claim is the one piece of this pane's copy that was corrected by
// a measurement rather than by argument: the pane used to say the icon is
// "Shown in the Extensions view and the install prompt" while package.json
// carried no "icon" field at all, so nothing could render it. The field is
// there now and the Extensions-view half was observed on VS Code 1.133.0 —
// the install prompt was NOT, and the copy must not quietly re-acquire it.
func TestVSCodeExtPaneDoesNotClaimTheInstallPromptShowsTheIcon(t *testing.T) {
	page := string(GraphHTML)
	pane := vscodeExtPane(t, page)

	iconInput := strings.Index(pane, `id="ia-vsx-icon"`)
	if iconInput < 0 {
		t.Fatal("the pane has no icon input")
	}
	labelStart := strings.LastIndex(pane[:iconInput], "<label")
	if labelStart < 0 {
		t.Fatal("could not find the icon input's own label")
	}
	iconLabel := pane[labelStart:iconInput]

	if !strings.Contains(iconLabel, "Extensions view") {
		t.Error("the icon copy no longer says where the icon was measured to render")
	}
	if !strings.Contains(iconLabel, "install prompt was NOT observed") {
		t.Error("the icon copy does not name the install prompt as unobserved — it was never measured, " +
			"and an earlier version of this copy claimed it")
	}
}
