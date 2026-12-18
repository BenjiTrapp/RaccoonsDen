package main

// Source guards for the Recon card's Phone tab: the parts of its contract a
// browser test would only catch by accident.

import (
	"strings"
	"testing"

	"internal/sync-mesh/static"
)

// funcBody returns the source of a top-level JS function, up to the next
// top-level declaration.
func phoneUIFuncBody(t *testing.T, page, name string) string {
	t.Helper()
	i := strings.Index(page, "function "+name+"(")
	if i < 0 {
		t.Fatalf("function %s not found in graph.gohtml", name)
	}
	rest := page[i:]
	if j := strings.Index(rest, "\n}\n"); j > 0 {
		return rest[:j]
	}
	return rest
}

func TestPhoneTabSitsBetweenHuntAndGraph(t *testing.T) {
	page := string(static.GraphHTML)
	bar := page[strings.Index(page, `id="recon-tabs"`):]
	bar = bar[:strings.Index(bar, "</div>")]
	tabs := []string{`data-tab="hunt"`, `data-tab="phone"`, `data-tab="graph"`}
	last := -1
	for _, s := range tabs {
		i := strings.Index(bar, s)
		if i < 0 || i < last {
			t.Fatalf("tab %s missing or out of order (want hunt, phone, graph)", s)
		}
		last = i
	}
	panes := []string{`id="rx-pane-hunt"`, `id="rx-pane-phone"`, `id="rx-pane-graph"`}
	last = -1
	for _, s := range panes {
		i := strings.Index(page, s)
		if i < 0 || i < last {
			t.Fatalf("pane %s missing or out of order (want hunt, phone, graph)", s)
		}
		last = i
	}
	if !strings.Contains(phoneUIFuncBody(t, page, "reconTab"), "'phone'") {
		t.Error("reconTab() does not list 'phone', so the pane never shows")
	}
}

func TestPhoneEntityTypesExist(t *testing.T) {
	page := string(static.GraphHTML)
	i := strings.Index(page, "const RX_TYPES = [")
	if i < 0 {
		t.Fatal("RX_TYPES not found")
	}
	line := page[i : i+strings.Index(page[i:], "\n")]
	for _, ty := range []string{"'phone'", "'device'"} {
		if !strings.Contains(line, ty) {
			t.Errorf("RX_TYPES lacks %s", ty)
		}
	}
}

// The graph document is posted back whole on every autosave; a profile photo in
// it would be re-uploaded on every layout nudge and land in the report.
func TestPhoneMergeNeverTouchesThePhoto(t *testing.T) {
	body := phoneUIFuncBody(t, string(static.GraphHTML), "mergePhoneIntoGraph")
	for _, bad := range []string{"dataUrl", "data:", ".photo"} {
		if strings.Contains(body, bad) {
			t.Errorf("mergePhoneIntoGraph references %q: no photo data may enter the graph doc", bad)
		}
	}
	if !strings.Contains(body, "'unverified'") {
		t.Error("mergePhoneIntoGraph does not tag claim-derived entities unverified")
	}
}

// The confirmation line and Local only must use the zero-request path.
func TestPhoneLocalPathsSendNoEndpoints(t *testing.T) {
	page := string(static.GraphHTML)
	if !strings.Contains(phoneUIFuncBody(t, page, "reconPhoneConfirm"), "endpoints: []") {
		t.Error("reconPhoneConfirm does not send endpoints: [] — the confirmation line could make requests")
	}
	lookup := phoneUIFuncBody(t, page, "reconPhoneLookup")
	if !strings.Contains(lookup, "localOnly ? { phone: phone, region: region, endpoints: [] }") {
		t.Error("reconPhoneLookup(true) does not send endpoints: []")
	}
	if strings.Contains(page, "'doublecheck'") {
		t.Error("the UI must never send doublecheck; presence runs first on the server")
	}
}

// A confirmation answer for an earlier input must not enable Lookup for the
// current one, and an override armed for one input + region must not survive a
// change to either: A → B → A would otherwise re-arm a stop row that is gone.
func TestPhoneLookupSendsOnlyWhatWasConfirmed(t *testing.T) {
	page := string(static.GraphHTML)
	soon := phoneUIFuncBody(t, page, "reconPhoneConfirmSoon")
	for _, want := range []string{"++reconPhoneSeq", "reconPhoneConfirmedKey = ''", "reconPhoneArmed = ''"} {
		if !strings.Contains(soon, want) {
			t.Errorf("reconPhoneConfirmSoon lacks %q", want)
		}
	}
	if !strings.Contains(phoneUIFuncBody(t, page, "reconPhoneRegionChanged"), "reconPhoneConfirmSoon()") {
		t.Error("a region change does not go through reconPhoneConfirmSoon (no invalidation)")
	}
	confirm := phoneUIFuncBody(t, page, "reconPhoneConfirm")
	if !strings.Contains(confirm, "key !== reconPhoneInputKey()") || !strings.Contains(confirm, "reconPhoneConfirmedKey = key") {
		t.Error("reconPhoneConfirm does not tie its answer to the input + region it was asked for")
	}
	lookup := phoneUIFuncBody(t, page, "reconPhoneLookup")
	if !strings.Contains(lookup, "key !== reconPhoneConfirmedKey") {
		t.Error("reconPhoneLookup does not refuse an input + region the confirmation line has not shown")
	}
	if !strings.Contains(lookup, "reconPhoneArmed === key") {
		t.Error("the override is not tied to the exact input + region")
	}
	if !strings.Contains(phoneUIFuncBody(t, page, "reconPhoneButtons"), "reconPhoneArmed === reconPhoneConfirmedKey") {
		t.Error("the override label is not tied to the confirmed input + region")
	}
}

// reconPhoneLookup relabels whichever button was pressed; reconPhoneButtons,
// called from its finally, must give BOTH their labels back.
func TestPhoneButtonsGetTheirLabelsBack(t *testing.T) {
	page := string(static.GraphHTML)
	buttons := phoneUIFuncBody(t, page, "reconPhoneButtons")
	for _, want := range []string{"l.textContent = 'Local only'", "'Lookup anyway (override)' : 'Lookup'"} {
		if !strings.Contains(buttons, want) {
			t.Errorf("reconPhoneButtons does not restore a label: missing %q", want)
		}
	}
	lookup := phoneUIFuncBody(t, page, "reconPhoneLookup")
	if !strings.Contains(lookup, "finally {") || !strings.Contains(lookup[strings.Index(lookup, "finally {"):], "reconPhoneButtons(") {
		t.Error("reconPhoneLookup does not call reconPhoneButtons in its finally, so an error path keeps 'Looking up…'")
	}
}

// The server honours an override only where its stop held endpoints back
// (report.stopped). Arming it on any contactHit would offer a button that loops:
// no key, or the zero-request path, has nothing to override.
func TestPhoneOverrideArmsOnlyOnStopped(t *testing.T) {
	page := string(static.GraphHTML)
	lookup := phoneUIFuncBody(t, page, "reconPhoneLookup")
	i := strings.Index(lookup, "reconPhoneArmed = key")
	if i < 0 {
		t.Fatal("reconPhoneLookup never arms the override")
	}
	line := lookup[strings.LastIndex(lookup[:i], "\n"):i]
	if !strings.Contains(line, "d.stopped") {
		t.Errorf("the override is armed without d.stopped: %q", strings.TrimSpace(line))
	}
	if strings.Count(lookup, "reconPhoneArmed = key") != 1 {
		t.Error("the override is armed in more than one place")
	}
	render := phoneUIFuncBody(t, page, "renderPhone")
	j := strings.Index(render, "Lookup anyway (override)")
	if j < 0 || !strings.Contains(render[strings.LastIndex(render[:j], "\n"):j], "res.stopped") {
		t.Error("renderPhone offers 'Lookup anyway (override)' without res.stopped")
	}
	for _, want := range []string{"No WhatsApp OSINT key is configured", "would be stopped"} {
		if !strings.Contains(render, want) {
			t.Errorf("renderPhone lacks the stop-row wording %q for a hit with nothing to override", want)
		}
	}
}

// Enter in the number field calls reconPhoneLookup directly, past the disabled
// buttons, so the function itself must refuse while a lookup is in flight.
func TestPhoneLookupRefusesWhileBusy(t *testing.T) {
	page := string(static.GraphHTML)
	lookup := phoneUIFuncBody(t, page, "reconPhoneLookup")
	guard := strings.Index(lookup, "if (reconPhoneBusy) return;")
	fetch := strings.Index(lookup, "fetch(")
	if guard < 0 || fetch < 0 || guard > fetch {
		t.Fatal("reconPhoneLookup does not return early on reconPhoneBusy before it sends")
	}
	set := strings.Index(lookup, "reconPhoneBusy = true")
	if set < 0 || set > fetch {
		t.Error("reconPhoneLookup does not set reconPhoneBusy before the request")
	}
	fin := strings.Index(lookup, "finally {")
	if fin < 0 || !strings.Contains(lookup[fin:], "reconPhoneBusy = false") {
		t.Error("reconPhoneBusy is not cleared in the finally, so one error would lock the tab")
	}
	if !strings.Contains(phoneUIFuncBody(t, page, "reconPhoneButtons"), "!reconPhoneBusy") {
		t.Error("reconPhoneButtons re-enables the buttons while a lookup is in flight")
	}
}

// A business answer with neither a true flag nor a name (only a query echo)
// is not an account and must not become one in the graph.
func TestPhoneBusinessFoldNeedsAFlagOrAName(t *testing.T) {
	body := phoneUIFuncBody(t, string(static.GraphHTML), "mergePhoneIntoGraph")
	if strings.Contains(body, "f.is_business !== 'false') {") && !strings.Contains(body, "f.is_business === 'true'") {
		t.Error("mergePhoneIntoGraph folds any business answer that is not explicitly false")
	}
	if !strings.Contains(body, "f.is_business === 'true' || (f.business_name && f.is_business !== 'false')") {
		t.Error("mergePhoneIntoGraph's business rule is not is_business true, or a business name without a false flag")
	}
}
