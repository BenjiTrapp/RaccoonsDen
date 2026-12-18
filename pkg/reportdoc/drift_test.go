package reportdoc

// Tests for template drift.
//
// THE PROPERTY THAT MATTERS IS ATTRIBUTION, not comparison. Telling "this
// project is behind the engine" from "the operator wrote something here" is
// the whole reason this code exists, and getting it backwards is worse than
// not having it: it would either offer to overwrite somebody's writing as a
// safe default, or refuse to fix machinery nobody has touched.

import (
	"strings"
	"testing"
)

// scaffoldStored builds the stored-file set a project created from the CURRENT
// template would have, fingerprints included.
func scaffoldStored(t *testing.T, b Branding) []StoredFile {
	t.Helper()
	files, err := Scaffold(b)
	if err != nil {
		t.Fatal(err)
	}
	out := make([]StoredFile, 0, len(files))
	for _, f := range files {
		out = append(out, StoredFile{
			Path: f.Path, Kind: f.Kind, Body: f.Body,
			TmplHash: TemplateHash(f.Body),
		})
	}
	return out
}

func entryFor(rep DriftReport, path string) (DriftEntry, bool) {
	for _, e := range rep.Entries {
		if e.Path == path {
			return e, true
		}
	}
	return DriftEntry{}, false
}

// A project created from today's template is up to date, and says so. If this
// fails, every project reports drift and the pane becomes noise.
func TestFreshProjectHasNoDrift(t *testing.T) {
	b := Branding{Engagement: "acme", Company: "Acme"}
	b.Normalize("acme")
	rep, err := Drift(scaffoldStored(t, b), b)
	if err != nil {
		t.Fatal(err)
	}
	if !rep.UpToDate {
		var bad []string
		for _, e := range rep.Entries {
			if e.State != DriftCurrent {
				bad = append(bad, e.Path+"="+string(e.State))
			}
		}
		t.Errorf("a freshly scaffolded project reports drift: %v", bad)
	}
}

// THE CENTRAL CASE. A file untouched since scaffolding, with the template moved
// on, is "behind" and refreshable. A file the operator changed is "edited" and
// is not — even though the stored body differs from the template in both cases,
// which is exactly why comparing bodies alone cannot work.
func TestDriftTellsBehindFromEdited(t *testing.T) {
	b := Branding{Engagement: "acme", Company: "Acme"}
	b.Normalize("acme")
	stored := scaffoldStored(t, b)

	// Both files are MACHINERY, so the only thing separating them is the
	// fingerprint. Using a prose chapter for the edited half would prove
	// nothing here, because prose has its own verdict — see
	// TestProseTheOperatorWroteIsNotReportedAsDrift.
	for i := range stored {
		switch stored[i].Path {
		case "preamble.tex":
			// The engine moved on: the body is what an OLDER template gave,
			// and the fingerprint matches that older body — nobody touched it.
			stored[i].Body += "\n% an older template\n"
			stored[i].TmplHash = TemplateHash(stored[i].Body)
		case MainTeX:
			// The operator hand-patched the master document: the fingerprint
			// still points at what the template gave, and the body no longer
			// matches it.
			stored[i].Body += "\n% von Hand angepasst\n"
		}
	}

	rep, err := Drift(stored, b)
	if err != nil {
		t.Fatal(err)
	}

	pre, ok := entryFor(rep, "preamble.tex")
	if !ok {
		t.Fatal("preamble.tex is not in the report")
	}
	if pre.State != DriftBehind {
		t.Errorf("an untouched preamble is %q, want %q", pre.State, DriftBehind)
	}
	if !pre.Refreshable() {
		t.Error("an untouched file is not offered as refreshable, so the machinery " +
			"fix can never reach an existing project")
	}
	if !pre.Machinery {
		t.Error("preamble.tex is not marked as machinery, so a refresh cannot " +
			"default to the safe subset")
	}

	mt, ok := entryFor(rep, MainTeX)
	if !ok {
		t.Fatal("main.tex is not in the report")
	}
	if mt.State != DriftEdited {
		t.Errorf("a hand-patched main.tex is %q, want %q", mt.State, DriftEdited)
	}
	if mt.Refreshable() {
		t.Error("an edited file is offered as refreshable — the default would " +
			"discard somebody's work")
	}

	if rep.Behind != 1 || rep.Edited != 1 {
		t.Errorf("counted behind=%d edited=%d, want 1 and 1", rep.Behind, rep.Edited)
	}
}

// A project created before the fingerprint existed cannot have its difference
// attributed, and must NOT be guessed at as safe.
func TestNoFingerprintIsUnknownAndNotRefreshable(t *testing.T) {
	b := Branding{Engagement: "acme", Company: "Acme"}
	b.Normalize("acme")
	stored := scaffoldStored(t, b)
	for i := range stored {
		if stored[i].Path == "preamble.tex" {
			stored[i].Body += "\n% older\n"
			stored[i].TmplHash = "" // the pre-fingerprint era
		}
	}
	rep, err := Drift(stored, b)
	if err != nil {
		t.Fatal(err)
	}
	e, _ := entryFor(rep, "preamble.tex")
	if e.State != DriftUnknown {
		t.Errorf("a difference with no recorded origin is %q, want %q",
			e.State, DriftUnknown)
	}
	if e.Refreshable() {
		t.Error("an unattributable difference is offered as safe; it cannot be, " +
			"because the operator may have written it")
	}
	if rep.UpToDate {
		t.Error("the report claims to be up to date despite an unknown difference")
	}
}

// Generated files cannot drift: Sync rewrites them from the store every time,
// so a difference there is a pending sync and not a template problem. Reporting
// them would fill the pane with noise nobody can act on.
func TestGeneratedFilesAreNotComparedAtAll(t *testing.T) {
	b := Branding{Engagement: "acme", Company: "Acme"}
	b.Normalize("acme")
	stored := scaffoldStored(t, b)
	for i := range stored {
		if IsGenerated(stored[i].Path) {
			stored[i].Body = "completely different"
			stored[i].TmplHash = "stale"
		}
	}
	rep, err := Drift(stored, b)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range rep.Entries {
		if IsGenerated(e.Path) {
			t.Errorf("%s is generated but appears in the drift report as %q",
				e.Path, e.State)
		}
	}
	if !rep.UpToDate {
		t.Error("mangled generated files made the template look drifted")
	}
}

// A chapter the operator added is theirs. It must be reported as extra and
// never as something to refresh — there is nothing to refresh it from.
func TestOperatorAddedFileIsExtraNotMissing(t *testing.T) {
	b := Branding{Engagement: "acme", Company: "Acme"}
	b.Normalize("acme")
	stored := append(scaffoldStored(t, b), StoredFile{
		Path: "content/80-annex.tex", Kind: KindAuthored, Body: "Mein Anhang.\n",
	})
	rep, err := Drift(stored, b)
	if err != nil {
		t.Fatal(err)
	}
	e, ok := entryFor(rep, "content/80-annex.tex")
	if !ok {
		t.Fatal("an added chapter is missing from the report")
	}
	if e.State != DriftExtra {
		t.Errorf("an added chapter is %q, want %q", e.State, DriftExtra)
	}
	if e.Refreshable() {
		t.Error("an operator's own chapter is offered as refreshable")
	}
	if !rep.UpToDate {
		t.Error("an added chapter made the template look drifted; it is not the " +
			"engine's business")
	}
}

// A file the template has and the project does not is missing and IS
// refreshable: there is template content for it and no operator work to lose.
func TestMissingTemplateFileIsRefreshable(t *testing.T) {
	b := Branding{Engagement: "acme", Company: "Acme"}
	b.Normalize("acme")
	full := scaffoldStored(t, b)
	var stored []StoredFile
	for _, f := range full {
		if f.Path == "content/20-timeline.tex" {
			continue
		}
		stored = append(stored, f)
	}
	rep, err := Drift(stored, b)
	if err != nil {
		t.Fatal(err)
	}
	e, ok := entryFor(rep, "content/20-timeline.tex")
	if !ok {
		t.Fatal("a file the template has was not reported as missing")
	}
	if e.State != DriftMissing || !e.Refreshable() {
		t.Errorf("a missing template file is %q, refreshable=%v", e.State, e.Refreshable())
	}
}

// The branding is substituted into the skeleton at creation time, so the
// comparison has to use the project's own branding — otherwise every project
// with non-default paper or font reports its machinery as drifted.
func TestDriftComparesAgainstTheProjectsOwnBranding(t *testing.T) {
	b := Branding{Engagement: "acme", Company: "Acme", Paper: "letterpaper", FontSize: "12pt"}
	b.Normalize("acme")
	stored := scaffoldStored(t, b)

	// Against its own branding: clean.
	rep, err := Drift(stored, b)
	if err != nil {
		t.Fatal(err)
	}
	if !rep.UpToDate {
		t.Errorf("a letterpaper project reports drift against its own branding")
	}

	// Against different branding: main.tex carries the class options, so it
	// must show up — this is the proof the branding is actually being used.
	other := Branding{Engagement: "acme", Company: "Acme", Paper: "a4paper", FontSize: "10pt"}
	other.Normalize("acme")
	rep2, err := Drift(stored, other)
	if err != nil {
		t.Fatal(err)
	}
	if e, _ := entryFor(rep2, MainTeX); e.State == DriftCurrent {
		t.Error("main.tex compares equal under different paper and font settings, " +
			"so the branding is not reaching the comparison")
	}
}

// The diff summary must show the CODE that changed, not reworded comments: a
// template's prose changes constantly and says nothing about whether the
// machinery moved.
func TestDiffSummaryIgnoresComments(t *testing.T) {
	b := Branding{Engagement: "acme", Company: "Acme"}
	b.Normalize("acme")
	stored := scaffoldStored(t, b)
	for i := range stored {
		if stored[i].Path == "preamble.tex" {
			// Only comments differ.
			stored[i].Body = strings.Replace(stored[i].Body,
				"% Bibliography.", "% Bibliography, reworded completely.", 1)
			stored[i].TmplHash = TemplateHash(stored[i].Body)
		}
	}
	rep, err := Drift(stored, b)
	if err != nil {
		t.Fatal(err)
	}
	e, _ := entryFor(rep, "preamble.tex")
	if e.State != DriftBehind {
		t.Fatalf("expected the comment-only change to register as behind, got %q", e.State)
	}
	if len(e.Added) != 0 || len(e.Removed) != 0 {
		t.Errorf("the summary lists comment-only changes as code: added=%v removed=%v",
			e.Added, e.Removed)
	}
}

// TemplateBodies is what a refresh writes. It must refuse anything the template
// does not own, and anything Sync owns.
func TestTemplateBodiesRefusesWhatItDoesNotOwn(t *testing.T) {
	b := Branding{Engagement: "acme", Company: "Acme"}
	b.Normalize("acme")

	got, err := TemplateBodies([]string{"preamble.tex", MainTeX}, b)
	if err != nil {
		t.Fatalf("refusing the files it does own: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("returned %d files for 2 paths", len(got))
	}
	for _, f := range got {
		if strings.TrimSpace(f.Body) == "" {
			t.Errorf("%s came back empty", f.Path)
		}
	}

	if _, err := TemplateBodies([]string{"content/99-invented.tex"}, b); err == nil {
		t.Error("a path the template does not have was accepted")
	}
	// A generated file must be refused, not written: the next sync would
	// discard it while the refresh looked like it worked.
	if _, err := TemplateBodies([]string{ConfigTeX}, b); err == nil {
		t.Error("a generated file was accepted for a template refresh")
	} else if !strings.Contains(err.Error(), "Sync owns it") {
		t.Errorf("the refusal does not explain why: %v", err)
	}
}

// Machinery is exactly the preamble and the master document. If a prose chapter
// ever became machinery, a refresh would pre-select somebody's writing.
func TestMachineryIsOnlyTheEnginesOwnFiles(t *testing.T) {
	if !IsMachinery("preamble.tex") || !IsMachinery(MainTeX) {
		t.Error("the engine's own scaffolding is not marked as machinery")
	}
	for _, p := range []string{
		"content/00-introduction.tex", "content/70-findings.tex",
		"content/80-annex.tex", ConfigTeX, BibPath, "generated/findings.tex",
	} {
		if IsMachinery(p) {
			t.Errorf("%s is marked as machinery; a refresh would pre-select it", p)
		}
	}
}

// PROSE THE OPERATOR WROTE IS NOT DRIFT. Measured on the real demo project:
// nine of its ten authored files differed from the scaffold, each carrying an
// eight-line diff — eighty lines of noise around the one line that mattered.
// Worse, it would never clear, because a chapter differing from its placeholder
// is the product having been used. A pane that always shows a problem teaches
// the operator to stop reading it.
func TestProseTheOperatorWroteIsNotReportedAsDrift(t *testing.T) {
	b := Branding{Engagement: "acme", Company: "Acme"}
	b.Normalize("acme")
	stored := scaffoldStored(t, b)
	for i := range stored {
		switch stored[i].Path {
		case "content/40-narrative.tex":
			// Written by the operator: fingerprint recorded, body moved on.
			stored[i].Body = "Die Operatorin hat hier ihr Kapitel geschrieben.\n"
		case "content/00-introduction.tex":
			// The pre-fingerprint era: differs, origin unrecorded.
			stored[i].Body = "Eine eigene Einleitung.\n"
			stored[i].TmplHash = ""
		}
	}
	rep, err := Drift(stored, b)
	if err != nil {
		t.Fatal(err)
	}

	for _, p := range []string{"content/40-narrative.tex", "content/00-introduction.tex"} {
		e, ok := entryFor(rep, p)
		if !ok {
			t.Fatalf("%s vanished from the report entirely; it should be stated, "+
				"just not as a problem", p)
		}
		if e.State != DriftYours {
			t.Errorf("%s is %q, want %q — prose the operator owns is not drift",
				p, e.State, DriftYours)
		}
		if e.Refreshable() {
			t.Errorf("%s is offered as refreshable", p)
		}
		// No diff: there is nothing to act on, and the diff is what made the
		// real project unreadable.
		if len(e.Added) != 0 || len(e.Removed) != 0 {
			t.Errorf("%s carries a diff nobody can act on: added=%d removed=%d",
				p, len(e.Added), len(e.Removed))
		}
	}

	if !rep.UpToDate {
		t.Errorf("a project whose prose has been written reports drift "+
			"(behind=%d edited=%d unknown=%d missing=%d) — this would be the "+
			"permanent state of every project in use",
			rep.Behind, rep.Edited, rep.Unknown, rep.Missing)
	}
}

// But prose that is still UNTOUCHED while the template moved on stays actionable
// and safe: that is the one prose case the engine can genuinely offer.
func TestUntouchedProseStaysRefreshable(t *testing.T) {
	b := Branding{Engagement: "acme", Company: "Acme"}
	b.Normalize("acme")
	stored := scaffoldStored(t, b)
	const path = "content/20-timeline.tex"
	for i := range stored {
		if stored[i].Path == path {
			stored[i].Body += "\n% was an older placeholder\n"
			stored[i].TmplHash = TemplateHash(stored[i].Body)
		}
	}
	rep, err := Drift(stored, b)
	if err != nil {
		t.Fatal(err)
	}
	e, ok := entryFor(rep, path)
	if !ok {
		t.Fatal("the untouched chapter is not in the report")
	}
	if e.State != DriftBehind || !e.Refreshable() {
		t.Errorf("an untouched placeholder is %q refreshable=%v, want %q and true",
			e.State, e.Refreshable(), DriftBehind)
	}
	if e.Machinery {
		t.Error("a prose chapter is marked as machinery, so a refresh would " +
			"pre-select it")
	}
}
