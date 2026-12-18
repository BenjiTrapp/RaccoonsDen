package iameta

import (
	"strings"
	"testing"
)

// TestRestGapsNameEverythingThisHalfCannotVerify is Important finding I2 of
// the whole-branch review. Before it, RestGaps() returned two sentences —
// marketplace collision, and a plan-2 concern about a dropped directory —
// while four things the capability genuinely cannot verify were stated ONLY
// in static/graph.gohtml's pane hint and tab title. That hint is destroyed
// on the operator's first build: iaRenderResult assigns innerHTML on the
// very element that contains it, and what replaces it is this list. So an
// honest sentence that lives only in the pane is an honest sentence the
// operator sees once.
//
// This test keys on subjects rather than whole sentences: the copy is meant
// to be edited for clarity, but none of these subjects may quietly leave
// it. Each case names the finding's own words for the gap.
func TestRestGapsNameEverythingThisHalfCannotVerify(t *testing.T) {
	gaps := strings.ToLower(strings.Join(RestGaps(), "\n"))

	cases := []struct {
		subject string
		// needles are alternatives: any one of them counts as the subject
		// being named.
		needles []string
	}{
		{"the artefact is unsigned", []string{"unsigned"}},
		{"it is unpublished, and publishing is the operator's own act", []string{"unpublished"}},
		{"marketplace or vsce acceptance was never measured", []string{"vsce"}},
		{"the lure URI's own resolution was never measured", []string{"lure itself was never resolved", "vscode://"}},
		{"whether activate() fires on a victim machine", []string{"activation was only ever observed", "workspace trust"}},
		{"identifier collision with a real marketplace extension", []string{"installs somebody else's extension"}},
		{"the version-dependent index question", []string{"extensions.json"}},
		{"the fixed activation body is a cross-deployment signature", []string{"activation body"}},
		{"the paired detection rule, and that editing the body defeats it", []string{"vscode_extension_builder.yar"}},
	}
	for _, c := range cases {
		found := false
		for _, n := range c.needles {
			if strings.Contains(gaps, strings.ToLower(n)) {
				found = true
			}
		}
		if !found {
			t.Errorf("RestGaps() does not name %s (looked for any of %v)", c.subject, c.needles)
		}
	}
}

// The ATT&CK pair is what the console tags an audit entry with, so a silent
// change to it would mis-tag the engagement matrix rather than fail
// visibly.
func TestTechniquesAreTheDeclaredPair(t *testing.T) {
	got := Techniques()
	want := []string{"T1176.002", "T1204.001"}
	if len(got) != len(want) {
		t.Fatalf("Techniques() = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("Techniques() = %v, want %v", got, want)
		}
	}
}
