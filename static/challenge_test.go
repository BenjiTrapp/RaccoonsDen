package static

// The Evasion Builder's "Detection Challenge": after the pipeline builds a
// payload, the controller's BUILT-IN static scanner (pkg/scanengine) scores that
// artifact and the result is shown next to the build output.
//
// WHY THESE ASSERTIONS. Three failures are easy here and none of them throws:
//
//   - THE PANEL LEAKS INTO EVERY TAB. A pane-level element without data-btab
//     appears on all four tabs; that is the mistake buildertabs_test.go was
//     written for, so the challenge block declares its tab like every other.
//   - THE SCORE IS MISTAKEN FOR THE VENDOR MODEL. The built-in scanner returns an
//     EXPLAINED sum of named findings — a different detector from the vendor engine
//     the same package can drive, and the two numbers are not comparable. The panel
//     has to name the engine that answered, on screen, or a 0.82 reads as a verdict
//     from a model that never ran.
//   - BUILD-DERIVED TEXT IS RENDERED AS HTML. Findings and extracted indicators
//     quote strings baked into the artifact — URLs, paths, gate hostnames. They are
//     inserted via innerHTML, so every one must be escaped first.

import (
	"strings"
	"testing"
)

func TestTheDetectionChallengeIsOnThePipelineTab(t *testing.T) {
	page := string(EvasionHTML)

	// The block declares its tab, so it does not leak into rascal/shellcode/bandit.
	if !strings.Contains(page, `data-btab="pipeline" class="out-block" id="challenge-block"`) {
		t.Fatal("the Detection Challenge block is missing, or it is not pinned to the " +
			"pipeline tab — a pane-level element without data-btab appears on every tab")
	}
	for _, want := range []string{
		`id="challenge-out"`,     // where the scorecard renders
		`id="challenge-run-btn"`, // the manual re-score button
		`onclick="challengeRun()"`,
	} {
		if !strings.Contains(page, want) {
			t.Errorf("the Detection Challenge block is missing %q", want)
		}
	}
}

// The challenge must actually call the endpoint, and the same endpoint must be
// reachable (the controller side is tested in controller/buildscan_test.go).
func TestTheDetectionChallengeFetchesTheScanEndpoint(t *testing.T) {
	page := string(EvasionHTML)
	if !strings.Contains(page, "'/api/evasion/build/scan?job='") {
		t.Error("the challenge does not fetch /api/evasion/build/scan, so the button does nothing")
	}
	for _, fn := range []string{"function challengeRun(", "function challengeRender(", "function challengeBody("} {
		if !strings.Contains(page, fn) {
			t.Errorf("the challenge is missing %s", fn)
		}
	}
	// It auto-runs from the stream's terminal event. A result the operator has to
	// remember to ask for is one they will look at only when they already suspect it.
	if !strings.Contains(page, "challengeRun(job);") {
		t.Error("the challenge is not run when the streamed build finishes — it would only ever " +
			"render if the operator pressed Scan")
	}
	// And a NEW build clears the previous artifact's scorecard. Otherwise the
	// verdict of the last build sits on screen while the next one is still running.
	if !strings.Contains(page, "challengeReset();") {
		t.Error("a new build does not clear the Detection Challenge — the last artifact's verdict " +
			"would read as the result of the build now starting")
	}
}

// The panel has to say which engine answered, and that its number is not the
// vendor model's. Silence here is the overclaim.
func TestTheDetectionChallengeNamesItsEngine(t *testing.T) {
	page := string(EvasionHTML)
	render := page[strings.Index(page, "function challengeRender("):]
	if i := strings.Index(render, "\n        function challengeBody("); i > 0 {
		render = render[:i]
	}
	// The engine self-report is printed, and the honest framing travels with it.
	for _, want := range []string{
		"d.engine",
		"built-in heuristics",
		"not the vendor",
		"cmd/scanengine -engine",
	} {
		if !strings.Contains(render, want) {
			t.Errorf("the challenge scorecard does not say %q — an explained built-in score read "+
				"without that line is mistaken for the vendor model's verdict", want)
		}
	}
	// The header badge is populated too, so the engine is named next to the score
	// and not only in the footer prose.
	if !strings.Contains(render, "$('challenge-engine')") {
		t.Error("the header engine badge (#challenge-engine) is declared but never filled — " +
			"the engine is then named only in footer fine print")
	}
}

// The scorecard has to name the artifact it scored. A score left on the pipeline
// tab after an operator built a different artefact on another tab is true of the
// file it names and of no other — without the name it reads as the verdict of the
// most recent build anywhere.
func TestTheScorecardNamesTheArtifactItScored(t *testing.T) {
	page := string(EvasionHTML)
	render := page[strings.Index(page, "function challengeRender("):]
	if i := strings.Index(render, "\n        // challengeBody renders"); i > 0 {
		render = render[:i]
	}
	if !strings.Contains(render, "d.artifact") {
		t.Error("the scorecard does not show which artifact it scored; a stale card then reads as " +
			"the verdict of whatever was built most recently")
	}
}

// Everything the artifact contributed to the scorecard is escaped before it
// reaches innerHTML: findings, indicator counts, suspicious imports and archive
// members all quote strings taken out of the built payload.
func TestTheDetectionChallengeEscapesBuildDerivedText(t *testing.T) {
	page := string(EvasionHTML)
	body := page[strings.Index(page, "function challengeRender("):]
	if i := strings.Index(body, "\n        // ══════════"); i > 0 {
		body = body[:i]
	}
	if n := strings.Count(body, "escHtmlSc("); n < 8 {
		t.Errorf("only %d escapes in the scorecard; every finding, indicator and archive path "+
			"comes from the built artifact and must be escaped before innerHTML", n)
	}
	// The archive walk is bounded, so a pathological file cannot build an
	// unbounded string (the scanner's own archive depth is 2).
	if !strings.Contains(body, "depth < 3") || !strings.Contains(body, ".slice(0, 64)") {
		t.Error("the archive-member render is unbounded; a crafted archive could build an " +
			"unbounded scorecard")
	}
}
