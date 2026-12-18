package static

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"internal/sync-mesh/pkg/buildreq"
)

// BOTH MASCOTS ARE EMBEDDED, AND BOTH ARE ATTRIBUTED.
//
// MASCOTS AND NOT LOGOS, which the spec fixes and the reason is legal rather
// than aesthetic: the Rust trademark policy carries an explicit
// non-endorsement rule and forbids adding elements or combining the logo with
// others, and "an implant builder is the context that rule exists for". The Go
// wordmark is Google's. So: the gopher (Renée French, CC-BY) and Ferris (Karen
// Rustad Tölva, CC0).
//
// THE GOPHER'S LICENCE REQUIRES ATTRIBUTION, so shipping it without a notices
// entry is a licence breach, not an oversight. Ferris is CC0 and needs none —
// it gets an entry anyway, because a reader who finds one asset documented and
// the other not cannot tell "public domain" from "nobody checked".
func TestBothMascotsAreEmbeddedAndAttributed(t *testing.T) {
	for name, asset := range map[string][]byte{"gopher.svg": GopherIcon, "ferris.svg": FerrisIcon} {
		if len(asset) == 0 {
			t.Errorf("%s is embedded as zero bytes", name)
			continue
		}
		if !bytes.Contains(asset, []byte("<svg")) {
			t.Errorf("%s is not an SVG", name)
		}
		// Drawn in-tree, so it carries its own provenance comment the way
		// ad.svg and ovl.svg do.
		if !bytes.Contains(asset, []byte("<!--")) {
			t.Errorf("%s carries no comment saying where it came from and under what licence",
				name)
		}
	}

	notices := repoFileForLangTest(t, "THIRD-PARTY-NOTICES.md")
	// THE AUTHOR CREDIT, not only the licence name — that is what CC-BY actually
	// conditions. This list held "CC-BY" and "CC0" and NOT "Renée French", so
	// deleting the credit would have breached the licence with the suite green,
	// while four comments (this file, gopher.svg, data.go, graph.go) and the
	// notices file itself all said this test enforced it. Found by review
	// 2026-11-27.
	for _, want := range []string{
		"gopher.svg", "ferris.svg", "CC-BY", "CC0",
		"Renée French", "Karen Rustad Tölva",
	} {
		if !strings.Contains(notices, want) {
			t.Errorf("THIRD-PARTY-NOTICES.md does not mention %q; the gopher is CC-BY and "+
				"attribution is a condition of the licence, not a courtesy", want)
		}
	}
}

// repoFileForLangTest reads a file from the module root.
//
// runtime.Caller AND NOT os.Getwd, for the reason buildengine's own helper
// gives: `go test` runs in the package directory, so Getwd is right here and
// wrong the moment this is reused.
func repoFileForLangTest(t *testing.T, rel string) string {
	t.Helper()
	_, self, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller(0) failed")
	}
	dir := filepath.Dir(self)
	for i := 0; i < 8; i++ {
		p := filepath.Join(dir, rel)
		if b, err := os.ReadFile(p); err == nil {
			return string(b)
		}
		dir = filepath.Dir(dir)
	}
	t.Fatalf("no %s above %s", rel, self)
	return ""
}

// THE PAGE ACTUALLY OFFERS THE RUST ARTEFACT, AND ACTUALLY SENDS THE LANGUAGE.
//
// THE DEFECT THIS PINS: nothing tested the UI half at all. The spec's own
// requirement is that the selector "sets the artefact, not a decoration" —
// which is ONE LINE in the POST body (`language: (pipeKind === 'rust-core') ?
// 'rust' : 'go'`). A page edit that dropped it would reintroduce the silent
// downgrade `validateLanguage` was written to prevent, with every test green,
// because the Go side would receive no language and build Go while the screen
// said Rust.
//
// A STRING SCAN OF THE PAGE, which is the pattern this package already uses for
// the preflight's required parameters: there is no JS runtime here, and the
// alternative is no check at all.
func TestThePageOffersTheRustArtefactAndSendsTheLanguage(t *testing.T) {
	page := string(EvasionHTML)

	for _, want := range []struct{ frag, why string }{
		{`<option value="rust-core">`,
			"the artefact cannot be chosen at all"},
		{`language: (pipeKind === 'rust-core') ? 'rust' : 'go'`,
			"the build POST carries no language, so the engine builds Go while the screen " +
				"says Rust — the silent downgrade this whole gate exists to prevent"},
		{`rust_target: (pipeKind === 'rust-core')`,
			"the chosen triple never reaches the engine, which would then build for whatever " +
				"it defaults to"},
		{`mode: (pipeKind === 'rust-core') ? 'stageless' : mode`,
			"the rascal tab's delivery mode rides along, and a `shellcode` selection made the " +
				"page demand a file the engine then discarded"},
		{`'&language=' + encodeURIComponent(pipeKind === 'rust-core' ? 'rust' : 'go')`,
			"the preflight is never asked about the language, so it probes cargo, nasm and " +
				"cmake and reports verdicts for the Go path"},
		{`src="/static/gopher.svg"`, "the Go mark is not shown"},
		{`src="/static/ferris.svg"`, "the Rust mark is not shown"},
		{`st('corecfg')`,
			"the Rust diagram's stamp node reads the kitgen stage again, so it shows the " +
				"resolve instead of the stamp and spins forever once kitgen is on PATH"},
		{`function flowRustCore(`,
			"the pipeline diagram falls through to the Go rascal's lanes, so the one place a " +
				"difference is drawn large shows the wrong language"},
	} {
		if !strings.Contains(page, want.frag) {
			t.Errorf("static/evasion.gohtml no longer contains %q: %s", want.frag, want.why)
		}
	}

	// AND THE TARGET PICKER IS FILLED FROM THE SERVER, not from a list in the
	// page: a hard-coded triple would eventually name one pkg/buildreq has no
	// requirements row for.
	if !strings.Contains(page, "PF.rust_targets") {
		t.Error("the target picker is not filled from the preflight's answer, so the page " +
			"holds its own copy of the target table")
	}
	// EVERY TRIPLE THE SERVER KNOWS, not two of the three. Review F-M5: this
	// loop named `x86_64-pc-windows-gnu` and `aarch64-apple-darwin` and left
	// out `aarch64-unknown-linux-musl` — which is the one the page DOES name,
	// as the default selection, so the omission read as chosen to keep the test
	// green. The list comes from pkg/buildreq now, so a new target joins it by
	// itself.
	// AN `<option>` ELEMENT, specifically. A bare `value="<triple>"` search
	// also matches the `querySelector('option[value="…"]')` lookup below, which
	// is the DEFAULT SELECTION and is allowed — it asks the server-filled list
	// whether it holds that triple rather than adding one.
	for _, triple := range buildreq.RustTargetTriples() {
		for _, spelling := range []string{
			`<option value="` + triple + `"`,
			`<option value='` + triple + `'`,
		} {
			if strings.Contains(page, spelling) {
				t.Errorf("the page hard-codes the triple %q as an <option>; the picker is "+
					"filled from PF.rust_targets so the page holds no copy of the table",
					triple)
			}
		}
	}

	// AND THE DEFAULT SELECTION IS NAMED IN THE PAGE, deliberately, which is
	// the exception the loop above would otherwise forbid. It is a VALUE
	// LOOKUP against the server's own list (`querySelector`), not an
	// `<option>`, so the list still cannot drift — and if that triple ever
	// leaves pkg/buildreq the lookup finds nothing and the picker simply opens
	// unset rather than naming a target the server does not know.
	const defaultTriple = "aarch64-unknown-linux-musl"
	if !strings.Contains(page, `option[value="`+defaultTriple+`"]`) {
		t.Errorf("the page no longer preselects %q. That is the lab's own target and the "+
			"common case; without it every build starts with an empty picker", defaultTriple)
	}
	if !buildreq.KnownRustTarget(defaultTriple) {
		t.Errorf("the page preselects %q and pkg/buildreq does not know it, so the picker "+
			"would open on a target with no requirements row", defaultTriple)
	}
}
