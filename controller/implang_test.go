package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"internal/sync-mesh/pkg/engagement"
)

// THE LEDGER IS THE ONLY THING THIS FEATURE PUTS ON DISK, AND IT HOLDS NO PEER.
//
// The design this implements (docs/superpowers/specs/2026-12-09-topology-language-chip-design.md)
// started as a three-layer store keyed partly on peer IDs. Three adversarial
// reviews killed that: `peerBinaryHashes` is deliberately RAM-only
// (controller/bluecheck.go:53-56), and pkg/engagement/close.go:103-116 tars the
// whole engagement tree into a PLAIN GZIP archive, so engagement-scoping would
// not have bounded the lifetime of a peerID → implant-hash → timestamp table.
// What is left on disk is hash-keyed and peer-free: the same data class as
// bluecheck.json, which already lives at the engagement root.

const (
	testHashA = "aaaa1111bbbb2222cccc3333dddd4444eeee5555ffff6666aaaa7777bbbb8888"
	testHashB = "1111aaaa2222bbbb3333cccc4444dddd5555eeee6666ffff7777aaaa8888bbbb"
)

// ledgerFixture gives a hermetic engagements root with engagement "alpha"
// created, and returns alpha's ledger path.
func ledgerFixture(t *testing.T) string {
	t.Helper()
	hermeticEngagements(t)
	if _, err := engagement.New("alpha", nil); err != nil {
		t.Fatal(err)
	}
	p, err := buildLangPath("alpha")
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestTheLedgerIsWrittenPrivateAndFixesAPreExistingLooseMode(t *testing.T) {
	p := ledgerFixture(t)

	// A file that already exists at 0644 — hand-copied, restored from a close
	// archive, or written under a different umask. os.WriteFile applies its mode
	// only when it CREATES the file, so a naive write leaves this world-readable
	// for ever and a guard on a fresh file would never notice.
	if err := os.WriteFile(p, []byte(`{"v":1,"builds":{}}`), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := recordBuildLang("alpha", testHashA, "rust", "rascal-linux-amd64"); err != nil {
		t.Fatalf("first record: %v", err)
	}
	if fi, err := os.Stat(p); err != nil {
		t.Fatalf("stat after first record: %v", err)
	} else if fi.Mode().Perm() != 0o600 {
		t.Errorf("after first record, mode = %04o, want 0600", fi.Mode().Perm())
	}

	// Again: a rewrite that truncates an existing file keeps whatever mode was
	// there, so the second write is where a temp-file-plus-rename differs from
	// an in-place write.
	if err := recordBuildLang("alpha", testHashB, "go", "rascal-linux-arm64"); err != nil {
		t.Fatalf("second record: %v", err)
	}
	if fi, err := os.Stat(p); err != nil {
		t.Fatalf("stat after second record: %v", err)
	} else if fi.Mode().Perm() != 0o600 {
		t.Errorf("after second record, mode = %04o, want 0600", fi.Mode().Perm())
	}

	// Both rows survived the second write: this is read-modify-write, not
	// last-writer-wins.
	got, err := loadBuildLang("alpha")
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if len(got) != 2 || got[testHashA].Lang != "rust" || got[testHashB].Lang != "go" {
		t.Errorf("rows = %#v, want both hashes with rust and go", got)
	}
	if got[testHashA].At == "" || got[testHashA].Artifact != "rascal-linux-amd64" {
		t.Errorf("row A lost its at/artifact: %#v", got[testHashA])
	}
}

func TestTheLedgerDirectoryIs0700InBothCreationOrders(t *testing.T) {
	// Order A: the engagement directory already exists, created by
	// engagement.New at 0700 (pkg/engagement/engagement.go:149). Recording must
	// not loosen it.
	p := ledgerFixture(t)
	if err := recordBuildLang("alpha", testHashA, "rust", "a"); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(filepath.Dir(p)); err != nil {
		t.Fatal(err)
	} else if fi.Mode().Perm() != 0o700 {
		t.Errorf("order A: dir mode = %04o, want 0700", fi.Mode().Perm())
	}

	// Order B: no engagement directory at all — an adopted or hand-made name.
	// Recording must create it closed, not at the umask default.
	if err := recordBuildLang("bravo", testHashB, "go", "b"); err != nil {
		t.Fatal(err)
	}
	bp, err := buildLangPath("bravo")
	if err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(filepath.Dir(bp)); err != nil {
		t.Fatalf("order B: dir not created: %v", err)
	} else if fi.Mode().Perm() != 0o700 {
		t.Errorf("order B: dir mode = %04o, want 0700", fi.Mode().Perm())
	}
}

func TestAMalformedLedgerIsNotOverwrittenAndTheGoodRowsStillLoad(t *testing.T) {
	p := ledgerFixture(t)

	// A truncated file: one stray keystroke in an editor.
	broken := []byte(`{"v":1,"builds":{`)
	if err := os.WriteFile(p, broken, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadBuildLang("alpha"); err == nil {
		t.Error("load of a truncated ledger returned no error")
	}
	if err := recordBuildLang("alpha", testHashA, "rust", "a"); err == nil {
		t.Error("record over a truncated ledger returned no error")
	}
	// THE POINT: the pattern this would have copied (loadPeerNotes,
	// controller/engagement.go:86-110) substitutes an empty map on a parse
	// failure, and the next mutation writes that back. For a peer note the
	// operator retypes a sentence; here the artefacts are already deployed and
	// nothing else in the tree records their language.
	after, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != string(broken) {
		t.Errorf("the broken ledger was rewritten:\n got %q\nwant %q", after, broken)
	}

	// A hand-edited file mixing one good row with three bad ones.
	mixed := fmt.Sprintf(`{"v":2,"builds":{
	  %q: {"lang":"rust","at":"2026-12-09T10:00:00Z","artifact":"good"},
	  "aaaa1111bbbb2222cccc3333dddd4444eeee5555ffff6666aaaa7777bbbb888": {"lang":"go"},
	  %q: {"lang":"zig"},
	  "NOTAHASH": {"lang":"go"}
	}}`, testHashA, testHashB)
	if err := os.WriteFile(p, []byte(mixed), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := loadBuildLang("alpha")
	if err != nil {
		t.Fatalf("load of a mixed ledger: %v", err)
	}
	if len(got) != 1 {
		t.Errorf("rows = %#v, want only the one good row", got)
	}
	if got[testHashA].Lang != "rust" {
		t.Errorf("the good row did not survive: %#v", got)
	}
}

func TestABuildsFieldOfTheWrongJSONTypeIsAnErrorNotAnEmptyLedger(t *testing.T) {
	p := ledgerFixture(t)
	if err := os.WriteFile(p, []byte(`{"v":1,"builds":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	// An empty map would read as "nothing was ever built", which is a lie the
	// operator cannot see. It has to be an error.
	got, err := loadBuildLang("alpha")
	if err == nil {
		t.Errorf("builds-as-array returned no error (rows = %#v)", got)
	}
}

func TestAnUnreadableLedgerIsUnavailableRatherThanStale(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root: chmod 000 does not deny reads")
	}
	p := ledgerFixture(t)
	if err := recordBuildLang("alpha", testHashA, "rust", "a"); err != nil {
		t.Fatal(err)
	}
	if got, err := loadBuildLang("alpha"); err != nil || len(got) != 1 {
		t.Fatalf("precondition: load = %#v, %v; want one row and no error", got, err)
	}

	if err := os.Chmod(p, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(p, 0o600) })

	got, err := loadBuildLang("alpha")
	if err == nil {
		t.Error("an unreadable ledger returned no error")
	}
	if len(got) != 0 {
		t.Errorf("rows = %#v, want none: unavailable must not look like data", got)
	}
}

func TestNoEngagementMeansNoLedgerAndNoError(t *testing.T) {
	root := hermeticEngagements(t)

	got, err := loadBuildLang("")
	if err != nil {
		t.Errorf("load with no engagement: %v", err)
	}
	if len(got) != 0 {
		t.Errorf("rows = %#v, want none", got)
	}
	if err := recordBuildLang("", testHashA, "rust", "a"); err != nil {
		t.Errorf("record with no engagement: %v", err)
	}

	// Nothing may be written anywhere: a ledger outside an engagement is exactly
	// the artefact the scoping exists to avoid.
	var found []string
	_ = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			found = append(found, p)
		}
		return nil
	})
	if len(found) != 0 {
		t.Errorf("files written with no engagement: %v", found)
	}
}

func TestValidLangAcceptsOnlyTheTwoLanguagesThisControllerBuilds(t *testing.T) {
	for _, ok := range []string{"go", "rust"} {
		if !validLang(ok) {
			t.Errorf("validLang(%q) = false, want true", ok)
		}
	}
	// "" is deliberately NOT valid here even though buildapi.go's
	// validateLanguage accepts it as the Go path: the ledger stores a resolved
	// language, and the caller normalises with orGo() first (Ruling 1).
	for _, bad := range []string{"", "zig", "Go", "RUST", "golang", "rust "} {
		if validLang(bad) {
			t.Errorf("validLang(%q) = true, want false", bad)
		}
	}
}

// guard against the row shape drifting from what the resolver and the HTTP
// answer expect, without asserting the whole file byte for byte.
func TestALedgerRowCarriesLangAtAndArtifact(t *testing.T) {
	p := ledgerFixture(t)
	if err := recordBuildLang("alpha", testHashA, "rust", "rascal-windows-amd64.exe"); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		V      int                        `json:"v"`
		Builds map[string]json.RawMessage `json:"builds"`
	}
	if err := json.Unmarshal(b, &file); err != nil {
		t.Fatalf("the written ledger does not parse: %v\n%s", err, b)
	}
	if file.V != buildLangVersion {
		t.Errorf("v = %d, want %d", file.V, buildLangVersion)
	}
	var row buildLangEntry
	if err := json.Unmarshal(file.Builds[testHashA], &row); err != nil {
		t.Fatal(err)
	}
	if row.Lang != "rust" || row.At == "" || row.Artifact != "rascal-windows-amd64.exe" {
		t.Errorf("row = %#v, want lang/at/artifact all set", row)
	}
}

// ── THE RESOLVER ────────────────────────────────────────────────────────────
//
// This is the load-bearing guard of the whole feature, and it is a PURE
// function test on purpose: the only behavioural harness over these pages
// (static/topomark_browser_test.go:46-48) skips under -short, and CI runs
// `go test -json -count=1 -short ./static/ ./controller/ ./kitgen/`
// (.github/workflows/ci.yml:715). A property parked in the browser lane is
// unverified on every merge.

const resolverPeer = "12D3KooWResolverPeerForTheLanguageChip"

func TestTheOperatorsClaimBeatsTheLedgerAndClearingItLetsTheLedgerSpeakAgain(t *testing.T) {
	const at = "2026-12-09T10:00:00Z"

	cases := []struct {
		name     string
		operator string // "" = the operator made no claim
		ledger   string // "" = no matching ledger row
		wantLang string
		wantHow  string
		wantAt   string
	}{
		// The three rows where the two layers DISAGREE are the falsification:
		// merge the ledger in after the operator and these go red.
		{"operator rust over a go ledger", "rust", "go", "rust", howOperator, ""},
		{"operator go over a rust ledger", "go", "rust", "go", howOperator, ""},

		{"operator rust agreeing with the ledger", "rust", "rust", "rust", howOperator, ""},
		{"operator go agreeing with the ledger", "go", "go", "go", howOperator, ""},

		{"operator rust with no ledger row", "rust", "", "rust", howOperator, ""},
		{"operator go with no ledger row", "go", "", "go", howOperator, ""},

		{"no claim, go ledger", "", "go", "go", howBuild, at},
		{"no claim, rust ledger", "", "rust", "rust", howBuild, at},

		{"no claim, no ledger row", "", "", "", "", ""},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			op := map[string]string{}
			if c.operator != "" {
				op[resolverPeer] = c.operator
			}
			ph := map[string]string{}
			builds := map[string]buildLangEntry{}
			if c.ledger != "" {
				ph[resolverPeer] = testHashA
				builds[testHashA] = buildLangEntry{Lang: c.ledger, At: at, Artifact: "rascal"}
			}

			got := resolveLang(resolverPeer, op, ph, builds)
			if got.Lang != c.wantLang || got.How != c.wantHow || got.At != c.wantAt {
				t.Errorf("resolveLang = %#v, want {Lang:%q How:%q At:%q}",
					got, c.wantLang, c.wantHow, c.wantAt)
			}
		})
	}

	// Clearing the operator's claim removes ONLY that layer and lets the ledger
	// speak again — the ledger is not touched by a clear.
	op := map[string]string{resolverPeer: "go"}
	ph := map[string]string{resolverPeer: testHashA}
	builds := map[string]buildLangEntry{testHashA: {Lang: "rust", At: at}}

	if got := resolveLang(resolverPeer, op, ph, builds); got.Lang != "go" || got.How != howOperator {
		t.Fatalf("before clear: %#v, want go/operator", got)
	}
	delete(op, resolverPeer)
	got := resolveLang(resolverPeer, op, ph, builds)
	if got.Lang != "rust" || got.How != howBuild || got.At != at {
		t.Errorf("after clear: %#v, want rust/build/%s", got, at)
	}
}

func TestAPeerWhoseHashIsNotInTheLedgerWearsNothing(t *testing.T) {
	// THE MORPH CASE, and the reason this design needs no expiry rule.
	//
	// BlueCheck's on-burn auto-repair pushes a rebuild to every peer running a
	// burned hash (bluecheck.go:246, :258) over `morph` — which the Rust core
	// carries (core-rs/src/commands.rs:155). rebuildSpec has NO language field
	// and rebuildVariant shells `kitgen generate`, so that rebuild is always Go,
	// it never passes through finishArtifact, and the peer keeps its ID and its
	// graph node. The first design persisted a per-peer "learned" row with no
	// expiry, so that peer wore Ferris on a Go rascal for ever.
	//
	// Here the language is resolved from the LAST OBSERVED hash every time, so a
	// hash no ledger row holds resolves to nothing. Invalidation by evidence.
	ph := map[string]string{resolverPeer: testHashB}
	builds := map[string]buildLangEntry{testHashA: {Lang: "rust", At: "2026-12-09T10:00:00Z"}}

	if got := resolveLang(resolverPeer, map[string]string{}, ph, builds); got != (implMark{}) {
		t.Errorf("resolveLang = %#v, want the zero mark (nothing drawn)", got)
	}
}

func TestAPeerWithNoObservedHashWearsNothing(t *testing.T) {
	builds := map[string]buildLangEntry{testHashA: {Lang: "rust", At: "2026-12-09T10:00:00Z"}}
	if got := resolveLang(resolverPeer, map[string]string{}, map[string]string{}, builds); got != (implMark{}) {
		t.Errorf("resolveLang = %#v, want the zero mark", got)
	}
}

func TestAnInvalidLanguageInEitherLayerIsNotDrawn(t *testing.T) {
	// The ledger's loader already drops a bad language, but resolveLang is also
	// reached with the operator map, which a future caller could fill without
	// going through setOperatorLang. A wrong chip is the design's anti-goal 3,
	// so the resolver refuses rather than trusting its inputs.
	op := map[string]string{resolverPeer: "zig"}
	if got := resolveLang(resolverPeer, op, map[string]string{}, map[string]buildLangEntry{}); got != (implMark{}) {
		t.Errorf("operator layer with lang %q resolved to %#v, want nothing", "zig", got)
	}

	ph := map[string]string{resolverPeer: testHashA}
	builds := map[string]buildLangEntry{testHashA: {Lang: "golang", At: "x"}}
	if got := resolveLang(resolverPeer, map[string]string{}, ph, builds); got != (implMark{}) {
		t.Errorf("ledger layer with lang %q resolved to %#v, want nothing", "golang", got)
	}
}

func TestResolveLangReadsNoGlobals(t *testing.T) {
	// The function must be answerable from its arguments alone: that is what
	// makes it testable in the -short lane and what keeps the HTTP layer from
	// becoming the only place the precedence rule exists.
	langMu.Lock()
	operatorLangBefore := len(operatorLang)
	peerSelfHashBefore := len(peerSelfHash)
	langMu.Unlock()

	// Globals deliberately NOT seeded; the answer comes from the arguments.
	ph := map[string]string{resolverPeer: testHashA}
	builds := map[string]buildLangEntry{testHashA: {Lang: "rust", At: "2026-12-09T10:00:00Z"}}
	if got := resolveLang(resolverPeer, map[string]string{}, ph, builds); got.Lang != "rust" {
		t.Errorf("resolveLang = %#v, want rust from the arguments", got)
	}

	langMu.Lock()
	defer langMu.Unlock()
	if len(operatorLang) != operatorLangBefore || len(peerSelfHash) != peerSelfHashBefore {
		t.Error("resolveLang mutated package state")
	}
}
