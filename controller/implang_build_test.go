package main

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"internal/sync-mesh/pkg/engagement"
)

// THE BUILD HOOK: which artefacts get a ledger row, under which engagement, and
// what the operator is told when none is written.

// artefactAt writes a file whose content is unique to `tag` and returns its
// path and sha256, so a test can tell which build produced which row.
func artefactAt(t *testing.T, tag string) (string, string) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "rascal-"+strings.ReplaceAll(tag, "/", "_"))
	body := []byte("artefact-" + tag)
	if err := os.WriteFile(p, body, 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(body)
	return p, hex.EncodeToString(sum[:])
}

// logLines returns the build-log lines in evs. finishArtifact's own terminal
// event is Type "done"; everything of Type "log" in these tests comes from the
// ledger hook. `collectEvents` lives in scload_test.go.
func logLines(evs []buildEvent) []string {
	var out []string
	for _, e := range evs {
		if e.Type == "log" {
			out = append(out, e.Line)
		}
	}
	return out
}

func TestOnlyAStagelessArtefactIsRecordedInTheLedger(t *testing.T) {
	hermeticEngagements(t)
	if _, err := engagement.New("alpha", nil); err != nil {
		t.Fatal(err)
	}
	setActiveEngagement("alpha")

	// THE CONSTANTS, not literals: a fifth deployment mode joins this table by
	// itself rather than being silently admitted.
	//
	// Why only stageless: a staged or nim-loader EXE is itself a running peer
	// whose on-disk hash WOULD be in the ledger, under the language it was built
	// with — which need not be the language of the core it later hosts. That is
	// a confident wrong chip, and the design calls a wrong chip a failure.
	// "" is not the HTTP path's spelling (buildapi.go:348-349 normalises it to
	// stageless), so a buildRequest built elsewhere with no mode records
	// nothing: a miss, not a wrong chip.
	modes := []string{modeStagelessName, modeStagedName, modeShellcodeName, modeNimLoaderName, ""}

	wantHash := ""
	for _, mode := range modes {
		p, sum := artefactAt(t, "mode-"+mode)
		if mode == modeStagelessName {
			wantHash = sum
		}
		emit, _ := collectEvents()
		req := &buildRequest{Mode: mode, Language: "rust", Engagement: "alpha"}
		if err := finishArtifact(req, p, emit); err != nil {
			t.Fatalf("mode %q: %v", mode, err)
		}
	}

	rows, err := loadBuildLang("alpha")
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 {
		t.Fatalf("ledger holds %d rows, want exactly 1 (the stageless build): %#v", len(rows), rows)
	}
	if _, ok := rows[wantHash]; !ok {
		t.Errorf("the one row is not the stageless artefact's hash %s: %#v", shortHash(wantHash), rows)
	}
}

func TestABuildRecordsTheLanguageItWasBuiltWithIncludingTheEmptyGoSpelling(t *testing.T) {
	// RULING 1 from the pre-flight scan. controller/buildapi.go:211 states
	// outright that `"" and "go" are the Go path`, and validateLanguage (:323)
	// accepts "". The UI's default Go build therefore carries Language == "",
	// which validLang rejects — so without orGo() normalisation NO Go chip would
	// ever appear, for every build made through the default path, and a mode
	// table exercising one language only would stay green.
	cases := []struct {
		name     string
		language string
		want     string
	}{
		{"the UI default Go build", "", "go"},
		{"an explicit go request", "go", "go"},
		{"a rust request", "rust", "rust"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			hermeticEngagements(t)
			if _, err := engagement.New("alpha", nil); err != nil {
				t.Fatal(err)
			}
			setActiveEngagement("alpha")

			p, sum := artefactAt(t, "lang-"+c.language)
			emit, _ := collectEvents()
			req := &buildRequest{Mode: modeStagelessName, Language: c.language, Engagement: "alpha"}
			if err := finishArtifact(req, p, emit); err != nil {
				t.Fatal(err)
			}
			rows, err := loadBuildLang("alpha")
			if err != nil {
				t.Fatal(err)
			}
			if rows[sum].Lang != c.want {
				t.Errorf("language %q recorded as %q, want %q (rows: %#v)",
					c.language, rows[sum].Lang, c.want, rows)
			}
			if rows[sum].Artifact != filepath.Base(p) {
				t.Errorf("artifact = %q, want %q", rows[sum].Artifact, filepath.Base(p))
			}
		})
	}
}

func TestABuildWhoseEngagementChangedUnderItRecordsNothingAndSaysWhy(t *testing.T) {
	hermeticEngagements(t)
	for _, n := range []string{"alpha", "bravo"} {
		if _, err := engagement.New(n, nil); err != nil {
			t.Fatal(err)
		}
	}
	setActiveEngagement("alpha")

	// The build was STARTED under alpha. A Rust build takes about twenty minutes
	// (buildengine.go:836) and runs detached (buildapi.go:531), so the operator
	// switching engagement inside that window is an ordinary sequence, not an
	// edge case. Reading getActiveEngagement() inside finishArtifact would write
	// alpha's implant hash into bravo's tree — the client-B-gets-client-A's-IOC
	// failure, in the very file the design scopes on OPSEC grounds.
	req := &buildRequest{Mode: modeStagelessName, Language: "rust", Engagement: "alpha"}
	setActiveEngagement("bravo")

	p, _ := artefactAt(t, "switched")
	emit, got := collectEvents()
	if err := finishArtifact(req, p, emit); err != nil {
		t.Fatalf("finishArtifact must not fail on this: %v", err)
	}

	for _, n := range []string{"alpha", "bravo"} {
		rows, err := loadBuildLang(n)
		if err != nil {
			t.Fatal(err)
		}
		if len(rows) != 0 {
			t.Errorf("%s gained %d rows, want none: %#v", n, len(rows), rows)
		}
	}

	lines := logLines(*got)
	if len(lines) != 1 {
		t.Fatalf("build log has %d lines, want exactly 1 naming the reason: %q", len(lines), lines)
	}
	// Not prose: the two engagement names are values this test supplied, so the
	// assertion cannot be satisfied by a sentence about engagements.
	if !strings.Contains(lines[0], "alpha") || !strings.Contains(lines[0], "bravo") {
		t.Errorf("the line does not name both engagements: %q", lines[0])
	}
}

func TestTheBuildLogComplainsOnlyWhenSilenceWouldBeWrong(t *testing.T) {
	// The third case is what makes this a guard rather than a mirror: for a
	// non-stageless mode silence is CORRECT, and a hook that complains about
	// every build it skipped would train the operator to ignore the line that
	// matters.
	cases := []struct {
		name        string
		engagement  string // the captured one
		active      string
		mode        string
		wantRows    int
		wantRowsIn  string
		wantReports int
	}{
		{"engagement open, stageless", "alpha", "alpha", modeStagelessName, 1, "alpha", 0},
		{"no engagement, stageless", "", "", modeStagelessName, 0, "alpha", 1},
		{"engagement open, staged", "alpha", "alpha", modeStagedName, 0, "alpha", 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			hermeticEngagements(t)
			if _, err := engagement.New("alpha", nil); err != nil {
				t.Fatal(err)
			}
			setActiveEngagement(c.active)

			p, _ := artefactAt(t, "complain-"+c.name)
			emit, got := collectEvents()
			req := &buildRequest{Mode: c.mode, Language: "rust", Engagement: c.engagement}
			if err := finishArtifact(req, p, emit); err != nil {
				t.Fatal(err)
			}

			rows, err := loadBuildLang(c.wantRowsIn)
			if err != nil {
				t.Fatal(err)
			}
			if len(rows) != c.wantRows {
				t.Errorf("rows = %d, want %d: %#v", len(rows), c.wantRows, rows)
			}
			if lines := logLines(*got); len(lines) != c.wantReports {
				t.Errorf("build log lines = %d, want %d: %q", len(lines), c.wantReports, lines)
			}
		})
	}
}

func TestAConcurrentPollNeverSeesAPartialLedgerAndNoRowIsLost(t *testing.T) {
	hermeticEngagements(t)
	if _, err := engagement.New("alpha", nil); err != nil {
		t.Fatal(err)
	}
	setActiveEngagement("alpha")

	// Both pages poll the read path every 2-10s while a build can finish at any
	// moment: this is the ordinary case, not a stress test. A reader must never
	// observe a half-written file, and a write must never lose a row.
	const writes = 20
	const reads = 50

	var wg sync.WaitGroup
	hashes := make([]string, 0, writes)
	for i := 0; i < writes; i++ {
		p, sum := artefactAt(t, "race-"+string(rune('a'+i)))
		hashes = append(hashes, sum)
		wg.Add(1)
		go func(path string) {
			defer wg.Done()
			emit, _ := collectEvents()
			req := &buildRequest{Mode: modeStagelessName, Language: "go", Engagement: "alpha"}
			if err := finishArtifact(req, path, emit); err != nil {
				t.Errorf("concurrent record: %v", err)
			}
		}(p)
	}

	badReads := make(chan error, reads)
	for i := 0; i < reads; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := loadBuildLang("alpha"); err != nil {
				badReads <- err
			}
		}()
	}
	wg.Wait()
	close(badReads)
	for err := range badReads {
		t.Errorf("a concurrent read saw a broken ledger: %v", err)
	}

	rows, err := loadBuildLang("alpha")
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range hashes {
		if _, ok := rows[h]; !ok {
			t.Errorf("row %s was lost", shortHash(h))
		}
	}
	if len(rows) != writes {
		t.Errorf("rows = %d, want %d", len(rows), writes)
	}
}

func TestEveryBuildRequestCarriesTheEngagementItStartedUnder(t *testing.T) {
	// The field has to be SET at the one place a build request is built from an
	// HTTP body, or the whole capture is decorative. buildapi.go:403 is that
	// place, and it is the only production construction site.
	src, err := os.ReadFile("buildapi.go")
	if err != nil {
		t.Fatal(err)
	}
	norm := strings.Join(strings.Fields(string(src)), " ")
	if !strings.Contains(norm, "Engagement: getActiveEngagement()") {
		t.Error("buildapi.go does not capture the engagement into buildRequest at build start")
	}
}
