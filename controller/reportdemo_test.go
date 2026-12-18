package main

// Guards for the report-engine demo script.
//
// A demo script is documentation that executes, and this one makes specific
// claims in its README: six named stills, a film, measured facts read back from
// the API, and a perimeter print. Those claims drift the moment the card's
// function names change — and a demo that silently captures nothing is worse
// than no demo, because the artifacts it leaves behind are from an older run.
//
// So the script is read as data: every UI function it drives must exist in the
// console, every endpoint it calls must be registered by the controller, and
// the two mistakes this script has already made are pinned so they cannot come
// back.

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

const demoScript = "../demos/report-engine/report-engine-demo.sh"

func readDemo(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(demoScript)
	if err != nil {
		t.Fatalf("read %s: %v", demoScript, err)
	}
	return string(b)
}

func readConsole(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("../static/graph.gohtml")
	if err != nil {
		t.Fatalf("read console: %v", err)
	}
	return string(b)
}

// jsCallRe finds the console functions the script drives through -js.
var jsCallRe = regexp.MustCompile(`\b(rw[A-Z][A-Za-z]*)\s*\(`)

// jsVarRe finds the console state it pokes (rwSideTab = …).
var jsVarRe = regexp.MustCompile(`\b(rw[A-Z][A-Za-z]*)\s*=[^=]`)

// Every rw… function the demo drives must exist, or the capture silently
// produces a screenshot of a card in its initial state and the README's
// description of it becomes fiction.
func TestDemoDrivesOnlyFunctionsTheConsoleHas(t *testing.T) {
	script, page := readDemo(t), readConsole(t)

	seen := map[string]bool{}
	for _, m := range jsCallRe.FindAllStringSubmatch(script, -1) {
		seen[m[1]] = true
	}
	if len(seen) < 5 {
		t.Fatalf("only found %d rw… calls in the script — the scan is wrong, not the script", len(seen))
	}
	for fn := range seen {
		if !strings.Contains(page, "function "+fn+"(") {
			t.Errorf("the demo calls %s(), which static/graph.gohtml does not define", fn)
		}
	}

	for _, m := range jsVarRe.FindAllStringSubmatch(script, -1) {
		name := m[1]
		if strings.Contains(page, "var "+name) || strings.Contains(page, "function "+name+"(") {
			continue
		}
		t.Errorf("the demo assigns %s, which the console does not declare", name)
	}
}

// Every API path the script curls must be registered, or `facts` and the
// project reset fail in a way that only shows up as a thinner report.
func TestDemoCallsOnlyRegisteredEndpoints(t *testing.T) {
	script := readDemo(t)
	var registered string
	for _, f := range []string{"reportapi.go", "reportcompile.go", "graph.go"} {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatalf("read %s: %v", f, err)
		}
		registered += string(b)
	}

	pathRe := regexp.MustCompile(`api (/api/[a-zA-Z0-9/_-]+)`)
	found := 0
	for _, m := range pathRe.FindAllStringSubmatch(script, -1) {
		found++
		if !strings.Contains(registered, `"`+m[1]+`"`) {
			t.Errorf("the demo calls %s, which no handler registers", m[1])
		}
	}
	if found == 0 {
		t.Fatal("found no /api/ calls in the script — the scan is wrong")
	}
}

// The script must not point the controller's stdin at a source that DELIVERS
// data. The REPL consumes whatever arrives, and </dev/zero made it spin on NUL
// bytes and write a 72 GB log in minutes — which then hung every later status
// call, because reading the port meant scanning that log.
func TestDemoDoesNotFeedTheControllerStdin(t *testing.T) {
	script := readDemo(t)
	for _, bad := range []string{"< /dev/zero", "</dev/zero", "< /dev/urandom", "yes |"} {
		if strings.Contains(script, bad) {
			t.Errorf("the script feeds the controller stdin via %q — its REPL consumes it "+
				"and spins, growing the log without bound", bad)
		}
	}
	if !strings.Contains(script, "sleep 2147483647 |") {
		t.Error("the controller's stdin is no longer held open by a silent writer; " +
			"</dev/null makes it exit immediately and a data source makes it spin")
	}
	// And reading the port must stay bounded for the same reason.
	if !strings.Contains(script, `head -c 200000 "$OUT/controller.log"`) {
		t.Error("port_of_controller reads the whole log again — a log that has grown " +
			"for any reason will hang every call that needs the port")
	}
}

// The README names the stills, the film and the compiled artifacts. If the
// script stops producing one, the README is wrong and nobody notices until a
// reviewer opens the folder.
func TestDemoProducesEveryArtifactTheReadmeNames(t *testing.T) {
	script := readDemo(t)
	readme, err := os.ReadFile("../demos/report-engine/README.md")
	if err != nil {
		t.Fatalf("read README: %v", err)
	}
	doc := string(readme)

	for _, shot := range []string{
		"01-no-project.png", "02-scaffolded.png", "03-sync.png",
		"04-findings.png", "05-notepad.png", "06-settings.png",
		"07-compiled.png", "08-build-log.png",
	} {
		if !strings.Contains(script, shot) {
			t.Errorf("the script no longer produces %s, which the README documents", shot)
		}
		if !strings.Contains(doc, shot) {
			t.Errorf("%s is produced but not documented in the README", shot)
		}
	}
	for _, art := range []string{"report-engine.gif", "report-engine.mp4",
		"report.pdf", "report-project.zip", "pdf-"} {
		if !strings.Contains(script, art) || !strings.Contains(doc, art) {
			t.Errorf("%s is not both produced and documented", art)
		}
	}
	// Device-scale 3 is a house rule for this console: at 1x every table in it
	// is unreadable, which is the thing a screenshot of it is for.
	if strings.Contains(script, "uishot") && strings.Contains(script, "-scale 1") {
		t.Error("a still is captured at scale 1 — tables in this console are unreadable at 1x")
	}
}

// The demo must stay authoring-only: it exists to show a report being written,
// and a capture script that tasks a peer or builds an implant has stopped being
// this demo.
func TestDemoTargetsNothing(t *testing.T) {
	script := readDemo(t)
	for _, forbidden := range []string{
		"/api/evasion/build", "/api/bandit/build", "/api/initaccess",
		"/api/teamsphish", "deploy ", "spearphish ", "clickfix",
	} {
		if strings.Contains(script, forbidden) {
			t.Errorf("the report-engine demo references %q — it must touch no target "+
				"and build no payload", forbidden)
		}
	}
}
