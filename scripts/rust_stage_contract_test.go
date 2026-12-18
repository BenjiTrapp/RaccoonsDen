package scripts

// THE RUST PEER GOES THROUGH THE SAME HARNESS AS THE GO ONE.
//
// `capset_smoke` already asserts six properties of a capability stub against a
// live Go minimal-profile peer. A Rust peer's gate is the same claim about a
// different implementation, so it must assert the same patterns — and these
// tests read them OUT OF THE SCRIPT rather than restating them here, because
// two lists of six patterns are two lists that drift.
//
// WHY A CONTRACT TEST AT ALL, when the stage runs in the lab. Because the stage
// runs on one machine, by hand, and a stage nobody calls looks exactly like a
// stage that passes. This repository has shipped that defect five times: a
// guard that could not fire. `TestRustStageIsCalledFromDoStart` is the cheapest
// possible protection against the sixth.

import (
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

const liveDemoScript = "full-live-demo.sh"

func liveDemoText(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(liveDemoScript)
	if err != nil {
		t.Fatalf("reading %s: %v", liveDemoScript, err)
	}
	return string(raw)
}

// section returns the body of a shell function, from its opening line to the
// line that closes it at column zero.
func shellFunc(t *testing.T, src, fn string) string {
	t.Helper()
	start := strings.Index(src, "\n"+fn+"() {")
	if start < 0 {
		t.Fatalf("%s has no function %q", liveDemoScript, fn)
	}
	rest := src[start+1:]
	end := strings.Index(rest, "\n}\n")
	if end < 0 {
		t.Fatalf("the function %q is not closed at column zero", fn)
	}
	return rest[:end]
}

// stubPatternsFromCapsetSmoke pulls the stub assertions out of the Go peer's
// stage: every _chk whose pattern is about the capability stub.
func stubPatternsFromCapsetSmoke(t *testing.T, src string) []string {
	t.Helper()
	body := shellFunc(t, src, "capset_smoke")
	// _chk "<label>" "<pattern>"
	re := regexp.MustCompile(`_chk\s+"([^"]*)"\s+"([^"]*)"`)
	var pats []string
	for _, m := range re.FindAllStringSubmatch(body, -1) {
		label, pat := m[1], m[2]
		// The stub properties, by the words capset_smoke itself uses. The
		// LABEL has to be consulted as well as the pattern: the sixth
		// property — that the peer still forwards --via traffic — is asserted
		// with the pattern "!forward peer could not reach", which contains no
		// hint of what it is about. Reading the pattern alone found five and
		// the design says six.
		low := strings.ToLower(label)
		if strings.Contains(low, "stub") || strings.Contains(low, "via") ||
			strings.Contains(pat, "capability") ||
			strings.Contains(pat, "profile=") ||
			strings.Contains(pat, "unknown command") {
			pats = append(pats, pat)
		}
	}
	// Six, which is the number the delta design states capset_smoke already
	// asserts. A floor rather than an equality, because capset_smoke may grow
	// one — but below six this test is reading the wrong thing.
	if len(pats) < 6 {
		t.Fatalf("only %d stub patterns were found in capset_smoke (%v); the design says six, so "+
			"this test is reading the wrong thing or the Go stage changed shape", len(pats), pats)
	}
	return pats
}

func TestRustStageAssertsTheSameStubPropertiesAsCapsetSmoke(t *testing.T) {
	src := liveDemoText(t)
	want := stubPatternsFromCapsetSmoke(t, src)
	body := shellFunc(t, src, "rust_stage")

	// TWO properties' VALUES are implementation-specific and the rest are not.
	//
	// capset_smoke asserts `capability .creds.` because the Go minimal profile
	// compiles `creds` out; the Rust core lacks `bof` instead. The property is
	// the same — the stub NAMES the missing capability — so it is compared by
	// shape.
	//
	// AND SO IS THE PROFILE NAME, since 2026-12-09 (review F-M3). This test
	// used to compare `profile=minimal build=` LITERALLY, which quietly made
	// the demo's hand-stamped `minimal` load-bearing: the build engine stamps
	// `sleeper` — the profile whose name means what this core is — and
	// switching the demo to match it would have FAILED here, so a recorded
	// divergence had become a thing a test enforced. The property is that the
	// stub names THE PROFILE IT CAME FROM and the build id; which profile the
	// stage chose to stamp is the stage's business.
	capabilityName := regexp.MustCompile(`capability \.(\w+)\.`)
	profileAndBuild := regexp.MustCompile(`profile=\S+ build=`)

	for _, pat := range want {
		if capabilityName.MatchString(pat) {
			if !capabilityName.MatchString(body) {
				t.Errorf("rust_stage does not assert that the stub names a missing capability "+
					"(capset_smoke asserts %q of the Go peer). The NAME may differ — the Go "+
					"minimal profile lacks creds and this core lacks bof — but the property may "+
					"not be dropped", pat)
			}
			continue
		}
		if profileAndBuild.MatchString(pat) {
			if !profileAndBuild.MatchString(body) {
				t.Errorf("rust_stage does not assert that the stub names its profile and build "+
					"id (capset_smoke asserts %q of the Go peer). The PROFILE NAME may differ "+
					"— the Go peer is stamped `minimal` and the build engine stamps `sleeper` "+
					"— but the property may not be dropped", pat)
			}
			continue
		}
		if !strings.Contains(body, pat) {
			t.Errorf("rust_stage does not assert %q, which capset_smoke asserts of the Go peer's "+
				"stub. The gate's whole claim is that a Rust peer answers the same way; a stage "+
				"that checks less is a weaker claim wearing the same name", pat)
		}
	}
}

func TestRustStageIsCalledFromDoStart(t *testing.T) {
	src := liveDemoText(t)
	body := shellFunc(t, src, "do_start")
	if !strings.Contains(body, "rust_stage") {
		t.Error("do_start does not call rust_stage. A stage nothing calls is not a gate, and it " +
			"looks exactly like one that passes")
	}
	// After capset_smoke, because the Go peer's stub is the shape the Rust
	// peer's is compared against, and an operator reading the output wants them
	// next to each other.
	if i, j := strings.Index(body, "capset_smoke"), strings.Index(body, "rust_stage"); i >= 0 && j >= 0 && j < i {
		t.Error("rust_stage runs BEFORE capset_smoke; the Go peer's stub is the reference the " +
			"Rust peer's answer is read against")
	}
}

func TestRustStageDoesNotProbeWithBash(t *testing.T) {
	// The lab's images are busybox. A `bash -c` probe always fails there, and
	// any conclusion drawn from its failure is drawn from nothing.
	body := shellFunc(t, liveDemoText(t), "rust_stage")
	for _, bad := range []string{"bash -c", "bash -lc", "/bin/bash"} {
		if strings.Contains(body, bad) {
			t.Errorf("rust_stage probes with %q; the lab's containers are busybox and have no "+
				"bash, so the probe fails for a reason that has nothing to do with what it asks",
				bad)
		}
	}
}

func TestRustStageSkipsHonestlyWhenTheCoreIsAbsent(t *testing.T) {
	// Never a silent pass: without the binary the stage has to say so AND say
	// how to build it, because "0 failed" from a stage that did nothing is the
	// most expensive kind of green.
	body := shellFunc(t, liveDemoText(t), "rust_stage")
	if !strings.Contains(body, "cargo build") {
		t.Error("rust_stage does not tell an operator how to build the core when it is missing; " +
			"a skip without the command is a dead end")
	}
	if !strings.Contains(body, "skip") && !strings.Contains(body, "Skip") {
		t.Error("rust_stage has no skip path at all, so an operator without the Rust toolchain " +
			"gets a failure that reads like a broken core")
	}
}

func TestRustStageDialsThePeerRatherThanWaitingForDiscovery(t *testing.T) {
	// MEASURED 2026-11-19: libp2p-mdns hardcodes its service name, so a Rust
	// peer is not discoverable by the Go mesh's PSK-derived mDNS tag. The stage
	// must dial it, or it waits for a discovery that cannot happen and reports
	// a peer that never joined.
	body := shellFunc(t, liveDemoText(t), "rust_stage")
	if !strings.Contains(body, "--bootstrap") && !strings.Contains(body, "--peer=") {
		t.Error("rust_stage neither bootstraps the Rust peer from a Go node nor passes --peer to " +
			"it: there is no mDNS interop, so nothing would ever connect")
	}
}

func TestRustStagePassesTheMeshKeyThroughTheEnvironment(t *testing.T) {
	// The core takes no --psk flag, deliberately: an argument vector is
	// readable by every local user through ps or /proc/<pid>/cmdline.
	body := shellFunc(t, liveDemoText(t), "rust_stage")
	if !strings.Contains(body, "MESH_PSK") {
		t.Error("rust_stage does not pass MESH_PSK to the core, which takes its key from the " +
			"environment and from nowhere else")
	}
	// And it must not try the flag the core refuses.
	if regexp.MustCompile(`/core\s+[^|\n]*--psk`).MatchString(body) {
		t.Error("rust_stage passes --psk to the core; the core refuses it on purpose and the " +
			"stage would fail for the wrong reason")
	}
}

func TestRustStageDoesNotAnnounceTheImplementationInItsIdentifyString(t *testing.T) {
	// MEASURED while probing: a core configured with
	// --identify "internal/sync-mesh@v0.5.2-rust" joins perfectly and announces
	// the word "rust" to every peer on the mesh — the exact anomaly-by-contrast
	// the field exists to prevent. The mechanism is right; the VALUE is this
	// stage's choice.
	body := shellFunc(t, liveDemoText(t), "rust_stage")
	re := regexp.MustCompile(`--identify\s+"?([^"\s]+)`)
	m := re.FindStringSubmatch(body)
	if m == nil {
		t.Fatal("rust_stage does not configure an identify string; the core refuses to start " +
			"without one, so the stage would never get a peer")
	}
	if strings.Contains(strings.ToLower(m[1]), "rust") {
		t.Errorf("the identify string %q contains \"rust\": every peer on the mesh would see a "+
			"string no Go rascal emits, which is the anomaly by contrast the field exists to "+
			"avoid", m[1])
	}
}

// consoleScripts returns the heredoc fed to each controller session in a stage.
func consoleScripts(t *testing.T, body string) []string {
	t.Helper()
	var out []string
	for _, block := range strings.Split(body, "controller --audit")[1:] {
		end := strings.Index(block, "\nEOF")
		if end < 0 {
			end = len(block)
		}
		out = append(out, block[:end])
	}
	if len(out) == 0 {
		t.Fatal("rust_stage drives no controller session at all, so it asserts nothing about " +
			"what an operator sees")
	}
	return out
}

func TestRustStageSignsBeforeEveryConsoleProbe(t *testing.T) {
	// MEASURED, and it cost a whole run: the first version of this stage asked
	// `peers` in a SECOND controller session that never signed. An unsigned
	// session reports no peers, which reads exactly like a peer that never
	// joined — so the stage blamed the core for its own missing `sign`.
	//
	// Every heredoc fed to the controller must therefore begin by signing.
	body := shellFunc(t, liveDemoText(t), "rust_stage")
	for _, script := range consoleScripts(t, body) {
		if !strings.Contains(script, "sign -path") {
			t.Errorf("a controller session in rust_stage never signs:\n%s\n"+
				"An unsigned session answers nothing and looks like a dead peer", script)
		}
	}
}

func TestRustStageProvesTheViaLegCarriedBytes(t *testing.T) {
	// An absence check alone ("!forward peer could not reach") passes when the
	// command was never dispatched at all — which is what happened when the
	// --via line sat after `back`, with no peer selected: the console answered
	// "unknown command" and the stage called the tunnel working.
	//
	// So the stage must also assert something only arriving bytes produce.
	body := shellFunc(t, liveDemoText(t), "rust_stage")
	if !strings.Contains(body, "session setup") {
		t.Error("rust_stage asserts only the ABSENCE of a forward failure. That passes when the " +
			"command was never sent; it needs a positive check that bytes reached the far end")
	}
	// And the --via command must run while a peer is selected. Searched INSIDE
	// the console script: the first "--via" in the function body is a comment
	// about the leg, and a position test anchored on it compares nothing.
	for _, script := range consoleScripts(t, body) {
		var back, use, via int = -1, -1, -1
		for i, line := range strings.Split(script, "\n") {
			switch {
			case strings.TrimSpace(line) == "back":
				back = i
			case strings.HasPrefix(strings.TrimSpace(line), "use "):
				use = i
			case strings.Contains(line, "--via"):
				via = i
			}
		}
		if via < 0 {
			continue
		}
		if use < 0 || use > via {
			t.Errorf("the --via command on line %d of a console script has no `use` before it:"+
				"\n%s\nThe console refuses it before any tunnel is touched", via, script)
		}
		if back > use && back < via {
			t.Errorf("`back` deselects the peer between `use` and the --via command:\n%s", script)
		}
	}
}

// THE TESTLOG'S CHECK COUNT MUST BE THE STAGE'S OWN.
//
// THE DEFECT THIS PINS: `docs/E2E_TESTLOG.md` recorded "10/10 checks, three
// consecutive runs" for a stage that had grown to 15 `_rchk` calls. Five checks
// were added with the persist work and nothing in the document moved, so the
// committed record described a smaller stage than the one in the tree — and a
// reader counting the table's rows could not tell.
//
// The counts are read out of the SCRIPT, as every other assertion in this file
// is, so the two cannot drift again. It deliberately does NOT demand that the
// document claim a passing run: that would be satisfied by editing a number,
// and a run is a thing that has to happen. It demands that the document NAME
// the current counts, so a stale figure cannot stand alone.
//
// TWO FAMILIES SINCE 2026-12-09, and the test counts both. `_rchk` is the stub
// and persist half; `_pchk` is the carried-command parity sweep, which drives
// each command on the Rust peer AND on a Go peer and compares. A guard that
// knew only about `_rchk` would have let the document name 16 for a stage that
// runs 49 — the same defect it was written for, one family along.
//
// AND THE FORM IS NOT PINNED, only the numbers. The first version demanded the
// literal `"<N> checks"`, which a section writing "16 `_rchk` checks" fails
// while being strictly more informative. What matters is that the figures are
// there to be compared, not how a sentence puts them.
func TestTheTestlogNamesTheStagesCurrentCheckCount(t *testing.T) {
	stage := shellFunc(t, liveDemoText(t), "rust_stage")

	// `_rchk "<label>" "<pattern>"` is one check; its definition is not.
	calls := regexp.MustCompile(`(?m)^\s*_rchk\s+"`).FindAllString(stage, -1)
	if len(calls) < 6 {
		t.Fatalf("found only %d _rchk calls in rust_stage; this test is reading the wrong "+
			"thing or the stage changed shape", len(calls))
	}
	parity := regexp.MustCompile(`(?m)^\s*_pchk\s+"`).FindAllString(stage, -1)
	if len(parity) < 10 {
		t.Fatalf("found only %d _pchk calls in rust_stage; the parity sweep drives every "+
			"carried command, so this test is reading the wrong thing", len(parity))
	}

	const testlog = "../docs/E2E_TESTLOG.md"
	doc, err := os.ReadFile(testlog)
	if err != nil {
		t.Fatalf("reading %s: %v", testlog, err)
	}
	body := string(doc)

	// The section this stage is recorded in, found by its own heading rather
	// than by a line number.
	i := strings.Index(body, "`scripts/full-live-demo.sh`'s `rust_stage`")
	if i < 0 {
		t.Fatal("E2E_TESTLOG.md no longer records rust_stage at all; this test needs " +
			"rewriting against whatever replaced that section")
	}
	// LINE BREAKS NORMALISED AWAY, which is the trap this branch has now hit
	// FIVE times: markers, case and line breaks all have to go before prose can
	// be matched at all. The section wraps at eighty columns, so the `16` sat at
	// the end of one line and `` `_rchk` `` at the start of the next, and a
	// pattern with `[^\n]` between them matched nothing — on correct text. The
	// ledger's own standing note says exactly this and I wrote the guard
	// without it anyway.
	raw := body[i:min(i+2500, len(body))]
	window := strings.Join(strings.Fields(raw), " ")

	// EACH COUNT BESIDE THE HELPER IT COUNTS. A bare `strings.Contains(window,
	// "16")` passed a section that had removed the figure, because 16 also
	// occurs inside a peer id and a date — the second guard in this test that
	// could not fail, found by planting. The number has to sit within thirty
	// characters of the helper's name, which is as close as prose gets.
	for _, c := range []struct {
		n    int
		name string
		what string
	}{
		{len(calls), "_rchk", "the stub and persist half"},
		{len(parity), "_pchk", "the carried-command parity sweep"},
	} {
		near := regexp.MustCompile(
			`\b` + strconv.Itoa(c.n) + `\b[^\n]{0,30}` + c.name +
				`|` + c.name + `[^\n]{0,30}\b` + strconv.Itoa(c.n) + `\b`)
		if !near.MatchString(window) {
			t.Errorf("rust_stage has %d %s checks (%s) and the E2E_TESTLOG section recording "+
				"it does not name that number beside %s. A figure for a smaller stage reads "+
				"as a figure for this one: state the current counts, and say plainly whether "+
				"a run of them has been committed.", c.n, c.name, c.what, c.name)
		}
	}
	// AND A TOTAL AT LEAST AS BIG AS THE TWO FAMILIES, because the stage counts
	// more than them: the bof group's peer-answered names and its set-level
	// assertions are checked inline rather than through either helper, so the
	// number the stage PRINTS is larger than `_rchk` + `_pchk`. Requiring the
	// exact sum would have forbidden recording the figure the stage actually
	// shows — which is the one a reader compares against the transcript.
	// AN `N/N` PAIR, which is the form the stage itself prints, and NOT "the
	// largest number in the window".
	//
	// THE FIRST VERSION OF THIS CHECK COULD NOT FAIL, and the plant that
	// exposed it is worth recording: it took the biggest integer in the section
	// and required it to be at least the floor — and the section carries the
	// date `2026-12-09`, so `2026` satisfied any floor this stage will ever
	// have. "A guard that cannot fail is worse than no guard" is this branch's
	// own standard and I wrote one anyway, in the test whose whole subject is a
	// figure that stopped meaning anything.
	floor := len(calls) + len(parity)
	var best int
	for _, m := range regexp.MustCompile(`(\d+)/(\d+)`).FindAllStringSubmatch(window, -1) {
		a, aerr := strconv.Atoi(m[1])
		b, berr := strconv.Atoi(m[2])
		if aerr != nil || berr != nil || a != b {
			continue // `x/y` with x != y is not a clean run
		}
		if a > best {
			best = a
		}
	}
	if best < floor {
		t.Errorf("the section's largest clean `N/N` figure is %d and the stage has at least "+
			"%d checks (%d _rchk + %d _pchk, before the bof group's own). A record that names "+
			"fewer checks than the stage runs is a figure for a smaller stage.",
			best, floor, len(calls), len(parity))
	}
}
