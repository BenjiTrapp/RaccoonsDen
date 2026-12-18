package main

// TestJoinWindowsRascalSelfCheckPasses — Task 13's Step 3. Runs the
// Windows-rascal join method's own `--self-check`
// (scripts/test/join-windows-rascal.sh) through the real `bash` binary,
// exactly as a human would from the repo root, and requires it to exit 0
// with all six "proven" conditions' own lines in its output — never
// trusting a bare exit code alone, mirroring
// controller/persist_measure_selfcheck_test.go's own discipline for the
// previous plan's measurement rig.
//
// SIX, not three: the brief names three required conditions (the
// cross-compile target is CI-covered, the bootstrap address is an IP
// literal, the peer-verification step greps the right field) and asks
// this task to judge whether they are sufficient. Three more were added,
// each tied to one of the three carried-forward lessons named in this
// task's own dispatch (the DoH-only resolver with no fallback, the
// operator key that must be baked in or every command is rejected
// silently, "proven not merely exited zero") or to the credentials/WinRM
// constraint docs/E2E_TESTLOG.md and .claude/memories/build-and-test.md
// both document for this exact host — see join-windows-rascal.sh's own
// header for the full reasoning behind each.
//
// A REVIEW ROUND FOUND THE SAME STRUCTURAL BUG IN THREE PLACES: a
// whole-file `grep` for a bare name is satisfied by the CHECKING
// FUNCTION'S OWN pattern-matching code (a grep argument is executable
// text, not a comment), so [3/6], [4/6], and half of [5/6] all passed on
// a build/invocation/verification step that had been deleted entirely.
// Fixed in the script itself (extract_function_body anchors each check
// on a DIFFERENT function's body, which can never contain the checking
// function's own source) — this test's own asserted strings were updated
// to match the corrected output, including catching one case (Important
// 1's own finding, turned around) where this test would otherwise have
// certified a claim the script no longer makes: it used to assert
// "matches what CI actually builds" unconditionally, which stopped being
// true the moment the arch choice below was corrected to arm64 (NOT
// CI-covered, by design — see the script's own header).
//
// THE ARCH CHOICE ALSO CHANGED, same review round: RASCAL_GOARCH is now
// arm64 (matching the TDC's own native architecture and the brief's own
// literal text), not amd64 — the first version's CI-coverage argument
// was factually accurate but miscalibrated against
// .claude/memories/build-and-test.md's own fidelity rule for this host.
// See the script's own header, "THE ARCH CHOICE", for the full
// correction.
//
// WHY THIS TEST EXISTS, NAMED PLAINLY: it is what keeps the method from
// rotting silently between now and Task 14's attended run. Loosen
// validate_bootstrap_addr to accept a hostname, make the operator-key
// build optional, delete the peer-verification step, or let an ssh/scp
// invocation creep back in against the TDC, and THIS test goes red on
// every `go test ./...` run — not only when someone remembers to run the
// shell script by hand before the attended join.
//
// Skips LOUDLY when bash is absent — the same house discipline
// static/dock_browser_test.go states in its own header: "a test that
// silently passes when it could not run is worse than no test." This is
// also why the test calls `bash <script>` explicitly rather than
// executing the script directly via its own shebang: the self-check must
// run under whatever `bash` this host actually has (see the script's own
// header on bash 3.2), and `exec.LookPath("bash")` is the one thing this
// test needs to confirm before it can say anything at all.
//
// This task does NOT run `--host` mode (the real join) — Task 14 does,
// attended. This test runs `--self-check` only: no lab host, no
// credentials, no network, and (unlike the measurement rig's own
// self-check) no Go toolchain either — the method here needs nothing
// this test itself does not already have.
import (
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestJoinWindowsRascalSelfCheckPasses(t *testing.T) {
	bashPath, err := exec.LookPath("bash")
	if err != nil {
		t.Skipf("no bash on this host: %v — the join method's self-check needs it to run at all", err)
	}

	script, err := filepath.Abs("../scripts/test/join-windows-rascal.sh")
	if err != nil {
		t.Fatalf("resolving the join method's own script path: %v", err)
	}

	cmd := exec.Command(bashPath, script, "--self-check")
	out, runErr := cmd.CombinedOutput()
	text := string(out)

	if runErr != nil {
		t.Fatalf("join-windows-rascal.sh --self-check failed: %v\n%s", runErr, text)
	}

	// The same discipline persist_measure_selfcheck_test.go applies to
	// the previous rig: a bare exit 0 is not accepted as proof that all
	// six conditions actually ran and passed — each must name itself in
	// the captured output.
	for _, want := range []string{
		"[1/6] the cross-compile target is one CI actually builds",
		// The success sentence [1/6] prints now says WHERE the
		// acknowledgment was read, because that is the whole of the
		// final review's Important 6 fix: the old check grepped the
		// whole file and the only matching line was the header
		// paragraph DESCRIBING the requirement, so deleting the real
		// acknowledgment left [1/6] green. It is now read from the
		// contiguous comment block immediately above the
		// RASCAL_GOARCH= declaration, and the fix was proved by
		// deleting that line and watching [1/6] report NOT PROVEN.
		"RASCAL_GOARCH=arm64 is NOT CI-covered, and the declaration's own comment says so explicitly",
		"[2/6] the bootstrap address is an IP literal, never a hostname",
		"every committed fixture",
		"[3/6] the peer-verification step exists and greps the right field",
		"parse_peer_ids correctly reads",
		"peer-verification step is actually wired in, not merely defined and never called",
		"[4/6] the operator public key is required to be baked in, never optional",
		"references ${RD_OPERATOR_PUBKEY} directly",
		// The -X SYMBOL PATH itself, added for the deferred minor the
		// final-review triage marked merge-blocking: `go build -X` is
		// silent about a symbol it cannot find, so a renamed package or
		// variable yields a fail-closed rascal with all six conditions
		// green — proved by renaming pkg/signing's own publicKeyB64 and
		// watching [4/6] report NOT PROVEN with the script untouched.
		"its -X target resolves to a symbol pkg/signing actually declares",
		"[5/6] WinRM only",
		"no ssh/scp invocation found outside a comment",
		"call_tdcwinrm's own body still invokes 'go run ./cmd/tdcwinrm' for real",
		"[6/6] RD_TDC_PASS is checked for presence only",
		"referenced in exactly one executable line",
		"self-check PASSED",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("join-windows-rascal.sh --self-check exited 0 but its own output never said %q — "+
				"an exit code alone is not proof here; full output:\n%s", want, text)
		}
	}
}
