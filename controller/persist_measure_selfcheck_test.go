package main

// TestMeasurementRigSelfCheckPasses — Task 15's Step 2. Runs the
// measurement rig's own `--self-check` (scripts/test/measure-persist-
// opsec-linux.sh) through the real `bash` binary, exactly as a human
// would from the repo root, and requires it to exit 0 with all four
// "proven" steps' own lines in its output — never trusting a bare exit
// code alone (the same discipline scripts/test/live-test-persist-linux.sh's
// own require_test_ran applies to Go test names, applied here to this
// script's own four self-check conditions).
//
// FOUR, not three: round 1 shipped three conditions; review round 1 found
// condition 2 was one-directional and could pass vacuously on an empty
// config (I4), and matched against a rule file's whole text including
// prose rather than its real selector values (I5/I6), and the function
// that decides what "fired" means had no committed test at all (I8). All
// fixed in the script itself; this test's own assertions grew to match.
//
// WHY THIS TEST EXISTS, NAMED PLAINLY: it is what keeps decision C1's
// reproducibility condition from rotting silently. Edit
// detection/sigma/linux_systemd_unit_persistence.yml's own selection
// criteria (or linux_shell_profile_persistence.yml's), or add a Linux
// technique to pkg/persist.Catalogue() without updating this script's
// ARTEFACT_LIST, and THIS test goes red on every `go test ./...` run —
// not only when someone remembers to run the shell script by hand.
//
// Skips LOUDLY when bash is absent — the same house discipline
// static/dock_browser_test.go states in its own header: "a test that
// silently passes when it could not run is worse than no test." This
// is also why the test calls `bash <script>` explicitly rather than
// executing the script directly via its own shebang: the self-check is
// REQUIRED to run under whatever `bash` this host actually has (see the
// script's own header on bash 3.2), and `exec.LookPath("bash")` is the
// one thing this test needs to confirm before it can say anything at all.
//
// Also skips loudly when the self-check itself reports exit code 3 —
// its own reserved signal for "no python3 on this host" (review I7):
// that is an environment limit the self-check names explicitly, not a
// content defect, and this test must not conflate the two by Fatalf-ing
// on it the same way it would on a genuine NOT PROVEN.
//
// This task does NOT run `--host` mode (the real detonation) — Task 16
// does, attended. This test runs `--self-check` only: no lab host, no
// credentials, no network.
import (
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestMeasurementRigSelfCheckPasses(t *testing.T) {
	bashPath, err := exec.LookPath("bash")
	if err != nil {
		t.Skipf("no bash on this host: %v — the measurement rig's self-check needs it to run at all", err)
	}

	script, err := filepath.Abs("../scripts/test/measure-persist-opsec-linux.sh")
	if err != nil {
		t.Fatalf("resolving the measurement rig's own path: %v", err)
	}

	cmd := exec.Command(bashPath, script, "--self-check")
	out, runErr := cmd.CombinedOutput()
	text := string(out)

	if runErr != nil {
		if exitErr, ok := runErr.(*exec.ExitError); ok && exitErr.ExitCode() == 3 {
			t.Skipf("environment limit: the measurement rig's own self-check reports no python3 "+
				"on this host (exit 3) — not a content defect: %s", text)
		}
		t.Fatalf("measure-persist-opsec-linux.sh --self-check failed: %v\n%s", runErr, text)
	}

	// Important 3/4's own discipline, applied to this script instead of
	// to a Go test name: a bare exit 0 is not accepted as proof that all
	// four conditions actually ran and passed — each must name itself
	// in the captured output.
	for _, want := range []string{
		"[1/4] the Sysmon config parses",
		"well-formed XML",
		"[2/4] the config and the two shipped rules name the same selector values, both directions",
		"every watched value",
		"both directions clean",
		"[3/4] every catalogue Linux technique has an artefact-list entry",
		"has exactly one artefact-list entry",
		"[4/4] the event evaluator matches its own committed fixtures",
		"every committed fixture",
		"self-check PASSED",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("measure-persist-opsec-linux.sh --self-check exited 0 but its own output never said %q — "+
				"an exit code alone is not proof here; full output:\n%s", want, text)
		}
	}
}
