package scripts

// build-busybof.sh is the only way to produce the 64 BusyBOF objects that
// pkg/bof/busybof embeds, and on a fresh checkout it could not produce them at
// all. Found by the full live demo: its BOF stage reported 4 passed, 6 failed,
// and the transcript said
//
//	No BusyBOF tools embedded for linux/arm64 (the ELF loader IS compiled in,
//	but no .o objects are present)
//
// The main checkout has 64 objects and this worktree had 0, because the objects
// are gitignored build artefacts and nothing here had ever managed to build
// them. These tests are the missing link, in the shape scripts/demo_contract_test.go
// already uses: they read the script and fail if it cannot reach the tree it is
// supposed to populate.

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func busybofScript(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("build/build-busybof.sh")
	if err != nil {
		t.Fatalf("the BusyBOF build script is gone: %v", err)
	}
	return string(b)
}

// TestBusybofBuildFindsTheProjectRoot evaluates the script's OWN root
// computation rather than matching its text, so it tests the behaviour and not
// the spelling.
//
// The defect it pins: the script used `$SCRIPT_DIR/..` while living in
// scripts/build/, so the root came out as `<repo>/scripts`. It then cloned into
// `scripts/build/busybof-src` and would have written the objects to
// `scripts/pkg/bof/busybof/bofs`, which no embed directive reads. The cause is
// visible in this repo's own documentation, which still calls the script
// `scripts/build-busybof.sh`: it was moved one level down and the root
// computation was not moved with it.
func TestBusybofBuildFindsTheProjectRoot(t *testing.T) {
	script := busybofScript(t)

	re := regexp.MustCompile(`(?m)^PROJECT_ROOT=(.*)$`)
	m := re.FindStringSubmatch(script)
	if m == nil {
		t.Fatal("the script no longer computes a PROJECT_ROOT, so this test cannot check where " +
			"it would write the objects")
	}

	scriptDir, err := filepath.Abs("build")
	if err != nil {
		t.Fatalf("abs: %v", err)
	}
	// Run the script's own line with SCRIPT_DIR set the way the script sets it.
	out, err := exec.Command("bash", "-c",
		`set -e; SCRIPT_DIR=`+shellQuote(scriptDir)+`; PROJECT_ROOT=`+m[1]+`; printf '%s' "$PROJECT_ROOT"`).Output()
	if err != nil {
		t.Fatalf("evaluating the script's PROJECT_ROOT line (%s): %v", m[1], err)
	}
	root := string(out)

	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Errorf("the script resolves PROJECT_ROOT to %q, which holds no go.mod: it would clone "+
			"and embed outside the module, so the objects never reach pkg/bof/busybof/bofs and "+
			"every BusyBOF tool is missing at runtime", root)
	}
	if _, err := os.Stat(filepath.Join(root, "pkg", "bof", "busybof")); err != nil {
		t.Errorf("the script resolves PROJECT_ROOT to %q, where pkg/bof/busybof does not exist: "+
			"its EMBED_DIR is derived from this path", root)
	}
}

// TestBusybofBuildInstallsTheCrossHeaders pins the second half of the same
// failure. With the root fixed, the containerised build still died:
//
//	/usr/lib/gcc/aarch64-linux-gnu/12/include/stdint.h:9:16:
//	    fatal error: stdint.h: No such file or directory
//
// gcc-aarch64-linux-gnu is the compiler; the target's libc headers are a
// separate package, and `--no-install-recommends` is what keeps them out. A
// cross compiler with no headers for its target cannot compile a single file
// that includes <stdint.h>, which every BusyBOF tool does through bofdefs.h.
func TestBusybofBuildInstallsTheCrossHeaders(t *testing.T) {
	script := busybofScript(t)

	for _, pair := range []struct{ gcc, libc string }{
		{"gcc-aarch64-linux-gnu", "libc6-dev-arm64-cross"},
		{"gcc-x86-64-linux-gnu", "libc6-dev-amd64-cross"},
	} {
		if !strings.Contains(script, pair.gcc) {
			continue // that arch is no longer built here
		}
		if !strings.Contains(script, pair.libc) {
			t.Errorf("the script installs %s but not %s: under --no-install-recommends the "+
				"target's libc headers are absent, so the first #include <stdint.h> fails and "+
				"no object is produced", pair.gcc, pair.libc)
		}
	}
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// TestBusybofBuildParses exists because my own fix broke the script and neither
// test above noticed: a comment I added inside the `bash -c '...'` block
// contained an apostrophe, which ends that single-quoted string forty lines
// early. `bash -n` caught it; the tests did not.
//
// A contract test for a shell script that never checks the script still parses
// is a guard that cannot fail in the most basic way available to it.
func TestBusybofBuildParses(t *testing.T) {
	out, err := exec.Command("bash", "-n", "build/build-busybof.sh").CombinedOutput()
	if err != nil {
		t.Errorf("the BusyBOF build script does not parse, so it cannot run at all:\n%s", out)
	}
}

// And the same for every other script this package already makes claims about,
// since the cost is one exec each and the failure mode is identical.
func TestEveryScriptInThisTreeParses(t *testing.T) {
	var checked int
	err := filepath.Walk(".", func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() || !strings.HasSuffix(path, ".sh") {
			return nil
		}
		checked++
		if out, cerr := exec.Command("bash", "-n", path).CombinedOutput(); cerr != nil {
			t.Errorf("%s does not parse:\n%s", path, out)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walking scripts/: %v", err)
	}
	if checked == 0 {
		t.Fatal("no .sh file was checked, so this test passes vacuously")
	}
	t.Logf("%d shell scripts parsed", checked)
}

// TestNoScriptConcatenatesContainerAddresses pins a defect the full live demo
// surfaced as a stage failure rather than as an error.
//
// `docker inspect --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}'`
// has NO SEPARATOR, so a container on two networks yields its addresses glued
// together. Measured on the running lab:
//
//	fld-a-op        2 networks -> 172.23.0.210.88.7.2
//	fld-a-smbpivot  2 networks -> 172.23.0.1110.77.42.3
//
// The BOF stage then told the VNC server BOF to dial back to
// 172.23.0.210.88.7.2:5500 and the rascal correctly refused it: "bad IPv4
// (reverse mode needs a dotted quad)". It read as a BOF failure and was an
// address-formatting bug — and it only appeared when the overlay stage made
// containers dual-homed, long after these lines were written.
//
// full-live-demo.sh already uses the right idiom four times,
// `{{(index .NetworkSettings.Networks "$NET").IPAddress}}`, and ad-demo.sh's
// fallback separates with a space and takes the first field. Both are fine. It
// is the separator-less form that cannot be fixed by the caller, because the
// output is already ambiguous by the time the caller sees it.
func TestNoScriptConcatenatesContainerAddresses(t *testing.T) {
	// The exact shape that produces glued addresses: a range over Networks whose
	// body emits IPAddress and nothing else.
	bad := regexp.MustCompile(`\{\{range [^}]*\.NetworkSettings\.Networks\}\}\{\{\.IPAddress\}\}\{\{end\}\}`)

	var checked int
	err := filepath.Walk(".", func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() || !strings.HasSuffix(path, ".sh") {
			return nil
		}
		b, rerr := os.ReadFile(path)
		if rerr != nil {
			return rerr
		}
		checked++
		for i, line := range strings.Split(string(b), "\n") {
			if bad.MatchString(line) {
				t.Errorf("%s:%d joins every network's IPAddress with no separator, so a "+
					"dual-homed container yields one unusable string:\n    %s\n"+
					"Use the named form this tree already uses: "+
					`{{(index .NetworkSettings.Networks "$NET").IPAddress}}`,
					path, i+1, strings.TrimSpace(line))
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walking scripts/: %v", err)
	}
	if checked == 0 {
		t.Fatal("no .sh file was read, so this test passes vacuously")
	}
}

// TestNoDemoProbeNeedsBashInsideABusyboxContainer pins the worst class the full
// demo run turned up: a probe that cannot succeed, used as a guard.
//
// MEASURED on the running lab:
//
//	fld-a-op         no bash   (busybox)
//	fld-a-smbpivot   no bash   (busybox)
//	fld-desk-target  bash
//
// Both demo probes ran `docker exec <busybox container> bash -c ...`, which
// always fails with "bash: executable file not found", and both drew a
// conclusion from the failure:
//
//   - the readiness probe for fld-desk-target retried for 120 seconds and then
//     warned "slow to answer" on every single run. The service was healthy the
//     whole time: xrdp listens on :: (/proc/net/tcp6) and x11vnc on 0.0.0.0,
//     and `nc -z` from the pivot reaches both.
//   - the ISOLATION check printed "✓ operator cannot open fld-desk-target:3389
//     (no route — that is the point)" without ever testing it. Its own comment
//     says "if the console could reach it, nothing below means anything", so it
//     is the premise of the whole RDP/VNC stage, and it could not fail.
//
// /dev/tcp is a bash feature, not POSIX, so the fix is `nc`, which both
// containers have. The rule is the narrow one the measurement supports: a
// `docker exec` into this lab must not invoke bash.
func TestNoDemoProbeNeedsBashInsideABusyboxContainer(t *testing.T) {
	bad := regexp.MustCompile(`\$\{?DOCKER\}?"? +exec [^|&;]*\bbash\b`)

	var checked int
	for _, dir := range []string{".", "lib"} {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatalf("reading %s: %v", dir, err)
		}
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".sh") {
				continue
			}
			path := filepath.Join(dir, e.Name())
			b, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("reading %s: %v", path, err)
			}
			checked++
			for i, line := range strings.Split(string(b), "\n") {
				if bad.MatchString(line) {
					t.Errorf("%s:%d runs bash inside a lab container, and the operator and pivot "+
						"images are busybox with no bash — the command always fails, so any "+
						"conclusion drawn from it is drawn from nothing:\n    %s\n"+
						"Use nc, which both containers have; /dev/tcp is bash-only.",
						path, i+1, strings.TrimSpace(line))
				}
			}
		}
	}
	if checked == 0 {
		t.Fatal("no .sh file was read, so this test passes vacuously")
	}
}

// TestTheOverlayIdentityStepCanActuallyRun pins a premise the demo states and
// does not meet.
//
// full-live-demo.sh says `go run ./kitgen ovl-identity` "runs on the HOST and
// needs no built kitgen". It needs no BUILT kitgen, true — but kitgen/embed.go
// carries `//go:embed assets/source.tar.gz`, so the package cannot COMPILE
// without that archive, and the archive is gitignored and produced only by
// make. On a fresh checkout the step therefore fails with
//
//	kitgen/embed.go:20:12: pattern assets/source.tar.gz: no matching files found
//
// and the demo degrades silently: "mesh A stays IP-only", which removes the
// entire Ratatoskr overlay stage — four containers and the segregated-segment
// demonstration — from a run that still exits 0.
//
// Observed for real. It passed on an earlier run of mine only because a
// placeholder archive happened to be lying around from an unrelated command,
// which is the worst way for a dependency to be satisfied.
func TestTheOverlayIdentityStepCanActuallyRun(t *testing.T) {
	b, err := os.ReadFile("full-live-demo.sh")
	if err != nil {
		t.Fatalf("reading the demo: %v", err)
	}
	script := string(b)

	// The first occurrence of that text is the comment ABOVE the call, which is
	// how the first version of this test stayed red after the fix. Find the
	// first line that is not a comment.
	lines := strings.Split(script, "\n")
	run := -1
	for i, line := range lines {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "#") {
			continue
		}
		if strings.Contains(t, "go run ./kitgen ovl-identity") {
			run = i
			break
		}
	}
	if run < 0 {
		return // the step is gone; nothing to guarantee
	}
	// Whatever form it takes, the archive must be ensured BEFORE that call — in
	// CODE. A second weakness of the first version: it accepted the mention in
	// the explanatory comment I had just written, so deleting the actual make
	// step left it green. Comments are excluded for that reason.
	var code []string
	for _, line := range lines[:run] {
		if t := strings.TrimSpace(line); !strings.HasPrefix(t, "#") {
			code = append(code, t)
		}
	}
	before := strings.Join(code, "\n")

	// And it must CREATE the archive, not merely mention it. Third weakness of
	// this test, each found by mutating the script: the first version matched the
	// comment, the second matched the progress `echo` that names the path. Only a
	// command that produces the file counts.
	creates := regexp.MustCompile(`(make|tar)[^\n]*assets/source\.tar\.gz`)
	if !creates.MatchString(before) {
		t.Error("the demo runs `go run ./kitgen ovl-identity` with nothing before it that CREATES " +
			"kitgen/assets/source.tar.gz. kitgen/embed.go embeds that archive, so the package " +
			"cannot compile without it, and the demo answers by dropping the whole overlay " +
			"stage — four containers and the segregated-segment demonstration — while still " +
			"exiting 0")
	}
}
