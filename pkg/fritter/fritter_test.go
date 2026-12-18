package fritter

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// fakeFritter writes a shell script that behaves like the real tool for the
// argv this package constructs, and records what it was given.
//
// WHY A FAKE AND NOT A SKIP. Fritter is C, x64-only and not present on a build
// host by default, so a test that skips without it would never run anywhere —
// and the thing most likely to be wrong is the ARGV, which needs no Fritter to
// check. The fake asserts the flags and produces plausible output; the real
// tool's behaviour is an explicit rest-gap.
func fakeFritter(t *testing.T, body string) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the fake tool is a shell script")
	}
	dir := t.TempDir()
	p := filepath.Join(dir, "fritter")
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body), 0o700); err != nil {
		t.Fatal(err)
	}
	return p
}

// recordArgv is a fake that writes the argv it saw next to its output, so the
// test can assert the command line without parsing shell quoting.
const recordArgv = `
out=""
prev=""
for a in "$@"; do
  if [ "$prev" = "-o" ]; then out="$a"; fi
  prev="$a"
done
echo "$@" > "$(dirname "$out")/argv.txt"
# 64 bytes that are not printable ASCII, so looksLikeText() is satisfied.
printf '\374\110\203\344\360\350\314\000' > "$out"
for i in 1 2 3 4 5 6 7; do printf '\374\110\203\344\360\350\314\000' >> "$out"; done
echo "input type: EXE" >&2
`

func TestGenerateBuildsTheArgvFritterExpects(t *testing.T) {
	bin := fakeFritter(t, recordArgv)
	tc := Toolchain{Available: true, Path: bin}

	r, err := Generate(context.Background(), tc, Options{
		Input:     []byte("MZfake"),
		InputName: "payload.exe",
		Args:      "arg1 arg2",
		Exit:      2,
		Entropy:   3,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Shellcode) != 64 {
		t.Errorf("got %d bytes of shellcode, want the fake's 64", len(r.Shellcode))
	}

	argv := strings.Join(r.Argv, " ")
	for _, want := range []string{
		"-i ", "-o ",
		// -f 1 ALWAYS: raw bytes, because formatting is pkg/shellcode's job and
		// two implementations of "render as C#" would disagree eventually.
		"-f 1",
		"-p arg1 arg2",
		"-x 2",
		"-e 3",
	} {
		if !strings.Contains(argv, want) {
			t.Errorf("the argv has no %q: %s", want, argv)
		}
	}
	// Flags that were not asked for must not appear with a guessed default.
	for _, unwanted := range []string{"-c ", "-m ", "-r ", "-w", "-t", "-k ", "-j ", "-s ", "-n "} {
		if strings.Contains(argv+" ", " "+unwanted) {
			t.Errorf("the argv carries %q, which was never requested: %s", unwanted, argv)
		}
	}
	// The input keeps its extension, which is how Fritter decides what it has.
	if !strings.Contains(argv, "payload.exe") {
		t.Errorf("the input lost its extension: %s", argv)
	}
}

func TestOptionalFlagsAppearOnlyWhenSet(t *testing.T) {
	bin := fakeFritter(t, recordArgv)
	tc := Toolchain{Available: true, Path: bin}
	r, err := Generate(context.Background(), tc, Options{
		Input: []byte("MZfake"), InputName: "impl.dll",
		Class: "Ns.Cls", Method: "RunMain", Runtime: "v4.0.30319",
		Unicode: true, Thread: true, KeepHeaders: true, Decoy: "/tmp/decoy.dll",
		Entropy: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	argv := strings.Join(r.Argv, " ")
	for _, want := range []string{"-c Ns.Cls", "-m RunMain", "-r v4.0.30319", "-w", "-t", "-k 2", "-j /tmp/decoy.dll", "-e 2"} {
		if !strings.Contains(argv, want) {
			t.Errorf("the argv has no %q: %s", want, argv)
		}
	}
}

// The default entropy is STATED, not inherited silently: Fritter's own default
// is 3 and this sends it explicitly, so a change on either side is visible.
func TestEntropyDefaultsToThreeExplicitly(t *testing.T) {
	bin := fakeFritter(t, recordArgv)
	r, err := Generate(context.Background(), Toolchain{Available: true, Path: bin},
		Options{Input: []byte("MZ"), InputName: "a.exe"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(r.Argv, " "), "-e 3") {
		t.Errorf("entropy was not sent explicitly: %v", r.Argv)
	}
	if _, err := Generate(context.Background(), Toolchain{Available: true, Path: bin},
		Options{Input: []byte("MZ"), InputName: "a.exe", Entropy: 9}); err == nil {
		t.Error("an entropy level outside 1-3 was accepted")
	}
}

// What must be refused before shelling out, because each produces a confusing
// failure from the tool rather than a clear one here.
func TestUnusableRequestsAreRefusedBeforeRunning(t *testing.T) {
	bin := fakeFritter(t, recordArgv)
	tc := Toolchain{Available: true, Path: bin}
	for _, tc2 := range []struct {
		name string
		o    Options
		want string
	}{
		{"no input", Options{InputName: "a.exe"}, "no input"},
		{"no filename", Options{Input: []byte("MZ")}, "filename"},
		{"no extension", Options{Input: []byte("MZ"), InputName: "payload"}, "extension"},
	} {
		if _, err := Generate(context.Background(), tc, tc2.o); err == nil {
			t.Errorf("%s was accepted", tc2.name)
		} else if !strings.Contains(err.Error(), tc2.want) {
			t.Errorf("%s: error %q does not mention %q", tc2.name, err, tc2.want)
		}
	}
	// And an unavailable toolchain says what to do about it.
	_, err := Generate(context.Background(), Toolchain{}, Options{Input: []byte("MZ"), InputName: "a.exe"})
	if err == nil || !strings.Contains(err.Error(), "RD_FRITTER") {
		t.Errorf("the unavailable error does not say how to fix it: %v", err)
	}
}

// A tool that prints usage and exits ZERO would otherwise be reported as a
// successful build of a few hundred bytes of ASCII. That is the failure mode
// this check exists for.
func TestTextOutputIsNotReportedAsShellcode(t *testing.T) {
	bin := fakeFritter(t, `
out=""; prev=""
for a in "$@"; do if [ "$prev" = "-o" ]; then out="$a"; fi; prev="$a"; done
printf 'fritter [options] -i <EXE/DLL/VBS/JS>\n  INPUT\n' > "$out"
exit 0
`)
	_, err := Generate(context.Background(), Toolchain{Available: true, Path: bin},
		Options{Input: []byte("MZ"), InputName: "a.exe"})
	if err == nil {
		t.Fatal("a usage banner was accepted as shellcode")
	}
	if !strings.Contains(err.Error(), "looks like text") {
		t.Errorf("the error does not explain what happened: %v", err)
	}
}

func TestEmptyOutputAndNonZeroExitAreBothReported(t *testing.T) {
	// Exits zero, writes nothing.
	bin := fakeFritter(t, "exit 0\n")
	_, err := Generate(context.Background(), Toolchain{Available: true, Path: bin},
		Options{Input: []byte("MZ"), InputName: "a.exe"})
	if err == nil || !strings.Contains(err.Error(), "no output file") {
		t.Errorf("a silent success was not caught: %v", err)
	}

	// Exits non-zero with a message, which must reach the operator.
	bin2 := fakeFritter(t, "echo 'error: unsupported input' >&2\nexit 1\n")
	_, err = Generate(context.Background(), Toolchain{Available: true, Path: bin2},
		Options{Input: []byte("MZ"), InputName: "a.exe"})
	if err == nil || !strings.Contains(err.Error(), "unsupported input") {
		t.Errorf("the tool's own error was not surfaced: %v", err)
	}
}

// The temporary directory must not survive: the input is an operator payload
// and the output is shellcode, on what may be a shared build host.
func TestTheTemporaryDirectoryIsRemoved(t *testing.T) {
	bin := fakeFritter(t, recordArgv)
	r, err := Generate(context.Background(), Toolchain{Available: true, Path: bin},
		Options{Input: []byte("MZ"), InputName: "a.exe"})
	if err != nil {
		t.Fatal(err)
	}
	// The argv records the temp paths; none of them may still exist.
	for _, a := range r.Argv {
		if strings.Contains(a, "rd-fritter-") {
			if _, err := os.Stat(a); err == nil {
				t.Errorf("%s still exists after the call", a)
			}
			if _, err := os.Stat(filepath.Dir(a)); err == nil {
				t.Errorf("the temporary directory %s was not removed", filepath.Dir(a))
			}
		}
	}
}

// Probe must report absence as absence, with the reason, rather than guessing.
func TestProbeReportsAbsenceAndHonoursTheEnvOverride(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	t.Setenv("RD_FRITTER", "")
	if tc := Probe(context.Background()); tc.Available {
		t.Error("Probe found a fritter in an empty PATH")
	}

	// A directory is not a binary.
	t.Setenv("RD_FRITTER", t.TempDir())
	if tc := Probe(context.Background()); tc.Available {
		t.Error("Probe accepted a directory as the binary")
	}

	// The override wins over PATH.
	bin := fakeFritter(t, "echo 'Fritter v1.3' \nexit 1\n")
	t.Setenv("RD_FRITTER", bin)
	tc := Probe(context.Background())
	if !tc.Available || tc.Path != bin {
		t.Fatalf("RD_FRITTER was not honoured: %+v", tc)
	}
	if !strings.Contains(tc.Version, "Fritter") {
		t.Errorf("the banner was not captured: %q", tc.Version)
	}
}

// The warning Fritter's own README leads with has to be in front of the
// operator every time, because nothing here can check it.
func TestProbeNotesCarryTheBuildYourOwnWarning(t *testing.T) {
	all := strings.ToLower(strings.Join(ProbeNotes(), " "))
	for _, want := range []string{
		"build your own",
		"share their per-build constants",
		"cannot tell a self-built binary from a downloaded one",
		"donut fork",
		"x64 only",
	} {
		if !strings.Contains(all, want) {
			t.Errorf("the probe notes do not state %q", want)
		}
	}
	// Probe attaches them even when the tool is missing, so the warning is read
	// before anything is built rather than after.
	t.Setenv("PATH", t.TempDir())
	t.Setenv("RD_FRITTER", "")
	if len(Probe(context.Background()).Notes) == 0 {
		t.Error("an unavailable toolchain carries no notes")
	}
}

// The catalogues a UI renders must match Fritter's own numbering, or an
// operator who has used -x 2 finds something else here under that number.
func TestCataloguesUseFrittersOwnNumbering(t *testing.T) {
	ex := ExitModes()
	if len(ex) != 3 || ex[0].Value != 1 || ex[2].Value != 3 {
		t.Errorf("exit modes are not 1-3: %+v", ex)
	}
	en := EntropyLevels()
	if len(en) != 3 || en[2].Value != 3 {
		t.Errorf("entropy levels are not 1-3: %+v", en)
	}
	for _, e := range ex {
		if strings.TrimSpace(e.Note) == "" {
			t.Errorf("exit mode %d has no note", e.Value)
		}
	}
	for _, e := range en {
		if strings.TrimSpace(e.Note) == "" {
			t.Errorf("entropy level %d has no note", e.Value)
		}
	}
	// The debugging-only level has to say it is debugging-only.
	if !strings.Contains(strings.ToLower(en[0].Note), "debugging") {
		t.Errorf("entropy 1 does not warn that it is for debugging: %q", en[0].Note)
	}
}
