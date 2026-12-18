package fritter

// The driver against the REAL tool.
//
// WHY THIS IS SEPARATE FROM fritter_test.go. Those tests use a fake, because
// Fritter is C and x86_64-only and is not on a build host by default — and the
// thing most likely to be wrong is the argv, which needs no Fritter to check. A
// fake cannot answer the question that remains: does the REAL tool accept these
// flags, and does it produce shellcode rather than an error?
//
// So this file skips unless a real Fritter is reachable, and the way to make it
// reachable is written down rather than assumed:
//
//	# in an x86_64 Linux container (Fritter's own Makefile is x86_64-only,
//	# and lib/aplib_linux64.a is a prebuilt x86_64 archive)
//	apt-get install -y build-essential mingw-w64 musl-tools
//	git clone --depth 1 https://github.com/0xROOTPLS/Fritter && cd Fritter
//	make -f Makefile.linux release          # => dist/fritter-linux-x64
//	RD_FRITTER=$PWD/dist/fritter-linux-x64 \
//	RD_FRITTER_TESTEXE=$PWD/test/calc.exe \
//	  go test -run Real ./pkg/fritter/
//
// RD_FRITTER_TESTEXE is required as well as RD_FRITTER: Fritter needs a real PE
// to work on, and this package has none to offer — committing one would be a
// third-party binary in the repository.

import (
	"bytes"
	"context"
	"os"
	"strings"
	"testing"
)

// realFritter returns a probed toolchain and a PE to feed it, or skips.
func realFritter(t *testing.T) (Toolchain, []byte, string) {
	t.Helper()
	if os.Getenv("RD_FRITTER") == "" {
		t.Skip("RD_FRITTER is not set — see the file comment for how to build one")
	}
	exe := os.Getenv("RD_FRITTER_TESTEXE")
	if exe == "" {
		t.Skip("RD_FRITTER_TESTEXE is not set — Fritter needs a real PE and this package ships none")
	}
	in, err := os.ReadFile(exe)
	if err != nil {
		t.Skipf("cannot read %s: %v", exe, err)
	}
	if len(in) < 64 || in[0] != 'M' || in[1] != 'Z' {
		t.Fatalf("%s is not a PE (no MZ)", exe)
	}
	tc := Probe(context.Background())
	if !tc.Available {
		t.Fatalf("RD_FRITTER is set but Probe found nothing usable: %+v", tc)
	}
	return tc, in, exe
}

// The question a fake cannot answer: does the real tool accept this argv and
// produce shellcode?
func TestRealFritterProducesShellcodeFromAnExe(t *testing.T) {
	tc, in, exe := realFritter(t)

	r, err := Generate(context.Background(), tc, Options{
		Input:     in,
		InputName: "calc.exe",
		Exit:      2, // process, so the shellcode is self-contained
		Entropy:   3,
	})
	if err != nil {
		t.Fatalf("the real Fritter rejected the driver's argv: %v", err)
	}
	if len(r.Shellcode) <= len(in) {
		t.Errorf("shellcode is %d bytes for a %d-byte input — a PIC loader wraps the PE, so it "+
			"must be larger", len(r.Shellcode), len(in))
	}
	// Not text, which is the check that catches a tool printing usage and
	// exiting zero. Proven here against the real thing.
	if looksLikeText(r.Shellcode) {
		t.Error("the real tool's output was classified as text")
	}
	t.Logf("real Fritter: %s -> %d bytes of shellcode (input %d bytes)",
		exe, len(r.Shellcode), len(in))
	t.Logf("banner: %s", tc.Version)
}

// PER-OUTPUT RANDOMISATION IS THE CLAIM THAT MATTERS, and it is the one thing
// that can be measured without Windows: two invocations with identical input and
// identical flags must produce different bytes, because the entry stub, the
// polymorphic decoder and the keys are regenerated from fresh entropy each time.
//
// If this ever passes with equal outputs, either Fritter changed or the driver
// is caching — and both are worth knowing before an engagement.
func TestRealFritterRandomisesEveryOutput(t *testing.T) {
	tc, in, _ := realFritter(t)
	o := Options{Input: in, InputName: "calc.exe", Exit: 2, Entropy: 3}

	a, err := Generate(context.Background(), tc, o)
	if err != nil {
		t.Fatal(err)
	}
	b, err := Generate(context.Background(), tc, o)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(a.Shellcode, b.Shellcode) {
		t.Error("two invocations with identical input produced IDENTICAL shellcode — " +
			"the per-output randomisation Fritter's README describes is not happening")
	}
	// And the length is allowed to differ: the junk prefix and the key length
	// are picked per output.
	t.Logf("two runs: %d and %d bytes, %d leading bytes in common",
		len(a.Shellcode), len(b.Shellcode), commonPrefix(a.Shellcode, b.Shellcode))

	// ENTROPY 1 STILL RANDOMISES, which is the opposite of what the first
	// version of the catalogue note claimed. Measured here against the real
	// tool: two runs at -e 1 differ from the FIRST BYTE, because -e gates
	// gen_random_string and the symmetric module encryption (fritter.c) and not
	// the polymorphic entry stub, which is regenerated per output regardless.
	//
	// Asserted rather than logged, so that if a future Fritter ever does make
	// -e 1 reproducible, the note that now says otherwise fails here.
	o1 := o
	o1.Entropy = 1
	c, err := Generate(context.Background(), tc, o1)
	if err != nil {
		t.Fatal(err)
	}
	d, err := Generate(context.Background(), tc, o1)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(c.Shellcode, d.Shellcode) {
		t.Error("entropy=1 produced identical output — the catalogue note says it does NOT, " +
			"on the basis of a measurement; one of the two is now wrong")
	}
	t.Logf("entropy=1: two runs differ after %d leading bytes in common",
		commonPrefix(c.Shellcode, d.Shellcode))

	// And the note must say so, so the UI cannot drift away from the
	// measurement that produced it.
	n := EntropyLevels()[0].Note
	for _, want := range []string{"MEASURED", "FIRST BYTE"} {
		if !strings.Contains(n, want) {
			t.Errorf("the entropy-1 note has lost %q: %s", want, n)
		}
	}
}

// A real tool's real error has to reach the operator, not be swallowed into
// "build failed".
func TestRealFritterErrorsAreSurfaced(t *testing.T) {
	tc, _, _ := realFritter(t)

	// Not a PE at all. Fritter must refuse, and its reason must come through.
	_, err := Generate(context.Background(), tc, Options{
		Input:     []byte("this is not a portable executable"),
		InputName: "bogus.exe",
	})
	if err == nil {
		t.Fatal("the real Fritter accepted 34 bytes of text as an EXE")
	}
	if !strings.Contains(err.Error(), "fritter:") {
		t.Errorf("the error is not attributed to the tool: %v", err)
	}
	// THE TOOL'S OWN SENTENCE, not its logo. Fritter writes "ERROR: File is
	// invalid." to stderr and its ASCII-art banner to stdout; the first version
	// of this driver concatenated stdout+stderr and took six lines, so a
	// refusal was reported as six rows of figlet art and the reason never
	// appeared. Found by running this test against the real binary.
	if !strings.Contains(err.Error(), "File is invalid") {
		t.Errorf("the tool's own reason did not reach the operator: %v", err)
	}
	if strings.Contains(err.Error(), "______") {
		t.Errorf("the error carries the ASCII-art banner instead of the reason: %v", err)
	}
	t.Logf("real refusal surfaced: %v", err)
}

// Probe's Version must be the informative banner line, not the top row of the
// logo — which is what it was until this test was run against the real tool.
func TestRealFritterProbeReportsAUsefulBanner(t *testing.T) {
	tc, _, _ := realFritter(t)
	if strings.Contains(tc.Version, "______") || strings.TrimSpace(tc.Version) == "" {
		t.Errorf("Version is ASCII art rather than information: %q", tc.Version)
	}
	// The build timestamp is the operator's only handle on WHICH per-build
	// fingerprint their artefacts carry, so it is worth insisting on.
	if !strings.Contains(tc.Version, "Generator") && !strings.Contains(tc.Version, "Built") {
		t.Errorf("Version names neither the product nor the build: %q", tc.Version)
	}
	t.Logf("banner: %s", tc.Version)
}

func commonPrefix(a, b []byte) int {
	n := 0
	for n < len(a) && n < len(b) && a[n] == b[n] {
		n++
	}
	return n
}
