package scfit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The matrix is the source of truth for the build engine, the UI and the wiki,
// so every row has to be complete. A row missing its gap or its tier is a row
// that will be read as "supported, no caveats".
func TestEveryContainerIsFullyDescribed(t *testing.T) {
	seen := map[string]bool{}
	for _, c := range Containers() {
		if c.ID == "" {
			t.Fatal("a container has no id")
		}
		if seen[c.ID] {
			t.Errorf("duplicate container id %q — ByID would silently return the first", c.ID)
		}
		seen[c.ID] = true
		if strings.TrimSpace(c.Label) == "" {
			t.Errorf("%s has no label", c.ID)
		}
		if c.Platform.OS == "" {
			t.Errorf("%s does not say which OS it runs on", c.ID)
		}
		if c.Input == "" {
			t.Errorf("%s does not say what it accepts — the distinction between shellcode, an "+
				"executable and a command is the whole point of this table", c.ID)
		}
		if strings.TrimSpace(c.Entry) == "" {
			t.Errorf("%s does not say how the payload gets control", c.ID)
		}
		if strings.TrimSpace(c.Gap) == "" {
			t.Errorf("%s states no limitation; every one of these has at least one", c.ID)
		}
		if c.Tier == "" {
			t.Errorf("%s states no verification tier", c.ID)
		}
		// An unimplemented container must say so in its gap, in capitals, because
		// that is the one row an operator must not skim past.
		if c.Impl == "" && !strings.Contains(c.Gap, "NOT IMPLEMENTED") {
			t.Errorf("%s has no implementation but its gap does not say NOT IMPLEMENTED", c.ID)
		}
	}
}

// A platform mismatch must be REFUSED, with a reason. This is the defect that
// prompted the package: the loader validated format and technique names and
// nothing else, so a darwin/arm64 payload in a Windows XLL built cleanly.
func TestCrossPlatformCombinationsAreRefused(t *testing.T) {
	cases := []struct {
		container string
		payload   Platform
		wantOK    bool
		wantWord  string
	}{
		{"xll", Platform{"darwin", "arm64"}, false, "cannot execute"},
		{"xll", Platform{"linux", "amd64"}, false, "cannot execute"},
		{"dll", Platform{"windows", "amd64"}, true, ""},
		{"dll", Platform{"windows", "386"}, false, "not interchangeable"},
		{"dylib", Platform{"windows", "amd64"}, false, "cannot execute"},
		{"dylib", Platform{"darwin", "arm64"}, true, ""},
		{"dylib", Platform{"darwin", "amd64"}, false, "not interchangeable"},
		{"so", Platform{"linux", "arm64"}, true, ""},
		// Both Linux arches must be accepted: the container is generated C and the
		// compiler is chosen per target. Pinning it to one arch refused a valid
		// amd64 build on a real Debian host.
		{"so", Platform{"linux", "amd64"}, true, ""},
		{"elf-exe", Platform{"linux", "amd64"}, true, ""},
		{"elf-exe", Platform{"darwin", "arm64"}, false, "cannot execute"},
	}
	for _, c := range cases {
		ok, why := Fit(c.container, c.payload)
		if ok != c.wantOK {
			t.Errorf("Fit(%q, %s) = %v, want %v (reason: %s)", c.container, c.payload, ok, c.wantOK, why)
			continue
		}
		if !ok && !strings.Contains(why, c.wantWord) {
			t.Errorf("Fit(%q, %s) refused with %q, which does not contain %q",
				c.container, c.payload, why, c.wantWord)
		}
	}
}

// Containers that do not take shellcode must refuse it rather than appearing to
// work. ".app next to XLL" is the specific confusion this prevents.
func TestNonShellcodeContainersRefuseShellcode(t *testing.T) {
	for _, id := range []string{"app", "lnk", "hta", "iso", "vhd"} {
		c, ok := ByID(id)
		if !ok {
			t.Fatalf("%s is missing from the matrix", id)
		}
		if c.Input == InputShellcode {
			continue // genuinely takes shellcode; nothing to assert
		}
		got, why := Fit(id, Platform{c.Platform.OS, "amd64"})
		if got {
			t.Errorf("%s accepts shellcode according to Fit, but its input kind is %s", id, c.Input)
		}
		if !strings.Contains(why, string(c.Input)) {
			t.Errorf("%s refused without naming what it does take: %q", id, why)
		}
	}
}

// An unimplemented container must refuse, naming itself.
func TestUnimplementedContainersRefuse(t *testing.T) {
	ok, why := Fit("msi", Platform{"windows", "amd64"})
	if ok {
		t.Fatal("msi reports as usable; nothing in this tree builds one")
	}
	if !strings.Contains(why, "not implemented") {
		t.Errorf("the refusal does not say it is unimplemented: %q", why)
	}
}

// An undeclared platform is ALLOWED but warned about, because refusing it would
// block every BYO payload whose provenance only the operator knows.
func TestAnUndeclaredPlatformWarnsInsteadOfBlocking(t *testing.T) {
	ok, why := Fit("xll", Platform{})
	if !ok {
		t.Fatal("an undeclared platform was blocked; that stops every BYO payload")
	}
	if why == "" {
		t.Fatal("an undeclared platform was accepted silently, which is the worst of both")
	}
	for _, want := range []string{"not declared", "windows/amd64", "crash"} {
		if !strings.Contains(why, want) {
			t.Errorf("the warning does not mention %q: %q", want, why)
		}
	}
}

// Detect must recognise this tree's own artefacts, and must NOT guess at
// anything else.
func TestDetectRecognisesOurOwnAndGuessesAtNothing(t *testing.T) {
	// The exact bytes pkg/scgen emits around the execve trap.
	stub := []byte(
		"\xa0\x01\x00\x10\xc3\x01\x00\x10\xa4\x01\x00\x70\xff\x83\x00\xd1" +
			"\xe0\x0f\x00\xa9\xe4\x7f\x01\xa9\xe1\x03\x00\x91\x02\x00\x80\xd2" +
			"\x70\x07\x80\xd2\x01\x10\x00\xd4\x20\x00\x80\xd2\x30\x00\x80\xd2" +
			"\x01\x10\x00\xd4/bin/sh\x00-c\x00id\x00")
	p, why := Detect(stub)
	if p.String() != "darwin/arm64" {
		t.Errorf("our own scgen stub was detected as %s (%s)", p, why)
	}

	// A file where raw bytes were expected — the common mistake.
	for _, c := range []struct {
		name string
		head []byte
		word string
	}{
		{"Mach-O", []byte{0xCF, 0xFA, 0xED, 0xFE}, "Mach-O"},
		{"PE", []byte{'M', 'Z'}, "PE"},
		{"ELF", []byte{0x7F, 'E', 'L', 'F'}, "ELF"},
	} {
		blob := append(c.head, make([]byte, 64)...)
		p, why := Detect(blob)
		if p.Known() {
			t.Errorf("%s header was classified as a platform (%s) instead of flagged as a file",
				c.name, p)
		}
		if !strings.Contains(why, c.word) {
			t.Errorf("%s header: reason %q does not mention %s", c.name, why, c.word)
		}
	}

	// Random bytes must be unknown, not guessed.
	noise := make([]byte, 128)
	for i := range noise {
		noise[i] = byte(i*7 + 3)
	}
	p, why = Detect(noise)
	if p.Known() {
		t.Errorf("arbitrary bytes were classified as %s — this is exactly the guessing that "+
			"would override a correct declaration", p)
	}
	if !strings.Contains(why, "declaration") {
		t.Errorf("the unknown case does not point at the declaration: %q", why)
	}
}

// ForPlatform must list only what can actually carry shellcode there.
func TestForPlatformListsOnlyUsableContainers(t *testing.T) {
	win := ForPlatform(Platform{"windows", "amd64"})
	if len(win) == 0 {
		t.Fatal("no containers for windows/amd64")
	}
	for _, c := range win {
		if c.Platform.OS != "windows" {
			t.Errorf("%s is listed for windows but runs on %s", c.ID, c.Platform.OS)
		}
		if c.Input != InputShellcode {
			t.Errorf("%s is listed as carrying shellcode but takes %s", c.ID, c.Input)
		}
	}
	mac := ForPlatform(Platform{"darwin", "arm64"})
	for _, c := range mac {
		if c.ID == "app" {
			t.Error("the .app bundle is listed as a shellcode carrier; it takes an executable")
		}
	}
	// And a platform nothing supports must come back empty rather than with a
	// plausible-looking wrong answer.
	if got := ForPlatform(Platform{"plan9", "mips"}); len(got) != 0 {
		t.Errorf("plan9/mips returned %d containers", len(got))
	}
}

// A matrix that names an implementation which does not exist is worse than one
// that admits a gap: the gap gets read, the false claim does not. This resolves
// every Impl path against the tree.
func TestEveryClaimedImplementationExists(t *testing.T) {
	// The package lives at pkg/scfit, so the repository root is two levels up.
	root := filepath.Join("..", "..")
	for _, c := range Containers() {
		if c.Impl == "" {
			continue
		}
		// Impl is prose for a human ("loader/sc (Nim) via the scload build
		// stage"); the path is the first token.
		path := strings.Fields(c.Impl)[0]
		if _, err := os.Stat(filepath.Join(root, path)); err != nil {
			t.Errorf("%s claims to be implemented in %q, which does not exist: %v",
				c.ID, path, err)
		}
	}
}

// And a container claiming TierExecuted must point at something, because
// "executed" is the strongest claim in the table.
func TestExecutedTierRequiresAnImplementation(t *testing.T) {
	for _, c := range Containers() {
		if c.Tier == TierExecuted && c.Impl == "" {
			t.Errorf("%s claims its output has been EXECUTED but names no implementation", c.ID)
		}
	}
}
