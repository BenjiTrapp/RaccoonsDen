// Package fritter drives an operator-supplied Fritter binary
// (github.com/0xROOTPLS/Fritter) to turn an EXE, DLL, .NET assembly, VBScript
// or JScript into position-independent shellcode.
//
// # Why this DRIVES a tool instead of embedding one
//
// Fritter is a heavily modified fork of Donut: C, x64-only, built with MSVC,
// mingw-w64 or musl. Two reasons it is not vendored here, and the first is
// Fritter's own:
//
//   - ITS README SAYS SO. "The pre-built binaries available for testing in
//     releases share their per-build constants across all users of the binary."
//     Fritter randomises two independent layers — per OUTPUT (entry stub,
//     polymorphic decoder, keys) on every invocation, and per BUILD (cipher and
//     hash constants, API-resolution table layout, PEB-walk direction, wipe
//     patterns) on every `make`. A binary shipped in this repository would hand
//     every user of this repository the same per-build constants, which is
//     exactly the signature surface those axes exist to remove. Shipping one
//     would not be a convenience; it would break the tool.
//   - IT IS THE HOUSE PATTERN ANYWAY. The BOF Designer probes for zig, mingw
//     and gcc; the Nim loader probes for nim. An operator-supplied toolchain
//     reported honestly as present-or-absent is how this project already treats
//     every compiler it needs.
//
// So: build your own Fritter, put it on PATH or give its path here, and this
// constructs the argv, runs it, and reads the result back.
//
// # Honest limits
//
//   - NOTHING IS VERIFIED ABOUT THE OUTPUT. This package checks that the tool
//     ran, that it exited zero, and that the file it produced is non-empty and
//     not obviously an error message. Whether the shellcode works is a question
//     for a Windows target.
//   - FRITTER IS A DONUT FORK, and Donut's loader has been signatured for
//     years. Fritter's whole design is to break those signatures, but the
//     LINEAGE is public and so is Fritter — a detection engineer reading its
//     source has the same information the operator does.
//   - x64 ONLY, by Fritter's own design. There is no x86 path to offer.
//   - A RELEASE BINARY THROWS AWAY HALF THE VALUE, and Probe says so when it
//     cannot tell a self-built binary from a downloaded one — which it cannot,
//     so it says so always.
package fritter

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Toolchain reports whether Fritter can be run here.
type Toolchain struct {
	Available bool   `json:"available"`
	Path      string `json:"path,omitempty"`
	// Version is whatever the binary printed when asked. Fritter has no stable
	// --version contract, so this is a fingerprint for the operator's own notes
	// rather than something to branch on.
	Version string   `json:"version,omitempty"`
	Notes   []string `json:"notes"`
}

// binName is the executable this looks for.
const binName = "fritter"

// Probe looks for a usable Fritter.
//
// EnvPath (RD_FRITTER) wins over PATH, because an operator who builds their own
// copy per engagement does not necessarily want it on PATH — and the per-build
// randomisation means "the fritter for THIS engagement" is a meaningful thing to
// point at.
func Probe(ctx context.Context) Toolchain {
	tc := Toolchain{Notes: ProbeNotes()}

	path := strings.TrimSpace(os.Getenv("RD_FRITTER"))
	if path == "" {
		p, err := exec.LookPath(binName)
		if err != nil {
			return tc
		}
		path = p
	}
	if st, err := os.Stat(path); err != nil || st.IsDir() {
		return tc
	}
	tc.Available, tc.Path = true, path

	// Fritter prints its usage banner on a bare invocation and exits non-zero.
	// That banner is the only version-ish thing there is, so the exit code is
	// deliberately ignored.
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	out, _ := exec.CommandContext(cctx, path).CombinedOutput()
	tc.Version = bannerLine(string(out))
	return tc
}

// bannerLine picks the informative line out of Fritter's banner.
//
// MEASURED, NOT GUESSED. The first version of this took the first non-empty
// line and reported the Version as `______     _ __  __` — the top row of
// Fritter's ASCII-art logo. The useful lines are further down:
//
//	    ______     _ __  __
//	   / ____/____(_) /_/ /____  _____
//	  ...
//	PIC Shellcode Generator | x64
//	Built Oct 13 2026 07:11:01
//
// The build timestamp matters more than it looks: Fritter's per-BUILD constants
// are fixed at compile time, so "which build is this" is the operator's only
// handle on which fingerprint their artefacts carry. It is reported when
// present, joined with the product line.
func bannerLine(out string) string {
	var product, built string
	for _, line := range strings.Split(out, "\n") {
		s := strings.TrimSpace(line)
		if s == "" || artLine(s) {
			continue
		}
		switch {
		case product == "" && strings.Contains(s, "Generator"):
			product = s
		case built == "" && strings.HasPrefix(s, "Built"):
			built = s
		}
	}
	switch {
	case product != "" && built != "":
		return product + " — " + built
	case product != "":
		return product
	case built != "":
		return built
	}
	// Unknown banner shape: fall back to the first line that is not art, so a
	// future Fritter still reports something rather than nothing.
	for _, line := range strings.Split(out, "\n") {
		if s := strings.TrimSpace(line); s != "" && !artLine(s) {
			return s
		}
	}
	return ""
}

// artLine reports whether a line is mostly figlet punctuation rather than text.
func artLine(s string) bool {
	var letters, art int
	for _, r := range s {
		switch {
		case r == '_' || r == '/' || r == '\\' || r == '|' || r == '(' || r == ')':
			art++
		case (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9'):
			letters++
		}
	}
	return art > letters
}

// ProbeNotes is what an operator needs to know before trusting the result.
func ProbeNotes() []string {
	return []string{
		"BUILD YOUR OWN. Fritter's README is explicit: the pre-built release binaries share their per-build constants across everyone who downloads them, and those constants (cipher and hash rotation, API-table layout, PEB-walk direction, wipe bytes) are half of what the tool is for. A downloaded binary still produces unique OUTPUT per invocation, but every user of that binary shares one build fingerprint.",
		"THIS CANNOT TELL A SELF-BUILT BINARY FROM A DOWNLOADED ONE, so it warns about it every time rather than pretending to check.",
		"Point RD_FRITTER at a specific binary when you keep one per engagement; otherwise PATH is used.",
		"x64 only, by Fritter's design. There is no 32-bit path to offer.",
		"Fritter is a DONUT FORK. Donut's loader has been signatured for years and Fritter's design goal is to break those signatures — but the lineage is public, Fritter is public, and a detection engineer reading its source has what the operator has.",
		"Nothing here validates the shellcode. This checks that the tool ran, exited zero, and produced a non-empty file. Whether it executes is a question for a Windows target.",
	}
}

// ExitMode is what the shellcode does when the payload returns.
type ExitMode int

// Entropy selects how much of Fritter's own randomisation is applied.
type Entropy int

// Options are the subset of Fritter's flags this drives.
//
// DELIBERATELY A SUBSET. Fritter has staging, decoy modules, AppDomain names
// and fork offsets; every one of those needs an answer from the engagement
// rather than a default from a builder, and a flag offered with a wrong default
// is worse than a flag an operator passes by hand. What is here is what a
// console can fill in honestly.
type Options struct {
	// Input is the EXE/DLL/.NET/VBS/JS to run in memory. Required.
	Input []byte
	// InputName gives the temporary file its extension, which is how Fritter
	// decides what kind of input it has. "payload.exe", "loader.dll",
	// "s.vbs" — an extension it does not recognise is Fritter's error, not
	// this package's guess.
	InputName string

	// Args is the command line passed to the target (-p).
	Args string
	// Class and Method are required for a .NET DLL (-c / -m).
	Class  string
	Method string
	// Runtime is the CLR version (-r), e.g. "v4.0.30319".
	Runtime string
	// Unicode passes the command line as UNICODE (-w).
	Unicode bool
	// Thread runs an unmanaged EXE entrypoint as a thread (-t).
	Thread bool

	// Exit: 1 = thread (Fritter's default), 2 = process, 3 = block.
	Exit ExitMode
	// Entropy: 1 = none, 2 = random names, 3 = names + crypto (default).
	Entropy Entropy
	// KeepHeaders keeps the PE headers instead of overwriting them (-k 2).
	KeepHeaders bool
	// Decoy is a module path for module overloading (-j).
	Decoy string
}

// Result is a successful run.
type Result struct {
	Shellcode []byte
	// Report is what Fritter said, with its ASCII-art logo removed and nothing
	// else dropped.
	//
	// KEPT ON SUCCESS BECAUSE IT IS GENUINELY INFORMATIVE — measured against
	// the real tool, a successful run reports the detected input type, the
	// aPLib compression ratio, the architecture, the exit mode, the cipher and
	// the API-hashing algorithm:
	//
	//	INPUT    File / Type EXE / Compressed aPLib (-79%)
	//	OUTPUT   Instance Embedded / Arch amd64 / Exit Process
	//	PROTECTIONS  Encryption Custom ARX (Chaskey-derived, CTR mode)
	//	             API Hashing Maru
	//
	// Only the six rows of figlet art are filtered, because they are the one
	// part that carries no information and they crowded everything else out of
	// the first version of this field.
	Report string
	// Argv is the command line that was run, for the operator's notes. The
	// input path is a temporary file, so this is not replayable as-is and says
	// so in the UI.
	Argv []string
}

// Exit modes and entropy levels, for a UI, with Fritter's own numbering.
func ExitModes() []struct {
	Value int
	Label string
	Note  string
} {
	return []struct {
		Value int
		Label string
		Note  string
	}{
		{1, "thread (Fritter default)", "The payload runs on its own thread and the shellcode returns. The mapped PE section is deliberately left intact so CRT callbacks have somewhere to continue to."},
		{2, "process", "Terminates the host process when the payload returns. Visible, and fine when the host is a sacrificial one."},
		{3, "block", "Blocks instead of returning. Use when the caller must not continue."},
	}
}

func EntropyLevels() []struct {
	Value int
	Label string
	Note  string
} {
	return []struct {
		Value int
		Label string
		Note  string
	}{
		{1, "none", "No random names and no module encryption: the embedded module sits in the shellcode in the clear. MEASURED against a real Fritter — the output still differs from the FIRST BYTE on every invocation, because the polymorphic entry stub and decoder are regenerated per output independently of this flag (it gates gen_random_string and the symmetric module encryption, nothing else). So this is not \"reproducible output\"; it is \"unencrypted payload\", which is strictly worse for no benefit beyond debugging."},
		{2, "random names", "Randomises generated names but not the crypto."},
		{3, "names + crypto (default)", "Fritter's default and the only one worth shipping: fresh keys and a fresh polymorphic decoder per invocation."},
	}
}

// Generate runs Fritter and returns the shellcode.
func Generate(ctx context.Context, tc Toolchain, o Options) (*Result, error) {
	if !tc.Available || tc.Path == "" {
		return nil, errors.New("fritter: not available — build it (make -f Makefile.linux release) " +
			"and put it on PATH or in RD_FRITTER")
	}
	if len(o.Input) == 0 {
		return nil, errors.New("fritter: no input file")
	}
	name := filepath.Base(strings.TrimSpace(o.InputName))
	if name == "" || name == "." || name == string(filepath.Separator) {
		return nil, errors.New("fritter: the input needs a filename — its EXTENSION is how Fritter " +
			"decides whether it has an EXE, a DLL, a .NET assembly or a script")
	}
	if filepath.Ext(name) == "" {
		return nil, fmt.Errorf("fritter: %q has no extension, so Fritter cannot tell what it is", name)
	}

	dir, err := os.MkdirTemp("", "rd-fritter-")
	if err != nil {
		return nil, err
	}
	// The input is an operator payload and the output is shellcode: neither
	// should outlive the call on a shared build host.
	defer os.RemoveAll(dir)

	in := filepath.Join(dir, name)
	if err := os.WriteFile(in, o.Input, 0o600); err != nil {
		return nil, err
	}
	out := filepath.Join(dir, "loader.bin")

	// -f 1 ALWAYS: raw bytes. The formatting is pkg/shellcode's job, so there
	// is one implementation of "render these bytes as C#" rather than one here
	// and one there that can disagree.
	argv := []string{"-i", in, "-o", out, "-f", "1"}
	if s := strings.TrimSpace(o.Args); s != "" {
		argv = append(argv, "-p", s)
	}
	if s := strings.TrimSpace(o.Class); s != "" {
		argv = append(argv, "-c", s)
	}
	if s := strings.TrimSpace(o.Method); s != "" {
		argv = append(argv, "-m", s)
	}
	if s := strings.TrimSpace(o.Runtime); s != "" {
		argv = append(argv, "-r", s)
	}
	if o.Unicode {
		argv = append(argv, "-w")
	}
	if o.Thread {
		argv = append(argv, "-t")
	}
	if o.Exit >= 1 && o.Exit <= 3 {
		argv = append(argv, "-x", strconv.Itoa(int(o.Exit)))
	}
	e := o.Entropy
	if e == 0 {
		e = 3 // Fritter's own default, stated rather than inherited silently
	}
	if e < 1 || e > 3 {
		return nil, fmt.Errorf("fritter: entropy %d is outside 1-3", e)
	}
	argv = append(argv, "-e", strconv.Itoa(int(e)))
	if o.KeepHeaders {
		argv = append(argv, "-k", "2")
	}
	if s := strings.TrimSpace(o.Decoy); s != "" {
		argv = append(argv, "-j", s)
	}

	cctx, cancel := context.WithTimeout(ctx, 120*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cctx, tc.Path, argv...)
	// RUN IN THE TEMP DIRECTORY. Donut and its forks write auxiliary files
	// beside the output, and a build host's working directory is not the place
	// for them.
	cmd.Dir = dir
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr

	runErr := cmd.Run()
	combined := strings.TrimSpace(stdout.String() + "\n" + stderr.String())
	if runErr != nil {
		return nil, fmt.Errorf("fritter: %v — %s", runErr, reason(stderr.String(), stdout.String()))
	}

	sc, err := os.ReadFile(out)
	if err != nil {
		return nil, fmt.Errorf("fritter: exited 0 but wrote no output file — %s",
			reason(stderr.String(), stdout.String()))
	}
	if len(sc) == 0 {
		return nil, fmt.Errorf("fritter: produced an empty file — %s",
			reason(stderr.String(), stdout.String()))
	}
	// A tool that printed its usage and still exited zero would otherwise be
	// reported as a successful build of a few hundred bytes of ASCII.
	if looksLikeText(sc) {
		return nil, fmt.Errorf("fritter: the output looks like text rather than shellcode (%d bytes) "+
			"— the flags were probably rejected: %s", len(sc), usefulLines(string(sc), 3))
	}
	return &Result{Shellcode: sc, Report: dropArt(combined), Argv: append([]string{tc.Path}, argv...)}, nil
}

// looksLikeText guesses whether a blob is a message rather than code.
//
// A crude check and deliberately so: the only failure mode it exists for is a
// tool that prints usage and exits zero, which yields printable ASCII with
// newlines. Real shellcode fails this on the first few bytes.
func looksLikeText(b []byte) bool {
	if len(b) > 4096 {
		return false
	}
	for _, c := range b {
		if c == '\n' || c == '\r' || c == '\t' {
			continue
		}
		if c < 0x20 || c > 0x7E {
			return false
		}
	}
	return true
}

// reason extracts the sentence an operator needs out of Fritter's two streams.
//
// MEASURED AGAINST THE REAL TOOL, and the first version of this got it wrong.
// Fritter puts its failure on STDERR as a single line —
//
//	ERROR: File is invalid.
//
// — and its ASCII-art logo plus the usage text on STDOUT. Concatenating
// stdout+stderr and taking the first six lines therefore reported a refusal as
// six rows of figlet art and never showed the error at all. Verified by feeding
// the real binary 34 bytes of text as an .exe.
//
// So: stderr first, art dropped, and stdout used only as a fallback for a
// failure mode that prints nothing there.
func reason(stderrOut, stdoutOut string) string {
	if s := usefulLines(stderrOut, 4); s != "" {
		return s
	}
	if s := usefulLines(stdoutOut, 4); s != "" {
		return s
	}
	return "(the tool said nothing)"
}

// dropArt removes the figlet logo and keeps every other line.
func dropArt(s string) string {
	var keep []string
	for _, line := range strings.Split(strings.TrimRight(s, "\n"), "\n") {
		if artLine(strings.TrimSpace(line)) {
			continue
		}
		keep = append(keep, strings.TrimRight(line, " \t"))
	}
	return strings.TrimSpace(strings.Join(keep, "\n"))
}

func usefulLines(s string, n int) string {
	var keep []string
	for _, line := range strings.Split(strings.TrimSpace(s), "\n") {
		l := strings.TrimSpace(line)
		if l == "" || artLine(l) {
			continue
		}
		keep = append(keep, l)
		if len(keep) == n {
			break
		}
	}
	return strings.Join(keep, " | ")
}
