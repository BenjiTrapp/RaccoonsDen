package proxylib

import (
	_ "embed"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"internal/sync-mesh/pkg/pegraph"
	"internal/sync-mesh/pkg/persistwire"
)

// stubWindowsSource is stub_windows.c's text, compiled fresh into every
// proxy BuildWindows produces — never shipped as a prebuilt object, per
// that file's own doc comment.
//
// It lives in csrc/, not alongside this file, for a measured Go toolchain
// reason rather than a style preference — carried over from Task 3's own
// fix report, reproduced independently for this file: a bare .c file
// sitting directly in a package directory is, under CGO_ENABLED=1, on
// whichever GOOS the filename-suffix convention does NOT exclude it from,
// refused outright by `go build` ("C source files not allowed when not
// using cgo or SWIG") because nothing here ever writes `import "C"`.
// stub_windows.c's own "_windows" suffix hides this on every console that
// is not itself Windows, which is every console this repo's CI and every
// local dev loop run from — `.github/workflows/ci.yml` pins
// `CGO_ENABLED: "0"` on its own windows-latest lane, which masks it too,
// from the other direction. Measured directly: `CGO_ENABLED=1 GOOS=windows
// GOARCH=amd64 CC=clang go build ./pkg/proxylib/...` fails with exactly
// that error before this fix, and succeeds after it. Moving the file one
// directory down removes it from the set of files `go build` scans as
// "this package's own sources" at all, which is what go:embed actually
// needs — it reads bytes, not compiled objects.
//
//go:embed csrc/stub_windows.c
var stubWindowsSource []byte

// stubExportSymbol is the C symbol stub_windows.c defines for
// writeDefFile's ModeStub lines to forward to. It has to match that
// file's own definition exactly; there is nothing to generate it from, so
// the name is duplicated by hand in exactly these two places and nowhere
// else.
const stubExportSymbol = "RDProxyStubExport"

// ErrZigNotFound distinguishes "zig is not on this console's PATH" — an
// environment limit a caller should report and move on from, never fail
// loudly about — from every other way BuildWindows can fail. Tests use
// errors.Is against it to decide SKIP rather than FAIL, per this
// project's own rule that a missing build tool is never a content
// failure (scripts/test/live-test-persist-linux.sh's header states the
// same line for its own dependencies).
var ErrZigNotFound = errors.New("proxylib: zig is not on PATH — BuildWindows needs it to " +
	"cross-compile the Windows proxy (bof-src/sideload/build.sh already depends on it)")

// writeDefFile writes a MODULE-DEFINITION file declaring exports for one
// mode. Both modes write one line per export, never none: an empty
// exports list reaching here means ExportsToSatisfy's own "exports
// nothing" / "does not import at all" refusals were bypassed somehow, and
// writing an EXPORTS section with nothing under it would build silently
// into exactly the zero-forwarder shape design §5.1 measured and rejected
// — so it is refused here too, a second time, rather than trusted to have
// been caught once already.
//
// ModeForward: `Name = ForwardTo.Name`, the forwarder form MSVC's .def
// dialect and lld's COFF driver both honour (measured in this package's
// own windows_test.go). An ordinal-only export (Nameless) has no public
// name to put on the left of "=", so a disposable placeholder identifier
// stands in for it — never the forwarder text itself; lld tries to
// resolve that duplicate as a local symbol and fails (measured against
// `aarch64-windows-gnu`/`x86_64-windows-gnu` while building this package;
// see windows_test.go) — and NONAME drops the placeholder, leaving the
// export reachable by ordinal only, exactly as it was in the genuine
// library:
//
//	rd_proxy_ord_<ordinal> = ForwardTo.#<ordinal> @<ordinal> NONAME
//
// ModeStub: there is no genuine library to name on the right of "=", so
// every line instead forwards to stubExportSymbol, a real function
// stub_windows.c defines — not the bare `Name` form an earlier reading of
// this package's own brief suggested. Measured and rejected: a bare
// entryname with no "=" requires a LOCAL symbol of that exact name to
// already exist, which is impossible for names an operator's host binary
// chose, so `zig cc` fails every one of them with "undefined symbol".
// What stays true to the brief's own point — "no forward target" — is
// that the internal name on the right is never a cross-module reference;
// MODULE.NAME is Export forwarding, and stub_windows.c's own symbol is
// not that.
func writeDefFile(w io.Writer, mode Mode, forwardTo string, exports []WantedExport) error {
	if len(exports) == 0 {
		return fmt.Errorf("proxylib: no exports to write to the .def file — a .def with an " +
			"EXPORTS section and nothing under it builds into the zero-forwarder shape design " +
			"§5.1 measured and rejected")
	}
	if _, err := fmt.Fprintln(w, "EXPORTS"); err != nil {
		return fmt.Errorf("proxylib: writing .def header: %w", err)
	}
	for _, e := range exports {
		line, err := defLineForWanted(mode, forwardTo, e)
		if err != nil {
			return err
		}
		if _, err := fmt.Fprintln(w, line); err != nil {
			return fmt.Errorf("proxylib: writing .def line %q: %w", line, err)
		}
	}
	return nil
}

func defLineForWanted(mode Mode, forwardTo string, e WantedExport) (string, error) {
	if !e.Nameless && e.Name == "" {
		return "", fmt.Errorf("proxylib: a wanted export is neither named nor marked Nameless "+
			"(%+v) — there is nothing to write a .def line for", e)
	}
	switch mode {
	case ModeForward:
		if forwardTo == "" {
			return "", errors.New("proxylib: ModeForward needs a non-empty ForwardTo module " +
				"name to write a forwarder line")
		}
		if e.Nameless {
			return fmt.Sprintf("rd_proxy_ord_%d = %s.#%d @%d NONAME", e.Ordinal, forwardTo, e.Ordinal, e.Ordinal), nil
		}
		return fmt.Sprintf("%s = %s.%s", e.Name, forwardTo, e.Name), nil
	case ModeStub:
		if e.Nameless {
			return fmt.Sprintf("rd_proxy_ord_%d = %s @%d NONAME", e.Ordinal, stubExportSymbol, e.Ordinal), nil
		}
		return fmt.Sprintf("%s = %s", e.Name, stubExportSymbol), nil
	default:
		return "", fmt.Errorf("proxylib: unknown mode %q", mode)
	}
}

// BuildWindows runs the pipeline design §8.1 describes for Windows: derive
// the target architecture from the host binary (never from a flag — see
// Request.HostBinary's own doc comment), derive what must be exported,
// write the .def, compile with zig cc, and parse the result back to prove
// it is what was asked for rather than trusting zig's exit code. Every
// field of the returned Built is read from the emitted file; nothing in
// it is copied from req.
//
// Compiling happens entirely in a scratch directory, and only the
// finished library is moved into outDir afterward — never compiled
// straight into outDir. Measured: `zig cc -o <outDir>/<name>.dll` also
// leaves `<name>.pdb` and, for ModeStub's `RDProxyStubExport`, an import
// library (named from the .def file's own basename, not from -o) sitting
// beside it. A file named after this generator's own stub source, in a
// directory the operator stages onto a target, names the tool to any
// defender who looks — exactly what a proxy library exists to not do.
func BuildWindows(req Request, outDir string) (Built, error) {
	zigPath, err := exec.LookPath("zig")
	if err != nil {
		return Built{}, fmt.Errorf("%w: %v", ErrZigNotFound, err)
	}

	hostBin, err := pegraph.Parse(req.HostBinary)
	if err != nil {
		return Built{}, fmt.Errorf("proxylib: reading the host binary %q to derive the target "+
			"architecture: %w", req.HostBinary, err)
	}
	triple, err := zigTripleForMachine(hostBin.Machine)
	if err != nil {
		return Built{}, err
	}

	wanted, err := wantedExports(req)
	if err != nil {
		return Built{}, err
	}

	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return Built{}, fmt.Errorf("proxylib: creating output directory %q: %w", outDir, err)
	}

	scratchDir, err := os.MkdirTemp("", "proxylib-build-*")
	if err != nil {
		return Built{}, fmt.Errorf("proxylib: creating a scratch build directory: %w", err)
	}
	defer os.RemoveAll(scratchDir)

	defPath := filepath.Join(scratchDir, defFileName(req.ProxyName))
	if err := writeDefFileAt(defPath, req.Mode, req.ForwardTo, wanted); err != nil {
		return Built{}, err
	}

	scratchOutPath := filepath.Join(scratchDir, req.ProxyName)
	built, err := compileAndVerify(zigPath, triple, defPath, scratchOutPath, req.Mode, req.ForwardTo, wanted, req.Marker, req.Payload)
	if err != nil {
		return Built{}, err
	}

	finalPath := filepath.Join(outDir, req.ProxyName)
	if err := moveFile(scratchOutPath, finalPath); err != nil {
		return Built{}, fmt.Errorf("proxylib: moving the built library from the scratch "+
			"directory to %q: %w", finalPath, err)
	}
	built.Path = finalPath
	return built, nil
}

// moveFile renames src to dst, falling back to a copy-then-remove when the
// scratch directory and outDir are on different filesystems (os.Rename
// returns a cross-device error in that case, which is common: outDir is
// operator-chosen and os.MkdirTemp's default base is not).
func moveFile(src, dst string) error {
	if err := os.Rename(src, dst); err == nil {
		return nil
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	return os.Remove(src)
}

// wantedExports honours req.Exports when the operator supplied an
// explicit override, before ever reaching ExportsToSatisfy — which never
// looks at that field itself (see Request.Exports's own doc comment: "the
// calling pipeline's job"). BuildWindows is that pipeline.
func wantedExports(req Request) ([]WantedExport, error) {
	if len(req.Exports) == 0 {
		return ExportsToSatisfy(req)
	}
	out := make([]WantedExport, len(req.Exports))
	for i, name := range req.Exports {
		// "#<ordinal>" is the one rendering ExportsToSatisfy's own
		// WantedExport already uses for an ordinal-only name (see
		// wantedExportFromImportName in exports.go); reusing it here
		// means an operator's override list and a derived list share one
		// convention instead of two.
		out[i] = wantedExportFromImportName(name)
	}
	return out, nil
}

func zigTripleForMachine(machine string) (string, error) {
	switch machine {
	case "amd64":
		return "x86_64-windows-gnu", nil
	case "arm64":
		return "aarch64-windows-gnu", nil
	default:
		return "", fmt.Errorf("proxylib: the host binary's machine type %q has no Windows zig cc "+
			"target — only amd64 (x86_64-windows-gnu) and arm64 (aarch64-windows-gnu) are "+
			"supported", machine)
	}
}

func defFileName(proxyName string) string {
	return strings.TrimSuffix(proxyName, filepath.Ext(proxyName)) + ".def"
}

func writeDefFileAt(defPath string, mode Mode, forwardTo string, wanted []WantedExport) error {
	f, err := os.Create(defPath)
	if err != nil {
		return fmt.Errorf("proxylib: creating .def file %q: %w", defPath, err)
	}
	writeErr := writeDefFile(f, mode, forwardTo, wanted)
	closeErr := f.Close()
	if writeErr != nil {
		return writeErr
	}
	if closeErr != nil {
		return fmt.Errorf("proxylib: closing .def file %q: %w", defPath, closeErr)
	}
	return nil
}

// compileAndVerify is BuildWindows's second half: compile, then parse the
// result back and check it against wanted. It is split out from
// BuildWindows so a test can hand it a deliberately broken .def —
// including the exact zero-forwarder shape design §5.1 measured for the
// rejected #pragma-comment route — without going through writeDefFile at
// all, and watch the self-check refuse it the same way it would refuse a
// bug in writeDefFile itself.
func compileAndVerify(
	zigPath, triple, defPath, outPath string,
	mode Mode, forwardTo string, wanted []WantedExport,
	marker, payload string,
) (Built, error) {
	if err := compile(zigPath, triple, defPath, outPath, marker, payload); err != nil {
		return Built{}, err
	}
	return verifyBuilt(outPath, mode, forwardTo, wanted)
}

// compile writes the embedded stub source to a scratch file and invokes
// zig cc. The stub is written fresh per call rather than kept on disk
// across builds, matching stub_windows.c's own "compiled, not embedded as
// a blob" reasoning one step further: nothing about this build is a
// leftover from a previous one.
//
// -fno-sanitize=undefined is the flag the artefact's cleanliness actually
// rests on, identified rather than correlated: `zig cc` enables the full
// UBSan check suite by default at this target's default optimisation
// level (measured with `-###`: `-fsanitize=alignment,array-bounds,bool,
// builtin,enum,...` appears on the invoked clang command line with no
// `-fsanitize=` ever passed here). One of those checks —
// `__ubsan_handle_type_mismatch_v1`, confirmed as an undefined symbol in
// the compiled object via `objdump -t` — takes a SourceLocation argument
// that embeds this translation unit's own absolute path, which is how
// stub_windows.c's compile-time scratch directory ends up in .rdata of
// the shipped DLL. `-fno-sanitize=undefined` removes that symbol
// reference entirely (confirmed the same way) and the path disappears
// from the output at the DEFAULT optimisation level — not as a side
// effect of some other flag. `-fsanitize-trap=undefined` was tried and
// does NOT remove it: trapping instead of calling a handler still needs
// the TypeDescriptor/SourceLocation data the trap's diagnostic path
// reads, so only disabling the checks themselves closes this.
//
// -O2 was tried first and also produces a clean artefact — but for a
// reason that could not be named at the time (the optimiser proving some
// of the same checks unreachable and eliding them), which is why it is
// kept here on its own, unrelated merits (smaller, faster, more ordinary
// release code) rather than relied on for cleanliness. The REAL guard is
// -fno-sanitize=undefined, and the byte-level regression test
// (TestBuildWindowsStripsTheScratchPathAndDebugInfoFromTheEmittedLibrary)
// is the one that would catch either flag's removal reopening this.
//
// -g0 -Wl,--strip-all remain for the ordinary reason: no debug directory,
// no .pdb, smaller output — they were never what removed the leak, and
// the measurement that showed that is in this package's fix report.
func compile(zigPath, triple, defPath, outPath, marker, payload string) error {
	tmpDir, err := os.MkdirTemp("", "proxylib-stub-*")
	if err != nil {
		return fmt.Errorf("proxylib: creating a scratch directory for the stub source: %w", err)
	}
	defer os.RemoveAll(tmpDir)

	stubPath := filepath.Join(tmpDir, "stub_windows.c")
	if err := os.WriteFile(stubPath, stubWindowsSource, 0o644); err != nil {
		return fmt.Errorf("proxylib: writing the stub source to %q: %w", stubPath, err)
	}

	args := []string{
		"cc", "-target", triple, "-shared", "-o", outPath,
		"-O2", "-g0", "-Wl,--strip-all", "-fno-sanitize=undefined",
		stubPath, defPath,
		"-DRD_PROXY_MARKER_SECTION=" + cStringLiteral(persistwire.ProxyMarkerSection),
		"-DRD_PROXY_MARKER=" + cStringLiteral(marker),
		"-DRD_PROXY_PAYLOAD=" + cStringLiteral(payload),
	}
	cmd := exec.Command(zigPath, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("proxylib: zig cc -target %s failed: %w\n%s", triple, err, out)
	}
	return nil
}

// cStringLiteral renders s as a C string literal — including the
// surrounding quotes — suitable as the value half of a "-DNAME=" argv
// entry built directly (never through a shell, so no shell quoting
// applies; only C's own backslash and double-quote need escaping).
func cStringLiteral(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '\\':
			b.WriteString(`\\`)
		case '"':
			b.WriteString(`\"`)
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}

// verifyBuilt re-parses the emitted library and checks it against mode's
// own rule (design §8.1 step 5): every field of the returned Built comes
// from that parse, never from the request, which is what makes this
// check meaningful rather than circular.
//
// pegraph.Parse does NOT error on a corrupt export directory — it notes
// the failure in bin.ParseNotes and leaves Exports/ForwardedExports
// empty, exactly as exportsFromGenuine's own doc comment describes for
// the genuine library's side. The emitted file is no exception: an
// export table pegraph could not read must not be reported as
// "forwards nothing", which is a confident accusation about a specific
// known failure mode (design §5.1) rather than the honest "could not
// tell" this actually is.
func verifyBuilt(outPath string, mode Mode, forwardTo string, wanted []WantedExport) (Built, error) {
	bin, err := pegraph.Parse(outPath)
	if err != nil {
		return Built{}, fmt.Errorf("proxylib: re-parsing the emitted library %q: %w", outPath, err)
	}
	if detail, unreadable := parseNoteFor(bin.ParseNotes, "export table: "); unreadable {
		return Built{}, fmt.Errorf("proxylib: could not read %q's export table after compiling "+
			"it: %s — this is not the same failure as forwarding or exporting nothing, and must "+
			"not be reported as one", outPath, detail)
	}

	switch mode {
	case ModeForward:
		if err := verifyForwardMode(bin, forwardTo, wanted); err != nil {
			return Built{}, err
		}
	case ModeStub:
		if err := verifyStubMode(bin, wanted); err != nil {
			return Built{}, err
		}
	default:
		return Built{}, fmt.Errorf("proxylib: unknown mode %q", mode)
	}

	return Built{
		Path:      outPath,
		Forwarded: forwardsFromPegraph(bin.ForwardedExports),
		Exported:  exportedNames(bin.Exports),
		Machine:   bin.Machine,
		SHA256:    bin.SHA256,
	}, nil
}

// verifyForwardMode is the check the rejected #pragma-comment route
// cannot pass: forwarded == 0 is refused by name here exactly as design
// §5.1 measured it failing silently there, and every requested export
// must forward to ForwardTo under its own name or ordinal — not merely
// "some forwarder exists somewhere".
//
// forwardPresent alone proves only the RIGHT-hand side: that some
// forwarder's target string names ForwardTo.<label>. For an ordinal-only
// export that string is derived from the WANTED ordinal, so it says
// nothing about what ordinal the proxy itself actually ended up exporting
// — the left-hand side, which is the half the host's loader actually
// resolves by. Measured counterfactual: drop writeDefFile's own "@%d"
// (the clause that pins the proxy's own ordinal to match the original),
// and the forwarder still reads "real.#55" — forwardPresent alone would
// still pass, while the emitted DLL exports ordinal 55 at whatever the
// linker assigned it instead, which fails the one import Review Focus 1
// exists to protect. exportPresent closes that: it matches bin.Exports
// by the SAME Nameless+Ordinal (or Name) pair a wanted export carries, so
// both halves of "this export is really there, really forwarding, and
// really at the ordinal the host imports by" are checked.
func verifyForwardMode(bin *pegraph.Binary, forwardTo string, wanted []WantedExport) error {
	if len(bin.ForwardedExports) == 0 {
		return fmt.Errorf("proxylib: %s has forwarded=0 exports — this is the measured "+
			"#pragma-comment failure shape (design §5.1): a proxy that forwards nothing is not "+
			"a proxy", bin.Path)
	}
	for _, w := range wanted {
		target, label := forwardTargetFor(forwardTo, w)
		if !forwardPresent(bin.ForwardedExports, w, target) {
			return fmt.Errorf("proxylib: %s does not forward %s to %s — every requested export "+
				"must forward to the renamed original", bin.Path, label, target)
		}
		if !exportPresent(bin.Exports, w) {
			return fmt.Errorf("proxylib: %s forwards %s to %s but does not export it under its "+
				"own name or ordinal — the forwarder's target string matches, but what the proxy "+
				"itself exports it as does not, which is what the host's loader actually resolves "+
				"by", bin.Path, label, target)
		}
	}
	return nil
}

// verifyStubMode requires every name the host's import table asked for to
// be exported, and ForwardedExports to be empty — there is no genuine
// library in this mode, so anything forwarded would be a bug, not a
// feature.
func verifyStubMode(bin *pegraph.Binary, wanted []WantedExport) error {
	if len(bin.ForwardedExports) != 0 {
		return fmt.Errorf("proxylib: %s forwards %d export(s) in ModeStub, where there is no "+
			"genuine library to forward to", bin.Path, len(bin.ForwardedExports))
	}
	for _, w := range wanted {
		if !exportPresent(bin.Exports, w) {
			return fmt.Errorf("proxylib: %s does not export %s — the host's import table asks "+
				"for it and the load would fail", bin.Path, wantedExportLabel(w))
		}
	}
	return nil
}

func forwardTargetFor(forwardTo string, w WantedExport) (target, label string) {
	label = wantedExportLabel(w)
	return forwardTo + "." + label, label
}

func wantedExportLabel(w WantedExport) string {
	if w.Nameless {
		return fmt.Sprintf("#%d", w.Ordinal)
	}
	return w.Name
}

// forwardPresent matches w against bin's forwarders. A nameless export's
// Forward.Name is always empty (pegraph.parseExports only ever resolves a
// name through the ordinal/name tables, which an ordinal-only export has
// no entry in), so the ordinal baked into target is the only thing that
// disambiguates it — which is exactly why target, not Forward.Name, is
// the match key here.
func forwardPresent(forwards []pegraph.Forward, w WantedExport, target string) bool {
	for _, f := range forwards {
		if f.Target != target {
			continue
		}
		if w.Nameless {
			return true
		}
		if f.Name == w.Name {
			return true
		}
	}
	return false
}

func exportPresent(exports []pegraph.Export, w WantedExport) bool {
	for _, e := range exports {
		if e.Nameless != w.Nameless {
			continue
		}
		if w.Nameless {
			if e.Ordinal == w.Ordinal {
				return true
			}
			continue
		}
		if e.Name == w.Name {
			return true
		}
	}
	return false
}

func forwardsFromPegraph(in []pegraph.Forward) []Forward {
	if len(in) == 0 {
		return nil
	}
	out := make([]Forward, len(in))
	for i, f := range in {
		out[i] = Forward{Name: f.Name, Target: f.Target}
	}
	return out
}

// exportedNames renders bin.Exports the same way wantedExportLabel does,
// so a caller comparing Built.Exported against a WantedExport list (or
// against req.Exports' own "#<ordinal>" convention) is comparing like
// with like.
func exportedNames(in []pegraph.Export) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, len(in))
	for i, e := range in {
		if e.Nameless {
			out[i] = fmt.Sprintf("#%d", e.Ordinal)
		} else {
			out[i] = e.Name
		}
	}
	return out
}
