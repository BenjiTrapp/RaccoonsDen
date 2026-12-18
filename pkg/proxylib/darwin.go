//go:build darwin

package proxylib

import (
	"bytes"
	"crypto/sha256"
	"debug/macho"
	_ "embed"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"

	"internal/sync-mesh/pkg/persistwire"
)

// stubDarwinSource is stub_darwin.c's text, compiled fresh into every proxy
// BuildDarwin produces — never shipped as a prebuilt object, mirroring
// stub_windows.c's own reasoning exactly (see that file's doc comment).
//
// It lives in csrc/, alongside stub_windows.c, for a reason that is a
// measured Go toolchain fact rather than a style preference: a bare .c
// file sitting DIRECTLY in a package directory is, under CGO_ENABLED=1 and
// on whichever GOOS the filename-suffix convention does NOT exclude it
// from, treated by `go build`/`go vet`/`go test` as a signal that this
// package wants cgo — and then refused outright ("C source files not
// allowed when not using cgo or SWIG") because nothing here ever writes
// `import "C"`. stub_windows.c first hit the Windows side of this (fixed
// as a carried finding alongside this one — see its own doc comment),
// masked on every console this repo's test suite has run from so far by
// the "_windows" filename suffix excluding it, and by CI's own windows
// lane running with CGO_ENABLED=0. stub_darwin.c has no equivalent
// shelter on the one console that matters for this task: measured
// directly, building this package natively ON macOS, where "_darwin"
// does NOT exclude it, reproduced the failure immediately. Moving both
// files one directory down removes them from the set `go build` scans as
// "this package's own sources" at all, which is what go:embed actually
// needs — it reads bytes, not compiled objects, and never needed either
// file to be a build input in the first place.
//
//go:embed csrc/stub_darwin.c
var stubDarwinSource []byte

// lcReexportDylib is LC_REEXPORT_DYLIB. debug/macho does not export a
// constant for it — only the bare LC_LOAD_DYLIB (0xc) cmd value gets typed
// as *macho.Dylib; every other dylib-shaped command, including this one,
// is left as generic LoadBytes (verified against the Go 1.27 standard
// library source, debug/macho/file.go). Measured 2026-11-05: the on-disk
// value carries the LC_REQ_DYLD bit, 0x8000001f, exactly as
// pkg/recon/dylib.go measured for LC_LOAD_WEAK_DYLIB (0x80000018) and for
// the identical reason — see machoDylibCommandName, which decodes it the
// same way that file's parseDylibName decodes LC_LOAD_WEAK_DYLIB.
//
// lcCodeSignature is LC_CODE_SIGNATURE, identical to
// pkg/recon/dylib.go:42's own lcCodeSignature constant — no LC_REQ_DYLD
// bit, because a missing code signature does not stop dyld from loading a
// file the way a missing required dylib would. Its presence here is what
// lets verifyBuiltDarwin confirm codesign's work was actually written to
// the file, rather than trusting codesign's own exit code the same way
// this package already refuses to trust clang's.
const (
	lcReexportDylib = 0x8000001f
	lcCodeSignature = 0x1d
)

// ErrClangNotFound, ErrCodesignNotFound and ErrInstallNameToolNotFound are
// environment-limit sentinels, never content failures — the same line
// ErrZigNotFound draws for the Windows half, and the same reason
// darwin_other.go's ErrDarwinConsoleRequired draws it for every other
// platform: these three tools exist only alongside a macOS Xcode Command
// Line Tools install, and a console missing one of them cannot build a
// macOS proxy at all, which is a fact about the console, not about the
// request.
var (
	ErrClangNotFound = errors.New("proxylib: clang is not on PATH — BuildDarwin needs the system " +
		"compiler and -Wl,-reexport_library to build a macOS proxy; there is deliberately no " +
		"cross-build path for this half (design §8.1)")
	ErrCodesignNotFound = errors.New("proxylib: codesign is not on PATH — BuildDarwin needs it to " +
		"ad-hoc sign the proxy; an unsigned dylib will not load on a modern macOS at all")
	ErrInstallNameToolNotFound = errors.New("proxylib: install_name_tool is not on PATH — " +
		"BuildDarwin needs it to retag a scratch copy of the genuine library's install name before " +
		"re-exporting it (see retagInstallName's own doc comment for why that retagging happens at all)")
)

// BuildDarwin runs the pipeline design §8.1 describes for macOS: derive the
// target architecture from the host binary's own Mach-O header (never from
// a flag — mirroring BuildWindows's identical reasoning for Request.HostBinary),
// re-export the genuine library in ModeForward (nothing at all in
// ModeStub — see the Mode switch below), compile with the system clang,
// ad-hoc sign, and parse the result back to prove it is what was asked for
// rather than trusting clang's or codesign's exit code. Every field of the
// returned Built is read from the emitted file; nothing in it is copied
// from req.
//
// Compiling happens entirely in a scratch directory, and only the finished
// library is moved into outDir afterward — the same "never compiled
// straight into outDir" discipline BuildWindows follows, for the same
// reason: a scratch copy of the genuine library (ModeForward only, see
// retagInstallName) has no business surviving into a directory the
// operator stages onto a target.
func BuildDarwin(req Request, outDir string) (Built, error) {
	// req.Exports has no override to honour here, unlike BuildWindows
	// (windows.go's wantedExports): a whole-library -reexport_library
	// re-exports the genuine library's ENTIRE symbol table as one linker-
	// level relationship, so there is no per-export list on the Mach-O
	// side for an override to replace — the same reason Built.Exported
	// stays nil below rather than an enumerated list. Request.Exports's
	// own doc comment says honouring a non-empty override is "the calling
	// pipeline's job"; refusing it by name here, rather than silently
	// discarding it, is that job discharged as a refusal rather than as
	// an implementation that cannot exist.
	if len(req.Exports) != 0 {
		return Built{}, fmt.Errorf("proxylib: req.Exports is non-empty (%v), but BuildDarwin has "+
			"no per-export override to honour — a Mach-O re-export forwards everything the genuine "+
			"library exports as one relationship, not a chosen subset, so this request cannot be "+
			"satisfied rather than silently built with the override ignored", req.Exports)
	}

	clangPath, err := exec.LookPath("clang")
	if err != nil {
		return Built{}, fmt.Errorf("%w: %v", ErrClangNotFound, err)
	}
	codesignPath, err := exec.LookPath("codesign")
	if err != nil {
		return Built{}, fmt.Errorf("%w: %v", ErrCodesignNotFound, err)
	}

	machine, err := machoMachine(req.HostBinary)
	if err != nil {
		return Built{}, fmt.Errorf("proxylib: reading the host binary %q to derive the target "+
			"architecture: %w", req.HostBinary, err)
	}
	archFlag, err := clangArchFlag(machine)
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

	var reexportPath string
	switch req.Mode {
	case ModeForward:
		reexportPath, err = prepareReexportTarget(req, scratchDir)
		if err != nil {
			return Built{}, err
		}
	case ModeStub:
		// Nothing to re-export. This is dllhunt's own phantom case,
		// carried over to the dylib-proxy-weak row (design §8.4): a
		// missing LC_LOAD_WEAK_DYLIB is skipped silently by dyld, so
		// the host never required anything from this file in the
		// first place, and there is no genuine library on the console
		// side to retag — req.Genuine and req.ForwardTo are simply
		// not consulted in this mode, the same way ExportsToSatisfy
		// never consults them for ModeStub on the Windows side.
	default:
		return Built{}, fmt.Errorf("proxylib: unknown mode %q", req.Mode)
	}

	scratchOutPath := filepath.Join(scratchDir, req.ProxyName)
	if err := compileDarwin(clangPath, archFlag, reexportPath, scratchOutPath, req); err != nil {
		return Built{}, err
	}
	if err := adHocSign(codesignPath, scratchOutPath); err != nil {
		return Built{}, err
	}

	built, err := verifyBuiltDarwin(scratchOutPath, req)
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

// prepareReexportTarget resolves ModeForward's two required fields and
// returns the path to a scratch copy of the genuine library, retagged so
// that -Wl,-reexport_library embeds the name the backup will actually
// carry once a later install step (pkg/command's dylib-proxy family, not
// this package) renames the genuine library aside on the target.
//
// The prefix in front of that name is persistwire.DarwinForwardPrefix
// (@loader_path/), never @rpath/ — see that constant's own doc comment
// for the measurement that forced the correction, and
// TestBuildDarwinForwardsThroughANoRpathHostLoadingByAbsolutePath for
// the end-to-end proof. It is taken from persistwire rather than spelled
// here because the implant-side family has to strip the identical prefix
// back off to check the agreement, and the two packages cannot see each
// other.
func prepareReexportTarget(req Request, scratchDir string) (string, error) {
	if req.Genuine == "" {
		return "", errors.New("proxylib: ModeForward needs a non-empty Genuine library to re-export")
	}
	if req.ForwardTo == "" {
		return "", errors.New("proxylib: ModeForward needs a non-empty ForwardTo — the bare name " +
			"the renamed backup will carry on the target — before BuildDarwin can retag a scratch " +
			"copy of Genuine to match it (see retagInstallName's own doc comment for why that " +
			"retagging is required at all, not optional polish)")
	}
	installNameToolPath, err := exec.LookPath("install_name_tool")
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrInstallNameToolNotFound, err)
	}
	reexportPath := filepath.Join(scratchDir, "reexport-target.dylib")
	if err := copyFile(req.Genuine, reexportPath); err != nil {
		return "", fmt.Errorf("proxylib: copying %q to a scratch location before retagging its "+
			"install name: %w", req.Genuine, err)
	}
	if err := retagInstallName(installNameToolPath, darwinForwardTarget(req.ForwardTo), reexportPath); err != nil {
		return "", err
	}
	return reexportPath, nil
}

// darwinForwardTarget renders the exact string the proxy's own
// LC_REEXPORT_DYLIB must carry for ForwardTo. One function, used by both
// the retag that creates it and the verify that re-reads it, so the two
// cannot disagree about the prefix the way the generator and the implant
// side could before persistwire.DarwinForwardPrefix existed.
func darwinForwardTarget(forwardTo string) string {
	return persistwire.DarwinForwardPrefix + forwardTo
}

// retagInstallName sets path's own LC_ID_DYLIB to newID via
// install_name_tool. This exists because of a property -Wl,-reexport_library
// has that design §5.2's own measured recipe never had to deal with,
// because that recipe never renamed anything: ld reads the REEXPORTED
// file's OWN embedded install name to decide what string to put in the
// proxy's LC_REEXPORT_DYLIB — not the path it was given on the command
// line (measured directly for this task: retagging a scratch copy changes
// the proxy's own LC_REEXPORT_DYLIB name; the untouched original's
// baked-in name does not).
//
// A genuine library pulled off a target keeps whatever install name it was
// built with, which is almost never the name the moved-aside backup will
// carry once a later install step renames it. Using it unmodified would
// point the proxy's re-export at a name nothing will ever exist at on the
// target — or, worse, if the genuine library's own install name happens to
// already equal the position the proxy itself will occupy, make the
// proxy's re-export name ITSELF: the exact self-reference design §7.3
// rejects for the Windows shadow case, now reachable on the Mach-O side
// too if this retagging step were skipped.
//
// The retag always runs against a disposable SCRATCH COPY, never against
// Genuine itself — the operator's own copy of the real library may be
// needed again for another build or for comparison, and install_name_tool
// edits its argument in place.
func retagInstallName(toolPath, newID, path string) error {
	cmd := exec.Command(toolPath, "-id", newID, path)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("proxylib: install_name_tool -id %s %q failed: %w\n%s", newID, path, err, out)
	}
	return nil
}

func copyFile(src, dst string) error {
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
	return out.Close()
}

// compileDarwin writes the embedded stub source to a scratch file and
// invokes clang. The stub is written fresh per call, never kept on disk
// across builds — the same "nothing about this build is a leftover from a
// previous one" reasoning windows.go's compile() states for stub_windows.c.
//
// -O2 -g0 avoids ever emitting DWARF debug info in the first place.
// -Wl,-x is the flag the artefact's cleanliness actually rests on,
// measured rather than assumed: -O2 -g0 alone still left this file's own
// local symbol names (rd_proxy_launch, rd_proxy_constructor) in the
// emitted dylib's symbol table (confirmed with nm before this flag was
// added) — a fingerprint that would let a defender grep any Mach-O on a
// host for this generator's own naming convention. -Wl,-x discards local
// (non-external) symbols at link time and removes them (confirmed the same
// way, and confirmed that ad-hoc signing afterward still succeeds).
// TestBuildDarwinStripsItsOwnSymbolNamesFromTheEmittedLibrary is the
// regression test that would catch this flag's removal reopening it.
//
// Signing happens as its own later step (adHocSign), never bundled into
// this compile: measured directly for this task, running `strip` or any
// other byte-modifying tool AFTER an existing ad-hoc signature invalidates
// it (`codesign -v` then fails with "code or signature have been
// modified"), so every modification must land before the one and only
// sign.
func compileDarwin(clangPath, archFlag, reexportPath, outPath string, req Request) error {
	tmpDir, err := os.MkdirTemp("", "proxylib-stub-*")
	if err != nil {
		return fmt.Errorf("proxylib: creating a scratch directory for the stub source: %w", err)
	}
	defer os.RemoveAll(tmpDir)

	stubPath := filepath.Join(tmpDir, "stub_darwin.c")
	if err := os.WriteFile(stubPath, stubDarwinSource, 0o644); err != nil {
		return fmt.Errorf("proxylib: writing the stub source to %q: %w", stubPath, err)
	}

	args := []string{
		"-dynamiclib", "-arch", archFlag, "-O2", "-g0", "-Wl,-x",
		"-install_name", "@rpath/" + req.ProxyName,
		"-o", outPath,
		stubPath,
	}
	if reexportPath != "" {
		args = append(args, "-Wl,-reexport_library,"+reexportPath)
	}
	args = append(args,
		"-DRD_PROXY_MARKER_SECTION="+cStringLiteral(persistwire.ProxyMarkerSection),
		"-DRD_PROXY_MARKER="+cStringLiteral(req.Marker),
		"-DRD_PROXY_PAYLOAD="+cStringLiteral(req.Payload),
	)

	cmd := exec.Command(clangPath, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("proxylib: clang -arch %s failed: %w\n%s", archFlag, err, out)
	}
	return nil
}

// adHocSign is design §8.1 step 6 and §8.4's own repeated point, made a
// pipeline step rather than a note in prose: a modern macOS refuses to
// load an unsigned dylib outright, so a proxy that compiles cleanly but is
// never signed is a proxy that does not work, full stop — not a degraded
// one. `codesign -s -` is the ad-hoc form; it is deliberately the ONLY
// signing this generator does, because an operator-held real signing
// identity is a credential this console-side tool has no business asking
// for.
func adHocSign(codesignPath, path string) error {
	cmd := exec.Command(codesignPath, "-s", "-", path)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("proxylib: codesign -s - %q failed: %w\n%s", path, err, out)
	}
	return nil
}

// verifyBuiltDarwin re-parses the emitted dylib and checks it against
// req.Mode's own rule (design §8.1 step 5): ModeForward requires at least
// one LC_REEXPORT_DYLIB naming darwinForwardTarget(req.ForwardTo) —
// @loader_path/<ForwardTo>, see persistwire.DarwinForwardPrefix for why
// that prefix and not @rpath/; ModeStub requires none at all, because
// there is no genuine library to forward to and one appearing anyway
// would be this generator's own bug, not a feature of the request. Both modes also require an LC_CODE_SIGNATURE load command —
// codesign's own exit code is not trusted here any more than clang's is
// (adHocSign's error return only catches codesign refusing to run at all,
// never a signature that silently failed to attach), so adHocSign's own
// work is re-checked from the parsed file the same way everything else in
// this function is.
//
// This never shells out to nm. Re-exported symbols are absent from the
// proxy's own symbol table — measured in design §5.2 and reconfirmed for
// this task's own fixtures — so nm would report "forwards nothing" about a
// dylib that correctly forwards everything, which is the read-only
// equivalent of trusting an exit code the rest of this package's own
// history (ErrZigNotFound's sibling finding, the #pragma-comment route)
// already refuses to do. The load commands are the only place this is
// actually recorded.
func verifyBuiltDarwin(path string, req Request) (Built, error) {
	f, err := macho.Open(path)
	if err != nil {
		return Built{}, fmt.Errorf("proxylib: re-parsing the emitted library %q: %w", path, err)
	}
	defer f.Close()

	targets, signed, err := inspectLoadCommands(f)
	if err != nil {
		return Built{}, fmt.Errorf("proxylib: reading %q's load commands: %w", path, err)
	}

	var forwarded []Forward
	switch req.Mode {
	case ModeForward:
		want := darwinForwardTarget(req.ForwardTo)
		if len(targets) == 0 {
			return Built{}, fmt.Errorf("proxylib: %s carries no LC_REEXPORT_DYLIB at all — this is "+
				"the Mach-O shape of the measured zero-forwarder failure (design §5.1/§5.2): a proxy "+
				"that re-exports nothing is not a proxy", path)
		}
		var found bool
		for _, t := range targets {
			if t == want {
				found = true
			}
		}
		if !found {
			return Built{}, fmt.Errorf("proxylib: %s's LC_REEXPORT_DYLIB names %v, want %q — the "+
				"emitted library does not re-export the name ForwardTo asked for", path, targets, want)
		}
		// One Forward entry, not one per symbol: unlike a Windows .def,
		// -reexport_library re-exports the genuine library's ENTIRE
		// symbol table as a single linker-level relationship, so there
		// is no per-export list to itemise here the way
		// verifyForwardMode's forwardPresent/exportPresent pair does
		// for PE. "*" says so explicitly rather than implying a Name
		// that was never checked.
		forwarded = []Forward{{Name: "*", Target: want}}
	case ModeStub:
		if len(targets) != 0 {
			return Built{}, fmt.Errorf("proxylib: %s carries %d LC_REEXPORT_DYLIB load command(s) in "+
				"ModeStub, where there is no genuine library to forward to: %v", path, len(targets), targets)
		}
	default:
		return Built{}, fmt.Errorf("proxylib: unknown mode %q", req.Mode)
	}

	if !signed {
		return Built{}, fmt.Errorf("proxylib: %s carries no LC_CODE_SIGNATURE load command at "+
			"all — adHocSign's own exit code is not trusted here any more than clang's is "+
			"elsewhere in this pipeline; an unsigned dylib will not load on a modern macOS at all", path)
	}

	machine := machoCpuName(f.Cpu)
	if machine == "" {
		return Built{}, fmt.Errorf("proxylib: %s reports an unrecognised CPU type 0x%x", path, uint32(f.Cpu))
	}

	sha, err := sha256File(path)
	if err != nil {
		return Built{}, fmt.Errorf("proxylib: hashing the emitted library %q: %w", path, err)
	}

	// Exported stays nil on both platforms this generator targets here —
	// deliberately, not because it could not be determined. In ModeForward
	// the genuine library's ENTIRE symbol table becomes reachable through
	// the re-export as one linker-level relationship (unlike a Windows
	// .def's per-export forwarders), so there is no itemised "these names
	// are now exported" list that means anything beyond what Forwarded
	// already says; in ModeStub there is nothing exported at all, by
	// design (see the brief's own "the weak-dylib case needs no symbols
	// satisfied"). A caller that wants the genuine library's own export
	// list has pegraph's Windows-side equivalent; there is no Mach-O
	// counterpart in this package because nothing here has needed one.
	return Built{
		Path:      path,
		Forwarded: forwarded,
		Machine:   machine,
		SHA256:    sha,
	}, nil
}

// inspectLoadCommands walks f.Loads once and returns every LC_REEXPORT_DYLIB
// name f carries plus whether an LC_CODE_SIGNATURE load command is present
// at all — one pass, not two, mirroring pkg/recon/dylib.go's own scanOne,
// which inspects exactly these two load-command classes in the same
// switch for the same reason: both are generic macho.LoadBytes under
// debug/macho (LC_CODE_SIGNATURE carries no LC_REQ_DYLD bit and is never
// promoted to a typed command either), so there is nothing to gain from
// walking f.Loads twice to get two different facts out of it.
//
// This never looks at f.Symtab for the re-export names — see
// verifyBuiltDarwin's own doc comment for why that would be the wrong
// tool entirely, not merely a weaker one — and it never shells out to
// codesign to learn whether a signature is present, for the identical
// reason.
func inspectLoadCommands(f *macho.File) (reexports []string, signed bool, err error) {
	for _, l := range f.Loads {
		lb, ok := l.(macho.LoadBytes)
		if !ok {
			continue
		}
		raw := lb.Raw()
		if len(raw) < 4 {
			continue
		}
		switch f.ByteOrder.Uint32(raw[0:4]) {
		case lcCodeSignature:
			signed = true
		case lcReexportDylib:
			name, ok := machoDylibCommandName(f, raw)
			if !ok {
				return nil, false, fmt.Errorf("an LC_REEXPORT_DYLIB load command (%d bytes) could "+
					"not be decoded — its name offset falls outside the command itself", len(raw))
			}
			reexports = append(reexports, name)
		}
	}
	return reexports, signed, nil
}

// machoDylibCommandName decodes the NUL-terminated name embedded in any
// load command shaped like dylib_command — LC_REEXPORT_DYLIB among them —
// following the exact byte layout pkg/recon/dylib.go's own parseDylibName
// already decodes by hand for LC_LOAD_WEAK_DYLIB, for the identical
// reason: debug/macho leaves this command as generic LoadBytes, and the
// standard dylib_command layout (cmd uint32, cmdsize uint32, then a
// dylib_command struct whose first field is a union lc_str name holding a
// byte OFFSET, not the string itself) puts that offset at raw[8:12]. For
// this task's own LC_REEXPORT_DYLIB output that offset is 24, measured
// 2026-11-05 — the same value the brief states and the same one
// pkg/recon/dylib.go's own LC_LOAD_WEAK_DYLIB decode produces, because
// both commands share the identical dylib_command shape.
func machoDylibCommandName(f *macho.File, raw []byte) (string, bool) {
	if len(raw) < 12 {
		return "", false
	}
	off := f.ByteOrder.Uint32(raw[8:12])
	if int(off) >= len(raw) {
		return "", false
	}
	name := raw[off:]
	if i := bytes.IndexByte(name, 0); i >= 0 {
		name = name[:i]
	}
	return string(name), true
}

// machoMachine derives the target architecture from a Mach-O file's own
// header — never from a flag, mirroring BuildWindows's identical treatment
// of Request.HostBinary. Fat-aware, following pkg/recon/dylib.go's own
// openMachoSlices pattern: a universal binary whose slices disagree on
// architecture is reported as a named ambiguity rather than silently
// resolved by picking one, because BuildDarwin builds exactly one proxy
// for exactly one architecture and has no way to ask which the operator
// means.
func machoMachine(path string) (string, error) {
	cpus, err := machoCPUs(path)
	if err != nil {
		return "", err
	}
	if len(cpus) == 0 {
		return "", fmt.Errorf("%q has no Mach-O architecture slices at all", path)
	}
	first := cpus[0]
	for _, c := range cpus[1:] {
		if c != first {
			return "", fmt.Errorf("%q is a universal binary whose slices disagree on architecture "+
				"(%s and %s) — BuildDarwin builds one proxy for one architecture and cannot tell "+
				"which the operator means from the host binary alone", path, machoCpuName(first), machoCpuName(c))
		}
	}
	name := machoCpuName(first)
	if name == "" {
		return "", fmt.Errorf("%q reports an unrecognised CPU type 0x%x", path, uint32(first))
	}
	return name, nil
}

func machoCPUs(path string) ([]macho.Cpu, error) {
	if ff, err := macho.OpenFat(path); err == nil {
		defer ff.Close()
		cpus := make([]macho.Cpu, 0, len(ff.Arches))
		for _, a := range ff.Arches {
			cpus = append(cpus, a.Cpu)
			a.Close()
		}
		return cpus, nil
	}
	f, err := macho.Open(path)
	if err != nil {
		return nil, fmt.Errorf("not a Mach-O file: %w", err)
	}
	defer f.Close()
	return []macho.Cpu{f.Cpu}, nil
}

// machoCpuName renders a Mach-O Cpu the same way BuildWindows's Built.Machine
// already does for PE — "amd64"/"arm64" — so a caller comparing the two
// platforms' Built values is comparing like with like. Empty means
// unrecognised, which the caller reports rather than silently defaulting.
func machoCpuName(cpu macho.Cpu) string {
	switch cpu {
	case macho.CpuAmd64:
		return "amd64"
	case macho.CpuArm64:
		return "arm64"
	}
	return ""
}

// clangArchFlag maps machoMachine's own naming to the -arch value clang
// understands, which is not the same string for amd64 ("x86_64", not
// "amd64").
func clangArchFlag(machine string) (string, error) {
	switch machine {
	case "amd64":
		return "x86_64", nil
	case "arm64":
		return "arm64", nil
	default:
		return "", fmt.Errorf("proxylib: the host binary's machine type %q has no clang -arch value "+
			"— only amd64 (x86_64) and arm64 (arm64) are supported", machine)
	}
}

func sha256File(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
