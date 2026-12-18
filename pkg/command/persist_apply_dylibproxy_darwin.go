//go:build darwin

package command

import (
	"bytes"
	"crypto/sha256"
	"debug/macho"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"

	"golang.org/x/sys/unix"

	"internal/sync-mesh/pkg/persistwire"
)

// dylibProxyFamily is the macOS twin of dllProxyFamily
// (persist_apply_dllproxy_windows.go): the console builds the proxy dylib
// with pkg/proxylib and hands this family a finished file (the "library"
// param); this type installs it, it never compiles anything, for the same
// import-boundary reason dllProxyFamily states (pkg/command must never
// import pkg/proxylib or pkg/persist).
//
// kind carries which of the two registered keys (dylib-proxy ->
// KindDiscrete, dylib-proxy-slot -> KindSlot) produced this value — the
// same two-key resolution to the "one family, two kinds" seam spec §8.3
// names for dll-proxy and §8.4 inherits unchanged for dylib-proxy.
type dylibProxyFamily struct {
	kind persistwire.ArtefactKind
}

func init() {
	execFamilies["dylib-proxy"] = dylibProxyFamily{kind: persistwire.KindDiscrete}
	execFamilies["dylib-proxy-slot"] = dylibProxyFamily{kind: persistwire.KindSlot}
}

// artefactKind reports what THIS key's apply actually writes — see
// dllProxyFamily.artefactKind's identical reasoning.
func (f dylibProxyFamily) artefactKind() persistwire.ArtefactKind { return f.kind }

// dylibProxyPrevSep is dllProxyPrevSep's exact counterpart: a NUL byte
// safely separates the slot Previous encoding's two fields because
// persistwire base64s this field before it reaches JSON or a command line.
const dylibProxyPrevSep = dylibProxyPrevSepValue

// dylibProxySamePath reports whether a and b, once filepath.Clean'd, name the
// literal same string.
//
// This is deliberately NOT dllProxyFamily's sameWindowsPath: that helper
// folds case because NTFS resolves names case-insensitively on every real
// Windows host, so two differently-cased spellings of one path genuinely
// ARE the same file there. macOS has no equivalent universal guarantee —
// APFS is case-insensitive-but-case-preserving on a stock consumer
// install, but a case-SENSITIVE APFS volume is a supported, not-rare
// format choice (common on developer machines), and this family has no
// way to ask which the target host uses. Folding case unconditionally
// would risk treating two spellings as the same file on a volume where
// they are not; comparing literally risks the opposite — refusing a
// locator that a case-insensitive volume would in fact resolve to the
// file this family wrote. Between those two failure directions this
// chooses the safe one: a literal mismatch only ever REFUSES an action
// (revert, verify), it never lets one through on a false "these match" —
// and this family is also the one writing position/genuine/backup in the
// first place, so apply, revert and verify always compare paths it itself
// produced with consistent spelling, never a third party's independently
// spelled name.
func dylibProxySamePath(a, b string) bool {
	return filepath.Clean(a) == filepath.Clean(b)
}

// statOutcome, statPathOutcome and copyFileContents are dllProxyFamily's
// identical helpers, reproduced here rather than shared: they live inside
// a //go:build windows file and a //go:build darwin file respectively,
// two build targets that never compile together, so there is no third
// location both could import from without inventing one purely to hold
// three small, OS-portable functions neither family's own file otherwise
// needs. Keeping the names and shapes identical is deliberate — a reader
// comparing the two families side by side should see the same vocabulary,
// not a cosmetic rename of an identical idea.
type statOutcome int

const (
	statAbsent statOutcome = iota
	statPresent
	statUnknown
)

func statPathOutcome(path string) (statOutcome, error) {
	_, err := os.Stat(path)
	switch {
	case err == nil:
		return statPresent, nil
	case os.IsNotExist(err):
		return statAbsent, nil
	default:
		return statUnknown, err
	}
}

func copyFileContents(src, dst string, exclusive bool) (created bool, err error) {
	in, err := os.Open(src)
	if err != nil {
		return false, fmt.Errorf("opening %s: %w", src, err)
	}
	defer in.Close()

	flags := os.O_WRONLY | os.O_CREATE | os.O_TRUNC
	if exclusive {
		flags = os.O_WRONLY | os.O_CREATE | os.O_EXCL
	}
	out, err := os.OpenFile(dst, flags, 0644)
	if err != nil {
		return false, fmt.Errorf("creating %s: %w", dst, err)
	}
	created = true
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return created, fmt.Errorf("writing %s: %w", dst, err)
	}
	if err := out.Close(); err != nil {
		return created, fmt.Errorf("closing %s: %w", dst, err)
	}
	return created, nil
}

// sha256HexOf hashes bytes already in memory — used once, on the genuine
// library's own bytes, read before the rename below ever touches
// anything, so the hash Previous records describes exactly what the
// rename is about to move (and what a later revert must find again,
// byte for byte, before it may act).
func sha256HexOf(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// renameWithoutOverwrite moves oldpath to newpath, refusing rather than
// replacing when newpath already exists.
//
// This is the question the brief singled out: measured directly for this
// task (see the task report), Go's os.Rename on darwin wraps the POSIX
// rename(2) syscall, and rename(2)'s own man page is explicit that "If
// link_name names an existing file, the existing file is removed" — it
// overwrites, exactly like Windows' MoveFileEx(MOVEFILE_REPLACE_EXISTING)
// that renameWithoutOverwrite's Windows sibling refuses to call. There is
// no portable "rename if absent" in the standard library on darwin either.
//
// The non-overwriting primitive here is renamex_np(2) with RENAME_EXCL —
// darwin's own analogue of Linux's renameat2(RENAME_NOREPLACE), added in
// macOS 10.12 specifically to give callers an atomic exclusive rename
// without a stat-then-rename race window. golang.org/x/sys/unix exposes it
// as RenamexNp; measured directly for this task (see the report): it
// returns "file exists" when newpath is already there and leaves both
// paths untouched, and succeeds normally otherwise. applyDylibProxySlot
// keeps its own statPathOutcome check ahead of this call for the same
// division of labour dllProxyFamily's version documents: that check gives
// the operator a legible refusal naming the collision; this call is what
// the filesystem itself enforces.
func renameWithoutOverwrite(oldpath, newpath string) error {
	if err := unix.RenamexNp(oldpath, newpath, unix.RENAME_EXCL); err != nil {
		return fmt.Errorf("renaming %s to %s: %w", oldpath, newpath, err)
	}
	return nil
}

// dylibProxyHostSearchDirs returns every directory the HOST BINARY's own
// load commands say it can load a library from: its own directory, plus
// each LC_RPATH entry with @executable_path/@loader_path expanded.
//
// THIS IS THE FINAL REVIEW'S IMPORTANT 3, and it replaces a claim that
// was simply not true. apply and locate both used to require `position`
// to sit in host-binary's OWN directory, justified as the Mach-O analogue
// of the PE search order, with the comment adding that "this family has
// no way to read those entries back out of an arbitrary host binary".
// debug/macho exposes a typed *macho.Rpath, this file already imports it,
// and pkg/recon/dylib.go — the designated source of this family's own
// findings — already performs exactly this walk. So the capability was
// there and the rule was conservative for no stated reason.
//
// WHAT THE OLD RULE COST, which is why this is worth changing on a
// destructive path: spec §8.4 names the population where Library
// Validation is disabled — Electron and plugin-model apps — and that is
// the population locate's entitlement gate exists to find. Those apps
// load their dylibs from Foo.app/Contents/Frameworks/ while host-binary
// is Foo.app/Contents/MacOS/Foo. Different directories. So apply refused,
// and locate reported infeasible, for EXACTLY the hosts the gate had just
// identified as the feasible ones.
//
// The host's own directory is always included, even when no LC_RPATH
// mentions it: an @loader_path/x reference in the host resolves there,
// and a library sitting beside the binary that loads it is the ordinary
// shape the old rule was written for.
//
// WHAT IS DELIBERATELY NOT RESOLVED, because guessing would be worse than
// refusing:
//
//   - A RELATIVE LC_RPATH ("lib", "../lib" with no @-prefix) is skipped,
//     not resolved against anything. dyld resolves one against the
//     PROCESS's working directory, which this family cannot know and
//     which can differ between two launches of the same program. It is
//     reported in the returned skipped list so the refusal can say the
//     entry existed and was not usable, rather than implying the host
//     declared nothing.
//   - DYLD_LIBRARY_PATH, DYLD_FRAMEWORK_PATH and the fallback paths
//     (/usr/local/lib, /usr/lib) are not considered at all. They are
//     environment- and launch-dependent, and a proxy planted in /usr/lib
//     is a different technique with a different blast radius than this
//     family's own.
//   - @loader_path inside an LC_RPATH of the host binary expands to the
//     HOST's directory here, which is correct for the host itself (it is
//     the loading image) but would not be for a dylib further down a
//     chain. This family only ever asks about the host binary.
//
// A fat host binary contributes the UNION of its slices' rpaths: dyld
// runs one slice, nothing readable here says which, and a directory
// declared by either is one the host may genuinely load from.
func dylibProxyHostSearchDirs(hostBinary string) (dirs []string, skipped []string, err error) {
	facts, err := dylibProxyFactsForVectors(hostBinary)
	if err != nil {
		return nil, nil, err
	}
	// ONE decision, in persist_dylib_pure.go, so it is reachable by the
	// conformance vectors on every platform.
	dirs, skipped = dylibProxySearchDirsFrom(filepath.Dir(filepath.Clean(hostBinary)), facts.rpaths)
	return dirs, skipped, nil
}

// dylibProxyHostRpaths reads every LC_RPATH path out of hostBinary, fat
// or thin. debug/macho promotes this command to a typed *macho.Rpath —
// unlike LC_REEXPORT_DYLIB, which dylibProxyReexportNames has to decode
// by hand — so there is nothing to parse here.
func dylibProxyHostRpaths(hostBinary string) ([]string, error) {
	facts, err := dylibProxyFactsForVectors(hostBinary)
	if err != nil {
		return nil, err
	}
	return facts.rpaths, nil
}

// requireDylibProxyPositionIsLoadable is apply's and locate's shared
// refusal: position must sit in a directory the host binary itself can
// load from (dylibProxyHostSearchDirs). It returns the reason text, empty
// when the position is acceptable, so locate can report the identical
// sentence apply refuses with.
//
// A host binary whose own load commands cannot be read at all is refused,
// not waved through: this is the question "can the proxy ever be loaded",
// and an unanswerable one must not read as yes — the same direction of
// error locate's entitlement gate already takes for an unreadable
// entitlements blob.
func requireDylibProxyPositionIsLoadable(position, hostBinary string) string {
	facts, err := dylibProxyFactsForVectors(hostBinary)
	if err != nil {
		return fmt.Sprintf("dylib-proxy: could not read host-binary %s's own load commands, so "+
			"whether it can load anything from %s's directory could not be determined, and an "+
			"unanswerable question is refused rather than read as yes: %v",
			hostBinary, position, err)
	}
	return dylibProxyLoadableReasonFrom(
		position, hostBinary, filepath.Dir(filepath.Clean(hostBinary)), facts.rpaths)
}

func (f dylibProxyFamily) apply(params map[string]string) (persistwire.Artefacts, error) {
	position := params["position"]
	hostBinary := params["host-binary"]
	library := params["library"]

	if position == "" {
		return nil, errors.New("dylib-proxy: position is required")
	}
	if hostBinary == "" {
		return nil, errors.New("dylib-proxy: host-binary is required")
	}
	if library == "" {
		return nil, errors.New("dylib-proxy: library is required")
	}
	// Normalised once, here, for the identical reason dllProxyFamily.apply
	// normalises position and genuine: both are string-matched by a LATER
	// revert/verify, never re-validated through dylibProxySamePath or
	// requireDylibProxyPositionIsLoadable the way
	// THIS function's own checks are.
	position = filepath.Clean(position)
	hostBinary = filepath.Clean(hostBinary)
	// The Mach-O counterpart of "the DLL search order starts at the host
	// binary's own directory" is the set of directories the host binary
	// itself declares it can load from: its own directory PLUS its
	// LC_RPATH entries, expanded. See
	// dylibProxyHostSearchDirs' own doc comment for why that set, and not
	// the host's directory alone, is the rule — in short: the hosts with
	// Library Validation disabled (Electron and plugin-model apps, spec
	// §8.4's own named population) load from
	// Foo.app/Contents/Frameworks/ while host-binary is
	// Foo.app/Contents/MacOS/Foo, so the directory-only rule refused
	// exactly the population locate's entitlement gate exists to find.
	//
	// Relaxing this is safe for the forward target precisely because the
	// proxy re-exports through persistwire.DarwinForwardPrefix
	// (@loader_path/), which resolves against the PROXY's own directory —
	// wherever that turns out to be — and the backup is always a new NAME
	// in that same directory. Under the old @rpath/ forward target this
	// relaxation would have made a second thing wrong.
	if reason := requireDylibProxyPositionIsLoadable(position, hostBinary); reason != "" {
		return nil, errors.New(reason)
	}

	// The macOS-only addition the brief names: a dylib with no code
	// signature at all will not load on a modern macOS, so installing one
	// is planting a file that does nothing. This runs before any mutation,
	// for both kinds, because "signed enough to load" is a fact about the
	// file being handed in, never about which kind is being installed.
	// See requireCodeSignature's own doc comment for what "signed enough"
	// means here and why.
	if err := requireCodeSignature(library); err != nil {
		return nil, err
	}

	switch f.kind {
	case persistwire.KindDiscrete:
		// The agreement check, before any mutation: the weak row installs
		// where nothing exists, so there is no backup and the library
		// must forward to nothing. See
		// inspectDylibProxyLibrary's own doc comment for the whole of
		// what this closes and what each part of it proves.
		if err := requireDylibProxyLibraryMatchesInstall(library, hostBinary, params["payload"], ""); err != nil {
			return nil, err
		}
		return applyDylibProxyDiscrete(position, library)
	case persistwire.KindSlot:
		genuine := params["genuine"]
		suffix := params["backup-suffix"]
		if genuine == "" {
			return nil, errors.New("dylib-proxy-slot: genuine is required")
		}
		if suffix == "" {
			return nil, errors.New("dylib-proxy-slot: backup-suffix is required")
		}
		if strings.ContainsAny(suffix, "/") {
			// Mirrors dllProxyFamily.apply's identical refusal: backup-
			// suffix travels as a bare KindName value through the console,
			// but `persist apply` is directly invocable and must not
			// assume that happened. genuine + suffix is a plain string
			// concatenation, not a filepath.Join — a separator inside
			// suffix would let the backup land outside genuine's own
			// directory, breaking spec §7.3's invariant (carried
			// unchanged into §8.4) that the moved-aside original gets a
			// new NAME in the SAME DIRECTORY, never a new path.
			return nil, fmt.Errorf("dylib-proxy-slot: backup-suffix %q is not a safe suffix (contains a path separator)", suffix)
		}
		genuine = filepath.Clean(genuine)
		// The agreement check (final review Critical 1), before any
		// mutation: the proxy's own re-export must name the backup THIS
		// install is about to create. Nothing downstream can discover
		// this — applyDylibProxySlot renames the genuine library aside
		// and copies bytes; it never looks at what those bytes forward
		// to — so this is the only position that sees both the built
		// library and the name the install will produce.
		if err := requireDylibProxyLibraryMatchesInstall(library, hostBinary, params["payload"], genuine+suffix); err != nil {
			return nil, err
		}
		return applyDylibProxySlot(position, library, genuine, suffix)
	default:
		return nil, fmt.Errorf("dylib-proxy: unknown artefact kind %q", f.kind)
	}
}

// dylibProxyReexportCmd is LC_REEXPORT_DYLIB, with the LC_REQ_DYLD bit
// the on-disk value carries — the identical constant
// pkg/proxylib/darwin.go's own lcReexportDylib holds, duplicated here
// rather than shared because pkg/command must never import pkg/proxylib
// (this file's own doc comment) and persistwire carries wire shapes, not
// Mach-O load-command numbers. pkg/recon/dylib.go decodes
// LC_LOAD_WEAK_DYLIB (0x80000018) by hand the same way for the same
// reason: debug/macho promotes only the bare LC_LOAD_DYLIB (0xc) to a
// typed *macho.Dylib and leaves every other dylib-shaped command as
// generic LoadBytes.
const dylibProxyReexportCmd = dylibProxyReexportCmdValue

// dylibProxyReexportNames returns every LC_REEXPORT_DYLIB name f carries.
// The byte layout is dylib_command's: cmd, cmdsize, then an lc_str name
// holding a byte OFFSET into the command at raw[8:12] — the same decode
// pkg/recon/dylib.go's parseDylibName performs for LC_LOAD_WEAK_DYLIB,
// because both commands share that layout.
//
// A command whose name offset falls outside the command itself is an
// error, never an empty name: "this file forwards nowhere" and "this
// file's forward target could not be decoded" are different facts, and
// only the first may be reported as a disagreement with the backup's
// name.
func dylibProxyReexportNames(f *macho.File) ([]string, error) {
	var names []string
	for _, l := range f.Loads {
		lb, ok := l.(macho.LoadBytes)
		if !ok {
			continue
		}
		raw := lb.Raw()
		if len(raw) < 12 {
			continue
		}
		if f.ByteOrder.Uint32(raw[0:4]) != dylibProxyReexportCmd {
			continue
		}
		off := f.ByteOrder.Uint32(raw[8:12])
		if int(off) >= len(raw) {
			return nil, fmt.Errorf("an LC_REEXPORT_DYLIB load command (%d bytes) could not be "+
				"decoded — its name offset falls outside the command itself", len(raw))
		}
		name := raw[off:]
		if i := bytes.IndexByte(name, 0); i >= 0 {
			name = name[:i]
		}
		names = append(names, string(name))
	}
	return names, nil
}

// dylibProxyHostMachines returns every architecture hostBinary carries,
// rendered the same way machoCpuName does on the generator side
// ("amd64"/"arm64"). Fat-aware: a universal host binary genuinely has
// more than one, and which slice dyld runs depends on the process, not on
// anything this family can read — so the caller accepts a library
// matching ANY of them rather than guessing one, and says so.
func dylibProxyHostMachines(hostBinary string) ([]string, error) {
	return dylibProxyMachinesFor(hostBinary)
}

func dylibProxyCpuName(cpu macho.Cpu) string {
	return dylibProxyCpuNameFromType(uint32(cpu))
}

// inspectDylibProxyLibrary answers the one question neither the console
// nor this family asked before the final review: does the file the
// operator staged at `library` actually MATCH the install that is about
// to happen?
//
// THE GAP THIS CLOSES (final review Critical 1, Important 1 and the
// deferred `payload` minor, as one check because they are one question).
// The proxy's forward target is baked into its bytes at build time, from
// the console's own --forward-to flag. The backup this install creates is
// basename(genuine) + backup-suffix. Nothing connected the two: an
// install whose library forwards to some other name installs a proxy
// pointing at a file that will never exist, and then the host program the
// operator chose to hijack stops starting — through this family's own
// mechanism, after an apply that reported success. The same hole let a
// wrong-architecture or truncated file be installed on the slot row,
// which spec §8.1 step 2 names outright: "A wrong-arch proxy is a silent
// load failure that breaks the host program, which is anti-goal 1."
//
// WHAT IT CHECKS, and what each check can and cannot prove:
//
//  1. The library parses as a THIN Mach-O. A fat library is refused by
//     name: pkg/proxylib.BuildDarwin "builds exactly one proxy for
//     exactly one architecture" (its own doc comment), so a universal
//     file here was not built by this pipeline and this family will not
//     guess which slice was meant.
//  2. Its architecture matches the host binary's own. For a universal
//     HOST any slice counts — dyld picks the slice the process runs, and
//     nothing readable here says which that will be.
//  3. Its LC_REEXPORT_DYLIB names exactly persistwire.DarwinForwardPrefix
//     + basename(backup), for the slot kind — and names NOTHING at all
//     for the weak/discrete kind, where there is no backup for a
//     re-export to resolve to. A reexport to any OTHER name is refused
//     naming both strings, because the operator's only way to fix it is
//     to rebuild with the right --forward-to.
//  4. The payload param appears verbatim in the library's bytes. This is
//     a FALSIFICATION, not a read: the payload is an anonymous C string
//     literal in the stub (pkg/proxylib/csrc/stub_darwin.c), deliberately
//     not in any named section — putting it in one would hand a defender
//     the payload path out of the same section that already exposes the
//     marker — so there is nothing to look up by name and no way to
//     prove the launcher uses THIS string. What it does prove is the
//     direction that matters: a library built with a DIFFERENT payload
//     does not contain this one, so the disagreement is caught. Measured
//     for this fix on both platforms, down to a one-character payload:
//     the literal is passed to posix_spawn/lstrcpynA by pointer, so the
//     compiler cannot materialise it inline and the bytes are always
//     there. An empty payload is not checked at all — a direct `persist
//     apply` invocation may legitimately omit it (the card marks it
//     required, so the console path never does), and "the caller named
//     nothing to compare" is an absent input, not an unreadable file.
//
// THE THREE-STATE SPLIT IS IN THE RETURN SHAPE, on purpose. readable is
// false when the file could not be read or parsed AT ALL — apply refuses
// on that (it is about to copy those bytes over a third party's library),
// but locate must NOT report infeasible for it, because an operator
// probing feasibility before staging the library by hand is the ordinary
// order of work, not a defect. problem is non-empty only when the file
// WAS read and genuinely disagrees, which both apply and locate refuse.
func inspectDylibProxyLibrary(library, hostBinary, payload, backup string) (problem string, readable bool) {
	// THE I/O ONLY. Every judgement about what these bytes MEAN lives in
	// dylibProxyLibraryProblemFrom, in persist_dylib_pure.go, so the
	// conformance vectors can carry combinations no file on any host happens to
	// have — a library whose re-export names the wrong backup, say.
	raw, err := os.ReadFile(library)
	if err != nil {
		return fmt.Sprintf("dylib-proxy: could not read the staged library %s: %v", library, err), false
	}
	f, err := macho.NewFile(bytes.NewReader(raw))
	if err != nil {
		return fmt.Sprintf("dylib-proxy: %s is not a thin Mach-O this family can read (%v) — "+
			"pkg/proxylib builds exactly one proxy for exactly one architecture, so a fat or "+
			"malformed file here was not built by that pipeline, and installing it would be a "+
			"silent load failure that breaks the host program", library, err), false
	}
	defer f.Close()

	hostMachines, herr := dylibProxyHostMachines(hostBinary)
	if herr != nil {
		return fmt.Sprintf("dylib-proxy: could not read host-binary %s's own architecture, so "+
			"whether %s matches it could not be determined: %v", hostBinary, library, herr), false
	}
	reexports, rerr := dylibProxyReexportNames(f)
	if rerr != nil {
		return fmt.Sprintf("dylib-proxy: %s's re-export load commands could not be decoded, so "+
			"what it forwards to could not be determined: %v", library, rerr), false
	}

	return dylibProxyLibraryProblemFrom(dylibLibraryFacts{
		Library:        library,
		HostBinary:     hostBinary,
		LibMachine:     dylibProxyCpuName(f.Cpu),
		LibCPUType:     uint32(f.Cpu),
		HostMachines:   hostMachines,
		Reexports:      reexports,
		Payload:        payload,
		PayloadInBytes: payload != "" && bytes.Contains(raw, []byte(payload)),
		Backup:         backup,
	})
}

func requireDylibProxyLibraryMatchesInstall(library, hostBinary, payload, backup string) error {
	if problem, _ := inspectDylibProxyLibrary(library, hostBinary, payload, backup); problem != "" {
		return errors.New(problem)
	}
	return nil
}

// requireCodeSignature decides what "signed enough to load" means for a
// file this family is about to install, and is the macOS-only refusal the
// brief names by name: `apply` must not plant a dylib that dyld will
// refuse outright.
//
// "Signed enough" here means `codesign -v` (equivalently `--verify`)
// exits zero: the file carries SOME internally-consistent code signature,
// ad-hoc included. That bar is deliberately the loadability question, not
// a trust question. Measured directly for this task (see the report): a
// freshly `clang -dynamiclib`-built dylib is already ad-hoc, linker-signed
// (codesign -dv reports flags=0x20002(adhoc,linker-signed)) and `codesign
// -v` on it exits 0 — which is exactly the shape pkg/proxylib.BuildDarwin
// itself produces (its own adHocSign step does nothing stronger), so a
// bar any higher than "has a signature at all" would refuse this
// generator's own correctly-built output. A file with NO code signature
// at all — measured the same way, via `codesign --remove-signature` — is
// the thing this refuses: `codesign -v` reports "code object is not
// signed at all" and exits non-zero.
//
// Whether that signature's SUBJECT (ad-hoc vs a real team ID) will
// satisfy Library Validation is a different, stronger question — one this
// function is not answering and should not try to: that is locate's job
// (spec §8.4, Task 10), asked against the HOST BINARY's entitlements, not
// against this file. Conflating the two here would mean apply refusing a
// library that could, on a host without Library Validation enforced,
// load and work fine — the anti-goal 3 direction of error, now pointed at
// the wrong gate.
//
// codesign itself being absent from PATH is an environment-limit case,
// not a signing verdict: this host cannot determine signed-ness at all,
// and the three-state rule says exactly that must surface as a refusal
// (a stat that cannot determine something must say so, never return the
// confident "it is fine" answer) rather than being read as "unsigned" or
// silently skipped.
func requireCodeSignature(path string) error {
	codesignPath, err := exec.LookPath("codesign")
	if err != nil {
		return fmt.Errorf("dylib-proxy: codesign is not on PATH, so this host cannot determine "+
			"whether %s is signed at all; refusing rather than guessing: %w", path, err)
	}
	out, err := exec.Command(codesignPath, "-v", path).CombinedOutput()
	if err != nil {
		return fmt.Errorf("dylib-proxy: %s has no usable code signature and will not load on a "+
			"modern macOS: %w\n%s", path, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// applyDylibProxyDiscrete is dllProxyFamily's applyDllProxyDiscrete,
// unchanged in shape: the phantom-position case (spec §8.4's weak row —
// ModeStub on the generator side), where nothing exists at position, so
// Previous stays empty and PreviousExisted stays false.
func applyDylibProxyDiscrete(position, library string) (persistwire.Artefacts, error) {
	switch outcome, serr := statPathOutcome(position); outcome {
	case statPresent:
		return nil, fmt.Errorf("dylib-proxy: position %s is already occupied; "+
			"the discrete key only installs where nothing already exists (use dylib-proxy-slot to replace an existing library)", position)
	case statUnknown:
		return nil, fmt.Errorf("dylib-proxy: could not determine whether position %s is free, refusing conservatively: %w", position, serr)
	}

	created, err := copyFileContents(library, position, true)
	if err != nil {
		if created {
			// R28: a file now exists on the host from the moment the
			// create call lands, whatever happens next.
			return persistwire.Artefacts{{Kind: persistwire.KindDiscrete, Locator: position}},
				fmt.Errorf("dylib-proxy: installing %s at %s: %w", library, position, err)
		}
		return nil, fmt.Errorf("dylib-proxy: installing %s at %s: %w", library, position, err)
	}
	return persistwire.Artefacts{{Kind: persistwire.KindDiscrete, Locator: position}}, nil
}

// applyDylibProxySlot is the replacement case (spec §7.3, carried into
// §8.4 unchanged): the genuine library already occupies position, so
// installing means moving it aside first.
//
// It is otherwise identical to dllProxyFamily's applyDllProxySlot: rename,
// record a hash, write the proxy. An earlier version of this function also
// retagged the moved-aside backup's own LC_ID_DYLIB after the rename, on
// the theory (ruling R15, as the task was originally briefed) that dyld
// validates the opened file's own install name against the proxy's
// LC_REEXPORT_DYLIB the same way `ld` reads it at BUILD time. That theory
// was wrong on the LOAD side, measured two ways: (1) a control that left
// the backup deliberately un-retagged loaded fine, with
// DYLD_PRINT_LIBRARIES showing both images present — dyld resolves
// LC_REEXPORT_DYLIB purely by PATH, the same way it resolves an ordinary
// LC_LOAD_DYLIB, and never reads the opened file's own LC_ID_DYLIB back to
// check it against anything; and (2) retagging is actively destructive
// for a REAL library, one carrying an explicit (non-ad-hoc) code
// signature — install_name_tool rewrites the LC_ID_DYLIB string in place
// without re-signing an explicit signature (it only re-signs ad hoc,
// which is why every fixture in this family's own test file, all built
// with a bare `clang -dynamiclib` and therefore only ever linker-signed,
// missed this), so the retagged backup fails `codesign -v` with "code or
// signature have been modified" and the host process is killed
// (SIGKILL, exit=137) the instant anything tries to load it — right after
// an apply that had already reported success, and PERMANENTLY after a
// revert, since revert only ever restores bytes and never re-signs
// anything.
//
// So: no retag, ever. See the comment on the rename call below for what
// is required instead, and why that is strictly less than what an
// earlier version of this function did.
func applyDylibProxySlot(position, library, genuine, suffix string) (persistwire.Artefacts, error) {
	// The replace case edits a file that already exists exactly AT the
	// hijack position — see dllProxyFamily.applyDllProxySlot's identical
	// comment for why this precondition is load-bearing for the Previous
	// encoding below, not merely expected shape.
	if !dylibProxySamePath(genuine, position) {
		return nil, fmt.Errorf("dylib-proxy-slot: genuine %s is not at position %s; "+
			"the replace case can only move aside a library it finds exactly where the proxy is about to go", genuine, position)
	}

	switch outcome, serr := statPathOutcome(genuine); outcome {
	case statAbsent:
		return nil, fmt.Errorf("dylib-proxy-slot: genuine library %s does not exist, nothing to move aside", genuine)
	case statUnknown:
		return nil, fmt.Errorf("dylib-proxy-slot: could not confirm genuine library %s is present, refusing: %w", genuine, serr)
	}

	backup := genuine + suffix
	// Mirrors dllProxyFamily.applyDllProxySlot's identical refusal:
	// backup-suffix is operator-supplied, not generated, so nothing stops
	// the same token being reused across installs and a collision is a
	// real possibility, and the moved-aside original IS the forward
	// target — clobbering whatever already holds that name destroys
	// either an unrelated file or a previous install's own only copy of
	// the original.
	switch outcome, serr := statPathOutcome(backup); outcome {
	case statPresent:
		return nil, fmt.Errorf("dylib-proxy-slot: backup name %s is already taken, refusing to overwrite it", backup)
	case statUnknown:
		return nil, fmt.Errorf("dylib-proxy-slot: could not determine whether backup name %s is free, refusing conservatively: %w", backup, serr)
	}

	original, rerr := os.ReadFile(genuine)
	if rerr != nil {
		return nil, fmt.Errorf("dylib-proxy-slot: reading %s before moving it aside: %w", genuine, rerr)
	}
	hashHex := sha256HexOf(original)

	if err := renameWithoutOverwrite(genuine, backup); err != nil {
		return nil, fmt.Errorf("dylib-proxy-slot: moving %s to %s: %w", genuine, backup, err)
	}
	// The genuine library now sits at `backup`, not `genuine` — a real
	// change to the host that nothing but this descriptor records. Every
	// error return from here on carries it (R28), for the identical
	// reason dllProxyFamily.applyDllProxySlot's comment gives.
	//
	// Nothing touches backup's own bytes beyond this rename, and nothing
	// downstream of this function ever may — hashHex, computed above
	// from the UNTOUCHED original, is both what Previous records and the
	// only thing standing between a later revert and restoring something
	// that is not the original (revertDylibProxySlot's own hash check).
	// A rename alone is sufficient for the forward reference to resolve:
	// the proxy's LC_REEXPORT_DYLIB names
	// persistwire.DarwinForwardPrefix + basename(backup), which
	// @loader_path resolves against the PROXY's own directory — the same
	// directory this rename just landed the backup in — so nothing about
	// the FILE needs to change to make that true, only its NAME, which
	// the rename alone provides. See the function's own doc comment for
	// why an earlier version of this code believed otherwise, and what
	// measuring that belief against a real signed library found.
	//
	// That the two names AGREE is no longer asserted here on the strength
	// of both being "derived from the identical inputs" — they were not:
	// ForwardTo is operator-supplied at build time and this suffix is
	// drawn at install time, which is exactly how the final review's
	// Critical 1 arose. apply checks the agreement against the staged
	// library's own load commands before calling this function
	// (requireDylibProxyLibraryMatchesInstall), so by the time execution
	// reaches here it is a measured fact about the file rather than a
	// claim about where two strings came from.
	art := persistwire.Artefact{
		Kind:            persistwire.KindSlot,
		Locator:         position,
		Previous:        backup + dylibProxyPrevSep + hashHex,
		PreviousExisted: true,
	}

	// R28: a file now exists at `backup` under a different name than it
	// had a moment ago, and `art` describes that from here on regardless
	// of what happens next. This specific branch — the rename already
	// landed, and now this one write fails — has no deterministic
	// black-box trigger on this filesystem: the write below targets the
	// SAME directory the rename just succeeded in, under the SAME
	// permission requirement (write+execute on that directory), measured
	// directly (see the fix report) to make "rename succeeds, the very
	// next same-directory create fails" unconstructible via ordinary
	// file permissions or ACLs — there is no combination that grants one
	// and denies the other. requireCodeSignature already refused any
	// `library` value that cannot be read before this function was ever
	// called, which is why the equivalent Windows-side test
	// (dllProxyFamily's own, using a missing library as the trigger)
	// cannot be reproduced here: that trigger is refused upstream,
	// before the rename even runs. The branch below remains because
	// returning the artefact alongside the error is still correct
	// defensive coding for a failure this filesystem's own permission
	// model cannot deterministically force (disk-full and similar), not
	// because a test proves it fires.
	if _, err := copyFileContents(library, position, false); err != nil {
		return persistwire.Artefacts{art}, fmt.Errorf(
			"dylib-proxy-slot: %s is now at %s, but installing the proxy at %s failed: %w", genuine, backup, position, err)
	}
	return persistwire.Artefacts{art}, nil
}

// decodeDylibProxyPrevious is dllProxyFamily's decodeDllProxyPrevious,
// unchanged: it splits a slot artefact's Previous back into the backup's
// own locator and the sha256 hex of what apply moved there.
func decodeDylibProxyPrevious(s string) (backup string, sha string, err error) {
	return dylibProxyDecodePrevious(s)
}

// dylibProxyBackupIsLocatorWithSuffix is dllProxyFamily's
// dllProxyBackupIsLocatorWithSuffix, unchanged in reasoning: the ONLY
// shape applyDylibProxySlot ever produces is backup = genuine + suffix
// with genuine == locator and suffix separator-free, so revert/verify
// must refuse any Previous naming a backup that is not exactly locator
// plus a non-empty, separator-free suffix — never a same-directory
// sibling, which a forger could pair with its own genuinely-correct hash.
func dylibProxyBackupIsLocatorWithSuffix(backup, locator string) bool {
	return dylibProxyBackupIsSuffixOf(backup, locator)
}

// dylibProxySlotBackup decodes a slot artefact's Previous and validates
// the backup it names against locator, before revert or verify acts on
// either path — the forged-locator guard `persist revert`/`persist
// verify` need because both are directly invocable.
func dylibProxySlotBackup(locator, previous string) (backup, sha string, err error) {
	backup, sha, err = decodeDylibProxyPrevious(previous)
	if err != nil {
		return "", "", fmt.Errorf("%s: %w", locator, err)
	}
	backup = filepath.Clean(backup)
	if !dylibProxyBackupIsLocatorWithSuffix(backup, locator) {
		return "", "", fmt.Errorf("%s: backup %s is not this library's own backup (not locator plus a suffix)", locator, backup)
	}
	return backup, sha, nil
}

// revert undoes exactly what apply left behind, per artefact — unchanged
// in shape from dllProxyFamily.revert.
func (f dylibProxyFamily) revert(arts persistwire.Artefacts) error {
	var problems []string
	for _, a := range arts {
		if a.Kind != f.kind {
			problems = append(problems, fmt.Sprintf("%s: this key only produces %q artefacts, got %q", a.Locator, f.kind, a.Kind))
			continue
		}
		locator := filepath.Clean(a.Locator)

		switch f.kind {
		case persistwire.KindDiscrete:
			if rerr := os.Remove(locator); rerr != nil && !os.IsNotExist(rerr) {
				problems = append(problems, fmt.Sprintf("removing %s: %v", locator, rerr))
			}
		case persistwire.KindSlot:
			if err := revertDylibProxySlot(locator, a.Previous); err != nil {
				problems = append(problems, err.Error())
			}
		default:
			problems = append(problems, fmt.Sprintf("%s: unknown artefact kind %q", locator, f.kind))
		}
	}
	if len(problems) > 0 {
		return fmt.Errorf("revert incomplete: %s", strings.Join(problems, "; "))
	}
	return nil
}

// revertDylibProxySlot is dllProxyFamily's revertDllProxySlot, unchanged
// in both shape and the stranding discipline it documents: every check
// that can fail runs BEFORE anything is touched, and the one mutation
// this function ever makes is a single replacing os.Rename, deliberately
// not the non-overwriting renameWithoutOverwrite — that helper exists to
// refuse clobbering something this package did not mean to touch, and by
// this point in the function locator is the proxy this call has already
// decided to destroy.
//
// Once the backup is back at locator it IS the genuine library again, in
// full — its own original bytes (the hash check below guarantees that)
// AND its own original LC_ID_DYLIB, because apply's rename never modified
// either (applyDylibProxySlot's own doc comment covers why an earlier
// version of this family's apply believed a retag was also necessary,
// and what measuring that belief against a real signed library found).
// There is nothing left for revert to undo beyond the rename itself.
func revertDylibProxySlot(locator, previous string) error {
	backup, wantHash, err := dylibProxySlotBackup(locator, previous)
	if err != nil {
		return err
	}

	switch outcome, serr := statPathOutcome(backup); outcome {
	case statAbsent:
		// Task 2's own fix — mirrors dllProxyFamily's revertDllProxySlot
		// (persist_apply_dllproxy_windows.go) exactly, including the
		// three-state discipline: only a positively-confirmed genuine at
		// locator skips the refusal, never an unreadable one.
		//
		// sha256HexOf (:140), not an inline sha256.Sum256 — F3: this
		// package already has a named helper for "the hex sha256 of
		// bytes already in memory", and verify's own slot branch
		// (:1146) already calls it for this identical fact. Spelling
		// the same comparison out a second, inline way here is exactly
		// the drift F3 exists to prevent, even though the behaviour
		// would be identical either way.
		if raw, rerr := os.ReadFile(locator); rerr == nil {
			if sha256HexOf(raw) == wantHash {
				return nil
			}
		}
		return fmt.Errorf("%s: backup %s is gone; stranding rather than destroying the proxy with nothing to restore it from", locator, backup)
	case statUnknown:
		return fmt.Errorf("%s: could not confirm backup %s is present, refusing conservatively: %w", locator, backup, serr)
	}

	original, rerr := os.ReadFile(backup)
	if rerr != nil {
		return fmt.Errorf("%s: reading backup %s to verify it before restoring: %w", locator, backup, rerr)
	}
	sum := sha256.Sum256(original)
	if hex.EncodeToString(sum[:]) != wantHash {
		return fmt.Errorf("%s: backup %s does not hash to what install recorded; stranding rather than restoring something that is not the original", locator, backup)
	}

	if rerr := os.Rename(backup, locator); rerr != nil {
		return fmt.Errorf("%s: restoring the genuine library from backup %s: %w", locator, backup, rerr)
	}
	return nil
}

// dylibProxyLibraryForwardsTo reports whether the Mach-O bytes raw carry
// an LC_REEXPORT_DYLIB naming exactly persistwire.DarwinForwardPrefix +
// basename(backup) — spec §8.2's own words, "the forward-target
// comparison stays as the present signal." verify's slot branch uses
// this as ITS present signal, rather than the weaker "is not the
// genuine" test an earlier version of this fix used: that test alone
// cannot tell the installed proxy apart from a third party's completely
// unrelated file sitting at locator, which would otherwise report
// Present about a file this install never touched.
//
// It reuses dylibProxyReexportNames, the identical decode
// inspectDylibProxyLibrary's own agreement check performs on the SAME
// bytes at apply/locate time, rather than parsing the file a second way.
//
// false covers both "genuinely forwards somewhere else" and "could not
// be parsed/decoded as a thin Mach-O at all" — verify needs only one bit
// here (is THIS the present signal), and an unparseable or non-
// forwarding file is no more the installed proxy than one that forwards
// elsewhere; either way the caller routes through the same not-a-clean-
// Present path, which for the slot kind resolves to Unknown, never a
// confident Present built on a guess.
func dylibProxyLibraryForwardsTo(raw []byte, backup string) bool {
	f, err := macho.NewFile(bytes.NewReader(raw))
	if err != nil {
		return false
	}
	defer f.Close()
	reexports, rerr := dylibProxyReexportNames(f)
	if rerr != nil {
		return false
	}
	want := persistwire.DarwinForwardPrefix + filepath.Base(backup)
	for _, got := range reexports {
		if got == want {
			return true
		}
	}
	return false
}

// verify is dllProxyFamily's verify: Present means the proxy is at
// locator AND, for slot, the backup is still where Previous says.
// "Could not look" and the proxy-gone-but-backup-present mix both resolve
// to Unknown, never Absent — the three-state discipline every review of
// this plan has found collapsed somewhere fresh.
//
// For the slot kind, "is the proxy at locator" is no longer answered by
// statPathOutcome alone: a successful revert also leaves something at
// locator (the restored genuine library), so the slot branch reads the
// recorded genuine sha dylibProxySlotBackup already decodes out of
// Previous and compares it against the bytes actually there, and — when
// those bytes are not the genuine — asks the forward-target question
// (dylibProxyLibraryForwardsTo) spec §8.2 names as the present signal,
// rather than treating "not the genuine" as proof of "is the proxy". See
// the comments inside the loop below for what each of the resulting
// states means and why each one is Present, Absent, or Unknown.
func (f dylibProxyFamily) verify(arts persistwire.Artefacts) (persistwire.Verdict, error) {
	if len(arts) == 0 {
		return persistwire.VerdictUnknown, fmt.Errorf("no artefacts in descriptor")
	}
	sawPresent, sawAbsent := false, false
	for _, a := range arts {
		if a.Kind != f.kind {
			return persistwire.VerdictUnknown, fmt.Errorf("%s: this key only produces %q artefacts, got %q", a.Locator, f.kind, a.Kind)
		}
		locator := filepath.Clean(a.Locator)

		proxyOutcome, _ := statPathOutcome(locator)
		if proxyOutcome == statUnknown {
			return persistwire.VerdictUnknown, nil
		}

		if f.kind == persistwire.KindDiscrete {
			if proxyOutcome == statPresent {
				sawPresent = true
			} else {
				sawAbsent = true
			}
			continue
		}

		// The hash dylibProxySlotBackup decodes alongside the backup
		// locator — apply recorded it from the genuine library's own
		// untouched bytes, revert already uses it to refuse restoring
		// something that is not the original — is what tells a
		// SUCCESSFUL revert (the genuine restored at locator, the
		// backup consumed) apart from "locator occupied, backup
		// absent". Two blind statPathOutcome calls cannot: both leave
		// the same shape, and only the position's own bytes say which
		// one actually happened.
		backup, wantHash, err := dylibProxySlotBackup(locator, a.Previous)
		if err != nil {
			return persistwire.VerdictUnknown, err
		}
		backupOutcome, _ := statPathOutcome(backup)
		if backupOutcome == statUnknown {
			return persistwire.VerdictUnknown, nil
		}

		// matchesGenuine is only meaningful, and only computed, when
		// something is actually at locator to read: whether those
		// bytes are the genuine library apply moved aside (hashing to
		// the recorded sha) or something else (the proxy itself, or a
		// third file neither this family nor anyone else put there)
		// is the one fact statPathOutcome's bare yes/no cannot supply.
		// forwardsToBackup is only computed when the bytes are NOT the
		// genuine: it is the forward-target comparison spec §8.2 names
		// as the present signal, which "not the genuine" alone is not
		// — a third party's unrelated file is also not the genuine.
		matchesGenuine := false
		forwardsToBackup := false
		if proxyOutcome == statPresent {
			raw, rerr := os.ReadFile(locator)
			if rerr != nil {
				// Present to stat but unreadable to open (a permission
				// change between the two calls, say): this probe could
				// not look, exactly like a statUnknown outcome, and
				// must not be read as either half of the table below.
				return persistwire.VerdictUnknown, nil
			}
			matchesGenuine = sha256HexOf(raw) == wantHash
			if !matchesGenuine {
				forwardsToBackup = dylibProxyLibraryForwardsTo(raw, backup)
			}
		}

		// ONE TABLE, in persist_dylib_pure.go, with the reasoning that was
		// here. Every input is filesystem state, so a branch no arrangement of
		// files on the testing host happens to produce would otherwise be
		// unreachable — and a mutation on it would survive.
		p, a := proxySlotVerifyOutcome(proxySlotVerifyFacts{
			ProxyPresent:     proxyOutcome == statPresent,
			BackupPresent:    backupOutcome == statPresent,
			MatchesGenuine:   matchesGenuine,
			ForwardsToBackup: forwardsToBackup,
		})
		sawPresent = sawPresent || p
		sawAbsent = sawAbsent || a
	}
	return combineVerdicts(sawPresent, sawAbsent), nil
}

// disableLibraryValidationEntitlement is the one entitlement that lets a
// Hardened-Runtime host load a dylib the operator signed, rather than one
// signed by Apple or by the host app's own team ID: com.apple.security.cs.
// disable-library-validation. Named as its own constant because
// TestDylibProxyLocateReasonNamesTheEntitlementItLookedFor pins that EVERY
// locate outcome — feasible, infeasible, and infeasible-because-
// unreadable — names this exact string: an operator told merely "not
// feasible" needs to know what would make it feasible.
const disableLibraryValidationEntitlement = disableLibraryValidationEntitlementKey

// hostAllowsForeignLibraries is spec §8.4's own entitlement gate — the
// spec calls it this design's sharpest honesty improvement, and it is the
// reason this task exists as its own task rather than folded into Task 9.
// Directory writability is NOT feasibility on macOS: the Hardened
// Runtime's Library Validation, on by default for any signed app that
// does not explicitly opt out, makes dyld refuse to load a dylib that is
// not signed by Apple or by the SAME team ID as the host app — whatever
// the directory permissions say. This reads that fact straight off the
// HOST BINARY's own embedded entitlements, via `codesign -d
// --entitlements :-` against the host-binary PARAM — never against
// `library` (that is requireCodeSignature's different, weaker question:
// "signed at all", not "signed by the right subject" — see its own doc
// comment), and never derived by walking up from `position` (spec §8.4
// considered and rejected that: it works for Foo.app/Contents/Frameworks/
// x.dylib and fails for an @rpath directory outside any bundle, one of
// the three cases pkg/recon/dylib.go itself reports — a param that names
// the loader directly cannot be wrong about which binary is asked about).
//
// allowed is true only when the dumped entitlements plist contains this
// literal key set to true; false when the dump succeeds but the key is
// either absent or present-but-false — Library Validation IS enforced in
// both of those, the ordinary case for any signed, non-opted-out app (or
// one whose exception is explicitly switched back off — see
// darwinEntitlementBool's own doc comment for the measured defect this
// closes, Important 1 of this task's own review: a naive substring match
// over the dumped plist cannot tell `<true/>` from `<false/>` and
// reported the latter as allowed). reason is the sentence locate's own
// Reason becomes for either of those two ANSWERED outcomes, and always
// names the entitlement by name.
//
// err is returned, instead of a confident true/false, ONLY when codesign
// itself could not be asked at all, ran and could not produce an answer
// (a PATH lookup failure, or a non-zero exit — an unsigned binary reports
// "code object is not signed at all" this way, and so does one whose
// signature was stripped), or produced output that will not parse as the
// plist it claims to be (a codesign version this was never measured
// against, say). Measured for this task: a bare, ad-hoc-signed binary
// carrying NO entitlements blob at all — the ordinary case for a binary
// nobody has deliberately entitled — still exits 0 with an EMPTY
// entitlements dump on stdout; that is a complete, real answer ("no
// entitlements, so Library Validation applies"), never this error path.
// The caller (locate, below) treats this error as infeasible, never as
// feasible — the direction of error the brief names by name is reporting
// a position usable where dyld will actually refuse it; reading "could
// not check" as "therefore enforced, continue anyway" would collapse
// exactly the unreadable/absent distinction every review of this plan
// has found collapsed somewhere fresh (the three-state rule, now applied
// to a codesign invocation instead of a stat call).
//
// Only codesign's STDOUT is parsed for the plist — stderr (which carries
// codesign's own "Executable=<path>" line and a deprecation warning, both
// measured directly for this task) is captured separately and folded
// into the error text only, never into the haystack a match is found in.
// Important 1's own second half: CombinedOutput merged both streams, so
// the literal entitlement string appearing ANYWHERE in stderr — the
// `Executable=` line alone cannot contain it, but a different codesign
// diagnostic future macOS release might — would have satisfied a
// substring check that was never supposed to be answerable by stderr at
// all.
func hostAllowsForeignLibraries(hostBinary string) (allowed bool, reason string, err error) {
	codesignPath, err := exec.LookPath("codesign")
	if err != nil {
		return false, "", fmt.Errorf("codesign is not on PATH, so this host cannot read %s's "+
			"entitlements at all: %w", hostBinary, err)
	}
	cmd := exec.Command(codesignPath, "-d", "--entitlements", ":-", hostBinary)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return false, "", fmt.Errorf("reading %s's entitlements (codesign -d --entitlements :-): %w\n%s",
			hostBinary, err, strings.TrimSpace(stderr.String()))
	}
	present, value, perr := darwinEntitlementBool(out, disableLibraryValidationEntitlement)
	if perr != nil {
		return false, "", fmt.Errorf("%s's entitlements dump did not parse as the plist it claims "+
			"to be, so whether it carries %s could not be determined: %w",
			hostBinary, disableLibraryValidationEntitlement, perr)
	}
	// ONE sentence per answer, in persist_entitlement_pure.go, for the same
	// reason: both are operator-facing and a port must reproduce them.
	if present && value {
		return true, darwinLibraryValidationReason(hostBinary, true), nil
	}
	return false, darwinLibraryValidationReason(hostBinary, false), nil
}

// darwinEntitlementBool walks data (an entitlements plist, as codesign
// -d --entitlements :- dumps it) looking for <key>key</key> immediately
// followed by a boolean value element (<true/> or <false/>), and reports
// which boolean it found. present is false, with no error, when the plist
// parses cleanly but never contains key at all — a real, answered "this
// entitlement was not asked for". err is returned only when the XML
// itself will not parse, or when key IS found but its value is not a
// plain boolean (neither of which this generator, or any real
// entitlements plist this task measured, ever produces) — either is
// "could not determine", never "absent", the three-state rule applied to
// a plist walk instead of a stat call.
//
// This is a scoped, hand-rolled walk over encoding/xml's token stream,
// not a general plist-to-Go-value decoder: entitlements plists are flat
// key/value dictionaries in practice, and this function only ever needs
// to answer ONE key's own boolean value, so it tracks exactly one bit of
// state (did the immediately-preceding <key> match) rather than building
// a full tree. Important 1 of this task's own review is why this exists
// at all: a bytes.Contains substring match over the dumped plist cannot
// distinguish `<key>...</key><true/>` from `<key>...</key><false/>` —
// both contain the key's own name — and a plist explicitly switching the
// exception OFF (the ordinary shape when an operator or a prior build
// listed the entitlement and then disabled it) was read as "carries the
// entitlement" regardless of which boolean followed it.
func darwinEntitlementBool(data []byte, key string) (present, value bool, err error) {
	// ONE reader, in persist_entitlement_pure.go, so the conformance vectors
	// can reach it on every platform.
	return darwinEntitlementBoolFrom(data, key)
}

// locate answers, without writing anything, "would an apply with these
// params work" AND "is the name it would use already taken" — the same
// contract dllProxyFamily.locate documents (persist_apply_dllproxy_windows.go),
// with the one difference spec §8.4 names by name: on macOS, Feasible
// requires hostAllowsForeignLibraries' own entitlement answer — spec
// §8.4's own point, and this family's reason to exist as its own task —
// IN ADDITION TO the ordinary directory-writability question every other
// family's locate already asks (dirCreatable, folded into
// locateDylibProxyDiscrete/locateDylibProxySlot below, Important 2 of
// this task's own review). "Not a permission question" names which
// condition macOS adds on top of writability, not a licence to drop
// writability: a writable directory a Hardened-Runtime host will still
// refuse to load from is not feasible, and a correctly-entitled host
// whose target directory is not writable is not feasible either — both
// are real refusals this probe must report, and dropping either one
// lets locate forecast success where apply refuses, the exact anti-
// goal-3 shape this task exists to close.
func (f dylibProxyFamily) locate(params map[string]string) (locateResult, error) {
	position := params["position"]
	hostBinary := params["host-binary"]
	if position == "" {
		return locateResult{Reason: "dylib-proxy: position is required"}, nil
	}
	if hostBinary == "" {
		return locateResult{Reason: "dylib-proxy: host-binary is required"}, nil
	}
	position = filepath.Clean(position)
	hostBinary = filepath.Clean(hostBinary)
	// Mirrors apply's own refusal (apply, above): a position the host
	// binary cannot load from can never work, whichever key is asked, so
	// locate reports that structural fact — in apply's own words, so the
	// forecast and the refusal cannot drift — rather than going on to ask
	// the entitlement question about a position apply would refuse
	// anyway.
	if reason := requireDylibProxyPositionIsLoadable(position, hostBinary); reason != "" {
		return locateResult{Reason: reason}, nil
	}

	allowed, entReason, entErr := hostAllowsForeignLibraries(hostBinary)
	if entErr != nil {
		// TestDylibProxyLocateInfeasibleWhenTheEntitlementsCouldNotBeRead
		// and TestDylibProxyLocateReasonNamesTheEntitlementItLookedFor
		// both pin this branch: unreadable
		// entitlements are refused exactly like a confirmed "Library
		// Validation enforced" answer (Feasible stays false, never
		// true), but the REASON text is built here rather than reused
		// from hostAllowsForeignLibraries's own two normal-path
		// strings, because it must say BOTH that the check could not
		// run AND which entitlement it was looking for —
		// TestDylibProxyLocateReasonNamesTheEntitlementItLookedFor's own
		// requirement does not stop at the two answered cases.
		return locateResult{Reason: fmt.Sprintf(
			"dylib-proxy: could not determine whether %s carries %s — unreadable entitlements are "+
				"refused exactly like Library Validation being enforced, never read as feasible, "+
				"because the wrong direction of error here is reporting a position dyld will "+
				"actually refuse: %v", hostBinary, disableLibraryValidationEntitlement, entErr)}, nil
	}
	if !allowed {
		return locateResult{Reason: entReason}, nil
	}

	switch f.kind {
	case persistwire.KindDiscrete:
		if problem := locateDylibProxyLibraryProblem(params, hostBinary, ""); problem != "" {
			return locateResult{Reason: problem}, nil
		}
		return locateDylibProxyDiscrete(position, entReason), nil
	case persistwire.KindSlot:
		genuine := params["genuine"]
		suffix := params["backup-suffix"]
		if genuine == "" {
			return locateResult{Reason: "dylib-proxy-slot: genuine is required"}, nil
		}
		if suffix == "" {
			return locateResult{Reason: "dylib-proxy-slot: backup-suffix is required"}, nil
		}
		if strings.ContainsAny(suffix, "/") {
			// Mirrors apply's own refusal on the identical check.
			return locateResult{Reason: fmt.Sprintf(
				"dylib-proxy-slot: backup-suffix %q is not a safe suffix (contains a path separator)", suffix)}, nil
		}
		genuine = filepath.Clean(genuine)
		if problem := locateDylibProxyLibraryProblem(params, hostBinary, genuine+suffix); problem != "" {
			return locateResult{Reason: problem}, nil
		}
		return locateDylibProxySlot(position, genuine, suffix, entReason), nil
	default:
		return locateResult{Reason: fmt.Sprintf("dylib-proxy: unknown artefact kind %q", f.kind)}, nil
	}
}

// locateDylibProxyLibraryProblem is the locate-side half of
// inspectDylibProxyLibrary's three-state split, and the asymmetry with
// apply is deliberate rather than an oversight.
//
// A library that was READ and genuinely disagrees with this install — the
// wrong architecture, a re-export naming a name this install will never
// create, a payload it was not built with — is a refusal apply will make,
// so locate must report it rather than forecast a success that cannot
// happen (anti-goal 3, the shape this family's whole locate exists to
// avoid).
//
// A library that could not be read AT ALL is treated as no answer here,
// not as an infeasible verdict: `library` names a file the operator
// stages onto the target BY HAND (spec: "the planting is a separate,
// explicitly operator-initiated act"), and probing feasibility before
// doing that is the ordinary order of work. Reporting infeasible for a
// file that is not there yet would make locate refuse every install it
// is asked about first, which is noise rather than honesty. apply makes
// the opposite call on the same fact for the opposite reason: it is about
// to copy those bytes over a third party's library and must not do that
// blind. An empty `library` param is likewise not locate's question —
// apply refuses it by name, before this inspection runs.
func locateDylibProxyLibraryProblem(params map[string]string, hostBinary, backup string) string {
	library := params["library"]
	if library == "" {
		return ""
	}
	problem, readable := inspectDylibProxyLibrary(library, hostBinary, params["payload"], backup)
	if !readable {
		return ""
	}
	return problem
}

// locateDylibProxyDiscrete is the phantom-position row: spec §8.4's weak
// case, where a missing LC_LOAD_WEAK_DYLIB is skipped silently by dyld —
// the generator's own ModeStub does not even consult a genuine library
// for this reason (pkg/proxylib/darwin.go's BuildDarwin, the Mode
// switch). Occupied answers about position itself, because the discrete
// key only ever installs where nothing already exists
// (applyDylibProxyDiscrete's own refusal) — the identical split
// locateDllProxyDiscrete makes for the identical reason.
//
// Feasible is the AND of two independent facts, Important 2 of this
// task's own review: the entitlement gate already answered by locate
// above (entReason is that gate's OWN reason string, carried forward so
// TestDylibProxyLocateReasonNamesTheEntitlementItLookedFor's own
// requirement — every locate Reason names the entitlement, not only the
// infeasible ones — holds for the feasible case too) is necessary but
// NOT sufficient: apply still has to WRITE a brand-new file at position,
// and dirCreatable(filepath.Dir(position)) is the same writability
// question locateDllProxyDiscrete's own windowsDirCreatable asks, and
// this package's own persist_probe_darwin.go already asks with this
// exact helper (dirCreatable, persist_access_unix.go — compiled on
// darwin because that file is //go:build !windows, not windows-only).
// Dropping this half of the AND was the defect the review found: the
// realistic common case for this family — a position inside a root-
// owned /Applications/X.app/Contents/MacOS — is exactly the unwritable
// one, and reporting Feasible: true for it is locate forecasting success
// where apply refuses, the exact failure this whole family exists to
// avoid.
//
// Reason names WHICH of the two conditions is the reason for a false
// Feasible, rather than a single collapsed sentence: entReason always
// comes first (so the entitlement is named in every outcome), and the
// writability half is appended as its own clause.
func locateDylibProxyDiscrete(position, entReason string) locateResult {
	writable := dirCreatable(filepath.Dir(position))
	feasible := writable
	reason := entReason
	if writable {
		reason += "; a missing LC_LOAD_WEAK_DYLIB is skipped silently by dyld, so nothing at " +
			"position was ever required by the host before now; there is nothing to break — a " +
			"planted file cannot crash something that was already tolerated as absent"
	} else {
		reason += "; dylib-proxy location not writable"
	}

	switch outcome, serr := statPathOutcome(position); outcome {
	case statPresent:
		return locateResult{Feasible: feasible, Occupied: true, Reason: withOccupiedLocator(true, position, reason)}
	case statUnknown:
		return locateResult{Feasible: feasible, Occupied: true, Reason: fmt.Sprintf(
			"%s; could not determine occupancy, refusing conservatively: %v", reason, serr)}
	default: // statAbsent
		return locateResult{Feasible: feasible, Occupied: false, Reason: reason}
	}
}

// locateDylibProxySlot is the replacement row: occupancy is asked of the
// BACKUP name (genuine + suffix), never of position — position being
// occupied by the genuine library is this row's own precondition, not the
// fact Occupied exists to report (mirrors locateDllProxySlot's identical
// reasoning for the identical reason). A genuine library that is not
// there at all, or not confirmably there, is a DIFFERENT problem
// (applyDylibProxySlot would refuse outright before it ever reaches the
// backup-name question), so those two cases are reported as infeasible
// here rather than folded into the backup's own occupancy answer, which
// they are not about — and they are reported WITHOUT entReason, since
// they are not about the entitlement at all, only about genuine's own
// presence.
//
// Feasible is the identical AND locateDylibProxyDiscrete computes —
// entitlement allowed AND dirCreatable(filepath.Dir(position)) — for the
// identical reason (Important 2): apply's own final step here is still a
// WRITE to position (applyDylibProxySlot's last copyFileContents call),
// so an unwritable directory refuses here exactly as it does for the
// discrete row, regardless of how the entitlement question answered.
//
// Beyond that, this row's Reason must carry both entReason
// (TestDylibProxyLocateReasonNamesTheEntitlementItLookedFor's own
// requirement, exactly as locateDylibProxyDiscrete carries it) and
// spec gap 5 in words: installing the proxy here means a NEW file lands
// at position, inside whatever directory that is — and when that
// directory sits inside a signed .app bundle, writing there breaks the
// bundle's own code-signing seal. Whether a broken seal matters for an
// app that is already past Gatekeeper and running on the target host is
// NOT a question this lab can settle: that would need a real notarized
// app, a real Gatekeeper re-evaluation path, and a real target host, none
// of which exist here. The honest reason states the open question rather
// than guessing a confident answer dressed as a finding — the brief's own
// words for exactly this failure mode, and exactly the three-state
// discipline this whole file holds everywhere else, now applied to a
// question that has no measurement available to answer it at all, rather
// than one this code merely failed to check.
func locateDylibProxySlot(position, genuine, suffix, entReason string) locateResult {
	if !dylibProxySamePath(genuine, position) {
		return locateResult{Reason: fmt.Sprintf(
			"dylib-proxy-slot: genuine %s is not at position %s; the replace case can only move aside "+
				"a library it finds exactly where the proxy is about to go", genuine, position)}
	}

	switch outcome, serr := statPathOutcome(genuine); outcome {
	case statAbsent:
		return locateResult{Reason: fmt.Sprintf(
			"dylib-proxy-slot: genuine library %s does not exist, nothing to move aside", genuine)}
	case statUnknown:
		return locateResult{Reason: fmt.Sprintf(
			"dylib-proxy-slot: could not confirm genuine library %s is present, refusing: %v", genuine, serr)}
	}

	writable := dirCreatable(filepath.Dir(position))
	feasible := writable
	reason := fmt.Sprintf("%s; dylib-proxy-slot: writing the proxy at %s breaks the signed .app "+
		"bundle's own seal, if %s sits inside one — whether that matters for an app already past "+
		"Gatekeeper on the target host is not established and cannot be settled in this lab; this "+
		"reason states the open question rather than guessing an answer to it", entReason, position, position)
	if !writable {
		reason += "; dylib-proxy-slot location not writable"
	}

	backup := genuine + suffix
	switch outcome, serr := statPathOutcome(backup); outcome {
	case statPresent:
		return locateResult{Feasible: feasible, Occupied: true, Reason: withOccupiedLocator(true, backup, reason)}
	case statUnknown:
		return locateResult{Feasible: feasible, Occupied: true, Reason: fmt.Sprintf(
			"%s; could not determine whether backup name %s is free, refusing conservatively: %v", reason, backup, serr)}
	default: // statAbsent: the backup name is free
		return locateResult{Feasible: feasible, Occupied: false, Reason: reason}
	}
}

// dylibProxyMarkerSection is persistwire.ProxyMarkerSection under this
// family's own, locally-scoped name — dllProxyFamily's identical alias
// (persist_apply_dllproxy_windows.go), for the identical reason: aliasing
// rather than hardcoding ".rdmark" a second time keeps this file from
// becoming a second place that string could drift from the one
// persistwire (and the generator, pkg/proxylib/darwin.go) already define.
//
// On Mach-O this names a SECTION, not a segment — pkg/proxylib/csrc/
// stub_darwin.c's own doc comment is explicit that the segment half
// ("__DATA") is decided THERE, never derived from persistwire, because a
// PE section and a Mach-O section are not the same kind of thing.
// debug/macho's own File.Section(name) resolves by the section name
// alone, independent of which segment holds it — confirmed directly
// against this exact section by pkg/proxylib/darwin_test.go's own
// TestBuildDarwinStampsTheEngagementMarkerIntoItsOwnSection, which looks
// it up the identical way readDylibProxyMarker does below — so this file
// never needs to know, or spell, "__DATA" itself.
const dylibProxyMarkerSection = persistwire.ProxyMarkerSection

// readDylibProxyMarker is readDllProxyMarker's Mach-O counterpart: the
// same three-state discipline (a missing section is an honest "no marker
// here" — a third party's library, or ours from before a marker existed —
// never a failure; a file that will not even OPEN as Mach-O at all is a
// DIFFERENT fact, returned as a non-nil error, never folded into an empty
// marker).
//
// Thin files only: macho.Open refuses a fat (universal) binary outright,
// and that is a deliberate, scoped gap here rather than an oversight —
// see scan's own doc comment for the full accounting, but in short: it is
// not a hole for finding OUR OWN artefacts (BuildDarwin's own doc comment
// says it "builds exactly one proxy for exactly one architecture",
// meaning our own proxy is always thin), only for describing a third
// party's fat library, which never carries our marker section regardless
// of whether this function can open it at all.
func readDylibProxyMarker(path string) (string, error) {
	f, err := macho.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	sec := f.Section(dylibProxyMarkerSection)
	if sec == nil {
		return "", nil
	}
	data, err := sec.Data()
	if err != nil {
		return "", fmt.Errorf("reading the %s section: %w", dylibProxyMarkerSection, err)
	}
	// TrimRight, not TrimSpace: mirrors readDllProxyMarker's identical
	// choice for the identical reason — the real stub (stub_darwin.c)
	// stores the marker as a C string literal, which carries a trailing
	// NUL plus whatever zero-padding the linker's own section alignment
	// added, and a marker containing leading/trailing ASCII whitespace
	// must survive unaltered.
	return string(bytes.TrimRight(data, "\x00")), nil
}

// darwinLaunchdPlistDirs is scan's own bounded set — see scan's doc
// comment for the full justification and what it costs. $HOME is read via
// os.UserHomeDir, matching persist_probe_darwin.go's own probeAll (the
// established precedent in this package for this exact triad of
// directories), and the user directory is simply OMITTED, not refused,
// when $HOME cannot be determined: unlike shellProfilePath's outright
// refusal (that family NEEDS $HOME to know its own single target), scan
// sweeps several independent locations, and losing one of three because
// this process has no $HOME is a smaller, more honest degradation than
// failing the whole sweep over it.
func darwinLaunchdPlistDirs() []string {
	dirs := []string{"/Library/LaunchAgents", "/Library/LaunchDaemons"}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		dirs = append([]string{filepath.Join(home, "Library", "LaunchAgents")}, dirs...)
	}
	return dirs
}

// darwinBinaryPlistMagic is the 8-byte signature every binary-format
// property list begins with (Apple's own "bplist00" magic,
// CFBinaryPList.h). scan uses it to tell "this plist is a format this
// scan does not parse" apart from "this plist has no Program/
// ProgramArguments key at all" — two different facts the simple pattern
// match below cannot otherwise distinguish, and the three-state rule
// says the first must surface as a named problem, never as a silent,
// confident "no Program here".

// darwinPlistProgramRe and darwinPlistProgramArgumentsRe recover a
// launchd job's own launched executable from an XML-format plist, by
// PATTERN rather than by a real plist parser — the same "recoverable by
// shape alone" choice markerTagRe and unitDescriptionRe already make
// elsewhere in this package (persist_apply.go), for the identical reason:
// a real plist decoder is more machinery than this one question needs,
// and this scan only ever READS a third party's plist, never writes one,
// so there is no adversarial input of this family's own to defend
// against the way, say, refuseUnitFieldInjection must.
//
// Program is preferred over ProgramArguments when a job declares both,
// matching launchd's own precedence (Apple's launchd.plist(5): Program
// names the executable directly; ProgramArguments[0] is used as the
// executable ONLY when Program is absent) — see darwinPlistProgramPath.

// darwinPlistProgramPath is darwinPlistProgramRe/darwinPlistProgramArgumentsRe's
// shared entry point. ok is false when NEITHER pattern matches — either a
// plist legitimately not shaped around launching a program at all (a
// WatchPaths-only job, say), or one written in a shape this scan's
// simple pattern does not recognise. scan's own doc comment states that
// second case as a real, documented miss, never silently treated as the
// first.

// scan enumerates the three launchd job directories macOS keeps OUTSIDE
// its SIP-protected /System hierarchy — $HOME/Library/LaunchAgents,
// /Library/LaunchAgents, /Library/LaunchDaemons (the same three
// persist_probe_darwin.go's own probeAll already names, for apply's own
// feasibility probe) — reads the Program each job launches out of every
// plist found directly in them, and marker-matches every .dylib sitting
// directly in each PROGRAM's own directory.
//
// WHY THIS SET: a dylib-proxy or dylib-proxy-slot install only
// accomplishes persistence if dyld loads it because something ELSE
// launches automatically, and discover.go's own model is explicit and
// structural about what it can recover: Ownership is "discover's verdict
// on one artefact found at a CATALOGUE-KNOWN POSITION". This family's own
// position is host-specific — it arrives from a pkg/recon/dylib.go
// finding, never from the catalogue — so, exactly as spec §8.5 resolves
// for dll-proxy's own trigger-derived directories, the catalogue-known
// set here is "wherever a launchd job's own Program path points": a
// proxy sitting anywhere else was never going to be loaded by anything
// autostarted, so it is not persistence and this scan has no reason to
// look there.
//
// /System/Library/LaunchAgents and /System/Library/LaunchDaemons are
// deliberately EXCLUDED, on purpose rather than by oversight: they are
// SIP-protected (apply could never write a proxy beside one of their own
// targets in the first place — apply's own loadable-directory check
// would still have to pass, and the write itself cannot), their jobs are
// overwhelmingly Apple's own first-party binaries, and — measured
// directly against this console's own /Library/LaunchAgents and
// /Library/LaunchDaemons (this family's chosen set) — every third-party
// plist found there was XML-format, while Apple's own system job plists
// are frequently BINARY-format, which this scan does not parse at all
// (see below); walking that tree would mostly trade real signal for
// noise this scan cannot read anyway.
//
// WHAT THIS DOES NOT FIND, STATED PLAINLY (spec §8.5): this is NOT a
// complete sweep of every place a Mach-O proxy could be loaded from.
//
//   - A binary-format plist's own Program path is not read at all: this
//     scan recognises XML plists only, by a simple pattern match, not a
//     real plist decoder, and a binary-format plist (Apple's "bplist00"
//     magic) is reported as a named problem, never silently treated as
//     "no Program here".
//   - An XML plist that carries a Program/ProgramArguments key in a shape
//     this scan's own simple pattern does not recognise — unusual
//     whitespace, everything on one line — is reported as a named
//     problem too (this scan can tell the key is THERE by a looser
//     substring check, even when it cannot extract its value): a plist
//     this scan could not read is not the same fact as one that
//     genuinely launches nothing, and collapsing the two was Important 3
//     of this task's own review. Only a plist with NEITHER key at all
//     (a WatchPaths-only job, say) is read as a genuine, silent absence.
//   - A Program/ProgramArguments value that is a WRAPPER or INTERPRETER
//     invocation — `ProgramArguments: ["/bin/sh", "-c", "the real
//     command"]`, or `["/usr/bin/python3", "job.py"]` — resolves this
//     scan to /bin or /usr/bin, never to the wrapped application's own
//     directory, which is where `apply` could legitimately have
//     installed a proxy. This scan has no shell-command or interpreter-
//     argument parser, and inventing one to peer through an arbitrary
//     "-c" string is well beyond a bounded sweep's job.
//   - Login Items (System Events, SMAppService) and other GUI-level
//     autostart mechanisms that launch something WITHOUT a launchd
//     plist on disk at all are entirely outside this sweep — the same
//     category gap persist_probe_darwin.go's own "login-items" probe
//     already names for apply.
//   - Same extension boundary as dll-proxy's own scan: only
//     .dylib-suffixed entries are opened; dyld resolves a dylib by name,
//     not extension, so a proxy this family itself installed under a
//     different suffix is invisible here too.
//   - Only the directory DIRECTLY holding the launched Program is
//     swept, never recursively — and since the final review's Important
//     3 that is a WIDER hole than it was, stated rather than left to be
//     inferred: apply now accepts a position in ANY directory the host
//     binary's own LC_RPATH set resolves to
//     (requireDylibProxyPositionIsLoadable), so a proxy this family
//     installed into, say, Foo.app/Contents/Frameworks/ — the Electron
//     and plugin-app shape that is the headline case for this whole
//     family — is NOT found by this sweep, which only looks beside the
//     launched Program itself. Closing it means reading the launched
//     program's own rpaths here too, the same walk apply now does; that
//     is a real and now larger gap in the ledger-less recovery path,
//     and the ledger is still the honest mitigation.
//
// discover is the ledger-less recovery path, and for this family —
// exactly as for dll-proxy — it recovers LESS than it does for
// systemd-unit; that is a real hole and the honest mitigation is the
// ledger itself. The card shows whatever discover returns verbatim, so
// nothing here is overclaimed to the operator.
//
// ONLY MARKED LIBRARIES ARE EMITTED, the same filter dllProxyFamily.scan
// now applies for the same reason (final review Important 2 — see that
// function's own doc comment for the full accounting). It matters less
// here, because this sweep is already bounded to the directories of
// launchd-launched programs rather than host-wide, but the two halves of
// the reasoning hold on both platforms: an unmarked .dylib beside an
// autostarted binary is a directory listing rather than a finding, and
// reporting it doubled every row once the two registered keys were both
// asked. What it costs is identical too: a proxy of ours carrying no
// marker is recoverable through the ledger and only through the ledger.
func (dylibProxyFamily) scan() ([]scanHit, error) {
	var problems []string
	targetDirs := map[string]bool{}

	for _, dir := range darwinLaunchdPlistDirs() {
		entries, err := os.ReadDir(dir)
		if err != nil {
			if !os.IsNotExist(err) {
				// A directory this family named but could not read is
				// NOT the same fact as "nothing here" — the three-state
				// rule this plan's reviews keep finding collapsed
				// somewhere fresh, this time for a launchd directory.
				problems = append(problems, fmt.Sprintf("%s: %v", dir, err))
			}
			continue
		}
		for _, e := range entries {
			if e.IsDir() || !strings.EqualFold(filepath.Ext(e.Name()), ".plist") {
				continue
			}
			path := filepath.Join(dir, e.Name())
			data, rerr := os.ReadFile(path)
			switch {
			case rerr == nil:
			case os.IsNotExist(rerr):
				// Listed by ReadDir a moment ago, gone by the time this
				// reached it — nothing left to read a Program path out
				// of.
				continue
			default:
				problems = append(problems, fmt.Sprintf("%s: %v", path, rerr))
				continue
			}
			if isDarwinBinaryPlist(data) {
				problems = append(problems, fmt.Sprintf(
					"%s: binary-format plist, not parsed by this scan (see its own doc comment)", path))
				continue
			}
			program, ok := darwinPlistProgramPath(data)
			switch {
			case ok && program != "" && filepath.IsAbs(program):
				targetDirs[filepath.Dir(program)] = true
			case ok:
				// darwinPlistProgramPath matched an EMPTY <string></string>
				// (filepath.Dir("") == ".", which would silently sweep
				// this PROCESS's own working directory, not the host's)
				// or a non-absolute Program — launchd itself requires an
				// absolute path (launchd.plist(5)), so a relative one is
				// not a value this scan can safely resolve into a
				// directory at all. Either way this is a malformed
				// VALUE for a key that WAS found, not "no Program here"
				// — a different fact from the case below, and one this
				// scan cannot act on, so it is a problem, never a
				// silent miss.
				problems = append(problems, fmt.Sprintf(
					"%s: Program/ProgramArguments resolved to %q, not a usable absolute path", path, program))
			case bytes.Contains(data, []byte("<key>Program")):
				// "<key>Program" (no closing ">" or "</key>") is a
				// deliberate PREFIX match: it catches "<key>Program</key>"
				// AND "<key>ProgramArguments</key>" with the one
				// substring check, because "Program" is a literal
				// prefix of "ProgramArguments" — this is Important 3's
				// own fix. The regex found no USABLE value for either
				// key, but a Program-shaped key IS present in this
				// plist — darwinPlistProgramPath's own doc comment
				// names this exact gap: a plist written in a shape its
				// simple pattern does not recognise is a DIFFERENT fact
				// than a plist that genuinely launches nothing (a
				// WatchPaths-only job, say), and the three-state rule
				// this plan's reviews have found collapsed in every
				// task so far says the first must surface as a named
				// problem, never be read as the second.
				problems = append(problems, fmt.Sprintf(
					"%s: carries a Program/ProgramArguments key in a shape this scan's pattern "+
						"match did not recognise", path))
			default:
				// Genuinely no Program/ProgramArguments key at all — an
				// honest absence (a WatchPaths-only job, a
				// LaunchEvents-only job, or similar), not a problem.
			}

		}
	}

	// Sorted for a deterministic hit order — scan's own caller
	// (persistScanVerb, persist_apply.go) renders hits in the order this
	// slice provides, and a map's own iteration order is not that.
	dirs := make([]string, 0, len(targetDirs))
	for d := range targetDirs {
		dirs = append(dirs, d)
	}
	sort.Strings(dirs)

	var hits []scanHit
	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			if !os.IsNotExist(err) {
				problems = append(problems, fmt.Sprintf("%s: %v", dir, err))
			}
			continue
		}
		for _, e := range entries {
			if e.IsDir() || !strings.EqualFold(filepath.Ext(e.Name()), ".dylib") {
				continue
			}
			path := filepath.Join(dir, e.Name())
			marker, merr := readDylibProxyMarker(path)
			switch {
			case merr == nil:
				// marker may legitimately be "" — no section at all, a
				// third party's library or ours before a marker
				// existed. An honest absence, and not a hit: see this
				// function's own doc comment for what that costs.
				if marker != "" {
					hits = append(hits, scanHit{Locator: path, Marker: marker})
				}
			case os.IsNotExist(merr):
				// Listed by ReadDir a moment ago, gone by the time this
				// reached it — nothing left at this locator at all.
			default:
				// Unreadable, locked, or not well-formed Mach-O at
				// all: this file is NOT "a file without a marker" (an
				// absence) — it is a file this probe could not read,
				// a different fact, folded into problems the same way
				// dllProxyFamily's own scan already does for an
				// unreadable PE. Not emitted as a marker-less hit
				// either; the path travels in the problem text.
				problems = append(problems, fmt.Sprintf("%s: %v", path, merr))
			}
		}
	}
	if len(problems) > 0 {
		// R48: a partially failed sweep must not lose what it found —
		// hits and problems travel together, never one at the cost of
		// the other.
		return hits, fmt.Errorf("%s", strings.Join(problems, "; "))
	}
	return hits, nil
}
