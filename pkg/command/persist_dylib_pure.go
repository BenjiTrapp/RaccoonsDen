package command

// The dylib-proxy family's PURE layer: path cleaning, the backup check, the
// previous-value codec, and the Mach-O reading.
//
// WHY IT IS NOT BEHIND //go:build darwin WITH THE REST OF THE FAMILY. None of it
// needs a macOS API — `debug/macho` parses bytes and is in Go's standard library
// on every platform — and a declaration behind a build tag can only be checked
// on its own platform. The conformance vectors could not carry any of this, so a
// second implementation's Mach-O reading would be argued about rather than
// checked. The family itself, which needs codesign, launchctl and the
// filesystem, stays in persist_apply_dylibproxy_darwin.go.
//
// THE QUESTION THIS LAYER ANSWERS is whether a host binary can load a library
// from a given directory: its own, plus every LC_RPATH it carries with
// @executable_path and @loader_path expanded. Everything here exists to make
// that answer either right or a REFUSAL — never a guess.

import (
	"bytes"
	"debug/macho"
	"fmt"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"internal/sync-mesh/pkg/persistwire"
)

// persistwireDarwinForwardPrefix is dyld's resolution placeholder, named here so
// the vectors can record it without importing the constant's own package twice.
const persistwireDarwinForwardPrefix = persistwire.DarwinForwardPrefix

// dylibProxyRpathCmdValue is LC_RPATH, with the same LC_REQ_DYLD high bit.
const dylibProxyRpathCmdValue = 0x8000001c

// dylibProxyReexportCmdValue is LC_REEXPORT_DYLIB. The high bit is LC_REQ_DYLD
// and is part of the value, not a flag to mask off.
const dylibProxyReexportCmdValue = 0x8000001f

// dylibProxyFacts is what one host binary's load commands say, for the two
// commands this family reads.
type dylibProxyFacts struct {
	rpaths    []string
	reexports []string
}

// dylibProxyFactsForVectors reads every slice's LC_RPATH and LC_REEXPORT_DYLIB.
//
// EVERY SLICE, deliberately: a universal binary's rpaths can differ per
// architecture, and a position only one slice can load from is one the family
// must know about.
func dylibProxyFactsForVectors(path string) (dylibProxyFacts, error) {
	collect := func(f *macho.File) (dylibProxyFacts, error) {
		var out dylibProxyFacts
		for _, l := range f.Loads {
			if rp, ok := l.(*macho.Rpath); ok {
				out.rpaths = append(out.rpaths, rp.Path)
				continue
			}
			lb, ok := l.(macho.LoadBytes)
			if !ok {
				continue
			}
			raw := lb.Raw()
			if len(raw) < 12 || f.ByteOrder.Uint32(raw[0:4]) != dylibProxyReexportCmdValue {
				continue
			}
			off := f.ByteOrder.Uint32(raw[8:12])
			if int(off) >= len(raw) {
				return out, fmt.Errorf("an LC_REEXPORT_DYLIB load command (%d bytes) could not "+
					"be decoded — its name offset falls outside the command itself", len(raw))
			}
			name := raw[off:]
			if i := bytes.IndexByte(name, 0); i >= 0 {
				name = name[:i]
			}
			out.reexports = append(out.reexports, string(name))
		}
		return out, nil
	}

	if ff, err := macho.OpenFat(path); err == nil {
		defer ff.Close()
		var all dylibProxyFacts
		for _, a := range ff.Arches {
			one, cerr := collect(a.File)
			all.rpaths = append(all.rpaths, one.rpaths...)
			all.reexports = append(all.reexports, one.reexports...)
			if cerr != nil {
				return all, cerr
			}
		}
		return all, nil
	}
	f, err := macho.Open(path)
	if err != nil {
		return dylibProxyFacts{}, fmt.Errorf("%s is not a Mach-O file this family can read: %w",
			path, err)
	}
	defer f.Close()
	return collect(f)
}

// dylibProxyCpuNameFromType names an architecture in GO's vocabulary, from the
// raw cputype — so the vectors can carry a type no host here happens to have.
//
// ONLY amd64 AND arm64 ARE NAMED. A slice this family does not recognise
// contributes nothing rather than an invented name, and a file with no
// recognised slice is an error rather than an empty answer.
func dylibProxyCpuNameFromType(cputype uint32) string {
	switch macho.Cpu(cputype) {
	case macho.CpuAmd64:
		return "amd64"
	case macho.CpuArm64:
		return "arm64"
	}
	return ""
}

// dylibProxySearchDirsFrom is the pure half of dylibProxyHostSearchDirs: every
// directory a host can load from, given its own directory and its rpaths.
//
// A RELATIVE RPATH IS SKIPPED, NOT GUESSED AT — it resolves against the
// process's own working directory at launch, which this family cannot know. So
// is one that still carries an `@` token after expansion (`@rpath/...`), which
// dyld resolves against OTHER rpaths. The skipped ones are RETURNED rather than
// dropped, so a refusal can say how much it could not see.
//
// The result is SORTED, because it is reported to an operator and a stable list
// is one they can compare between hosts.
func dylibProxySearchDirsFrom(hostDir string, rpaths []string) (dirs, skipped []string) {
	seen := map[string]bool{hostDir: true}
	dirs = []string{hostDir}
	for _, rp := range rpaths {
		if !strings.HasPrefix(rp, "@") && !filepath.IsAbs(rp) {
			skipped = append(skipped, rp)
			continue
		}
		expanded := strings.ReplaceAll(rp, "@executable_path", hostDir)
		expanded = strings.ReplaceAll(expanded, "@loader_path", hostDir)
		if strings.Contains(expanded, "@") {
			skipped = append(skipped, rp)
			continue
		}
		expanded = filepath.Clean(expanded)
		if !filepath.IsAbs(expanded) {
			skipped = append(skipped, rp)
			continue
		}
		if !seen[expanded] {
			seen[expanded] = true
			dirs = append(dirs, expanded)
		}
	}
	sort.Strings(dirs)
	return dirs, skipped
}

// dylibProxyLoadableReasonFrom is the pure half of
// requireDylibProxyPositionIsLoadable: why a position is not somewhere the host
// can load from, or the empty string when it is.
//
// The empty string is how this says YES, which is worth stating because an
// empty reason reads like a missing one.
func dylibProxyLoadableReasonFrom(position, hostBinary, hostDir string, rpaths []string) string {
	dirs, skipped := dylibProxySearchDirsFrom(hostDir, rpaths)
	posDir := filepath.Dir(filepath.Clean(position))
	for _, d := range dirs {
		if d == posDir {
			return ""
		}
	}
	reason := fmt.Sprintf("dylib-proxy: position %s is not in any directory host-binary %s can "+
		"load from — it declares %v (its own directory, plus every LC_RPATH it carries, with "+
		"@executable_path/@loader_path expanded)", position, hostBinary, dirs)
	if len(skipped) > 0 {
		reason += fmt.Sprintf("; %d LC_RPATH entr(ies) could not be resolved and were not "+
			"guessed at: %v (a relative rpath resolves against the process's own working "+
			"directory, which this family cannot know)", len(skipped), skipped)
	}
	return reason
}

// dylibProxyPrevSepValue separates a slot artefact's two previous fields.
//
// A NUL is safe here for the same reason it is in the shell-profile family: the
// two fields are a PATH and a hex digest, and neither can contain one.
const dylibProxyPrevSepValue = "\x00"

// dylibProxyDecodePrevious is strict about shape — exactly two parts — for the
// same reason the artefact decoder is: acting on a half-understood descriptor
// here MOVES A FILE BACK over another.
func dylibProxyDecodePrevious(s string) (backup, sha string, err error) {
	parts := strings.SplitN(s, dylibProxyPrevSepValue, 2)
	if len(parts) != 2 {
		return "", "", fmt.Errorf("dylib-proxy-slot: previous value is not in the expected shape")
	}
	return parts[0], parts[1], nil
}

// dylibProxyBackupIsSuffixOf reports whether backup is locator plus a suffix,
// and nothing else.
//
// THIS IS WHAT STOPS A FORGED DESCRIPTOR FROM MOVING AN ARBITRARY FILE over the
// library. revert restores the backup by renaming it ONTO the locator, so a
// `previous` naming any other path would overwrite the library with somebody
// else's file. The suffix may not contain a separator, so a traversal cannot
// hide in one.
func dylibProxyBackupIsSuffixOf(backup, locator string) bool {
	if len(backup) <= len(locator) {
		return false
	}
	if backup[:len(locator)] != locator {
		return false
	}
	return !strings.ContainsAny(backup[len(locator):], "/")
}

// dylibProxyMachinesFor names every architecture in a Mach-O file.
//
// Also unconstrained, for the same reason as the rest of this file: debug/macho
// reads bytes, and a Mach-O copied onto a Linux host reads identically — which
// is what lets the lab check this too.
func dylibProxyMachinesFor(path string) ([]string, error) {
	if ff, err := macho.OpenFat(path); err == nil {
		defer ff.Close()
		var out []string
		for _, a := range ff.Arches {
			if name := dylibProxyCpuNameFromType(uint32(a.Cpu)); name != "" {
				out = append(out, name)
			}
			a.Close()
		}
		if len(out) == 0 {
			return nil, fmt.Errorf("%s is a universal binary whose slices report no architecture "+
				"this family recognises", path)
		}
		return out, nil
	}
	f, err := macho.Open(path)
	if err != nil {
		return nil, fmt.Errorf("%s is not a Mach-O file this family can read: %w", path, err)
	}
	defer f.Close()
	name := dylibProxyCpuNameFromType(uint32(f.Cpu))
	if name == "" {
		return nil, fmt.Errorf("%s reports an unrecognised CPU type 0x%x", path, uint32(f.Cpu))
	}
	return []string{name}, nil
}

// ── The launchd plist reading ───────────────────────────────────────────────
//
// ALSO UNCONSTRAINED, and for the seventh time on this branch the same reason:
// a byte-prefix check and two patterns over XML need no macOS API, and a
// declaration behind a build tag cannot be reached by a conformance vector on
// any other host. The scan that USES these — which reads directories and
// Mach-O sections — stays in the darwin file.

// darwinBinaryPlistMagic is what Apple's binary property list begins with.
var darwinBinaryPlistMagic = []byte("bplist00")

// isDarwinBinaryPlist reports whether this is a binary plist rather than an XML
// one.
//
// DETECTED, NOT PARSED. The binary format is a different reader entirely, and
// the scan reports such a file as a PROBLEM rather than skipping it silently —
// so an operator knows the scan did not cover it.
func isDarwinBinaryPlist(data []byte) bool {
	return bytes.HasPrefix(data, darwinBinaryPlistMagic)
}

// The two shapes a launchd plist names its program in.
//
// `\s` HERE IS GO'S ASCII CLASS, [\t\n\f\r ], which is why the Rust port
// hand-rolls these rather than reaching for its own regex crate: that one's
// `\s` is Unicode-aware and would match a plist indented with a non-breaking
// space, which this does not.
var (
	darwinPlistProgramRe          = regexp.MustCompile(`<key>\s*Program\s*</key>\s*<string>([^<]*)</string>`)
	darwinPlistProgramArgumentsRe = regexp.MustCompile(`<key>\s*ProgramArguments\s*</key>\s*<array>\s*<string>([^<]*)</string>`)
)

// darwinPlistProgramPath is the program a launchd plist starts.
//
// `Program` FIRST, THEN THE FIRST `ProgramArguments` ENTRY, which is launchd's
// own precedence — a plist carrying both and read the other way round would
// send the scan to a different directory.
//
// The second return distinguishes "no such key" from "a key in a shape these
// patterns did not read": the caller reports the latter as a gap in the scan,
// because reporting it as absence would hide one.
func darwinPlistProgramPath(data []byte) (string, bool) {
	if m := darwinPlistProgramRe.FindSubmatch(data); m != nil {
		return string(m[1]), true
	}
	if m := darwinPlistProgramArgumentsRe.FindSubmatch(data); m != nil {
		return string(m[1]), true
	}
	return "", false
}

// ── The library inspection, as a decision over facts ────────────────────────
//
// WHAT THIS CHECKS, AND WHY EVERY ONE OF ITS REFUSALS IS WORTH A SENTENCE. A
// proxy is a library the host program loads instead of one it expected. Get it
// wrong and the host CRASHES — on a machine the operator is trying not to
// disturb, with an artefact already on disk. So the install refuses on seven
// distinct grounds rather than finding out at load time.
//
// WHY IT IS A FUNCTION OF FACTS RATHER THAN OF PATHS. Reading the library and
// the host binary is I/O; deciding what their contents mean is not. Lifting the
// decision out means the conformance vectors can carry combinations no file on
// any host happens to have — a library whose re-export names the wrong backup,
// say — and that a mutation on any branch bites.

// dylibLibraryFacts is everything the inspection decides on.
type dylibLibraryFacts struct {
	Library    string // for the messages
	HostBinary string // for the messages

	// LibMachine is the staged library's architecture in Go's vocabulary, or
	// the empty string when its CPU type is one this family does not recognise.
	LibMachine string
	LibCPUType uint32

	// HostMachines is every architecture the host binary carries.
	HostMachines []string

	// Reexports is every LC_REEXPORT_DYLIB name in the staged library.
	Reexports []string

	// Payload is the path the install claims the library launches, and
	// PayloadInBytes is whether that string appears anywhere in the library's
	// bytes.
	Payload        string
	PayloadInBytes bool

	// Backup is where the genuine library will be renamed to, or the empty
	// string for the discrete case where there is no genuine library at all.
	Backup string
}

// dylibProxyLibraryProblemFrom is why this library must not be installed, or the
// empty string when it may be.
//
// `readable` SAYS WHETHER THE ANSWER IS ABOUT THE LIBRARY OR ABOUT OUR ABILITY
// TO READ IT, which `locate` needs: a library it could not read is not a reason
// to call a position infeasible, while a library it read and found wrong is.
func dylibProxyLibraryProblemFrom(f dylibLibraryFacts) (problem string, readable bool) {
	if f.LibMachine == "" {
		return fmt.Sprintf("dylib-proxy: %s reports an unrecognised CPU type 0x%x, so whether it "+
			"matches %s could not be determined", f.Library, f.LibCPUType, f.HostBinary), false
	}
	matched := false
	for _, m := range f.HostMachines {
		if m == f.LibMachine {
			matched = true
		}
	}
	if !matched {
		return fmt.Sprintf("dylib-proxy: %s is %s but host-binary %s is %s — a wrong-architecture "+
			"proxy is a silent load failure that breaks the host program (spec §8.1 step 2); "+
			"rebuild the proxy against this host binary",
			f.Library, f.LibMachine, f.HostBinary, strings.Join(f.HostMachines, "/")), true
	}

	if f.Backup == "" {
		// THE DISCRETE CASE: nothing exists at the position, so there is no
		// renamed-aside original for a re-export to resolve to. A proxy that
		// forwards would make dyld fail the load of a library the host was
		// previously tolerating as ABSENT — turning a tolerated gap into a
		// crash.
		if len(f.Reexports) != 0 {
			return fmt.Sprintf("dylib-proxy: %s re-exports %v, but this key installs at a position "+
				"where nothing exists — there is no renamed-aside original for a re-export to "+
				"resolve to, so dyld would fail the load of a library the host was previously "+
				"tolerating as absent; build this one with --mode stub",
				f.Library, f.Reexports), true
		}
	} else {
		// THE SLOT CASE: the genuine library is about to be renamed aside, so
		// the proxy MUST forward to its new name or every symbol the host
		// resolves through it disappears.
		want := persistwire.DarwinForwardPrefix + filepath.Base(f.Backup)
		if len(f.Reexports) == 0 {
			return fmt.Sprintf("dylib-proxy-slot: %s carries no LC_REEXPORT_DYLIB at all — it "+
				"forwards nothing, so every symbol the host program resolves through %s would be "+
				"gone the moment the genuine library is renamed aside", f.Library, f.Backup), true
		}
		for _, got := range f.Reexports {
			if got != want {
				return fmt.Sprintf("dylib-proxy-slot: %s re-exports %q, but this install renames "+
					"the genuine library to %s, so the proxy must re-export %q — a proxy forwarding "+
					"to a name nothing will ever create breaks the host program on its next load; "+
					"rebuild it with --forward-to %s",
					f.Library, got, f.Backup, want, filepath.Base(f.Backup)), true
			}
		}
	}

	// THE PAYLOAD IS COMPILED INTO THE LIBRARY ON THE CONSOLE, so the param
	// cannot change what a staged library launches. A mismatch means the
	// operator is about to install something other than what they think.
	if f.Payload != "" && !f.PayloadInBytes {
		return fmt.Sprintf("dylib-proxy: %s does not contain the payload path %q anywhere in its "+
			"bytes, so it was not built with the payload this install names — the payload is "+
			"compiled INTO the library on the console, so the param cannot change what a staged "+
			"library launches; rebuild the proxy with --payload %s, or correct the param",
			f.Library, f.Payload, f.Payload), true
	}
	return "", true
}

// THE SLOT VERIFY TRUTH TABLE LIVES IN persist_proxy_shared.go, because the
// dll-proxy family's own switch was measured to be LINE FOR LINE identical and
// a second copy of a truth table is a second chance to disagree. See
// proxySlotVerifyOutcome there.
