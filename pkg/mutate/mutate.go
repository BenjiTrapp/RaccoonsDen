// Package mutate is a dependency-free, post-compilation binary metadata cleaner
// for the beacon (rascal) generator. It rewrites structural metadata that
// fingerprints the toolchain and correlates builds — build timestamps, the PE
// Rich header, section names, debug/PDB paths, the Go build ID — while leaving
// every byte the OS loader actually consults untouched, so the mutated binary
// still runs unchanged.
//
// The PE half is a Go port of Astral-PE (https://github.com/DosX-dev/Astral-PE,
// MIT, © 2025 DosX) — specifically its safe, loader-irrelevant modules
// (TimestampWiper, CheckSumWiper, RichHeaderWiper, SectionNameWiper,
// DebugStripper, GoCompilerMutator). The ELF half is an original analog built on
// the same principle. Astral-PE's higher-risk modules that rewrite code or
// load-bearing directories (EntryPointPatcher, RelocRemover, TlsCleaner,
// LoadConfigWiper, ImportMutator) are intentionally NOT ported: they can break a
// binary when their preconditions do not hold, and this package's contract is
// "clean metadata, never change behaviour." Those remain documented rest-gaps.
//
// Nothing here is encryption, packing, or code obfuscation — it composes with,
// and runs after, the compile-time garble/permutation/strip pipeline.
package mutate

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Format identifies the executable container a buffer holds.
type Format string

const (
	FormatPE  Format = "pe"  // Windows Portable Executable (MZ)
	FormatELF Format = "elf" // Unix ELF (\x7fELF)
	// FormatMachO is handled ONLY by a goal that can re-sign: the platform
	// enforces the code signature and every edit breaks it. See macho.go.
	FormatMachO       Format = "macho"
	FormatUnsupported Format = "" // anything else (plan9, wasm, …) — no-op
)

// FormatForOS maps a GOOS to the container the Go toolchain emits for it.
func FormatForOS(goos string) Format {
	switch goos {
	case "windows":
		return FormatPE
	case "linux", "android", "freebsd", "openbsd", "netbsd", "dragonfly", "solaris", "illumos":
		return FormatELF
	case "darwin", "ios":
		return FormatMachO
	default:
		return FormatUnsupported // plan9, js/wasm, ...
	}
}

// sniff returns the format of raw from its magic bytes.
func sniff(raw []byte) Format {
	switch {
	case len(raw) >= 2 && raw[0] == 'M' && raw[1] == 'Z':
		return FormatPE
	case len(raw) >= 4 && raw[0] == 0x7f && raw[1] == 'E' && raw[2] == 'L' && raw[3] == 'F':
		return FormatELF
	case len(raw) >= 4 && isMachOMagic(raw):
		return FormatMachO
	default:
		return FormatUnsupported
	}
}

// Report records what a mutation pass did, for operator-visible logging.
type Report struct {
	Format Format
	// Goal names which of the two conflicting intents ran, because the same
	// field can be correct in one and wrong in the other (see conformity.go).
	Goal    string
	Applied []string // human labels of mutations that changed bytes
	Skipped []string // "label: reason" for mutations that found nothing to do
}

// goalName labels an option set for the report.
//
// The two presets get their names; anything else is "mixed" with the knobs that
// are not at their default spelled out. Every combination is reachable now that
// the flags are individual, and calling a mixture "conformity" because one of
// its four fields matches would be the report lying about what ran — which is
// the thing Report exists to prevent.
func goalName(o Options) string {
	switch o {
	case Options{}:
		return "fingerprint-removal"
	case Conformity():
		return "conformity"
	}
	var on []string
	switch o.Checksum {
	case ChecksumRecompute:
		on = append(on, "checksum=valid")
	case ChecksumKeep:
		on = append(on, "checksum=keep")
	}
	switch o.Timestamp {
	case TimestampPlausible:
		on = append(on, "timestamp=plausible")
	case TimestampKeep:
		on = append(on, "timestamp=keep")
	}
	if o.LinkerVersion {
		on = append(on, "zero-linker")
	}
	if o.KeepSectionNames {
		on = append(on, "keep-section-names")
	}
	if o.KeepStructure {
		on = append(on, "keep-structure")
	}
	if o.StripSymtab {
		on = append(on, "strip-symtab")
	}
	if o.AdHocResign {
		on = append(on, "resign")
	}
	if o.AllowSigned {
		on = append(on, "allow-signed")
	}
	if len(on) == 0 {
		return "fingerprint-removal"
	}
	return "mixed(" + strings.Join(on, ",") + ")"
}

func (r *Report) apply(label string) { r.Applied = append(r.Applied, label) }
func (r *Report) skip(label, why string) {
	r.Skipped = append(r.Skipped, label+": "+why)
}

// String renders a one-line summary.
func (r Report) String() string {
	if r.Format == FormatUnsupported {
		return "mutate: unsupported format (skipped)"
	}
	applied := "none"
	if len(r.Applied) > 0 {
		applied = strings.Join(r.Applied, ", ")
	}
	goal := r.Goal
	if goal == "" {
		goal = "fingerprint-removal"
	}
	return fmt.Sprintf("mutate[%s %s]: %s", r.Format, goal, applied)
}

// Bytes mutates an in-memory image of the given format and returns the modified
// buffer (mutations are performed in place on raw; the same slice is returned).
// An unsupported format is a no-op that returns raw unchanged.
func Bytes(raw []byte, format Format) ([]byte, Report, error) {
	return BytesWith(raw, format, Options{})
}

// BytesWith is Bytes with an explicit goal. See Options: the zero value is what
// Bytes has always done, and Conformity() is the population-facing alternative
// that disagrees with it about the checksum.
func BytesWith(raw []byte, format Format, o Options) ([]byte, Report, error) {
	r := Report{Format: format, Goal: goalName(o)}
	switch format {
	case FormatPE:
		if err := mutatePE(raw, o, &r); err != nil {
			return raw, r, fmt.Errorf("pe mutate: %w", err)
		}
	case FormatELF:
		if err := mutateELF(raw, o, &r); err != nil {
			return raw, r, fmt.Errorf("elf mutate: %w", err)
		}
	case FormatMachO:
		if err := mutateMachO(raw, o, &r); err != nil {
			return raw, r, fmt.Errorf("macho mutate: %w", err)
		}
	default:
		// no-op
	}
	return raw, r, nil
}

// File reads path, sniffs its container from the magic bytes, mutates it, and
// writes the result back atomically (temp file + rename, preserving mode). A
// file whose format is unsupported is left untouched and reported as such.
func File(path string) (Report, error) { return FileWith(path, Options{}) }

// FileWith is File with an explicit goal.
func FileWith(path string, o Options) (Report, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return Report{}, err
	}
	format := sniff(raw)
	if format == FormatUnsupported {
		return Report{Format: FormatUnsupported}, nil
	}

	fi, err := os.Stat(path)
	if err != nil {
		return Report{}, err
	}

	out, rep, err := BytesWith(raw, format, o)
	if err != nil {
		return rep, err
	}

	// Atomic replace: write a sibling temp file, then rename over the original.
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".mut-*")
	if err != nil {
		return rep, err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(out); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return rep, err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		return rep, err
	}
	if err := os.Chmod(tmpName, fi.Mode()); err != nil {
		os.Remove(tmpName)
		return rep, err
	}
	if err := os.Rename(tmpName, path); err != nil {
		os.Remove(tmpName)
		return rep, err
	}

	// Re-signing happens HERE, not in Bytes: codesign works on files, and this
	// is the one step that leaves this process. A Mach-O that reached disk
	// without it cannot start, so a failure is returned rather than reported.
	if format == FormatMachO && o.AdHocResign {
		if err := resignAdHoc(path, &rep); err != nil {
			return rep, err
		}
	}
	return rep, nil
}

// Preview reports what File would do to path without writing anything: it reads
// the file, sniffs its format, and runs the mutation on an in-memory copy. Used
// by the standalone tool's dry-run mode.
func Preview(path string) (Report, error) { return PreviewWith(path, Options{}) }

// PreviewWith is Preview with an explicit goal. The dry run matters more for
// Conformity than for the default pass: it reports the checksum that WOULD be
// written, which is the one value an operator cannot work out by eye.
func PreviewWith(path string, o Options) (Report, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return Report{}, err
	}
	format := sniff(raw)
	if format == FormatUnsupported {
		return Report{Format: FormatUnsupported}, nil
	}
	_, rep, err := BytesWith(append([]byte(nil), raw...), format, o)
	return rep, err
}

// goBuildIDPrefix is the ASCII sentinel the Go linker embeds ahead of the build
// ID inside the first data section of a PE image (and, as a belt-and-suspenders,
// anywhere in an ELF). Wiping the surrounding null-delimited string removes a
// strong toolchain/build correlator; the runtime never reads it.
var goBuildIDPrefix = []byte(" Go build ID: ")

// maxIDScan bounds how far the null-delimited build-ID string is expanded in
// either direction, so a pathological (unterminated) region cannot run away.
const maxIDScan = 512

// wipeGoBuildIDString finds goBuildIDPrefix in raw, expands to the enclosing
// NUL-delimited string (bounded by maxIDScan), zeroes it, and reports whether
// anything was wiped. Shared by the PE and ELF paths.
func wipeGoBuildIDString(raw []byte, r *Report) {
	pos := indexOf(raw, goBuildIDPrefix)
	if pos < 0 {
		r.skip("go-build-id", "not present")
		return
	}
	start := pos
	for lo := pos - maxIDScan; start > 0 && start > lo && raw[start-1] != 0; start-- {
	}
	end := pos + len(goBuildIDPrefix)
	for hi := end + maxIDScan; end < len(raw) && end < hi && raw[end] != 0; end++ {
	}
	for i := start; i < end; i++ {
		raw[i] = 0
	}
	r.apply("go-build-id")
}

// indexOf is a small substring search over bytes (avoids importing bytes just
// for this and keeps the file self-contained).
func indexOf(hay, needle []byte) int {
	if len(needle) == 0 || len(needle) > len(hay) {
		return -1
	}
	last := len(hay) - len(needle)
	for i := 0; i <= last; i++ {
		if hay[i] == needle[0] && matchAt(hay, needle, i) {
			return i
		}
	}
	return -1
}

func matchAt(hay, needle []byte, at int) bool {
	for j := 1; j < len(needle); j++ {
		if hay[at+j] != needle[j] {
			return false
		}
	}
	return true
}

// zero clears raw[off:off+n] after a bounds check; reports whether it ran.
// zero writes n zero bytes at off and reports whether that CHANGED anything.
// The distinction matters because the caller turns the result into a Report
// entry, and Applied is documented as "mutations that changed bytes": a Go PE
// already carries TimeDateStamp 0, so returning true for it made the report
// claim a mutation that never happened. Found by printing the field's before
// and after beside the report rather than trusting the label.
func zero(raw []byte, off, n int) bool {
	if off < 0 || n <= 0 || off+n > len(raw) {
		return false
	}
	changed := false
	for i := off; i < off+n; i++ {
		if raw[i] != 0 {
			changed = true
		}
		raw[i] = 0
	}
	return changed
}
