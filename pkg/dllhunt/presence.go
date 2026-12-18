package dllhunt

import "os"

// Presence is a THREE-state answer to "is the library at this search
// position", and the third state is the point. "unknown" means the
// directory could not be read (permission denied, a broken mount, a
// transient I/O error) — reporting that as "absent" would show a free
// position an operator cannot actually confirm, and reporting it as
// "present" would invent a block that is not there. Either collapse hides
// or fabricates a hijack candidate.
//
// pkg/recon declares the identical vocabulary for the macOS side of this
// same picture, and pkg/command's TestPresenceVocabulariesAreIdentical
// guards the two from drifting apart.
type Presence string

const (
	PresencePresent Presence = "present"
	PresenceAbsent  Presence = "absent"
	PresenceUnknown Presence = "unknown"
)

// Presences enumerates every valid Presence value.
func Presences() []Presence {
	return []Presence{PresencePresent, PresenceAbsent, PresenceUnknown}
}

// ─────────────────────────────────────────────────────────────────────────────
// The probe seam
// ─────────────────────────────────────────────────────────────────────────────
//
// hunt_windows.go is `//go:build windows`, so nothing inside it can be run —
// let alone watched failing — from a non-Windows console, which is where
// Tasks 7 and 8 of this plan do their work. statProbe and writableProbe are
// what makes that possible: the two facts the Windows trail needs about a
// filesystem path (does something exist there, and can an unprivileged
// principal write there) go through these package-level function values
// instead of being called inline (os.Stat, and acl_windows.go's
// DirWritableByUnprivileged). A test in THIS package can substitute either
// one with a fake and drive whatever decision logic sits on top of it,
// without a real filesystem or a real Windows host — see
// TestProbeSeamCanBeSubstituted in presence_test.go.
//
// BOTH DEFAULTS ARE REAL, not stubs — the whole point of a seam is that the
// production path and the test path are the SAME code until something
// deliberately substitutes one side.
//
// statProbe's default is genuinely the same check on every OS: os.Stat
// means the same thing on Windows as it does here, so this one is exactly
// what hunt_windows.go would otherwise call inline. Its shape mirrors
// statPathOutcome in pkg/command/persist_apply_dllproxy_windows.go:119 (and
// pkg/recon/dylib.go's fileExists, the identical shape for the macOS
// side): err == nil is a measured Present, os.IsNotExist is a measured
// Absent, and every OTHER error is Unknown. Collapsing that last bucket
// into Absent would show a free hijack position an operator cannot
// actually confirm; collapsing it into Present would invent a block that
// is not there.
//
// writableProbe's signature is deliberately the REAL function's full
// shape — (Writability, []string, []string), matching
// DirWritableByUnprivileged exactly — rather than a narrower
// func(string) Writability. A FIRST VERSION OF THIS SEAM USED THE NARROWER
// SIGNATURE, backed by a "real default" built from os.Stat's portable
// permission bits as a stand-in for the Windows DACL walk. Review found
// that stand-in was not a weaker approximation, it was a universal wrong
// answer: Go's own os/types_windows.go SYNTHESISES permission bits on
// Windows from a single file attribute (FILE_ATTRIBUTE_READONLY) —
// `m |= 0666` for anything not read-only, which makes the "other" write
// bit non-zero for essentially every existing directory ON WINDOWS,
// including C:\Windows\System32. Reusing that signature with a portable
// mode-bit default would have reported attacker-writability as YES
// everywhere the moment hunt_windows.go's own trail-building functions
// (writable, analyzeBinary) were migrated to call this seam instead of
// DirWritableByUnprivileged directly — exactly the brief's own phrase for
// what this seam exists to let them do. That is design anti-goal 1
// (inventing a hijack position nobody can actually take), universally,
// on the one platform this tool targets. So there is no second,
// portable, "good enough" implementation of writability here at all —
// see presence_writable_windows.go and presence_writable_other.go for
// where the real (and the honestly absent) answer now live, split by
// build tag the same way pkg/recon/dylib_access_unix.go and
// dylib_access_other.go split the identical question for the opposite
// platform's own DACL-shaped gap.
var statProbe = realStatProbe

var writableProbe = defaultWritableProbe

func realStatProbe(path string) (Presence, error) {
	_, err := os.Stat(path)
	switch {
	case err == nil:
		return PresencePresent, nil
	case os.IsNotExist(err):
		return PresenceAbsent, nil
	default:
		return PresenceUnknown, err
	}
}

// dirProbe answers a narrower, THIRD question statProbe deliberately does
// not: not "is something here", but "is the something here a DIRECTORY".
//
// WHY THIS EXISTS, FOUND BY REVIEW OF TASK 7'S FIRST DRAFT. searchTrail
// (dllhunt.go) asks statProbe whether a DLL-named file exists at a search
// position, and os.Stat succeeds identically for a file and for a
// directory of the same name — `present := err == nil` the pre-Task-7
// code used, and the literal shape statProbe's own default mirrors, has
// no opinion on which. Before this seam existed, resolveInSearchOrder's
// OLD loop filtered `!st.IsDir()` deliberately — someone wrote that check
// on purpose — and the first draft of searchTrail dropped it, which
// review found is an ADVERSARY-REACHABLE evasion of this tool's own
// output: creating a directory named `foo.dll` needs only
// FILE_ADD_SUBDIRECTORY, which acl_windows.go already counts as
// attacker-writable, so an unprivileged principal could plant a
// colliding directory in a writable machine-PATH entry and have this
// tool read `foo.dll` as PresencePresent there — "the real library is
// already here" — suppressing the exact writable-and-genuinely-absent
// finding this tool exists to surface, host-wide, for that name.
//
// Neither existing Presence answer is honest once statProbe says
// Present and dirProbe says this IS a directory: Present is false (a
// directory is not the genuine library, and the loader will not load
// it as one), and Absent is also false (a FILE named dll cannot be
// created at a path a directory already occupies, so the position is
// not open either). PresenceUnknown is the only answer that makes no
// false claim — searchTrail turns the pair into Unknown with the
// collision named in the step's own Note, which is also what makes
// `resolved` (the loader's effective resolution) correctly stay ""
// rather than pointing at a directory, restoring
// resolveInSearchOrder's pre-Task-7 contract exactly.
//
// A SEPARATE SEAM VAR, NOT A WIDER statProbe: the spec mandates
// statProbe mirror statPathOutcome's shape exactly, and that shape has
// no third return for "is it a directory" — widening it would reopen an
// already-landed, already-reviewed Task 6 signature for a question it
// was never meant to answer. dirProbe is additive instead: its own
// default is real (os.Stat, same call every platform makes the same
// thing of), and a test in this package can substitute it the same way
// TestProbeSeamCanBeSubstituted already proves for statProbe/writableProbe.
var dirProbe = realDirProbe

func realDirProbe(path string) bool {
	st, err := os.Stat(path)
	return err == nil && st.IsDir()
}
