//go:build windows

package command

import (
	"bytes"
	"crypto/sha256"
	"debug/pe"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"

	"internal/sync-mesh/pkg/dllhunt"
	"internal/sync-mesh/pkg/pegraph"
	"internal/sync-mesh/pkg/persistwire"
)

// dllProxyFamily is the implant-side half of the dll-proxy executor family.
// The console builds the proxy DLL itself with pkg/proxylib and hands this
// family a path to the finished file (the "library" param); this type
// installs that file, it never compiles anything. That split is load-
// bearing, not stylistic: pkg/command must never import pkg/proxylib (it
// shells out to a C compiler, which has no business inside an implant) or
// pkg/persist (the console-side catalogue), both pinned by this package's
// own import-boundary test.
//
// kind carries which of the two registered keys (dll-proxy -> KindDiscrete,
// dll-proxy-slot -> KindSlot) produced this value. Two keys exist because
// artefactKind() takes no parameters (execFamily's own doc comment,
// persist_apply.go) and this one family genuinely serves both kinds — spec
// §8.3 names this the design's weakest joint and invites a cleaner shape if
// one exists; see the task report for why this implementation keeps it.
type dllProxyFamily struct {
	kind persistwire.ArtefactKind
}

func init() {
	execFamilies["dll-proxy"] = dllProxyFamily{kind: persistwire.KindDiscrete}
	execFamilies["dll-proxy-slot"] = dllProxyFamily{kind: persistwire.KindSlot}
}

// artefactKind reports what THIS key's apply actually writes: a brand-new
// file at a phantom position (KindDiscrete) or an edit to a position a
// genuine library already occupied (KindSlot). The two keys share every
// other method; this is the one where their difference is visible.
func (f dllProxyFamily) artefactKind() persistwire.ArtefactKind { return f.kind }

// dllProxyPrevSep separates the slot Previous encoding's two fields — the
// backup's locator and the sha256 of what now lives there — inside
// Artefact.Previous. A NUL byte is safe as a separator here because
// persistwire base64s this field before it ever reaches JSON or a command
// line (pkg/persistwire/artefact.go), so neither field needs to avoid any
// particular byte value on its own account.
const dllProxyPrevSep = "\x00"

// sameWindowsDir reports whether a and b name files in the same directory,
// using the equivalence the Windows loader's own search order and a
// name-based PE forwarder both use — not the equivalence two Go strings
// happen to have.
//
// Two decisions are made here, deliberately rather than left to whatever
// strings.EqualFold or a bare == would have given for free (carried from
// Task 5's review, which flagged this exact gap for this task by name):
//
//  1. The comparison is CASE-INSENSITIVE. NTFS, and every real filesystem a
//     Windows host actually runs on, resolves names case-insensitively, so
//     two differently-cased spellings of the same path ARE the same
//     directory on the host this code runs on. Treating them as different
//     would refuse an install that would, on the real host, have worked.
//  2. Both sides are run through cleanWindowsPath before dirWindowsPath. On a
//     windows GOOS build this folds "/" to "\", collapses a repeated
//     separator — including the "//server/share" shape KindWinPath's own
//     validation does not catch (pkg/persist/resolve.go, flagged as a
//     deferred minor against this task by name) — and removes "." segments.
//     Two spellings of the same directory then compare equal here even when
//     they would not as raw strings.
//
// This is apply's own invariant, not revert's: the locator comparison
// revert needs (matching a stored Locator against the position it was
// given) is sameWindowsPath, immediately below, and dllProxyBackupIsLocatorWithSuffix
// for the slot key's backup — a different helper on purpose, because the
// two questions ("is this the same directory" vs "is this
// locator one I could have produced") are related but not identical.
func sameWindowsDir(a, b string) bool {
	// ONE comparison, in persist_dll_pure.go, so the conformance vectors can
	// reach it from a host that is not Windows — which is every host this work
	// has.
	return sameWindowsDirPure(a, b)
}

// sameWindowsPath is sameWindowsDir's whole-path sibling: same case-
// insensitive, Clean-normalised equivalence, applied to the full path
// rather than just its directory. applyDllProxySlot uses it to enforce
// that genuine and position name the same file — see its own comment for
// why that is not a style preference but a precondition the wire encoding
// below depends on.
func sameWindowsPath(a, b string) bool {
	return sameWindowsPathPure(a, b)
}

// statOutcome is apply's three-state answer to "is something at this path".
// A stat failing for a reason OTHER than "not there" — permission denied, a
// broken symlink, a lock held by antivirus — is not the same fact as
// "nothing is here", and collapsing the two is the defect every one of this
// plan's reviews so far has found, in a fresh place each time (Tasks 1-4).
// Here it is the difference between "the backup name is free" and "this
// family could not tell", and only the first may let applyDllProxySlot
// proceed to overwrite anything.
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

// copyFileContents copies src's bytes to dst. When exclusive is true, dst is
// created with O_EXCL: the create fails rather than truncating anything
// already there, which is what makes applyDllProxyDiscrete's own stat-based
// refusal (a legible message for the operator) backed by something the
// filesystem itself enforces rather than a stat-then-create window
// something else can win. When exclusive is false (the slot path's final
// write, onto a name the preceding rename just vacated), dst is created or
// truncated the ordinary way.
//
// created reports whether dst was brought into existence by THIS call, true
// from the moment the create succeeds even if a later step (the copy, or
// the close) then fails and leaves a partial file behind. Callers need this
// distinct from err: an error from opening src means nothing touched dst at
// all, while an error from the copy or close step means a (possibly
// truncated) file now sits at dst — two different host states that R28
// requires telling apart, since only the second owes its caller an artefact.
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

// renameWithoutOverwrite moves oldpath to newpath, refusing rather than
// replacing when newpath already exists. os.Rename on Windows calls
// MoveFileEx with MOVEFILE_REPLACE_EXISTING — Go's $(go env GOROOT)/src/os/
// file_windows.go, and golang.org/x/sys/windows's own Rename (which does
// the same thing) at syscall_windows.go:708-717 — so the ordinary rename
// genuinely overwrites an existing destination; there is no portable
// "rename if absent" in the standard library. Calling MoveFileEx directly
// with flags=0 (no MOVEFILE_REPLACE_EXISTING) makes Windows itself fail the
// call with ERROR_ALREADY_EXISTS when newpath exists, instead of this
// package relying on a stat-then-rename window that something else — a
// concurrent install using the same operator-supplied backup-suffix (a
// human-chosen token is more likely to repeat than a generated one, and
// nothing in this schema stops two installs reusing it), or a dangling
// reparse point that stat reported as absent — can win in between.
// applyDllProxySlot keeps its own statPathOutcome check ahead of this call:
// that check is what gives the operator a legible refusal naming the
// collision; THIS call is what the filesystem actually enforces.
func renameWithoutOverwrite(oldpath, newpath string) error {
	from, err := windows.UTF16PtrFromString(oldpath)
	if err != nil {
		return fmt.Errorf("renaming %s to %s: %w", oldpath, newpath, err)
	}
	to, err := windows.UTF16PtrFromString(newpath)
	if err != nil {
		return fmt.Errorf("renaming %s to %s: %w", oldpath, newpath, err)
	}
	if err := windows.MoveFileEx(from, to, 0); err != nil {
		return fmt.Errorf("renaming %s to %s: %w", oldpath, newpath, err)
	}
	return nil
}

// dllProxyForwardModule splits one forwarded export's target string
// ("MODULE.Export") into its module half.
//
// It does NOT look for a dot: it strips the export's OWN KNOWN NAME off
// the end instead. That choice matters here, because the module half this
// family produces CONTAINS dots — the backup is basename(genuine) plus a
// suffix, so "real.dllbk7xq.GenuineNamed" has two — and splitting on the
// first dot would read the module as "real", while splitting on the last
// would be a guess about which dot belongs to what. pegraph gives the
// forwarder's own Name (empty only for an ordinal-only export, whose
// target ends in ".#<ordinal>" and is therefore unambiguous), so the
// boundary is known rather than inferred.
//
// ok is false when target does not have the expected shape at all — a
// forwarder string this family cannot decompose is "could not tell", not
// "names the wrong module", and the caller must not report it as the
// latter.
//
// WHAT THIS DOES NOT SETTLE, stated because the comment would otherwise
// imply more than has been measured: whether the WINDOWS LOADER resolves
// a dotted module name ("real.dllbk7xq") to that file is not established
// in this tree — no Windows host has executed this family's output yet
// (Task 14's attended detonation is what settles it). This function, and
// the check that uses it, enforce the AGREEMENT between the proxy and the
// install, which is necessary however the loader splits the string; if
// the detonation shows the loader needs a different backup-name shape,
// what changes is how backup-suffix is chosen, not whether the two sides
// have to agree.
func dllProxyForwardModule(f pegraph.Forward) (string, bool) {
	return dllProxyForwardModulePure(f)
}

// dllProxyLibraryForwardsTo reports whether the PE bytes raw carry a
// forwarder naming exactly basename(backup) — spec §8.2's own words,
// "the forward-target comparison stays as the present signal." verify's
// slot branch uses this as ITS present signal, rather than the weaker
// "is not the genuine" test an earlier version of this fix used: that
// test alone cannot tell the installed proxy apart from a third party's
// completely unrelated file sitting at locator, which would otherwise
// report Present about a file this install never touched.
//
// It reuses pegraph and dllProxyForwardModule, the identical decode
// inspectDllProxyLibrary's own agreement check performs on the SAME
// bytes at apply/locate time, rather than parsing the file a second way.
//
// false covers both "genuinely forwards somewhere else" and "could not
// be parsed/decoded at all" — verify needs only one bit here (is THIS
// the present signal), and an unparseable or non-forwarding file is no
// more the installed proxy than one that forwards elsewhere; either way
// the caller routes through the same not-a-clean-Present path, which for
// the slot kind resolves to Unknown, never a confident Present built on
// a guess.
func dllProxyLibraryForwardsTo(raw []byte, backup string) bool {
	lib, err := pegraph.ParseReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		return false
	}
	return dllProxyForwardsToModule(lib.ParseNotes, lib.ForwardedExports, backup)
}

// inspectDllProxyLibrary is dylibProxyFamily's inspectDylibProxyLibrary
// (persist_apply_dylibproxy_darwin.go) for PE, closing the same three
// findings in the same one place: the final review's Critical 1 (the
// proxy's forward target was never checked against the backup the install
// creates), its Important 1 (the implant installed whatever bytes
// `library` pointed at — no PE check, no architecture check against
// host-binary's own header) and the deferred `payload` minor (a param
// that is dead on the target and free to disagree with what the proxy
// actually launches).
//
// Why this is the position for all three: the console verifies its own
// output meticulously, and then the library travels to the target BY HAND
// (spec: the planting is a separate, explicitly operator-initiated act).
// apply is the first and only place that sees both the staged bytes and
// the names this install is about to create. Spec §8.1 step 2 states the
// consequence of not looking: "A wrong-arch proxy is a silent load
// failure that breaks the host program, which is anti-goal 1" — and on
// the slot row the genuine library has been renamed aside by the time
// anybody would notice.
//
// pegraph, not debug/pe, for the export directory: debug/pe exposes
// sections and symbols but does not parse the export table at all, while
// pkg/pegraph parses exports, forwarders and the machine type and is
// already imported by this package (pkg/command/pegraph.go). readDllProxyMarker
// still uses debug/pe directly, for the reason its own doc comment gives:
// pegraph never exposes a named section's raw bytes. Two tools, two
// different questions.
//
// This import costs a nocap_recon build nothing it was not already
// paying, checked rather than assumed: pkg/command's own two other
// pegraph importers are both //go:build !nocap_recon, but THIS file's
// existing (ungated) pkg/dllhunt import already depends on pegraph, so
// `go list -deps -tags nocap_recon ./pkg/command/` lists it either way.
// If pkg/dllhunt ever stops depending on it, this import becomes the one
// that keeps the PE graph parser in a recon-less implant, and that is
// worth reconsidering at that point rather than now.
//
// The three-state split lives in the return shape, exactly as the darwin
// twin documents: readable is false when the file could not be read or
// parsed AT ALL (apply refuses — it is about to copy those bytes over a
// third party's library; locate does not, because an operator probing
// feasibility before staging the library by hand is the ordinary order of
// work), and problem is non-empty only when the file WAS read and
// genuinely disagrees.
func inspectDllProxyLibrary(library, hostBinary, payload, backup string) (problem string, readable bool) {
	// THE I/O ONLY. Every judgement about what these bytes MEAN lives in
	// dllProxyLibraryProblemFrom, in persist_dll_pure.go — which matters more
	// here than anywhere else on this branch, because there is NO WINDOWS HOST
	// and a decision behind the build tag could be compiled but never run.
	raw, err := os.ReadFile(library)
	if err != nil {
		return fmt.Sprintf("dll-proxy: could not read the staged library %s: %v", library, err), false
	}
	lib, err := pegraph.Parse(library)
	if err != nil {
		return fmt.Sprintf("dll-proxy: %s is not a PE this family can read (%v) — installing it "+
			"would be a silent load failure that breaks the host program (spec §8.1 step 2)",
			library, err), false
	}
	host, err := pegraph.Parse(hostBinary)
	if err != nil {
		return fmt.Sprintf("dll-proxy: could not read host-binary %s as a PE, so whether %s "+
			"matches its architecture could not be determined: %v", hostBinary, library, err), false
	}

	return dllProxyLibraryProblemFrom(dllLibraryFacts{
		Library:         library,
		HostBinary:      hostBinary,
		ExportTableNote: dllProxyExportTableNote(lib.ParseNotes),
		LibMachine:      lib.Machine,
		HostMachine:     host.Machine,
		Forwards:        lib.ForwardedExports,
		Payload:         payload,
		PayloadInBytes:  payload != "" && bytes.Contains(raw, []byte(payload)),
		Backup:          backup,
	})
}

// requireDllProxyLibraryMatchesInstall is inspectDllProxyLibrary as apply
// needs it: both an unreadable library and a disagreeing one are refusals
// here, before anything on the host is touched.
//
// pkg/proxylib/proxylib.go's ForwardTo doc names this function by name,
// because that package may not import pkg/command and so cannot link to
// it any other way. If you rename this function, update that comment too.
func requireDllProxyLibraryMatchesInstall(library, hostBinary, payload, backup string) error {
	if problem, _ := inspectDllProxyLibrary(library, hostBinary, payload, backup); problem != "" {
		return errors.New(problem)
	}
	return nil
}

// locateDllProxyLibraryProblem is the locate-side half of the same
// inspection — see locateDylibProxyLibraryProblem (the darwin twin) for
// why an unreadable library is a refusal in apply and no answer at all in
// locate.
func locateDllProxyLibraryProblem(params map[string]string, hostBinary, backup string) string {
	library := params["library"]
	if library == "" {
		return ""
	}
	problem, readable := inspectDllProxyLibrary(library, hostBinary, params["payload"], backup)
	if !readable {
		return ""
	}
	return problem
}

func (f dllProxyFamily) apply(params map[string]string) (persistwire.Artefacts, error) {
	position := params["position"]
	hostBinary := params["host-binary"]
	library := params["library"]

	if position == "" {
		return nil, errors.New("dll-proxy: position is required")
	}
	if hostBinary == "" {
		return nil, errors.New("dll-proxy: host-binary is required")
	}
	if library == "" {
		return nil, errors.New("dll-proxy: library is required")
	}
	// Normalised once, here — rather than left for each downstream
	// comparison to normalise (or not) on its own — because position is
	// what gets written onto the wire as Locator, and genuine (cleaned
	// below, in the slot branch) is half of what becomes the backup
	// locator: both are string-matched by a LATER revert/verify/locate,
	// never re-validated through sameWindowsDir/sameWindowsPath the way
	// THIS function's own checks are. Recording the operator's raw
	// spelling here would let two different-looking ledger entries
	// ("C:\App\real.dll" and "C:/App/./real.dll") name one file —
	// relocating the inconsistency those two helpers already treat as
	// equal from "refused here" to "silently unmatchable later".
	position = cleanWindowsPath(position)
	hostBinary = cleanWindowsPath(hostBinary)
	// A search-order hijack and a name-based PE forwarder are the same
	// requirement seen from two directions (spec §7.3): the loader only
	// reaches `position` ahead of the real one when it sits where the host
	// binary's own search starts, and the moved-aside original can only be
	// named by a bare MODULE.Export string the loader resolves through
	// THAT SAME search order. A position outside the host binary's own
	// directory cannot work either way, so apply refuses rather than
	// installing something that cannot function.
	if !sameWindowsDir(position, hostBinary) {
		return nil, fmt.Errorf("dll-proxy: position %s is not in host-binary %s's own directory", position, hostBinary)
	}

	switch f.kind {
	case persistwire.KindDiscrete:
		// The agreement check, before any mutation — see
		// inspectDllProxyLibrary's own doc comment for the whole of what
		// it closes. The phantom row has no backup, so the library must
		// forward to nothing.
		if err := requireDllProxyLibraryMatchesInstall(library, hostBinary, params["payload"], ""); err != nil {
			return nil, err
		}
		return applyDllProxyDiscrete(position, library)
	case persistwire.KindSlot:
		genuine := params["genuine"]
		suffix := params["backup-suffix"]
		if genuine == "" {
			return nil, errors.New("dll-proxy-slot: genuine is required")
		}
		if suffix == "" {
			return nil, errors.New("dll-proxy-slot: backup-suffix is required")
		}
		if strings.ContainsAny(suffix, `/\`) {
			// backup-suffix travels as a bare KindName value through the
			// console (pkg/persist.Resolve), but `persist apply` is
			// directly invocable and must not assume that happened. genuine
			// + suffix is a plain string concatenation, not a filepath.Join
			// — a separator inside suffix would let the backup land
			// outside genuine's own directory, which breaks spec §7.3's
			// invariant ("a new NAME in the SAME DIRECTORY, not a new
			// path") outright.
			return nil, fmt.Errorf("dll-proxy-slot: backup-suffix %q is not a safe suffix (contains a path separator)", suffix)
		}
		genuine = cleanWindowsPath(genuine)
		// The agreement check (final review Critical 1), before any
		// mutation: the proxy's own forwarders must name the backup THIS
		// install is about to create. Nothing downstream can discover
		// this — applyDllProxySlot renames the genuine library aside and
		// copies bytes; it never looks at what those bytes forward to.
		if err := requireDllProxyLibraryMatchesInstall(library, hostBinary, params["payload"], genuine+suffix); err != nil {
			return nil, err
		}
		return applyDllProxySlot(position, library, genuine, suffix)
	default:
		return nil, fmt.Errorf("dll-proxy: unknown artefact kind %q", f.kind)
	}
}

// applyDllProxyDiscrete is the phantom-position case: nothing exists at
// position, so there is nothing to preserve, and Previous stays empty and
// PreviousExisted stays false — the shape persistwire's own validate()
// requires of a KindDiscrete artefact (pkg/persistwire/artefact.go).
//
// That "nothing exists" is a claim about the host, not this family's
// default, and apply must not record PreviousExisted: false without having
// asked: the realistic way to hit this path with something already at
// position is an operator mistake (a slot/replace install driven through
// the "dll-proxy" key instead of "dll-proxy-slot"), and getting it wrong
// means a third party's file is destroyed with no backup, AND a later
// revert deletes position because the ledger says nothing was there —
// exactly the outcome execFamily's own doc comment (persist_apply.go)
// names as the worst this tool can produce. The statPathOutcome check below
// gives the operator a legible refusal naming the collision; the exclusive
// create in copyFileContents is what the filesystem itself enforces, since
// a stat-then-create pair always has a window something else can win.
func applyDllProxyDiscrete(position, library string) (persistwire.Artefacts, error) {
	switch outcome, serr := statPathOutcome(position); outcome {
	case statPresent:
		return nil, fmt.Errorf("dll-proxy: position %s is already occupied; "+
			"the discrete key only installs where nothing already exists (use dll-proxy-slot to replace an existing library)", position)
	case statUnknown:
		return nil, fmt.Errorf("dll-proxy: could not determine whether position %s is free, refusing conservatively: %w", position, serr)
	}

	created, err := copyFileContents(library, position, true)
	if err != nil {
		if created {
			// A (possibly partial) file now sits at position — R28:
			// every error return from the moment a file exists on the
			// host carries the artefact describing it, because a
			// descriptor that disagrees with its own error text is one
			// the teardown ledger cannot act on.
			return persistwire.Artefacts{{Kind: persistwire.KindDiscrete, Locator: position}},
				fmt.Errorf("dll-proxy: installing %s at %s: %w", library, position, err)
		}
		return nil, fmt.Errorf("dll-proxy: installing %s at %s: %w", library, position, err)
	}
	return persistwire.Artefacts{{Kind: persistwire.KindDiscrete, Locator: position}}, nil
}

// applyDllProxySlot is the replacement case (spec §7.3): the genuine
// library already occupies the hijack position. It is moved aside to a new
// NAME in its OWN directory — never a new path, because a PE forwarder
// target is a bare MODULE.Export string the loader resolves through the
// standard search order, and that string cannot carry a directory separator
// — and the proxy takes its place. The moved-aside original IS the forward
// target: without it the proxy cannot function, so every decision below is
// shaped around never losing track of where it ended up.
func applyDllProxySlot(position, library, genuine, suffix string) (persistwire.Artefacts, error) {
	// The replace case edits a file that already exists exactly AT the
	// hijack position (spec §7.2's table: "an edit to a shared file that
	// already existed") — genuine's own path, before this install, IS
	// position. This is not merely the expected shape; it is load-bearing
	// for the artefact this function is about to produce: Previous encodes
	// only the backup's locator and a hash (decodeDllProxyPrevious's own
	// signature carries no third "restore to" field), so the ONLY value a
	// later revert has to restore the backup TO is this artefact's own
	// Locator — which is set to position below. If genuine and position
	// ever differed, revert would restore the original to the wrong name
	// with no way to notice, which is a silent, permanent mislocation of
	// the one file the proxy cannot function without (spec §7.3). Refusing
	// here, before anything is touched, is cheaper than discovering that
	// three steps later during a revert.
	if !sameWindowsPath(genuine, position) {
		return nil, fmt.Errorf("dll-proxy-slot: genuine %s is not at position %s; "+
			"the replace case can only move aside a library it finds exactly where the proxy is about to go", genuine, position)
	}

	switch outcome, serr := statPathOutcome(genuine); outcome {
	case statAbsent:
		return nil, fmt.Errorf("dll-proxy-slot: genuine library %s does not exist, nothing to move aside", genuine)
	case statUnknown:
		return nil, fmt.Errorf("dll-proxy-slot: could not confirm genuine library %s is present, refusing: %w", genuine, serr)
	}

	backup := genuine + suffix
	// Review Focus 3: backup-suffix is operator-supplied, not generated —
	// nothing stops the same token being reused across installs (an
	// operator re-running a kept-handy value, or two installs against the
	// same genuine library), so a collision is a real possibility, not a
	// theoretical one. A name already taken
	// must be a refusal, never an overwrite: the moved-aside original IS
	// the forward target, so clobbering whatever already holds that name
	// destroys either that unrelated file or (worse, on a second install
	// over the same suffix) the only copy of a previous install's own
	// original, with nothing left to revert to either way.
	switch outcome, serr := statPathOutcome(backup); outcome {
	case statPresent:
		return nil, fmt.Errorf("dll-proxy-slot: backup name %s is already taken, refusing to overwrite it", backup)
	case statUnknown:
		return nil, fmt.Errorf("dll-proxy-slot: could not determine whether backup name %s is free, refusing conservatively: %w", backup, serr)
	}

	original, rerr := os.ReadFile(genuine)
	if rerr != nil {
		return nil, fmt.Errorf("dll-proxy-slot: reading %s before moving it aside: %w", genuine, rerr)
	}
	sum := sha256.Sum256(original)
	hashHex := hex.EncodeToString(sum[:])

	// Review Focus 3, enforced rather than merely checked: os.Rename on
	// Windows overwrites (MOVEFILE_REPLACE_EXISTING — see
	// renameWithoutOverwrite's own comment), so the statPathOutcome check
	// above is only a legible early refusal, not a guarantee — anything
	// that lands on backup between that stat and this call, or a dangling
	// reparse point the stat read as absent, would otherwise be silently
	// destroyed. renameWithoutOverwrite is the same move with
	// MOVEFILE_REPLACE_EXISTING left off, so Windows itself fails the call
	// with ERROR_ALREADY_EXISTS instead.
	if err := renameWithoutOverwrite(genuine, backup); err != nil {
		return nil, fmt.Errorf("dll-proxy-slot: moving %s to %s: %w", genuine, backup, err)
	}
	// The genuine library now sits at `backup`, not `genuine` — a real
	// change to the host that nothing but this descriptor records. Every
	// error return from here on carries it (R28): a descriptor that
	// disagrees with its own error text is one the teardown ledger cannot
	// act on, and for an artefact that IS the host program's forward
	// target, that omission is worse than this install failing outright.
	art := persistwire.Artefact{
		Kind:            persistwire.KindSlot,
		Locator:         position,
		Previous:        backup + dllProxyPrevSep + hashHex,
		PreviousExisted: true,
	}

	if _, err := copyFileContents(library, position, false); err != nil {
		return persistwire.Artefacts{art}, fmt.Errorf(
			"dll-proxy-slot: %s is now at %s, but installing the proxy at %s failed: %w", genuine, backup, position, err)
	}
	return persistwire.Artefacts{art}, nil
}

// decodeDllProxyPrevious is applyDllProxySlot's encoding, inverted: it
// splits a slot artefact's Previous back into the backup's own locator and
// the sha256 hex of what apply moved there. Strict about shape (exactly
// two parts), the same discipline persistwire.DecodeArtefacts and
// decodeShellProfilePrevious (persist_apply.go) both hold: a descriptor
// that arrived half-understood must never be acted on as if it were fully
// understood — especially here, where the "understood" half is what makes
// it safe to rename anything at all.
func decodeDllProxyPrevious(s string) (backup string, sha string, err error) {
	parts := strings.SplitN(s, dllProxyPrevSep, 2)
	if len(parts) != 2 {
		return "", "", fmt.Errorf("dll-proxy-slot: previous value is not in the expected shape")
	}
	return parts[0], parts[1], nil
}

// dllProxyBackupIsLocatorWithSuffix reports whether backup is exactly
// locator with a non-empty, separator-free suffix appended — the ONLY
// shape applyDllProxySlot ever produces (backup = genuine + suffix,
// genuine == locator enforced at apply time, and suffix itself refused if
// it contains a separator, :250-259). Review Focus 2's forged-backup guard
// was a same-directory check at first (sameWindowsDir(backup, locator)),
// and that was too loose: a forger can name ANY file in locator's own
// directory as the "backup", pair it with THAT file's own genuine hash
// (which it trivially can, being the one naming it), pass a same-
// directory check outright, and have revert delete locator and rename the
// unrelated file onto it. Requiring backup to literally BE locator plus a
// suffix closes that: the only name this accepts is one that begins with
// locator's own full name, which a same-directory sibling is not.
//
// The comparison is a WHOLE-VALUE relation, not a loose prefix: the
// required suffix must be non-empty (backup cannot equal locator itself)
// and separator-free. Separator-free matters on its own — a bare prefix
// match would also accept "locator + \..\evil", which starts with
// locator's own bytes but does not name a file in locator's directory
// under a longer name at all; it names a file reached by walking back out
// through "..", which is exactly the kind of value this check exists to
// refuse.
//
// The prefix test itself slices backup by locator's BYTE length before
// comparing with strings.EqualFold, rather than walking both strings rune
// by rune. That is a deliberate, scoped simplification: it can misjudge
// the boundary only for the handful of Unicode characters where simple
// case folding changes a character's UTF-8 byte length (the ASCII 'k' /
// Kelvin-sign U+212A pair is the canonical example), and no path this
// family ever produces — drive letters, ordinary filenames, the backup-
// suffix alphabet applyDllProxySlot generates — contains one.
func dllProxyBackupIsLocatorWithSuffix(backup, locator string) bool {
	if len(backup) <= len(locator) {
		return false
	}
	if !strings.EqualFold(backup[:len(locator)], locator) {
		return false
	}
	suffix := backup[len(locator):]
	return !strings.ContainsAny(suffix, `/\`)
}

// dllProxySlotBackup decodes a slot artefact's Previous and validates the
// backup it names against locator, before revert or verify acts on either
// path. This is the forged-locator guard Review Focus 2 names: `persist
// revert`/`persist verify` are directly invocable, so Previous cannot be
// trusted merely for having decoded cleanly — a Previous naming a backup
// that is not genuinely locator's own backup is not a decode failure, and
// without this check revert's rename would act on whatever file it names.
func dllProxySlotBackup(locator, previous string) (backup, sha string, err error) {
	backup, sha, err = decodeDllProxyPrevious(previous)
	if err != nil {
		return "", "", fmt.Errorf("%s: %w", locator, err)
	}
	backup = cleanWindowsPath(backup)
	if !dllProxyBackupIsLocatorWithSuffix(backup, locator) {
		return "", "", fmt.Errorf("%s: backup %s is not this library's own backup (not locator plus a suffix)", locator, backup)
	}
	return backup, sha, nil
}

// revert undoes exactly what apply left behind, per artefact — mirroring
// the shape every other family's revert in this package already has
// (systemdUnitFamily.revert, shellProfileFamily.revert): collect per-
// artefact problems rather than stopping at the first, and refuse an
// artefact whose Kind does not belong to this key (persist_apply_linux.go:
// 104-107's own refusal, for the same reason: a dll-proxy-slot artefact
// handed to the discrete key, or vice versa, carries a Previous shape — or
// lack of one — this key's revert does not know how to read).
func (f dllProxyFamily) revert(arts persistwire.Artefacts) error {
	var problems []string
	for _, a := range arts {
		if a.Kind != f.kind {
			problems = append(problems, fmt.Sprintf("%s: this key only produces %q artefacts, got %q", a.Locator, f.kind, a.Kind))
			continue
		}
		locator := cleanWindowsPath(a.Locator)

		switch f.kind {
		case persistwire.KindDiscrete:
			// The phantom case: nothing but the proxy itself was ever
			// written, so removing it is the whole of revert. An
			// already-absent proxy — a second revert, or one racing a
			// manual cleanup — is the goal state already holding, not a
			// failure (idempotency, matching every other family's own
			// os.Remove + os.IsNotExist tolerance).
			if rerr := os.Remove(locator); rerr != nil && !os.IsNotExist(rerr) {
				problems = append(problems, fmt.Sprintf("removing %s: %v", locator, rerr))
			}
		case persistwire.KindSlot:
			if err := revertDllProxySlot(locator, a.Previous); err != nil {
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

// revertDllProxySlot is this task's sharpest requirement, made its own
// function so the ordering is visible at a glance: every check that can
// fail runs BEFORE anything is touched, and only once all of them have
// passed does a mutation happen. A half-restore — the proxy destroyed, the
// backup then found to be wrong or missing — is worse than none: it would
// put a file that is not the original where the host program loads from,
// with no way to notice short of the program crashing. removeEntry
// (console side) reports the error path below as stranded, which is the
// honest word for it: every return before the final rename leaves the
// artefact exactly as apply made it, for the operator to resolve by hand —
// and the final rename, the one mutation this function ever makes, is a
// SINGLE call, so there is no window in which locator holds neither file
// and no partially-applied state for a late failure (a sharing violation
// because something still has the proxy open, say) to leave behind. That
// is a property of using one call rather than two, not of any atomicity
// guarantee — Windows documents none for a replacing MoveFileEx; see the
// rename's own comment below.
func revertDllProxySlot(locator, previous string) error {
	backup, wantHash, err := dllProxySlotBackup(locator, previous)
	if err != nil {
		return err
	}

	switch outcome, serr := statPathOutcome(backup); outcome {
	case statAbsent:
		// Task 2's own fix: an attended run on a real host hit exactly
		// this shape — a reconfigure's revert succeeded perfectly
		// (genuine back at locator, byte-identical, backup consumed),
		// but the verify afterwards could not confirm absence, so a
		// second revert arrived here with nothing left to undo. Before
		// refusing outright, ask whether that already happened: if the
		// bytes AT locator hash to the recorded genuine sha, the revert
		// is already done, and returning nil (leaving locator untouched)
		// lets the ledger row close instead of stranding forever.
		//
		// This is one proven-safe exit, not a softer guard: an
		// unreadable locator (the read below failing) falls straight
		// through to the SAME refusal as a hash mismatch — three
		// states, never two. Only "I positively confirmed the genuine
		// is already here" may skip the refusal; "I could not tell"
		// never does.
		//
		// Inline sha256.Sum256/hex.EncodeToString, not a helper: this
		// file has no "hex sha256 of bytes already in memory" function
		// (unlike the darwin twin's sha256HexOf) — the identical inline
		// form is already used a few lines below, in this same
		// function's backup-verification check, so this matches the
		// file's existing style rather than diverging from it (F3).
		if raw, rerr := os.ReadFile(locator); rerr == nil {
			sum := sha256.Sum256(raw)
			if hex.EncodeToString(sum[:]) == wantHash {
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

	// Every check above that could fail has now run, and nothing has
	// been touched — the line this task's stranding rule draws. From
	// here, ONE replacing rename, not a delete followed by
	// renameWithoutOverwrite: that helper exists to refuse clobbering
	// something this package did NOT mean to touch, but the rename's
	// destination here (locator) is the proxy this function has, by
	// this exact point, already decided to destroy — using the non-
	// overwriting helper would buy nothing except the window a delete-
	// then-rename pair opens between the two calls, where locator holds
	// NEITHER the proxy NOR the genuine library. That window is the
	// worst state this function can produce: the host program's own
	// import resolution breaks outright, the original sits at `backup`
	// under a name nothing loads, and a rename failure in that window
	// would return an error indistinguishable from every other refusal
	// above — which would be a lie, because those leave locator and
	// backup untouched and this one would not.
	//
	// WHAT IS CLAIMED FOR THIS CALL, exactly, and no more (D1 of the
	// final review): os.Rename on Windows is MoveFileEx with
	// MOVEFILE_REPLACE_EXISTING (the ordinary Windows rename —
	// renameWithoutOverwrite's own comment is what documents that Go's
	// os.Rename already behaves this way), and it is ONE call, so there
	// is no window in which locator holds neither file and no
	// intermediate state for a late failure to expose. That is the whole
	// of what this function needs and the whole of what is asserted.
	//
	// Windows documents NO atomicity guarantee for a replacing MoveFileEx
	// — ReplaceFile and MoveFileTransacted are the APIs that do, and this
	// code deliberately uses neither (ReplaceFile keeps the destination's
	// ACLs and streams, which is not what restoring a moved-aside
	// ORIGINAL wants, and MoveFileTransacted's transactional NTFS is
	// deprecated). An earlier version of this comment called this "the
	// single call the OS itself makes atomic", which claimed more than
	// Microsoft documents; the call and the choice are unchanged, only
	// the claim is. Nothing downstream depended on atomicity: what the
	// operator is promised is that a STRANDED revert leaves the host as
	// apply made it, and that follows from every failing check running
	// before this line, not from how the OS implements the rename.
	//
	// Nor does this increase what gets clobbered: the delete this
	// replaces destroyed whatever was at locator unconditionally
	// already, and destroying it is exactly this function's job once
	// every check above has passed.
	if rerr := os.Rename(backup, locator); rerr != nil {
		return fmt.Errorf("%s: restoring the genuine library from backup %s: %w", locator, backup, rerr)
	}
	return nil
}

// verify is spec §8.3's own rule made executable: Present means the proxy
// is at locator AND, for slot, the backup is still where Previous says —
// neither half alone is the fully-installed mechanism, so both are
// checked before either flag below is set. A mix of the two — Review
// Focus 4: the proxy was deleted but the backup is still there, or the
// reverse — is neither a clean Present nor an honest Absent, because the
// host is still modified either way (the genuine library is still
// renamed aside, or the proxy is still occupying locator without its
// forward target); it resolves to Unknown, through the same mixed-state
// reconciliation the across-artefacts case at the foot of this function
// already needs, rather than a second mechanism for a mix found within
// one artefact. "Could not look" — a stat failing for a reason other
// than not-there — is likewise Unknown with a nil error, never Absent:
// the three-state rule every review of this plan has found collapsed
// somewhere fresh.
//
// For the slot kind, "is the proxy at locator" is no longer answered by
// statPathOutcome alone: a successful revert also leaves something at
// locator (the restored genuine library), so the slot branch reads the
// recorded genuine sha dllProxySlotBackup already decodes out of Previous
// and compares it against the bytes actually there, and — when those
// bytes are not the genuine — asks the forward-target question
// (dllProxyLibraryForwardsTo) spec §8.2 names as the present signal,
// rather than treating "not the genuine" as proof of "is the proxy". See
// the comments inside the loop below for what each of the resulting
// states means and why each one is Present, Absent, or Unknown.
func (f dllProxyFamily) verify(arts persistwire.Artefacts) (persistwire.Verdict, error) {
	if len(arts) == 0 {
		// Nothing was examined, so nothing was confirmed either way —
		// the three-state rule stated by name in every dispatch for this
		// plan (persist_apply_linux.go:134-136): Unknown alone, with no
		// error, would read to a caller as a completed probe rather than
		// one that never ran.
		return persistwire.VerdictUnknown, fmt.Errorf("no artefacts in descriptor")
	}
	sawPresent, sawAbsent := false, false
	for _, a := range arts {
		if a.Kind != f.kind {
			return persistwire.VerdictUnknown, fmt.Errorf("%s: this key only produces %q artefacts, got %q", a.Locator, f.kind, a.Kind)
		}
		locator := cleanWindowsPath(a.Locator)

		proxyOutcome, _ := statPathOutcome(locator)
		if proxyOutcome == statUnknown {
			// Permission denied or similar: this probe could not look,
			// so it must not be read as "it is gone" (persistwire.
			// Verdict) — mirrors shellProfileFamily.verify's identical
			// branch (persist_apply_linux.go:585-588). The error itself
			// is discarded here for the same reason that branch
			// discards it: Unknown already says everything a caller
			// needs — the probe completed and could not tell — and a
			// non-nil error here would read as the CALL having failed
			// rather than having answered honestly.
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

		// The hash dllProxySlotBackup decodes alongside the backup
		// locator — apply recorded it from the genuine library's own
		// untouched bytes, revert already uses it to refuse restoring
		// something that is not the original — is what tells a
		// SUCCESSFUL revert (the genuine restored at locator, the
		// backup consumed) apart from "locator occupied, backup
		// absent". Two blind statPathOutcome calls cannot: both leave
		// the same shape, and only the position's own bytes say which
		// one actually happened.
		backup, wantHash, err := dllProxySlotBackup(locator, a.Previous)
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
			sum := sha256.Sum256(raw)
			matchesGenuine = hex.EncodeToString(sum[:]) == wantHash
			if !matchesGenuine {
				forwardsToBackup = dllProxyLibraryForwardsTo(raw, backup)
			}
		}

		// ONE TABLE, in persist_proxy_shared.go — the dylib-proxy family's own
		// switch was measured to be LINE FOR LINE identical, and a second copy
		// of a truth table is a second chance to disagree.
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

// locate answers, without writing anything, "would an apply with these
// params work" AND "is the name it would use already taken" — the same
// two independent questions every other family's locate answers
// (execFamily's own doc comment), but the two registered keys ask the
// SECOND one about two different locators (spec §8.3): the discrete key
// asks about position itself, because nothing is supposed to be there yet;
// the slot key asks about the backup name instead, because something
// (the genuine library) is SUPPOSED to already occupy position — that is
// the replacement case's own precondition, not a collision. Collapsing
// the two into one question would read a correctly-occupied phantom
// position for the slot row as a refusal it is not.
func (f dllProxyFamily) locate(params map[string]string) (locateResult, error) {
	position := params["position"]
	hostBinary := params["host-binary"]
	if position == "" {
		return locateResult{Reason: "dll-proxy: position is required"}, nil
	}
	if hostBinary == "" {
		return locateResult{Reason: "dll-proxy: host-binary is required"}, nil
	}
	position = cleanWindowsPath(position)
	hostBinary = cleanWindowsPath(hostBinary)
	// Mirrors apply's own refusal (apply, above): a position outside
	// host-binary's own directory can never work, whichever key is
	// asked, so locate reports that structural fact rather than going on
	// to ask a stat question about a locator apply would refuse anyway.
	if !sameWindowsDir(position, hostBinary) {
		return locateResult{Reason: fmt.Sprintf(
			"dll-proxy: position %s is not in host-binary %s's own directory", position, hostBinary)}, nil
	}

	switch f.kind {
	case persistwire.KindDiscrete:
		if problem := locateDllProxyLibraryProblem(params, hostBinary, ""); problem != "" {
			return locateResult{Reason: problem}, nil
		}
		return locateDllProxyDiscrete(position), nil
	case persistwire.KindSlot:
		genuine := params["genuine"]
		suffix := params["backup-suffix"]
		if genuine == "" {
			return locateResult{Reason: "dll-proxy-slot: genuine is required"}, nil
		}
		if suffix == "" {
			return locateResult{Reason: "dll-proxy-slot: backup-suffix is required"}, nil
		}
		if strings.ContainsAny(suffix, `/\`) {
			// Mirrors apply's own refusal — see apply's comment on the
			// identical check for why a separator in suffix is refused
			// rather than merely noted.
			return locateResult{Reason: fmt.Sprintf(
				"dll-proxy-slot: backup-suffix %q is not a safe suffix (contains a path separator)", suffix)}, nil
		}
		genuine = cleanWindowsPath(genuine)
		if problem := locateDllProxyLibraryProblem(params, hostBinary, genuine+suffix); problem != "" {
			return locateResult{Reason: problem}, nil
		}
		return locateDllProxySlot(position, genuine, suffix), nil
	default:
		return locateResult{Reason: fmt.Sprintf("dll-proxy: unknown artefact kind %q", f.kind)}, nil
	}
}

// locateDllProxyDiscrete is the phantom-position row: Occupied answers
// about position itself, because the discrete key only ever installs
// where nothing already exists (applyDllProxyDiscrete's own refusal).
func locateDllProxyDiscrete(position string) locateResult {
	feasible := windowsDirCreatable(dirWindowsPath(position))
	reason := reasonIf(feasible, "dll-proxy location writable", "dll-proxy location not writable")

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

// locateDllProxySlot is the replacement row: occupancy is asked of the
// BACKUP name (genuine + suffix), never of position — position being
// occupied by the genuine library is this row's own precondition (spec
// §8.3), not the fact Occupied exists to report. A genuine library that
// is not there at all, or not confirmably there, is a DIFFERENT problem
// (applyDllProxySlot would refuse outright, before it ever reaches the
// backup-name question), so those two cases are reported as infeasible
// here rather than folded into the backup's own occupancy answer, which
// they are not about.
func locateDllProxySlot(position, genuine, suffix string) locateResult {
	if !sameWindowsPath(genuine, position) {
		return locateResult{Reason: fmt.Sprintf(
			"dll-proxy-slot: genuine %s is not at position %s; the replace case can only move aside a "+
				"library it finds exactly where the proxy is about to go", genuine, position)}
	}

	switch outcome, serr := statPathOutcome(genuine); outcome {
	case statAbsent:
		return locateResult{Reason: fmt.Sprintf(
			"dll-proxy-slot: genuine library %s does not exist, nothing to move aside", genuine)}
	case statUnknown:
		return locateResult{Reason: fmt.Sprintf(
			"dll-proxy-slot: could not confirm genuine library %s is present, refusing: %v", genuine, serr)}
	}

	backup := genuine + suffix
	feasible := windowsDirCreatable(dirWindowsPath(position))
	reason := reasonIf(feasible, "dll-proxy-slot location writable", "dll-proxy-slot location not writable")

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

// windowsDirCreatable reports whether a new file could be created in dir,
// WITHOUT creating one — locate's own hard requirement (its doc comment:
// "locate is read-only. It writes nothing."). This is the windows
// counterpart to dirCreatable (persist_access_unix.go, gated !windows and
// so unavailable to this build): that one asks the kernel directly via
// access(2) with the real uid/gid; Windows has no equivalent syscall, and
// golang.org/x/sys/windows (vendored here) carries no AccessCheck
// wrapper, so a single ACL-walk cannot be asked the same way.
//
// The probe used instead — CreateFile requesting GENERIC_WRITE against
// the EXISTING directory, then closing the handle immediately — is
// documented (MSDN "CreateFile", the FILE_FLAG_BACKUP_SEMANTICS section)
// as the supported way to obtain a directory handle at all, and the OPEN
// ITSELF is a real ACL check the kernel performs against the token this
// process actually holds, not a client-side guess at what the DACL says.
//
// It is not, however, an exact answer to the question this function's
// name asks. GENERIC_WRITE is a strict superset of FILE_ADD_FILE, the
// single right file creation inside the directory actually needs, so a
// DACL granting add-file but not the broader rights GENERIC_WRITE also
// covers makes this function report false for a directory a file could,
// in fact, be created in. That is the safe direction — infeasible when
// really feasible, never the reverse — but it makes this a conservative
// stand-in for "could a file be created here", not that question
// answered precisely. And because this is the ONLY input to Feasible for
// both windows dll-proxy rows (locateDllProxyDiscrete and
// locateDllProxySlot fold in nothing else), that gap is the entire
// margin of error in what the card reports for them: an operator told
// false here cannot tell "this directory truly refuses file creation"
// apart from "this directory would allow it, under a narrower grant than
// this probe asked for". It is read-only in effect despite "requesting
// write access": nothing is written through the handle, so no byte,
// attribute or timestamp changes; the only observable effect of the open
// is the one bit locate asks for, whether the kernel granted it.
func windowsDirCreatable(dir string) bool {
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() {
		// Either dir does not exist (nothing has been created here for
		// apply to use either) or it is a FILE where a directory is
		// expected — a file can never hold another file "inside" it,
		// regardless of which account is asking, so this is not a
		// probe result to refine further.
		return false
	}
	name, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return false
	}
	h, err := windows.CreateFile(name, windows.GENERIC_WRITE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return false
	}
	windows.CloseHandle(h)
	return true
}

// dllProxyMarkerSection is persistwire.ProxyMarkerSection under this
// family's own, locally-scoped name. scan and readDllProxyMarker below
// read easier referring to it this way, and aliasing rather than
// hardcoding ".rdmark" a second time keeps this file from becoming a
// second place that string could drift from the one persistwire (and the
// generator, Task 2/3) already define — the same reasoning
// pkg/proxylib/csrc/stub_windows.c's own comment gives for taking the
// same string as a compiler define rather than a second literal.
const dllProxyMarkerSection = persistwire.ProxyMarkerSection

// readDllProxyMarker reads the engagement marker out of path's own
// dllProxyMarkerSection PE section, using the Go standard library's
// debug/pe directly — not pkg/pegraph, which this family's scan does not
// need (pkg/pegraph.Binary exposes parsed imports/exports/flags, never a
// named section's raw bytes, so it would be the wrong tool even though it
// is reachable from pkg/command: pkg/command/pegraph.go already imports
// it for the unrelated `pegraph` command) and which would be the wrong
// import to reach for regardless, since pkg/proxylib/windows_test.go's
// own readPESection helper already proves debug/pe alone is sufficient
// for exactly this question, independent of pegraph entirely.
//
// A missing section is an honest "no marker here" (nil error, empty
// marker) — a third party's library, or ours from before a marker
// existed — never a failure. A file that cannot be opened or does not
// parse as a well-formed PE at all returns a non-nil error instead: that
// is NOT the same fact as "a library with no marker", and scan's own
// caller is the one that must fold that distinction into problems rather
// than a silent absence (the three-state rule this plan's reviews have
// found collapsed in a fresh place in every task so far).
func readDllProxyMarker(path string) (string, error) {
	f, err := pe.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	sec := f.Section(dllProxyMarkerSection)
	if sec == nil {
		return "", nil
	}
	data, err := sec.Data()
	if err != nil {
		return "", fmt.Errorf("reading the %s section: %w", dllProxyMarkerSection, err)
	}
	// TrimRight, not TrimSpace: the real stub (pkg/proxylib/csrc/
	// stub_windows.c) stores the marker as a C string literal, which
	// carries a trailing NUL plus whatever zero-padding BuildWindows'
	// own section alignment added — a marker containing leading/trailing
	// ASCII whitespace (not this family's own hex-token markers, but
	// scan reads whatever is actually in the section, not only what this
	// family itself would have written there) must survive unaltered.
	return string(bytes.TrimRight(data, "\x00")), nil
}

// scan enumerates the directories pkg/dllhunt's own trigger collection
// names — dllhunt.TriggerDirectories, a thin exported seam this task
// added over dllhunt's own PRIVATE service/task/run-key enumeration (see
// that function's own doc comment, pkg/dllhunt/hunt_windows.go, for why
// it is exported when the rest of collectTriggers is not, and the
// alternative — Hunt's own Findings, which are conditioned on a hijack
// classification and therefore a narrower set — that this ruling
// rejected) — and marker-matches every .dll sitting directly in them, by
// reading dllProxyMarkerSection out of each one's own PE section table.
//
// discover.go's own model is structural about what it can recover:
// Ownership is "discover's verdict on one artefact found at a
// CATALOGUE-KNOWN POSITION" (systemdUnitFamily.scan walks two fixed
// directories; shellProfileFamily.scan walks two fixed files). A proxy
// library's position is host-specific and arrives from a finding, so the
// catalogue-known set for dll-proxy is empty — and the directories a
// trigger reaches are spec §8.5's own resolution for that gap, not
// something this code decided: that set is bounded, and it is exactly
// where a PERSISTENT proxy can live (a proxy in a directory nothing
// autostarts is not persistence).
//
// WHAT THIS DOES NOT FIND, STATED PLAINLY (spec §8.5): this is NOT a
// complete sweep of every hijack position dllhunt itself might ever
// report, only of the directories a TRIGGER reaches. A proxy planted
// against a hijack position whose trigger dllhunt does not enumerate — a
// COM server activation, a scheduled task created after this scan ran, a
// user-launched application nothing autostarts — will NOT be found by
// this scan, and therefore not by discover either. discover is the
// ledger-less recovery path, and for this family it recovers LESS than
// it does for systemd-unit; that is a real hole, not a gap to be quietly
// closed later, and the honest mitigation is the ledger itself, not a
// wider sweep here.
//
// A second, narrower hole sits inside even that trigger-derived set:
// this scan only recognises the .dll extension (the entries filter
// below), but nothing in apply constrains what extension `position` may
// use (applyDllProxyDiscrete and applyDllProxySlot both accept it as
// given) — the Windows loader resolves a module by name, not by
// extension. A proxy this family itself installed at a non-.dll loadable
// module name — .ocx, .drv, .cpl — is therefore invisible to this scan
// too, for the same reason a trigger dllhunt does not enumerate is: the
// set this function walks is bounded, and that boundary is drawn on
// purpose, not by accident, but it is still a real hole and not only the
// trigger-set one above.
// WHAT THIS EMITS, AND WHY IT IS NOT EVERY .dll IT LOOKS AT (final
// review Important 2): a hit is emitted ONLY for a library that actually
// carries an engagement marker. An earlier version emitted one for every
// .dll in every trigger directory, marker or not, and that was wrong in
// three ways at once. On a real host those directories include
// C:\Windows\System32, so discover was handed several thousand rows
// describing Microsoft's own libraries; every one of them was then
// classified as unknown-third-party, which is not information but a
// directory listing; and the operator's findings view — the thing that
// has to be readable enough to act on — was buried under it.
//
// WHAT THAT COSTS, STATED: a proxy THIS family installed but which
// carries NO marker (an empty Request.Marker, or a build from before the
// marker existed) is now invisible to this scan, and therefore to
// discover. It is recoverable through the LEDGER and only through the
// ledger — which already knows it, since this console installed it — so
// what is lost is specifically the ledger-less recovery path for an
// unmarked artefact of ours. That is a real hole and it is the right
// trade only because the alternative measured worse: a sweep nobody can
// read finds nothing either.
//
// An unreadable file is NOT silently dropped by that filter: it goes to
// problems, naming its own path, because "this file could not be read"
// and "this file has no marker" are different facts and only the second
// is an absence. It is not ALSO emitted as a hit — a locator with no
// marker is exactly what this filter exists to stop producing — so the
// path travels to the operator in the problem text instead.
//
// WHAT THIS DOES NOT FIX, equally plainly: this still OPENS every .dll in
// every trigger directory to read its section table. Several thousand
// pe.Open calls in a loop is a recognisable enumeration pattern on an
// EDR-monitored host, and that cost is unchanged by filtering what comes
// back. Bounding the sweep itself is a separate change this one does not
// make.
func (dllProxyFamily) scan() ([]scanHit, error) {
	dirs, dllGaps := dllhunt.TriggerDirectories(dllhunt.Options{})
	problems := append([]string{}, dllGaps...)

	var hits []scanHit
	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			if !os.IsNotExist(err) {
				// A directory the trigger collection named but this
				// probe could not read is NOT the same fact as
				// "nothing here" — the three-state rule this plan's
				// reviews keep finding collapsed somewhere fresh, this
				// time for a directory rather than a file.
				problems = append(problems, fmt.Sprintf("%s: %v", dir, err))
			}
			continue
		}
		for _, e := range entries {
			if e.IsDir() || !strings.EqualFold(filepath.Ext(e.Name()), ".dll") {
				continue
			}
			path := filepath.Join(dir, e.Name())
			marker, merr := readDllProxyMarker(path)
			switch {
			case merr == nil:
				// marker may legitimately be "" — no section at all, a
				// third party's library or ours before a marker
				// existed. That is an honest absence, and this scan
				// does not report an absence as a hit; see the doc
				// comment above for what that costs.
				if marker != "" {
					hits = append(hits, scanHit{Locator: path, Marker: marker})
				}
			case os.IsNotExist(merr):
				// Listed by ReadDir a moment ago, gone by the time this
				// reached it (a concurrent revert, or the admin cleaning
				// up) — nothing left at this locator to report at all.
			default:
				// Unreadable, locked, or not a well-formed PE at all:
				// this file is NOT "a file without a marker" (an
				// absence) — it is a file this probe could not read,
				// which is a different fact. Folded into problems the
				// same way systemd-unit's own scan already does for an
				// unreadable unit file (persist_apply_linux.go), and
				// NOT emitted as a marker-less hit.
				problems = append(problems, fmt.Sprintf("%s: %v", path, merr))
			}
		}
	}
	if len(problems) > 0 {
		return hits, fmt.Errorf("%s", strings.Join(problems, "; "))
	}
	return hits, nil
}
