// Package dllhunt hunts DLL hijacking positions on a Windows host.
//
// WHY THIS EXISTS ALONGSIDE pkg/pegraph. `pegraph` answers "which imports COULD
// be redirected", from the PE headers alone, and it is careful to say that
// nothing it reports is a confirmed hijack — because the deciding facts are
// properties of the host, not of the file: can an unprivileged account write
// that directory, does the loader actually resolve the name there, does an
// AppInit/AppCert/.local/SxS mechanism intervene, and does the thing that loads
// it run as SYSTEM. This package answers exactly those questions, on the host,
// which is the difference between a candidate and an attack path.
//
// Shape adapted from DLLHijackHunter (ProjectMerai, MIT) — specifically its two
// good ideas:
//
//	ATTACKER-RELATIVE WRITABILITY. A path counts as writable only if an
//	UNPRIVILEGED principal has effective write rights, computed independently
//	of the token this process runs under. Every other tool in this class asks
//	"can I write here", which means running the scan elevated makes System32
//	and Program Files look writable and the output becomes worthless for the
//	one thing it is for. That inversion is the single most common bug in DLL
//	hijack scanners and avoiding it is why an elevated run is still useful.
//
//	VERIFY, DO NOT GUESS. A static search-order claim is capped below the top
//	severity and labelled `static-only`. The only way past that cap is a proof
//	signal: the real Windows loader resolving the name at the writable position
//	(--verify-load), or a HijackLibs citation. See probe_windows.go.
//
// No code or data from DLLHijackHunter is reused — it is C#/.NET, this is Go on
// an implant with no runtime. The HijackLibs dataset IS shipped, under its own
// GPL-3.0 licence (see hijacklibs.go).
//
// WHAT THIS DELIBERATELY DOES NOT DO. There is no execution confirmation: no
// payload DLL that gets loaded and phones home to prove it ran. Confirming
// execution means dropping a library into an auto-start position and triggering
// a service, a task or a COM activation on a production host, and the
// difference between that and the attack is the content of the file. The
// loader-verify probe stops one step short on purpose — it proves the SEARCH
// ORDER and nothing else, and it removes what it wrote.
package dllhunt

import (
	"context"
	"fmt"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"
)

// Severity ranks a finding. Deliberately coarse, and the same four levels
// pkg/pegraph uses, because an operator reads both.
type Severity string

const (
	SevCritical Severity = "critical"
	SevHigh     Severity = "high"
	SevMedium   Severity = "medium"
	SevLow      Severity = "low"
	SevInfo     Severity = "info"
)

// Writability is a THREE-state answer, and the third state is the point.
// "unknown" means the DACL could not be read; reporting that as "no" would hide
// a hijack and reporting it as "yes" would invent one.
type Writability string

const (
	WriteYes     Writability = "yes"
	WriteNo      Writability = "no"
	WriteUnknown Writability = "unknown"
)

// Writabilities enumerates every valid Writability value. pkg/recon.Verdict
// is the identical vocabulary for the macOS side of this same question;
// pkg/command's TestVerdictVocabulariesAreIdentical guards the two from
// drifting apart, the same way Task 3's TestPresenceVocabulariesAreIdentical
// guards Presence.
func Writabilities() []Writability {
	return []Writability{WriteYes, WriteNo, WriteUnknown}
}

// UnknownReason narrows WHY a SearchStep's Presence is Unknown, so a
// consumer — classifyHijack below, or any future one — does not have to
// parse prose out of Note to tell "the look genuinely failed" apart from
// "something IS here, but it is a directory and cannot be the genuine
// library" — two different facts that need two different responses
// (Review Important 2: pairing an honest Unknown verdict with the WRONG
// uncertainty — "the look did not complete" when it completed perfectly
// well and found a directory — is as wrong as pairing a confident verdict
// with the wrong certainty, which is the defect this whole task started
// from).
type UnknownReason string

const (
	// UnknownReasonNone is the zero value: either Presence is not Unknown
	// at all, or a caller built a SearchStep directly (a test, most
	// likely) without going through probeSearchStep. classifyHijack
	// treats this identically to UnknownReasonLookFailed — the safer of
	// the two readings when the reason truly is not known.
	UnknownReasonNone UnknownReason = ""
	// UnknownReasonLookFailed is a genuine look-failure: permission
	// denied, a broken mount, a transient I/O error — statProbe returned
	// PresenceUnknown with a non-nil error.
	UnknownReasonLookFailed UnknownReason = "look-failed"
	// UnknownReasonDirectoryCollision is probeSearchStep's own collision:
	// statProbe found something, and dirProbe says that something is a
	// directory, not the genuine DLL. The look COMPLETED; what it found
	// just fits neither Present nor Absent honestly.
	UnknownReasonDirectoryCollision UnknownReason = "directory-collision"
)

// SearchStep is one directory the loader consults for a DLL by name, in the
// order the loader actually tries it — the Windows side of what the design
// (spec §7.3) calls the trail, and what the console's own hunt ladder
// (static/graph.gohtml, pinned by static/huntladder_test.go) renders as one
// rung. THREE STATES, NEVER TWO, on both axes, and the second axis is
// not a convenience: Presence says what is AT this directory, Writable says
// whether an unprivileged principal could put something there, and a
// position is only "takeable" when BOTH are measured, not guessed —
// collapsing either into its neighbour is the exact defect the Presence and
// Writability vocabularies both exist to prevent (see their own doc
// comments, Presence in presence.go, Writability above).
type SearchStep struct {
	// Index is this step's position in the search order, starting at 0 —
	// the rung number a later renderer draws it at. Assigned by the walk
	// itself (searchTrail, dllhunt.go) from how many steps have already
	// been recorded, not from the loop position in the directory list it
	// was handed, so a skipped blank entry never leaves a gap in the
	// sequence. Nothing in this package currently produces a blank entry
	// — MINOR 1 from review traced an earlier, WRONG attribution of this
	// to splitPath (hunt_windows.go), which already filters one out on
	// its own; the real source, before it was closed, was dllSearchDirs'
	// own %WINDIR% element when that variable is unset (see
	// orderedSearchDirs, paths.go, which now refuses to build a list at
	// all in that case rather than hand back one). This guard stays for
	// any OTHER caller of this portable function that hands it a blank
	// entry directly.
	Index int `json:"index"`
	// Dir is the directory consulted at this position — not the joined
	// file path, because a later renderer draws one row per directory and
	// already knows the DLL name from the Finding this trail belongs to.
	Dir string `json:"dir"`
	// Presence is whether the DLL was found at Dir specifically, from
	// Task 3's three-state vocabulary (PresencePresent / PresenceAbsent /
	// PresenceUnknown) — never whether it was found ANYWHERE in the order,
	// which is what Dir's position in the slice already answers.
	Presence Presence `json:"presence"`
	// Writable is the attacker-relative verdict for Dir, from Task 6's
	// seam — independent of Presence: a writable, PRESENT position still
	// needs the real file shadowed or replaced; a writable, ABSENT
	// position strictly earlier than the real one is the takeable case
	// this whole trail exists to surface (spec §7.5a's nine-cell grid).
	//
	// CARRIES A TIME QUALIFIER WHEN IT COMES FROM analyzeBinary, NOT
	// FROM resolveInSearchOrder (found by review, follow-up round, and
	// worth writing down precisely because it is subtle and benign
	// today): analyzeBinary passes (*hunter).writable, which memoises
	// this verdict per directory for the WHOLE LIFETIME OF THE HUNT (up
	// to the 90s default timeout), not per import. So a WriteUnknown born
	// of a transient failure (a failed GetNamedSecurityInfo call, an
	// offline UNC PATH entry, a momentary sharing violation) becomes a
	// per-hunt fact for every LATER import whose trail visits that same
	// directory, and a WriteYes measured early survives a DACL tightened
	// mid-hunt. Read this field as "writable at SOME POINT during this
	// hunt", not "at the moment THIS import was classified" — confined to
	// this axis: Kind, Severity and the evidence strings depend on
	// resolvedPath and present (searchTrail's return and analyzeBinary's
	// own statProbe call), neither of which is cached, so this time
	// qualifier does not reach them.
	Writable Writability `json:"writable"`
	// Note carries the reason behind an Unknown Presence — either
	// statProbe's own error text, verbatim, when the look genuinely
	// failed, or searchTrail's own collision text when a DIRECTORY
	// occupies this position (searchTrail's own doc comment) — so an
	// operator can tell "permission denied" apart from "this path could
	// not be resolved at all" apart from "something IS here but it
	// cannot be the real file" without re-running anything.
	//
	// AN EMPTY Note DOES NOT MEAN NOTHING NEEDED EXPLAINING (corrected
	// after review, Important 4, found this said the opposite of
	// Finding.SearchTrail's own doc comment): a confirmed Present or a
	// GENUINELY confirmed Absent need none, but a UNC machine-PATH entry
	// on an unreachable host also reads as a confirmed Absent with an
	// EMPTY Note, because ERROR_BAD_NETPATH satisfies os.IsNotExist on
	// Windows and never reaches the branch that would set one — the one
	// case this trail cannot explain even though it most needs
	// explaining. Repeated here, on this type, rather than only on
	// Finding, because searchTrail returns a []SearchStep directly and a
	// caller holding one has no Finding to read the fuller version from.
	Note string `json:"note,omitempty"`
	// Reason narrows Note's prose into the one of two machine-checkable
	// buckets that actually matters to a consumer deciding how to react:
	// UnknownReasonLookFailed (nothing was established, try again or ask
	// an operator with more access) versus UnknownReasonDirectoryCollision
	// (something IS established — a directory occupies this name — and
	// no amount of retrying changes that). Empty (UnknownReasonNone) for
	// every Present or Absent step, and for an Unknown step built outside
	// probeSearchStep (a test, most likely) that never set it.
	Reason UnknownReason `json:"reason,omitempty"`
}

// LoaderVerdict is the result of asking the real Windows loader where it
// resolves a name (--verify-load). Empty means the probe was not run, which is
// the default — it writes a file, briefly, and that is an operator decision.
type LoaderVerdict string

const (
	VerdictNotRun       LoaderVerdict = ""
	VerdictWin          LoaderVerdict = "verified-win"
	VerdictLoses        LoaderVerdict = "loses-to-protected"
	VerdictInconclusive LoaderVerdict = "inconclusive"
	VerdictSkipped      LoaderVerdict = "skipped"
)

// Kind is the hijack mechanism. Each one has different mechanics, which is why
// the probe applies to only some of them.
type Kind string

const (
	// KindPhantom — the DLL does not exist anywhere the loader will look, so
	// nothing has to be shadowed. The strongest shape when the directory is
	// writable.
	KindPhantom Kind = "phantom"
	// KindSearchOrder — the DLL exists, but a copy placed earlier in the
	// search order wins.
	KindSearchOrder Kind = "search-order"
	// KindSideload — a signed host binary loads a DLL from its own directory.
	KindSideload Kind = "sideload"
	// KindDotLocal — .local redirection (DevOverrideEnable / <exe>.local).
	KindDotLocal Kind = "dotlocal"
	// KindEnvPath — a writable directory on the system PATH (T1574.007).
	KindEnvPath Kind = "env-path"
	// KindAppInit — AppInit_DLLs: loads into every process linking user32.
	KindAppInit Kind = "appinit"
	// KindAppCert — AppCertDlls: loads into every CreateProcess caller.
	KindAppCert Kind = "appcert"
	// KindIFEO — Image File Execution Options Debugger / silent process exit.
	KindIFEO Kind = "ifeo"
	// KindKnownDLLDrift — this host's KnownDLLs hive differs from the set
	// pkg/pegraph assumes. Informational, and it changes which of the findings
	// above are real.
	KindKnownDLLDrift Kind = "knowndll-drift"
)

// Finding is one hijack position with every precondition that is still open.
//
// Requires[] and Verified are the two honesty primitives, and they are not
// interchangeable: Requires lists what has NOT been established, Verified says
// a proof signal was obtained. A finding with a non-empty Requires and no
// Verified is a lead, not an attack path, and the renderer labels it as such.
type Finding struct {
	ID       string   `json:"id"`
	Kind     Kind     `json:"kind"`
	Severity Severity `json:"severity"`
	Title    string   `json:"title"`

	// Binary is the image that would load the DLL, when there is one.
	Binary     string `json:"binary,omitempty"`
	BinaryPath string `json:"binary_path,omitempty"`
	// DLL is the library name the loader resolves.
	DLL string `json:"dll,omitempty"`
	// HijackPath is where the file would have to be placed.
	HijackPath string `json:"hijack_path,omitempty"`
	// SidePresence is the measured Presence AT HijackPath specifically —
	// Task 8's row-0 measurement (analyzeBinary's side-by-side check,
	// through probeSearchStep), carried onto the Finding itself rather
	// than left implicit in Evidence's prose.
	//
	// WHY THIS FIELD EXISTS (Review Important 4, round 2): Kind alone
	// cannot distinguish a CONFIRMED KindSearchOrder (the real file
	// resolves later in the order, nothing ahead of it unexamined) from
	// an INDETERMINATE one (the side-by-side look failed, or a search-
	// order trail has an Unknown step blocking any confident resolution)
	// — both serialise as `"kind":"search-order"` today, and a JSON or
	// `--only search-order` consumer gets a confident finding and two
	// "could not say" ones in the same bucket, distinguished only by
	// free text it would have to parse. SidePresence plus Confident
	// (below) are the machine-checkable pair that removes the need to
	// parse Evidence to tell them apart.
	//
	// EMPTY ("") FOR EVERY FINDING THIS PACKAGE'S NON-import CHECKS
	// PRODUCE (AppInit, AppCert, IFEO, DotLocal, EnvPath,
	// KnownDLLDrift) — none of them measures a side-by-side presence at
	// all, and reading the empty string as any of Presence's three real
	// values would invent a measurement that was never taken.
	// summarize()'s own takeable census checks for this explicitly
	// before folding a Finding into the search-order takeability count.
	SidePresence Presence `json:"side_presence,omitempty"`

	// SearchTrail is every directory the loader would consult for DLL, in
	// loader order, with what resolveInSearchOrder found at each one —
	// present, absent, or could not tell — so a later renderer can draw
	// the whole ladder instead of only the single winning position this
	// package used to report (resolveInSearchOrder's own history: it
	// returned the first hit and discarded the walk).
	//
	// ALWAYS GATHERED, NOT GATED BEHIND AN OPTIONS FIELD — the decision
	// spec §9 leaves to this builder. MaxFiles/Timeout exist to bound the
	// expensive part of a hunt, the PE-import sweep over however many
	// trigger binaries a host has; this trail walks a short, FIXED list —
	// the System32/System/%WINDIR% triad plus however many entries are on
	// the machine PATH, typically a few dozen.
	//
	// THE COST MODEL STATED HERE WAS WRONG IN ITS FIRST DRAFT (corrected
	// after review, Critical 2): it claimed gathering this trail "costs
	// nothing proportional to a host's size" because the directories were
	// "already being looked at" — true for the cheap presence stat, false
	// for writability, which analyzeBinary had NEVER measured on these
	// directories before this trail existed. Calling the real
	// attacker-relative check (acl_windows.go's DirWritableByUnprivileged,
	// a GetNamedSecurityInfo ACE walk) directly, once per directory per
	// NON-PRESENT IMPORT, is a cost proportional to the import count —
	// exactly what MaxFiles bounds — not to the fixed directory list's own
	// size. The actual, now-true claim: analyzeBinary passes its own
	// cached (*hunter).writable, not the bare seam, into searchTrail
	// (hunt_windows.go), so the DACL walk for any one directory runs
	// AT MOST ONCE per hunt regardless of how many imports' trails visit
	// it — the incremental cost of this field, once wired through the
	// cache, really is bounded by the number of DISTINCT directories in
	// the fixed list, not by the import count. A caller that builds its
	// own trail by calling searchTrail directly with the uncached seam
	// (as resolveInSearchOrder itself still does, for callers with no
	// cache to offer) does NOT get this guarantee and should route
	// through a cache of its own for repeated calls.
	//
	// THE CACHE THAT MAKES THAT SAVING POSSIBLE ALSO GIVES SearchStep.Writable
	// A TIME QUALIFIER — a saving, not a downgrade, but one this comment
	// did not used to state (found by review, follow-up round): because
	// the cache lives for the whole hunt rather than per import, a
	// directory's Writable verdict on any one SearchStep can be a
	// MEASUREMENT FROM EARLIER IN THE SAME HUNT, not from the instant
	// that particular import was classified. See SearchStep.Writable's
	// own doc comment for what this does and does not affect.
	//
	// WHAT THIS TRAIL COVERS: System32, System, %WINDIR%, and the machine
	// PATH, in that order — SafeDllSearchMode, the default for twenty
	// years, which is why System32 is searched before the rest.
	//
	// WHAT IT DELIBERATELY DOES NOT COVER, named here so a renderer's own
	// legend can repeat it rather than imply a complete loader model
	// (spec §7.3/§7.3a) — and ECHOED, not only stated here: staticGaps()
	// renders the same list into Report.Gaps, pinned fragment-by-fragment
	// by TestRestGapsNameEveryStructuralLimit, because a limit that lives
	// only in a Go doc comment is a limit nothing but a source reader ever
	// sees (Review Important 3) — this comment is the pointer FOR THE
	// CODE READER, staticGaps() is what an operator actually reads:
	//
	//   - the APPLICATION'S OWN DIRECTORY, which the real loader actually
	//     consults FIRST. It is NOT row 0 of this trail — this builder's
	//     call (spec §9's open question) is that it stays out: the
	//     Finding this trail hangs off of already carries HijackPath and
	//     Writable for exactly that directory (analyzeBinary's own
	//     side-by-side check), so a renderer synthesises row 0 from those
	//     existing fields instead of this package duplicating that
	//     measurement into a second place it could drift from.
	//   - per-user PATH (only the machine environment is read)
	//   - SetDllDirectory (a process can redirect its own search at
	//     runtime; nothing here observes a future launch's call)
	//   - .local / DevOverrideEnable redirection (checkDotLocalPolicy
	//     reports only whether the MECHANISM is available on this host,
	//     not whether it intervenes for any specific name)
	//   - SxS / WinSxS manifest resolution, which does not follow this
	//     search order at all when it applies
	//   - the KnownDLLs short-circuit: a name resolved there (readKnownDLLs,
	//     isKnown) never reaches analyzeBinary's import loop and so never
	//     gets a trail built for it in the first place
	//   - the CURRENT DIRECTORY. SafeDllSearchMode moves it after the
	//     system directories by default, and it is process-state for a
	//     FUTURE launch this hunt cannot observe, not a filesystem fact —
	//     spec §7.3a's own named limit, carried here rather than only in
	//     a renderer's legend
	//
	// A NAMED LIMIT IN THE DATA ITSELF, NOT ONLY IN A RENDERER'S LEGEND:
	// ERROR_BAD_NETPATH — the error a UNC machine-PATH entry on an
	// unreachable host returns from a stat — satisfies os.IsNotExist on
	// Windows (syscall/syscall_windows.go's Errno.Is), so statPathOutcome's
	// shape, which statProbe's default mirrors and which this trail is
	// built on per spec, measures that entry as a confirmed PresenceAbsent
	// rather than PresenceUnknown. That reads as a free, takeable-looking
	// gap for a share nobody could actually look at — anti-goal 1,
	// inherited from statPathOutcome rather than introduced here, and not
	// this trail's to fix at the root (the spec mandates reusing that
	// shape). What IS this trail's to do, and what it does: every OTHER
	// stat failure it does see goes through as PresenceUnknown with its
	// error text in the step's own Note (SearchStep.Note carries the same
	// sentence, because a caller can hold a []SearchStep with no Finding
	// at all), so the one blind spot this inheritance leaves is named
	// here, in the data, for a ladder's legend to repeat — rather than
	// only ever living in a comment nobody renders.
	//
	// A SECOND NAMED LIMIT A DIRECTORY CAN TRIP (Review Critical 1): a
	// step whose Presence is Unknown and whose Note describes a
	// DIRECTORY occupying the position (searchTrail's own doc comment,
	// dllhunt.go) means a name-colliding directory was found there —
	// adversary-reachable with nothing more than FILE_ADD_SUBDIRECTORY —
	// and such a step is never marked takeable (it is Unknown, not a
	// measured Absent) and never resolved to (searchTrail never sets
	// `resolved` from it).
	//
	// A THIRD NAMED LIMIT: AN UNSET %WINDIR% SHORTENS THIS TRAIL, AND
	// SAYS SO IN Report.Gaps, NOT ON THE TRAIL ITSELF (Review, follow-up
	// round). When the environment this hunt runs in has no %WINDIR% —
	// a stripped or remote-exec launch, not merely an unusual host — the
	// System32/System/%WINDIR% triad cannot be built at all and is
	// dropped from this trail entirely; the machine PATH entries, which
	// never depended on %WINDIR%, are still walked and still real. hunt()
	// puts ONE Report.Gaps entry at the start of the run naming this,
	// rather than repeating the same sentence on every Finding's trail —
	// so a SHORT trail on its own does not say WHY it is short; the gap
	// is what does.
	SearchTrail []SearchStep `json:"search_trail,omitempty"`

	// Writable is attacker-relative: can an UNPRIVILEGED principal write here,
	// regardless of the token this process holds.
	Writable Writability `json:"writable"`
	// WritableBy names the principals that have it, because "Users" and
	// "NETWORK SERVICE" are very different attack paths.
	WritableBy []string `json:"writable_by,omitempty"`

	// Trigger is what causes the load: service, task, run-key, com, logon,
	// process-create, manual.
	Trigger string `json:"trigger,omitempty"`
	// RunsAs is the account the loading process runs as, when known. This is
	// what decides whether the finding is an LPE or just code execution.
	RunsAs string `json:"runs_as,omitempty"`
	// AutoStart is derived from the trigger's configuration, NOT from a reboot
	// test — stated so nobody reads it as verified persistence.
	AutoStart bool `json:"auto_start,omitempty"`

	// Loader is the --verify-load verdict.
	Loader LoaderVerdict `json:"loader,omitempty"`
	// LoaderNote says where the loader actually resolved the name.
	LoaderNote string `json:"loader_note,omitempty"`

	// HijackLibs is the public write-up, when the DLL is a documented one.
	HijackLibs *HLEntry `json:"hijacklibs,omitempty"`

	// Verified is true only when a proof signal was obtained: a loader-verified
	// win. It is a FIELD AND NOT A COMMENT for the same reason
	// pkg/privesc.GTFO.Verified is — the difference reaches the operator, and
	// an unverified finding that presents as verified is how a report comes to
	// claim an attack path that does not exist.
	Verified bool `json:"verified"`
	// Confidence is THREE-STATE, not a bool (Review, round 3 — "Confident
	// is a two-state field on a three-state axis, defaulting to the
	// wrong state"). A plain `Confident bool` defaulted to `false` for
	// EVERY Kind this package produces outside analyzeBinary's import
	// loop (AppInit, AppCert, IFEO, DotLocal, EnvPath, KnownDLLDrift),
	// none of which has an indeterminate axis to be confident OR
	// indeterminate about at all — so "not applicable" rendered
	// identically to "this classification is not settled", the exact
	// measurement-never-taken-renders-as-measured collapse this field
	// exists to prevent, in the very field added to close it.
	//
	// ConfidenceNotApplicable (the zero value, "") is for every Kind
	// with no side-by-side/search-order axis at all — mirroring
	// SidePresence's own empty-string convention exactly, and requiring
	// no explicit assignment anywhere outside analyzeBinary for the
	// identical reason: there is nothing to be confident OR
	// indeterminate about, so nothing needs to say so.
	//
	// ConfidenceConfirmed is for KindSideload (side confirmed Present), a
	// confirmed KindPhantom (side confirmed Absent, trail confirmed
	// absent everywhere, never empty), or a confirmed KindSearchOrder
	// (side confirmed Absent, trail confirms a real resolution with
	// nothing Unknown ahead of it in the order).
	//
	// ConfidenceIndeterminate is for every INDETERMINATE classification
	// classifyHijack produces — an unreadable side-by-side probe, a
	// directory collision at row 0, or a search-order trail with an
	// Unknown step and no confirmed resolution before it — all three of
	// which currently share `"kind":"search-order"` with the confirmed
	// case (Review Important 4, round 2) and are distinguished from it
	// ONLY by this field and SidePresence, not by Kind, not by parsing
	// Evidence. finalize() (below) caps Severity at SevMedium for every
	// ConfidenceIndeterminate finding AFTER correlate's citation-driven
	// raise runs — not only in analyzeBinary — because a HijackLibs
	// citation's raise() runs AFTER analyzeBinary's own cap and BEFORE
	// the StaticOnly() cap, and StaticOnly() is false once HijackLibs !=
	// nil, so a citation on an indeterminate finding could otherwise
	// reach SevHigh untouched (Review, round 3 — measured through the
	// real correlate+finalize pipeline with a cited DLL).
	//
	// Verified and Confidence answer different questions and are not
	// substitutes for each other: Verified says the real Windows loader
	// was asked (--verify-load, an opt-in, writing probe); Confidence
	// says whether the STATIC measurement this classification rests on —
	// the side-by-side stat and the search-order walk, both always taken
	// — was complete enough to trust the Kind it produced. A finding can
	// be ConfidenceConfirmed and unverified (the ordinary static case),
	// ConfidenceIndeterminate and verified (the loader resolved SOMETHING,
	// but this package's own static read of the position was still
	// incomplete), or ConfidenceNotApplicable regardless of Verified.
	Confidence Confidence `json:"confidence,omitempty"`

	Evidence []string `json:"evidence,omitempty"`
	Requires []string `json:"requires,omitempty"`
	ATTACK   []string `json:"attack,omitempty"`
}

// Confidence is Finding.Confidence's three-state vocabulary. See that
// field's own doc comment for the full reasoning; kept as its own named
// type (rather than a bare bool or a reuse of Presence) because its three
// values mean something specific to a CLASSIFICATION's completeness, not
// to a filesystem presence check or a writability verdict — reusing
// Presence's vocabulary here would let a reader mistake "confirmed" for
// "present" or "indeterminate" for "unknown-the-filesystem-fact", which
// are related ideas but not the same one.
type Confidence string

const (
	// ConfidenceNotApplicable is the zero value: this Kind has no
	// side-by-side/search-order axis to be confident or indeterminate
	// about at all.
	ConfidenceNotApplicable Confidence = ""
	// ConfidenceConfirmed means the classification rests on a fully
	// measured side-by-side presence and search-order trail.
	ConfidenceConfirmed Confidence = "confirmed"
	// ConfidenceIndeterminate means at least one of those two
	// measurements did not complete, and the Kind/Severity this Finding
	// carries is the honest, capped reading of an incomplete picture —
	// never the confident one a complete picture would have produced.
	ConfidenceIndeterminate Confidence = "indeterminate"
)

// confidenceOf turns classifyHijack's own bool (hijackVerdict.Confident,
// which has no "not applicable" case to represent because classifyHijack
// is only ever called for a DLL-import classification — the one place
// this axis always applies) into the Finding-level three-state field.
func confidenceOf(confident bool) Confidence {
	if confident {
		return ConfidenceConfirmed
	}
	return ConfidenceIndeterminate
}

// StaticOnly reports whether the finding rests on header parsing alone. The
// renderer labels these, and sevCap() stops them reaching critical.
func (f Finding) StaticOnly() bool {
	return !f.Verified && f.HijackLibs == nil
}

// SourceStat records what was enumerated, so a count can never be read as
// "this is everything on the host".
type SourceStat struct {
	Source  string `json:"source"`
	Scanned int    `json:"scanned"`
	Note    string `json:"note,omitempty"`
}

// Report is the whole hunt.
type Report struct {
	Hostname string `json:"hostname,omitempty"`
	Platform string `json:"platform"`
	Arch     string `json:"arch,omitempty"`
	User     string `json:"user,omitempty"`
	Elevated bool   `json:"elevated"`

	Findings []Finding    `json:"findings"`
	Sources  []SourceStat `json:"sources,omitempty"`

	// KnownDLLs is this host's ACTUAL KnownDLLs section list, read from the
	// hive. pkg/pegraph has to assume a standard set; here it is measured, and
	// the delta is reported as a finding because it changes which search-order
	// claims are real.
	KnownDLLs []string `json:"known_dlls,omitempty"`

	// HijackLibsEntries is the size of the correlation set, stated so a match
	// count is read against a known denominator.
	HijackLibsEntries int `json:"hijacklibs_entries,omitempty"`

	// Probed is how many candidates the loader-verify probe actually tested.
	Probed int `json:"probed,omitempty"`

	ChecksRun  int      `json:"checks_run"`
	Gaps       []string `json:"gaps,omitempty"`
	DurationMS int64    `json:"duration_ms"`
	Summary    string   `json:"summary"`
}

// Options controls a hunt.
type Options struct {
	// Roots limits the file sweep. Empty means the default set.
	Roots []string
	// Target scopes the whole hunt to one binary, directory or file name.
	Target string
	// Categories filters by Kind. Empty means all.
	Categories []string
	// LPEOnly drops anything that is not writable by an unprivileged
	// principal — the configuration in which every surviving finding is a real
	// local-privilege-escalation lead.
	LPEOnly bool
	// VerifyLoad opts into the loader probe. It WRITES a file, transiently.
	VerifyLoad bool
	// Scope is an operator-supplied allowlist of directory prefixes the probe
	// may write into. Default-deny once set; an unset scope proceeds with a
	// warning, which is this project's P5 blast-radius posture.
	Scope       []string
	MaxFindings int
	MaxFiles    int
	Timeout     time.Duration
}

const (
	defaultMaxFindings = 400
	defaultMaxFiles    = 4000
	defaultTimeout     = 90 * time.Second
)

func (o *Options) applyDefaults() {
	if o.MaxFindings <= 0 {
		o.MaxFindings = defaultMaxFindings
	}
	if o.MaxFiles <= 0 {
		o.MaxFiles = defaultMaxFiles
	}
	if o.Timeout <= 0 {
		o.Timeout = defaultTimeout
	}
}

// Hunt runs the enumeration. The platform-specific half lives in
// hunt_windows.go; everywhere else hunt_other.go refuses honestly rather than
// returning an empty report that reads as "clean".
func Hunt(ctx context.Context, opts Options) *Report {
	opts.applyDefaults()
	start := time.Now()

	rep := hunt(ctx, opts)
	rep.Platform = runtime.GOOS
	rep.Arch = runtime.GOARCH

	correlate(rep)
	finalize(rep, opts, start)
	return rep
}

// correlate attaches HijackLibs citations and lets a match RAISE severity.
// It never lowers one: the dataset's silence is not evidence.
func correlate(rep *Report) {
	if err := HijackLibsErr(); err != nil {
		rep.Gaps = append(rep.Gaps,
			"HijackLibs correlation was SKIPPED (the embedded snapshot failed to decode: "+
				err.Error()+") — findings below carry no citation, which is not the same as no match")
		return
	}
	rep.HijackLibsEntries = HijackLibsCount()
	for i := range rep.Findings {
		f := &rep.Findings[i]
		if f.DLL == "" {
			continue
		}
		e, ok := HijackLibsLookup(f.DLL)
		if !ok {
			continue
		}
		f.HijackLibs = e
		f.Evidence = append(f.Evidence,
			"documented in HijackLibs as "+strings.Join(e.Types, "/")+
				" ("+nonEmpty(e.Vendor, "vendor unknown")+"): "+e.URL)
		// A citation is a proof signal in the same sense a fired probe is: it
		// is independent of our own parsing. One step up, never past the cap.
		f.Severity = raise(f.Severity)
	}
}

func finalize(rep *Report, opts Options, start time.Time) {
	// Category filter.
	if len(opts.Categories) > 0 {
		keep := map[string]bool{}
		for _, c := range opts.Categories {
			keep[strings.ToLower(strings.TrimSpace(c))] = true
		}
		var out []Finding
		for _, f := range rep.Findings {
			if keep[string(f.Kind)] {
				out = append(out, f)
			}
		}
		rep.Findings = out
	}
	// LPE filter: only positions an unprivileged principal can actually write.
	if opts.LPEOnly {
		var out []Finding
		for _, f := range rep.Findings {
			if f.Writable == WriteYes {
				out = append(out, f)
			}
		}
		rep.Findings = out
	}

	// Cap unverified static claims. This is the tier gate: header parsing
	// alone, however clean, does not reach the top severity.
	//
	// THE INDETERMINACY CAP RUNS HERE TOO, NOT ONLY IN analyzeBinary
	// (Review, round 3 — measured through the REAL correlate+finalize
	// pipeline with a HijackLibs-cited DLL, version.dll, which the
	// embedded snapshot actually carries). Hunt() runs correlate(rep)
	// BEFORE finalize(rep, ...), and correlate's own `f.Severity =
	// raise(f.Severity)` for a cited DLL runs AFTER analyzeBinary's own
	// MaxSeverity cap (hunt_windows.go) ever had a chance to apply — so a
	// citation on an indeterminate finding (Finding.Confidence ==
	// ConfidenceIndeterminate) could push SevMedium to SevHigh untouched.
	// StaticOnly()'s own cap, immediately below, CANNOT catch this:
	// StaticOnly() is false the moment HijackLibs != nil, and a citation
	// is exactly what makes it non-nil. So this is a SECOND, independent
	// application of the same ceiling analyzeBinary already applies once
	// — not a duplicate of the StaticOnly cap, which answers a different
	// question (was this ever verified) than this one does (was the
	// STATIC read of the position itself complete). Capped at the SAME
	// SevMedium ceiling analyzeBinary's own MaxSeverity uses for every
	// indeterminate branch, not a second, independently chosen number
	// that could drift from it.
	for i := range rep.Findings {
		if rep.Findings[i].StaticOnly() {
			rep.Findings[i].Severity = sevCap(rep.Findings[i].Severity, SevMedium)
		}
		if rep.Findings[i].Confidence == ConfidenceIndeterminate {
			rep.Findings[i].Severity = sevCap(rep.Findings[i].Severity, SevMedium)
		}
	}

	sortFindings(rep.Findings)
	if len(rep.Findings) > opts.MaxFindings {
		rep.Gaps = append(rep.Gaps, fmt.Sprintf(
			"output truncated at %d findings (max-findings) — raise it or narrow with --target/--only",
			opts.MaxFindings))
		rep.Findings = rep.Findings[:opts.MaxFindings]
	}

	rep.DurationMS = time.Since(start).Milliseconds()
	rep.Summary = summarize(rep)
}

func sortFindings(fs []Finding) {
	sort.SliceStable(fs, func(i, j int) bool {
		a, b := fs[i], fs[j]
		if sevRank(a.Severity) != sevRank(b.Severity) {
			return sevRank(a.Severity) > sevRank(b.Severity)
		}
		// Verified before unverified at the same severity: it is the thing the
		// operator should act on first.
		if a.Verified != b.Verified {
			return a.Verified
		}
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		if a.Binary != b.Binary {
			return a.Binary < b.Binary
		}
		return a.DLL < b.DLL
	})
}

func summarize(rep *Report) string {
	if len(rep.Findings) == 0 {
		return "no hijack positions found in what was enumerated"
	}
	var verified, cited, system int
	var writableYes, writableNo, writableUnknown int
	var positionFindings, takeable, notTakeable, couldNotSayTakeable int
	counts := map[Severity]int{}
	for _, f := range rep.Findings {
		counts[f.Severity]++
		if f.Verified {
			verified++
		}
		switch f.Writable {
		case WriteYes:
			writableYes++
		case WriteNo:
			writableNo++
		case WriteUnknown:
			writableUnknown++
		}
		// THE TAKEABLE CENSUS IS A CONJUNCTION, NOT A WRITABILITY ALIAS
		// (Review Important 3, round 2). Spec §7.5a: "a row is marked
		// takeable only when writability is yes and presence is a
		// measured absent. Any unknown on either axis renders as
		// cannot say." The pre-fix code called the writability-only
		// figure "takeable", so every KindSideload finding (the real
		// file is already THERE, occupying the position) and every
		// Unknown-side finding in a writable directory counted as
		// "takeable" — a host with 139 writable-but-unreadable
		// positions printed "139 takeable", §7.5a's own named failure
		// mode with the sign flipped.
		//
		// SCOPED TO FINDINGS THAT ACTUALLY MEASURE A SIDE-BY-SIDE
		// PRESENCE: Finding.SidePresence is "" for every Kind this
		// package produces OUTSIDE analyzeBinary's import loop
		// (AppInit, AppCert, IFEO, DotLocal, EnvPath, KnownDLLDrift) —
		// none of them has a "DLL search-order position" to conjoin
		// presence with, and folding them into either side of this
		// census (by, say, reading "" as PresenceAbsent) would invent a
		// measurement never taken. They are counted in the plain
		// writability tally above, which IS the whole measurement those
		// Kinds make, and left out of positionFindings/takeable/
		// notTakeable/couldNotSayTakeable entirely.
		if f.SidePresence != "" {
			positionFindings++
			switch {
			case f.SidePresence == PresenceUnknown || f.Writable == WriteUnknown:
				couldNotSayTakeable++
			case f.Writable == WriteYes && f.SidePresence == PresenceAbsent:
				takeable++
			default:
				notTakeable++
			}
		}
		if f.HijackLibs != nil {
			cited++
		}
		if strings.Contains(strings.ToUpper(f.RunsAs), "SYSTEM") {
			system++
		}
	}
	var parts []string
	for _, s := range []Severity{SevCritical, SevHigh, SevMedium, SevLow, SevInfo} {
		if counts[s] > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", counts[s], s))
		}
	}
	out := strings.Join(parts, ", ")
	// THREE NUMBERS, NEVER ONE (spec §7.5a, carried to Task 8 — "the header
	// statistic becomes three numbers, not one: takeable / not takeable /
	// could not say. '0 of 139' would otherwise hide a host where we simply
	// could not read anything"). This first triad is honestly about
	// WRITABILITY ALONE — it is named that way, not "takeable" (Review
	// Important 3), because it is the plain per-finding Writable census
	// the single-figure predecessor ("N writable by an unprivileged
	// principal") used to report: that figure read "0 writable"
	// identically whether every directory's DACL check actually came
	// back No, or every one of them FAILED — the exact Writability
	// collapse this whole plan exists to close, one layer up from the
	// per-finding field it was already summing.
	out += fmt.Sprintf(" · writable by an unprivileged principal: %d yes, %d no, %d could not measure",
		writableYes, writableNo, writableUnknown)
	// THE SECOND TRIAD IS THE ACTUAL §7.5a TAKEABLE CENSUS — writability
	// CONJOINED with a measured absent side-by-side presence — scoped
	// explicitly to the findings that measure one at all (positionFindings).
	if positionFindings > 0 {
		out += fmt.Sprintf(" · of %d search-order position finding(s): %d takeable (writable AND "+
			"confirmed absent at the hijack position), %d not takeable, %d could not say",
			positionFindings, takeable, notTakeable, couldNotSayTakeable)
	} else {
		out += " · no search-order position findings in this report to assess takeability for"
	}
	if verified > 0 {
		out += fmt.Sprintf(" · %d loader-verified", verified)
	}
	if cited > 0 {
		out += fmt.Sprintf(" · %d documented in HijackLibs", cited)
	}
	if system > 0 {
		out += fmt.Sprintf(" · %d load into a SYSTEM process", system)
	}
	return out
}

func sevRank(s Severity) int {
	switch s {
	case SevCritical:
		return 4
	case SevHigh:
		return 3
	case SevMedium:
		return 2
	case SevLow:
		return 1
	}
	return 0
}

func raise(s Severity) Severity {
	switch s {
	case SevInfo:
		return SevLow
	case SevLow:
		return SevMedium
	case SevMedium:
		return SevHigh
	case SevHigh:
		return SevCritical
	}
	return s
}

func sevCap(s, max Severity) Severity {
	if sevRank(s) > sevRank(max) {
		return max
	}
	return s
}

func nonEmpty(s, fallback string) string {
	if strings.TrimSpace(s) == "" {
		return fallback
	}
	return s
}

// String renders the operator-facing report. Shape follows pkg/privesc so the
// two read alike, including the rest-gaps block at the end — a hunt that does
// not say what it did NOT look at invites the reader to treat it as complete.
func (r *Report) String() string {
	var b strings.Builder
	fmt.Fprintf(&b, "dllhunt — %s@%s (%s/%s)\n",
		nonEmpty(r.User, "?"), nonEmpty(r.Hostname, "?"), r.Platform, r.Arch)
	if r.Elevated {
		b.WriteString("  token: ELEVATED — writability below is still attacker-relative, " +
			"so System32 does NOT read as writable\n")
	} else {
		b.WriteString("  token: standard user — the most trustworthy configuration for LPE triage\n")
	}
	if len(r.KnownDLLs) > 0 {
		fmt.Fprintf(&b, "  KnownDLLs: %d entries read from the hive (measured, not assumed)\n", len(r.KnownDLLs))
	}
	if r.HijackLibsEntries > 0 {
		fmt.Fprintf(&b, "  correlated against %d HijackLibs entries\n", r.HijackLibsEntries)
	}
	if r.Probed > 0 {
		fmt.Fprintf(&b, "  loader-verify: %d candidate(s) probed with the real Windows loader\n", r.Probed)
	}
	fmt.Fprintf(&b, "  %d check(s) in %dms — %s\n", r.ChecksRun, r.DurationMS, r.Summary)

	if len(r.Sources) > 0 {
		b.WriteString("\n  enumerated:\n")
		for _, s := range r.Sources {
			fmt.Fprintf(&b, "    %-18s %d", s.Source, s.Scanned)
			if s.Note != "" {
				fmt.Fprintf(&b, "  (%s)", s.Note)
			}
			b.WriteString("\n")
		}
	}

	for _, sev := range []Severity{SevCritical, SevHigh, SevMedium, SevLow, SevInfo} {
		var group []Finding
		for _, f := range r.Findings {
			if f.Severity == sev {
				group = append(group, f)
			}
		}
		if len(group) == 0 {
			continue
		}
		fmt.Fprintf(&b, "\n[%s]\n", strings.ToUpper(string(sev)))
		for _, f := range group {
			mark := " "
			switch {
			case f.Verified:
				mark = "+"
			// AN INDETERMINATE CLASSIFICATION GETS ITS OWN MARK, AHEAD OF
			// StaticOnly (Review, round 3: "the only distinguisher,
			// Confident, is not printed by Report.String() at all" — so
			// in the default static path, a confirmed phantom and an
			// indeterminate one both rendered identically, `~`, with
			// nothing in the TEXT report telling them apart). Checked
			// before StaticOnly() because every indeterminate finding is
			// also StaticOnly (no indeterminate Kind is ever Verified or
			// HijackLibs-cited in a way that changes what IS known about
			// the position itself) and `?` is the more specific, more
			// actionable claim: not merely "no proof signal yet" but
			// "this package's own static read did not complete".
			case f.Confidence == ConfidenceIndeterminate:
				mark = "?"
			case f.StaticOnly():
				mark = "~"
			}
			fmt.Fprintf(&b, "  %s %s  (%s · %s)\n", mark, f.Title, f.ID, f.Kind)
			if f.HijackPath != "" {
				fmt.Fprintf(&b, "      drop: %s\n", f.HijackPath)
			}
			fmt.Fprintf(&b, "      writable: %s", f.Writable)
			if len(f.WritableBy) > 0 {
				fmt.Fprintf(&b, " (%s)", strings.Join(f.WritableBy, ", "))
			}
			if f.RunsAs != "" {
				fmt.Fprintf(&b, "   runs as: %s", f.RunsAs)
			}
			if f.Trigger != "" {
				fmt.Fprintf(&b, "   trigger: %s", f.Trigger)
			}
			if f.AutoStart {
				b.WriteString("   auto-start (from configuration, NOT a reboot test)")
			}
			b.WriteString("\n")
			if f.Loader != VerdictNotRun {
				fmt.Fprintf(&b, "      loader: %s", f.Loader)
				if f.LoaderNote != "" {
					fmt.Fprintf(&b, " — %s", f.LoaderNote)
				}
				b.WriteString("\n")
			}
			for _, e := range f.Evidence {
				fmt.Fprintf(&b, "      · %s\n", e)
			}
			for _, rq := range f.Requires {
				fmt.Fprintf(&b, "      ? still unproven: %s\n", rq)
			}
			if f.StaticOnly() {
				b.WriteString("      ~ STATIC-ONLY: header parsing alone. Run with --verify-load " +
					"to ask the real loader, which is the only thing that settles it.\n")
			}
		}
	}

	b.WriteString("\n  (+ = a proof signal was obtained · ? = classification is INDETERMINATE " +
		"(an unreadable probe or trail) · ~ = static-only, capped below high)\n")

	if len(r.Gaps) > 0 {
		b.WriteString("\n  rest-gaps (NOT checked / NOT shipped):\n")
		for _, g := range r.Gaps {
			fmt.Fprintf(&b, "    - %s\n", g)
		}
	}
	return b.String()
}

// staticGaps is what this hunt structurally does not look at. Written once,
// here, so the list cannot drift away from what the code does.
func staticGaps() []string {
	return []string{
		"NO EXECUTION CONFIRMATION. Nothing here drops a DLL that gets loaded and reports back. " +
			"Proving execution means planting a library in an auto-start position and triggering a " +
			"service, task or COM activation on a live host; --verify-load stops one step short " +
			"on purpose and proves only the SEARCH ORDER.",
		"COM AutoElevation and manifest autoElevate UAC-bypass discovery are NOT implemented. " +
			"Those need the CLSID hive walked and System32 manifests parsed for " +
			"<autoElevate>true</autoElevate>, and the side-load simulation they enable writes to " +
			"disk — a different risk shape from this read-only sweep.",
		"NO ETW RUNTIME VISIBILITY. Anything a process loads later with LoadLibrary is invisible " +
			"to an import-table parse, and that is where a great deal of the interesting " +
			"behaviour lives. The `logtap` command is the runtime view.",
		"WRITABILITY IS A DACL VERDICT, not a write test. It cannot see share permissions, the " +
			"mandatory-integrity label, or a file-system filter — so it over-approximates in rare " +
			"cases. --verify-load is what settles a specific candidate.",
		"SxS / WinSxS manifest resolution is not parsed. An assembly resolved through a manifest " +
			"does not follow the plain search order, so a finding for such a DLL may be dead.",
		"Unquoted service paths are resolved rather than reported: that vector plants an " +
			"EXECUTABLE, not a DLL, and belongs in `privesc` rather than here.",
		"The HijackLibs snapshot is a point-in-time copy. A non-match means the DLL is not in " +
			"the published set, never that it is safe.",
		"THE SEARCH-ORDER TRAIL (Finding.SearchTrail) COVERS ONLY System32, System, %WINDIR%, " +
			"and the machine PATH. It does NOT cover: per-user PATH (only the machine " +
			"environment is read), SetDllDirectory (a process can redirect its own search at " +
			"runtime; nothing here observes a future launch's call), .local / " +
			"DevOverrideEnable redirection (checkDotLocalPolicy reports only whether the " +
			"mechanism is AVAILABLE, not whether it intervenes for a specific name), the " +
			"KNOWNDLLS short-circuit (a name resolved there never reaches this trail at all), " +
			"or the CURRENT DIRECTORY (SafeDllSearchMode moves it after the system " +
			"directories, and it is process state for a future launch, not a filesystem " +
			"fact). A UNC machine-PATH entry on an unreachable host also reads as a confirmed " +
			"absent rather than unknown: ERROR_BAD_NETPATH satisfies os.IsNotExist on " +
			"Windows, the same shape statPathOutcome uses and this trail reuses — a free, " +
			"takeable-looking gap for a share nobody could actually look at.",
	}
}

// staticGapsForTest exposes the honesty text to the test in this package, which
// runs on hosts where the Windows hunt itself cannot.
func staticGapsForTest() []string { return staticGaps() }

// ─────────────────────────────────────────────────────────────────────────────
//  The search-order trail — portable, so it can be watched failing here
// ─────────────────────────────────────────────────────────────────────────────
//
// PRE-FLIGHT RULING F1. hunt_windows.go's resolveInSearchOrder is
// `//go:build windows` and cannot be called, let alone watched failing,
// from this darwin console. So the WALK — the thing that used to return
// only the first hit and silently discard every miss — lives here instead,
// portable, taking the ordered directory list resolveInSearchOrder already
// builds, the statProbe/dirProbe seam (presence.go, Task 6 and this
// task's own addition) for presence, and a WRITABLE FUNCTION PASSED IN BY
// THE CALLER for writability. resolveInSearchOrder becomes a thin
// wrapper: it keeps its existing signature (a single string) for its
// existing callers, and calls this for the walk itself.
//
// WRITABILITY IS A PARAMETER, NOT THE PACKAGE-LEVEL writableProbe VAR —
// corrected after review found the first draft always calling
// writableProbe(d) directly cost this hunt real findings: analyzeBinary's
// own (*hunter).writable caches a directory's DACL verdict
// (hunt_windows.go's writeCache) because the real check is a
// GetNamedSecurityInfo ACE walk, expensive enough that running it
// uncached for every directory on EVERY non-present import — three times
// per import, before this fix, because analyzeBinary also called
// resolveInSearchOrder twice more — turned "build the ladder" into a
// multiplier on the whole hunt's DACL-walk budget, paid for by
// resolveInSearchOrder's own MaxFiles/Timeout silently truncating
// elsewhere. Taking writable as a parameter lets resolveInSearchOrder
// pass the uncached package seam (it has no cache to offer) while
// analyzeBinary passes h.writable (the cache) and the trail and the
// Kind/Severity decision become ONE measurement instead of three separate
// ones that could disagree with each other on the very Finding they
// both feed.

// searchTrail walks dirs, in the order given — which IS the loader's
// consult order, by construction, because the caller built it that way —
// and asks the probe seam about dll at each one. It returns every step,
// never discarding a miss or collapsing an unknown, plus resolved: the
// FIRST directory where dll was CONFIRMED present (the loader's actual
// resolution within this list — the first, specifically, because that is
// the entire meaning of "search order": whichever position comes earlier
// wins, and a later match never overrides it), or "" when none of them
// has it or the only match found is a directory collision (below).
//
// Index is assigned from the number of steps already recorded, not from
// the loop position in dirs, so a skipped blank directory entry never
// leaves a gap in the sequence a renderer would read as a missing rung.
// Nothing in this package currently hands searchTrail a list containing
// one — splitPath (hunt_windows.go) already filters it, and dllSearchDirs
// refuses to build a list at all when %WINDIR% is unset rather than
// include the blank entry that would otherwise be its third element (see
// orderedSearchDirs, paths.go) — but searchTrail is a general portable
// function and this guard is kept for any caller, test or future, that
// hands it one directly.
//
// A DIRECTORY SHARING THE DLL'S NAME IS NEITHER PRESENT NOR ABSENT, AND
// THIS IS ADVERSARY-REACHABLE (CRITICAL finding, review of this task's
// first draft). os.Stat succeeds identically for a file and for a
// directory of the same name, and the pre-Task-7 resolveInSearchOrder
// loop filtered `!st.IsDir()` deliberately — someone wrote that check on
// purpose, and the first draft of this function dropped it. Creating a
// directory named `foo.dll` needs only FILE_ADD_SUBDIRECTORY, which
// acl_windows.go already counts as attacker-writable, so an unprivileged
// principal could plant a colliding directory in a writable machine-PATH
// entry and have this tool report that position as occupied by "the real
// library", suppressing the exact writable-and-genuinely-absent finding
// this tool exists to surface, host-wide, for that DLL name. Neither
// existing answer is honest once dirProbe confirms the collision: Present
// is false (a directory is not the genuine library and the loader will
// not load it as one) and Absent is also false (a FILE named dll cannot
// be created where a directory of that name already exists, so the
// position is not open either) — PresenceUnknown is the only answer that
// makes no false claim, and it is why `resolved` correctly stays ""
// rather than ever pointing at a directory.
func searchTrail(
	dll string,
	dirs []string,
	writable func(string) (Writability, []string, []string),
) (trail []SearchStep, resolved string) {
	for _, d := range dirs {
		if d == "" {
			continue
		}
		step := probeSearchStep(d, dll, writable)
		step.Index = len(trail)
		trail = append(trail, step)
		if step.Presence == PresencePresent && resolved == "" {
			resolved = filepath.Join(d, dll)
		}
	}
	return trail, resolved
}

// probeSearchStep asks the probe seam (presence.go) about dll inside
// directory d and turns the three raw signals — statProbe's Presence, its
// error (when the look genuinely failed), and dirProbe's directory check
// (the collision this comment's own section names) — into one SearchStep.
// Index is left at its zero value; the two callers set it themselves:
// searchTrail (above), from the running count of steps already recorded,
// and analyzeBinary's own row-0 side-by-side check (hunt_windows.go), which
// has no "position in the search order" to assign at all — the image's own
// directory is never itself a member of the trail (Finding.SearchTrail's
// own doc comment: "it is NOT row 0 of this trail").
//
// EXTRACTED FROM searchTrail'S OWN LOOP BODY (Task 8), NOT WRITTEN FRESH.
// Task 7's review put the missing dirProbe check on row 0 explicitly in
// this task's inbox (progress.md: "the same adversary-reachable collision
// survives at row 0" — analyzeBinary's side-by-side check ran statProbe
// with no dirProbe at all, so a directory named dll beside the trigger
// binary — needing only FILE_ADD_SUBDIRECTORY to create, which
// acl_windows.go already counts as attacker-writable — still read as
// PresencePresent there and was reported as "the real library IS already
// here", KindSideload/SevMedium, suppressing the writable,
// genuinely-open finding this tool exists to surface at exactly the
// position dll-proxy can install into (spec §7.3). Writing a second,
// parallel implementation of the exact collision logic searchTrail already
// has — rather than sharing it — is how two honest-sounding checks drift
// apart from each other over time; this is the one piece of logic that now
// backs both the trail's own rows and analyzeBinary's side-by-side check.
//
// A DIRECTORY SHARING dll'S NAME IS NEITHER PRESENT NOR ABSENT: os.Stat
// succeeds identically for a file and for a directory of the same name.
// Present is false (a directory is not the genuine library, and the
// loader will not load it as one); Absent is also false (a FILE named dll
// cannot be created where a directory of that name already exists, so the
// position is not open either). PresenceUnknown is the only answer that
// makes no false claim.
func probeSearchStep(d, dll string, writable func(string) (Writability, []string, []string)) SearchStep {
	p := filepath.Join(d, dll)
	pres, err := statProbe(p)
	var note string
	var reason UnknownReason
	switch {
	case pres == PresencePresent && dirProbe(p):
		pres = PresenceUnknown
		reason = UnknownReasonDirectoryCollision
		note = "a DIRECTORY named " + dll + " occupies this position: the loader will " +
			"not load it as the genuine library, and a file of that name cannot be " +
			"created where a directory of that name already exists"
	case pres == PresenceUnknown && err != nil:
		// A genuine look-failure (permission denied, a broken mount, a
		// transient I/O error) — SearchStep.Note's own doc comment names
		// the one case (ERROR_BAD_NETPATH) that never reaches this branch
		// at all because statProbe's realStatProbe mirrors
		// statPathOutcome, which measures it as a confirmed Absent with
		// no error instead.
		reason = UnknownReasonLookFailed
		note = err.Error()
	}
	w, _, _ := writable(d)
	return SearchStep{Dir: d, Presence: pres, Writable: w, Note: note, Reason: reason}
}

// ─────────────────────────────────────────────────────────────────────────────
//  Task 8 — the Kind/Severity decision, portable so it can be watched
//  failing from this console even though hunt_windows.go's analyzeBinary
//  (the only caller) is `//go:build windows`.
// ─────────────────────────────────────────────────────────────────────────────
//
// PRE-FLIGHT RULING F1, applied here the same way it was applied to
// Task 7's searchTrail: the DECISION itself — not merely the probe — has
// to be portable for a guard to be watchable on this console. The windows
// call site becomes the thin wrapper ruling F1 asks for: gather side (the
// SearchStep for the image's own directory, via probeSearchStep) and trail
// (the rest of the search order, via searchTrail), then hand both here.

// trailConfirmsAbsence reports whether every directory in trail was
// CONFIRMED absent — never Present, never Unknown. It is the only state
// honest enough to back KindPhantom/SevHigh's claim that a name is "simply
// unclaimed": a trail containing even one Unknown step means at least one
// directory in the search order could not be read, so the name's true
// location there is not established either way.
//
// AN EMPTY TRAIL IS NOT CONFIRMED ABSENT. resolveInSearchOrder's
// pre-Task-8 contract read `resolved == ""` as the whole signal for
// "nowhere" — true when every directory really was confirmed absent, but
// EQUALLY true when the trail is empty (nothing was looked at at all —
// e.g. a future caller handing searchTrail zero directories) or when it is
// entirely Unknown (every directory on the machine PATH momentarily
// unreadable). Both of those are "nothing was looked at", not "everywhere
// was looked at and nothing was there" — an unmeasured state that must
// never render as the strongest, most confident claim this package makes.
// This is Task 7's review's own carried-forward finding (progress.md: "a
// trail that is entirely Unknown resolves to \"\" and is reported as a
// confirmed phantom at high severity on a host where nothing could be
// read") — §8.1's defect restated from the search-order side rather than
// the side-by-side one.
func trailConfirmsAbsence(trail []SearchStep) bool {
	if len(trail) == 0 {
		return false
	}
	for _, s := range trail {
		if s.Presence != PresenceAbsent {
			return false
		}
	}
	return true
}

// firstResolvedPath returns the loader's effective resolution for dll
// within trail — the first CONFIRMED present directory, joined with dll,
// IF AND ONLY IF nothing earlier in the order is Unknown — or ("", false)
// when it cannot say. This is the same value searchTrail's own `resolved`
// return already carries; classifyHijack derives it from trail directly,
// rather than taking it as a separate string parameter, because the whole
// point of this task's fix is that the DECISION must be driven by the
// trail's actual per-step state, not by a bare string that reads
// identically for "walked everywhere and found nothing" and "could not
// walk at all".
//
// CRITICAL 1 FROM REVIEW, ROUND 2: the first draft of this function
// walked the WHOLE trail looking for the first PresencePresent step,
// stepping straight past any PresenceUnknown ahead of it. Resolution
// ORDER is the entire question a search-order trail exists to answer
// (spec §7.5a: "which position is takeable depends on preceding the real
// one") — a trail of [System32=Unknown, C:\Windows=Present] walked past
// the Unknown and returned C:\Windows\foo.dll as a CONFIRMED resolution,
// when System32 — unreadable, never ruled out — could just as easily
// have been the real winner. The reviewer proved it by making this stop
// at the first Unknown (the honest behaviour) and watching nothing fail:
// the case was unpinned in both directions. So this now stops at the
// FIRST step that is not a measured Absent, full stop: a Present there
// is a confident resolution; an Unknown there means resolution within
// this trail cannot be established AT ALL, and everything after it —
// however confident on its own — is unreachable information, because an
// earlier, unexamined directory could have shadowed it. Walking off the
// end having seen only Absent steps is also confident: there is nothing
// left unexamined that could overturn an empty result.
func firstResolvedPath(trail []SearchStep, dll string) (resolved string, confident bool) {
	for _, s := range trail {
		switch s.Presence {
		case PresenceAbsent:
			continue
		case PresencePresent:
			return filepath.Join(s.Dir, dll), true
		default: // PresenceUnknown
			return "", false
		}
	}
	return "", true
}

// hijackVerdict is classifyHijack's return shape — a struct instead of a
// long positional tuple, now that round 2's review added two more facts
// (MaxSeverity, Confident) a plain multi-value return would have made
// easy to pass in the wrong order at the one call site. Unexported: this
// is a hand-off between classifyHijack (here) and analyzeBinary
// (hunt_windows.go) within this package, not a public contract.
type hijackVerdict struct {
	Kind     Kind
	Severity Severity
	// MaxSeverity caps what hunt_windows.go's own account/writability
	// escalation (raise(), hunt_windows.go) may ever raise Severity to
	// for THIS classification. SevCritical (the top of the scale, so the
	// cap is a no-op) for every CONFIRMED branch; SevMedium for every
	// INDETERMINATE one — see Confident's own doc comment for exactly
	// which branches those are. hunt_windows.go applies this as the LAST
	// step, after escalation, so a SYSTEM-owned trigger in a writable
	// directory cannot push an admittedly-unmeasured classification to
	// the one severity this package reserves for a CONFIRMED finding
	// (Review Critical 2 AND Important 1, round 2: the pre-fix cap lived
	// ONLY in hunt_windows.go, keyed ONLY on side.Presence == Unknown, so
	// (a) no portable test could ever observe it being removed, and (b)
	// an Absent side with an indeterminate TRAIL reached SevHigh anyway
	// — the exact same unmeasured-state-rendered-as-measured defect, on
	// the other axis, that this whole task exists to close).
	MaxSeverity Severity
	// Confident is true only for the three branches that rest on a fully
	// measured side-by-side presence and search-order trail: a confirmed
	// Present (Sideload), a confirmed Absent with every trail step
	// confirmed Absent (Phantom), or a confirmed Absent with a confident
	// resolution later in the trail (SearchOrder). False for every other
	// branch: an Unknown side (look failed OR a directory collision —
	// both are "this classification is not settled", even though a
	// collision is settled about WHAT occupies the position) and an
	// Absent side whose trail is not confirmed-absent and has no
	// confident resolution either. Copied onto Finding.Confident so a
	// JSON or `--only` consumer never has to parse Why/Evidence prose to
	// tell a measured KindSearchOrder apart from an indeterminate one
	// sharing the identical Kind string (Review Important 4, round 2).
	//
	// THE TENSION THIS LEAVES, NAMED RATHER THAN RESOLVED (Review, round
	// 3, flagged the previous version of this sentence as conceding a
	// tension without resolving it): a directory collision is MORE
	// settled than a genuine look-failure — dirProbe actually confirmed
	// what is there — yet it shares Confident=false and PresenceUnknown
	// with the genuinely-unknown case, so summarize()'s takeable census
	// (dllhunt.go) folds a collision into "could not say" rather than
	// into a THIRD, more precise "blocked" bucket it does not have. This
	// is left AS IS, deliberately: §7.5a's own rule is literal — "any
	// unknown on either axis renders as cannot say and is never marked
	// takeable" — and a collision IS Unknown on the Presence axis by
	// Presence's own three-value vocabulary, so this reading is
	// CONFORMANT, not a bug, and it errs on the conservative side (a
	// collision never gets counted as falsely open). Resolving it
	// properly would need a fourth state in the takeable census
	// specifically for "measured, but neither open nor the genuine
	// file" — SearchStep already carries enough to build that
	// (Reason == UnknownReasonDirectoryCollision), but Finding itself
	// does not expose Reason, only SidePresence, and adding it would be
	// another "lift the no-new-field constraint" decision this task did
	// not make unilaterally. Task 9/10's ladder renderer already
	// consumes SearchStep.Reason directly and is the more natural place
	// to draw this distinction for an operator, rather than widening
	// Finding's own surface a second time for it here.
	Confident bool
	// Why is the Title suffix. Evidence is the one-line evidence bullet.
	// Requires is a single additional Requires entry naming what this
	// classification leaves unestablished, or "" when nothing beyond the
	// ordinary preconditions applies.
	Why, Evidence, Requires string
}

// classifyHijack decides a Finding's Kind, Severity, MaxSeverity and
// Confident, plus the two evidence sentences (Why — the Title suffix —
// and Evidence — the one-line bullet analyzeBinary used to build with a
// three-way if/else keyed off a bare bool) from the two independent
// measurements analyzeBinary takes for one DLL import: side, the
// SearchStep for the image's OWN directory (gathered via
// probeSearchStep — the same collision-aware logic searchTrail's own
// rows use), and trail, the full walk of everywhere ELSE the loader
// searches (searchTrail's own return).
//
// THREE STATES ON THE SIDE AXIS, AND ONLY TWO OF THEM MAY BE CONFIDENT.
// Before this task, `present := sidePresence == PresencePresent` treated
// Unknown exactly like Absent — a permission-denied stat at row 0 fell
// straight into the `!present` branch and, if the rest of the trail also
// could not be read, out the other end as KindPhantom/SevHigh: "the name
// is simply unclaimed", about a directory this scan never actually
// managed to look at. The branches below are deliberate:
//
//   - side.Presence == PresencePresent: KindSideload, unconditionally, no
//     matter what trail says, Confident=true, MaxSeverity unrestricted
//     (SevCritical). The image's own directory is the FIRST one
//     SafeDllSearchMode consults, so a confirmed real file there wins
//     regardless of anything later in the order — unchanged from before
//     this task.
//
//   - side.Presence == PresenceUnknown, split by side.Reason (Review
//     Important 2, round 2 — the first draft of this branch paired
//     EVERY Unknown side, collision included, with "the look did not
//     complete", which is false for a collision: the look completed
//     perfectly well and found a directory. An honest Unknown verdict
//     paired with the WRONG uncertainty is the mirror of this whole
//     task's original defect, not a fix of it):
//
//     -- UnknownReasonDirectoryCollision: the position is OCCUPIED, by a
//     directory, and that is a settled fact, not a failed look. Neither
//     Phantom's claim ("nothing has to be shadowed") nor Sideload's
//     ("the real file IS already here") is true — a directory is not
//     the genuine library, and a file cannot be created where a
//     directory of that name already exists — so the Why/Evidence say
//     exactly that, and Requires names the actual precondition (the
//     directory would have to go) instead of asking the operator to
//     "confirm" something this classification already knows.
//
//     -- every other Unknown (a genuine look-failure, or a SearchStep
//     built without going through probeSearchStep): NEITHER KindPhantom
//     NOR KindSideload. Phantom's claim is a claim about what is at
//     THIS directory, and an unreadable stat has established nothing
//     about it either way; Sideload's claim is exactly as unestablished
//     in the other direction.
//
//     Both sub-branches: KindSearchOrder (the one existing Kind whose
//     own claim already concedes it is not confident about the image's
//     own directory being the winning position — no new Kind is
//     introduced, matching this task's original "no new exported
//     surface" scope for the Kind vocabulary specifically), Confident =
//     false, MaxSeverity = SevMedium.
//
//   - side.Presence == PresenceAbsent: a genuine two-way fork, and this
//     is where the SECOND carried-forward defect lives —
//     trailConfirmsAbsence (above), not a bare `resolved == ""`, is what
//     drives it, and firstResolvedPath's own `confident` return (Review
//     Critical 1, round 2) is what stops an Unknown step from being
//     walked past on the way to a false confident resolution:
//
//     -- trailConfirmsAbsence(trail): KindPhantom, Confident=true,
//     MaxSeverity unrestricted. Only when EVERY step in trail is a
//     measured PresenceAbsent — never Unknown, never Present, and never
//     an EMPTY trail either — does this reach KindPhantom/SevHigh.
//
//     -- firstResolvedPath confidently resolves (confident && resolved
//     != ""): KindSearchOrder, Confident=true, MaxSeverity unrestricted,
//     naming the resolved path.
//
//     -- otherwise (an Unknown step blocks confident resolution, OR the
//     trail is empty): KindSearchOrder, Confident=false, MaxSeverity =
//     SevMedium, with Why/Evidence/Requires distinguishing an EMPTY
//     trail ("nothing was looked at", Review Minor 1, round 2 — the
//     generic text's "some"/"at least one" names a cause that did not
//     occur over zero directories) from a non-empty one blocked by a
//     real Unknown step.
func classifyHijack(side SearchStep, trail []SearchStep, dll, dir string) hijackVerdict {
	switch side.Presence {
	case PresencePresent:
		return hijackVerdict{
			Kind: KindSideload, Severity: SevMedium, MaxSeverity: SevCritical, Confident: true,
			Why:      "the loader searches the image's own directory before System32 for this name",
			Evidence: "the real " + dll + " IS already in " + dir + " — it would have to be shadowed or replaced",
		}

	case PresenceUnknown:
		if side.Reason == UnknownReasonDirectoryCollision {
			ev := side.Note
			if ev == "" {
				ev = "a DIRECTORY named " + dll + " already occupies " + dir + " — it is not the " +
					"genuine library, and a file of that name cannot be created where a " +
					"directory of that name already exists"
			}
			return hijackVerdict{
				Kind: KindSearchOrder, Severity: SevMedium, MaxSeverity: SevMedium, Confident: false,
				Why: "a directory already occupies the image's own directory position for this " +
					"name — it is neither the genuine library (a directory cannot be loaded as " +
					"one) nor an open position (a file cannot be created where a directory " +
					"already exists)",
				Evidence: ev,
				Requires: "the directory already occupying " + dir + " would have to be removed " +
					"or renamed before a real or planted " + dll + " could exist at this exact " +
					"position",
			}
		}
		ev := "whether the real " + dll + " already sits in " + dir + " is UNKNOWN — the " +
			"side-by-side look did not complete, so this is neither a confirmed phantom nor a " +
			"confirmed shadow"
		if side.Note != "" {
			ev += " (" + side.Note + ")"
		}
		return hijackVerdict{
			Kind: KindSearchOrder, Severity: SevMedium, MaxSeverity: SevMedium, Confident: false,
			Why: "whether the loader would already resolve this to a planted copy in the image's " +
				"own directory could not be determined — an unreadable side-by-side look must " +
				"not be read as the name being unclaimed",
			Evidence: ev,
			Requires: "confirm whether the real " + dll + " already sits beside the image at " + dir +
				" — the side-by-side look did not complete, so this classification assumes " +
				"neither presence nor absence",
		}

	default: // PresenceAbsent
		if trailConfirmsAbsence(trail) {
			return hijackVerdict{
				Kind: KindPhantom, Severity: SevHigh, MaxSeverity: SevCritical, Confident: true,
				Why: "the DLL is absent from the image's directory AND confirmed absent from " +
					"every directory the loader searches — nothing has to be shadowed, the " +
					"name is simply unclaimed",
				Evidence: dll + " was not found in any directory the loader searches",
			}
		}
		if resolved, confident := firstResolvedPath(trail, dll); confident && resolved != "" {
			return hijackVerdict{
				Kind: KindSearchOrder, Severity: SevMedium, MaxSeverity: SevCritical, Confident: true,
				Why: "absent from the image's own directory, which the loader searches FIRST, " +
					"while the real file lives later in the order",
				Evidence: "the real file resolves to " + resolved,
			}
		}
		if len(trail) == 0 {
			return hijackVerdict{
				Kind: KindSearchOrder, Severity: SevMedium, MaxSeverity: SevMedium, Confident: false,
				Why: "absent from the image's own directory, but the rest of the search order " +
					"was never examined at all — this is NOT a confirmed phantom",
				Evidence: dll + " could not be confirmed absent from the rest of the search " +
					"order — no directories were available to check there at all, so where it " +
					"actually resolves is unknown",
				Requires: "examine the rest of the search order for " + dll + " — this trail is " +
					"EMPTY, not confirmed absent, so nothing beyond the image's own directory " +
					"has been ruled out",
			}
		}
		return hijackVerdict{
			Kind: KindSearchOrder, Severity: SevMedium, MaxSeverity: SevMedium, Confident: false,
			Why: "absent from the image's own directory, but the rest of the search order could " +
				"not be fully confirmed absent either — at least one directory in it could not " +
				"be read, so this is NOT a confirmed phantom",
			Evidence: dll + " could not be confirmed absent from every directory the loader " +
				"searches — at least one could not be read, so where it actually resolves " +
				"remains unknown",
			Requires: "confirm the rest of the search order for " + dll + " — at least one " +
				"directory could not be read, so it is not confirmed absent everywhere",
		}
	}
}
