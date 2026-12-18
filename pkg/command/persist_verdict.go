package command

// The two decisions inside the Linux families that are PURE, lifted out so a
// second implementation can be held to them without a systemd on the host.
//
// Both are the shape where a port diverges invisibly: they take a handful of
// booleans and strings and return one of a few answers, every one of which is
// plausible. Nothing crashes when they are wrong — an operator simply reads a
// verdict that is not true.

import (
	"fmt"
	"strings"

	"internal/sync-mesh/pkg/persistwire"
)

// systemctlArgsForScope returns the --user/--system flag systemctl needs to act
// on the right instance; apply, revert and locate all derive it the same way so
// they can never disagree about which systemd they mean.
//
// IT LIVES IN THIS UNCONSTRAINED FILE rather than beside its callers, which are
// all Linux-only. The decision is a pure string mapping with nothing
// platform-specific in it, and a declaration behind a build tag can only be
// checked on its own platform — for this repo's hosts that would mean the
// conformance vectors could not carry it at all.
//
// ANYTHING THAT IS NOT "user" IS SYSTEM, including the empty string. The
// callers default scope to "user" before they get here, so the fallthrough is
// reachable only from a scope the path builder would already have refused.
func systemctlArgsForScope(scope string) []string {
	if scope == "user" {
		return []string{"--user"}
	}
	return []string{"--system"}
}

// combineVerdicts folds what a verify saw across several artefacts into one
// answer.
//
// PRESENT AND ABSENT TOGETHER IS UNKNOWN, not "mostly there". One install can
// leave several artefacts, and a descriptor where some survived and some did
// not has no honest single verdict — reporting either one would tell the
// operator a cleanup finished or never started, and both would be wrong.
//
// Nothing seen at all is ABSENT, which is reachable only from an empty loop;
// the callers refuse an empty descriptor before they get here.
func combineVerdicts(sawPresent, sawAbsent bool) persistwire.Verdict {
	switch {
	case sawPresent && sawAbsent:
		return persistwire.VerdictUnknown
	case sawPresent:
		return persistwire.VerdictPresent
	default:
		return persistwire.VerdictAbsent
	}
}

// systemctlNoSuchUnit is the one stderr sentence that means "this name is free"
// rather than "I could not ask".
//
// ANCHORED TO THE EXACT SENTENCE FOR THIS NAME, not a loose "No files found
// for". An unanchored check would also accept a stderr that merely carried the
// phrase without being systemd's answer about THIS unit, which would misread a
// could-not-ask as a genuine miss and fall through to the stat fallback — the
// UNSAFE direction. A false "occupied" costs the operator a rename; a false
// "free" means installing over somebody else's unit and then deleting it during
// cleanup.
//
// The anchoring moves the residual risk to the safe side: the only way this can
// now be wrong is failing to recognise a genuine miss it should have — a name
// systemd had to escape prints a different literal string than the one
// requested — and that falls through to "could not ask" and occupied=true.
//
// `name` is interpolated with plain string containment and nothing here is a
// pattern, so there is no escaping concern on its side.
//
// It is a real coupling to another program's wording, stated rather than
// hidden: if systemd rephrases it, every name is reported as possibly occupied,
// which is the right direction to fail in.
func systemctlNoSuchUnit(name string) string {
	return fmt.Sprintf("No files found for %s.service.", name)
}

// occupancyFromSystemctlCat reads the outcome of `systemctl cat <name>.service`
// into the two facts probe-locator reports.
//
// THREE OUTCOMES, AND THE MIDDLE ONE IS THE POINT:
//
//   - IT SUCCEEDED: something answers to that name. The detail names the file,
//     taken from the first `# ` line systemctl prints above the unit body, or
//     the unit name itself when there is none.
//   - IT FAILED WITH ANYTHING OTHER THAN "no files found": the search that
//     would let us say the name is free NEVER RAN, so occupancy is reported as
//     TRUE with a reason that says so. A bus that is unreachable is strictly
//     LESS information than a unit that is absent, and must not be treated as
//     more conclusive. Reporting it as a clean negative would silently degrade
//     the collision guard back to a narrow own-path stat while telling the
//     operator the broad search ran and found the name free.
//   - IT FAILED WITH EXACTLY THAT MESSAGE: the name is free as far as systemd
//     is concerned, and the only remaining question is whether a file already
//     sits at the path this family would write to.
//
// `fallbackExists` IS A FUNCTION, NOT A BOOL, because the stat it performs is an
// observable artefact and only ONE of the four outcomes below needs it. Passed
// as a value, the caller stat'ed `/etc/systemd/system/<name>.service` on EVERY
// occupancy check — including the three where systemctl had already answered
// definitively — which is one more filesystem access in an audit log on exactly
// the directory a detection rule watches. A closure keeps this function free of
// the filesystem while making the laziness the thing the signature says.
//
// core-rs takes the same shape (`impl FnOnce() -> bool`), so the two signatures
// still read as one contract.
func occupancyFromSystemctlCat(
	ok bool, stdout, stderr, errText, name string, fallback string, fallbackExists func() bool,
) (occupied bool, detail string) {
	if ok {
		for _, line := range strings.Split(stdout, "\n") {
			if p, ok := strings.CutPrefix(line, "# "); ok {
				return true, "occupied by " + strings.TrimSpace(p)
			}
		}
		return true, "occupied by " + name + ".service"
	}
	// COLLAPSED TO ONE LINE, and this is measured rather than tidy: systemd's
	// own "Failed to connect to bus" failure prints TWICE — it retries once
	// internally — with a newline between the copies, and trimming only the
	// ends would let that interior newline reach the Reason field and so the
	// single-line locate reply body. Fields+Join also absorbs any other stray
	// whitespace systemctl's stderr happens to carry.
	flat := strings.Join(strings.Fields(stderr), " ")
	if !strings.Contains(flat, systemctlNoSuchUnit(name)) {
		if flat == "" {
			flat = errText
		}
		return true, fmt.Sprintf(
			"could not determine occupancy, refusing conservatively (systemctl cat: %s)", flat)
	}
	// THE ONLY PLACE THE STAT IS NEEDED, and therefore the only place it runs.
	if fallbackExists() {
		return true, "occupied by " + fallback
	}
	return false, ""
}

// appendOccupancyDetail joins a feasibility reason to an occupancy detail.
//
// THE DETAIL IS NOT RUN THROUGH withOccupiedLocator, deliberately: that
// function's generic "; occupied by X" would ASSERT a collision at the fallback
// path even in the could-not-ask case, when the honest fact is that the search
// which would let anybody say that never ran.
func appendOccupancyDetail(reason, detail string) string {
	if detail == "" {
		return reason
	}
	return reason + "; " + detail
}
