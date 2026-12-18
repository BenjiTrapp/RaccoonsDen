package persist

import (
	"context"
	"fmt"
	"time"

	"internal/sync-mesh/pkg/persistwire"
)

// CheckinSource answers whether the host named by fp has checked in since t.
// It is an interface, rather than this package reaching into the mesh
// itself, so pkg/persist stays free of that dependency (ByID, Resolve and
// the rest of this package already refuse to import anything live) — the
// controller is the party that actually has a mesh to ask, and supplies the
// real implementation.
//
// SeenSince takes a FINGERPRINT, not a peer ID, and that is deliberate
// (spec D6): persistence exists so the implant returns, and it returns as a
// different peer ID after a reboot, possibly with the old peer already
// dead. A check keyed on peer ID would answer a question nobody still
// holding that peer could use. Entry.Fingerprint is the key that survives
// the reboot; Entry.Peer is documented on Entry as "the peer that installed
// this row", never last-seen, for the same reason.
type CheckinSource interface {
	SeenSince(fp string, t time.Time) (bool, error)
}

// callbackPollInterval is how often VerifyCallback re-asks the
// CheckinSource while it waits inside window. It is a package variable,
// not a literal in the loop, so a test can shorten it (see
// withCallbackPollInterval, callback_test.go) without either a busy loop
// or a multi-second test.
var callbackPollInterval = 2 * time.Second

// minCallbackPolls is the fewest times VerifyCallback will call
// SeenSince before accepting a deadline-based answer (Absent or
// Unknown), regardless of how short window is. It exists because
// CheckinSource's own interface makes no promise that a SINGLE call can
// ever confirm a check-in: the real, mesh-backed implementation
// (controller/persist.go's meshCheckinSource) makes its very FIRST call
// for a given fingerprint structurally incapable of returning true — it
// can only establish a baseline to compare later calls against (that
// adapter's own fix for a different false-positive). A window shorter
// than callbackPollInterval would otherwise let the deadline check fire
// after exactly one such call, turning any short window into a
// guaranteed Absent no matter what the host actually did — a
// correctness property resting on a LATER caller remembering to pick "a
// long enough window", the exact shape this plan has rejected
// repeatedly (R16, R19, R20, R31, R42, R45). Pinning the guarantee HERE,
// where the poll interval itself lives, means it holds for every
// CheckinSource this function is ever handed, not only the one adapter
// that happens to need it today.
const minCallbackPolls = 2

// VerifyCallback is Verify's second, stronger level (D1): where the
// executor's own Verify is artefact read-back (cheap, non-destructive, and
// provable even for a payload that is not a rascal), this one WAITS to see
// whether the persisted invocation has actually checked in — the only
// answer that actually closes the hole sanitizeArgs opens by stripping
// --psk from every persisted definition. It polls seen.SeenSince, rather
// than asking once, until it answers true, window elapses, or ctx is
// done — a single lookup made right after an install would otherwise ask
// "has it checked in yet?" before whatever triggers the persisted
// invocation (a reboot, a timer, the next login) has had any chance to
// fire, and report a confident Absent for a question it never actually
// waited to answer.
//
// entryID is a ledger row, so the caller supplies the Ledger that holds it;
// VerifyCallback itself never calls SelectLedger, the same way removeEntry
// never re-derives a Ledger once it already has one in hand.
//
// since — the earliest check-in that counts — is fixed once, at
// entry.InstalledAt, and reused for every poll: a check-in from before the
// install proves nothing about the persisted invocation (it could be the
// very same process that was already running before Install ever ran), and
// that floor does not move just because this call has been waiting a
// while. A row with no InstalledAt at all (never confirmed; see the state
// note below) has no such anchor, so only a check-in from this call's own
// start onward can count for it.
//
// VerifyCallback acts on any row except StateRemoved: a removed row says
// nothing is installed here, so waiting on a check-in from it answers a
// question about an artefact this console no longer believes exists.
// StateUnknown is deliberately IN scope, not excluded alongside it — it is
// exactly the row a callback can settle (R29/R31's "an answer may still
// come" case), and refusing to even ask would leave it unresolvable by the
// one method that could still clear it.
func VerifyCallback(ctx context.Context, ledger Ledger, entryID string, window time.Duration, seen CheckinSource) (persistwire.Verdict, error) {
	entry, err := ledger.Get(entryID)
	if err != nil {
		// The row itself could not be read — a backend problem, not a fact
		// about the host. That is "I could not look", never "it is gone";
		// reporting it as Absent would hide persistence that may be very
		// much alive behind a ledger error that has nothing to do with it.
		return persistwire.VerdictUnknown, fmt.Errorf("persist verify callback: %w", err)
	}
	if entry.State == StateRemoved {
		return persistwire.VerdictUnknown, fmt.Errorf("persist verify callback: entry %s is already removed; there is nothing installed to wait on a callback from", entry.ID)
	}

	since := entry.InstalledAt
	if since.IsZero() {
		since = time.Now()
	}
	deadline := time.Now().Add(window)
	polls := 0

	for {
		seenIt, serr := seen.SeenSince(entry.Fingerprint, since)
		polls++
		// minCallbackPolls' own guarantee: a deadline-based answer is
		// never accepted before this call has actually been asked at
		// least that many times, however short window is — see the
		// constant's own doc for why a single call is not enough to
		// trust.
		pastDeadline := polls >= minCallbackPolls && !time.Now().Before(deadline)
		switch {
		case serr == nil && seenIt:
			return persistwire.VerdictPresent, nil
		case serr == nil && pastDeadline:
			return persistwire.VerdictAbsent, nil
		case serr != nil && pastDeadline:
			// A CheckinSource error earlier in the wait is retried away by
			// the loop below — a single transient mesh hiccup must not
			// decide the answer. It is only reported here, as Unknown
			// rather than a confident Absent, because the window ran out
			// with the LAST attempt still unable to answer: the same
			// three-state discipline a single failed check already gets,
			// applied to whichever attempt happened to be the final one.
			return persistwire.VerdictUnknown, fmt.Errorf("persist verify callback: entry %s: %w", entry.ID, serr)
		}

		wait := callbackPollInterval
		// Only shrink the wait to "whatever is left of the window" once
		// minCallbackPolls has actually been reached — a window shorter
		// than the poll interval must still wait a FULL interval before
		// its guaranteed extra poll(s), not race straight to a near-zero
		// wait and busy-loop until the count catches up.
		if remaining := time.Until(deadline); polls >= minCallbackPolls && wait > remaining {
			wait = remaining
		}
		select {
		case <-ctx.Done():
			// A cancelled wait means WE stopped looking, not that nothing
			// arrived — the same discipline as a CheckinSource that
			// errored: collapsing this to Absent would report a confident
			// "it never called home" for a question this call gave up on
			// asking, not one it actually finished asking.
			return persistwire.VerdictUnknown, fmt.Errorf("persist verify callback: entry %s: %w", entry.ID, ctx.Err())
		case <-time.After(wait):
		}
	}
}
