package command

// What the dylib-proxy and dll-proxy families share.
//
// WHY THERE IS A SHARED FILE AT ALL. The two families are the same technique
// against two loaders: put a library where a program already looks, and either
// fill a gap nothing filled (the discrete key) or displace a real library and
// forward to it (the slot key). The MECHANISMS differ — Mach-O load commands
// against a PE export table, codesign against nothing, launchd against
// scheduled tasks — but the question verify asks about an installed slot is
// word for word the same, and was measured to be: the two switch statements
// were line-for-line identical before this file existed.
//
// A SECOND COPY OF A TRUTH TABLE IS A SECOND CHANCE TO DISAGREE, and the one
// thing worse than an install that misreads its own state is two installs that
// misread it differently.

// proxySlotVerifyFacts is what verify can observe about one slot artefact,
// whichever loader it belongs to.
type proxySlotVerifyFacts struct {
	ProxyPresent     bool
	BackupPresent    bool
	MatchesGenuine   bool
	ForwardsToBackup bool
}

// proxySlotVerifyOutcome folds those four facts into the two flags the verdict
// is built from.
//
// WHY A TABLE AND NOT A PAIR OF STATS. A slot install leaves the host in one of
// several shapes, and only two of them have an honest single answer:
//
//   - NEITHER THERE: absent. The install never ran, or a revert finished.
//   - THE GENUINE LIBRARY BACK IN PLACE AND NO BACKUP: absent. A completed
//     revert, which is indistinguishable from never having installed — and that
//     is the right answer, because nothing of ours is on the host.
//   - A PROXY THAT FORWARDS TO AN EXISTING BACKUP: present. The install is
//     live.
//   - THE GENUINE LIBRARY IN PLACE *AND* A BACKUP STILL THERE: unknown. Our
//     backup is on the host but the proxy is not, which is a half-reverted
//     install — reporting either answer would tell an operator a cleanup
//     finished or never started.
//   - ANYTHING ELSE: unknown. Something is at the position that is neither the
//     genuine library nor a proxy forwarding to our backup, and guessing which
//     is the direction that costs a host.
//
// IT IS A VALUE because every input is filesystem state: a branch that no
// arrangement of files on the testing host happens to produce would otherwise
// be unreachable, and a mutation on it would survive.
func proxySlotVerifyOutcome(f proxySlotVerifyFacts) (sawPresent, sawAbsent bool) {
	switch {
	case !f.ProxyPresent && !f.BackupPresent:
		// Nothing at locator, no backup either: no trace of this install
		// remains.
		return false, true
	case f.ProxyPresent && f.MatchesGenuine && !f.BackupPresent:
		// The genuine library is back at locator and the backup is gone: a
		// clean, successful revert. TWO BLIND STATS MISREAD THIS as "locator
		// occupied, backup absent" and fall into the default branch below, so a
		// ledger row already correctly closed by a revert could never close.
		return false, true
	case f.ProxyPresent && f.MatchesGenuine && f.BackupPresent:
		// The genuine is at locator AND our own backup is still sitting there
		// too. Absent would be a lie: a file our own install created is still
		// on the host, even though the position itself looks clean.
		return true, true
	case f.ProxyPresent && f.ForwardsToBackup && f.BackupPresent:
		// The library at locator genuinely forwards to the renamed-aside
		// original — the forward-target comparison spec §8.2 calls the present
		// signal — and the backup it forwards to is still there: the ordinary
		// installed shape.
		return true, false
	default:
		// Every other combination — nothing at locator but the backup survives;
		// something at locator that is neither the genuine nor forwarding to
		// the backup (a third party's own, unrelated file), whether or not the
		// backup is present; or the proxy itself stranded without its forward
		// target — is a state the host is still modified by, but it is neither
		// a clean Present nor an honest Absent. ABSENT IN PARTICULAR would let
		// the ledger drop a row that still needs a revert, and PRESENT would
		// tell an operator a third party's own file is this install's proxy.
		return true, true
	}
}
