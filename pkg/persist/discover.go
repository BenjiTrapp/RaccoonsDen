package persist

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"

	"internal/sync-mesh/pkg/persistwire"
)

// Ownership is discover's verdict on one artefact found at a
// catalogue-known position. It is deliberately a CLASSIFICATION, not a
// claim: per-parameter randomisation removes the fixed-name IOC discover
// would otherwise key on, so the only honest basis left is "does this
// match what WE would have left behind" — and when it does not, the
// correct answer is "not ours", never silence and never a guess upgraded
// to certainty. The direction of error that matters is asymmetric: a false
// OwnUnknownThirdParty costs the operator a manual look; a false
// OwnOursConfirmed means a later teardown deletes a legitimate service on
// a customer's host — the worst outcome this tool can produce, the same
// hazard Review Focus 1 refuses at install time. Every other doc comment
// in this file that mentions D2 or "direction of error" means this one.
type Ownership string

const (
	// OwnOursConfirmed means the engagement marker recovered from the
	// artefact matches what Marker derives for some technique in the
	// scanned family and this call's target. This is the only class
	// strong enough to drive an unattended teardown.
	OwnOursConfirmed Ownership = "ours-confirmed"

	// OwnOursLikely means no marker matched (or none was found — an
	// install from before markers existed, or the artefact predates this
	// engagement's own key), but a ledger row for this engagement, host
	// AND target names this exact locator. It is a weaker claim than
	// confirmed on purpose: the ledger row is real, but without the
	// marker discover cannot rule out that the row and the artefact
	// merely coincide.
	OwnOursLikely Ownership = "ours-likely"

	// OwnUnknownThirdParty means neither the marker nor the ledger
	// explains the artefact. It is still REPORTED — the thing discover
	// must never do is stay silent about a position it recognises — but
	// it is never claimed as ours.
	OwnUnknownThirdParty Ownership = "unknown-third-party"
)

// Ownerships returns the three Ownership values — the one place this
// package enumerates every Ownership constant, mirroring Tiers() (ruling
// R116), Kinds() (ruling R117) and States() (Task 14). Added by Task 14
// review Finding 4: the persistence card's own findings renderer
// (static/graph.gohtml's pcFindingRow) must attach an adopt action to
// EXACTLY the two classes strong enough to drive one — ours-confirmed and
// ours-likely — and nothing else, ever. A blacklist on the one weakest
// class (`!== unknown-third-party`) is fail-OPEN: a fourth, weaker class
// added here later would get an adopt button by default, which is the
// exact wrong direction of error this file's own header doc names ("a
// false OwnOursConfirmed means a later teardown deletes a legitimate
// service on a customer's host"). TestFindingRowOnlyAdoptsTheTwoNamedOwnershipClasses
// (static/persistcard_test.go) ranges over this instead of a hand-written
// allowlist, so a new class fails closed with no edit needed there.
func Ownerships() []Ownership {
	return []Ownership{OwnOursConfirmed, OwnOursLikely, OwnUnknownThirdParty}
}

// Found is one artefact discover classified.
type Found struct {
	Locator     string
	TechniqueID string
	Ownership   Ownership
	// Why is mandatory, not decorative: the operator is about to decide
	// whether to delete this, and a classification with no stated reason
	// is not something a teardown decision can be made on.
	Why string
}

// ScanSource dispatches `persist scan --exec=<key>` to the peer that can
// reach a host and returns the implant's reply EXACTLY as persistScanVerb
// produced it — the plain success body, or an error whose text may carry
// Ruling R48's folded hits — so Discover's own parser (persistwire's
// ParseScanLines) is the one place that shape is interpreted, the same
// reasoning CheckinSource already applies to VerifyCallback: an interface
// keeps this package free of the mesh (pkg/persist must never import
// pkg/command), and the controller supplies the real implementation that
// dispatches the peer command and recognises handler.go's "error: " wire
// prefix, the translation every other command reply already gets
// (repl.go, adapi.go, graph.go).
//
// Scan's error return covers BOTH a dispatch that never got a reply at
// all (the peer is gone, the mesh timed out) and a reply that DID arrive
// but reported trouble (R48's folded-hits case) — Discover treats them
// identically, recovering whatever hits it can from the error text either
// way and reporting that family's sweep as incomplete.
type ScanSource interface {
	Scan(ctx context.Context, peer, execKey string) (string, error)
}

// DiscoverOpts is everything Discover needs. It deliberately does not
// reuse Opts (Install's): Install resolves and dispatches ONE technique,
// while Discover sweeps every family the catalogue knows and classifies
// whatever a scan turns up — a different enough job that RemoveOpts and
// ReconfigureOpts already each get their own type for the same reason.
type DiscoverOpts struct {
	// Engagement and EngagementKey are the ledger's grouping key and
	// Marker's HMAC key respectively — Opts' own split, kept for the same
	// reason: the human-facing name a Filter selects by is not the
	// cryptographic secret Marker is HMACed under. Both are required:
	// see Discover's own refusal for Engagement.
	Engagement    string
	EngagementKey []byte

	// Target is the identity Marker derives a technique's tag from, and
	// the exact value an ours-likely match requires a ledger row to
	// carry (Important 1). Marker is keyed on technique ID AND target,
	// so recomputing it to compare against a found marker needs both.
	Target string

	// Facts is this host's identity, exactly as Install's Opts.Facts is:
	// Fingerprint hashes it into the key ledger rows are filtered by.
	Facts HostFacts

	// Peer is who Scan is asked to dispatch `persist scan` to.
	Peer string
	Scan ScanSource

	// DB, DBDamage, DBErr and OpenFile are SelectLedger's own three
	// parameters, passed straight through — Opts' and RemoveOpts' same
	// triple. Unlike Install and Remove, Discover does not refuse when
	// SelectLedger fails: R47/spec §3 make discover the recovery path for
	// when the ledger itself is gone, so a ledger that cannot be opened at
	// all degrades Discover to marker-only classification rather than
	// stopping it.
	DB       Ledger
	DBDamage *DamagedError
	DBErr    error
	OpenFile func() (Ledger, *DamagedError, error)
}

// Discover reports every artefact at a catalogue-known position,
// classified by Ownership (its own doc states the direction-of-error rule
// this implements — D2, Ruling R47: a finding's own state, if it already
// has a ledger row, is never touched here; ClaimFound (lifecycle_claim.go)
// is the one function that can turn a bare finding into a row, and it
// always lands on StateInstalled, never on a dedicated "host unreachable"
// state — ledger.go's own history names why: an earlier StateOrphaned
// existed for exactly that and was deleted, I-8, final review, because
// nothing in this codebase ever wrote it). It is read-only: nothing here
// writes to a ledger, locks a file, or mutates a row.
//
// The sweep is per FAMILY, not per technique and NOT PER EXECUTOR KEY
// (D3: executor keys are family-level — see technique.go). Each distinct
// Family in Catalogue() is scanned exactly once; every hit it returns is
// then classified against every technique that shares that family, so one
// peer round trip serves every technique in it.
//
// PER FAMILY IS A CORRECTION, and the final review's Important 2. This
// grouped by t.Executor while its own comment said "per family", which
// was the same thing until Task 12: the proxy-library rows are the first
// where ONE family backs TWO executor keys (the phantom/discrete key and
// its "-slot" sibling, because artefactKind() takes no parameters —
// pkg/command's execFamily doc). Grouping by key therefore ran each proxy
// family's whole host sweep TWICE and reported every artefact twice —
// once ours-confirmed under the marker-matching key and once ours-likely
// under the sibling, the second carrying a Why that said "its marker did
// not match or none was found", which was false about an artefact whose
// marker had just matched.
//
// Scanning ONE representative key per family is sound because a family
// cannot scan differently per key: execFamily.scan() takes no arguments
// and gets no kind, and both proxy families declare it on an UNNAMED
// receiver (`func (dllProxyFamily) scan()`), so the registered kind is
// not merely unused there but unreachable. pkg/command's own
// TestDylibProxyBothKeysScanIdentically pins that for the one family a
// darwin console can execute. The representative is the
// lexicographically smallest executor key in the family, chosen for
// determinism rather than for meaning — which key is asked does not
// change what comes back.
//
// A family's scan that fails, wholly or partially (Ruling R48), does not
// stop the rest of the sweep: Discover still returns every Found it
// managed to classify, alongside a non-nil error naming which families
// could not be fully scanned.
func Discover(ctx context.Context, opts DiscoverOpts) ([]Found, error) {
	if opts.Scan == nil {
		return nil, errors.New("persist discover: no scan source supplied")
	}
	if opts.Engagement == "" {
		// Matches RepointToPeer's own refusal (fingerprint.go): ledger.go's List
		// treats an empty Filter.Engagement as no filter at all, so
		// without this check a DIFFERENT engagement's row on this host
		// would classify as ours-likely — the one thing D2 forbids.
		return nil, errors.New("persist discover: no engagement")
	}
	if len(opts.EngagementKey) == 0 {
		return nil, errors.New("persist discover: refusing to classify artefacts without an engagement key")
	}
	fp := Fingerprint(opts.Facts)
	if fp == "" {
		return nil, errors.New("persist discover: no host fact was available to fingerprint this host")
	}

	rows, ledgerState := discoverLedgerRows(opts, fp)

	byFamily := map[string][]Technique{}
	scanKey := map[string]string{}
	for _, t := range Catalogue() {
		f := string(t.Family)
		byFamily[f] = append(byFamily[f], t)
		if k, seen := scanKey[f]; !seen || t.Executor < k {
			scanKey[f] = t.Executor
		}
	}
	families := make([]string, 0, len(byFamily))
	for f := range byFamily {
		families = append(families, f)
	}
	// Families are classified in a stable order so the result is
	// reproducible to read, though Discover's own contract makes no
	// promise about order.
	sort.Strings(families)

	var found []Found
	var problems []string
	for _, family := range families {
		hits, serr := scanOneFamily(ctx, opts.Scan, opts.Peer, scanKey[family])
		if serr != nil {
			problems = append(problems, fmt.Sprintf("%s: %v", family, serr))
		}
		for _, hit := range hits {
			found = append(found, classifyHit(hit, byFamily[family], rows, ledgerState, fp, opts.EngagementKey, opts.Target))
		}
	}
	if len(problems) > 0 {
		return found, fmt.Errorf("persist discover: the sweep was incomplete — %d famil(ies) could not be fully scanned: %s",
			len(problems), strings.Join(problems, "; "))
	}
	return found, nil
}

// ledgerAvailability is discoverLedgerRows' tri-state answer about
// whether, and how fully, a ledger could be consulted. It is threaded
// through to classifyHit so an unknown-third-party Why can say which of
// the three actually happened, rather than always implying a clean
// ledger was checked when one may not have been available at all, or may
// have had rows that could not be read (Important 3). It never changes
// the Ownership verdict itself — only ever the stated reason — per the
// same direction-of-error rule Ownership's own doc states: when in doubt,
// the artefact stays not ours.
type ledgerAvailability int

const (
	// ledgerUnavailable: no ledger could be opened at all (R47) — rows
	// are simply not available, not merely empty.
	ledgerUnavailable ledgerAvailability = iota
	// ledgerDamaged: a ledger opened, but SelectLedger reported damage,
	// or reading its rows failed after it opened — some rows could not
	// be trusted, and an unmatched artefact might still be one of them.
	ledgerDamaged
	// ledgerClean: a ledger opened and every row in it was read.
	ledgerClean
)

// discoverLedgerRows is Discover's own, deliberately tolerant, call to
// SelectLedger: unlike Install and Remove, a ledger that cannot be opened
// at all does not stop Discover (R47) — it only means the ours-likely
// class is unavailable for this call.
//
// rows is filtered by engagement AND fingerprint (R23): a row from a
// different engagement must never make an artefact ours-likely — that
// would claim an artefact this engagement did not install, the one thing
// D2 forbids.
func discoverLedgerRows(opts DiscoverOpts, fp string) (rows []Entry, avail ledgerAvailability) {
	ledger, damage, _, err := SelectLedger(opts.DB, opts.DBDamage, opts.DBErr, opts.OpenFile)
	if err != nil {
		return nil, ledgerUnavailable
	}
	rows, lerr := ledger.List(Filter{Engagement: opts.Engagement, Fingerprint: fp})
	if lerr != nil {
		// A read failure here is not "no ledger at all" — SelectLedger
		// DID return one — so it folds into ledgerDamaged rather than
		// being reported the same as ledgerUnavailable (Important 3:
		// discarding a damage report already in hand).
		return nil, ledgerDamaged
	}
	if damage != nil && len(damage.Rows) > 0 {
		return rows, ledgerDamaged
	}
	return rows, ledgerClean
}

// scanOneFamily reads one family's scan reply and recovers whatever hits
// it carries, success or error (Ruling R48 — persistScanVerb carries the
// full reasoning on the implant side). A non-nil error means this
// family's sweep was incomplete; hits may still be non-empty alongside
// it.
//
// On the success path, a reply that is neither the implant's own "no X
// locators found" sentinel nor anything ParseScanLines can read (an older
// build, format drift, an unexpected wrapper) is treated as a problem,
// not as zero hits (Important 2): silently reading it as "nothing here"
// would tell the operator this host is clean when the sweep actually
// failed to say anything at all — the same silent-partial-answer failure
// R48 rules out, arriving by the success path instead of the error one.
func scanOneFamily(ctx context.Context, src ScanSource, peer, family string) ([]persistwire.ScanHit, error) {
	reply, err := src.Scan(ctx, peer, family)
	if err != nil {
		hits, _ := persistwire.ParseScanLines(err.Error())
		return hits, err
	}
	if reply == persistwire.NoLocatorsFoundReply(family) {
		return nil, nil
	}
	hits, ok := persistwire.ParseScanLines(reply)
	if !ok {
		return nil, fmt.Errorf("unrecognised scan reply: %q", reply)
	}
	return hits, nil
}

// classifyHit decides one Found's Ownership: a marker match is the only
// thing strong enough to confirm; a ledger row for THIS target and
// locator is the fallback; anything left is reported but never claimed
// (D2).
func classifyHit(hit persistwire.ScanHit, techs []Technique, rows []Entry, ledgerState ledgerAvailability, fp string, engagementKey []byte, target string) Found {
	if hit.Marker != "" {
		for _, t := range techs {
			candidate, err := Marker(engagementKey, t.ID, target)
			if err == nil && candidate == hit.Marker {
				return Found{
					Locator:     hit.Locator,
					TechniqueID: t.ID,
					Ownership:   OwnOursConfirmed,
					Why: fmt.Sprintf(
						"the engagement marker recovered from %s matches what technique %s derives for target %q",
						hit.Locator, t.ID, target),
				}
			}
		}
	}

	// targetMismatch remembers the first row whose ARTEFACT matches this
	// locator but whose Target does not — tracked separately from the
	// ordinary ours-likely loop below because Important 1's fix means
	// such a row is never classified as ours-likely, and the DEFAULT
	// third-party sentence ("no ledger row matched") would then be false:
	// a row did match the locator, only the target differed.
	var targetMismatch *Entry
	for i := range rows {
		e := rows[i]
		for _, a := range e.Artefacts {
			if a.Locator != hit.Locator {
				continue
			}
			if e.Target != target {
				// D2's basis is "a ledger row exists for THIS target and
				// position" (Important 1) — a row for a different target
				// is not evidence for this one. Skipping it is the safe
				// direction: it can only demote a would-be match to
				// unknown-third-party, never promote one to ours-likely
				// on a coincidence — two hosts sharing a hostname, for
				// instance, which is exactly the weak-fingerprint
				// collision fingerprintCaveat otherwise only warns about
				// after the fact.
				if targetMismatch == nil {
					m := e
					targetMismatch = &m
				}
				continue
			}
			// A row the ledger believes was removed and verified absent,
			// found present again, is the Finding's "genuinely
			// interesting" case: it really is this engagement's artefact
			// (the row names this exact target and locator), so it stays
			// OwnOursLikely rather than being demoted to third-party —
			// but Why must flag the contradiction rather than reading
			// like a routine, expected match.
			var why string
			if e.State == StateRemoved {
				why = fmt.Sprintf(
					"ledger entry %s records technique %s as removed and verified absent at this locator, but it is present on the host again — this needs investigation, not a routine adopt",
					e.ID, e.TechniqueID)
			} else {
				why = fmt.Sprintf(
					"ledger entry %s (state: %s) records technique %s at this locator, though its marker did not match or none was found",
					e.ID, e.State, e.TechniqueID)
			}
			return Found{
				Locator:     hit.Locator,
				TechniqueID: e.TechniqueID,
				Ownership:   OwnOursLikely,
				Why:         why + fingerprintCaveat(fp),
			}
		}
	}

	if targetMismatch != nil {
		// The demotion to third-party is right (Important 1): a target
		// mismatch is not evidence this engagement installed this for
		// THIS target. But a generic "no ledger row matched" would assert
		// something false — a row DID match the locator — so this says
		// the true, more useful thing: it may be the same artefact under
		// the wrong target string, not something genuinely foreign.
		return Found{
			Locator:     hit.Locator,
			TechniqueID: "",
			Ownership:   OwnUnknownThirdParty,
			Why: fmt.Sprintf(
				"ledger entry %s records technique %s at this locator, but for target %q, not %q — this may be the same artefact under the wrong target string rather than something genuinely foreign",
				targetMismatch.ID, targetMismatch.TechniqueID, targetMismatch.Target, target),
		}
	}

	return Found{
		Locator: hit.Locator,
		// Left unset deliberately: attributing a specific technique to an
		// artefact that is not ours would itself be a form of claim, and
		// a family-level scan often cannot tell WHICH of several sibling
		// techniques (D3) a foreign artefact would even resemble.
		TechniqueID: "",
		Ownership:   OwnUnknownThirdParty,
		Why:         thirdPartyWhy(hit.Locator, ledgerState),
	}
}

// thirdPartyWhy states, honestly, how much of the ledger an
// unknown-third-party verdict actually got to check (Important 3): a
// clean read, a damaged one, or none at all each say something different
// to the operator, and collapsing them into one sentence would let a
// missing or damaged ledger quietly read as "we checked, and it is not
// ours" when the truth is closer to "we could not fully check".
func thirdPartyWhy(locator string, state ledgerAvailability) string {
	switch state {
	case ledgerUnavailable:
		return fmt.Sprintf("no engagement marker matched %s, and no ledger was available to check it against", locator)
	case ledgerDamaged:
		return fmt.Sprintf(
			"no engagement marker matched %s; the ledger has unreadable row(s) that could not be checked against it, so this is not ruled out with full confidence — treated as not ours regardless, since doubt must never resolve to a claim",
			locator)
	default:
		return fmt.Sprintf("no engagement marker and no ledger row matched %s", locator)
	}
}

// fingerprintCaveat is the answer to the weak-fingerprint decision
// (Task 6's finding, carried here): a fingerprint derived from hostname
// alone can collide between two distinct hosts of the same name, so an
// ours-likely verdict resting on one must say so rather than let a weak
// basis silently read the same as a strong one. It returns "" only when
// the fingerprint rests on at least one fact that is actually hard to
// collide (machine-id, a MAC address); a fingerprint that fails to parse
// at all is treated as an UNKNOWN basis, not a strong one (Minor 3) — the
// same direction-of-error rule as everywhere else in this file: when in
// doubt, do not read as confident.
func fingerprintCaveat(fp string) string {
	facts, ok := FingerprintFacts(fp)
	if !ok {
		return " (this host's fingerprint could not be parsed, so its basis is unknown — treat this as a lead, not a certainty)"
	}
	for _, f := range facts {
		if f == FactMachineID || f == FactPrimaryMAC {
			return ""
		}
	}
	return fmt.Sprintf(" (this host's fingerprint rests on %s alone, which can collide across distinct hosts — treat this as a lead, not a certainty)",
		strings.Join(facts, ", "))
}
