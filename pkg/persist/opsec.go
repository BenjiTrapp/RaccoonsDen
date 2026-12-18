package persist

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"
)

// Tier is "claim the tier you reached and no higher" (Method 04) applied to
// detection evidence, not a score. There are exactly three states, and the
// unknown state is never collapsed into either neighbour.
type Tier string

const (
	// TierMeasured: detonated against a named detection stack, with what
	// fired.
	TierMeasured Tier = "measured"
	// TierPairedRule: our own rule exists and names what it sees and what
	// it misses, but nobody has detonated against it, OR a detonation ran
	// and fired nothing — C3's second fact, which is not a green light.
	TierPairedRule Tier = "paired-rule"
	// TierUnrated: neither a detonation nor a paired rule, and the card
	// says so rather than guessing.
	TierUnrated Tier = "unrated"
)

// Tiers returns the three evidence tiers — the one place this package
// enumerates every Tier value. Ruling R116: the catalogue column's CSS
// (static/graph.gohtml, TestTierClassesCoverEveryTierTheOpsecTypeKnows) and
// its JS (the PC_TIERS guard) both range over this instead of each keeping
// its own hand-written list of the three strings, which is what let a
// fourth tier render unstyled, with nothing failing, the first time around.
// TestTiersListsExactlyTheThreeConstants pins THIS slice against the const
// block above, so the one remaining hand-enumeration left in the project is
// a single Go-side test rather than three independent copies across two
// languages.
func Tiers() []Tier {
	return []Tier{TierMeasured, TierPairedRule, TierUnrated}
}

// Detonation is one attended run against a named detection stack, read from
// committed data — never produced at runtime by this package. Stack names
// the detection stack, e.g.
//
//	"sysmon-for-linux 1.3.2 + sigma linux_systemd_unit_persistence.yml"
//
// Fired names what fired, by rule or selection name. RanAt is the date. Note
// is free prose.
type Detonation struct {
	Stack string   `json:"stack"`
	RanAt string   `json:"ranAt"`
	Fired []string `json:"fired"`
	Note  string   `json:"note"`
}

// Evidence is what the card renders for one technique. Tier is always
// derived (R86): it is never read as a stored field, so a hand-edit cannot
// write TierMeasured beside an empty Fired list. Rule is the technique's own
// Technique.Detection value (a detection/sigma/*.yml path, or a "no rule: "
// sentence) so the card can show the paired rule, or the stated reason there
// is none, regardless of tier. Detonation survives into the result whenever
// one exists, even at TierPairedRule, so the card can say "detonated,
// nothing fired" rather than silently looking identical to "never
// detonated" (C3).
type Evidence struct {
	Tier       Tier
	Rule       string
	Detonation *Detonation
}

// RuleSummary is what the card shows for a TierPairedRule technique: whose
// rule it is, what it sees, and what its own HONEST SCOPE admits it misses
// (spec decision B6). Path, Title, Level and Gaps are properties of the
// RULE, shared by every technique in the family a rule pairs against;
// Covered is the property of THIS technique alone — its own COVERED line
// out of the rule's TECHNIQUE COVERAGE block, verbatim. That split is why
// RuleSummaryFor is keyed on a technique ID rather than on a rule path: the
// card renders one row per technique, and ruleSummaries (rulesummary_gen.go)
// carries the rule's shared fields duplicated into every technique's own
// entry, so the lookup stays a single map index with no second join.
type RuleSummary struct {
	Path    string   // the rule's repo-relative path, for the card to link
	Title   string   // the rule's own `title`
	Level   string   // the rule's own `level`
	Covered string   // THIS technique's own COVERED line, verbatim
	Gaps    []string // the rule's HONEST SCOPE bullets, first sentence each
}

// RuleSummaryFor looks up the generated summary (rulesummary_gen.go) for a
// technique ID. It returns ok == false, never a zero RuleSummary, for a
// technique whose Detection starts "no rule: " or that the catalogue does
// not name at all — a zero struct would render in the card as an empty rule
// rather than as the absence of one.
//
//go:generate go run ./gen
func RuleSummaryFor(techniqueID string) (RuleSummary, bool) {
	s, ok := ruleSummaries[techniqueID]
	return s, ok
}

// opsecEvidenceJSON is the committed detonation data. The console depends on
// no checkout: it ships inside the binary. See opsec_evidence.json's own
// header comment for who is allowed to add an entry.
//
//go:embed opsec_evidence.json
var opsecEvidenceJSON []byte

// opsecEvidenceFile is the on-disk shape of opsec_evidence.json.
type opsecEvidenceFile struct {
	Comment     string                `json:"_comment"`
	Detonations map[string]Detonation `json:"detonations"`
}

var (
	opsecOnce sync.Once
	opsecDets map[string]Detonation
)

// parseOpsecEvidence is the pure half of loading the embed: raw bytes in,
// a detonation map and a parsed-ok flag out. It takes no package state, so
// a test can feed it a deliberately malformed byte slice without touching
// the real //go:embed var, which is fixed at compile time to the shipped
// file. opsecDetonations (below) is the only caller that matters at
// runtime; everything else about "what happens when parsing fails" is
// decided here, once, and is exercised directly by
// opsec_test.go's malformed-embed test.
func parseOpsecEvidence(raw []byte) (map[string]Detonation, bool) {
	var f opsecEvidenceFile
	if err := json.Unmarshal(raw, &f); err != nil {
		return nil, false
	}
	if f.Detonations == nil {
		f.Detonations = map[string]Detonation{}
	}
	return f.Detonations, true
}

// detonationsFrom is the fallback-applying half of loading the embed,
// pulled out of the sync.Once closure so a test can reach it directly.
// parseOpsecEvidence's ok flag alone is not enough to pin "what happens
// when parsing fails": a test can assert ok == false without ever proving
// what the CALLER does with that result, which is exactly the gap review
// found — a loop comparing two independently-built empty maps is a
// tautology that reds for no implementation of the fallback. This function
// is that behaviour, named and callable on its own: on parse failure it
// returns an empty (never nil) map, so a lookup for any technique ID lands
// on "no detonation on record", which is rules 3/4's own "no detonation"
// path — the honest-lower-tier behaviour EvidenceFor already owes a
// technique the file simply does not mention.
func detonationsFrom(raw []byte) map[string]Detonation {
	dets, ok := parseOpsecEvidence(raw)
	if !ok {
		return map[string]Detonation{}
	}
	return dets
}

// opsecDetonations parses the embed exactly once. A malformed embed is a
// test failure (TestShippedOpsecEvidenceFileParses), never a runtime panic:
// detonationsFrom's fallback (above) is what TestDetonationsFromFallsBackOnAMalformedEmbed
// pins directly.
func opsecDetonations() map[string]Detonation {
	opsecOnce.Do(func() {
		opsecDets = detonationsFrom(opsecEvidenceJSON)
	})
	return opsecDets
}

// evidenceFrom is the derivation, over an in-memory detonation map and one
// catalogue row — no embed, no package state. EvidenceFor (below) is the
// thin embed-reading wrapper around it. Keeping the derivation here, as a
// function any test can call with a map it built itself, is what lets
// TestADetonationThatFiredNothingIsNotMeasured,
// TestEvidenceFileNamesOnlyCatalogueTechniques and
// TestMeasuredTierRequiresANamedStackAndADate exercise every rule today,
// rather than iterating the shipped {"detonations": {}} file and asserting
// nothing.
//
// The four rules (ruling R86, decision C3):
//
//  1. a Detonation with a non-empty Fired  -> TierMeasured.
//  2. a Detonation with an empty Fired     -> TierPairedRule, Detonation
//     still attached, so the card can say "detonated, nothing fired" rather
//     than rendering identically to "not yet detonated".
//  3. no Detonation, Technique.Detection names a detection/sigma/*.yml path
//     -> TierPairedRule.
//  4. no Detonation, Technique.Detection is a "no rule: " sentence
//     -> TierUnrated.
//
// Whether a Fired-non-empty entry is attributable (named Stack and RanAt) is
// deliberately NOT a fifth branch here: that is validateMeasuredAttribution's
// job, run over the committed file, not evidenceFrom's. Folding it in here
// would make rule 1 untestable in isolation from that separate contract.
func evidenceFrom(dets map[string]Detonation, tq Technique) Evidence {
	if d, ok := dets[tq.ID]; ok {
		det := d // copy the struct header...
		// ...and the Fired backing array: a struct copy alone still shares
		// it with the once-parsed cache, so a caller that wrote through
		// Evidence.Detonation.Fired[i] could mutate opsecDets for the rest
		// of the process (the package's own precedent for catching exactly
		// this shape is TestTechniqueCatalogueIsNotAliased). append(nil, ...)
		// preserves a nil Fired as nil, so rule 2's len(det.Fired) > 0 test
		// is unaffected.
		det.Fired = append([]string(nil), d.Fired...)
		tier := TierPairedRule
		if len(det.Fired) > 0 {
			tier = TierMeasured
		}
		return Evidence{Tier: tier, Rule: tq.Detection, Detonation: &det}
	}
	if strings.HasPrefix(tq.Detection, "detection/sigma/") {
		return Evidence{Tier: TierPairedRule, Rule: tq.Detection}
	}
	return Evidence{Tier: TierUnrated, Rule: tq.Detection}
}

// EvidenceFor never panics. An unknown technique ID returns TierUnrated with
// no Rule and no Detonation — the honest lower tier for a technique the
// catalogue (and therefore the evidence file, which is keyed by catalogue
// ID) has nothing to say about (Review Focus 5).
func EvidenceFor(techniqueID string) Evidence {
	tq, ok := ByID(techniqueID)
	if !ok {
		return Evidence{Tier: TierUnrated}
	}
	return evidenceFrom(opsecDetonations(), tq)
}

// validateDetonationNames is Review Focus 5's other half: a detonation entry
// keyed by a technique ID the catalogue no longer ships is stale evidence
// that would otherwise render for nothing (EvidenceFor only ever looks up by
// a real catalogue row, so a stale key is silently invisible rather than
// loud). known is the live set of catalogue IDs, built by the caller from
// Catalogue() so this function stays a pure map-in, error-out check a test
// can run against a map it built itself.
func validateDetonationNames(dets map[string]Detonation, known map[string]bool) error {
	var stale []string
	for id := range dets {
		if !known[id] {
			stale = append(stale, id)
		}
	}
	if len(stale) == 0 {
		return nil
	}
	sort.Strings(stale)
	return fmt.Errorf("opsec evidence names technique(s) the catalogue no longer ships: %s", strings.Join(stale, ", "))
}

// validateMeasuredAttribution is C3's other half: "measured" means
// detonated with a NAMED detection stack. An entry with Fired set but Stack
// or RanAt empty is an unattributable measurement — the
// score-nobody-can-check this design refuses — and it FAILS validation
// rather than being silently demoted to paired-rule by evidenceFrom.
// Decision: this is a validation error, not a tier demotion. Decision C1's
// precedent ("a number that exists only on one machine is not a
// measurement") is about data nobody else can check, and this file is
// committed data a test can police before it ever reaches a card — so the
// defect belongs at the gate that watches the commit (this function, run
// against the real embed by opsec_test.go), not folded into the derivation
// as a quiet downgrade that would let an unattributable entry still render
// as paired-rule without anyone having to notice or fix the data.
func validateMeasuredAttribution(dets map[string]Detonation) error {
	var bad []string
	for id, d := range dets {
		if len(d.Fired) > 0 && (d.Stack == "" || d.RanAt == "") {
			bad = append(bad, id)
		}
	}
	if len(bad) == 0 {
		return nil
	}
	sort.Strings(bad)
	return fmt.Errorf("opsec evidence has unattributable measurement(s) (Fired set but Stack or RanAt empty): %s", strings.Join(bad, ", "))
}
