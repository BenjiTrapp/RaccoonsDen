package persist

import "testing"

// knownTechniqueIDs is the live catalogue ID set, used by the tests below to
// build their own synthetic detonation maps without hand-copying IDs that
// could drift from the catalogue.
func knownTechniqueIDs(t *testing.T) map[string]bool {
	t.Helper()
	known := map[string]bool{}
	for _, tq := range Catalogue() {
		known[tq.ID] = true
	}
	return known
}

func TestEveryTechniqueHasAnEvidenceTier(t *testing.T) {
	for _, tq := range Catalogue() {
		switch EvidenceFor(tq.ID).Tier {
		case TierMeasured, TierPairedRule, TierUnrated:
		default:
			t.Errorf("%s: tier %q is not one of the three", tq.ID, EvidenceFor(tq.ID).Tier)
		}
	}
}

// TestTiersListsExactlyTheThreeConstants pins Tiers() against the const
// block it is meant to enumerate (ruling R116). This still cannot catch a
// FOURTH Tier constant added to the type without ALSO being added here —
// Go has no reflection over a type's own const declarations, so that one
// hand-enumeration is an inherent limit of the language, not a gap this
// test closes. What it DOES close: Tiers() itself drifting from the three
// constants that exist today (a typo, a dropped entry, a reordering a
// caller relied on) — and, consumed by static/graph.gohtml's CSS and
// PC_TIERS guards instead of each keeping its own separate list, it means
// those two guards cannot disagree with EACH OTHER even if this one,
// necessarily manual, enumeration is ever wrong.
func TestTiersListsExactlyTheThreeConstants(t *testing.T) {
	want := []Tier{TierMeasured, TierPairedRule, TierUnrated}
	got := Tiers()
	if len(got) != len(want) {
		t.Fatalf("Tiers() = %v, want %v", got, want)
	}
	seen := map[Tier]bool{}
	for _, tr := range got {
		seen[tr] = true
	}
	for _, tr := range want {
		if !seen[tr] {
			t.Errorf("Tiers() is missing constant %q", tr)
		}
	}
	for _, tr := range got {
		found := false
		for _, w := range want {
			if tr == w {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("Tiers() contains %q, which is not one of the three constants", tr)
		}
	}
}

// TestADetonationThatFiredNothingIsNotMeasured is ruling R92's first
// named test: against the shipped {"detonations": {}} file, this would
// iterate nothing and assert nothing. It is built instead over a SYNTHETIC
// map this test constructs itself, calling evidenceFrom directly (the seam
// R92 requires), so it exercises rule 2 regardless of what Task 16 has or
// has not measured yet.
//
// C3: a Detonation with Fired empty yields TierPairedRule, and the
// Detonation is still returned, so the card can distinguish it from
// "not yet detonated". Both halves asserted.
func TestADetonationThatFiredNothingIsNotMeasured(t *testing.T) {
	tq := Technique{ID: "fired-nothing", Detection: systemdUnitRule}
	dets := map[string]Detonation{
		tq.ID: {Stack: "sysmon-for-linux 1.3.2 + sigma linux_systemd_unit_persistence.yml", RanAt: "2026-11-01", Fired: nil},
	}

	got := evidenceFrom(dets, tq)

	if got.Tier != TierPairedRule {
		t.Errorf("tier = %q, want %q — a detonation that fired nothing is not a green light", got.Tier, TierPairedRule)
	}
	if got.Detonation == nil {
		t.Fatal("Detonation is nil — the card cannot distinguish 'detonated, nothing fired' from 'not yet detonated' without it")
	}
	// Review Finding 4: attachment alone would also pass for a bug that
	// attached a zero-valued Detonation. Stack and RanAt must survive the
	// copy too, or the card has "something was detonated" with none of the
	// facts that make that claim checkable.
	if got.Detonation.Stack == "" || got.Detonation.RanAt == "" {
		t.Errorf("Detonation = %+v, want Stack and RanAt to survive the copy", got.Detonation)
	}
}

// TestEvidenceForAnUnknownTechniqueIsUnrated calls the real EvidenceFor
// (not evidenceFrom): "no-such-technique" is, by construction, never a
// catalogue row, so this test does not depend on what the shipped file
// contains and is not one of R92's three.
//
// Review Focus 5: EvidenceFor("no-such-technique") returns TierUnrated
// and does not panic.
func TestEvidenceForAnUnknownTechniqueIsUnrated(t *testing.T) {
	got := EvidenceFor("no-such-technique")
	if got.Tier != TierUnrated {
		t.Errorf("tier = %q, want %q", got.Tier, TierUnrated)
	}
	if got.Detonation != nil {
		t.Errorf("Detonation = %v, want nil for an unknown technique", got.Detonation)
	}
}

// TestEvidenceFileNamesOnlyCatalogueTechniques is R92's second named test.
// Run against the shipped file it would iterate an empty map and assert
// nothing, so the FIRST assertion below builds its own synthetic map with a
// stale key no catalogue technique owns, and calls validateDetonationNames
// directly — this is the half that reds if the "stale key" rule breaks.
// The SECOND assertion runs the same validator against the real embedded
// data; today that is the trivially-true half (the file is empty), but it
// is the guard that makes the committed file maintainable once Task 16
// starts writing to it — a detonation entry for a technique the catalogue
// no longer ships is stale evidence and fails here rather than rendering.
func TestEvidenceFileNamesOnlyCatalogueTechniques(t *testing.T) {
	known := knownTechniqueIDs(t)

	// Synthetic: a stale key must be rejected.
	stale := map[string]Detonation{
		"no-such-technique": {Stack: "x", RanAt: "2026-11-01", Fired: []string{"x"}},
	}
	if err := validateDetonationNames(stale, known); err == nil {
		t.Error("validateDetonationNames accepted a key that names no catalogue technique")
	}

	// Synthetic: a real catalogue key must be accepted.
	valid := map[string]Detonation{}
	for id := range known {
		valid[id] = Detonation{}
		break
	}
	if len(valid) == 0 {
		t.Fatal("known is empty — the 'real catalogue key is accepted' assertion below would pass for the wrong reason")
	}
	if err := validateDetonationNames(valid, known); err != nil {
		t.Errorf("validateDetonationNames rejected a real catalogue key: %v", err)
	}

	// Real embed: the shipped file must not itself carry a stale key.
	// Trivially true today (the file ships empty) — this is the half
	// Task 16 will actually exercise.
	if err := validateDetonationNames(opsecDetonations(), known); err != nil {
		t.Errorf("committed opsec_evidence.json names a stale technique: %v", err)
	}
}

// TestMeasuredTierRequiresANamedStackAndADate is R92's third named test,
// same shape as the one above: synthetic assertions exercise the rule,
// and the real-embed assertion is today's trivially-true guard.
//
// "Measured" means detonated with a NAMED detection stack. An entry
// with Fired set but Stack or RanAt empty fails: an unattributable
// measurement is the score-nobody-can-check this design refuses.
func TestMeasuredTierRequiresANamedStackAndADate(t *testing.T) {
	// Synthetic: Fired set, Stack missing -> rejected.
	noStack := map[string]Detonation{
		"systemd-user": {Stack: "", RanAt: "2026-11-01", Fired: []string{"selection1"}},
	}
	if err := validateMeasuredAttribution(noStack); err == nil {
		t.Error("validateMeasuredAttribution accepted a Fired entry with no Stack")
	}

	// Synthetic: Fired set, RanAt missing -> rejected.
	noDate := map[string]Detonation{
		"systemd-user": {Stack: "sysmon-for-linux 1.3.2 + sigma linux_systemd_unit_persistence.yml", RanAt: "", Fired: []string{"selection1"}},
	}
	if err := validateMeasuredAttribution(noDate); err == nil {
		t.Error("validateMeasuredAttribution accepted a Fired entry with no RanAt")
	}

	// Synthetic: Fired set, both named -> accepted.
	named := map[string]Detonation{
		"systemd-user": {Stack: "sysmon-for-linux 1.3.2 + sigma linux_systemd_unit_persistence.yml", RanAt: "2026-11-01", Fired: []string{"selection1"}},
	}
	if err := validateMeasuredAttribution(named); err != nil {
		t.Errorf("validateMeasuredAttribution rejected a fully-attributed measurement: %v", err)
	}

	// Real embed: the shipped file must not itself carry an unattributable
	// measurement. Trivially true today (the file ships empty) — this is
	// the half Task 16 will actually exercise.
	if err := validateMeasuredAttribution(opsecDetonations()); err != nil {
		t.Errorf("committed opsec_evidence.json has an unattributable measurement: %v", err)
	}
}

// TestFiredDetonationWithNamedStackAndDateIsMeasured pins rule 1 in
// isolation: a synthetic map this test builds itself, so it does not
// depend on the shipped file ever containing a Fired entry.
func TestFiredDetonationWithNamedStackAndDateIsMeasured(t *testing.T) {
	tq := Technique{ID: "fired-something", Detection: systemdUnitRule}
	dets := map[string]Detonation{
		tq.ID: {Stack: "sysmon-for-linux 1.3.2 + sigma linux_systemd_unit_persistence.yml", RanAt: "2026-11-01", Fired: []string{"selection1"}},
	}

	got := evidenceFrom(dets, tq)

	if got.Tier != TierMeasured {
		t.Errorf("tier = %q, want %q", got.Tier, TierMeasured)
	}
	if got.Detonation == nil || len(got.Detonation.Fired) != 1 {
		t.Errorf("Detonation = %v, want the Fired detonation attached", got.Detonation)
	}
}

// TestSigmaRuleWithNoDetonationIsPairedRule pins rule 3 in isolation: no
// catalogue technique is TierUnrated today (every Detection names a sigma
// rule), so TestEveryTechniqueHasAnEvidenceTier never exercises the
// no-detonation branches on their own. This test builds the empty map and
// the sigma-path Technique itself.
func TestSigmaRuleWithNoDetonationIsPairedRule(t *testing.T) {
	tq := Technique{ID: "never-detonated", Detection: systemdUnitRule}

	got := evidenceFrom(map[string]Detonation{}, tq)

	if got.Tier != TierPairedRule {
		t.Errorf("tier = %q, want %q", got.Tier, TierPairedRule)
	}
	if got.Detonation != nil {
		t.Errorf("Detonation = %v, want nil — nothing has been detonated", got.Detonation)
	}
	if got.Rule != systemdUnitRule {
		t.Errorf("Rule = %q, want %q", got.Rule, systemdUnitRule)
	}
}

// TestNoRuleDetectionIsUnrated pins rule 4 in isolation. All four catalogue
// techniques currently resolve Detection to a detection/sigma/*.yml path
// (pkg/persist/technique.go), so no catalogue technique is TierUnrated
// today and TestEveryTechniqueHasAnEvidenceTier will never see this branch
// on its own. This test builds the "no rule: " Technique and the empty map
// itself.
func TestNoRuleDetectionIsUnrated(t *testing.T) {
	tq := Technique{ID: "nothing-to-pair", Detection: "no rule: no telemetry source exists for this technique"}

	got := evidenceFrom(map[string]Detonation{}, tq)

	if got.Tier != TierUnrated {
		t.Errorf("tier = %q, want %q", got.Tier, TierUnrated)
	}
	if got.Detonation != nil {
		t.Errorf("Detonation = %v, want nil", got.Detonation)
	}
}

// TestEvidenceFromDoesNotAliasTheSourceMapsFiredSlice is Review Finding 2's
// required test, modelled on technique_test.go's
// TestTechniqueCatalogueIsNotAliased: get a value, mutate through what was
// returned, get it again, assert the second read is unaffected. The shipped
// embed ships with no detonations, so EvidenceFor on a real technique
// returns a nil Detonation with nothing to mutate — this drives the
// property through evidenceFrom with a synthetic map instead (the same seam
// R92 exists for), so the test needs neither the embed nor Task 16's data
// to exist.
func TestEvidenceFromDoesNotAliasTheSourceMapsFiredSlice(t *testing.T) {
	tq := Technique{ID: "fired-something", Detection: systemdUnitRule}
	dets := map[string]Detonation{
		tq.ID: {Stack: "sysmon-for-linux 1.3.2 + sigma linux_systemd_unit_persistence.yml", RanAt: "2026-11-01", Fired: []string{"original"}},
	}

	got := evidenceFrom(dets, tq)
	got.Detonation.Fired[0] = "mutated"

	if dets[tq.ID].Fired[0] != "original" {
		t.Errorf("mutating the returned Evidence.Detonation.Fired leaked into the source map: got %q, want %q",
			dets[tq.ID].Fired[0], "original")
	}
	if again := evidenceFrom(dets, tq); again.Detonation.Fired[0] != "original" {
		t.Errorf("a second evidenceFrom call on the same source map saw the earlier mutation: got %q, want %q",
			again.Detonation.Fired[0], "original")
	}
}

// TestShippedOpsecEvidenceFileParses is the "never panics" contract's other
// half: the shipped embed itself must parse. A malformed embed is a test
// failure, not a runtime panic — this is the test that pins that half.
func TestShippedOpsecEvidenceFileParses(t *testing.T) {
	if _, ok := parseOpsecEvidence(opsecEvidenceJSON); !ok {
		t.Fatal("pkg/persist/opsec_evidence.json failed to parse")
	}
}

// TestDetonationsFromFallsBackOnAMalformedEmbed pins what EvidenceFor does
// on a malformed embed, without touching the real //go:embed var (which is
// fixed at compile time to the shipped, valid file): detonationsFrom (the
// extracted fallback) is fed deliberately malformed bytes directly.
//
// Review Finding 1: the predecessor version of this test compared
// evidenceFrom(fallback, tq) against evidenceFrom(map[string]Detonation{}, tq)
// where fallback was itself built as map[string]Detonation{} — two
// independently-constructed empty maps fed to a pure function, which is
// tautological and cannot red for any implementation. This version instead
// asserts on detonationsFrom's own return value directly (non-nil, and
// empty — catching both "the fallback was deleted, so a parse failure
// propagates nil" and "the fallback returns something other than the empty
// map"), and only THEN uses evidenceFrom to show that an empty map behaves
// as "no detonation on record" for a real catalogue technique — the
// honest-lower-tier behaviour a technique the file never mentions already
// gets.
func TestDetonationsFromFallsBackOnAMalformedEmbed(t *testing.T) {
	got := detonationsFrom([]byte("{not valid json"))

	if got == nil {
		t.Fatal("detonationsFrom returned nil on a parse failure — EvidenceFor needs the empty-map fallback, not a nil one, to be a named, tested behaviour rather than an accident of 'reading a nil map happens to be safe'")
	}
	if len(got) != 0 {
		t.Fatalf("detonationsFrom = %v, want the empty map on a parse failure", got)
	}

	tq, ok := ByID("systemd-user")
	if !ok {
		t.Fatal("systemd-user is missing from the catalogue")
	}
	if evidence := evidenceFrom(got, tq); evidence.Tier != TierPairedRule {
		t.Errorf("evidenceFrom(fallback, %q).Tier = %q, want %q (the Detection-derived tier, as if the file named no detonations at all)",
			tq.ID, evidence.Tier, TierPairedRule)
	}
}
