package adgraph

// TRUSTS AND POSTURE, PINNED AGAINST THE SPECIFICATION'S OWN VALUES.
//
// Both of these decode integers into sentences, and both have one rule that is
// inverted from what its name suggests:
//
//   trustDirection INBOUND means THEY trust US — a path out of here, not in.
//   dSHeuristics character 7 == "2" means blocking is FALSE — anonymous LDAP
//   is ALLOWED, not blocked.
//
// Each of those read the obvious way produces a confident, readable, wrong
// answer: the wrong domain named as at risk, or an open directory reported as
// hardened. The literals in this file are written out independently of the
// package's constants, for the reason Test 148 established: a fixture built
// from the same constant the code checks cannot detect a wrong constant.

import (
	"strconv"
	"strings"
	"testing"
	"time"
)

// The real values, from MS-ADTS, written out here rather than imported:
//
//	trustAttributes      trustDirection        trustType
//	0x00000001 NON_TRANSITIVE     0x0 DISABLED   1 downlevel
//	0x00000004 QUARANTINED_DOMAIN 0x1 INBOUND    2 uplevel
//	0x00000008 FOREST_TRANSITIVE  0x2 OUTBOUND   3 MIT
//	0x00000020 WITHIN_FOREST                     5 Azure AD
//	0x00000040 TREAT_AS_EXTERNAL
//	0x00000080 USES_RC4_ENCRYPTION
//	0x00000800 CROSS_ORGANIZATION_ENABLE_TGT_DELEGATION
const (
	rawNonTransitive    = 0x00000001
	rawQuarantined      = 0x00000004
	rawForestTransitive = 0x00000008
	rawWithinForest     = 0x00000020
	rawTreatAsExternal  = 0x00000040
	rawUsesRC4          = 0x00000080
	rawEnableTGTDeleg   = 0x00000800
	rawDirInbound       = 0x1
	rawDirOutbound      = 0x2
)

func TestTheTrustConstantsAreTheSpecificationsOwnValues(t *testing.T) {
	cases := []struct {
		name      string
		got, want int
	}{
		{"TRUST_ATTRIBUTE_NON_TRANSITIVE", trustNonTransitive, rawNonTransitive},
		{"TRUST_ATTRIBUTE_QUARANTINED_DOMAIN", trustQuarantinedDomain, rawQuarantined},
		{"TRUST_ATTRIBUTE_FOREST_TRANSITIVE", trustForestTransitive, rawForestTransitive},
		{"TRUST_ATTRIBUTE_WITHIN_FOREST", trustWithinForest, rawWithinForest},
		{"TRUST_ATTRIBUTE_TREAT_AS_EXTERNAL", trustTreatAsExternal, rawTreatAsExternal},
		{"TRUST_ATTRIBUTE_USES_RC4_ENCRYPTION", trustUsesRC4Encryption, rawUsesRC4},
		{"...ENABLE_TGT_DELEGATION", trustCrossOrgTGTDeleg, rawEnableTGTDeleg},
		{"TRUST_DIRECTION_INBOUND", trustDirInbound, rawDirInbound},
		{"TRUST_DIRECTION_OUTBOUND", trustDirOutbound, rawDirOutbound},
	}
	for _, c := range cases {
		if c.got != c.want {
			t.Errorf("%s is %#x here, %#x in MS-ADTS", c.name, c.got, c.want)
		}
	}
	// Azure AD is a recent addition and must be named rather than shown as
	// "unrecognised type 5" — it is the on-prem end of a cloud path.
	if n, ok := trustTypeNames[5]; !ok || !strings.Contains(n, "Entra") {
		t.Errorf("trustType 5 resolves to %q; it is the Entra ID trust", n)
	}
}

func trustAttrs(ta, dir, tt int64) map[string][]string {
	return map[string][]string{
		"trustPartner":    {"north.sevenkingdoms.local"},
		"trustAttributes": {strconv.FormatInt(ta, 10)},
		"trustDirection":  {strconv.FormatInt(dir, 10)},
		"trustType":       {strconv.FormatInt(tt, 10)},
	}
}

func trustFinding(tr Trust, key string) *Fact {
	for i := range tr.Findings {
		if tr.Findings[i].Key == key {
			return &tr.Findings[i]
		}
	}
	return nil
}

// THE DIRECTION IS THE MOST FREQUENTLY INVERTED FACT IN ACTIVE DIRECTORY.
// INBOUND means the trusted domain trusts US: our principals authenticate
// THERE, so it is a path OUT. Reading it the other way names the wrong domain
// as the one at risk.
func TestInboundMeansTheyTrustUsAndOutboundMeansWeTrustThem(t *testing.T) {
	in := AnalyseTrust(trustAttrs(0, rawDirInbound, 2))
	if !strings.Contains(in.Direction, "THEY trust US") ||
		!strings.Contains(in.Direction, "out of this domain") {
		t.Errorf("inbound reads as %q; per MS-ADTS the trusted domain trusts the "+
			"primary domain, so our principals authenticate THERE", in.Direction)
	}
	out := AnalyseTrust(trustAttrs(0, rawDirOutbound, 2))
	if !strings.Contains(out.Direction, "WE trust THEM") ||
		!strings.Contains(out.Direction, "into this domain") {
		t.Errorf("outbound reads as %q; per MS-ADTS the primary domain trusts the "+
			"trusted domain, so their principals authenticate HERE", out.Direction)
	}
	both := AnalyseTrust(trustAttrs(0, rawDirInbound|rawDirOutbound, 2))
	if !strings.Contains(both.Direction, "bidirectional") {
		t.Errorf("a bidirectional trust reads as %q", both.Direction)
	}
	dis := AnalyseTrust(trustAttrs(0, 0, 2))
	if !strings.Contains(dis.Direction, "disabled") {
		t.Errorf("direction 0 reads as %q", dis.Direction)
	}
	if trustFinding(dis, "disabled") == nil {
		t.Error("a disabled trust produced no finding saying so")
	}
}

// SID FILTERING PROTECTS THE TRUSTING DOMAIN. It is only a finding where
// something can come IN — an outbound trust. Reporting it on an inbound-only
// trust would point at a domain that accepts nothing.
func TestSIDFilteringIsOnlyAFindingWhereAuthenticationComesIn(t *testing.T) {
	// We trust them, filtering absent: the takeover case.
	tr := AnalyseTrust(trustAttrs(0, rawDirOutbound, 2))
	f := trustFinding(tr, "sid-filter-off")
	if f == nil {
		t.Fatalf("an outbound trust with no quarantine flag produced no finding: %+v",
			tr.Findings)
	}
	if f.Severity != "high" {
		t.Errorf("SID filtering absent on a trust we accept is %q", f.Severity)
	}
	// IT MUST SAY "TEST", NOT "WORKS". The flag's default changed across
	// Windows versions and netdom can override it, so an absent flag is a
	// reason to try rather than a proof.
	if !strings.Contains(f.Why, "TESTING") {
		t.Errorf("the finding asserts rather than suggests testing: %q", f.Why)
	}
	if !strings.Contains(f.Why, "takeover") {
		t.Errorf("the finding does not say what SID history injection achieves: %q", f.Why)
	}

	// Filtering present: not a finding.
	tr = AnalyseTrust(trustAttrs(rawQuarantined, rawDirOutbound, 2))
	if trustFinding(tr, "sid-filter-off") != nil {
		t.Error("a quarantined trust was reported as unfiltered")
	}
	if trustFinding(tr, "sid-filter-on") == nil {
		t.Error("a quarantined trust does not report that filtering is on")
	}

	// Inbound only: nothing comes in here, so this domain is not the one at
	// risk even without the flag.
	tr = AnalyseTrust(trustAttrs(0, rawDirInbound, 2))
	if f := trustFinding(tr, "sid-filter-off"); f != nil {
		t.Errorf("an inbound-only trust was reported as accepting foreign SIDs: %q", f.Why)
	}
	if trustFinding(tr, "sid-filter-outbound-only") == nil {
		t.Error("an inbound-only trust says nothing about filtering at all")
	}

	// WITHIN A FOREST, filtering does not apply BY DESIGN. Calling that a
	// finding would flag every child domain in every forest.
	tr = AnalyseTrust(trustAttrs(rawWithinForest, rawDirInbound|rawDirOutbound, 2))
	if f := trustFinding(tr, "sid-filter-off"); f != nil {
		t.Error("an intra-forest trust was reported as a SID filtering failure")
	}
	f = trustFinding(tr, "sid-filter-intra-forest")
	if f == nil {
		t.Fatal("an intra-forest trust is not explained at all")
	}
	if f.Severity != "note" {
		t.Errorf("an intra-forest trust is %q", f.Severity)
	}
	if !strings.Contains(f.Why, "FOREST is") {
		t.Errorf("the note does not say that the forest is the security boundary: %q", f.Why)
	}
}

func TestTheDangerousTrustFlagsAreEachReported(t *testing.T) {
	cases := []struct {
		name string
		ta   int64
		key  string
		sev  string
	}{
		{"treat as external on a forest trust", rawTreatAsExternal | rawForestTransitive,
			"treat-as-external", "high"},
		{"TGT delegation enabled", rawEnableTGTDeleg, "tgt-delegation", "high"},
		{"RC4 trust key", rawUsesRC4, "rc4-trust-key", "note"},
		{"non-transitive", rawNonTransitive, "non-transitive", "note"},
	}
	for _, c := range cases {
		tr := AnalyseTrust(trustAttrs(c.ta, rawDirOutbound, 2))
		f := trustFinding(tr, c.key)
		if f == nil {
			t.Errorf("%s produced no %q finding", c.name, c.key)
			continue
		}
		if f.Severity != c.sev {
			t.Errorf("%s is %q, want %q", c.name, f.Severity, c.sev)
		}
	}
	// TREAT_AS_EXTERNAL without FOREST_TRANSITIVE is not the forest-boundary
	// finding: on an already-external trust it changes nothing.
	tr := AnalyseTrust(trustAttrs(rawTreatAsExternal, rawDirOutbound, 2))
	if trustFinding(tr, "treat-as-external") != nil {
		t.Error("treat-as-external on a non-forest trust was reported as relaxing a " +
			"forest boundary that does not exist")
	}
}

// A BIT THIS CODE HAS NO NAME FOR IS SHOWN AS A BIT. Microsoft adds them, and
// dropping the remainder turns a new flag into silence.
func TestAnUnrecognisedTrustBitIsShownRatherThanDropped(t *testing.T) {
	tr := AnalyseTrust(trustAttrs(0x80000000|rawQuarantined, rawDirOutbound, 2))
	var saw bool
	for _, fl := range tr.Flags {
		if strings.Contains(fl, "unrecognised bits") && strings.Contains(fl, "80000000") {
			saw = true
		}
	}
	if !saw {
		t.Errorf("an unknown high bit vanished from the flag list: %v", tr.Flags)
	}
	// And the known bit beside it is still decoded.
	var sawKnown bool
	for _, fl := range tr.Flags {
		if strings.Contains(fl, "SID filtering ENABLED") {
			sawKnown = true
		}
	}
	if !sawKnown {
		t.Errorf("the recognised bit was lost: %v", tr.Flags)
	}
	// An unrecognised TYPE is shown as its number, not silently treated as a
	// Windows domain.
	tr = AnalyseTrust(trustAttrs(0, rawDirOutbound, 99))
	if !strings.Contains(tr.Type, "99") {
		t.Errorf("trustType 99 reads as %q", tr.Type)
	}
}

func TestTheTrustHonestyNamesWhatTheObjectCannotSay(t *testing.T) {
	h := strings.Join(TrustHonesty(), " ")
	for what, want := range map[string]string{
		"the flag is not the behaviour": "netdom",
		"only one side is read":         "BOTH sides",
		"the direction's perspective":   "THIS domain's perspective",
		"a trust is not reachability":   "reachability",
	} {
		if !strings.Contains(h, want) {
			t.Errorf("the honesty block does not cover %s (no %q)", what, want)
		}
	}
}

// ──────────────────────────────────────────────── posture

// THE INVERTED READING. MS-ADTS: dSHeuristics character 7 (fLDAPBlockAnonOps)
// — "If this character is "2", then the fLDAPBlockAnonOps heuristic is FALSE".
// Blocking FALSE means anonymous LDAP is ALLOWED. The obvious reading of the
// name gives the opposite answer, and reports an open directory as hardened.
func TestDSHeuristicsSeventhCharacterTwoMeansAnonymousIsAllowed(t *testing.T) {
	check := func(checks []PostureCheck, key string) *PostureCheck {
		for i := range checks {
			if checks[i].Key == key {
				return &checks[i]
			}
		}
		return nil
	}

	// "0000002" — the exact string MS-ADTS gives as the result of enabling
	// anonymous operations.
	cs := DomainPosture(PostureInput{
		Domain:     map[string][]string{"msDS-Behavior-Version": {"7"}},
		Heuristics: map[string][]string{"dSHeuristics": {"0000002"}},
	})
	c := check(cs, "anon-ldap")
	if c == nil {
		t.Fatal("anonymous LDAP was not checked")
	}
	if c.Severity != "high" {
		t.Errorf("dSHeuristics \"0000002\" is %q; per MS-ADTS that is anonymous LDAP "+
			"ALLOWED", c.Severity)
	}
	if !strings.Contains(c.Why, "FALSE") {
		t.Errorf("the finding does not explain the inversion: %q", c.Why)
	}

	// Anything else in position seven blocks.
	for _, h := range []string{"0000000", "0010000", "0000001", "0000009"} {
		cs = DomainPosture(PostureInput{
			Domain:     map[string][]string{"msDS-Behavior-Version": {"7"}},
			Heuristics: map[string][]string{"dSHeuristics": {h}},
		})
		c = check(cs, "anon-ldap")
		if c == nil || c.Severity != "ok" {
			t.Errorf("dSHeuristics %q came back as %v; only \"2\" in position seven "+
				"allows anonymous operations", h, c)
		}
	}

	// A LONGER STRING IS STILL READ AT POSITION SEVEN, not at the end. The
	// mandatory markers at 10, 20 and 30 make long strings common.
	cs = DomainPosture(PostureInput{
		Domain:     map[string][]string{"msDS-Behavior-Version": {"7"}},
		Heuristics: map[string][]string{"dSHeuristics": {"000000210000000002000000000003"}},
	})
	c = check(cs, "anon-ldap")
	if c == nil || c.Severity != "high" {
		t.Errorf("a long dSHeuristics with \"2\" at position seven came back as %v", c)
	}

	// NOT FETCHED IS NOT A PASS.
	cs = DomainPosture(PostureInput{Domain: map[string][]string{"msDS-Behavior-Version": {"7"}}})
	c = check(cs, "anon-ldap")
	if c == nil || c.Severity != "unknown" {
		t.Errorf("an unfetched dSHeuristics came back as %v; it must be unknown, not "+
			"blocked", c)
	}

	// Too short, and the default depends on the functional level: with a known
	// modern level it is blocked, without one it cannot be decided.
	cs = DomainPosture(PostureInput{
		Domain:     map[string][]string{"msDS-Behavior-Version": {"7"}},
		Heuristics: map[string][]string{"dSHeuristics": {"001"}},
	})
	if c = check(cs, "anon-ldap"); c == nil || c.Severity != "ok" {
		t.Errorf("a short dSHeuristics at functional level 7 came back as %v", c)
	}
	cs = DomainPosture(PostureInput{
		Domain:     map[string][]string{},
		Heuristics: map[string][]string{"dSHeuristics": {"001"}},
	})
	if c = check(cs, "anon-ldap"); c == nil || c.Severity != "unknown" {
		t.Errorf("a short dSHeuristics with no functional level came back as %v; the "+
			"default depends on it and guessing would be a result dressed up", c)
	}
}

// A CHECK THAT WAS NOT MADE IS NOT A PASS. ms-DS-MachineAccountQuota defaults
// to 10, so an absent value would be a finding — reporting silence as "ok"
// inverts the most load-bearing default in Active Directory.
func TestAnUnmadeCheckIsUnknownAndNotAPass(t *testing.T) {
	cs := DomainPosture(PostureInput{Domain: map[string][]string{}})
	byKey := map[string]PostureCheck{}
	for _, c := range cs {
		byKey[c.Key] = c
	}
	for _, key := range []string{"maq", "lockout", "min-pwd-length", "krbtgt-age"} {
		c, ok := byKey[key]
		if !ok {
			t.Errorf("%s was dropped entirely rather than reported as unknown", key)
			continue
		}
		if c.Severity != "unknown" {
			t.Errorf("%s with nothing read came back as %q", key, c.Severity)
		}
	}
	// And the machine-account-quota note says that absence is not reassurance.
	if !strings.Contains(byKey["maq"].Why, "not reassurance") {
		t.Errorf("an unread machine account quota does not say that the default of 10 "+
			"would be a finding: %q", byKey["maq"].Why)
	}
	// An unknown lockout threshold is the one case where spraying is
	// irresponsible, and the check has to say so.
	if !strings.Contains(byKey["lockout"].Why, "UNKNOWN") {
		t.Errorf("an unread lockout threshold does not say so: %q", byKey["lockout"].Why)
	}
}

func TestTheMachineAccountQuotaAndLockoutAreReadAsTheyMatter(t *testing.T) {
	find := func(cs []PostureCheck, key string) PostureCheck {
		for _, c := range cs {
			if c.Key == key {
				return c
			}
		}
		return PostureCheck{}
	}

	// The default: any user may create ten computer accounts.
	cs := DomainPosture(PostureInput{Domain: map[string][]string{
		"ms-DS-MachineAccountQuota": {"10"},
		"lockoutThreshold":          {"0"},
		"minPwdLength":              {"7"},
		"pwdProperties":             {"0"},
	}})
	if c := find(cs, "maq"); c.Severity != "high" || c.Value != "10" {
		t.Errorf("a quota of 10 came back as %q/%q", c.Severity, c.Value)
	} else if !strings.Contains(c.Why, "delegation") {
		t.Errorf("the quota finding does not say what a controlled computer account is "+
			"for: %q", c.Why)
	}
	// Zero closes it, and that is worth saying as an "ok" rather than silence.
	cs = DomainPosture(PostureInput{Domain: map[string][]string{
		"ms-DS-MachineAccountQuota": {"0"},
	}})
	if c := find(cs, "maq"); c.Severity != "ok" {
		t.Errorf("a quota of 0 came back as %q", c.Severity)
	}

	// No lockout at all: unlimited online guessing.
	cs = DomainPosture(PostureInput{Domain: map[string][]string{"lockoutThreshold": {"0"}}})
	if c := find(cs, "lockout"); c.Severity != "high" ||
		!strings.Contains(c.Why, "never counted") {
		t.Errorf("lockoutThreshold 0 came back as %q: %q", c.Severity, c.Why)
	}
	// A threshold is a budget, and the check says where the rest of it is
	// recorded — badPwdCount per account.
	cs = DomainPosture(PostureInput{Domain: map[string][]string{"lockoutThreshold": {"5"}}})
	if c := find(cs, "lockout"); !strings.Contains(c.Why, "badPwdCount") {
		t.Errorf("a threshold of 5 does not say how to spend it safely: %q", c.Why)
	}

	// Complexity off, and reversible encryption on, are separate findings from
	// the same attribute.
	cs = DomainPosture(PostureInput{Domain: map[string][]string{"pwdProperties": {"16"}}})
	if c := find(cs, "pwd-complexity"); c.Severity != "high" {
		t.Errorf("complexity off came back as %q", c.Severity)
	}
	if c := find(cs, "reversible-encryption"); c.Severity != "high" {
		t.Errorf("reversible encryption came back as %q", c.Severity)
	}
	// Complexity on and nothing else: no reversible-encryption finding.
	cs = DomainPosture(PostureInput{Domain: map[string][]string{"pwdProperties": {"1"}}})
	if c := find(cs, "reversible-encryption"); c.Key != "" {
		t.Error("reversible encryption was reported from a pwdProperties value that " +
			"does not set it")
	}
}

// THE FILETIME CONVERSION. Getting the epoch wrong gives a date four centuries
// out, which is at least obvious; getting the TICK SIZE wrong gives a plausible
// date that is simply false — and the krbtgt finding is entirely about how long
// ago something happened.
func TestTheFileTimeConversionIsRightToTheSecond(t *testing.T) {
	// 1970-01-01T00:00:00Z as a FILETIME is exactly the epoch difference in
	// 100ns ticks.
	const unixEpochAsFileTime = 11644473600 * 10000000
	if got := fileTimeToTime(unixEpochAsFileTime); got.Unix() != 0 {
		t.Errorf("the Unix epoch converted to %s (unix %d), want 1970-01-01T00:00:00Z",
			got.Format(time.RFC3339), got.Unix())
	}
	// A known value: 2020-01-01T00:00:00Z.
	want := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	ft := (want.Unix() + 11644473600) * 10000000
	if got := fileTimeToTime(ft); !got.Equal(want) {
		t.Errorf("got %s, want %s", got.Format(time.RFC3339), want.Format(time.RFC3339))
	}

	// And a krbtgt that has not rotated in years is a finding that says why
	// rotating once is not enough.
	old := time.Now().AddDate(-3, 0, 0)
	cs := DomainPosture(PostureInput{
		Domain: map[string][]string{},
		Krbtgt: map[string][]string{
			"pwdLastSet": {strconv.FormatInt((old.Unix()+11644473600)*10000000, 10)},
		},
	})
	var found bool
	for _, c := range cs {
		if c.Key == "krbtgt-age" {
			found = true
			if c.Severity != "high" {
				t.Errorf("a three-year-old krbtgt key is %q", c.Severity)
			}
			if !strings.Contains(c.Why, "TWICE") {
				t.Errorf("the finding does not say that one rotation is not enough: %q",
					c.Why)
			}
		}
	}
	if !found {
		t.Error("the krbtgt age was not reported")
	}
	// A recent rotation is a note, not a finding.
	recent := time.Now().AddDate(0, -1, 0)
	cs = DomainPosture(PostureInput{
		Domain: map[string][]string{},
		Krbtgt: map[string][]string{
			"pwdLastSet": {strconv.FormatInt((recent.Unix()+11644473600)*10000000, 10)},
		},
	})
	for _, c := range cs {
		if c.Key == "krbtgt-age" && c.Severity == "high" {
			t.Errorf("a one-month-old krbtgt key was reported as a finding: %q", c.Value)
		}
	}
}

// The findings have to lead, and an UNKNOWN has to sit above the passes — it is
// a gap in the answer, not a result.
func TestFindingsLeadAndUnknownsOutrankPasses(t *testing.T) {
	cs := DomainPosture(PostureInput{Domain: map[string][]string{
		"ms-DS-MachineAccountQuota": {"0"},  // ok
		"lockoutThreshold":          {"10"}, // note
		"minPwdLength":              {"4"},  // high
		// krbtgt and dSHeuristics absent -> unknown
	}})
	if len(cs) < 4 {
		t.Fatalf("%d checks", len(cs))
	}
	rank := map[string]int{"high": 0, "unknown": 1, "note": 2, "ok": 3}
	for i := 1; i < len(cs); i++ {
		if rank[cs[i-1].Severity] > rank[cs[i].Severity] {
			t.Errorf("check %d (%s) sorts after %d (%s)", i-1, cs[i-1].Severity,
				i, cs[i].Severity)
		}
	}
	if cs[0].Severity != "high" {
		t.Errorf("the first check is %q", cs[0].Severity)
	}
}

func TestThePostureHonestySaysItIsNotAScore(t *testing.T) {
	h := strings.Join(PostureHonesty(), " ")
	if !strings.Contains(h, "NOT a score") && !strings.Contains(h, "NOT A SCORE") {
		t.Error("the honesty block does not say these are not a score")
	}
	for what, want := range map[string]string{
		"unknown is not a pass":         "not a pass",
		"fine-grained policy overrides": "msDS-PasswordSettings",
		"the dSHeuristics inversion":    "inverted",
	} {
		if !strings.Contains(h, want) {
			t.Errorf("the honesty block does not cover %s (no %q)", what, want)
		}
	}
}
