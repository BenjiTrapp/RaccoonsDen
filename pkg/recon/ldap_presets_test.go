package recon

import (
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

const testBaseDN = "DC=corp,DC=local"

// Every preset except the {GROUP}-parameterised ones must resolve cleanly with
// no --group supplied, and never leave an unresolved {placeholder}.
func TestResolvePresetAllResolve(t *testing.T) {
	for name, p := range LDAPPresets {
		needsGroup := strings.Contains(p.Filter, "{GROUP}")
		rp, err := ResolvePreset(p, testBaseDN, "")
		if needsGroup {
			if err == nil {
				t.Errorf("preset %q contains {GROUP} but resolved without --group", name)
			}
			continue
		}
		if err != nil {
			t.Errorf("preset %q failed to resolve: %v", name, err)
			continue
		}
		if strings.ContainsAny(rp.Filter, "{}") {
			t.Errorf("preset %q left an unresolved placeholder: %s", name, rp.Filter)
		}
		if strings.Contains(rp.Filter, "{BASEDN}") || strings.Contains(rp.Filter, "STALE_THRESHOLD") {
			t.Errorf("preset %q did not interpolate: %s", name, rp.Filter)
		}
	}
}

func TestResolvePresetBaseDNInterpolated(t *testing.T) {
	rp, err := ResolvePreset(LDAPPresets["admins"], testBaseDN, "")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(rp.Filter, testBaseDN) {
		t.Errorf("{BASEDN} not interpolated: %s", rp.Filter)
	}
}

func TestResolvePresetGroupRequiredAndEscaped(t *testing.T) {
	// Missing --group is an error, not a silent no-match.
	if _, err := ResolvePreset(LDAPPresets["group-members"], testBaseDN, ""); err == nil {
		t.Fatal("group-members should require --group")
	}
	// A group name with filter metacharacters must be RFC-4515 escaped so it
	// cannot break out of the filter.
	rp, err := ResolvePreset(LDAPPresets["group-members"], testBaseDN, "Evil)(uid=*")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(rp.Filter, "Evil)(uid=*") {
		t.Errorf("group value not escaped — filter injection possible: %s", rp.Filter)
	}
	if !strings.Contains(rp.Filter, `\2a`) || !strings.Contains(rp.Filter, `\29`) {
		t.Errorf("expected escaped * and ) in filter: %s", rp.Filter)
	}
}

func TestResolvePresetStaleThreshold(t *testing.T) {
	rp, err := ResolvePreset(LDAPPresets["stale"], testBaseDN, "")
	if err != nil {
		t.Fatal(err)
	}
	// The threshold must have become a decimal FILETIME.
	if strings.Contains(rp.Filter, "STALE_THRESHOLD") {
		t.Fatalf("threshold not interpolated: %s", rp.Filter)
	}
	// Extract the number after "<=" and sanity-check it is a plausible FILETIME.
	idx := strings.Index(rp.Filter, "<=")
	if idx < 0 {
		t.Fatalf("stale filter shape changed: %s", rp.Filter)
	}
	rest := rp.Filter[idx+2:]
	numStr := strings.TrimRight(rest, ")")
	ft, err := strconv.ParseInt(numStr, 10, 64)
	if err != nil {
		t.Fatalf("threshold not numeric %q: %v", numStr, err)
	}
	if ft <= 0 {
		t.Fatalf("nonsensical FILETIME: %d", ft)
	}
}

func TestPresetSearchBaseConfigNC(t *testing.T) {
	for _, name := range []string{"ca", "cert-templates", "subnets"} {
		got := PresetSearchBase(name, testBaseDN)
		if !strings.HasPrefix(got, "CN=Configuration,") {
			t.Errorf("preset %q should search the Configuration NC, got %q", name, got)
		}
	}
	if got := PresetSearchBase("users", testBaseDN); got != testBaseDN {
		t.Errorf("domain-NC preset should search base DN, got %q", got)
	}
}

// ToFileTime and filetimeString are inverses (to the second).
func TestFileTimeRoundTrip(t *testing.T) {
	want := time.Date(2024, 3, 15, 12, 30, 45, 0, time.UTC)
	ft := ToFileTime(want)
	got := filetimeString(strconv.FormatInt(ft, 10))
	if got != want.Format(time.RFC3339) {
		t.Errorf("roundtrip: got %q want %q (ft=%d)", got, want.Format(time.RFC3339), ft)
	}
}

func TestEscapeLDAPFilterValue(t *testing.T) {
	cases := map[string]string{
		`plain`:  `plain`,
		`a*b`:    `a\2ab`,
		`(x)`:    `\28x\29`,
		`a\b`:    `a\5cb`,
		"a\x00b": `a\00b`,
	}
	for in, want := range cases {
		if got := escapeLDAPFilterValue(in); got != want {
			t.Errorf("escape(%q) = %q want %q", in, got, want)
		}
	}
}

func TestPresetNamesSorted(t *testing.T) {
	names := PresetNames()
	if len(names) != len(LDAPPresets) {
		t.Fatalf("PresetNames returned %d, have %d presets", len(names), len(LDAPPresets))
	}
	if !sort.StringsAreSorted(names) {
		t.Error("PresetNames not sorted")
	}
}

func TestFormatPresetList(t *testing.T) {
	out := FormatPresetList()
	if !strings.Contains(out, strconv.Itoa(len(LDAPPresets))) {
		t.Error("list should state the preset count")
	}
	for name := range LDAPPresets {
		if !strings.Contains(out, name) {
			t.Errorf("list missing preset %q", name)
		}
	}
}

// THE PRESETS ADDED FOR THE ACL ANALYSIS MUST ACTUALLY FETCH THE DESCRIPTOR.
//
// This is the quiet failure that would be hardest to notice: the ACL tab runs a
// preset, the preset comes back with objects, every object has a DN and a name,
// and not one of them carries an nTSecurityDescriptor — so the analysis reports
// zero findings and an operator reads that as "no dangerous delegations".
// Nothing in the UI would look broken.
func TestTheACLPresetsRequestTheSecurityDescriptor(t *testing.T) {
	aclPresets := []string{"acl-admins", "acl-domain", "acl-computers", "acl-ous", "acl-gpo"}
	for _, name := range aclPresets {
		p, ok := LDAPPresets[name]
		if !ok {
			t.Errorf("preset %q does not exist", name)
			continue
		}
		var has bool
		for _, a := range p.Attrs {
			if strings.EqualFold(a, "nTSecurityDescriptor") {
				has = true
			}
		}
		if !has {
			t.Errorf("preset %q does not request nTSecurityDescriptor, so the ACL "+
				"analysis would find nothing and that would read as 'no dangerous "+
				"delegations': %v", name, p.Attrs)
		}
		// And a DN, because a finding without the object it is about is useless.
		var hasDN bool
		for _, a := range p.Attrs {
			if strings.EqualFold(a, "distinguishedName") {
				hasDN = true
			}
		}
		if !hasDN {
			t.Errorf("preset %q does not request distinguishedName", name)
		}
	}
}

// Every attribute this project flags as binary must be declared binary in the
// query layer too, or it will be carried as text and silently mangled.
func TestEveryBinaryAttributeAPresetAsksForIsDeclaredBinary(t *testing.T) {
	// The ones that are genuinely binary on the wire. A preset is free to ask
	// for them; what must not happen is asking for one that the query layer
	// then hands back as text.
	known := []string{
		"nTSecurityDescriptor", "msDS-KeyCredentialLink", "msDS-ManagedPassword",
		"msDS-GroupMSAMembership", "msDS-AllowedToActOnBehalfOfOtherIdentity",
		"objectSid", "objectGUID",
	}
	bin := map[string]bool{}
	for _, k := range known {
		bin[strings.ToLower(k)] = true
	}
	for name, p := range LDAPPresets {
		for _, a := range p.Attrs {
			if bin[strings.ToLower(a)] && !binaryAttr(a) {
				t.Errorf("preset %q asks for %s, which is binary on the wire but is "+
					"not in binaryAttrs — it would arrive as text with every "+
					"non-UTF-8 byte replaced", name, a)
			}
		}
	}
}

// THE HYBRID-SEAM PRESETS ARE WHERE AN ON-PREM READ REVEALS A CLOUD PATH.
// Their descriptions carry the reason, because the finding is worthless without
// it: an AZUREADSSOACC$ account is not interesting as an object, it is
// interesting because its key signs cloud tickets.
func TestTheHybridPresetsExplainWhyTheyMatter(t *testing.T) {
	want := map[string][]string{
		"entra-sso":    {"Seamless SSO", "forge"},
		"entra-sync":   {"replication", "DCSync"},
		"shadow-creds": {"Hello", "shadow"},
		"gmsa":         {"password"},
	}
	for name, subs := range want {
		p, ok := LDAPPresets[name]
		if !ok {
			t.Errorf("preset %q does not exist", name)
			continue
		}
		for _, sub := range subs {
			if !strings.Contains(p.Desc, sub) {
				t.Errorf("preset %q does not mention %q; the object alone is not the "+
					"finding: %q", name, sub, p.Desc)
			}
		}
	}
	// shadow-creds must say that a key credential is also LEGITIMATE, or every
	// Entra-joined laptop in the domain reads as a compromise.
	if d := LDAPPresets["shadow-creds"].Desc; !strings.Contains(d, "Legitimate") &&
		!strings.Contains(d, "legitimate") {
		t.Errorf("shadow-creds does not say that key credentials are normal for "+
			"Windows Hello; without that every Entra-joined device looks compromised: %q", d)
	}
	// ms-sql must not claim running instances.
	if d := LDAPPresets["ms-sql"].Desc; !strings.Contains(d, "NOT running") {
		t.Errorf("ms-sql does not state that an SPN is not a running service: %q", d)
	}
}

// ADReaper's command set was the starting point for this round; these are the
// questions it answers. The test is here so that removing one of them is a
// decision rather than an accident.
func TestTheEnumerationQuestionsAreAllCovered(t *testing.T) {
	// ADReaper command -> the preset that answers it.
	covered := map[string]string{
		"dc":             "dcs",
		"domain-trust":   "trusts",
		"users":          "users",
		"computers":      "computers",
		"groups":         "groups",
		"spn":            "spns",
		"never-loggedon": "nologon",
		"gpo":            "gpo",
		"ou":             "ou",
		"ms-sql":         "ms-sql",
		"asreproast":     "asrep",
		"unconstrained":  "unconstrained",
		"admin-priv":     "admins",
	}
	for cmd, preset := range covered {
		if _, ok := LDAPPresets[preset]; !ok {
			t.Errorf("the %q question has no preset (%q is missing)", cmd, preset)
		}
	}
}

// principalPresets return security principals — users, computers, service
// accounts. The userAccountControl bits of those objects are what the card
// decodes into readable flags, so a preset that does not ASK for the attribute
// shows an empty flag list for an object that may carry the most abused flag in
// Active Directory.
//
// FOUND AGAINST A REAL DOMAIN, NOT BY REVIEW. The `dcs` preset returned
// KINGSLANDING with no flags; the same object fetched with userAccountControl
// explicitly came back as uac=532480 — SERVER_TRUST_ACCOUNT plus
// TRUSTED_FOR_DELEGATION, which is UNCONSTRAINED DELEGATION. Nothing in the UI
// looked wrong. Nineteen of the twenty-one principal presets had the same gap.
var principalPresets = []string{
	"users", "disabled", "admins", "nologon", "pass-never-expires", "descriptions",
	"computers", "dcs", "servers", "stale", "spns", "asrep", "unconstrained",
	"constrained", "rbcd", "laps", "ms-sql", "entra-sso", "entra-sync",
	"shadow-creds", "gmsa",
	// krbtgt returns a user account, so its userAccountControl is meaningful —
	// it is disabled by design, and a krbtgt that is NOT would be remarkable.
	// Caught by TestNonPrincipalPresetsDoNotAskForUserAccountControl the moment
	// the preset was added, which is what that test is for.
	"krbtgt",
}

func TestEveryPrincipalPresetAsksForUserAccountControl(t *testing.T) {
	for _, name := range principalPresets {
		p, ok := LDAPPresets[name]
		if !ok {
			t.Errorf("preset %q does not exist", name)
			continue
		}
		var has bool
		for _, a := range p.Attrs {
			if strings.EqualFold(a, "userAccountControl") {
				has = true
			}
		}
		if !has {
			t.Errorf("preset %q does not request userAccountControl. Its filter may "+
				"test the bits server-side, but the attribute would be ABSENT from "+
				"the result and an absent attribute produces no flags — the card "+
				"would show no delegation, no AS-REP, no disabled, for objects that "+
				"have them: %v", name, p.Attrs)
		}
	}
}

// AND THE NON-PRINCIPAL PRESETS MUST NOT BE DRAGGED ALONG. A subnet object, a
// GPO container and a certificate template have no userAccountControl; asking
// for one would widen every query for an attribute that cannot be there.
func TestNonPrincipalPresetsDoNotAskForUserAccountControl(t *testing.T) {
	principal := map[string]bool{}
	for _, n := range principalPresets {
		principal[n] = true
	}
	for name, p := range LDAPPresets {
		if principal[name] {
			continue
		}
		for _, a := range p.Attrs {
			if strings.EqualFold(a, "userAccountControl") {
				t.Errorf("preset %q returns objects that have no userAccountControl "+
					"and asks for it anyway", name)
			}
		}
	}
}

// THE AD CS PRESETS MUST CARRY BOTH HALVES OF AN ESC CLASSIFICATION.
//
// A template's ESC classification needs the flags AND the descriptor. Fetching
// the flags alone produces a list of theoretical findings with no idea who can
// enroll; fetching the descriptor alone produces nothing at all. Either way the
// query succeeds and the answer is wrong.
func TestTheADCSPresetsFetchBothTheFlagsAndTheDescriptor(t *testing.T) {
	p, ok := LDAPPresets["acl-templates"]
	if !ok {
		t.Fatal("there is no acl-templates preset")
	}
	need := []string{
		// The flags the classification reads.
		"msPKI-Certificate-Name-Flag", // ESC1
		"msPKI-Enrollment-Flag",       // the gates, and ESC9
		"msPKI-RA-Signature",          // the signature gate
		"pKIExtendedKeyUsage",         // which EKUs, i.e. whether it authenticates
		// Who may enroll.
		"nTSecurityDescriptor",
		// And the object it is about.
		"distinguishedName",
	}
	for _, a := range need {
		var has bool
		for _, got := range p.Attrs {
			if strings.EqualFold(got, a) {
				has = true
			}
		}
		if !has {
			t.Errorf("acl-templates does not request %s; without it the "+
				"classification silently loses a condition and a vulnerable "+
				"template reads as clean: %v", a, p.Attrs)
		}
	}

	// A CA is classified from its descriptor and its published template list —
	// a template nobody publishes cannot be enrolled at all.
	ca, ok := LDAPPresets["acl-ca"]
	if !ok {
		t.Fatal("there is no acl-ca preset")
	}
	for _, a := range []string{"nTSecurityDescriptor", "certificateTemplates", "distinguishedName"} {
		var has bool
		for _, got := range ca.Attrs {
			if strings.EqualFold(got, a) {
				has = true
			}
		}
		if !has {
			t.Errorf("acl-ca does not request %s: %v", a, ca.Attrs)
		}
	}

	// BOTH LIVE IN THE CONFIGURATION PARTITION. Searching the domain NC for
	// them finds nothing, successfully.
	base := PresetSearchBase("acl-templates", "DC=corp,DC=test")
	if !strings.Contains(base, "CN=Configuration") {
		t.Errorf("acl-templates searches %q; certificate templates live under the "+
			"Configuration naming context and a domain-NC search returns zero "+
			"objects without any error", base)
	}
	if base := PresetSearchBase("acl-ca", "DC=corp,DC=test"); !strings.Contains(base, "CN=Configuration") {
		t.Errorf("acl-ca searches %q", base)
	}

	// And cert-templates no longer claims it does not classify, because the
	// Permissions tab now does.
	if d := LDAPPresets["cert-templates"].Desc; strings.Contains(d, "does NOT classify") {
		t.Errorf("cert-templates still says it does not classify ESCs, which is no "+
			"longer true and sends the operator away from the tab that does: %q", d)
	}
}
