package adgraph

// TRUSTS — WHICH DIRECTION AUTHENTICATION FLOWS, AND WHETHER SID FILTERING
// STANDS BETWEEN THE TWO DOMAINS.
//
// A trustedDomain object carries three integers and an operator has to read all
// three together. The values below come from the MS-ADTS specification, fetched
// while writing this rather than recalled, because the direction semantics are
// the single most frequently inverted fact in Active Directory:
//
//   TRUST_DIRECTION_INBOUND  (0x1) "The trusted domain trusts the primary
//                                   domain to perform ... authentication."
//   TRUST_DIRECTION_OUTBOUND (0x2) "The primary domain trusts the trusted
//                                   domain to perform ... authentication."
//
// Read from OUR domain's copy of the object, that means:
//
//   INBOUND  — they trust us    → our principals can authenticate THERE
//                                 → a path OUT of here
//   OUTBOUND — we trust them    → their principals can authenticate HERE
//                                 → a path INTO here
//
// AND THAT DISTINCTION IS WHY SID FILTERING MATTERS ON ONE SIDE ONLY. Filtering
// protects the TRUSTING domain: it discards SIDs in an incoming ticket that do
// not belong to the trusted domain. So on an OUTBOUND trust without filtering,
// whoever controls the trusted domain can present SID history claiming our
// Domain Admins SID — and that is a forest takeover, not a lateral step.
//
// Getting the direction backwards would point an operator at the wrong domain
// and declare the wrong one at risk, which is why both readings are written out
// above the code and pinned in a test.

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// trustAttributes flags, from MS-ADTS. All thirteen, so that an unrecognised
// bit is reported as a bit rather than dropped.
const (
	trustNonTransitive      = 0x00000001
	trustUplevelOnly        = 0x00000002
	trustQuarantinedDomain  = 0x00000004 // SID filtering ENABLED
	trustForestTransitive   = 0x00000008
	trustCrossOrganization  = 0x00000010
	trustWithinForest       = 0x00000020
	trustTreatAsExternal    = 0x00000040
	trustUsesRC4Encryption  = 0x00000080
	trustUsesAESKeys        = 0x00000100
	trustCrossOrgNoTGTDeleg = 0x00000200
	trustPIMTrust           = 0x00000400
	trustCrossOrgTGTDeleg   = 0x00000800
	trustDisableAuthTargetV = 0x00001000
)

// trustDirection values.
const (
	trustDirDisabled = 0x0
	trustDirInbound  = 0x1
	trustDirOutbound = 0x2
)

// trustType values. 0x5 is recent: a trust to Azure AD / Entra ID, which makes
// it the on-prem end of a cloud path and worth naming rather than showing as
// "unknown type 5".
var trustTypeNames = map[int64]string{
	1: "downlevel (a Windows domain not running Active Directory)",
	2: "uplevel (an Active Directory domain)",
	3: "MIT (a non-Windows RFC4120 Kerberos realm)",
	4: "DCE (historical, unused by Windows)",
	5: "Azure AD / Entra ID",
}

// Trust is one trust relationship, read out.
type Trust struct {
	Partner   string `json:"partner"`
	DN        string `json:"dn,omitempty"`
	Direction string `json:"direction"`
	Type      string `json:"type"`
	// Flags are the decoded trustAttributes, in words.
	Flags []string `json:"flags,omitempty"`
	// Findings are the ones worth acting on.
	Findings []Fact `json:"findings,omitempty"`
	Raw      struct {
		Attributes int64 `json:"attributes"`
		Direction  int64 `json:"direction"`
		Type       int64 `json:"type"`
	} `json:"raw"`
}

// AnalyseTrust reads one trustedDomain object.
func AnalyseTrust(attrs map[string][]string) Trust {
	t := Trust{}
	get := func(name string) string {
		for k, v := range attrs {
			if strings.EqualFold(k, name) && len(v) > 0 {
				return v[0]
			}
		}
		return ""
	}
	num := func(name string) int64 {
		v, err := strconv.ParseInt(strings.TrimSpace(get(name)), 10, 64)
		if err != nil {
			return 0
		}
		return v
	}

	t.Partner = get("trustPartner")
	if t.Partner == "" {
		t.Partner = get("name")
	}
	if t.Partner == "" {
		t.Partner = get("cn")
	}
	t.DN = get("distinguishedName")

	ta := num("trustAttributes")
	dir := num("trustDirection")
	tt := num("trustType")
	t.Raw.Attributes, t.Raw.Direction, t.Raw.Type = ta, dir, tt

	// ── direction, stated as a path ───────────────────────────────────────
	switch {
	case dir == trustDirDisabled:
		t.Direction = "disabled — the relationship exists and authenticates nothing"
	case dir&trustDirInbound != 0 && dir&trustDirOutbound != 0:
		t.Direction = "bidirectional — principals cross in both directions"
	case dir&trustDirInbound != 0:
		t.Direction = "inbound — THEY trust US: our principals can authenticate there " +
			"(a path out of this domain)"
	case dir&trustDirOutbound != 0:
		t.Direction = "outbound — WE trust THEM: their principals can authenticate here " +
			"(a path into this domain)"
	default:
		t.Direction = fmt.Sprintf("unrecognised direction %d", dir)
	}

	if n, ok := trustTypeNames[tt]; ok {
		t.Type = n
	} else {
		t.Type = fmt.Sprintf("unrecognised type %d", tt)
	}

	// ── flags, every bit named or shown ──────────────────────────────────
	bits := []struct {
		mask int64
		name string
	}{
		{trustNonTransitive, "non-transitive"},
		{trustUplevelOnly, "uplevel clients only"},
		{trustQuarantinedDomain, "quarantined (SID filtering ENABLED)"},
		{trustForestTransitive, "forest-transitive"},
		{trustCrossOrganization, "cross-organization (selective authentication)"},
		{trustWithinForest, "within the same forest"},
		{trustTreatAsExternal, "treat as external"},
		{trustUsesRC4Encryption, "uses RC4 for the trust key"},
		{trustUsesAESKeys, "uses AES for the trust key"},
		{trustCrossOrgNoTGTDeleg, "TGT delegation across the trust DISABLED"},
		{trustPIMTrust, "PIM trust"},
		{trustCrossOrgTGTDeleg, "TGT delegation across the trust ENABLED"},
		{trustDisableAuthTargetV, "authentication target validation disabled"},
	}
	var named int64
	for _, b := range bits {
		named |= b.mask
		if ta&b.mask != 0 {
			t.Flags = append(t.Flags, b.name)
		}
	}
	// A BIT THIS CODE HAS NO NAME FOR IS SHOWN AS A BIT. Microsoft adds them;
	// dropping the remainder would turn a new flag into silence.
	if rest := ta &^ named; rest != 0 {
		t.Flags = append(t.Flags, fmt.Sprintf("unrecognised bits %#x", rest))
	}

	add := func(key, label, why, sev string) {
		t.Findings = append(t.Findings, Fact{Key: key, Label: label, Why: why, Severity: sev})
	}

	// ── SID filtering ────────────────────────────────────────────────────
	//
	// Filtering protects the TRUSTING domain. It is only a finding where
	// something can come IN, which is an outbound trust.
	weTrustThem := dir&trustDirOutbound != 0
	filtering := ta&trustQuarantinedDomain != 0
	withinForest := ta&trustWithinForest != 0

	switch {
	case withinForest:
		add("sid-filter-intra-forest", "intra-forest trust — SID filtering does not apply",
			"this is how a forest works, not a misconfiguration: every domain in a "+
				"forest trusts the others' SIDs by design, which is why the FOREST is "+
				"the security boundary and a domain is not", "note")
	case filtering:
		add("sid-filter-on", "SID filtering is ENABLED (quarantined)",
			"SIDs from outside the trusted domain are discarded from incoming "+
				"tickets: SID history injection across this trust is blocked", "note")
	case weTrustThem:
		add("sid-filter-off", "SID FILTERING IS NOT SET on a trust we accept",
			"the quarantine flag is absent and this domain accepts authentication "+
				"from the other side. If filtering is genuinely off, whoever controls "+
				"the trusted domain can present SID history claiming a privileged SID "+
				"from HERE — that is a takeover, not a lateral step. Worth TESTING "+
				"rather than assuming: the default changed across Windows versions and "+
				"netdom can override it, and neither is visible in this attribute.",
			"high")
	default:
		add("sid-filter-outbound-only", "SID filtering not set, but nothing comes in here",
			"the quarantine flag is absent and the trust is inbound only, so this "+
				"domain is not the one accepting foreign SIDs", "note")
	}

	if ta&trustTreatAsExternal != 0 && ta&trustForestTransitive != 0 {
		add("treat-as-external", "forest trust marked TREAT AS EXTERNAL",
			"the forest boundary's SID filtering is relaxed for this trust, which is "+
				"the hardening that normally separates two forests", "high")
	}
	if ta&trustCrossOrgTGTDeleg != 0 {
		add("tgt-delegation", "TGT DELEGATION IS ENABLED across this trust",
			"a ticket-granting ticket can be forwarded over the trust, so a host with "+
				"unconstrained delegation on the far side can collect tickets from "+
				"principals on this one", "high")
	}
	if ta&trustUsesRC4Encryption != 0 {
		add("rc4-trust-key", "the trust key uses RC4",
			"the inter-realm key is RC4 rather than AES: a captured trust key is "+
				"weaker, and RC4 downgrade applies to tickets issued across it", "note")
	}
	if ta&trustNonTransitive != 0 {
		add("non-transitive", "non-transitive",
			"the trust reaches only the named domain, not what it in turn trusts — a "+
				"limit, not a weakness", "note")
	}
	if tt == 5 {
		add("entra-trust", "this is a trust to Entra ID",
			"the on-prem end of a cloud path: what crosses it is not something LDAP "+
				"can show, and walking it needs a token this tool cannot obtain", "note")
	}
	if dir == trustDirDisabled {
		add("disabled", "the trust is disabled",
			"it exists as an object and authenticates nothing. The trust key may still "+
				"be present in both directories.", "note")
	}

	sort.SliceStable(t.Findings, func(i, j int) bool {
		return t.Findings[i].Severity == "high" && t.Findings[j].Severity != "high"
	})
	return t
}

// TrustHonesty states what a trustedDomain object cannot tell you.
func TrustHonesty() []string {
	return []string{
		"THE QUARANTINE FLAG IS NOT THE WHOLE TRUTH ABOUT SID FILTERING. Its default " +
			"changed across Windows versions, and `netdom trust /quarantine` can set the " +
			"behaviour without the flag reflecting what a given DC does. An absent flag " +
			"is a reason to TEST, not a proof that injection works.",
		"Only this domain's own view is read. A trust has an object on BOTH sides and " +
			"they can disagree — the partner's copy may carry different attributes, and " +
			"it is the partner's DC that enforces what crosses towards it.",
		"The direction is stated from THIS domain's perspective: inbound means the " +
			"other side trusts us. Reading it the other way round points at the wrong " +
			"domain and declares the wrong one at risk.",
		"Nothing here is a reachability claim. A trust says authentication is accepted; " +
			"whether a DC on the far side can be reached from this vantage point is the " +
			"Segments tab's question.",
	}
}
