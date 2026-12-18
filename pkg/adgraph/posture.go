package adgraph

// DOMAIN POSTURE — the handful of attributes that decide how hard a domain is,
// all readable in one query of the domain object plus two more.
//
// This is the half of the audit tools (ADcheck, AD_Miner, PingCastle, ORADAD)
// that fits this tool's vantage point: not a score out of a hundred, but the
// specific settings that an attacker's next step depends on.
//
// WHY NOT A SCORE. A number invites comparison between estates and hides which
// setting produced it. Every check here is a statement an operator can act on,
// with the value that produced it quoted — and where a check cannot be made
// from LDAP, it says so instead of being quietly dropped from the denominator.
//
// THE dSHeuristics CHECK IS THE ONE MOST LIKELY TO BE WRONG, so its rule is
// taken verbatim from MS-ADTS and written out here:
//
//   Character 7, fLDAPBlockAnonOps: "If this character is "2", then the
//   fLDAPBlockAnonOps heuristic is FALSE; otherwise ... TRUE. If this
//   character is not present in the string, it defaults to "2" when the DC
//   functional level is less than DS_BEHAVIOR_WIN2003, and to "0" otherwise."
//
// So "2" means blocking is OFF — anonymous LDAP is ALLOWED. The inverted
// reading is the obvious mistake and it reports a hardened domain as open and
// an open one as hardened.

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

// pwdProperties bits on the domain object.
const (
	domainPasswordComplex        = 0x01
	domainPasswordNoAnonChange   = 0x02
	domainPasswordNoClearChange  = 0x04
	domainLockoutAdmins          = 0x08
	domainPasswordStoreCleartext = 0x10
	domainRefuseMachinePwdChange = 0x20
)

// Functional levels, msDS-Behavior-Version.
var behaviorVersions = map[int64]string{
	0: "Windows 2000", 1: "Windows Server 2003 interim", 2: "Windows Server 2003",
	3: "Windows Server 2008", 4: "Windows Server 2008 R2", 5: "Windows Server 2012",
	6: "Windows Server 2012 R2", 7: "Windows Server 2016", 10: "Windows Server 2025",
}

// PostureCheck is one statement about a domain, with the value behind it.
type PostureCheck struct {
	Key      string `json:"key"`
	Label    string `json:"label"`
	Value    string `json:"value,omitempty"`
	Why      string `json:"why,omitempty"`
	Severity string `json:"severity"` // high | note | ok | unknown
}

// PostureInput is what the checks read. Each map is one object's attributes;
// a nil map means that object was not fetched or could not be read, and the
// checks that need it report "unknown" rather than passing.
type PostureInput struct {
	Domain     map[string][]string // the domainDNS object
	Heuristics map[string][]string // CN=Directory Service,CN=Windows NT,CN=Services,CN=Configuration
	Krbtgt     map[string][]string // the krbtgt account
}

func postFirst(attrs map[string][]string, name string) string {
	for k, v := range attrs {
		if strings.EqualFold(k, name) && len(v) > 0 {
			return v[0]
		}
	}
	return ""
}

func postInt(attrs map[string][]string, name string) (int64, bool) {
	s := strings.TrimSpace(postFirst(attrs, name))
	if s == "" {
		return 0, false
	}
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

// DomainPosture reads the settings an attacker's next step depends on.
func DomainPosture(in PostureInput) []PostureCheck {
	var out []PostureCheck
	add := func(key, label, value, why, sev string) {
		out = append(out, PostureCheck{Key: key, Label: label, Value: value,
			Why: why, Severity: sev})
	}
	unknown := func(key, label, why string) {
		add(key, label, "", why, "unknown")
	}

	// ── machine account quota ────────────────────────────────────────────
	//
	// The single most load-bearing default in Active Directory: any
	// authenticated user may create ten computer accounts, and a computer
	// account they control is what resource-based constrained delegation and
	// shadow-credential attacks are built on.
	if q, ok := postInt(in.Domain, "ms-DS-MachineAccountQuota"); ok {
		switch {
		case q == 0:
			add("maq", "machine account quota is 0", "0",
				"ordinary users cannot create computer accounts: the usual starting "+
					"point for RBCD and for a controlled machine identity is closed", "ok")
		default:
			add("maq", "ANY user may create computer accounts", strconv.FormatInt(q, 10),
				fmt.Sprintf("ms-DS-MachineAccountQuota is %d, so any authenticated user "+
					"can create that many computer accounts. A computer account the "+
					"attacker controls is the foundation of resource-based constrained "+
					"delegation and of a shadow credential — this is the default and it "+
					"is rarely changed.", q), "high")
		}
	} else {
		unknown("maq", "machine account quota not read",
			"ms-DS-MachineAccountQuota was not in the result; the default is 10, which "+
				"would be a finding — absence here is not reassurance")
	}

	// ── password policy ─────────────────────────────────────────────────
	if n, ok := postInt(in.Domain, "minPwdLength"); ok {
		sev := "note"
		why := fmt.Sprintf("the domain minimum is %d characters", n)
		if n < 8 {
			sev = "high"
			why = fmt.Sprintf("the domain minimum is %d characters: short enough that "+
				"spraying a common password against every account is worth the lockout "+
				"risk", n)
		}
		add("min-pwd-length", "minimum password length", strconv.FormatInt(n, 10), why, sev)
	} else {
		unknown("min-pwd-length", "minimum password length not read", "minPwdLength absent")
	}

	if p, ok := postInt(in.Domain, "pwdProperties"); ok {
		if p&domainPasswordComplex == 0 {
			add("pwd-complexity", "password complexity is OFF", strconv.FormatInt(p, 10),
				"DOMAIN_PASSWORD_COMPLEX is not set, so a password can be a single "+
					"dictionary word of the minimum length", "high")
		} else {
			add("pwd-complexity", "password complexity is on", strconv.FormatInt(p, 10),
				"", "ok")
		}
		if p&domainPasswordStoreCleartext != 0 {
			add("reversible-encryption", "REVERSIBLE ENCRYPTION is enabled domain-wide",
				strconv.FormatInt(p, 10),
				"DOMAIN_PASSWORD_STORE_CLEARTEXT is set: passwords are recoverable in "+
					"plaintext from the directory, not merely crackable", "high")
		}
	}

	// ── lockout: how many attempts are safe ─────────────────────────────
	//
	// This is the check that decides whether spraying is an option at all, and
	// it is the responsible one to report: a threshold of 0 means no lockout,
	// which is a finding AND an invitation.
	if th, ok := postInt(in.Domain, "lockoutThreshold"); ok {
		if th == 0 {
			add("lockout", "NO ACCOUNT LOCKOUT", "0",
				"lockoutThreshold is 0: wrong passwords are never counted, so an "+
					"unlimited online guessing attack against every account in the "+
					"domain carries no risk of locking anyone out", "high")
		} else {
			add("lockout", "account lockout threshold", strconv.FormatInt(th, 10),
				fmt.Sprintf("%d wrong passwords lock an account. A spray must stay "+
					"below that per account per observation window, and badPwdCount on "+
					"each account says how much of the budget is already spent.", th),
				"note")
		}
	} else {
		unknown("lockout", "lockout threshold not read",
			"lockoutThreshold absent: whether a spray would lock accounts is UNKNOWN, "+
				"which is the one case where guessing is irresponsible")
	}

	// ── functional level ────────────────────────────────────────────────
	if v, ok := postInt(in.Domain, "msDS-Behavior-Version"); ok {
		name := behaviorVersions[v]
		if name == "" {
			name = fmt.Sprintf("level %d", v)
		}
		sev := "note"
		why := ""
		if v < 7 {
			sev = "high"
			why = "below Windows Server 2016: Protected Users, authentication policy " +
				"silos and the Kerberos armouring that blunt several of the attacks " +
				"above are unavailable or incomplete"
		}
		add("functional-level", "domain functional level", name, why, sev)
	}

	// ── anonymous LDAP ──────────────────────────────────────────────────
	//
	// MS-ADTS, dSHeuristics character 7 (fLDAPBlockAnonOps): "2" means blocking
	// is FALSE, i.e. anonymous operations are ALLOWED. Absent, it depends on
	// the DC functional level.
	h := postFirst(in.Heuristics, "dSHeuristics")
	switch {
	case in.Heuristics == nil:
		unknown("anon-ldap", "anonymous LDAP not checked",
			"dSHeuristics lives on CN=Directory Service,CN=Windows NT,CN=Services in "+
				"the Configuration partition and was not fetched")
	case len(h) >= 7 && h[6] == '2':
		add("anon-ldap", "ANONYMOUS LDAP OPERATIONS ARE ALLOWED", h,
			"the seventh character of dSHeuristics is \"2\", which per MS-ADTS sets "+
				"fLDAPBlockAnonOps to FALSE: the directory can be enumerated with no "+
				"credential at all, subject only to object ACLs", "high")
	case len(h) >= 7:
		add("anon-ldap", "anonymous LDAP operations are blocked", h,
			fmt.Sprintf("the seventh character of dSHeuristics is %q, and only \"2\" "+
				"would allow them", string(h[6])), "ok")
	default:
		// The default depends on the DC functional level, which is a different
		// attribute on a different object. Saying "blocked" here would be a
		// guess dressed as a result.
		v, have := postInt(in.Domain, "msDS-Behavior-Version")
		switch {
		case have && v >= 2:
			add("anon-ldap", "anonymous LDAP operations are blocked (by default)", h,
				"dSHeuristics is shorter than seven characters, and per MS-ADTS the "+
					"seventh defaults to \"0\" above the Windows 2000 functional level", "ok")
		default:
			unknown("anon-ldap", "anonymous LDAP: cannot be decided",
				"dSHeuristics is shorter than seven characters, and its default depends "+
					"on the DC functional level, which was not read")
		}
	}

	// ── krbtgt age ──────────────────────────────────────────────────────
	//
	// A golden ticket is forged with the krbtgt key. Rotating that key twice
	// invalidates every forged ticket; a key that has not changed in years
	// means any key stolen in that time is still valid.
	switch {
	case in.Krbtgt == nil:
		unknown("krbtgt-age", "krbtgt password age not checked",
			"the krbtgt account was not fetched; its pwdLastSet is what decides "+
				"whether a key stolen earlier is still usable")
	default:
		if raw, ok := postInt(in.Krbtgt, "pwdLastSet"); ok && raw > 0 {
			when := fileTimeToTime(raw)
			days := int(time.Since(when).Hours() / 24)
			sev := "note"
			why := ""
			if days > 365 {
				sev = "high"
				why = fmt.Sprintf("the krbtgt key has not changed in %d days. Any copy "+
					"of it taken in that window still forges valid tickets, and only "+
					"rotating it TWICE invalidates them.", days)
			}
			add("krbtgt-age", "krbtgt password age",
				fmt.Sprintf("%d days (%s)", days, when.Format("2006-01-02")), why, sev)
		} else {
			unknown("krbtgt-age", "krbtgt pwdLastSet not readable",
				"the account was returned but pwdLastSet was not")
		}
	}

	rank := map[string]int{"high": 0, "unknown": 1, "note": 2, "ok": 3}
	sort.SliceStable(out, func(i, j int) bool {
		return rank[out[i].Severity] < rank[out[j].Severity]
	})
	return out
}

// fileTimeToTime converts a Windows FILETIME (100ns ticks since 1601-01-01) to
// a time.Time. Getting the epoch wrong produces a date four centuries out,
// which is at least obvious; getting the tick size wrong produces a plausible
// date that is simply false.
func fileTimeToTime(ft int64) time.Time {
	const ticksPerSecond = 10000000
	const epochDifference = 11644473600 // seconds between 1601-01-01 and 1970-01-01
	return time.Unix(ft/ticksPerSecond-epochDifference, 0).UTC()
}

// PostureHonesty states what these checks are and are not.
func PostureHonesty() []string {
	return []string{
		"THESE ARE NOT A SCORE. A number out of a hundred invites comparison between " +
			"estates and hides which setting produced it; every check here quotes the " +
			"value it read.",
		"A check marked UNKNOWN was not made. It is not a pass: ms-DS-MachineAccountQuota " +
			"defaults to 10, so an absent value would be a finding, and an unknown " +
			"lockout threshold is the one case where attempting a spray is irresponsible.",
		"The domain password policy is the DEFAULT one. A fine-grained password policy " +
			"(msDS-PasswordSettings) can override it for specific groups, in either " +
			"direction, and is a separate query.",
		"dSHeuristics is read from the Configuration partition. Per MS-ADTS, character " +
			"seven allows anonymous LDAP when it is \"2\" — the reading is inverted from " +
			"what the name suggests, and getting it backwards reports an open domain as " +
			"hardened.",
	}
}
