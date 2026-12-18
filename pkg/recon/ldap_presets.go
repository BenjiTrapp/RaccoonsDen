package recon

// LDAP query presets for the free-query mode of the `ldap` command.
//
// Each preset is a named, well-known LDAP filter + attribute set covering a
// common engagement question ("show me the DCs", "who is Kerberoastable",
// "which cert templates exist") so the operator does not retype raw filters.
// Presets are READ-ONLY enumeration, exactly like the built-in EnumDomain
// selectors, and generate the same directory-access IOCs (see
// detection/sigma/ldap_recon.yml).
//
// Placeholders are interpolated at runtime by ResolvePreset:
//   {BASEDN}          -> the domain base DN (auto-detected or --base-dn)
//   {GROUP}           -> the CN supplied via --group (group-members preset)
//   STALE_THRESHOLD   -> a Windows FILETIME 90 days in the past
//
// HONESTY: filter/attr correctness is the operator's responsibility once they
// leave the curated set (free --query). The descriptions below state exactly
// what each filter matches — where a preset is narrower than its colloquial
// name (e.g. "admins" resolves only Domain Admins, not every privileged group),
// that is called out so the result is never over-read.

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

// EVERY PRESET THAT RETURNS A SECURITY PRINCIPAL ASKS FOR userAccountControl.
//
// Not because the filter needs it — most of these filters already test its bits
// server-side — but because the CARD decodes it into readable flags
// (pkg/adgraph.Facts: unconstrained delegation, AS-REP roastable, password not
// required, disabled). An attribute that was not requested is simply absent
// from the result, and an absent attribute produces no facts.
//
// Measured against a real domain controller: the `dcs` preset returned
// KINGSLANDING with NO flags at all, while the same object fetched with
// userAccountControl explicitly came back as uac=532480 — SERVER_TRUST_ACCOUNT
// plus TRUSTED_FOR_DELEGATION, i.e. UNCONSTRAINED DELEGATION. The operator was
// shown an empty flag list for an object that carries the most abused flag in
// Active Directory, and nothing in the UI looked wrong. That is the exact
// failure this project refuses: silence that reads as safety.
//
// TestEveryPrincipalPresetAsksForUserAccountControl enforces it.

// LDAPPreset is a named filter + default attribute projection.
type LDAPPreset struct {
	Name   string
	Desc   string
	Filter string
	Attrs  []string
}

// LDAPPresets is the curated preset library, keyed by preset name.
var LDAPPresets = map[string]LDAPPreset{
	// === Users ===
	"users": {
		Name:   "users",
		Desc:   "Active domain user accounts (not disabled)",
		Filter: "(&(objectCategory=person)(objectClass=user)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))",
		Attrs:  []string{"userAccountControl", "sAMAccountName", "displayName", "mail", "memberOf", "lastLogonTimestamp", "pwdLastSet"},
	},
	"disabled": {
		Name:   "disabled",
		Desc:   "Disabled user accounts",
		Filter: "(&(objectCategory=person)(objectClass=user)(userAccountControl:1.2.840.113556.1.4.803:=2))",
		Attrs:  []string{"userAccountControl", "sAMAccountName", "displayName", "whenChanged"},
	},
	"admins": {
		Name:   "admins",
		Desc:   "Recursive members of Domain Admins ONLY (extend the filter for Enterprise Admins / Builtin Administrators — those live under different DNs)",
		Filter: "(&(objectCategory=person)(memberOf:1.2.840.113556.1.4.1941:=CN=Domain Admins,CN=Users,{BASEDN}))",
		Attrs:  []string{"userAccountControl", "sAMAccountName", "displayName", "mail", "lastLogonTimestamp"},
	},
	"nologon": {
		Name:   "nologon",
		Desc:   "Accounts that have never logged on (lastLogonTimestamp absent — note this attribute is replicated lazily, so treat as a lead not proof)",
		Filter: "(&(objectCategory=person)(objectClass=user)(!(lastLogonTimestamp=*)))",
		Attrs:  []string{"sAMAccountName", "whenCreated", "userAccountControl"},
	},
	"pass-never-expires": {
		Name:   "pass-never-expires",
		Desc:   "Accounts flagged DONT_EXPIRE_PASSWORD",
		Filter: "(&(objectCategory=person)(userAccountControl:1.2.840.113556.1.4.803:=65536))",
		Attrs:  []string{"userAccountControl", "sAMAccountName", "pwdLastSet", "description"},
	},
	"descriptions": {
		Name:   "descriptions",
		Desc:   "Accounts with a populated description field (sometimes leaks password hints)",
		Filter: "(&(objectCategory=person)(description=*))",
		Attrs:  []string{"userAccountControl", "sAMAccountName", "description"},
	},

	// === Computers ===
	"computers": {
		Name:   "computers",
		Desc:   "All computer objects with OS version",
		Filter: "(objectCategory=computer)",
		Attrs:  []string{"userAccountControl", "cn", "operatingSystem", "operatingSystemVersion", "lastLogonTimestamp", "dNSHostName"},
	},
	"dcs": {
		Name:   "dcs",
		Desc:   "Domain controllers (SERVER_TRUST_ACCOUNT)",
		Filter: "(&(objectCategory=computer)(userAccountControl:1.2.840.113556.1.4.803:=8192))",
		Attrs:  []string{"userAccountControl", "cn", "dNSHostName", "operatingSystem", "msDS-isRODC"},
	},
	"servers": {
		Name:   "servers",
		Desc:   "Computers running a Server OS",
		Filter: "(&(objectCategory=computer)(operatingSystem=*Server*))",
		Attrs:  []string{"userAccountControl", "cn", "operatingSystem", "operatingSystemVersion", "dNSHostName"},
	},
	"stale": {
		Name:   "stale",
		Desc:   "Computer accounts whose last logon is >90 days ago (potentially inactive; lastLogonTimestamp is lazily replicated)",
		Filter: "(&(objectCategory=computer)(lastLogonTimestamp<=STALE_THRESHOLD))",
		Attrs:  []string{"userAccountControl", "cn", "lastLogonTimestamp", "operatingSystem"},
	},

	// === Groups ===
	"groups": {
		Name:   "groups",
		Desc:   "Security groups (GROUP_TYPE_SECURITY_ENABLED)",
		Filter: "(&(objectCategory=group)(groupType:1.2.840.113556.1.4.803:=2147483648))",
		Attrs:  []string{"cn", "description", "member"},
	},
	"group-members": {
		Name:   "group-members",
		Desc:   "Recursive members of the group named by --group",
		Filter: "(&(objectCategory=person)(memberOf:1.2.840.113556.1.4.1941:=CN={GROUP},CN=Users,{BASEDN}))",
		Attrs:  []string{"sAMAccountName", "displayName"},
	},

	// === Security ===
	"spns": {
		Name:   "spns",
		Desc:   "Enabled accounts carrying a servicePrincipalName (Kerberoast candidates)",
		Filter: "(&(objectCategory=person)(servicePrincipalName=*)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))",
		Attrs:  []string{"userAccountControl", "sAMAccountName", "servicePrincipalName", "pwdLastSet", "memberOf"},
	},
	"asrep": {
		Name:   "asrep",
		Desc:   "Accounts without Kerberos pre-authentication (AS-REP roastable)",
		Filter: "(&(objectCategory=person)(userAccountControl:1.2.840.113556.1.4.803:=4194304))",
		Attrs:  []string{"userAccountControl", "sAMAccountName", "pwdLastSet"},
	},
	"unconstrained": {
		Name:   "unconstrained",
		Desc:   "Hosts with unconstrained delegation (excluding DCs)",
		Filter: "(&(objectCategory=computer)(userAccountControl:1.2.840.113556.1.4.803:=524288)(!(userAccountControl:1.2.840.113556.1.4.803:=8192)))",
		Attrs:  []string{"userAccountControl", "cn", "dNSHostName"},
	},
	"constrained": {
		Name:   "constrained",
		Desc:   "Accounts with constrained delegation (msDS-AllowedToDelegateTo set)",
		Filter: "(msDS-AllowedToDelegateTo=*)",
		Attrs:  []string{"sAMAccountName", "msDS-AllowedToDelegateTo", "userAccountControl"},
	},
	"rbcd": {
		Name:   "rbcd",
		Desc:   "Objects with resource-based constrained delegation configured",
		Filter: "(msDS-AllowedToActOnBehalfOfOtherIdentity=*)",
		Attrs:  []string{"userAccountControl", "cn", "msDS-AllowedToActOnBehalfOfOtherIdentity"},
	},
	"laps": {
		Name:   "laps",
		Desc:   "Computers with a readable LAPS password (cleartext attributes only)",
		Filter: "(|(ms-Mcs-AdmPwd=*)(msLAPS-Password=*))",
		Attrs:  []string{"userAccountControl", "cn", "ms-Mcs-AdmPwd", "msLAPS-Password", "ms-Mcs-AdmPwdExpirationTime"},
	},
	"gpo": {
		Name:   "gpo",
		Desc:   "Group Policy Objects",
		Filter: "(objectClass=groupPolicyContainer)",
		Attrs:  []string{"displayName", "gPCFileSysPath", "whenChanged"},
	},
	"trusts": {
		Name:   "trusts",
		Desc:   "Domain and forest trusts with the three integers that matter: trustAttributes (SID filtering, TGT delegation, RC4), trustDirection (which way authentication flows) and trustType",
		Filter: "(objectClass=trustedDomain)",
		Attrs:  []string{"trustPartner", "cn", "distinguishedName", "trustDirection", "trustType", "trustAttributes", "whenCreated", "whenChanged"},
	},

	// === Posture ===
	//
	// The handful of attributes that decide how hard a domain is. Three
	// objects, three presets, because they live in three different places and a
	// single filter cannot reach them.
	"domain-policy": {
		Name:   "domain-policy",
		Desc:   "The domain object: machine account quota (the default of 10 is what RBCD is built on), the password policy and the functional level",
		Filter: "(objectClass=domainDNS)",
		Attrs:  []string{"distinguishedName", "ms-DS-MachineAccountQuota", "minPwdLength", "pwdProperties", "maxPwdAge", "minPwdAge", "lockoutThreshold", "lockoutDuration", "lockOutObservationWindow", "msDS-Behavior-Version", "pwdHistoryLength"},
	},
	"ldap-heuristics": {
		Name:   "ldap-heuristics",
		Desc:   "dSHeuristics from the Configuration partition. Character seven decides whether the directory can be read with NO credential at all — and per MS-ADTS the value \"2\" means anonymous operations are ALLOWED",
		Filter: "(cn=Directory Service)",
		Attrs:  []string{"distinguishedName", "dSHeuristics"},
	},
	"krbtgt": {
		Name:   "krbtgt",
		Desc:   "The krbtgt account. Its pwdLastSet is what decides whether a key stolen months ago still forges valid golden tickets — and only rotating it TWICE invalidates them",
		Filter: "(sAMAccountName=krbtgt)",
		Attrs:  []string{"sAMAccountName", "distinguishedName", "pwdLastSet", "whenChanged", "userAccountControl", "msDS-KeyVersionNumber"},
	},

	"subnets": {
		Name:   "subnets",
		Desc:   "AD sites-and-services subnets. These are DECLARED segments: one nobody declared is invisible here, and a declared one may no longer exist",
		Filter: "(objectClass=subnet)",
		Attrs:  []string{"cn", "siteObject", "location", "description"},
	},

	// === AD CS ===
	"ca": {
		Name:   "ca",
		Desc:   "Enterprise Certificate Authorities (AD CS)",
		Filter: "(objectClass=pKIEnrollmentService)",
		Attrs:  []string{"cn", "dNSHostName", "certificateTemplates"},
	},
	"cert-templates": {
		Name:   "cert-templates",
		Desc:   "Certificate templates — the raw flags. The Permissions tab's acl-templates preset fetches the descriptor too and CLASSIFIES these as ESC1/2/3/4/9",
		Filter: "(objectClass=pKICertificateTemplate)",
		Attrs:  []string{"cn", "distinguishedName", "msPKI-Certificate-Name-Flag", "msPKI-Enrollment-Flag", "pKIExtendedKeyUsage", "msPKI-Certificate-Application-Policy", "msPKI-RA-Signature", "msPKI-Template-Schema-Version"},
	},
	// === AD CS, with the descriptor ===
	//
	// A template's ESC classification needs TWO things: its own flags, and who
	// may enroll in it — and the second lives in nTSecurityDescriptor. Fetching
	// the flags alone produces a list of theoretical findings; fetching the
	// descriptor alone produces nothing. These two ask for both.
	"acl-templates": {
		Name:   "acl-templates",
		Desc:   "Certificate templates WITH their security descriptors: the flags say what a template allows, the DACL says who may enroll, and ESC1 needs both",
		Filter: "(objectClass=pKICertificateTemplate)",
		Attrs:  []string{"cn", "distinguishedName", "msPKI-Certificate-Name-Flag", "msPKI-Enrollment-Flag", "pKIExtendedKeyUsage", "msPKI-Certificate-Application-Policy", "msPKI-RA-Signature", "nTSecurityDescriptor"},
	},
	"acl-ca": {
		Name:   "acl-ca",
		Desc:   "Certification authorities with their descriptors: who manages a CA can approve a pending request or publish a template, which outranks any single template",
		Filter: "(objectClass=pKIEnrollmentService)",
		Attrs:  []string{"cn", "distinguishedName", "dNSHostName", "certificateTemplates", "nTSecurityDescriptor"},
	},

	// === Structure ===
	//
	// The two questions ADReaper answers that the curated set did not: where
	// the containers are, and where the databases are.
	"ou": {
		Name:   "ou",
		Desc:   "Organizational units — the containers that carry delegated permissions and GPO links, which is why they matter beyond navigation",
		Filter: "(objectCategory=organizationalUnit)",
		Attrs:  []string{"ou", "distinguishedName", "description", "gPLink", "managedBy"},
	},
	"ms-sql": {
		Name:   "ms-sql",
		Desc:   "Hosts with a registered MSSQL service principal name. This finds SPNs, NOT running instances — an SPN can outlive the service it was registered for",
		Filter: "(servicePrincipalName=MSSQL*)",
		Attrs:  []string{"userAccountControl", "sAMAccountName", "dNSHostName", "servicePrincipalName", "operatingSystem", "lastLogonTimestamp"},
	},

	// === Permissions ===
	//
	// THE HALF OF A DIRECTORY A FILTER CANNOT SEE. The interesting rights are
	// not attributes, they are ACEs inside nTSecurityDescriptor — a binary
	// blob. These presets fetch it; pkg/adgraph parses it.
	//
	// nTSecurityDescriptor is expensive to read in bulk and the attribute is
	// large, so each of these is deliberately narrow rather than "every object
	// in the domain".
	"acl-admins": {
		Name:   "acl-admins",
		Desc:   "The security descriptors of the privileged groups. Who may add a member to Domain Admins is a question no attribute answers",
		Filter: "(&(objectCategory=group)(adminCount=1))",
		Attrs:  []string{"cn", "distinguishedName", "nTSecurityDescriptor"},
	},
	"acl-domain": {
		Name:   "acl-domain",
		Desc:   "The domain object's own descriptor — where DS-Replication-Get-Changes (DCSync) is granted",
		Filter: "(objectClass=domainDNS)",
		Attrs:  []string{"distinguishedName", "nTSecurityDescriptor"},
	},
	"acl-computers": {
		Name:   "acl-computers",
		Desc:   "Computer account descriptors: who may write msDS-KeyCredentialLink (shadow credentials) or msDS-AllowedToActOnBehalfOfOtherIdentity (RBCD) on a host",
		Filter: "(objectCategory=computer)",
		Attrs:  []string{"cn", "dNSHostName", "distinguishedName", "nTSecurityDescriptor"},
	},
	"acl-ous": {
		Name:   "acl-ous",
		Desc:   "OU descriptors — a delegation on a container is inherited by everything inside it, which is how one misplaced grant reaches a thousand objects",
		Filter: "(objectCategory=organizationalUnit)",
		Attrs:  []string{"ou", "distinguishedName", "nTSecurityDescriptor"},
	},
	"acl-gpo": {
		Name:   "acl-gpo",
		Desc:   "Group Policy container descriptors: write access to a GPO is code execution on every machine it is linked to",
		Filter: "(objectClass=groupPolicyContainer)",
		Attrs:  []string{"displayName", "distinguishedName", "gPCFileSysPath", "nTSecurityDescriptor"},
	},

	// === The hybrid seam ===
	//
	// WHERE ON-PREM ACTIVE DIRECTORY TOUCHES ENTRA ID. These are readable over
	// LDAP, which is the vantage point this tool actually has — unlike the
	// Graph API tooling, which needs a token this tool cannot obtain. Each one
	// is the on-prem END of a cloud attack path, and finding it here is what
	// tells an operator the cloud path exists at all.
	"entra-sso": {
		Name:   "entra-sso",
		Desc:   "The AZUREADSSOACC$ computer account used for Entra Seamless SSO. Its Kerberos key signs tickets for the cloud: whoever reads it can forge cloud authentication for any synced user",
		Filter: "(sAMAccountName=AZUREADSSOACC$)",
		Attrs:  []string{"userAccountControl", "sAMAccountName", "distinguishedName", "pwdLastSet", "servicePrincipalName", "nTSecurityDescriptor"},
	},
	"entra-sync": {
		Name:   "entra-sync",
		Desc:   "Entra Connect synchronisation accounts (MSOL_*, ADSync, AAD_). They hold directory replication rights by design, so compromising one is DCSync without touching a DC",
		Filter: "(&(objectCategory=person)(objectClass=user)(|(sAMAccountName=MSOL_*)(sAMAccountName=AAD_*)(sAMAccountName=*ADSync*)(description=*Azure AD*)(description=*Entra*)))",
		Attrs:  []string{"userAccountControl", "sAMAccountName", "description", "distinguishedName", "memberOf", "servicePrincipalName", "pwdLastSet"},
	},
	"shadow-creds": {
		Name:   "shadow-creds",
		Desc:   "Objects that ALREADY have a msDS-KeyCredentialLink. Legitimate for Windows Hello and Entra-joined devices — and the exact artefact a shadow-credential attack leaves behind, which is why the list has to be read, not counted",
		Filter: "(msDS-KeyCredentialLink=*)",
		Attrs:  []string{"userAccountControl", "sAMAccountName", "distinguishedName", "objectClass", "whenChanged", "msDS-KeyCredentialLink"},
	},
	"gmsa": {
		Name:   "gmsa",
		Desc:   "Group-managed service accounts. msDS-GroupMSAMembership names who may READ the password; if the bind is one of them, msDS-ManagedPassword comes back with it",
		Filter: "(objectClass=msDS-GroupManagedServiceAccount)",
		Attrs:  []string{"userAccountControl", "sAMAccountName", "distinguishedName", "msDS-GroupMSAMembership", "msDS-ManagedPassword", "servicePrincipalName"},
	},
}

// cert-template / CA / GPO / subnet objects live under the Configuration naming
// context, not the domain NC. This set marks presets whose search base must be
// swapped to "CN=Configuration,{BASEDN}" at resolve time so they actually
// return results (an honesty fix — querying them under the domain NC silently
// yields nothing).
var configNCPresets = map[string]bool{
	"ca":             true,
	"cert-templates": true,
	"acl-templates":  true,
	"acl-ca":         true,
	// dSHeuristics lives on CN=Directory Service,CN=Windows NT,CN=Services in
	// the Configuration partition, not in the domain.
	"ldap-heuristics": true,
	"subnets":         true,
}

// PresetSearchBase returns the search base a resolved preset should use. Most
// presets search the domain NC; AD CS / sites objects require the Configuration
// NC. baseDN is the domain base DN.
func PresetSearchBase(name, baseDN string) string {
	if configNCPresets[strings.ToLower(name)] {
		return "CN=Configuration," + baseDN
	}
	return baseDN
}

// ResolvePreset interpolates the runtime placeholders in a preset's filter.
// group is the value of --group (may be empty); it returns an error if a
// required placeholder is left unfilled so the operator gets a clear message
// instead of a filter that matches nothing.
func ResolvePreset(p LDAPPreset, baseDN, group string) (LDAPPreset, error) {
	f := strings.ReplaceAll(p.Filter, "{BASEDN}", baseDN)
	if strings.Contains(f, "{GROUP}") {
		if group == "" {
			return LDAPPreset{}, fmt.Errorf("preset %q requires --group <name>", p.Name)
		}
		f = strings.ReplaceAll(f, "{GROUP}", escapeLDAPFilterValue(group))
	}
	if strings.Contains(f, "STALE_THRESHOLD") {
		threshold := time.Now().AddDate(0, 0, -90)
		f = strings.ReplaceAll(f, "STALE_THRESHOLD", strconv.FormatInt(ToFileTime(threshold), 10))
	}
	if i := strings.Index(f, "{"); i >= 0 {
		return LDAPPreset{}, fmt.Errorf("preset %q has an unresolved placeholder: %s", p.Name, f[i:])
	}
	p.Filter = f
	return p, nil
}

// ToFileTime converts a time to a Windows FILETIME decimal (100 ns ticks since
// 1601-01-01). Inverse of filetimeString in ldap.go.
func ToFileTime(t time.Time) int64 {
	const ticksPerSec = 10_000_000
	const epochDiff = 11_644_473_600 // seconds between 1601-01-01 and 1970-01-01
	return (t.Unix() + epochDiff) * ticksPerSec
}

// escapeLDAPFilterValue escapes the RFC 4515 special characters in an
// operator-supplied assertion value so a --group value cannot break out of or
// inject into the filter. Used for interpolated, not curated, values.
func escapeLDAPFilterValue(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		switch c := s[i]; c {
		case '\\':
			b.WriteString(`\5c`)
		case '*':
			b.WriteString(`\2a`)
		case '(':
			b.WriteString(`\28`)
		case ')':
			b.WriteString(`\29`)
		case 0:
			b.WriteString(`\00`)
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

// PresetNames returns the preset names sorted for stable listing.
func PresetNames() []string {
	names := make([]string, 0, len(LDAPPresets))
	for n := range LDAPPresets {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

// FormatPresetList renders the preset catalog as an aligned table for
// `ldap --presets`.
func FormatPresetList() string {
	names := PresetNames()
	width := 0
	for _, n := range names {
		if len(n) > width {
			width = len(n)
		}
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%d LDAP query presets (use: ldap <host> <user> <secret> --preset <name>):\n", len(names))
	for _, n := range names {
		p := LDAPPresets[n]
		fmt.Fprintf(&b, "  %-*s  %s\n", width, n, p.Desc)
	}
	b.WriteString("\nPlaceholders resolved at runtime: {BASEDN} (auto), {GROUP} (--group), STALE_THRESHOLD (90d).\n")
	b.WriteString("AD CS / subnet presets (ca, cert-templates, subnets) search the Configuration NC automatically.\n")
	return b.String()
}
