package bloodhound

// Per-type property mapping (lowercased keys, as BloodHound CE expects) plus the
// naming / well-known-SID / time-conversion helpers. UAC bit meanings follow
// MS-ADTS 2.2.16; the flag set mirrors bofhound/SharpHound.

import (
	"strconv"
	"strings"
	"time"
)

// userAccountControl bits.
const (
	uacAccountDisable        = 0x00000002
	uacPasswordNotRequired   = 0x00000020
	uacDontExpirePassword    = 0x00010000
	uacTrustedForDelegation  = 0x00080000 // unconstrained delegation
	uacNotDelegated          = 0x00100000 // "sensitive & cannot be delegated"
	uacDontRequirePreauth    = 0x00400000
	uacTrustedToAuthForDeleg = 0x01000000 // constrained w/ protocol transition
)

// filetimeToEpoch converts a Windows FILETIME string (100ns ticks since 1601) to
// a Unix epoch second. Returns (0,false) for "never" sentinels or bad input.
func filetimeToEpoch(s string) (int64, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, false
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n <= 0 || n == 9223372036854775807 {
		return 0, false
	}
	return n/10000000 - 11644473600, true
}

// genTimeToEpoch converts an LDAP GeneralizedTime ("20230405060708.0Z") to a Unix
// epoch second.
func genTimeToEpoch(s string) (int64, bool) {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '.'); i >= 0 { // drop fractional seconds
		s = s[:i] + "Z"
	}
	t, err := time.Parse("20060102150405Z", s)
	if err != nil {
		return 0, false
	}
	return t.Unix(), true
}

// buildProperties assembles the CE Properties map for an object of type t.
func buildProperties(o RawObject, t nodeType, domain, domainSID string) map[string]interface{} {
	p := map[string]interface{}{
		"domain":            domain,
		"distinguishedname": strings.ToUpper(o.DN),
		"name":              nodeName(o, t, domain),
	}
	if domainSID != "" {
		p["domainsid"] = domainSID
	}
	if sam := o.first("samaccountname"); sam != "" {
		p["samaccountname"] = sam
	}
	if desc := o.first("description"); desc != "" {
		p["description"] = desc
	}
	if wc, ok := genTimeToEpoch(o.first("whencreated")); ok {
		p["whencreated"] = wc
	}

	switch t {
	case typeUser:
		fillUserProps(o, p)
	case typeComputer:
		fillComputerProps(o, p)
	case typeGroup:
		if o.first("admincount") == "1" {
			p["admincount"] = true
		}
	}
	return p
}

func fillUserProps(o RawObject, p map[string]interface{}) {
	uac := o.uac()
	p["enabled"] = uac&uacAccountDisable == 0
	p["unconstraineddelegation"] = uac&uacTrustedForDelegation != 0
	p["trustedtoauth"] = uac&uacTrustedToAuthForDeleg != 0
	p["dontreqpreauth"] = uac&uacDontRequirePreauth != 0
	p["passwordnotreqd"] = uac&uacPasswordNotRequired != 0
	p["pwdneverexpires"] = uac&uacDontExpirePassword != 0
	p["sensitive"] = uac&uacNotDelegated != 0

	spns := o.attr("serviceprincipalname")
	p["hasspn"] = len(spns) > 0
	if len(spns) > 0 {
		p["serviceprincipalnames"] = spns
	}
	if o.first("admincount") == "1" {
		p["admincount"] = true
	}
	if v := o.first("displayname"); v != "" {
		p["displayname"] = v
	}
	if v := o.first("mail"); v != "" {
		p["email"] = v
	}
	if v := o.first("title"); v != "" {
		p["title"] = v
	}
	if e, ok := filetimeToEpoch(o.first("pwdlastset")); ok {
		p["pwdlastset"] = e
	}
	if e, ok := filetimeToEpoch(o.first("lastlogontimestamp")); ok {
		p["lastlogontimestamp"] = e
	}
	if sh := o.attr("sidhistory"); len(sh) > 0 {
		p["sidhistory"] = sh
	}
}

func fillComputerProps(o RawObject, p map[string]interface{}) {
	uac := o.uac()
	p["enabled"] = uac&uacAccountDisable == 0
	p["unconstraineddelegation"] = uac&uacTrustedForDelegation != 0
	p["trustedtoauth"] = uac&uacTrustedToAuthForDeleg != 0
	p["isdc"] = isDomainController(o)
	p["haslaps"] = o.first("ms-mcs-admpwdexpirationtime") != "" || o.first("mslaps-passwordexpirationtime") != ""

	if v := o.first("operatingsystem"); v != "" {
		p["operatingsystem"] = v
	}
	spns := o.attr("serviceprincipalname")
	if len(spns) > 0 {
		p["serviceprincipalnames"] = spns
	}
	if o.first("admincount") == "1" {
		p["admincount"] = true
	}
	if e, ok := filetimeToEpoch(o.first("pwdlastset")); ok {
		p["pwdlastset"] = e
	}
	if e, ok := filetimeToEpoch(o.first("lastlogontimestamp")); ok {
		p["lastlogontimestamp"] = e
	}
	if sh := o.attr("sidhistory"); len(sh) > 0 {
		p["sidhistory"] = sh
	}
}

// nodeName computes the BloodHound "name" property (all UPPER).
func nodeName(o RawObject, t nodeType, domain string) string {
	switch t {
	case typeUser, typeGroup:
		if sam := o.first("samaccountname"); sam != "" {
			return strings.ToUpper(sam) + "@" + domain
		}
	case typeComputer:
		if h := o.first("dnshostname"); h != "" {
			return strings.ToUpper(h)
		}
		if sam := o.first("samaccountname"); sam != "" {
			return strings.ToUpper(strings.TrimSuffix(sam, "$")) + "@" + domain
		}
	case typeDomain:
		return domain
	case typeGPO:
		if v := o.first("displayname"); v != "" {
			return strings.ToUpper(v) + "@" + domain
		}
	case typeOU, typeContainer, typeEnterpriseCA, typeCertTemplate:
		if v := o.first("name"); v != "" {
			return strings.ToUpper(v) + "@" + domain
		}
	}
	// Fallback: leaf RDN value @ domain.
	if rdn := firstRDNValue(o.DN); rdn != "" {
		return strings.ToUpper(rdn) + "@" + domain
	}
	return strings.ToUpper(o.DN)
}

// firstRDNValue returns the value of a DN's leftmost RDN (e.g. "CN=Foo,..."→"Foo").
func firstRDNValue(dn string) string {
	head := dn
	if i := strings.IndexByte(dn, ','); i >= 0 {
		head = dn[:i]
	}
	if i := strings.IndexByte(head, '='); i >= 0 {
		return head[i+1:]
	}
	return head
}
