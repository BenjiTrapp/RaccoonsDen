package bloodhound

// Object classification — decide the BloodHound node type for a raw LDAP object.
// Port of bofhound's classification: sAMAccountType first, then the objectClass
// chain. UAC is NOT used to discriminate user vs computer (only property flags).

import "strings"

// nodeType is the internal classification; it maps to a CE DataType in emit.go.
type nodeType string

const (
	typeUser         nodeType = "User"
	typeComputer     nodeType = "Computer"
	typeGroup        nodeType = "Group"
	typeDomain       nodeType = "Domain"
	typeOU           nodeType = "OU"
	typeGPO          nodeType = "GPO"
	typeContainer    nodeType = "Container"
	typeDomainTrust  nodeType = "DomainTrust" // consumed into the domain's Trusts, not a node file
	typeEnterpriseCA nodeType = "EnterpriseCA"
	typeCertTemplate nodeType = "CertTemplate"
	typeUnknown      nodeType = ""
)

// sAMAccountType values (MS-ADTS 2.2.15).
const (
	samGroupAlias   = "268435456" // SAM_GROUP_OBJECT
	samGroupAlias2  = "268435457"
	samAlias        = "536870912" // SAM_ALIAS_OBJECT
	samAlias2       = "536870913"
	samUser         = "805306368" // SAM_USER_OBJECT / SAM_NORMAL_USER_ACCOUNT
	samComputer     = "805306369" // SAM_MACHINE_ACCOUNT
	samTrustAccount = "805306370" // SAM_TRUST_ACCOUNT (interdomain)
)

// classify returns the node type for an object.
func classify(o RawObject) nodeType {
	switch o.first("samaccounttype") {
	case samGroupAlias, samGroupAlias2, samAlias, samAlias2:
		return typeGroup
	case samUser:
		return typeUser
	case samComputer, samTrustAccount:
		return typeComputer
	}

	// Fall back to objectClass. Order matters (most specific first).
	classes := o.classes()
	has := func(c string) bool {
		for _, x := range classes {
			if x == c {
				return true
			}
		}
		return false
	}

	switch {
	case has("trusteddomain"):
		return typeDomainTrust
	case has("domain") && o.first("objectsid") != "":
		return typeDomain
	case has("grouppolicycontainer"):
		return typeGPO
	case has("organizationalunit"):
		return typeOU
	case has("pkienrollmentservice"):
		return typeEnterpriseCA
	case has("pkicertificatetemplate"):
		return typeCertTemplate
	case has("group"):
		return typeGroup
	case has("computer"):
		return typeComputer
	case has("user"):
		return typeUser
	case has("container"):
		return typeContainer
	}
	return typeUnknown
}

// isDomainController reports the SERVER_TRUST_ACCOUNT UAC bit (0x2000).
func isDomainController(o RawObject) bool {
	const uacServerTrust = 0x2000
	return o.uac()&uacServerTrust != 0
}

// principalKind maps a node type to the BloodHound kind string used in
// TypedPrincipal.ObjectType / ACE.PrincipalType. "Base" is the safe fallback.
func principalKind(t nodeType) string {
	switch t {
	case typeUser, typeComputer, typeGroup, typeDomain, typeOU, typeGPO,
		typeContainer, typeEnterpriseCA, typeCertTemplate:
		return string(t)
	default:
		return "Base"
	}
}

// ldap2domain derives the domain FQDN (UPPER) from a DN's dc= components, e.g.
// "CN=x,OU=y,DC=corp,DC=example,DC=com" -> "CORP.EXAMPLE.COM".
func ldap2domain(dn string) string {
	var parts []string
	for _, rdn := range strings.Split(dn, ",") {
		rdn = strings.TrimSpace(rdn)
		if strings.HasPrefix(strings.ToLower(rdn), "dc=") {
			parts = append(parts, rdn[3:])
		}
	}
	return strings.ToUpper(strings.Join(parts, "."))
}
