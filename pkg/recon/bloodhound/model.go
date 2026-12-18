package bloodhound

// Transport-friendly collection model shared by the collector (collect.go, which
// speaks go-ldap) and the offline converter (convert.go, which does not). Keeping
// it here lets convert.go + all tests build without the LDAP backend.

import (
	"strconv"
	"strings"
)

// Collection is the raw result of a BloodHound-style LDAP sweep. SID/GUID/
// sidHistory are decoded to strings by the collector; the binary security
// descriptors (nTSecurityDescriptor, msDS-AllowedToActOnBehalfOfOtherIdentity)
// are retained in RawObject.Binary for offline parsing by the converter.
type Collection struct {
	Domain    string      `json:"domain"`               // FQDN, e.g. TESTLAB.LOCAL
	DomainSID string      `json:"domain_sid,omitempty"` // S-1-5-21-...
	BaseDN    string      `json:"base_dn"`
	Collected string      `json:"collected,omitempty"` // RFC3339; stamped by the caller
	Objects   []RawObject `json:"objects"`
}

// RawObject is one directory object with attribute names lowercased for
// case-insensitive access. String values hold decoded SIDs/GUIDs; Binary holds
// raw bytes (base64 over JSON) for the security-descriptor attributes.
type RawObject struct {
	DN         string              `json:"dn"`
	Attributes map[string][]string `json:"attributes"`
	Binary     map[string][]byte   `json:"binary,omitempty"`
}

func (o RawObject) attr(name string) []string { return o.Attributes[strings.ToLower(name)] }

func (o RawObject) first(name string) string {
	if v := o.attr(name); len(v) > 0 {
		return v[0]
	}
	return ""
}

func (o RawObject) bin(name string) []byte { return o.Binary[strings.ToLower(name)] }

// classes returns the lowercased objectClass chain.
func (o RawObject) classes() []string {
	raw := o.attr("objectclass")
	out := make([]string, len(raw))
	for i, c := range raw {
		out[i] = strings.ToLower(c)
	}
	return out
}

func (o RawObject) hasClass(c string) bool {
	c = strings.ToLower(c)
	for _, x := range o.classes() {
		if x == c {
			return true
		}
	}
	return false
}

// uac returns the userAccountControl value (0 if absent/unparsable).
func (o RawObject) uac() uint32 {
	v := o.first("useraccountcontrol")
	if v == "" {
		return 0
	}
	n, err := strconv.ParseUint(v, 10, 32)
	if err != nil {
		return 0
	}
	return uint32(n)
}

func atoiSafe(s string) (int, bool) {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	return n, err == nil
}
