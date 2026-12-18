package recon

// WHY THIS FILE EXISTS.
//
// An LDAP result travels from the implant to the controller as JSON. A value
// that is not valid UTF-8 does not survive that trip: json.Marshal replaces
// every offending byte with U+FFFD (ef bf bd). For a security descriptor that
// is not a cosmetic loss — the byte at offset 3 is the control flags, which say
// whether a DACL is even present, and the substitution is THREE bytes long
// where the original was one, so every offset after it points somewhere else.
//
// The reason this needs a test rather than a comment: a corrupted descriptor
// still parses. It yields ACEs, with rights and trustees, that look like
// findings. Silent wrong output about who can take over a domain object is the
// worst thing this tool could produce.

import (
	"encoding/base64"
	"encoding/json"
	"testing"

	"github.com/go-ldap/ldap/v3"
)

// The first bytes of a real nTSecurityDescriptor: revision 1, sbz 0, control
// flags 0x9c04 (SE_DACL_PRESENT | SE_SACL_PRESENT | SE_*_AUTO_INHERITED |
// SE_SELF_RELATIVE), then the owner/group/sacl/dacl offsets.
var realSDHead = []byte{
	0x01, 0x00, 0x04, 0x9c,
	0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00,
	0x14, 0x00, 0x00, 0x00,
}

func TestJSONDestroysASecurityDescriptorCarriedAsText(t *testing.T) {
	// This is the measurement that justifies the whole mechanism. If a future
	// Go release ever made this lossless, the mechanism could be simplified —
	// and this test would say so by failing.
	m := map[string][]string{"nTSecurityDescriptor": {string(realSDHead)}}
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var back map[string][]string
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	got := []byte(back["nTSecurityDescriptor"][0])
	if string(got) == string(realSDHead) {
		t.Fatal("a non-UTF-8 descriptor survived a JSON round trip as a string — " +
			"if that is now true, LDAPEntry.Binary is no longer needed")
	}
	if len(got) == len(realSDHead) {
		t.Errorf("the length did not change (%d); the measured failure is a 1-byte "+
			"value becoming the 3-byte U+FFFD, which shifts every offset after it",
			len(got))
	}
	if got[3] == realSDHead[3] {
		t.Error("the control-flags byte survived; the point of this test is that it " +
			"does not")
	}
	t.Logf("in  % x", realSDHead)
	t.Logf("out % x  (%d -> %d bytes)", got, len(realSDHead), len(got))
}

func TestBase64SurvivesTheSameTrip(t *testing.T) {
	m := map[string][]string{
		"nTSecurityDescriptor": {base64.StdEncoding.EncodeToString(realSDHead)},
	}
	b, _ := json.Marshal(m)
	var back map[string][]string
	json.Unmarshal(b, &back)
	got, err := base64.StdEncoding.DecodeString(back["nTSecurityDescriptor"][0])
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if string(got) != string(realSDHead) {
		t.Fatalf("base64 round trip changed the bytes:\n in  % x\n out % x",
			realSDHead, got)
	}
}

// A VALUE THAT IS NOT TEXT MUST NOT BE OFFERED AS TEXT. allText is the same
// question json.Marshal asks, asked before the damage instead of after.
func TestNonTextValuesAreRecognisedBeforeTheyAreMangled(t *testing.T) {
	if allText([]string{string(realSDHead)}) {
		t.Error("a security descriptor was classified as text")
	}
	if !allText([]string{"CN=DC01,OU=Domain Controllers,DC=corp,DC=test"}) {
		t.Error("an ordinary DN was classified as binary")
	}
	if !allText([]string{"Grüße", "日本語", ""}) {
		t.Error("valid non-ASCII UTF-8 was classified as binary; descriptions and " +
			"display names legitimately contain it")
	}
	// A mixed set is binary as a whole: splitting one attribute's values across
	// two shapes would be the worst of both.
	if allText([]string{"readable", string(realSDHead)}) {
		t.Error("a multi-valued attribute with one unreadable value was classified " +
			"as text")
	}
}

// ONE ATTRIBUTE, ONE SHAPE, ALWAYS. A short descriptor can be accidentally
// valid UTF-8; if the UTF-8 check alone decided, the same attribute would
// arrive as text on one object and as base64 on the next, and a consumer
// written against either shape would break on some objects only.
func TestKnownBinaryAttributesAreAlwaysBytesEvenWhenTheyLookLikeText(t *testing.T) {
	for _, name := range []string{
		"nTSecurityDescriptor", "ntsecuritydescriptor", "NTSECURITYDESCRIPTOR",
		"objectSid", "objectGUID", "msDS-KeyCredentialLink",
		"msDS-AllowedToActOnBehalfOfOtherIdentity", "msDS-ManagedPassword",
		"userCertificate", "logonHours",
	} {
		if !binaryAttr(name) {
			t.Errorf("%s is not treated as binary; a value of it that happens to be "+
				"valid UTF-8 would then arrive in a different field than the same "+
				"attribute on the next object", name)
		}
	}
	// And the ordinary ones are not dragged along.
	for _, name := range []string{
		"sAMAccountName", "memberOf", "servicePrincipalName", "description",
		"userAccountControl", "dNSHostName", "cn",
	} {
		if binaryAttr(name) {
			t.Errorf("%s is treated as binary; it would arrive base64-encoded and "+
				"every existing reader of it would show gibberish", name)
		}
	}
	if binaryAttr("  objectSid  ") != true {
		t.Error("whitespace around the attribute name defeats the check")
	}
}

// THE CONTROL THAT DECIDES WHETHER A SECURITY DESCRIPTOR COMES BACK AT ALL.
//
// Measured against a live domain controller: asking for nTSecurityDescriptor as
// an ordinary domain user returned 14 of 14 objects with the attribute silently
// absent — no error, no partial result. Not a READ_CONTROL problem: a request
// without LDAP_SERVER_SD_FLAGS_OID implicitly asks for the whole descriptor,
// SACL included, and reading a SACL needs SeSecurityPrivilege. Lacking it, the
// server drops the attribute rather than trimming it.
//
// That failure was worse than an error, because the tool then reported "0
// findings" with a plausible explanation attached, and a reader would have
// concluded the domain was clean.
func TestTheSecurityDescriptorFlagsControlAsksOnlyForWhatCanBeRead(t *testing.T) {
	// No descriptor requested, no control: a control on every search would be
	// noise in the directory's own logs.
	if c := sdFlagsControl([]string{"sAMAccountName", "memberOf"}); c != nil {
		t.Errorf("a search that does not ask for a descriptor carried the control %q",
			c.GetControlType())
	}
	if c := sdFlagsControl(nil); c != nil {
		t.Error("a search with no attributes carried the control")
	}

	c := sdFlagsControl([]string{"cn", "nTSecurityDescriptor"})
	if c == nil {
		t.Fatal("a search for nTSecurityDescriptor carried NO SD_FLAGS control; " +
			"Active Directory would omit the attribute entirely for any bind " +
			"without SeSecurityPrivilege, and the result would read as 'no " +
			"dangerous delegations'")
	}
	if got := c.GetControlType(); got != "1.2.840.113556.1.4.801" {
		t.Errorf("the control OID is %q, want LDAP_SERVER_SD_FLAGS_OID", got)
	}
	cs, ok := c.(*ldap.ControlString)
	if !ok {
		t.Fatalf("the control is a %T", c)
	}
	// BER SEQUENCE { INTEGER 7 } = OWNER|GROUP|DACL. The SACL bit (0x8) must
	// NOT be set — asking for it is the whole reason the attribute vanished.
	want := "\x30\x03\x02\x01\x07"
	if cs.ControlValue != want {
		t.Errorf("the control value is % x, want % x (BER SEQUENCE{INTEGER 7})",
			cs.ControlValue, want)
	}
	// NOT CRITICAL. A directory that does not know this OID — anything that is
	// not Active Directory — would refuse the entire search if it were, and
	// this same code path serves the OpenLDAP test directory.
	if cs.Criticality {
		t.Error("the control is marked critical; a non-AD directory would refuse " +
			"the whole search rather than ignore an unknown control")
	}

	// Case-insensitively, and with the whitespace a form field adds.
	for _, name := range []string{"ntsecuritydescriptor", "NTSecurityDescriptor", " nTSecurityDescriptor "} {
		if sdFlagsControl([]string{name}) == nil {
			t.Errorf("the attribute spelled %q did not trigger the control", name)
		}
	}
}

// BUILDING THE CONTROL IS NOT SENDING IT.
//
// The test above proves sdFlagsControl produces the right control. It says
// nothing about whether the search actually carries it — and a falsification
// that deleted the two lines attaching it compiled cleanly with every test
// still green. A correctly-built control that is never sent gives exactly the
// failure it was written to prevent: a successful query, an absent attribute,
// and an empty finding list.
func TestASearchForADescriptorActuallyCarriesTheControl(t *testing.T) {
	req := buildSearchRequest("DC=corp,DC=test", "(objectClass=*)",
		[]string{"cn", "nTSecurityDescriptor"}, 100, 2)
	var found bool
	for _, c := range req.Controls {
		if c.GetControlType() == "1.2.840.113556.1.4.801" {
			found = true
		}
	}
	if !found {
		t.Errorf("the search request carries %d control(s) and none of them is "+
			"SD_FLAGS; Active Directory would answer successfully with the "+
			"descriptor missing", len(req.Controls))
	}

	// And a search that does not want a descriptor carries no control at all:
	// a control on every search is noise in the directory's own audit trail,
	// and this tool's whole premise is that its footprint is proportional.
	plain := buildSearchRequest("DC=corp,DC=test", "(objectClass=user)",
		[]string{"sAMAccountName"}, 100, 2)
	if len(plain.Controls) != 0 {
		t.Errorf("an ordinary search carries %d control(s)", len(plain.Controls))
	}

	// The rest of the request must survive the detour through the helper.
	if req.BaseDN != "DC=corp,DC=test" || req.Filter != "(objectClass=*)" ||
		req.SizeLimit != 100 || req.Scope != 2 {
		t.Errorf("the request came back as base=%q filter=%q limit=%d scope=%d",
			req.BaseDN, req.Filter, req.SizeLimit, req.Scope)
	}
}

// WHICH BIND A CONFIG ASKS FOR, AND IN WHICH ORDER.
//
// bind() needs a live connection, so the choice itself was untestable — a
// falsification that deleted the anonymous case changed nothing any test could
// see. The ORDER matters more than the mechanics: if Anonymous came after
// SimpleBind, a config carrying both would perform a CREDENTIALED bind while
// the card told the operator "no credential is sent". That is a lie the tool
// would tell on its own, in the directory's audit log, about a credential it
// put there.
func TestAnonymousTakesPrecedenceOverEveryCredential(t *testing.T) {
	// A config with a user, a password, a hash AND the anonymous flag is
	// exactly what a UI reusing one form produces. Anonymous must win.
	cfg := LDAPDialConfig{
		Anonymous:  true,
		SimpleBind: true,
		User:       "tywin.lannister@sevenkingdoms.local",
		Password:   "powerkingftw135",
		Hash:       "aad3b435b51404eeaad3b435b51404ee",
	}
	if got := bindMode(cfg); got != "anonymous" {
		t.Errorf("a config with Anonymous and a full credential binds as %q; the "+
			"RootDSE read says it sends no credential, and this is what would "+
			"decide whether that is true", got)
	}

	cases := []struct {
		name string
		cfg  LDAPDialConfig
		want string
	}{
		{"anonymous alone", LDAPDialConfig{Anonymous: true}, "anonymous"},
		{"a simple bind", LDAPDialConfig{SimpleBind: true, User: "u", Password: "p"}, "simple"},
		{"pass-the-hash", LDAPDialConfig{Hash: "aabb", User: "u"}, "ntlm-hash"},
		{"plain NTLM", LDAPDialConfig{User: "u", Password: "p"}, "ntlm"},
		// A hash wins over a password, because supplying both means the
		// operator has the hash and the password is a leftover.
		{"both a hash and a password", LDAPDialConfig{Hash: "aabb", Password: "p"}, "ntlm-hash"},
		// But a simple bind wins over a hash: a hash cannot be used for a
		// simple bind at all, so silently doing NTLM instead would answer a
		// question nobody asked.
		{"simple bind with a stray hash", LDAPDialConfig{SimpleBind: true, Hash: "aabb"}, "simple"},
	}
	for _, c := range cases {
		if got := bindMode(c.cfg); got != c.want {
			t.Errorf("%s: binds as %q, want %q", c.name, got, c.want)
		}
	}
}

// The RootDSE attribute list has to contain the things the discovery actually
// reports. An attribute that is not requested comes back absent — the same
// failure as Test 144, in a different place.
func TestTheRootDSERequestAsksForWhatDiscoveryReports(t *testing.T) {
	want := map[string]string{
		"defaultNamingContext":          "the base DN, which is the whole point",
		"dnsHostName":                   "the DC's real name, which the certificate matches",
		"supportedSASLMechanisms":       "whether a Kerberos or NTLM bind is even on offer",
		"rootDomainNamingContext":       "the forest root, which differs in a child domain",
		"configurationNamingContext":    "where sites, subnets and cert templates live",
		"domainControllerFunctionality": "the DC's level",
		"ldapServiceName":               "the Kerberos realm",
	}
	have := map[string]bool{}
	for _, a := range rootDSEAttrs {
		have[a] = true
	}
	for attr, why := range want {
		if !have[attr] {
			t.Errorf("the RootDSE request does not ask for %s (%s); it would come "+
				"back absent and the discovery would report nothing for it",
				attr, why)
		}
	}
}

// DomainFromDN is the inverse of what the Domain field does, and it is what
// makes discovering the base DN also fill in the domain.
func TestDomainFromDNIsTheInverseOfTheDomainField(t *testing.T) {
	cases := map[string]string{
		"DC=sevenkingdoms,DC=local":          "sevenkingdoms.local",
		"dc=corp,dc=test":                    "corp.test",
		"DC=north,DC=sevenkingdoms,DC=local": "north.sevenkingdoms.local",
		"DC=single":                          "single",
		"CN=Configuration,DC=corp,DC=local":  "corp.local",
		"OU=Perms,DC=corp,DC=test":           "corp.test",
	}
	for dn, want := range cases {
		if got := DomainFromDN(dn); got != want {
			t.Errorf("%s -> %q, want %q", dn, got, want)
		}
	}
	// Nothing in, nothing out — not a stray dot.
	for _, dn := range []string{"", "CN=x", "not a dn", ","} {
		if got := DomainFromDN(dn); got != "" {
			t.Errorf("%q produced the domain %q", dn, got)
		}
	}
}
