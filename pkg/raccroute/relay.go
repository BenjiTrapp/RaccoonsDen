package raccroute

// The relay half of the planner: what may relay to what, and WHY NOT when it may not.
//
// Sourced from rootsecdev/relay_bible, reduced to the part a planner needs and kept as DATA
// rather than prose, so the console and the terminal cannot disagree about it.
//
// WHY THE "WHY NOT" IS THE WHOLE POINT. A matrix of ticks and crosses is a lookup table
// anyone can misread as a capability list. The useful content is the mechanism behind each
// cross — SMB-sourced NTLM carries signing flags in its NEGOTIATE, and LDAP and ADCS HTTP
// enforce them, so the relayed session would need a signing key the attacker does not have.
// That single sentence is what tells an operator to coerce WebDAV instead of SMB, and no
// tick-box conveys it.
//
// WHAT THIS REPO DOES AND DOES NOT HAVE, stated here because the matrix otherwise implies
// capability: `relay` is an in-memory NTLM capture → HTTP (SOCKS hijack) or LDAP (RBCD
// write) and `relay krb` is a Kerberos receiving/relay bridge. COERCION IS NOT
// IMPLEMENTED — pkg/command/relay.go says so in its own comments. Every coercion entry
// below is an EXTERNAL tool.

// RelayPath is one source→target protocol pair.
type RelayPath struct {
	From string `json:"from"`
	To   string `json:"to"`
	// OK is whether the path works on a modern, post-CVE-2019-1040 patched estate.
	OK bool `json:"ok"`
	// Condition is what still has to hold when OK is true, or the mechanism that kills it
	// when OK is false. Never empty: a row without it is the tick-box this type exists to
	// avoid.
	Condition string `json:"condition"`
	// InRepo marks target protocols this repo's own relay engine can actually drive.
	InRepo bool `json:"in_repo"`
}

// RelayMatrix is the NTLM table. Rows are the SOURCE authentication the victim speaks when
// it is coerced; columns are what it can be relayed TO.
func RelayMatrix() []RelayPath {
	const smbFlags = "SMB-sourced NTLM includes signing flags in its NEGOTIATE, and this target " +
		"enforces them — the relayed session would need a signing key the attacker does not " +
		"have. Coerce WebDAV/HTTP instead; that is the whole reason WebDAV coercion exists."
	return []RelayPath{
		// From SMB
		{From: "SMB", To: "SMB", OK: true, Condition: "the TARGET must not require SMB signing (the default on a DC does)"},
		{From: "SMB", To: "LDAP", OK: false, Condition: smbFlags},
		{From: "SMB", To: "MSSQL", OK: true, Condition: "target must not enforce Extended Protection"},
		{From: "SMB", To: "HTTP", OK: true, Condition: "target must not enforce EPA/channel binding", InRepo: true},
		{From: "SMB", To: "ADCS", OK: false, Condition: smbFlags},
		{From: "SMB", To: "SOCKS", OK: true, Condition: "keeps the relayed session open for reuse — this repo's `relay socks` is that idea", InRepo: true},

		// From HTTP — the preferred source, precisely because it carries no signing flags
		{From: "HTTP", To: "SMB", OK: true, Condition: "target must not require SMB signing"},
		{From: "HTTP", To: "LDAP", OK: true, Condition: "LDAP signing must NOT be required; LDAPS additionally needs channel binding off", InRepo: true},
		{From: "HTTP", To: "MSSQL", OK: true, Condition: "no Extended Protection"},
		{From: "HTTP", To: "HTTP", OK: true, Condition: "no EPA on the target vdir", InRepo: true},
		{From: "HTTP", To: "ADCS", OK: true, Condition: "Extended Protection must not be Required on /certsrv/ — the ESC8 path"},
		{From: "HTTP", To: "SOCKS", OK: true, Condition: "session kept for reuse", InRepo: true},

		// From WebDAV — HTTP-shaped, and coercible from a machine account
		{From: "WebDAV", To: "SMB", OK: true, Condition: "target must not require SMB signing"},
		{From: "WebDAV", To: "LDAP", OK: true, Condition: "LDAP signing not required — the classic RBCD write path", InRepo: true},
		{From: "WebDAV", To: "MSSQL", OK: true, Condition: "no Extended Protection"},
		{From: "WebDAV", To: "HTTP", OK: true, Condition: "no EPA", InRepo: true},
		{From: "WebDAV", To: "ADCS", OK: true, Condition: "no Required EPA on the enrolment vdir (ESC8)"},
		{From: "WebDAV", To: "SOCKS", OK: true, Condition: "session kept for reuse", InRepo: true},

		// From MSSQL
		{From: "MSSQL", To: "SMB", OK: true, Condition: "target must not require SMB signing"},
		{From: "MSSQL", To: "LDAP", OK: true, Condition: "LDAP signing not required", InRepo: true},
		{From: "MSSQL", To: "HTTP", OK: true, Condition: "no EPA", InRepo: true},
		{From: "MSSQL", To: "ADCS", OK: true, Condition: "no Required EPA"},
	}
}

// KerberosPath is one row of the Kerberos-relay-via-DNS-CNAME table (the Cymulate /
// CVE-2026-20929 primitive). Kerberos relay is gated differently from NTLM: because many
// services accept a ticket on the DNS portion of the SPN alone, the SOURCE class barely
// matters — what gates it is whether the TARGET enforces its own anti-relay control.
type KerberosPath struct {
	Target        string `json:"target"`
	RelayableUnti string `json:"relayable_unless"`
	Patch         string `json:"patch,omitempty"`
	InRepo        bool   `json:"in_repo"`
}

func KerberosMatrix() []KerberosPath {
	return []KerberosPath{
		{Target: "SMB", RelayableUnti: "SMB signing is REQUIRED on the target"},
		{Target: "LDAP", RelayableUnti: "LDAP signing is REQUIRED", InRepo: true},
		{Target: "LDAPS", RelayableUnti: "LdapEnforceChannelBinding = 2 (Always)", InRepo: true},
		{Target: "HTTP / IIS", RelayableUnti: "HTTP channel-binding-token checking is Require", Patch: "CVE-2026-20929 backports HTTP.sys CBT"},
		{Target: "ADCS /certsrv/", RelayableUnti: "Extended Protection = Require on the vdir", Patch: "HTTP.sys CBT applies", InRepo: true},
		{Target: "MSSQL", RelayableUnti: "Extended Protection is enabled"},
		{Target: "Exchange (OWA/ECP/…)", RelayableUnti: "EPA on all virtual directories"},
	}
}

// Coercion is a way to make a machine authenticate to your listener. EVERY ENTRY IS AN
// EXTERNAL TOOL: this repo's relay engine is the receiving half only, which its own source
// comments state, and a planner that implied otherwise would be the dishonest kind.
type Coercion struct {
	Name     string `json:"name"`
	Protocol string `json:"protocol"`
	Tool     string `json:"tool"`
	Note     string `json:"note"`
}

func Coercions() []Coercion {
	return []Coercion{
		{Name: "PetitPotam", Protocol: "MS-EFSRPC", Tool: "PetitPotam.py / Coercer",
			Note: "Works unauthenticated against unpatched hosts; authenticated afterwards. The one most likely to be already patched."},
		{Name: "PrinterBug / SpoolSample", Protocol: "MS-RPRN", Tool: "printerbug.py / Coercer",
			Note: "Needs the Print Spooler running — still common on DCs, and disabling it is the mitigation that broke this for most estates."},
		{Name: "DFSCoerce", Protocol: "MS-DFSNM", Tool: "dfscoerce.py / Coercer",
			Note: "DFS namespace service; survives spooler hardening, which is why it is worth knowing."},
		{Name: "ShadowCoerce", Protocol: "MS-FSRVP", Tool: "shadowcoerce.py / Coercer",
			Note: "File Server VSS agent; narrow applicability (the service is rarely present)."},
		{Name: "WebDAV coercion", Protocol: "HTTP via WebClient", Tool: "Coercer / searchConnector trick",
			Note: "The important one for LDAP and ADCS: it produces HTTP-sourced auth, which carries NO signing flags — which is exactly what the SMB→LDAP cross in the matrix is about. Needs the WebClient service on the victim."},
		{Name: "mitm6 (DNS/DHCPv6)", Protocol: "IPv6 ND/DNS", Tool: "mitm6",
			Note: "Not a coercion in itself: it makes the victim ASK you, which then produces the auth. Loud and broad — it affects every host on the segment, which is a blast-radius decision, not a technical one."},
	}
}

// RelayNotes is the small set of statements an operator should read before using the matrix
// at all. Kept next to the data so the two cannot drift apart.
func RelayNotes() []string {
	return []string{
		"The matrix assumes a modern, post-CVE-2019-1040 patched estate. On an unpatched one, " +
			"more paths work and the crosses below understate the attack surface.",
		"Every cross has a MECHANISM, not a policy: SMB-sourced NTLM carries signing flags that " +
			"LDAP and ADCS enforce. That is why the answer to 'SMB→LDAP is dead' is 'coerce " +
			"WebDAV', not 'try harder'.",
		"This repo implements the RECEIVING half: `relay capture` (NTLM → HTTP SOCKS-hijack or " +
			"LDAP RBCD write) and `relay krb` (Kerberos → rbcd / shadowcred / esc8). Coercion is " +
			"explicitly out of scope and every entry in the coercion list is an external tool.",
		"Kerberos relay is gated by the TARGET's anti-relay control rather than by the source " +
			"protocol class, because many services accept a ticket on the DNS portion of the SPN " +
			"alone. That makes the Kerberos table shorter and the mitigations more decisive.",
		"Relay needs the victim to authenticate to YOU. Being able to reach a target says " +
			"nothing about being able to make something authenticate at you — which is the half " +
			"the route planner cannot help with.",
	}
}
