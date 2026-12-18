//go:build !nocap_tap

package command

import "strings"

// Curated credential-relevant ETW providers.
//
// WHY a curated set. A raw `--providers {GUID}` asks the operator to already know
// which provider emits the events that matter for credential access. This catalog
// names the small set of Windows ETW providers whose events carry — or directly
// surround — credential material, so `logtap start etw --providers creds` starts a
// tap that a controller-side marker (pkg/logmark) can actually turn into findings:
// logon/credential validation, LSA + Kerberos + Netlogon ticket operations, the
// credential vault, DPAPI blob access, LDAP/TLS binds, PowerShell script blocks,
// and process creation.
//
// NAME vs GUID. Preference is by NAME: on Windows the name is resolved against the
// host's own provider table (TdhEnumerateProviders), so a provider that is not
// present is a loud error rather than a silently-dropped enable. The GUID column
// below is the PUBLISHED identifier, used only as a fallback when the host table
// cannot be enumerated; it is not the primary path. (A few names contain spaces —
// "Local Security Authority (LSA)" — so select those by their short alias.)
//
// HONESTY. Most of these providers emit only when the corresponding audit policy
// or logging feature is enabled (Security-Auditing needs Advanced Audit Policy;
// PowerShell needs Script-Block Logging; Schannel needs its own logging). logtap
// itself decodes the ETW header only (id/level/opcode/task/pid/tid) — it does not
// expand per-provider TDH properties, so it captures WHICH credential-relevant
// events fired, not their full payloads. Both caveats are stated in the command's
// rest-gaps. This is a collection catalogue, not a console log reader.
type etwProviderInfo struct {
	Alias string // short CLI token, e.g. "security-auditing"
	Name  string // canonical ETW provider name
	GUID  string // published GUID — fallback only (see above)
	Why   string // what credential-relevant material its events carry
}

// credentialProviderCatalog is the curated list, ordered by how directly each
// provider exposes credential material (most direct first).
var credentialProviderCatalog = []etwProviderInfo{
	{
		Alias: "security-auditing",
		Name:  "Microsoft-Windows-Security-Auditing",
		GUID:  "{54849625-5478-4994-A5BA-3E3B0328C30D}",
		Why:   "logon/logoff, credential validation (4624/4625/4648/4776) and special-privilege use; needs Advanced Audit Policy",
	},
	{
		Alias: "lsa",
		Name:  "Local Security Authority (LSA)",
		GUID:  "{CC85922F-DB41-11D2-9244-006008269001}",
		Why:   "LSA operational events: ticket/credential-store and policy operations",
	},
	{
		Alias: "kerberos-client",
		Name:  "Active Directory: Kerberos Client",
		GUID:  "{BBA3ADD2-C229-4CDB-AE2B-57EB6966B0C4}",
		Why:   "Kerberos TGT/TGS request activity (client side) — golden/silver-ticket and roast correlation",
	},
	{
		Alias: "netlogon",
		Name:  "Microsoft-Windows-Security-Netlogon",
		GUID:  "{E5BA83F6-07D0-46B1-8BC7-7E669A1D31DC}",
		Why:   "secure-channel authentication (Zerologon-style abuse shows here)",
	},
	{
		Alias: "vault",
		Name:  "Microsoft-Windows-Security-Vault",
		GUID:  "{E6C92FB8-89D7-4D1F-BE46-D56E59804783}",
		Why:   "Credential Manager / vault read-write activity",
	},
	{
		Alias: "dpapi",
		Name:  "Microsoft-Windows-Crypto-DPAPI-Events",
		GUID:  "{89FE8F40-CDCE-464E-8217-15EF97D4C7C3}",
		Why:   "DPAPI master-key and blob protect/unprotect — browser/credential theft",
	},
	{
		Alias: "ldap-client",
		Name:  "Microsoft-Windows-LDAP-Client",
		GUID:  "{099614A5-5DD7-4788-8BC9-E29F43DB28FC}",
		Why:   "LDAP binds (RBCD / shadow-credential / DCSync-adjacent directory writes)",
	},
	{
		Alias: "schannel",
		Name:  "Microsoft-Windows-Schannel-Events",
		GUID:  "{91CC1150-71AA-47E2-AE18-C96E61736B6F}",
		Why:   "TLS handshakes — AD CS / ESC8 enrollment and client-cert authentication",
	},
	{
		Alias: "powershell",
		Name:  "Microsoft-Windows-PowerShell",
		GUID:  "{A0C1853B-5C40-4B15-8766-3CF1C58F985A}",
		Why:   "PowerShell engine/script-block events; needs Script-Block Logging enabled",
	},
	{
		Alias: "kernel-process",
		Name:  "Microsoft-Windows-Kernel-Process",
		GUID:  "{22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}",
		Why:   "process create/exit — credential-adjacent tooling (runas, lsass access, security tools)",
	},
}

// credentialProviderPresets are the CLI tokens that expand to the whole catalog.
var credentialProviderPresets = map[string]bool{
	"creds":       true,
	"cred":        true,
	"credentials": true,
	"auth":        true,
}

// expandProviderPreset returns the catalog's aliases when tok names a preset
// (else ok=false). Presets let `--providers creds` stand in for the full set.
func expandProviderPreset(tok string) ([]string, bool) {
	if !credentialProviderPresets[strings.ToLower(strings.TrimSpace(tok))] {
		return nil, false
	}
	out := make([]string, 0, len(credentialProviderCatalog))
	for _, p := range credentialProviderCatalog {
		out = append(out, p.Alias)
	}
	return out, true
}

// lookupProviderByAlias matches a token against a catalog alias or full provider
// name, case-insensitively.
func lookupProviderByAlias(tok string) (etwProviderInfo, bool) {
	t := strings.ToLower(strings.TrimSpace(tok))
	for _, p := range credentialProviderCatalog {
		if strings.ToLower(p.Alias) == t || strings.ToLower(p.Name) == t {
			return p, true
		}
	}
	return etwProviderInfo{}, false
}

// credentialProviderAliases lists the selectable aliases (for help text / tests).
func credentialProviderAliases() []string {
	out := make([]string, 0, len(credentialProviderCatalog))
	for _, p := range credentialProviderCatalog {
		out = append(out, p.Alias)
	}
	return out
}
