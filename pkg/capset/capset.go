// Package capset is the single source of truth for the rascal's capability
// profiles: the mapping
//
//	profile name → `nocap_*` build tags → buildtag.Caps allowlist
//
// shared by `kitgen generate --capset`, `kitgen profiles`, the controller's
// Evasion Builder and the CI matrix. Nothing else may hardcode a tag list.
//
// CONTROLLER/BUILD-HOST ONLY — like pkg/tlsview and pkg/logmark this package is
// NEVER imported by rascal/: its descriptive strings have no business sitting in
// an implant's .rodata. The implant only carries the two short words that
// pkg/buildtag stamps (Profile + Caps).
//
// The tags are NEGATIVE on purpose (docs/BUILD_PROFILES_BLUEPRINT.md §2): a plain
// `go build ./rascal/` keeps every capability, so the dev/test/demo surface is
// unaffected and only a deliberate, scoped build switches things off.
package capset

import (
	"fmt"
	"sort"
	"strings"
)

// capGroups lists every gateable capability group with its one-line operator
// description. Order is stable (sorted on output) and the keys are the words that
// appear in buildtag.Caps and in the capability-stub error.
var capGroups = map[string]string{
	"recon":    "SMB/LDAP/SAMR recon, WQL, WinRM exec incl. pass-the-hash, spray, BloodHound collector (drops go-ldap, gokrb5, goxpath)",
	"lateral":  "SMB client (smb/netshare-search), SSH deploy, credential validation, host discovery (drops go-smb2 together with recon)",
	"relay":    "NTLM/Kerberos relay: rogue capture, SOCKS hijack, RBCD/shadow-cred/ESC8 (active; drops pkg/relay together with tap)",
	"bof":      "COFF/ELF/Mach-O BOF + reflective-PE loader, BusyBOF, BOF cache — the runtime EXTENSION path",
	"media":    "screen/webcam capture + clipboard monitor (drops the gdi32 + clipboard API strings)",
	"tap":      "TLS intercept, forward-MITM proxy, host-telemetry logtap (drops the ETW consumer API strings)",
	"creds":    "credential harvesting (SSH/env/cloud/browser/registry/SAM-LSA-DCC2/Keychain) + DPAPI",
	"cloud":    "cloud post-exploitation (AWS/Azure/K8s)",
	"vmloot":   "offline virtual-disk looting (VHD/VHDX/VMDK, NTFS, regf hives)",
	"mail":     "internal spear-phishing over the target's own SMTP relay",
	"netintel": "passive LLDP/CDP/DTP/802.1Q/802.1X/ARP/DNS network intelligence (Linux AF_PACKET)",
	"ioring":   "io_uring data-plane host recon (ringreaper, Linux)",
	"privesc":  "local Linux privilege-escalation enumeration + non-interactive GTFOBins exploits",
}

// profiles maps a profile name to the capability groups it KEEPS. Everything not
// listed is compiled out. `full` keeps everything (nil = no gating at all).
var profiles = map[string][]string{
	"full":     nil,
	"standard": {"recon", "lateral", "bof", "creds"},
	"minimal":  {"bof"},
	"sleeper":  {},
}

// profileDoc is the operator-facing "when do I pick this" line per profile.
var profileDoc = map[string]string{
	"full":     "everything (today's default). The operator-adjacent heavy node that does the loud work for the others.",
	"standard": "the normal workhorse: recon + lateral movement + BOF + credential access, without capture/tap/relay/cloud/vmloot.",
	"minimal":  "sensitive hosts (DC, Exchange, jump host) and first landings. Keeps the BOF loader so it stays extensible via the armory.",
	"sleeper":  "long-term presence on a crown-jewel host, or a pure relay/forward node. Carries NO injection or capture API strings — at the price of being a closed box (no BOF, no runtime extension).",
}

// ProfileNames returns the profile names in deployment order (widest first).
func ProfileNames() []string { return []string{"full", "standard", "minimal", "sleeper"} }

// CapGroupNames returns every gateable capability group, sorted.
func CapGroupNames() []string {
	out := make([]string, 0, len(capGroups))
	for k := range capGroups {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// ResolveProfile turns a profile name into the build tags and the Caps allowlist.
// An empty name resolves to "full" (no tags, no gating). Unknown names are an
// error rather than a silent fallback — a typo must not quietly ship a full
// implant where the operator asked for a scoped one.
func ResolveProfile(name string) (tags []string, caps string, err error) {
	if name == "" {
		name = "full"
	}
	keep, ok := profiles[name]
	if !ok {
		return nil, "", fmt.Errorf("unknown profile %q (have: %s)", name, strings.Join(ProfileNames(), ", "))
	}
	if keep == nil {
		return nil, "", nil // full: no gating
	}
	return tagsForCaps(keep)
}

// ResolveCaps turns an explicit, comma-separated capability allowlist into build
// tags and the Caps string (profile name "custom"). Unknown group names are an
// error.
func ResolveCaps(csv string) (tags []string, caps string, err error) {
	var keep []string
	for _, c := range strings.Split(csv, ",") {
		c = strings.TrimSpace(strings.ToLower(c))
		if c == "" {
			continue
		}
		if _, ok := capGroups[c]; !ok {
			return nil, "", fmt.Errorf("unknown capability %q (have: %s)", c, strings.Join(CapGroupNames(), ", "))
		}
		keep = append(keep, c)
	}
	return tagsForCaps(keep)
}

// tagsForCaps builds the `nocap_*` tag list for everything NOT in keep, plus the
// sorted Caps allowlist string that gets baked into buildtag.Caps.
func tagsForCaps(keep []string) (tags []string, caps string, err error) {
	in := make(map[string]bool, len(keep))
	for _, k := range keep {
		in[k] = true
	}
	for _, g := range CapGroupNames() {
		if !in[g] {
			tags = append(tags, "nocap_"+g)
		}
	}
	kept := make([]string, 0, len(keep)+1)
	kept = append(kept, "core")
	for _, g := range CapGroupNames() {
		if in[g] {
			kept = append(kept, g)
		}
	}
	return tags, strings.Join(kept, ","), nil
}

// ProfileSummary renders the human-readable profile table for `kitgen profiles`.
func ProfileSummary() string {
	var b strings.Builder
	b.WriteString("Capability profiles (docs/BUILD_PROFILES_BLUEPRINT.md)\n\n")
	for _, p := range ProfileNames() {
		tags, caps, _ := ResolveProfile(p)
		b.WriteString("  " + p + "\n")
		b.WriteString("    use:  " + profileDoc[p] + "\n")
		if caps == "" {
			b.WriteString("    caps: all\n    tags: (none)\n")
		} else {
			b.WriteString("    caps: " + caps + "\n")
			b.WriteString("    tags: -tags " + strings.Join(tags, ",") + "\n")
		}
		b.WriteString("\n")
	}
	b.WriteString("Gateable capability groups:\n")
	for _, g := range CapGroupNames() {
		b.WriteString(fmt.Sprintf("  %-9s %s\n", g, capGroups[g]))
	}
	b.WriteString("\nHonest notes:\n")
	b.WriteString("  - A gated command is still REGISTERED, as a stub that reports the missing\n")
	b.WriteString("    capability and points at `--via` / a wider profile. Never \"unknown command\".\n")
	b.WriteString("  - Profiles shrink the static surface (API-name strings, YARA anchors, pclntab)\n")
	b.WriteString("    and the blast radius. They do NOT change runtime behaviour detection.\n")
	b.WriteString("  - Capabilities cannot be loaded later: Go is statically linked. Reach them via\n")
	b.WriteString("    `--via` on a wider peer, or via armory BOFs when `bof` is kept.\n")
	return b.String()
}

// Doc returns the operator-facing "when do I pick this" line for a profile.
func Doc(name string) string { return profileDoc[name] }

// GroupDoc returns the one-line description of a capability group.
func GroupDoc(name string) string { return capGroups[name] }
