// Package attack maps Raccoon's Den operator commands to the MITRE ATT&CK
// techniques they exercise, so the audit/operator log can auto-tag every
// action with its TTP(s). The mapping is a curated, HONEST heuristic keyed on
// the command name (and, for a few commands, sub-arguments) — it mirrors the
// technique tags carried by the paired Sigma rules in detection/sigma/*.yml.
//
// It is intentionally a leaf package (stdlib-only) so pkg/audit can import it
// without creating a dependency cycle.
//
// Honesty note: this is a command→technique heuristic, not a claim that a
// technique succeeded. A tag means "this command can perform this technique",
// which is exactly what a TTP log should record. Commands with no clear
// ATT&CK mapping (e.g. mesh/among plumbing) are deliberately left untagged
// rather than force-fit.
package attack

import "strings"

// Technique is a MITRE ATT&CK technique (or sub-technique) reference.
type Technique struct {
	ID     string `json:"id"`     // e.g. "T1021.006"
	Name   string `json:"name"`   // human-readable technique name
	Tactic string `json:"tactic"` // primary ATT&CK tactic (kebab-case slug)
}

// catalog is the ID → Technique registry for every technique referenced below,
// plus the handful referenced only by the pretext library (see the block in the
// middle). It is the single technique-name table the console renders from.
var catalog = map[string]Technique{
	"T1046":     {"T1046", "Network Service Discovery", "discovery"},
	"T1018":     {"T1018", "Remote System Discovery", "discovery"},
	"T1135":     {"T1135", "Network Share Discovery", "discovery"},
	"T1082":     {"T1082", "System Information Discovery", "discovery"},
	"T1033":     {"T1033", "System Owner/User Discovery", "discovery"},
	"T1057":     {"T1057", "Process Discovery", "discovery"},
	"T1654":     {"T1654", "Log Enumeration", "discovery"},
	"T1083":     {"T1083", "File and Directory Discovery", "discovery"},
	"T1016":     {"T1016", "System Network Configuration Discovery", "discovery"},
	"T1049":     {"T1049", "System Network Connections Discovery", "discovery"},
	"T1518.001": {"T1518.001", "Security Software Discovery", "discovery"},
	"T1040":     {"T1040", "Network Sniffing", "credential-access"},
	"T1087.002": {"T1087.002", "Account Discovery: Domain Account", "discovery"},
	"T1069.002": {"T1069.002", "Permission Groups Discovery: Domain Groups", "discovery"},
	"T1482":     {"T1482", "Domain Trust Discovery", "discovery"},
	"T1580":     {"T1580", "Cloud Infrastructure Discovery", "discovery"},
	"T1590":     {"T1590", "Gather Victim Network Information", "reconnaissance"},
	"T1590.002": {"T1590.002", "Gather Victim Network Information: DNS", "reconnaissance"},
	"T1594":     {"T1594", "Search Victim-Owned Websites", "reconnaissance"},
	"T1584.001": {"T1584.001", "Compromise Infrastructure: Domains", "resource-development"},
	// Staging the payload on a third party's host (RaccDrop's remote PNG carrier).
	// Deliberately NOT T1102 "Web Service": that covers a C2 CHANNEL, and a one-shot
	// payload fetch on page load is not one. Precision here is the whole point — see
	// the gopacket/T1040 mis-tag in the wiki.
	"T1608.001": {"T1608.001", "Stage Capabilities: Upload Malware", "resource-development"},

	"T1110.003": {"T1110.003", "Brute Force: Password Spraying", "credential-access"},
	"T1110.002": {"T1110.002", "Brute Force: Password Cracking", "credential-access"},
	"T1190":     {"T1190", "Exploit Public-Facing Application", "initial-access"},
	"T1189":     {"T1189", "Drive-by Compromise", "initial-access"},
	"T1217":     {"T1217", "Browser Information Discovery", "discovery"},
	"T1213":     {"T1213", "Data from Information Repositories", "collection"},
	"T1592":     {"T1592", "Gather Victim Host Information", "reconnaissance"},
	"T1558.003": {"T1558.003", "Steal or Forge Kerberos Tickets: Kerberoasting", "credential-access"},
	"T1558.004": {"T1558.004", "Steal or Forge Kerberos Tickets: AS-REP Roasting", "credential-access"},
	"T1557":     {"T1557", "Adversary-in-the-Middle", "credential-access"},
	"T1557.001": {"T1557.001", "Adversary-in-the-Middle: LLMNR/NBT-NS Poisoning and SMB Relay", "credential-access"},
	"T1036.005": {"T1036.005", "Masquerading: Match Legitimate Resource Name or Location", "defense-evasion"},
	"T1056.003": {"T1056.003", "Input Capture: Web Portal Capture", "credential-access"},
	"T1056.004": {"T1056.004", "Input Capture: Credential API Hooking", "credential-access"},
	"T1187":     {"T1187", "Forced Authentication", "credential-access"},
	"T1566.001": {"T1566.001", "Phishing: Spearphishing Attachment", "initial-access"},
	"T1566.002": {"T1566.002", "Phishing: Spearphishing Link", "initial-access"},
	"T1078.004": {"T1078.004", "Valid Accounts: Cloud Accounts", "initial-access"},
	"T1204.002": {"T1204.002", "User Execution: Malicious File", "execution"},
	"T1204.001": {"T1204.001", "User Execution: Malicious Link", "execution"},
	"T1204.004": {"T1204.004", "User Execution: Malicious Copy and Paste", "execution"},
	"T1059.001": {"T1059.001", "Command and Scripting Interpreter: PowerShell", "execution"},
	"T1547.009": {"T1547.009", "Boot or Logon Autostart Execution: Shortcut Modification", "persistence"},
	"T1553.005": {"T1553.005", "Subvert Trust Controls: Mark-of-the-Web Bypass", "defense-evasion"},
	"T1027.006": {"T1027.006", "Obfuscated Files or Information: HTML Smuggling", "defense-evasion"},
	// RaccDrop's `canvas` (payload in PNG pixel values) and `svg` carriers.
	"T1027.003": {"T1027.003", "Obfuscated Files or Information: Steganography", "defense-evasion"},
	"T1598.002": {"T1598.002", "Phishing for Information: Spearphishing Attachment", "reconnaissance"},
	// ── Referenced by the PRETEXT LIBRARY, not by a command mapping ───────────
	// pkg/pretext describes social-engineering pretexts, and a pretext's technique
	// is a property of the STORY, not of a command this toolkit runs — there is no
	// `vishing` subcommand to map. They live here because this catalog is the one
	// technique-name registry the console renders from (/api/attack/catalog), and a
	// second table would be a second place for a name to be wrong. A test in
	// pkg/pretext refuses any library id that is not in here.
	"T1566":     {"T1566", "Phishing", "initial-access"},
	"T1566.003": {"T1566.003", "Phishing: Spearphishing via Service", "initial-access"},
	"T1566.004": {"T1566.004", "Phishing: Spearphishing Voice", "initial-access"},
	"T1598":     {"T1598", "Phishing for Information", "reconnaissance"},
	"T1598.001": {"T1598.001", "Phishing for Information: Spearphishing Service", "reconnaissance"},
	"T1598.003": {"T1598.003", "Phishing for Information: Spearphishing Link", "reconnaissance"},
	"T1598.004": {"T1598.004", "Phishing for Information: Spearphishing Voice", "reconnaissance"},
	"T1656":     {"T1656", "Impersonation", "defense-evasion"},
	"T1621":     {"T1621", "Multi-Factor Authentication Request Generation", "credential-access"},
	"T1219":     {"T1219", "Remote Access Tools", "command-and-control"},
	"T1583.001": {"T1583.001", "Acquire Infrastructure: Domains", "resource-development"},
	"T1585.002": {"T1585.002", "Establish Accounts: Email Accounts", "resource-development"},
	"T1586.002": {"T1586.002", "Compromise Accounts: Email Accounts", "resource-development"},
	"T1589.002": {"T1589.002", "Gather Victim Identity Information: Email Addresses", "reconnaissance"},
	"T1091":     {"T1091", "Replication Through Removable Media", "initial-access"},
	"T1200":     {"T1200", "Hardware Additions", "initial-access"},
	"T1649":     {"T1649", "Steal or Forge Authentication Certificates", "credential-access"},
	"T1003":     {"T1003", "OS Credential Dumping", "credential-access"},
	"T1006":     {"T1006", "Direct Volume Access", "defense-evasion"},
	// Burn tripwires (canary): the armed agent self-detects analysis using the same
	// sandbox/debugger/guardrail techniques an evasive implant uses to decide whether
	// to run — here they decide whether to ALARM. Tagged so the operator's canary bake
	// surfaces in the ATT&CK matrix.
	"T1497.001": {"T1497.001", "Virtualization/Sandbox Evasion: System Checks", "defense-evasion"},
	"T1622":     {"T1622", "Debugger Evasion", "defense-evasion"},
	"T1480.001": {"T1480.001", "Execution Guardrails: Environmental Keying", "defense-evasion"},
	"T1003.002": {"T1003.002", "OS Credential Dumping: Security Account Manager", "credential-access"},
	"T1003.004": {"T1003.004", "OS Credential Dumping: LSA Secrets", "credential-access"},
	"T1003.005": {"T1003.005", "OS Credential Dumping: Cached Domain Credentials", "credential-access"},
	"T1003.003": {"T1003.003", "OS Credential Dumping: NTDS", "credential-access"},
	"T1003.006": {"T1003.006", "OS Credential Dumping: DCSync", "credential-access"},
	"T1558":     {"T1558", "Steal or Forge Kerberos Tickets", "credential-access"},
	"T1558.001": {"T1558.001", "Steal or Forge Kerberos Tickets: Golden Ticket", "credential-access"},
	"T1552.005": {"T1552.005", "Unsecured Credentials: Cloud Instance Metadata API", "credential-access"},
	"T1552.001": {"T1552.001", "Unsecured Credentials: Credentials In Files", "credential-access"},
	"T1539":     {"T1539", "Steal Web Session Cookie", "credential-access"},
	"T1528":     {"T1528", "Steal Application Access Token", "credential-access"},
	"T1555.003": {"T1555.003", "Credentials from Password Stores: Credentials from Web Browsers", "credential-access"},
	"T1555.004": {"T1555.004", "Credentials from Password Stores: Windows Credential Manager", "credential-access"},

	"T1021.002": {"T1021.002", "Remote Services: SMB/Windows Admin Shares", "lateral-movement"},
	"T1569.002": {"T1569.002", "System Services: Service Execution", "execution"},
	"T1021.006": {"T1021.006", "Remote Services: Windows Remote Management", "lateral-movement"},
	"T1550.002": {"T1550.002", "Use Alternate Authentication Material: Pass the Hash", "lateral-movement"},
	"T1550.003": {"T1550.003", "Use Alternate Authentication Material: Pass the Ticket", "lateral-movement"},
	"T1570":     {"T1570", "Lateral Tool Transfer", "lateral-movement"},
	"T1534":     {"T1534", "Internal Spearphishing", "lateral-movement"},

	"T1059": {"T1059", "Command and Scripting Interpreter", "execution"},
	"T1047": {"T1047", "Windows Management Instrumentation", "execution"},

	"T1055": {"T1055", "Process Injection", "defense-evasion"},
	"T1620": {"T1620", "Reflective Code Loading", "defense-evasion"},
	"T1027": {"T1027", "Obfuscated Files or Information", "defense-evasion"},

	// Local privilege escalation: the elevation-control mechanisms (setuid/setgid,
	// sudo), the exploitation of a vulnerable component, escaping a container to
	// its host, and PATH interception of a root-run script.
	"T1548":     {"T1548", "Abuse Elevation Control Mechanism", "privilege-escalation"},
	"T1548.001": {"T1548.001", "Abuse Elevation Control Mechanism: Setuid and Setgid", "privilege-escalation"},
	"T1548.003": {"T1548.003", "Abuse Elevation Control Mechanism: Sudo and Sudo Caching", "privilege-escalation"},
	"T1068":     {"T1068", "Exploitation for Privilege Escalation", "privilege-escalation"},
	"T1611":     {"T1611", "Escape to Host", "privilege-escalation"},
	"T1574.007": {"T1574.007", "Hijack Execution Flow: Path Interception by PATH Environment Variable", "privilege-escalation"},
	// ── DLL hijacking: the classes `dllhunt` enumerates and `phantom` abuses ──
	// pkg/pegraph already emitted T1574.001/.002 in its OWN finding structs,
	// which bypassed this catalogue entirely — so the console could render a
	// technique id it could not name. They are catalogued here now.
	"T1012":     {"T1012", "Query Registry", "discovery"},
	"T1574.001": {"T1574.001", "Hijack Execution Flow: DLL", "persistence"},
	"T1574.002": {"T1574.002", "Hijack Execution Flow: DLL Side-Loading", "persistence"},
	// Dylib hijacking (pkg/persist's dylib-proxy-weak/dylib-proxy-replace
	// catalogue entries, spec 2026-11-05): the macOS analogue of the DLL
	// hijack ids directly above — catalogued for the identical reason,
	// TagPersistInstall refuses to claim a MITRE id this map cannot name,
	// and the persist catalogue already cites T1574.004 for both entries.
	"T1574.004": {"T1574.004", "Hijack Execution Flow: Dylib Hijacking", "persistence"},
	// Shell profile persistence (pkg/persist's bashrc/zshrc catalogue
	// entries): editing a login/interactive shell's own startup file so it
	// runs the payload on every new shell. Catalogued here for the same
	// reason as the DLL-hijack ids above it: TagPersistInstall refuses to
	// claim a MITRE id this map cannot name, and the persist catalogue
	// already cites T1546.004 for both entries.
	"T1546.004": {"T1546.004", "Event Triggered Execution: Unix Shell Configuration Modification", "persistence"},
	"T1546.009": {"T1546.009", "Event Triggered Execution: AppCert DLLs", "persistence"},
	"T1546.010": {"T1546.010", "Event Triggered Execution: AppInit DLLs", "persistence"},
	"T1546.012": {"T1546.012", "Event Triggered Execution: Image File Execution Options Injection", "persistence"},
	// Phantom DLL hollowing is module stomping: the payload is written into a
	// legitimately mapped image rather than into private memory. T1055.012 is
	// the closest honest mapping (the image is hollowed and overwritten in
	// place); T1620 covers the reflective-load half, and T1027.013 the fact
	// that the code never exists as a file the scanner can see.
	"T1055.012": {"T1055.012", "Process Injection: Process Hollowing", "defense-evasion"},
	// Windows token manipulation: the Potato impersonation half accepts a
	// SYSTEM client on a pipe it owns and steals its token (T1134.001), which is
	// the privilege-escalation primitive once a coercion has produced the client.
	"T1134":     {"T1134", "Access Token Manipulation", "privilege-escalation"},
	"T1134.001": {"T1134.001", "Access Token Manipulation: Token Impersonation/Theft", "privilege-escalation"},

	"T1105": {"T1105", "Ingress Tool Transfer", "command-and-control"},
	"T1090": {"T1090", "Proxy", "command-and-control"},
	// The relay transport puts libp2p inside QUIC inside a TURN allocation on a
	// third party's relay, which is Protocol Tunneling in the plainest sense.
	// docs/wiki/Transport-and-Networking.md already makes the same claim for the
	// overlay transport; this is the catalogue entry that claim was missing.
	"T1572":     {"T1572", "Protocol Tunneling", "command-and-control"},
	"T1071":     {"T1071", "Application Layer Protocol", "command-and-control"},
	"T1071.001": {"T1071.001", "Application Layer Protocol: Web Protocols", "command-and-control"},
	// A dead-drop cascade exists precisely so an agent can re-find the mesh when the
	// primary path is gone, which is what T1008 describes.
	"T1008":     {"T1008", "Fallback Channels", "command-and-control"},
	"T1102.001": {"T1102.001", "Web Service: Dead Drop Resolver", "command-and-control"},
	// Man-in-the-browser (pkg/browserhook): the hook rides the victim's live session.
	"T1185":     {"T1185", "Browser Session Hijacking", "collection"},
	"T1059.007": {"T1059.007", "Command and Scripting Interpreter: JavaScript", "execution"},
	"T1102.002": {"T1102.002", "Web Service: Bidirectional Communication", "command-and-control"},

	"T1041":     {"T1041", "Exfiltration Over C2 Channel", "exfiltration"},
	"T1567.002": {"T1567.002", "Exfiltration Over Web Service: Exfiltration to Cloud Storage", "exfiltration"},

	"T1005":     {"T1005", "Data from Local System", "collection"},
	"T1039":     {"T1039", "Data from Network Shared Drive", "collection"},
	"T1113":     {"T1113", "Screen Capture", "collection"},
	"T1115":     {"T1115", "Clipboard Data", "collection"},
	"T1125":     {"T1125", "Video Capture", "collection"},
	"T1074.001": {"T1074.001", "Data Staged: Local Data Staging", "collection"},
	"T1560.001": {"T1560.001", "Archive Collected Data: Archive via Library", "collection"},

	"T1070.004": {"T1070.004", "Indicator Removal: File Deletion", "defense-evasion"},
	"T1562.001": {"T1562.001", "Impair Defenses: Disable or Modify Tools", "defense-evasion"},
	"T1562.006": {"T1562.006", "Impair Defenses: Indicator Blocking", "defense-evasion"},

	"T1505.001": {"T1505.001", "Server Software Component: SQL Stored Procedures", "persistence"},
	"T1053.003": {"T1053.003", "Scheduled Task/Job: Cron", "persistence"},
	"T1053.005": {"T1053.005", "Scheduled Task/Job: Scheduled Task", "persistence"},
	"T1136.002": {"T1136.002", "Create Account: Domain Account", "persistence"},
	"T1547.001": {"T1547.001", "Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder", "persistence"},
	"T1098":     {"T1098", "Account Manipulation", "persistence"},
	"T1543.001": {"T1543.001", "Create or Modify System Process: Launch Agent", "persistence"},
	"T1543.002": {"T1543.002", "Create or Modify System Process: Systemd Service", "persistence"},
	"T1543.003": {"T1543.003", "Create or Modify System Process: Windows Service", "persistence"},
	"T1543.004": {"T1543.004", "Create or Modify System Process: Launch Daemon", "persistence"},
	"T1546.003": {"T1546.003", "Event Triggered Execution: WMI Event Subscription", "persistence"},
	"T1542.003": {"T1542.003", "Pre-OS Boot: Bootkit", "persistence"},
	"T1014":     {"T1014", "Rootkit", "defense-evasion"},

	"T1553.001": {"T1553.001", "Subvert Trust Controls: Gatekeeper Bypass", "defense-evasion"},

	"T1176.002": {"T1176.002", "Software Extensions: IDE Extensions", "persistence"},
}

// baseMap maps a command's first token to the technique IDs it exercises.
// Aliases (rs/bh) share their canonical command's entry.
var baseMap = map[string][]string{
	// Host situational-awareness / discovery peer commands. `info` reports the
	// host profile (T1082) plus the current user + privilege level (T1033).
	"info": {"T1082", "T1033"},
	// Controller-side Initial Access weaponizer (ExcelCoon forced-auth .xlsx).
	// Not a peer command — this token is here so the operator's build action is
	// TTP-tagged in the engagement audit and surfaces in the ATT&CK matrix.
	"excelcoon": {"T1187", "T1566.001", "T1204.002", "T1557.001", "T1598.002"},
	// Additional controller-side Initial Access weaponizers (also web-UI, not peer
	// commands): weaponized .lnk, MOTW-bypass ISO container, ClickFix paste-and-run
	// lure, and the Browser-in-the-Browser builder. Tokens match the audit-event
	// labels so the build action is TTP-tagged and surfaces in the ATT&CK matrix.
	"lnkweapon": {"T1204.002", "T1547.009", "T1059.001"},
	"isoweapon": {"T1553.005", "T1204.002", "T1027"},
	"clickfix":  {"T1204.004", "T1059.001", "T1566.002"},
	// Browser-in-the-Browser: a fake OS browser window whose URL bar shows the
	// legitimate domain. T1056.003 is the credential capture (web portal), T1036.005
	// the match-legitimate-name/location masquerade the whole trick rests on.
	"bitb": {"T1566.002", "T1056.003", "T1036.005", "T1204.001"},
	// HTML smuggling now lives ONLY in the RaccDrop tool page (static/raccdrop.html,
	// /tools/raccdrop) — it is a strict superset of the removed pkg/webweapon.Smuggle
	// (AES on top of rolling XOR, chunked embedding). The token moved with the
	// capability so T1027.006 keeps a truthful source in the matrix; note that
	// RaccDrop builds client-side in the tool page, so there is no server-side audit
	// event to tag — the mapping exists for the coverage matrix, not for an event.
	// T1027.003 covers the `canvas` (payload written into PNG pixel values, read back
	// client-side through a canvas) and `svg` carriers — steganography the tool has
	// always performed but never claimed. T1608.001 covers the REMOTE carrier mode,
	// where the payload bytes are published on a third party's host and the delivered
	// HTML only references them.
	"raccdrop": {"T1027.006", "T1027.003", "T1204.002", "T1105", "T1608.001"},
	// Weaponized iCalendar (.ics) invite abusing Outlook/Gmail auto-calendar
	// processing: a spoofed meeting request plants a trusted-looking event with a
	// clickable link, ideally delivered from a compromised internal mailbox.
	"icalweapon": {"T1566.001", "T1566.002", "T1534", "T1598.002"},
	// Controller-side VS Code extension weaponizer (pkg/vscodeext, built via
	// controller/ + pkg/vscodeext/iameta) — also not a peer command. T1176.002
	// is the IDE-extension persistence row; T1204.001 is the victim opening the
	// vscode:// install lure this builder produces.
	"vscodeext": {"T1176.002", "T1204.001"},
	// Burn tripwires (canary) — controller-side bake action, not a peer command.
	// The armed agent self-detects analysis via sandbox system checks, debugger
	// detection, and environmental-keying guardrails; token here so the bake is
	// TTP-tagged in the audit and shows in the ATT&CK matrix.
	"canary": {"T1497.001", "T1622", "T1480.001"},
	"ps":     {"T1057"},
	"env":    {"T1082"},
	"ls":     {"T1083"},
	"pwd":    {"T1083"},
	// `cron` is the shortcut for `persist cron` — same TTP. persist's own
	// install/remove/reconfigure/discover/verify-callback verbs are tagged
	// console-side from the catalogue (TagPersistInstall), not from this
	// map or from scanning the command line.
	"cron":     {"T1053.003"},
	"download": {"T1005"},
	// macOS security-posture recon (security software / trust controls).
	"security":   {"T1518.001"},
	"gatekeeper": {"T1553.001"},
	// `gopacket` / `gp` is NOT a packet sniffer despite the name — it is a runner for the
	// impacket-go tool family (`gopacket secretsdump …` → the `gopacket-secretsdump`
	// binary). It was mapped to T1040 "Network Sniffing", which no subtool performs. The
	// technique comes from the SUBTOOL, so it is resolved in gopacketSubs below and the
	// bare runner carries no technique of its own.

	// Busybox-BOF (`bf-*`) equivalents run the named tool ON the target, so they
	// carry the same discovery/transfer/persistence semantics as the shell tool.
	"bf-ps":       {"T1057"},
	"bf-id":       {"T1033"},
	"bf-whoami":   {"T1033"},
	"bf-uname":    {"T1082"},
	"bf-env":      {"T1082"},
	"bf-ls":       {"T1083"},
	"bf-find":     {"T1083"},
	"bf-pwd":      {"T1083"},
	"bf-ifconfig": {"T1016"},
	"bf-ip":       {"T1016"},
	"bf-arp":      {"T1016"},
	"bf-netstat":  {"T1049"},
	"bf-ss":       {"T1049"},
	"bf-nslookup": {"T1018"},
	"bf-ping":     {"T1018"},
	"bf-wget":     {"T1105"},
	"bf-curl":     {"T1105"},
	"bf-crontab":  {"T1053.003"},

	"scan":  {"T1046", "T1018"},
	"recon": {"T1135", "T1018", "T1518.001"},
	// Controller-side Recon attack-surface tooling (web-UI, not a peer command):
	// the baddns subdomain-takeover / dangling-DNS sweep. DNS reconnaissance that
	// surfaces hijackable victim infrastructure (dangling CNAME/NS/MX/SPF).
	"baddns": {"T1590.002", "T1584.001"},
	// Controller-side Recon screenshotter (Tools ▾ → Recon → Screenshots): shells
	// out to gowitness to render target-owned websites. The audit action starts
	// with "gowitness", so the operator's screenshot runs get TTP-tagged and
	// surface in the ATT&CK coverage matrix (reconnaissance of victim web assets).
	"gowitness":  {"T1594"},
	"ldap":       {"T1087.002", "T1558.003", "T1558.004", "T1482", "T1069.002"},
	"bloodhound": {"T1087.002", "T1069.002", "T1482"},
	"bh":         {"T1087.002", "T1069.002", "T1482"},
	"spray":      {"T1110.003"},
	"winrm":      {"T1021.006", "T1059", "T1550.002", "T1550.003"}, // NTLM PtH + Kerberos overpass-the-hash (pkg/ntlmv2, pkg/krbauth) and ccache pass-the-ticket
	// Internal spear-phishing: mail a target as the compromised user via the
	// victim org's own relay (spearphish/SMTP) or Outlook COM (outlook-send).
	"spearphish":   {"T1534"},
	"outlook-send": {"T1534"},
	// ESP bootloader staging: pre-OS-boot persistence (Bootkit), and the delivered
	// payload typically chains a kernel rootkit for stealth.
	"bootstage": {"T1542.003", "T1014"},
	// External Teams phishing: operator-side delivery of a link/attachment to an
	// external target over the Microsoft Teams messaging channel (Graph API).
	"teamsphish": {"T1566.001", "T1566.002", "T1078.004"},
	"wql":        {"T1047", "T1082", "T1518.001"},
	"relayscan":  {"T1046", "T1590"},
	"rs":         {"T1046", "T1590"},
	"relay":      {"T1557.001", "T1550.002", "T1187", "T1649", "T1098"},
	// harvest spans OS credential dumping (SILPH SAM/LSA/DCC2) AND the
	// commodity-infostealer emulation profile (browser/wallets/tokens/file-sweep
	// + burst archive). All techniques the command CAN exercise are listed.
	"harvest": {
		"T1003.002", "T1003.004", "T1003.005", // SILPH SAM / LSA / DCC2
		"T1555.003", "T1555.004", "T1539", // browser creds / Windows Credential Manager (DPAPI) / session cookies
		"T1552.001",              // credentials in files (wallets/file-sweep)
		"T1528",                  // chat/app session tokens
		"T1005",                  // data from local system
		"T1074.001", "T1560.001", // burst-exfil: local staging + archive-via-library
	},
	"netshare-search": {"T1135", "T1039"},
	"vmloot":          {"T1006", "T1003.002", "T1003.004", "T1003.005", "T1555.004", "T1039", "T1005"},
	"netshare":        {"T1135", "T1039"},
	// smb is the stateful SMB client: admin-share access, network-share reads,
	// share enumeration, and lateral tool transfer (put).
	"smb": {"T1021.002", "T1039", "T1135", "T1570"},
	// netintel is a passive capture collector: it opens a raw socket and reads
	// LLDP/CDP/DTP/802.1Q/802.1X/ARP/DNS off the wire. T1040 is therefore a
	// LITERAL description of what it does, not a guess from the package name —
	// contrast the `gopacket` mis-tag recorded in the OpSec/Honesty wiki page,
	// where T1040 was applied to a command that performs no sniffing at all. The
	// paired rule (detection/sigma/passive_netintel_afpacket.yml) has always been
	// tagged attack.t1040; this closes the gap on the mapping side.
	"netintel": {"T1040", "T1016", "T1049"},
	// ringreaper drives host recon through io_uring: system info, file/dir and
	// process discovery, network connections, and (killbpf) impair-defenses.
	"ringreaper": {"T1082", "T1083", "T1057", "T1049", "T1562.001"},
	// privesc enumerates LOCAL escalation vectors and can drive the runnable ones:
	// setuid/setgid abuse (T1548.001), sudo rules (T1548.003), exploitation for
	// privilege escalation (T1068, the kernel/package CVEs), container escape
	// (T1611, docker/lxd/cgroup), and PATH interception of root-run scripts
	// (T1574.007). The scan itself is also local discovery (T1082/T1033).
	"privesc": {"T1548", "T1548.001", "T1548.003", "T1068", "T1611", "T1574.007", "T1082", "T1033"},
	// DLL-hijack hunting is RECONNAISSANCE of the hijack surface, so the
	// techniques tagged are the ones a hijack found here would exercise — plus
	// the file/registry discovery the enumeration itself performs. --verify-load
	// writes a probe DLL transiently, which is why T1574.001 is tagged on the
	// bare command rather than only on a subtool.
	"dllhunt": {"T1574.001", "T1574.002", "T1574.007", "T1546.009", "T1546.010", "T1083", "T1012"},
	// Phantom DLL hollowing (bof-src/phantom, via the `bof` command). Tagged on
	// the token the audit event carries so the operator's run surfaces in the
	// ATT&CK matrix.
	"phantom": {"T1055.012", "T1620", "T1027"},
	// getsystem is the Windows Potato IMPERSONATION half: it owns a named pipe
	// and steals the token of a SYSTEM client that an EXTERNAL coercion connected
	// to it (T1134.001 token impersonation/theft), turning that coercion into
	// local privilege escalation (T1068). `detect` is local host/user discovery
	// (T1082/T1033). The coercion step itself is not shipped in-tree and so is
	// deliberately NOT mapped here.
	"getsystem": {"T1134", "T1134.001", "T1068", "T1082", "T1033"},
	// intercept hooks in-process TLS (SSL_read/write) via an on-demand LD_PRELOAD
	// capture lib: plaintext AiTM inside the TLS boundary + API hooking + sniffing.
	"intercept": {"T1557", "T1056.004", "T1040"},
	"proxy":     {"T1557", "T1071.001", "T1040"},
	// logtap streams host telemetry (ETW/Unified-Logging/journald) up to the
	// operator, where creds/hashes/secrets-in-files are marked out of it.
	"logtap": {"T1654", "T1005", "T1552.001"},
	"cloud":  {"T1552.005", "T1580"},
	// Publishing a bootstrap dead-drop IS the resolver half of T1102; with --image the
	// payload additionally hides in an image's pixel structure (T1027.003).
	"deaddrop-encode": {"T1102.001", "T1027.003", "T1008"},
	// The hook runs JS in a victim's browser and rides its authenticated session;
	// `mirror` reaches pages behind a cookie the operator never reads.
	"hook":  {"T1185", "T1059.007", "T1539"},
	"lots":  {"T1102.002", "T1071.001"},
	"teams": {"T1102.002", "T1071", "T1005"},
	// retime reshapes the live HTTPS beacon cadence — C2 over web protocols.
	"retime": {"T1071.001"},
	// reident hot-swaps the live HTTPS beacon HTTP identity (UA/JA3/headers) —
	// malleable C2 over web protocols.
	"reident":  {"T1071.001"},
	"discover": {"T1018"},
	"run":      {"T1059"},
	// BOF loaders run object code IN-MEMORY inside the beacon's own process —
	// that is Reflective Code Loading (T1620), not Process Injection. `run --bof`
	// additionally has a shell-less DirectExec fallback → T1059. This mirrors the
	// paired-detection split: bof_loader_linux.yml / direct_exec_bof.yml tag
	// T1620[/T1059], while T1055 is reserved for the BOFs that inject into a
	// REMOTE process (poolparty / threadless, below → bof_process_injection.yml).
	// The capability module plane fetches a signed module from the operator and
	// runs it as a short-lived child (pkg/capmod). T1105 is the delivery: the
	// module is a tool transferred to an already-compromised host, over the
	// mesh rather than out of the binary.
	//
	// T1620 is the LINUX half only, and the asymmetry is worth the line: that
	// runner puts the image in a memfd and execs /proc/self/fd/3, so the code
	// never touches the filesystem. The Windows runner has no memfd equivalent
	// and writes %TEMP%\capmod-<rand>\module.exe before exec, which is an
	// ordinary file execution and not a reflective load at all. One key cannot
	// express that split, so it carries the union and the detection pair is
	// where the platforms separate: capmod_memfd_exec_linux.yml for T1620,
	// capmod_sidecar_execution.yml for the staged-file path.
	//
	// Deliberately NOT tagged: T1027.013 for the sealed envelope. The seal
	// protects a blob in transit and in a memory-only cache, and tagging
	// encrypted-file would claim an at-rest evasion the plane does not
	// perform — there is no file on disk to encode on Linux, and on Windows
	// what lands on disk is the DECRYPTED module.
	"capmod": {"T1105", "T1620"},

	"bof":               {"T1059", "T1620"},
	"busybof":           {"T1620"},
	"vncbof":            {"T1620"},
	"sleepmask":         {"T1027"},
	"poolparty":         {"T1055"},
	"threadless":        {"T1055"},
	"threadless-inject": {"T1055"},
	// In-tree evasion BOFs (bof-src/), armory-delivered like poolparty: dllparty is
	// the REMOTE thread-pool TP_DIRECT DLL injection (the variant poolexec leaves as
	// a pointer); proxyload hides a sensitive call behind an ntdll!TppWorkerThread
	// stack to defeat ETW-TI stack tracing (T1055 + T1562.006 Indicator Blocking).
	"dllparty":  {"T1055"},
	"proxyload": {"T1055", "T1562.006"},
	"upload":    {"T1105"},
	// Out-of-band file exfiltration: PUT a target file to an operator "drop"
	// (egress drop-sink → T1041 Exfil Over C2; a presigned cloud-bucket URL →
	// T1567.002 Exfil to Cloud Storage). Mesh-independent by design; mirrored by
	// the cross-platform httpdrop BOF.
	"exfil":          {"T1041", "T1567.002"},
	"deploy":         {"T1570", "T1105"},
	"socks":          {"T1090"},
	"kill-switch":    {"T1070.004"},
	"amsi-patch":     {"T1562.001"},
	"amsi":           {"T1562.001"},
	"etw-blind":      {"T1562.001", "T1562.006"},
	"etw":            {"T1562.001", "T1562.006"},
	"kerbeus":        {"T1558.003"},
	"mssqlbof":       {"T1059", "T1505.001"},
	"mssql":          {"T1059", "T1505.001"},
	"cookie-monster": {"T1539", "T1555.003"},
	"edge-dumper":    {"T1555.003", "T1003"},
	"screenshot":     {"T1113"},
	"clipboard":      {"T1115"},
	"webcam":         {"T1125"},
}

// dispatcherSubs maps a RUNNER command to the technique(s) each of its subtools performs.
//
// Some commands are not a technique themselves — they dispatch to a named tool, and the
// tool is the technique. `gopacket secretsdump` dumps credentials; `gopacket wmiexec`
// executes over WMI; the bare `gopacket` only prints usage. Mapping the runner to one ID
// is necessarily wrong for every other subtool, which is exactly what had happened: it
// carried T1040 "Network Sniffing" — a technique NO subtool performs, presumably read off
// the gopacket name (the upstream packet library) rather than what the command does.
//
// Resolution is an EXACT match on the second word, not a substring scan over
// the whole command line: a subtool name is a precise token, and `getST`
// must not match `getSTsomething`.
//
// NOT every runner belongs here. `nxc`/`netexec`/`crackmapexec` stay on the
// intentionally-unmapped allowlist, because their second word is only a PROTOCOL (`nxc
// smb`) — the technique comes from the module flag that follows (`--sam`, `-M
// spider_plus`), so the protocol alone would be a guess. gopacket's second word IS the
// tool, so it is determinable.
var dispatcherSubs = map[string]map[string][]string{
	// impacket-go, run on the operator host with an auto-injected -proxy flag.
	// Subtool list mirrors subcommandTable in controller/complete_flags.go.
	"gopacket": {
		// Dumps SAM + LSA from a remote host, NTDS from a DC, and can do it over the
		// replication protocol (DCSync) rather than touching disk — all three are in
		// scope depending on the target, so all three are reported.
		"secretsdump": {"T1003.002", "T1003.003", "T1003.006"},
		"getuserspns": {"T1558.003"},
		"getadusers":  {"T1087.002"},
		// Enumerates computer objects, i.e. remote systems in the domain.
		"getadcomputers": {"T1018"},
		// Delegation enumeration has no technique of its own in ATT&CK; it is account
		// discovery with a particular filter, so it is reported as that rather than
		// stretched onto an abuse technique the tool does not perform.
		"finddelegation": {"T1087.002"},
		"smbclient":      {"T1021.002"},
		// smbexec/psexec write a service that runs the command over the admin share.
		"smbexec": {"T1021.002", "T1569.002"},
		"psexec":  {"T1021.002", "T1569.002"},
		"wmiexec": {"T1047"},
		"atexec":  {"T1053.005"},
		// Relays coerced authentication; the same technique set as the `relay` command.
		"ntlmrelayx": {"T1557.001", "T1550.002"},
		// Forges a TGT from the krbtgt hash.
		"ticketer": {"T1558.001"},
		// Requests a TGT with supplied credentials/hash.
		"gettgt": {"T1558"},
		// S4U2Self/S4U2Proxy service ticket, then used as alternate auth material.
		"getst": {"T1550.003"},
		// Adds a machine account (the classic RBCD / shadow-credentials prerequisite).
		"addcomputer": {"T1136.002"},
		// Writes msDS-AllowedToActOnBehalfOfOtherIdentity / object DACLs.
		"rbcd":     {"T1098"},
		"dacledit": {"T1098"},
	},

	// `rly` is a dispatcher for the same reason gopacket is, with the roles
	// reversed: its second word is a SUBCOMMAND rather than a tool, and only one
	// of the four is a technique. `rly deliver` puts a relay-capable sibling kit
	// on the host and runs it; `rly status` and `rly close` read and stop what it
	// started; `rly step` is the controller-side guided surface, four recorded
	// operator decisions that dispatch one read-only `info` and change nothing.
	// A single base mapping would claim `rly close` transfers a tool and tunnels
	// a protocol, and would claim the same of a wizard — which is the exact
	// misreading dispatcherSubs was added to fix. So status, close and step are
	// deliberately ABSENT from this table and resolve to nothing, and
	// pkg/attack's tests assert that they do.
	"rly": {
		// T1105, because the kit arrives from the operator onto the host and is
		// executed there. T1620, because on Linux it is executed from an
		// anonymous in-memory inode and never from a file — the same claim
		// `bof`/`busybof` make, and like theirs it is platform-specific and the
		// honest reading is "this command CAN do this". T1572 and T1090 for what
		// the delivered sibling then IS: libp2p inside QUIC inside a TURN
		// allocation, with a third party's relay as the hop point. The last two
		// are tagged on `deliver` and not on the transport because `deliver` is
		// the operator ACTION that brings that channel into existence on a host
		// that did not have one.
		"deliver": {"T1105", "T1620", "T1572", "T1090"},
	},
}

// dispatcherAliases maps a runner's alias to its canonical name, so the subtool table is
// written once. baseMap duplicates its alias entries, which is fine for a two-ID line but
// would mean maintaining an 18-entry table twice.
var dispatcherAliases = map[string]string{"gp": "gopacket"}

// dispatcherFor resolves a command word to its subtool table, following aliases.
func dispatcherFor(base string) map[string][]string {
	if canon, ok := dispatcherAliases[base]; ok {
		base = canon
	}
	return dispatcherSubs[base]
}

// SubtoolIDs returns the subtool→technique table for a dispatcher command, or nil when the
// command is not a dispatcher. Exported so the controller's coverage tripwire can hold a
// dispatcher to a stricter standard than the bare command name: every subtool it offers
// must resolve, instead of the runner being waved through on an allowlist.
func SubtoolIDs(command string) map[string][]string {
	return dispatcherFor(strings.ToLower(strings.TrimSpace(command)))
}

// IDs returns the MITRE ATT&CK technique IDs a command maps to, or nil if the
// command has no known mapping. Input is the (possibly redacted) command line;
// only the first token is inspected (and, for a dispatcher, the second), so
// redaction of secret arguments does not affect the result.
//
// persist deliberately has no baseMap entry and no command-line sub-mapping
// (the retired persistSubs used to scan for one): a bare `persist` is a
// feasibility probe and must not claim a technique, and persist's
// install/remove/reconfigure/discover/verify-callback verbs are tagged
// console-side instead, straight from the catalogue's Technique.MITRE via
// TagPersistInstall — the catalogue is in hand there, and persistSubs's own
// keyword scan would silently stop matching anyway once command lines become
// `persist apply --exec=<key>` with family-level executor keys (Ruling R64).
func IDs(command string) []string {
	fields := strings.Fields(strings.ToLower(command))
	if len(fields) == 0 {
		return nil
	}
	base := fields[0]

	var ids []string
	ids = append(ids, baseMap[base]...)

	// A dispatcher's technique comes from its subtool, not from the runner.
	if subs := dispatcherFor(base); subs != nil && len(fields) > 1 {
		ids = append(ids, subs[strings.ToLower(fields[1])]...)
	}

	return dedup(ids)
}

// Techniques resolves IDs(command) to full Technique records (ID, name,
// tactic), skipping any ID missing from the catalog.
func Techniques(command string) []Technique {
	ids := IDs(command)
	out := make([]Technique, 0, len(ids))
	for _, id := range ids {
		if t, ok := catalog[id]; ok {
			out = append(out, t)
		}
	}
	return out
}

// Catalog returns every technique the mapper can emit, ID-sorted, for the UI
// (badge tooltips + a TTP legend).
func Catalog() []Technique {
	out := make([]Technique, 0, len(catalog))
	for _, t := range catalog {
		out = append(out, t)
	}
	// simple insertion sort by ID (small, fixed catalog)
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j-1].ID > out[j].ID; j-- {
			out[j-1], out[j] = out[j], out[j-1]
		}
	}
	return out
}

// Lookup returns the Technique for an ID and whether it is known.
func Lookup(id string) (Technique, bool) {
	t, ok := catalog[id]
	return t, ok
}

// TagPersistInstall validates and deduplicates the MITRE ATT&CK technique
// IDs a pkg/persist catalogue entry declares (Technique.MITRE), so an
// install/remove/reconfigure/discover/verify-callback audit event can be
// tagged straight from the catalogue the console already has in hand,
// instead of re-deriving a mapping by scanning the command line the way the
// now-retired persistSubs did (Ruling R64).
//
// techniqueID identifies which catalogue entry mitre came from (e.g.
// "systemd-user") and is required: a caller with no resolved catalogue
// entry has nothing to vouch for the list, and an empty techniqueID is
// exactly that signal, so the result is nil rather than a trust-me
// pass-through of whatever was handed in.
//
// Every id in mitre is also checked against this package's own catalog —
// deliberately, not a rubber stamp: the DLL-hijack ids pkg/pegraph used to
// emit on its own (see the comment above the T1574.001 catalog entry)
// bypassed this catalogue entirely, so the console could render a
// technique id it could not name. An id this catalog does not recognise is
// dropped rather than claimed. The result is deduplicated because several
// catalogue entries can cite the same technique (systemd-user and
// systemd-system both cite T1543.002; bashrc and zshrc both cite
// T1546.004).
//
// This takes plain MITRE id strings, not a persist.Technique, so pkg/attack
// never has to import pkg/persist to call it: persist's catalogue is
// console-side by construction (pkg/persist/technique.go's own doc), and
// staying stdlib-only here keeps pkg/audit free to import this package
// without acquiring that dependency by extension.
func TagPersistInstall(techniqueID string, mitre []string) []string {
	if strings.TrimSpace(techniqueID) == "" {
		return nil
	}
	var ids []string
	for _, id := range mitre {
		if _, ok := catalog[id]; ok {
			ids = append(ids, id)
		}
	}
	return dedup(ids)
}

func dedup(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(in))
	out := in[:0]
	for _, v := range in {
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}
