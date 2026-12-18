package armory

import (
	"fmt"
	"strings"
)

// SourceCatalog is a curated, REFERENCE-ONLY provider: it describes known
// external offensive BOFs (author, source repo, license, platform, entry args,
// paired detection) so they show up in `armory list` and can be grouped by
// category — but it ships NO bytes. Fetch() deliberately fails with an
// actionable message telling the operator to build the object from source and
// drop it into the local armory (~/.raccoons/bofs), which the LocalProvider then
// serves. This keeps unverifiable third-party binaries out of the repo while
// still cataloguing the tradecraft and how to obtain it. All catalog objects
// live ON THE CONTROLLER (LocalProvider) and are loaded on demand onto the
// selected peer via `armory exec`/`push`/`run`.
const SourceCatalog Source = "catalog"

// CatalogEntry augments an armory Entry with the reference metadata an operator
// needs to obtain and run a third-party BOF we do not vendor.
type CatalogEntry struct {
	Entry
	Category   string // e.g. "browser-attacks" — the grouping surfaced in the UI
	Repo       string // upstream source repository
	License    string // upstream license (informs whether it MAY be vendored)
	ObjectName string // filename the operator should drop into ~/.raccoons/bofs
	Usage      string // one-line invocation hint
	Detection  string // paired detection reference (Sigma rule / notes)
	Notes      string // honest caveats (platform, ABE version, elevation, etc.)
	Tooling    bool   // true = a BOF-development scaffold, NOT a runnable object
}

// Categories — the groupings surfaced in the UI and `armory list <category>`.
const (
	CategoryBrowserAttacks       = "browser-attacks"
	CategoryProcessInjection     = "process-injection"
	CategoryKerberos             = "kerberos"
	CategorySurveillance         = "surveillance"
	CategoryDatabase             = "database-attacks"
	CategorySituationalAwareness = "situational-awareness"
	CategoryBofTooling           = "bof-tooling"
	// CategoryPrivilegeEscalation holds the COERCION side of the Windows
	// "Potato" attacks — the tools that make a SYSTEM service authenticate to a
	// named pipe. raccoons-den ships only the IMPERSONATION half in-tree
	// (`getsystem`, pkg/bof/potatobof); these are references for the other half.
	CategoryPrivilegeEscalation = "privilege-escalation"
)

// Every entry below is a Windows COFF BOF (loads on a Windows rascal via
// loader_windows.go, native) — none run on the arm64/CGO_ENABLED=0 Linux demo
// (documented loader gap). Objects are NOT vendored: License informs whether an
// operator MAY vendor with attribution; "none/unstated" means all-rights-
// reserved by default → do NOT redistribute, build from source. ObjectName is
// the conventional drop filename; where upstream does not fix a name it is noted
// in Notes.

// ── Browser Attacks ──────────────────────────────────────────────────────────
//
// SilentChrome is intentionally NOT listed as a fetchable object: it has no
// license (cannot be vendored) and its technique is already reimplemented in
// pkg/tunnel (see `tunnel deploy ... real`). It appears in docs, not the catalog.
var browserAttacksCatalog = []CatalogEntry{
	{
		Entry: Entry{
			Name:        "cookie-monster",
			Description: "Dump Chrome/Edge/Firefox cookies + Login Data; App-Bound-Encryption key decrypt (v127+), webkit masterkey, handle-dup, fileless",
			Author:      "KingOfTheNOPs",
			Source:      SourceCatalog,
			Arch:        ArchX64,
			OS:          OSWindows,
			Format:      FormatCOFF,
			EntryPoint:  "go",
			Tags:        []string{CategoryBrowserAttacks, "credential-access", "cookies", "abe", "windows"},
		},
		Category:   CategoryBrowserAttacks,
		Repo:       "https://github.com/KingOfTheNOPs/cookie-monster",
		License:    "GPL-3.0",
		ObjectName: "cookie-monster.x64.o",
		Usage:      "armory exec cookie-monster --chrome  (then decrypt the pulled DBs offline with the repo's Python)",
		Detection:  "detection/sigma/browser_cookie_theft.yml",
		Notes:      "Windows/x64 only. ABE key decrypt needs Chrome/Edge v127+. Does NOT use CDP/headless. GPL-3.0 → MAY be vendored with attribution; not committed here (operator supplies the compiled object).",
	},
	{
		Entry: Entry{
			Name:        "edge-dumper",
			Description: "Scan live msedge.exe process memory for plaintext URL/username/password triplets",
			Author:      "AlexLinov",
			Source:      SourceCatalog,
			Arch:        ArchX64,
			OS:          OSWindows,
			Format:      FormatCOFF,
			EntryPoint:  "go",
			Tags:        []string{CategoryBrowserAttacks, "credential-access", "process-memory", "edge", "windows"},
		},
		Category:   CategoryBrowserAttacks,
		Repo:       "https://github.com/AlexLinov/Edge-Dumper",
		License:    "MIT",
		ObjectName: "edgedump.x64.o",
		Usage:      "armory exec edge-dumper  (no args; dumps creds found in msedge.exe memory)",
		Detection:  "detection/sigma/browser_process_memory_scan.yml",
		Notes:      "Windows/x64 only. Same-user context dumps the current user's Edge; elevation reaches other sessions (impactful on RDS/VDI). No DPAPI/ABE/CDP — pure process-memory scan. MIT → MAY be vendored with attribution; not committed here.",
	},
}

// ── Process Injection ────────────────────────────────────────────────────────
var processInjectionCatalog = []CatalogEntry{
	{
		Entry: Entry{
			Name:        "threadless-inject",
			Description: "Threadless process injection: hook an export in a remote process to gain shellcode execution without spawning a new remote thread",
			Author:      "iilegacyyii",
			Source:      SourceCatalog,
			Arch:        ArchX64,
			OS:          OSWindows,
			Format:      FormatCOFF,
			EntryPoint:  "go",
			Tags:        []string{CategoryProcessInjection, "injection", "evasion", "windows"},
		},
		Category:   CategoryProcessInjection,
		Repo:       "https://github.com/iilegacyyii/ThreadlessInject-BOF",
		License:    "MIT",
		ObjectName: "threadless-inject.x64.o",
		Usage:      "armory exec threadless-inject <pid> <dll> <export-func> <shellcode-path>",
		Detection:  "detection/sigma/bof_process_injection.yml",
		Notes:      "Windows/x64. Upstream fixes no object filename — build from source and drop as threadless-inject.x64.o. Writes remote memory + patches an export prologue (no CreateRemoteThread/QueueUserAPC). MIT → MAY be vendored with attribution.",
	},
	{
		Entry: Entry{
			Name:        "poolparty",
			Description: "PoolParty injection: queue shellcode onto a remote process's Windows thread pool (5 variants: TP_IO/TP_ALPC/TP_JOB/TP_DIRECT/TP_TIMER) — no CreateRemoteThread/APC",
			Author:      "0xEr3bus",
			Source:      SourceCatalog,
			Arch:        ArchX64,
			OS:          OSWindows,
			Format:      FormatCOFF,
			EntryPoint:  "go",
			Tags:        []string{CategoryProcessInjection, "injection", "threadpool", "evasion", "windows"},
		},
		Category:   CategoryProcessInjection,
		Repo:       "https://github.com/0xEr3bus/PoolPartyBof",
		License:    "none/unstated",
		ObjectName: "PoolPartyBof.x64.o",
		Usage:      "armory exec poolparty <pid> <shellcode-path> <variant 1-5>",
		Detection:  "detection/sigma/poolparty_injection.yml",
		Notes:      "Windows/x64. No upstream license (all-rights-reserved by default) → do NOT vendor; build from source. Thread-pool insertion evades CreateRemoteThread/APC-based detections — the paired rule anchors on the remote worker-factory handle + private-RWX callback instead. The verifiable LOCAL counterpart (thread-pool exec, no remote injection) ships in-tree as bof-src/poolexec.",
	},
}

// ── Kerberos ─────────────────────────────────────────────────────────────────
var kerberosCatalog = []CatalogEntry{
	{
		Entry: Entry{
			Name:        "kerbeus",
			Description: "Kerberos abuse toolkit (Rubeus features as BOFs): asktgt/asktgs/s4u/kerberoasting/asreproasting/ptt/renew/tgtdeleg/changepw/hash/describe/klist/purge",
			Author:      "RalfHacker",
			Source:      SourceCatalog,
			Arch:        ArchX64,
			OS:          OSWindows,
			Format:      FormatCOFF,
			EntryPoint:  "go",
			Tags:        []string{CategoryKerberos, "credential-access", "ticket", "roasting", "windows"},
		},
		Category:   CategoryKerberos,
		Repo:       "https://github.com/RalfHacker/Kerbeus-BOF",
		License:    "none/unstated",
		ObjectName: "krb_asktgt.x64.o (multi-object kit — one object per command)",
		Usage:      "armory exec krb_asktgt /user:U /domain:D /rc4:HASH   (also krb_kerberoasting, krb_asreproasting, krb_s4u, krb_tgtdeleg, …)",
		Detection:  "detection/sigma/kerberos_abuse_bof.yml",
		Notes:      "Windows. Multi-object kit: build the per-command objects you need (subdirs asktgt/asktgs/s4u/kerberoasting/…) and drop each krb_*.x64.o. No upstream license → do NOT vendor. Kerberoasting/AS-REP roasting emit KDC 4769/4768; see paired rule.",
	},
}

// ── Surveillance / Collection ────────────────────────────────────────────────
var surveillanceCatalog = []CatalogEntry{
	{
		Entry: Entry{
			Name:        "screenshot-bof",
			Description: "In-memory screenshot capture via WinAPI (no fork&run), JPEG-compressed in memory; optional per-PID window, grayscale, quality/scale",
			Author:      "CodeXTF2",
			Source:      SourceCatalog,
			Arch:        ArchX64,
			OS:          OSWindows,
			Format:      FormatCOFF,
			EntryPoint:  "go",
			Tags:        []string{CategorySurveillance, "collection", "screenshot", "windows"},
		},
		Category:   CategorySurveillance,
		Repo:       "https://github.com/CodeXTF2/ScreenshotBOF",
		License:    "MIT",
		ObjectName: "screenshot.x64.o",
		Usage:      "armory exec screenshot-bof <outfile> <save 0/1/2> <pid|0> <gray 0/1> <quality 0-100> <scale 0-100>",
		Detection:  "detection/sigma/screen_webcam_capture.yml",
		Notes:      "Windows. Uses benign GDI/WinAPI (no evasion by design) — inherently low-signal, see rule caveats. Upstream fixes no object filename; drop as screenshot.x64.o. MIT → MAY be vendored with attribution.",
	},
	{
		Entry: Entry{
			Name:        "webcam-bof",
			Description: "Capture a still image from the host webcam via Windows Media Foundation, JPEG in memory",
			Author:      "CodeXTF2",
			Source:      SourceCatalog,
			Arch:        ArchX64,
			OS:          OSWindows,
			Format:      FormatCOFF,
			EntryPoint:  "go",
			Tags:        []string{CategorySurveillance, "collection", "webcam", "windows"},
		},
		Category:   CategorySurveillance,
		Repo:       "https://github.com/CodeXTF2/WebcamBOF",
		License:    "MIT",
		ObjectName: "WebcamBOF.x64.obj (+ entry.x64.obj)",
		Usage:      "armory exec webcam-bof <outfile> <save 0/1/2>",
		Detection:  "detection/sigma/screen_webcam_capture.yml",
		Notes:      "Windows x86/x64. Uses Media Foundation (mfapi); requires a webcam device present. MIT → MAY be vendored with attribution.",
	},
}

// ── Database attacks ─────────────────────────────────────────────────────────
var databaseCatalog = []CatalogEntry{
	{
		Entry: Entry{
			Name:        "mssqlbof",
			Description: "Native TDS 7.4 SQL Server attack BOF (no ODBC/PowerShell): SPN find, info, query, xp_cmdshell exec, impersonate, privesc, linked-server chain; SSPI/NTLM/SQL auth",
			Author:      "MazX0p",
			Source:      SourceCatalog,
			Arch:        ArchX64,
			OS:          OSWindows,
			Format:      FormatCOFF,
			EntryPoint:  "go",
			Tags:        []string{CategoryDatabase, "lateral-movement", "mssql", "credential-access", "windows"},
		},
		Category:   CategoryDatabase,
		Repo:       "https://github.com/MazX0p/mssqlbof",
		License:    "MIT",
		ObjectName: "mssql.x64.o (also mssql.x86.o)",
		Usage:      "armory exec mssqlbof --action exec --host <sql> --cmd \"whoami\" --auth sspi   (also --action find|info|query|impersonate|privesc|chain)",
		Detection:  "detection/sigma/mssql_bof_attack.yml",
		Notes:      "Windows x64/x86. TLS via schannel/secur32. Triggers SQL audit 33205 (if enabled), xp_cmdshell+sp_configure in the default trace, and DC 1644 for LDAP SPN discovery. MIT → MAY be vendored with attribution.",
	},
}

// ── Situational awareness (recon collections) ────────────────────────────────
var situationalAwarenessCatalog = []CatalogEntry{
	{
		Entry: Entry{
			Name:        "adrenaline",
			Description: "Recon BOF collection: AMSI/ETW+ASR+WSC status, AppLocker/AAD CA policy, clipboard grab, token/window/schtask/logon-event enum, BitLocker/WEF detection",
			Author:      "gavz",
			Source:      SourceCatalog,
			Arch:        ArchX64,
			OS:          OSWindows,
			Format:      FormatCOFF,
			EntryPoint:  "go",
			Tags:        []string{CategorySituationalAwareness, "recon", "windows"},
		},
		Category:   CategorySituationalAwareness,
		Repo:       "https://github.com/gavz/Adrenaline_bof",
		License:    "none/unstated",
		ObjectName: "<per-module>.x64.o (multi-object kit)",
		Usage:      "armory exec <module>   (e.g. amsi_etw_detect, clipboard_grab, wsc_status, asr_status, schtask_enum, process_tokens_list)",
		Detection:  "mostly read-only recon; per-module — clipboard_grab is collection (T1115), AV/EDR-status enum maps to T1518.001",
		Notes:      "Windows. Multi-object kit, no upstream license → do NOT vendor; build the individual small BOFs you need. Mostly benign read-only recon, so detection is per-module rather than one signature.",
	},
	{
		Entry: Entry{
			Name:        "operatorskit",
			Description: "35-module operator kit: Defender-exclusion/firewall/cert/schtask add-del, NetNTLMv2 capture, cred prompt, DCOM cross-session exec, DLL sideload/env-hijack enum, PoolParty inject, raw-input keylogger, AD/local password spray, targeted kerberoast, WiFi password dump",
			Author:      "REDMED-X",
			Source:      SourceCatalog,
			Arch:        ArchX64,
			OS:          OSWindows,
			Format:      FormatCOFF,
			EntryPoint:  "go",
			Tags:        []string{CategorySituationalAwareness, "toolkit", "credential-access", "injection", "persistence", "windows"},
		},
		Category:   CategorySituationalAwareness,
		Repo:       "https://github.com/REDMED-X/OperatorsKit",
		License:    "MIT",
		ObjectName: "<Module>.x64.o (multi-object kit; compile_all.bat)",
		Usage:      "armory exec <Module>   (e.g. EnumSecProducts, CaptureNetNTLM, InjectPoolParty, PasswordSprayAD, SPN, WiFiPasswords)",
		Detection:  "per-module: InjectPoolParty→bof_process_injection.yml, PasswordSpray*→password_spray.yml, SPN→kerberos_abuse_bof.yml, CaptureNetNTLM→ntlm_relay.yml",
		Notes:      "Windows. Broad kit spanning recon/injection/persistence/cred-access — detection depends on the specific module (see the mappings above). MIT → MAY be vendored with attribution.",
	},
}

// ── BOF development tooling (NOT runnable attacks) ───────────────────────────
var bofToolingCatalog = []CatalogEntry{
	{
		Entry: Entry{
			Name:        "vs-bof-template",
			Description: "Visual Studio BOF development template (build scaffold, NOT a runnable attack): prebuilt WinAPI defs removing DFR syntax, extern-C handling, error reporting; example AppLocker/schtask BOFs",
			Author:      "securifybv",
			Source:      SourceCatalog,
			Arch:        ArchX64,
			OS:          OSWindows,
			Format:      FormatCOFF,
			EntryPoint:  "go",
			Tags:        []string{CategoryBofTooling, "development", "windows"},
		},
		Category:   CategoryBofTooling,
		Repo:       "https://github.com/securifybv/Visual-Studio-BOF-template",
		License:    "none/unstated",
		ObjectName: "(none — produces your own BOFs)",
		Usage:      "clone in Visual Studio to build your own COFF BOFs — not an `armory exec` target",
		Detection:  "n/a (build-time scaffold; detection applies to the BOFs you build with it)",
		Notes:      "This is a BUILD TEMPLATE, not an executable BOF (based substantially on TrustedSec's SA BOF work). Cataloged for tradecraft reference only. No upstream license → do NOT redistribute.",
		Tooling:    true,
	},
}

// ── Privilege Escalation (Windows Potato COERCION references) ────────────────
//
// A Windows "Potato" is two halves: COERCION (make a SYSTEM service authenticate
// to a named pipe you own) and IMPERSONATION (accept it, steal the token, spawn
// as SYSTEM). raccoons-den implements ONLY the impersonation half in-tree
// (`getsystem`, bof-src/potato/potato.c → pkg/bof/potatobof). These entries are
// the COERCION references: standalone upstream tools, NOT COFF BOFs — they are
// catalogued so `armory list privilege-escalation` names the tradecraft and the
// operator can obtain a validated coercer, but NONE is vendored and none is an
// `armory exec` target. Pair one with `getsystem run --pipe <name>` (fire it
// out-of-band so a SYSTEM client connects to the pipe getsystem owns), or run it
// standalone if you do not need the in-tree half.
var privilegeEscalationCatalog = []CatalogEntry{
	{
		Entry: Entry{
			Name:        "printspoofer",
			Description: "PrintSpoofer — coerce the Print Spooler into authenticating to your named pipe, then impersonate it for local SYSTEM (the Printer Bug). COERCION reference for `getsystem`.",
			Author:      "itm4n",
			Source:      SourceCatalog,
			Arch:        ArchX64,
			OS:          OSWindows,
			Format:      FormatPE,
			EntryPoint:  "main",
			Tags:        []string{CategoryPrivilegeEscalation, "token-impersonation", "spooler", "windows"},
		},
		Category:   CategoryPrivilegeEscalation,
		Repo:       "https://github.com/itm4n/PrintSpoofer",
		License:    "none/unstated",
		ObjectName: "N/A — standalone EXE, not a COFF BOF",
		Usage:      "getsystem run --pipe rd_evil --cmd 'cmd /c whoami'  (then fire PrintSpoofer out-of-band to connect a SYSTEM client); or standalone: PrintSpoofer.exe -c \"cmd /c whoami\"",
		Detection:  "detection/sigma/windows_potato_impersonation.yml",
		Notes:      "Standalone native PE, NOT a BOF — catalogued as a coercion reference only; it performs BOTH halves itself. Use it to obtain the coercion, or run it standalone when the in-tree impersonation half is not needed. Needs SeImpersonatePrivilege (typical of service accounts). Windows x64; PrintSpoofer needs the Spooler service running. No upstream license → do NOT redistribute.",
	},
	{
		Entry: Entry{
			Name:        "sweetpotato",
			Description: "SweetPotato — multi-primitive coercion (spooler/DCOM/EFSRPC) for Windows 7→10/Server 2019; local service → SYSTEM. COERCION reference for `getsystem`.",
			Author:      "CCob (EthicalChaos)",
			Source:      SourceCatalog,
			Arch:        ArchX64,
			OS:          OSWindows,
			Format:      FormatPE,
			EntryPoint:  "main",
			Tags:        []string{CategoryPrivilegeEscalation, "token-impersonation", "dcom", "spooler", "windows"},
		},
		Category:   CategoryPrivilegeEscalation,
		Repo:       "https://github.com/CCob/SweetPotato",
		License:    "none/unstated",
		ObjectName: "N/A — standalone .NET assembly, not a COFF BOF",
		Usage:      "getsystem run --pipe rd_evil --cmd 'cmd /c whoami'  (then fire SweetPotato out-of-band); or run the assembly standalone on the target",
		Detection:  "detection/sigma/windows_potato_impersonation.yml",
		Notes:      "Standalone .NET assembly (execute-assembly / EXE), NOT a BOF — coercion reference only. Tries several coercion primitives so it works where the spooler is disabled. Needs SeImpersonatePrivilege. No upstream license → do NOT redistribute.",
	},
	{
		Entry: Entry{
			Name:        "godpotato",
			Description: "GodPotato — DCOM/RPC coercion (works on Windows 2012→2022, no spooler needed) for local SYSTEM via the Potato impersonation. COERCION reference for `getsystem`.",
			Author:      "BeichenDream",
			Source:      SourceCatalog,
			Arch:        ArchX64,
			OS:          OSWindows,
			Format:      FormatPE,
			EntryPoint:  "main",
			Tags:        []string{CategoryPrivilegeEscalation, "token-impersonation", "dcom", "rpc", "windows"},
		},
		Category:   CategoryPrivilegeEscalation,
		Repo:       "https://github.com/BeichenDream/GodPotato",
		License:    "Apache-2.0",
		ObjectName: "N/A — standalone .NET assembly, not a COFF BOF",
		Usage:      "getsystem run --pipe rd_evil --cmd 'cmd /c whoami'  (then fire GodPotato out-of-band); or standalone: GodPotato.exe -cmd \"cmd /c whoami\"",
		Detection:  "detection/sigma/windows_potato_impersonation.yml",
		Notes:      "Standalone .NET assembly (execute-assembly / EXE), NOT a BOF — coercion reference only. Relies on DCOM/RPC coercion rather than the spooler, so it works where the Spooler is patched/disabled; needs SeImpersonatePrivilege. Apache-2.0 → MAY be vendored with attribution, but none is committed here (operator supplies any compiled object).",
	},
}

// allCatalog is every catalog entry across all categories, in display order.
func allCatalog() []CatalogEntry {
	out := make([]CatalogEntry, 0, 32)
	out = append(out, browserAttacksCatalog...)
	out = append(out, processInjectionCatalog...)
	out = append(out, kerberosCatalog...)
	out = append(out, surveillanceCatalog...)
	out = append(out, databaseCatalog...)
	out = append(out, situationalAwarenessCatalog...)
	out = append(out, bofToolingCatalog...)
	out = append(out, privilegeEscalationCatalog...)
	return out
}

// Categories returns the ordered list of category identifiers present in the catalog.
func Categories() []string {
	seen := map[string]bool{}
	var out []string
	for _, ce := range allCatalog() {
		if !seen[ce.Category] {
			seen[ce.Category] = true
			out = append(out, ce.Category)
		}
	}
	return out
}

// BrowserAttacksCatalog returns a copy of the curated Browser Attacks entries.
func BrowserAttacksCatalog() []CatalogEntry {
	return EntriesByCategory(CategoryBrowserAttacks)
}

// CatalogProvider serves the curated reference catalog (no bytes).
type CatalogProvider struct {
	entries []CatalogEntry
}

func NewCatalogProvider() *CatalogProvider {
	return &CatalogProvider{entries: allCatalog()}
}

func (p *CatalogProvider) Name() Source { return SourceCatalog }

func (p *CatalogProvider) List() ([]Entry, error) {
	out := make([]Entry, 0, len(p.entries))
	for _, ce := range p.entries {
		out = append(out, ce.Entry)
	}
	return out, nil
}

// Fetch never returns bytes: the catalog is reference-only. It returns an
// actionable error pointing at the upstream source and the local armory drop
// location, so `armory exec <name>` gives the operator the next step instead of
// a bare "not found".
func (p *CatalogProvider) Fetch(name string) ([]byte, error) {
	for _, ce := range p.entries {
		if !strings.EqualFold(ce.Name, name) {
			continue
		}
		if ce.Tooling {
			return nil, fmt.Errorf(
				"%q is a BOF development template, not a runnable object. Clone %s (%s) in Visual Studio to build your own BOFs; it is not an `armory exec` target",
				name, ce.Repo, ce.License)
		}
		return nil, fmt.Errorf(
			"%q is a catalog reference (not vendored). Build it from %s (%s) and drop %s into ~/.raccoons/bofs, then run `armory exec %s`. Usage: %s",
			name, ce.Repo, ce.License, ce.ObjectName, name, ce.Usage)
	}
	return nil, fmt.Errorf("catalog: %q not found", name)
}

// LookupCatalog returns the full CatalogEntry for a name (for `armory info`).
func LookupCatalog(name string) (CatalogEntry, bool) {
	for _, ce := range allCatalog() {
		if strings.EqualFold(ce.Name, name) {
			return ce, true
		}
	}
	return CatalogEntry{}, false
}

// EntriesByCategory returns catalog entries whose Category matches (case-insensitive).
func EntriesByCategory(category string) []CatalogEntry {
	var out []CatalogEntry
	for _, ce := range allCatalog() {
		if strings.EqualFold(ce.Category, category) {
			out = append(out, ce)
		}
	}
	return out
}
