package recon

// Canned WMI/WQL looting & recon over the WinRM channel.
//
// WMI Query Language (WQL) is the read side of WMI: a SELECT dialect over WMI
// classes/namespaces that surfaces host, domain, credential-hunting, network,
// AV/EDR, patch, service and persistence intelligence without dropping a tool
// on disk. This module ships a curated catalog of battle-tested recon queries
// (see benjitrapp.github.io/attacks/2026-05-18-wql-looting-recon) behind short
// names, plus a raw-WQL escape hatch, and a simplified CLI (`wql`) to fire them.
//
// TRANSPORT / HONESTY CONTRACT — surfaced in WQLReport.RestGaps:
//   - Queries are executed as PowerShell `Get-CimInstance -Namespace <ns>
//     -Query "<wql>"` over the EXISTING WinRM (WS-Management, 5985/5986)
//     channel — the same pure-Go, cross-compile-safe backend as the `winrm`
//     command (pkg/recon/winrm_conn.go). We do NOT open a WMI/DCOM (135 +
//     dynamic RPC) session: that transport is a separate, deliberate rest-gap
//     (no maintained pure-Go DCOM stack — see pkg/recon/wmi.go). WQL-over-WinRM
//     is the supported native path.
//   - Auth is whatever the WinRM backend supports: password-based NTLMv2 (or
//     Basic over HTTPS). Pass-the-hash / Kerberos / CredSSP are not wired.
//   - This module is READ-ONLY WQL. StdRegProv auto-logon credential reads and
//     root\subscription WMI-persistence WRITES need WMI *method* invocation, not
//     a SELECT, and are out of scope. You CAN hunt existing persistence read-
//     only (the `wmi-persist` query enumerates __EventFilter / consumer /
//     binding) — that pairs with detection of the persistence, not of the read.
//
// ACTIVE remote enumeration — authorized lab/engagement use only. The query
// runs remote PowerShell, so it emits the same WSMan/PowerShell-operational +
// Security 4624 (Type 3) telemetry as `winrm`, plus a 4104 script-block record
// containing the Get-CimInstance query. Paired detection:
// detection/sigma/wql_recon.yml.

import (
	"context"
	"fmt"
	"sort"
	"strings"
)

// WQLFormat selects how the remote PowerShell renders the CIM instances.
type WQLFormat string

const (
	WQLJSON  WQLFormat = "json"  // ConvertTo-Json (machine-readable, default)
	WQLList  WQLFormat = "list"  // Format-List * (human, one property per line)
	WQLTable WQLFormat = "table" // Format-Table -AutoSize (human, columns)
	WQLCSV   WQLFormat = "csv"   // ConvertTo-Csv (spreadsheet-friendly)
	WQLCount WQLFormat = "count" // Measure-Object → just the row count
)

// NormalizeWQLFormat maps free-form input to a supported format (default json).
func NormalizeWQLFormat(s string) WQLFormat {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "list", "l", "fl":
		return WQLList
	case "table", "t", "ft":
		return WQLTable
	case "csv":
		return WQLCSV
	case "count", "n":
		return WQLCount
	default:
		return WQLJSON
	}
}

// DefaultWQLNamespace is WMI's default namespace; most classes live here.
const DefaultWQLNamespace = `root\cimv2`

// WQLQuery is one canned recon query.
type WQLQuery struct {
	Name      string // short CLI selector, e.g. "av"
	Namespace string // WMI namespace (backslash form)
	Query     string // the WQL SELECT (single-quoted string literals only)
	Category  string // grouping for `wql list`
	Desc      string // one-line operator-facing description
	Opsec     string // non-empty ⇒ a loud/slow/destructive-side-effect warning
}

// cannedWQL is the curated catalog. Query strings deliberately use only single
// quotes for WQL string literals so the whole query can be wrapped in a
// PowerShell double-quoted string without escaping (see buildWQLPowerShell).
var cannedWQL = []WQLQuery{
	// ── Host / environment fingerprint ──────────────────────────────────────
	{"host", DefaultWQLNamespace,
		"SELECT Name,Domain,Manufacturer,Model,TotalPhysicalMemory,NumberOfProcessors,UserName FROM Win32_ComputerSystem",
		"Host", "Computer name, domain, hardware, logged-in user", ""},
	{"os", DefaultWQLNamespace,
		"SELECT Caption,Version,BuildNumber,OSArchitecture,InstallDate,LastBootUpTime,SerialNumber FROM Win32_OperatingSystem",
		"Host", "OS version / build / architecture / boot time", ""},
	{"bios", DefaultWQLNamespace,
		"SELECT Manufacturer,SerialNumber,Version,ReleaseDate FROM Win32_BIOS",
		"Host", "BIOS vendor / serial (also a VM tell)", ""},
	{"vm-detect", DefaultWQLNamespace,
		"SELECT Manufacturer,Model FROM Win32_ComputerSystem WHERE " +
			"Model LIKE '%Virtual%' OR Model LIKE '%VMware%' OR Model LIKE '%KVM%' OR " +
			"Manufacturer LIKE '%VirtualBox%' OR Manufacturer LIKE '%QEMU%' OR Manufacturer LIKE '%Xen%' OR Manufacturer LIKE '%innotek%'",
		"Host", "Sandbox/VM detection via hypervisor vendor strings (empty result = likely bare metal)", ""},
	{"domain-role", DefaultWQLNamespace,
		"SELECT Name,Domain,DomainRole,PartOfDomain FROM Win32_ComputerSystem",
		"Host", "Domain membership + role (DomainRole 4/5 = Backup/Primary DC)", ""},

	// ── Processes / services / drivers / patches ────────────────────────────
	{"procs", DefaultWQLNamespace,
		"SELECT ProcessId,ParentProcessId,Name,ExecutablePath,CommandLine FROM Win32_Process",
		"Execution", "Running processes with full command lines", ""},
	{"services", DefaultWQLNamespace,
		"SELECT Name,DisplayName,PathName,StartMode,State,StartName FROM Win32_Service",
		"Execution", "All services (binary path + service account)", ""},
	{"services-auto", DefaultWQLNamespace,
		"SELECT Name,DisplayName,PathName,StartName FROM Win32_Service WHERE StartMode='Auto' AND State='Running'",
		"Execution", "Auto-start running services (persistence/priv-esc surface)", ""},
	{"services-unquoted", DefaultWQLNamespace,
		"SELECT Name,DisplayName,PathName,StartName FROM Win32_Service WHERE StartMode='Auto'",
		"PrivEsc", "Auto services (inspect PathName client-side for unquoted-path-with-space priv-esc)", ""},
	{"drivers", DefaultWQLNamespace,
		"SELECT Name,DisplayName,PathName,State,StartMode FROM Win32_SystemDriver WHERE State='Running'",
		"Execution", "Running kernel drivers (BYOVD surface)", ""},
	{"hotfixes", DefaultWQLNamespace,
		"SELECT HotFixID,Description,InstalledOn FROM Win32_QuickFixEngineering",
		"Patching", "Installed patches (diff against known KBs for missing fixes)", ""},

	// ── Users / sessions / credential hunting ───────────────────────────────
	{"users", DefaultWQLNamespace,
		"SELECT Name,SID,Disabled,Lockout,LocalAccount,Domain FROM Win32_UserAccount WHERE LocalAccount=True",
		"Creds", "Local user accounts", ""},
	{"logged-on", DefaultWQLNamespace,
		"SELECT Antecedent,Dependent FROM Win32_LoggedOnUser",
		"Creds", "Who is logged on (target-user hunting for lateral movement)", ""},
	{"logon-sessions", DefaultWQLNamespace,
		"SELECT LogonId,LogonType,StartTime,AuthenticationPackage FROM Win32_LogonSession",
		"Creds", "Active logon sessions + type (2=interactive, 10=RDP)", ""},

	// ── Network looting ─────────────────────────────────────────────────────
	{"shares", DefaultWQLNamespace,
		"SELECT Name,Path,Description,Type FROM Win32_Share",
		"Network", "SMB shares exposed by the host", ""},
	{"netcfg", DefaultWQLNamespace,
		"SELECT Description,IPAddress,DefaultIPGateway,DNSServerSearchOrder,MACAddress,DHCPServer FROM Win32_NetworkAdapterConfiguration WHERE IPEnabled=True",
		"Network", "IP / gateway / DNS / MAC / DHCP per active adapter", ""},
	{"net-connections", DefaultWQLNamespace,
		"SELECT LocalName,RemoteName,ConnectionState,UserName FROM Win32_NetworkConnection",
		"Network", "Mapped network connections (UNC targets, drive letters)", ""},
	{"mapped-drives", DefaultWQLNamespace,
		"SELECT Name,ProviderName,SessionID FROM Win32_MappedLogicalDisk",
		"Network", "Mapped logical drives (remote share targets)", ""},
	{"tcp-connections", `root\StandardCimv2`,
		"SELECT LocalAddress,LocalPort,RemoteAddress,RemotePort,State,OwningProcess FROM MSFT_NetTCPConnection",
		"Network", "Live TCP connections + owning PID (netstat over WMI)", ""},
	{"dns-cache", `root\StandardCimv2`,
		"SELECT Entry,Name,Data,Type FROM MSFT_DNSClientCache",
		"Network", "Resolver cache (recently contacted hosts — lateral targets)", ""},

	// ── Defenses ────────────────────────────────────────────────────────────
	{"av", `root\SecurityCenter2`,
		"SELECT displayName,productState,pathToSignedProductExe,timestamp FROM AntiVirusProduct",
		"Defenses", "Registered AV/EDR products (decode productState bitmask client-side)", ""},

	// ── Autoruns / installed software ───────────────────────────────────────
	{"startup", DefaultWQLNamespace,
		"SELECT Name,Command,Location,User FROM Win32_StartupCommand",
		"Autoruns", "Run-key / Startup-folder autoruns", ""},
	{"rdp", `root\cimv2\TerminalServices`,
		"SELECT TerminalName,AllowTSConnections FROM Win32_TerminalServiceSetting",
		"Access", "Is RDP enabled (AllowTSConnections=1)", ""},
	{"software", DefaultWQLNamespace,
		"SELECT Name,Version,Vendor,InstallDate FROM Win32_Product",
		"Software", "Installed MSI products", "Win32_Product is SLOW and triggers an MSI self-heal/reconfigure on every install (loud + Event ID 1035/1036/1004). Prefer reading the Uninstall registry keys."},

	// ── Scheduled tasks ─────────────────────────────────────────────────────
	{"scheduled-tasks", `root\Microsoft\Windows\TaskScheduler`,
		"SELECT TaskName,TaskPath,State FROM MSFT_ScheduledTask",
		"Autoruns", "Scheduled tasks (persistence surface)", ""},

	// ── Credential-file hunting (CIM_DataFile) ──────────────────────────────
	{"web-configs", DefaultWQLNamespace,
		"SELECT Name,FileSize,LastModified FROM CIM_DataFile WHERE Extension='config' AND Path LIKE '\\\\inetpub\\\\%'",
		"Creds", "web.config files under inetpub (connection strings / secrets)",
		"CIM_DataFile queries walk the filesystem via WMI and can be VERY slow / heavy on large disks. Scope tightly with Drive/Path/Extension; expect a long run and disk I/O IOCs."},
	{"unattend", DefaultWQLNamespace,
		"SELECT Name,FileSize,LastModified FROM CIM_DataFile WHERE FileName='unattend' AND Extension='xml'",
		"Creds", "unattend.xml files (may embed local-admin creds)",
		"CIM_DataFile filesystem walk — slow/heavy; see web-configs."},

	// ── WMI-persistence HUNT (read-only) ────────────────────────────────────
	{"wmi-persist-filters", `root\subscription`,
		"SELECT Name,Query,EventNamespace FROM __EventFilter",
		"Persistence-Hunt", "Existing WMI event filters (read-only persistence hunt)", ""},
	{"wmi-persist-consumers", `root\subscription`,
		"SELECT Name,CommandLineTemplate,ExecutablePath FROM CommandLineEventConsumer",
		"Persistence-Hunt", "CommandLine event consumers (read-only persistence hunt)", ""},
	{"wmi-persist-bindings", `root\subscription`,
		"SELECT Filter,Consumer FROM __FilterToConsumerBinding",
		"Persistence-Hunt", "Filter→consumer bindings (read-only persistence hunt)", ""},
}

// CannedWQL returns a copy of the catalog (ordered as declared).
func CannedWQL() []WQLQuery {
	out := make([]WQLQuery, len(cannedWQL))
	copy(out, cannedWQL)
	return out
}

// LookupWQL resolves a canned query by its short name (case-insensitive).
func LookupWQL(name string) (WQLQuery, bool) {
	name = strings.ToLower(strings.TrimSpace(name))
	for _, q := range cannedWQL {
		if q.Name == name {
			return q, true
		}
	}
	return WQLQuery{}, false
}

// WQLCatalogText renders the catalog grouped by category for `wql --list`.
func WQLCatalogText() string {
	byCat := map[string][]WQLQuery{}
	var cats []string
	for _, q := range cannedWQL {
		if _, ok := byCat[q.Category]; !ok {
			cats = append(cats, q.Category)
		}
		byCat[q.Category] = append(byCat[q.Category], q)
	}
	sort.SliceStable(cats, func(i, j int) bool { return cats[i] < cats[j] })

	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("Canned WQL queries (%d) — run: wql <host> <user> <pass|-env> <name>\n\n", len(cannedWQL)))
	for _, cat := range cats {
		sb.WriteString(fmt.Sprintf("  [%s]\n", cat))
		for _, q := range byCat[cat] {
			ns := ""
			if q.Namespace != DefaultWQLNamespace {
				ns = "  {" + q.Namespace + "}"
			}
			sb.WriteString(fmt.Sprintf("    %-24s %s%s\n", q.Name, q.Desc, ns))
			if q.Opsec != "" {
				sb.WriteString(fmt.Sprintf("    %-24s ⚠ %s\n", "", q.Opsec))
			}
		}
	}
	sb.WriteString("\n  Raw WQL:   wql <host> <user> <pass|-env> --raw \"SELECT ... FROM ...\" [--namespace root\\...]\n")
	sb.WriteString("  Formats:   --format json|list|table|csv|count   (default json)\n")
	return sb.String()
}

// buildWQLPowerShell wraps a WQL query into a Get-CimInstance one-liner in the
// requested output format. The query is embedded in a PowerShell double-quoted
// string; canned queries use only single quotes internally so no escaping is
// needed. For raw queries we reject a double quote to preserve that invariant.
func buildWQLPowerShell(namespace, query string, format WQLFormat) (string, error) {
	query = strings.TrimSpace(query)
	if query == "" {
		return "", fmt.Errorf("empty WQL query")
	}
	if strings.Contains(query, "\"") {
		return "", fmt.Errorf("WQL query must not contain a double-quote (use single quotes for string literals, e.g. WHERE Name='x')")
	}
	if namespace == "" {
		namespace = DefaultWQLNamespace
	}
	// Namespace goes in a single-quoted PS string, so a single quote there is
	// illegitimate and a WMI namespace never contains one — reject to be safe.
	if strings.ContainsAny(namespace, "'\"") {
		return "", fmt.Errorf("invalid namespace %q", namespace)
	}

	base := fmt.Sprintf("Get-CimInstance -Namespace '%s' -Query \"%s\" -ErrorAction Stop", namespace, query)
	switch format {
	case WQLList:
		return base + " | Format-List *", nil
	case WQLTable:
		return base + " | Format-Table -AutoSize | Out-String -Width 4096", nil
	case WQLCSV:
		return base + " | Select-Object -Property * -ExcludeProperty Cim*,PS* | ConvertTo-Csv -NoTypeInformation", nil
	case WQLCount:
		return base + " | Measure-Object | Select-Object -ExpandProperty Count", nil
	default: // WQLJSON
		return base + " | Select-Object -Property * -ExcludeProperty Cim*,PS* | ConvertTo-Json -Depth 3", nil
	}
}

// WQLConfig configures one WQL execution over the WinRM channel.
type WQLConfig struct {
	Host      string
	Port      int
	HTTPS     bool
	QueryName string // canned name (empty for raw)
	Namespace string // resolved namespace
	Query     string // resolved WQL
	Format    WQLFormat
}

// WQLReport is the operator-facing result. The credential never appears here.
type WQLReport struct {
	Host      string   `json:"host"`
	Port      int      `json:"port"`
	Transport string   `json:"transport"` // http | https
	QueryName string   `json:"query_name,omitempty"`
	Namespace string   `json:"namespace"`
	Query     string   `json:"query"`
	Format    string   `json:"format"`
	PSCommand string   `json:"ps_command"` // the exact remote PowerShell (transparency)
	ExitCode  int      `json:"exit_code"`
	Rows      string   `json:"rows,omitempty"`   // stdout (the query result)
	Stderr    string   `json:"stderr,omitempty"` // non-terminating PS errors
	Succeeded bool     `json:"succeeded"`
	Error     string   `json:"error,omitempty"`
	Opsec     string   `json:"opsec,omitempty"` // loud/slow warning for this query
	RestGaps  []string `json:"rest_gaps"`
	Note      string   `json:"note"`
}

var wqlRestGaps = []string{
	"transport: WQL runs as PowerShell Get-CimInstance over the WinRM (WS-Management) channel — a WMI/DCOM (135 + dynamic RPC) session is NOT opened (documented rest-gap; no pure-Go DCOM stack — see pkg/recon/wmi.go)",
	"auth: password-based NTLMv2 or Basic-over-HTTPS only (pass-the-hash / Kerberos / CredSSP not wired) — same as the winrm command",
	"read-only WQL: StdRegProv auto-logon reads and root\\subscription persistence WRITES need WMI method invocation (not a SELECT) and are out of scope — the wmi-persist-* queries HUNT existing persistence read-only",
}

// RunWQL shapes a single WQL execution into a report. It is pure: all network
// I/O happens in the injected WinRMExecutor (PowerShell shell).
func RunWQL(ctx context.Context, cfg WQLConfig, exec WinRMExecutor) WQLReport {
	if cfg.Port == 0 {
		cfg.Port = WinRMDefaultPort(cfg.HTTPS)
	}
	if cfg.Namespace == "" {
		cfg.Namespace = DefaultWQLNamespace
	}
	if cfg.Format == "" {
		cfg.Format = WQLJSON
	}
	transport := "http"
	if cfg.HTTPS {
		transport = "https"
	}
	rep := WQLReport{
		Host:      cfg.Host,
		Port:      cfg.Port,
		Transport: transport,
		QueryName: cfg.QueryName,
		Namespace: cfg.Namespace,
		Query:     cfg.Query,
		Format:    string(cfg.Format),
		RestGaps:  append([]string(nil), wqlRestGaps...),
		Note: "ACTIVE remote WQL recon over WinRM — authorized lab/engagement only. " +
			"Emits WSMan/PowerShell-operational + Security 4624 (Type 3) + a 4104 script-block " +
			"record with the query. Paired detection: detection/sigma/wql_recon.yml.",
	}
	if q, ok := LookupWQL(cfg.QueryName); ok {
		rep.Opsec = q.Opsec
	}

	psCmd, err := buildWQLPowerShell(cfg.Namespace, cfg.Query, cfg.Format)
	if err != nil {
		rep.Error = err.Error()
		return rep
	}
	rep.PSCommand = psCmd

	res, err := exec.Run(ctx, ShellPowerShell, psCmd)
	rep.ExitCode = res.ExitCode
	rep.Rows = res.Stdout
	rep.Stderr = res.Stderr
	if err != nil {
		rep.Error = err.Error()
		return rep
	}
	rep.Succeeded = res.ExitCode == 0
	return rep
}
