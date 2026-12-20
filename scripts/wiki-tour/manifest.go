package main

// The tour MANIFEST: for every feature the wiki documents, how it can be demonstrated here —
// or why it cannot.
//
// WHAT THIS FILE DOES NOT CONTAIN. The description of each command. Those live in
// controller/cmdhelp.go and are read at generation time, so the tour cannot drift from the
// help text and nobody retypes 57 command taglines. This file only says HOW to show a thing,
// and
// where that is impossible, WHY.
//
// THE FOUR HONEST OUTCOMES. A tour that claims to cover everything has to be explicit about
// the parts it could not run, or it is a brochure:
//
//	KindExec   — run it against the live mesh and paste what came back, verbatim
//	KindShell  — run it on the operator host (build tooling, detection linting)
//	KindCard   — a screenshot, because the thing IS a picture
//	KindNone   — not demonstrable in this lab, with the reason: needs Windows/AD, needs a
//	             target we do not have, or would change a host we do not own
//
// KindNone is not a gap in the tour. It is the tour being accurate: a Kerberoasting command
// photographed against a Linux container with no KDC would be a screenshot of an error
// message presented as a feature.

type Kind string

const (
	// KindRepl runs the command in a real controller REPL. This is the one that matters: the
	// web console's /api/exec accepts only a WHITELIST of global commands (peers, id,
	// operator, cache, hook, teams, armory, …), so capturing `socks status` or `audit`
	// through it produced "global command not recognized or peer ID required" for 17 entries
	// in the first run. That was the tour reporting the API's limits as the features' limits.
	KindRepl  Kind = "repl"
	KindExec  Kind = "exec"
	KindShell Kind = "shell"
	KindCard  Kind = "card"
	KindNone  Kind = "none"
	// KindProse marks a wiki page that documents reasoning rather than a runnable feature —
	// architecture, recommendations, the honesty contract. A screenshot of prose is still
	// prose, so the tour names the page and says so instead of padding itself.
	KindProse Kind = "prose"
)

// Entry is one tour item.
type Entry struct {
	// ID is the command name, the card id, or a topic slug.
	ID string
	// Page is the wiki page this belongs under.
	Page string
	Kind Kind
	// Cmd is what to run (exec: a console command; shell: a local command line).
	Cmd string
	// Peer runs the entry ON a rascal: for KindRepl that means `use <peer>` first, which is
	// how the REPL itself targets a peer.
	Peer bool
	// TimeoutSec overrides the default per-entry timeout. The full test suite needs minutes.
	TimeoutSec int
	// Reason is mandatory for KindNone and explains what is missing.
	Reason string
	// Caveat is printed under the evidence: what the output does NOT prove.
	Caveat string
	// Open/Ready drive a card screenshot: the JS that opens it, and a predicate that must
	// be true before the capture — the lesson from the screenshots that slipped by one.
	Open  string
	Ready string
}

// commandEntries covers every key in controller/cmdhelp.go. A test fails if one is missing,
// so "all features" is a checked claim rather than an intention.
var commandEntries = []Entry{
	// ── engagement + operator state: all local, all safe ──
	{ID: "operator", Page: "Multi-Operator", Kind: KindRepl, Cmd: "operator",
		Caveat: "the handle is a display label, never a secret — presence is visible to any PSK holder"},
	{ID: "audit", Page: "Controller", Kind: KindRepl, Cmd: "audit",
		Caveat: "the audit log records what the OPERATOR did, not what the target saw. It is " +
			"engagement-scoped: without `-engagement` at launch the REPL refuses, which is " +
			"what the first tour run captured before the runner was given the demo's name"},
	{ID: "cache", Page: "BOFs", Kind: KindRepl, Cmd: "cache",
		Caveat: "this is the controller's ledger of what it transferred; a peer's live cache is `bof list` on that peer"},
	{ID: "client", Page: "Controller", Kind: KindRepl, Cmd: "client"},
	{ID: "discover", Page: "Discovery-and-Bootstrap", Kind: KindRepl, Cmd: "discover", Peer: true,
		Caveat: "mDNS/DHT discovery inside the lab's docker network — a real network's answer looks nothing like this"},
	{ID: "plan", Page: "Controller", Kind: KindRepl, Cmd: "plan"},
	{ID: "note", Page: "Controller", Kind: KindRepl, Cmd: "note"},
	{ID: "finding", Page: "Controller", Kind: KindRepl, Cmd: "finding"},
	{ID: "report-finding", Page: "Controller", Kind: KindRepl, Cmd: "report-finding",
		Caveat: "with no arguments this prints its usage; writing a finding into the engagement store is an operator decision, not a demo step"},
	{ID: "validate", Page: "Detection-Engineering", Kind: KindRepl, Cmd: "validate"},

	// ── mesh + transport ──
	{ID: "socks", Page: "Transport-and-Networking", Kind: KindRepl, Cmd: "socks status",
		Caveat: "status only, because starting a proxy is an operator decision rather than a demo step. The Test 39 symptom — `socks start` accepted with no listener appearing — was the self-addressed command path: these commands run on the operator's OWN rascal, and a message addressed to one's own peer ID was published to GossipSub, where the receive loop drops anything the node published itself. Fixed in pkg/protocol (deliverSelf); `socks start` now answers and a real SOCKS5 CONNECT completes through the mesh"},
	{ID: "forward", Page: "Transport-and-Networking", Kind: KindRepl, Cmd: "forward status",
		Caveat: "status only. `forward start <host:port>` opens a listener on the OPERATOR's machine for a real client — mstsc or xfreerdp against RDP, or WinRM/SMB/SQL — through the same circuit socks uses; starting one needs a reachable target, so it is not a demo step"},
	{ID: "proxy", Page: "Transport-and-Networking", Kind: KindRepl, Cmd: "proxy status", Peer: true},
	{ID: "intercept", Page: "Stealth-Modules", Kind: KindRepl, Cmd: "intercept status", Peer: true},
	{ID: "logtap", Page: "Stealth-Modules", Kind: KindRepl, Cmd: "logtap status", Peer: true},
	{ID: "egress", Page: "Transport-and-Networking", Kind: KindRepl, Cmd: "egress", Peer: true,
		Caveat: "the drop-sink side. `exfil` is the half that runs on the target"},
	{ID: "relay", Page: "Transport-and-Networking", Kind: KindRepl, Cmd: "relay status", Peer: true,
		Caveat: "a listener position, not a coercion: all coercion is external to this repo. " +
			"Capture-only mode (`capture start --capture-only`, no target) also just listens — it " +
			"collects NetNTLMv2 for offline cracking (`relay hashes export`) and relays nothing"},
	{ID: "intel", Page: "Detection-Engineering", Kind: KindRepl, Cmd: "intel",
		Caveat: "status only. `intel refresh` is NOT run by the tour: it would egress from the " +
			"CI/demo host to thirteen public sources, and a documentation build should not make " +
			"network requests on somebody's behalf. The live refresh is recorded in Test 49"},
	{ID: "hook", Page: "Living-off-Trusted-Sites", Kind: KindRepl, Cmd: "hook status",
		Caveat: "the listener's view. A hooked browser is shown in the Browser Hooks card instead"},
	{ID: "loginclone", Page: "Command-Reference", Kind: KindNone, Reason: "loginclone drives headless Chrome to a live login page; the demo lab has no external network for that, and a synthetic offline result would prove nothing a test does not already cover"},

	// ── on the rascal ──
	{ID: "hash", Page: "Rascal-Agent", Kind: KindRepl, Cmd: "hash", Peer: true,
		Caveat: "the implant hashes ITSELF — useful for matching a sample, not evidence of integrity"},
	{ID: "upload", Page: "Controller", Kind: KindRepl, Cmd: "", Peer: true,
		Reason: "demonstrated together with `download` in the file-transfer round trip below"},
	{ID: "download", Page: "Controller", Kind: KindRepl, Cmd: "", Peer: true,
		Reason: "see the file-transfer round trip: a file is written to the rascal and read back"},
	{ID: "recon", Page: "Stealth-Modules", Kind: KindRepl, Cmd: "recon", Peer: true,
		Caveat: "usage only. `recon smb <hosts> <user> <pass>` needs SMB hosts AND credentials, " +
			"and the lab has neither — the first run passed `--no-shares` with no subcommand " +
			"and got the usage text back, which is how the manifest learned its own mistake"},
	{ID: "scan", Page: "Stealth-Modules", Kind: KindRepl, Cmd: "", Peer: true,
		Reason: "an active port scan; `recon` above already demonstrates the scanning path, and a second sweep of the same lab adds noise rather than evidence"},
	{ID: "netintel", Page: "Transport-and-Networking", Kind: KindRepl, Cmd: "", Peer: true,
		Reason: "the collector opens an AF_PACKET raw socket, which needs CAP_NET_RAW — the lab's " +
			"rascal containers are not granted it, so the only output here would be the honest " +
			"ErrUnsupported line. The L2 half needs more than the capability anyway: CDP/DTP/802.1X " +
			"come from switch gear a docker bridge does not have. What CAN be shown is the 802.1Q " +
			"half against a REAL trunk, and that has its own lab rather than a screenshot: " +
			"scripts/test/live-test-vlan-trunk.sh builds three tagged VLAN legs and asserts the " +
			"inventory plus the per-VLAN host attribution"},
	{ID: "relayscan", Page: "Transport-and-Networking", Kind: KindRepl, Cmd: "", Peer: true,
		Reason: "needs SMB hosts to ask about signing; the lab's rascals are Linux containers with no SMB service"},
	{ID: "clipboard", Page: "Stealth-Modules", Kind: KindRepl, Cmd: "", Peer: true,
		Reason: "needs a desktop session — the lab's rascals run headless, with no clipboard to read"},
	{ID: "sleepmask", Page: "Stealth-Modules", Kind: KindRepl, Cmd: "", Peer: true,
		Reason: "a memory-encryption sleep state; its effect is invisible from outside and its demonstration is a memory dump, not a console line"},
	{ID: "migrate", Page: "Stealth-Modules", Kind: KindNone,
		Reason: "process migration moves the implant into another process. Running it in the demo would risk the running mesh for a screenshot of a success message"},
	{ID: "persist", Page: "Persistence", Kind: KindNone,
		Reason: "installs persistence on a host. Not run: a demo that leaves a scheduled task behind is a demo that lies about being a demo"},
	{ID: "bootstage", Page: "Persistence", Kind: KindNone,
		Reason: "stages a signed bootloader payload on the ESP. Needs a real EFI system partition and would survive the demo"},
	{ID: "proxylib", Page: "Persistence", Kind: KindNone,
		Reason: "builds a real proxy DLL/dylib from a genuine library and a host binary, neither of which " +
			"this lab has, by shelling out to zig cc (Windows) or clang+codesign (macOS) — toolchains " +
			"not guaranteed on the docs build host either. pkg/proxylib's own test suite already " +
			"compiles real fixtures and re-parses the emitted file to prove it; a screenshot here would " +
			"add nothing that is not already proven there, against a fixture rather than a stand-in"},
	{ID: "deploy", Page: "Deployment-Modes", Kind: KindNone,
		Reason: "lateral deployment of a rascal onto another host over SSH. The lab's hosts are already rascals"},
	{ID: "rly", Page: "Deployment-Modes", Kind: KindNone,
		Reason: "delivers a relay-capable sibling rascal and runs it as a second process. Not run: it needs a kit built -tags relayalt (which the demo does not build), and the thing it would demonstrate is a TURN allocation on live third-party relay infrastructure taken from the demo host — an outbound channel to somebody else's service for a screenshot"},
	{ID: "tunnel", Page: "Stealth-Modules", Kind: KindNone,
		Reason: "deploys the browser-tunnel extension into a real browser profile on the target. Modifying a browser profile for a screenshot is not a demo cost worth paying"},
	{ID: "vncbof", Page: "BOFs", Kind: KindNone,
		Reason: "needs a graphical session on the target; the lab's rascals are headless"},

	// ── things that need Windows, AD, or a target this lab does not have ──
	{ID: "bloodhound", Page: "Command-Reference", Kind: KindNone,
		Reason: "needs an Active Directory domain to collect. The lab has no DC"},
	{ID: "ldap", Page: "Command-Reference", Kind: KindNone,
		Reason: "needs a domain controller to query; the lab has none, so every LDAP path " +
			"(including the LAPS and delegation presets) is untestable here"},
	{ID: "spray", Page: "Command-Reference", Kind: KindNone,
		Reason: "password spraying needs a domain and accounts to spray; it also writes 4625/4771 events on a DC, which is exactly why it is not demonstrated casually"},
	{ID: "winrm", Page: "Command-Reference", Kind: KindNone, Reason: "needs a Windows host with WinRM"},
	{ID: "wql", Page: "Command-Reference", Kind: KindNone, Reason: "needs WMI over WinRM on a Windows host"},
	{ID: "smb", Page: "Command-Reference", Kind: KindNone,
		Reason: "needs an SMB server and credentials; the lab's containers serve no SMB"},
	{ID: "netshare-search", Page: "Command-Reference", Kind: KindNone,
		Reason: "an authenticated share crawl — same missing SMB service and credentials"},
	{ID: "dpapi", Page: "Command-Reference", Kind: KindNone,
		Reason: "DPAPI is a Windows subsystem; there is nothing to decrypt on a Linux container"},
	{ID: "getsystem", Page: "Command-Reference", Kind: KindNone,
		Reason: "Windows x64 only — a named pipe, token impersonation and " +
			"CreateProcessWithTokenW have no Linux equivalent, so on the lab's Linux " +
			"rascals `detect`/`selftest`/`run` all report the Windows-only rest-gap. A " +
			"real `run` would also need a coerced SYSTEM client, which this lab has no " +
			"service to produce"},
	{ID: "vmloot", Page: "Command-Reference", Kind: KindNone,
		Reason: "needs a VHD/VHDX/VMDK backup to loot offline"},
	{ID: "nxc", Page: "Command-Reference", Kind: KindNone,
		Reason: "wraps NetExec, which is not installed here, against targets the lab does not have"},
	{ID: "crackmapexec", Page: "Command-Reference", Kind: KindNone,
		Reason: "the legacy alias of the same wrapper — same two missing pieces"},
	{ID: "gopacket", Page: "Command-Reference", Kind: KindNone,
		Reason: "wraps the impacket family against AD services; no DC, and the tools are not installed"},
	{ID: "teams", Page: "Command-Reference", Kind: KindNone,
		Reason: "needs a logged-in Microsoft Teams client on the target"},
	{ID: "teams-setup", Page: "Command-Reference", Kind: KindNone,
		Reason: "prepares the Teams injection prerequisites on the target; needs a logged-in " +
			"Teams client, which a headless Linux container does not have"},
	{ID: "teams-inject", Page: "Command-Reference", Kind: KindNone,
		Reason: "injects into a running Teams client's renderer; same missing client, and " +
			"nothing here fakes one for a screenshot"},
	{ID: "exfil", Page: "Transport-and-Networking", Kind: KindNone,
		Reason: "the target PUTs a file to an operator-controlled drop. Demonstrating it means standing up a real drop endpoint and sending real data to it — the one step here with a side effect outside the lab"},
	{ID: "deaddrop-encode", Page: "Staging-and-Crypto", Kind: KindRepl, Cmd: "deaddrop-encode",
		Caveat: "with no arguments this prints its usage. A real dead drop means publishing a " +
			"carrier image somewhere public and resolving it from the implant; this tour does " +
			"neither. The first run asked `go run ./kitgen deaddrop-encode`, which is not a " +
			"kitgen subcommand at all \u2014 the error was the evidence that this manifest entry " +
			"was wrong, which is the point of generating the page by running it."},
	{ID: "bluecheck", Page: "Detection-Engineering", Kind: KindRepl, Cmd: "bluecheck status",
		Caveat: "BlueCheck's own view of the current build's detectability — a self-assessment, not a verdict from a real EDR"},
	{ID: "dllhunt", Page: "Command-Reference", Kind: KindNone,
		Reason: "dllhunt reads the Windows services/AppInit/AppCert/KnownDLLs hives, the scheduled-task " +
			"XML and NTFS DACLs, none of which exist on this lab's Linux containers — it refuses honestly " +
			"there and says so, which is the correct behaviour and not a demonstration. The parts that CAN " +
			"be exercised anywhere are covered by tests instead: the HijackLibs correlation, the " +
			"static-only severity cap and the inert probe DLL's structure (pkg/dllhunt/dllhunt_test.go)"},
	{ID: "privesc", Page: "Command-Reference", Kind: KindRepl, Cmd: "privesc scan", Peer: true,
		Caveat: "the read-only scan only. `privesc exploit` is not run here: it deliberately becomes root on the " +
			"target, which a documentation build must not do. On this lab's Linux containers the scan is a real " +
			"result — SUID/sudo/capability/GROUP findings, not a mock."},
}

// cardEntries are the console's sticky cards. Each needs the JS that opens it and a predicate
// that must hold before the capture: the screenshots in Test 40 slipped by one because an
// async render was photographed before it finished.
var cardEntries = []Entry{
	{ID: "rr-card", Page: "Web-UI", Kind: KindCard,
		Open:  "openRouteCard(); rrTab('plan')",
		Ready: "document.getElementById('rr-card').classList.contains('open')"},
	// The designer's claim is the SPLIT between a rascal hop and an ordinary host, so the
	// capture draws one of each. The first run asked only for "two nodes on the canvas",
	// which ORIGIN and TARGET satisfy on their own — a predicate that passes trivially
	// produces a picture of an empty board and calls it evidence.
	{ID: "rr-design", Page: "Web-UI", Kind: KindCard,
		Open: "openRouteCard(); rrTab('design'); rrLoadTools().then(function(){ " +
			"rrAddNode('pivot'); rrAddNode('pivot'); " +
			"var ps = rrDesign.nodes.filter(function(n){return n.type==='pivot'}); " +
			"ps[0].label='RASCAL-EDGE'; ps[0].ip='172.23.0.4'; " +
			"ps[0].rd_peer=(rrState.peers[0]||{}).id; " +
			"ps[1].label='JUMPBOX'; ps[1].ip='172.16.9.9'; ps[1].user='svc'; " +
			"ps[1].rd_protocol='chisel'; ps[1].x=330; ps[1].y=130; " +
			"var e=rrDesign.nodes.find(function(n){return n.type==='ending'}); " +
			"e.ip='172.23.0.3'; e.ports='445'; e.x=520; " +
			"rrSel=ps[1].id; rrRenderDesign(); })",
		Ready: "document.querySelectorAll('#rr-canvas .rr-node.mesh').length>0 && " +
			"document.querySelectorAll('#rr-canvas .rr-node.host').length>0 && " +
			"document.getElementById('rr-insp').textContent.includes('leaves:')",
		Caveat: "a rascal hop (accent, \"no tunnel\") next to an ordinary host on chisel (amber, " +
			"\"external tool\"), with the inspector showing what that tool leaves behind"},
	{ID: "rr-order", Page: "OpSec-and-Honesty-Contract", Kind: KindCard,
		Open:  "openRouteCard(); rrTab('order')",
		Ready: "document.getElementById('rr-order').textContent.includes('skip cost')"},
	{ID: "rr-chains", Page: "Transport-and-Networking", Kind: KindCard,
		Open:  "openRouteCard(); rrTab('chains')",
		Ready: "document.getElementById('rr-chains').textContent.includes('breaks on')"},
	{ID: "rr-relay", Page: "Transport-and-Networking", Kind: KindCard,
		Open:  "openRouteCard(); rrTab('relay')",
		Ready: "document.getElementById('rr-relay').textContent.includes('signing flags')"},
	// A SPAWNED card: one per CVE, created by clicking a chip rather than declared in the
	// page. The tour opens one directly, because the chip's own click path is covered by the
	// static tests and what the picture has to show is the triage.
	{ID: "intel-card", Page: "Detection-Engineering", Kind: KindCard,
		Open: "openIntelCard()",
		Ready: "document.getElementById('intel-card').classList.contains('open') && " +
			"document.querySelectorAll('#intel-card .intel-feedrow').length > 0",
		Caveat: "the corpus as it stands on the demo host. Whether there are alerts depends on " +
			"whether somebody ran a refresh — an empty alert list here is the honest state of " +
			"that run, not a broken tab"},
	{ID: "cve-card", Page: "Web-UI", Kind: KindCard,
		Open:  "openCveCard('CVE-2021-44790','81.200.192.10','Apache')",
		Ready: "document.querySelectorAll('#cve-card-CVE-2021-44790 .cve-sec').length>=5",
		Caveat: "the triage is live from NVD, CISA KEV, EPSS, inthewild.io and GitHub — direct " +
			"egress from the console host. The CVE itself was attached to that address by " +
			"VERSION INFERENCE (a Shodan banner match), which the card says before anything else"},
	{ID: "hook-card", Page: "Living-off-Trusted-Sites", Kind: KindCard,
		Open:   "openHookCard()",
		Ready:  "document.getElementById('hook-card').classList.contains('open')",
		Caveat: "the roster is whatever is hooked at capture time. If it is empty, that is the honest state of this demo run — the hook demo is a separate script"},
	{ID: "mir-card", Page: "Living-off-Trusted-Sites", Kind: KindCard,
		Open:   "openMirrorCard()",
		Ready:  "document.getElementById('mir-card').classList.contains('open')",
		Caveat: "the Page Mirror renders a mirrored page into a sandboxed iframe; with no hooked browser it shows its empty state"},
	{ID: "flow-card", Page: "Web-UI", Kind: KindCard,
		Open:  "openFlow()",
		Ready: "document.getElementById('flow-canvas') !== null"},
	{ID: "notepad-card", Page: "Web-UI", Kind: KindCard,
		Open:  "openNotepad()",
		Ready: "document.querySelector('.notepad-card') !== null"},
	{ID: "bof-card", Page: "BOFs", Kind: KindCard,
		Open:  "openBofDesigner()",
		Ready: "document.getElementById('bof-card') !== null"},
	{ID: "threat-card", Page: "Detection-Engineering", Kind: KindCard,
		Open:  "openThreat()",
		Ready: "document.getElementById('threat-card') !== null"},
	{ID: "pretext-card", Page: "Web-UI", Kind: KindCard,
		Open: "openPretextCard()",
		Ready: "document.getElementById('pretext-card').classList.contains('open') && " +
			"document.querySelectorAll('#pretext-card .px-row').length > 0",
		Caveat: "the baked offline pretext library as it ships — authoring only, so nothing in this card sends, builds or dials anything"},
	{ID: "logx-card", Page: "Detection-Engineering", Kind: KindCard,
		Open:   "openLogExplorer()",
		Ready:  "document.getElementById('logx-card') !== null",
		Caveat: "the log explorer over the engagement's own audit trail — operator actions, not target telemetry"},
	{ID: "matrix-card", Page: "Detection-Engineering", Kind: KindCard,
		Open:   "openMatrix()",
		Ready:  "document.getElementById('matrix-card') !== null",
		Caveat: "ATT&CK coverage as this repo maps it: techniques the framework CAN perform, not techniques it was caught performing"},
	{ID: "recon-card", Page: "Stealth-Modules", Kind: KindCard,
		Open:  "openRecon()",
		Ready: "document.getElementById('recon-card') !== null"},
	{ID: "planner-card", Page: "Controller", Kind: KindCard,
		Open:  "openPlanner()",
		Ready: "document.getElementById('planner-card') !== null"},
	{ID: "chat-card", Page: "Multi-Operator", Kind: KindCard,
		Open:   "openChat()",
		Ready:  "document.getElementById('chat-card') !== null",
		Caveat: "only chat CONTENT is operator-sealed; presence and handles are visible to any PSK holder, relaying rascals included"},
	{ID: "ia-card", Page: "Living-off-Trusted-Sites", Kind: KindCard,
		Open:   "openInitialAccess()",
		Ready:  "document.getElementById('ia-card') !== null",
		Caveat: "the initial-access kit builder (ClickFix, BITB, lure pages). Generating a lure is not sending one"},
	{ID: "lc-card", Page: "Feature-Tour", Kind: KindCard,
		Open:  "openLoginClone()",
		Ready: "document.getElementById('lc-card').classList.contains('open')"},
	{ID: "tph-card", Page: "Command-Reference", Kind: KindCard,
		Open:   "openTeamsPhish()",
		Ready:  "document.getElementById('tph-card') !== null",
		Caveat: "the Teams phishing surface with no Teams client behind it — the card renders, the feature cannot be exercised here"},
	{ID: "tlsi-card", Page: "Stealth-Modules", Kind: KindCard,
		Open:   "openClipboardFeed()",
		Ready:  "document.getElementById('tlsi-card') !== null",
		Caveat: "the TLS-intercept / clipboard feed view; empty unless a peer is feeding it"},
	{ID: "topology", Page: "Architecture", Kind: KindCard,
		Open:   "closeHdrMenus()",
		Ready:  "document.querySelectorAll('#topo-svg circle, #topo-svg .node').length > 0",
		Caveat: "the force-directed mesh view. Four rascals in a docker network look tidier than any real mesh"},
}

// topicEntries are the wiki's non-command features: build tooling, generated kits, detection
// content. Their evidence is a command on the OPERATOR host, not on a target.
var topicEntries = []Entry{
	{ID: "kitgen-detect-validate", Page: "Detection-Engineering", Kind: KindShell,
		Cmd:    "go run ./kitgen detect validate",
		Caveat: "a LAX schema lint — it has passed invalid YAML and a `not_*` selection before now. `go test ./kitgen/` and pySigma conversion are the real guards, and two rules still fail backend conversion"},
	{ID: "detection-inventory", Page: "Detection-Engineering", Kind: KindShell,
		Cmd:    "ls detection/sigma/*.yml detection/yara/*.yar | wc -l",
		Caveat: "a count of files, not of coverage. Paired detection content is mandatory for every offensive technique here, but a rule existing is not a rule firing"},
	{ID: "capability-profiles", Page: "Deployment-Modes", Kind: KindShell,
		Cmd:    "./scripts/check-profiles.sh",
		Caveat: "the profile guard: it checks that every capability is reachable from some build profile and that the off-stubs compile — not that the capability works"},
	{ID: "test-suite", Page: "Installation-and-Build", Kind: KindShell,
		Cmd:        "go test ./pkg/... ./controller/ ./kitgen/ ./static/ ./scripts/ 2>&1 | tail -12",
		TimeoutSec: 600,
		Caveat:     "`go build ./...` cannot work in a fresh checkout (kitgen/assets/source.tar.gz is generated and gitignored), which is why the package list is explicit"},
}

// proseEntries are the wiki pages whose content is reasoning rather than a runnable feature.
// Naming them is what makes the page-coverage guard meaningful: a page with no entry is
// either a gap or prose, and the manifest has to say which.
var proseEntries = []Entry{
	{ID: "home", Page: "Home", Kind: KindProse,
		Reason: "the wiki's index: links and a one-paragraph orientation, with nothing to run"},
	{ID: "playbooks", Page: "Playbooks", Kind: KindProse,
		Reason: "an index of working method — how a design is chosen, how a threat model is " +
			"made, why no technique ships without its detection. The playbooks themselves " +
			"live in docs/playbooks/; a screenshot of a method is a screenshot of prose"},
	{ID: "recommendations", Page: "Recommendations", Kind: KindProse,
		Reason: "an opinionated playbook — which deployment mode and which capability profile " +
			"to pick for which engagement. It is a set of judgements, and a screenshot of a " +
			"judgement is still a judgement"},
	{ID: "architecture-diagrams", Page: "Evasion-Architecture-Diagrams", Kind: KindProse,
		Reason: "Mermaid diagrams of the evasion pipeline, rendered by the wiki itself. " +
			"Photographing a diagram the reader is already looking at adds nothing"},
	{ID: "architecture", Page: "Architecture", Kind: KindProse,
		Reason: "the component and trust-boundary description. The live counterpart is the " +
			"topology view, which is photographed above"},
	{ID: "verification-status", Page: "Verification-Status", Kind: KindProse,
		Reason: "the verification ledger: which tier every payload, container and telemetry " +
			"source has actually reached, and where a tier is NOT 'executed', why. It is a " +
			"record of measurements already made — re-running them here would produce the " +
			"same numbers with less context, and the page's whole point is that a claim " +
			"carries its evidence"},
	{ID: "honesty-contract", Page: "OpSec-and-Honesty-Contract", Kind: KindProse,
		Reason: "the contract itself: every feature's rest-gaps, the fixed-colour rules, the " +
			"refusals. It is the document this tour is measured against, not a feature of it"},
	{ID: "persist-opsec-measurement", Page: "Persistence-OpSec-Measurement", Kind: KindProse,
		Reason: "the method for raising a Linux persistence technique to the 'measured' tier — " +
			"a reproducible rig (scripts/test/measure-persist-opsec-linux.sh) and the reasoning " +
			"behind it. The attended run it describes is reserved and does not run in this lab; " +
			"its own `--self-check` is proven by controller/persist_measure_selfcheck_test.go, " +
			"not by a screenshot of the page"},
	{ID: "getting-started", Page: "Getting-Started", Kind: KindShell,
		Cmd: "sed -n '1,28p' scripts/README.md",
		Caveat: "the demo harnesses' own front matter. The tour you are reading was generated " +
			"from a mesh started exactly this way"},
	{ID: "kitgen-surface", Page: "Evasion-and-Kit-Generation", Kind: KindShell,
		Cmd: "go run ./kitgen help 2>&1 | sed -n '1,30p'",
		Caveat: "the kit generator's command surface. Building a kit is deliberately NOT run " +
			"here: it produces a binary, and a tour that leaves artefacts in the tree is a " +
			"tour that changes what it documents"},
	{ID: "kitgen-build", Page: "Evasion-and-Kit-Generation", Kind: KindNone,
		Reason: "generates an obfuscated, signed implant kit. Minutes of build time and a " +
			"binary on disk for a screenshot of a progress bar — and `go build ./...` cannot " +
			"even work in a fresh checkout, because kitgen/assets/source.tar.gz is generated " +
			"and gitignored"},
	{ID: "rascal-agent", Page: "Rascal-Agent", Kind: KindRepl, Cmd: "peers",
		Caveat: "the mesh's own view of its agents. What a rascal IS — capability profile, " +
			"gated build, sleep behaviour — is not visible from a peer list"},
	{ID: "multi-operator", Page: "Multi-Operator", Kind: KindRepl, Cmd: "operator roster",
		Caveat: "presence and handles are visible to any PSK holder, relaying rascals included; " +
			"only chat CONTENT is operator-sealed"},
	{ID: "deployment-modes", Page: "Deployment-Modes", Kind: KindShell,
		Cmd: "go run ./kitgen profiles 2>&1 | sed -n '1,24p'",
		Caveat: "the capability profiles a kit can be built with. A profile is a COMPILE-time " +
			"gate: what is absent from the binary cannot be commanded, and that is the point"},
	{ID: "persistence-surface", Page: "Persistence", Kind: KindRepl, Cmd: "persist", Peer: true,
		Caveat: "usage only. Installing persistence is the one thing a demo must not do: it " +
			"would outlive the demo"},
	{ID: "kubernetes-attack-paths", Page: "Kubernetes-Attack-Paths", Kind: KindProse,
		Reason: "the attack-path reasoning page: it explains the pkg/k8srecon (in-pod collection) / " +
			"pkg/k8sgraph (operator-side path engine + inference rules) split and how a collected " +
			"report becomes least-effort routes to cluster-admin. The RUNNABLE half is the `cloud k8s` " +
			"collector, which has its own tour entry; this page is the analysis it feeds, so it is prose"},
	{ID: "web-traffic-analysis", Page: "Web-Traffic-Analysis", Kind: KindShell,
		Cmd: "go run ./cmd/wlprobe pkg/weblog/testdata 2>&1 | grep -E '^[\u2713\u2717]' ",
		Caveat: "the eleven captured formats, each detected as itself. The corpus is real output " +
			"from Apache, nginx, Caddy and Squid containers — which is why this runs offline and " +
			"why it is a claim rather than an assertion about documentation. The sentry's own " +
			"control (the beacon produces no finding) is in the package's tests, not here, " +
			"because a screenshot of a passing test is not a demonstration"},
}

// AllEntries is the tour, in page order.
func AllEntries() []Entry {
	out := make([]Entry, 0, len(commandEntries)+len(cardEntries)+len(topicEntries))
	out = append(out, commandEntries...)
	out = append(out, cardEntries...)
	out = append(out, topicEntries...)
	out = append(out, proseEntries...)
	return out
}
