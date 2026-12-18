package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"internal/sync-mesh/pkg/recon"
	"internal/sync-mesh/pkg/tui"
	"sort"
	"strings"
	"time"
)

// RadarResult matches agent's struct
type RadarResult struct {
	PeerID    string `json:"peer_id"`
	Latency   int64  `json:"latency_ms"`
	Timestamp int64  `json:"timestamp"`
}

func runRadar() {
	fmt.Println()
	printRadarAnimation()

	// Request radar scan from agent
	resp, err := client.Send("radar", "3s")
	if err != nil {
		fmt.Println("Radar failed:", err)
		return
	}

	var results []RadarResult
	if err := json.Unmarshal([]byte(resp), &results); err != nil {
		fmt.Println("Failed to parse radar results")
		return
	}

	// Sort by latency
	sort.Slice(results, func(i, j int) bool {
		return results[i].Latency < results[j].Latency
	})

	printRadarResults(results)
}

func printRadarAnimation() {
	frames := []string{
		"    ◜    ",
		"     ◝   ",
		"      ◞  ",
		"       ◟ ",
		"      ◞  ",
		"     ◝   ",
		"    ◜    ",
		"   ◟     ",
		"  ◞      ",
		" ◝       ",
		"  ◞      ",
		"   ◟     ",
	}

	fmt.Printf("  %s⟳%s Scanning network ", tui.Yellow, tui.Reset)
	for i := 0; i < 12; i++ {
		fmt.Printf("\r  Scanning network %s", frames[i%len(frames)])
		time.Sleep(250 * time.Millisecond)
	}
	fmt.Print("\r                              \r")
}

func printRadarResults(results []RadarResult) {
	box := tui.Gray
	r := tui.Reset

	if len(results) == 0 {
		fmt.Printf("  %s╭─────────────────────────────────╮%s\n", box, r)
		fmt.Printf("  %s│%s  📡 RADAR - No nodes detected   %s│%s\n", box, r, box, r)
		fmt.Printf("  %s╰─────────────────────────────────╯%s\n", box, r)
		return
	}

	fmt.Printf("\n  %s╭───────────────────────────────────────────────────────────────────╮%s\n", box, r)
	fmt.Printf("  %s│%s              📡 RADAR SCAN  %s·%s  %s%d%s node(s) detected               %s│%s\n", box, r, tui.Gray, r, tui.BrightGreen, len(results), r, box, r)
	fmt.Printf("  %s├───────────────────────────────────────────────────────────────────┤%s\n", box, r)

	for i, res := range results {
		var signal, signalColor string
		switch {
		case res.Latency < 50:
			signalColor = tui.BrightGreen
			signal = "████▓░░ EXCELLENT"
		case res.Latency < 100:
			signalColor = tui.Green
			signal = "███▓░░░ GOOD"
		case res.Latency < 200:
			signalColor = tui.Yellow
			signal = "██▓░░░░ FAIR"
		case res.Latency < 500:
			signalColor = tui.Red
			signal = "█▓░░░░░ WEAK"
		default:
			signalColor = tui.BrightRed
			signal = "▓░░░░░░ POOR"
		}

		short := res.PeerID
		if len(short) > 18 {
			short = short[:18]
		}
		latencyColor := tui.BrightWhite
		if res.Latency > 200 {
			latencyColor = tui.Red
		} else if res.Latency > 100 {
			latencyColor = tui.Yellow
		}

		fmt.Printf("  %s│%s  %s%2d.%s %s%-18s%s  %s%4dms%s  %s%s%s  %s│%s\n",
			box, r, tui.Gray, i+1, r, tui.BrightCyan, short, r, latencyColor, res.Latency, r, signalColor, signal, r, box, r)
	}

	fmt.Printf("  %s╰───────────────────────────────────────────────────────────────────╯%s\n\n", box, r)
}

// ScanResult mirrors the agent-side struct.
type ScanResult struct {
	IP        string `json:"ip"`
	Alive     bool   `json:"alive"`
	OpenPorts []int  `json:"open_ports,omitempty"`
	Latency   int64  `json:"latency_ms,omitempty"`
	Hostname  string `json:"hostname,omitempty"`
}

// printSprayResults renders the spray JSON report: valid hits first, then a
// run summary (attempts, lockouts, abort status). Falls back to raw output if
// the payload is not the report envelope.
func printSprayResults(raw string) {
	var rep recon.SprayReport
	if err := json.Unmarshal([]byte(raw), &rep); err != nil {
		fmt.Println(raw)
		return
	}
	r := tui.Reset

	if rep.DryRun {
		fmt.Printf("\n  %sSPRAY (dry-run)%s — planned %s%d%s attempt(s) across %d target(s) × %d user(s); no auth performed\n\n",
			tui.BrightWhite, r, tui.Cyan, len(rep.Results), r, rep.Targets, rep.Users)
		return
	}

	if len(rep.Valid) > 0 {
		fmt.Printf("\n  %sVALID CREDENTIALS%s — %s%d%s hit(s)\n", tui.BrightGreen, r, tui.BrightGreen, len(rep.Valid), r)
		for _, v := range rep.Valid {
			fmt.Printf("    %s✓%s %s\\%s on %s%s%s\n", tui.BrightGreen, r, rep.Domain, v.User, tui.Cyan, v.Host, r)
		}
	} else {
		fmt.Printf("\n  %sSPRAY%s — no valid credentials found\n", tui.BrightWhite, r)
	}

	fmt.Printf("    %sattempts=%d  lockouts=%d%s", tui.Dim, rep.Attempts, rep.Lockouts, r)
	if rep.Aborted {
		fmt.Printf("  %s⚠ ABORTED: %s%s", tui.Yellow, rep.AbortReason, r)
	}
	fmt.Println()
	if rep.Lockouts > 0 {
		fmt.Printf("  %s⚠ %d account lockout(s) triggered — review before continuing.%s\n", tui.Yellow, rep.Lockouts, r)
	}
	fmt.Println()
}

// printReconResults renders the recon report: a per-host risk table
// (signing / auth / shares) plus the execution-host AV/EDR posture and the
// honest rest-gap list. Falls back to raw output if the payload is not the
// report envelope.
func printReconResults(raw string) {
	var rep recon.ReconReport
	if err := json.Unmarshal([]byte(raw), &rep); err != nil {
		fmt.Println(raw)
		return
	}
	r := tui.Reset

	fmt.Printf("\n  %sRECON%s — %s%d%s target(s)", tui.BrightWhite, r, tui.Cyan, rep.Targets, r)
	if rep.Domain != "" {
		fmt.Printf(" in %s%s%s", tui.Cyan, rep.Domain, r)
	}
	fmt.Println()

	riskColor := func(risk string) string {
		switch risk {
		case "high":
			return tui.BrightRed
		case "medium":
			return tui.Yellow
		default:
			return tui.Gray
		}
	}
	for _, h := range rep.Hosts {
		if !h.Reachable {
			fmt.Printf("    %s✗%s %s%s%s — unreachable", tui.Dim, r, tui.Cyan, h.Host, r)
			if h.Error != "" {
				fmt.Printf(" (%s%s%s)", tui.Dim, h.Error, r)
			}
			fmt.Println()
			continue
		}
		sign := tui.BrightRed + "signing:OFF" + r
		if h.SigningRequired {
			sign = tui.Gray + "signing:required" + r
		}
		auth := tui.Gray + h.AuthOutcome + r
		if h.Authenticated {
			auth = tui.BrightGreen + "auth:valid" + r
		}
		fmt.Printf("    %s[%s]%s %s%s%s  %s  %s", riskColor(h.Risk), strings.ToUpper(h.Risk), r, tui.Cyan, h.Host, r, sign, auth)
		if h.AdminShare {
			fmt.Printf("  %sADMIN$%s", tui.BrightRed, r)
		}
		fmt.Println()
		if len(h.Shares) > 0 {
			fmt.Printf("        %sshares:%s %s\n", tui.Dim, r, strings.Join(h.Shares, ", "))
		}
		for _, n := range h.RiskNotes {
			fmt.Printf("        %s• %s%s\n", tui.Dim, n, r)
		}
	}

	if rep.ExecutionHost != nil && len(rep.ExecutionHost.Products) > 0 {
		fmt.Printf("\n  %sExecution-host posture%s (this rascal, %d processes):\n", tui.BrightWhite, r, rep.ExecutionHost.ProcessCount)
		for _, p := range rep.ExecutionHost.Products {
			fmt.Printf("    %s[%-4s]%s %s risk=%s\n", tui.Dim, strings.ToUpper(p.Type), r, p.Name, p.RiskLevel)
		}
	}

	if len(rep.RestGaps) > 0 {
		fmt.Printf("\n  %sNot collected (rest-gaps — absence is NOT proof of a clean host):%s\n", tui.Gray, r)
		for _, g := range rep.RestGaps {
			fmt.Printf("    %s· %s%s\n", tui.Dim, g, r)
		}
	}
	fmt.Println()
}

func printLDAPResults(raw string) {
	var rep recon.LDAPReport
	if err := json.Unmarshal([]byte(raw), &rep); err != nil {
		fmt.Println(raw)
		return
	}
	r := tui.Reset

	fmt.Printf("\n  %sLDAP DOMAIN ENUM%s", tui.BrightWhite, r)
	if rep.Domain != "" {
		fmt.Printf(" — %s%s%s", tui.Cyan, rep.Domain, r)
	}
	fmt.Printf("  %s%s%s\n", tui.Dim, rep.BaseDN, r)

	enabledTag := func(enabled bool) string {
		if enabled {
			return ""
		}
		return tui.Dim + " (disabled)" + r
	}

	if len(rep.Kerberoastable) > 0 {
		fmt.Printf("\n  %sKerberoastable%s %s(SPN present — candidates, not extracted tickets)%s\n", tui.Yellow, r, tui.Dim, r)
		for _, a := range rep.Kerberoastable {
			fmt.Printf("    %s%s%s%s  %s%s%s\n", tui.BrightGreen, a.SAMAccountName, r, enabledTag(a.Enabled), tui.Dim, strings.Join(a.SPNs, ", "), r)
		}
	}
	if len(rep.ASREPRoastable) > 0 {
		fmt.Printf("\n  %sAS-REP roastable%s %s(no Kerberos pre-auth — candidates)%s\n", tui.Yellow, r, tui.Dim, r)
		for _, a := range rep.ASREPRoastable {
			fmt.Printf("    %s%s%s%s\n", tui.BrightGreen, a.SAMAccountName, r, enabledTag(a.Enabled))
		}
	}
	if len(rep.Delegation) > 0 {
		fmt.Printf("\n  %sDelegation%s\n", tui.BrightRed, r)
		for _, d := range rep.Delegation {
			fmt.Printf("    %s[%s]%s %s%s%s", tui.BrightRed, d.Type, r, tui.Cyan, d.Principal, r)
			if len(d.Targets) > 0 {
				fmt.Printf("  %s→ %s%s", tui.Dim, strings.Join(d.Targets, ", "), r)
			}
			fmt.Println()
			if d.Note != "" {
				fmt.Printf("        %s• %s%s\n", tui.Dim, d.Note, r)
			}
		}
	}
	if len(rep.Trusts) > 0 {
		fmt.Printf("\n  %sTrusts%s\n", tui.BrightWhite, r)
		for _, t := range rep.Trusts {
			trans := "non-transitive"
			if t.Transitive {
				trans = "transitive"
			}
			fmt.Printf("    %s%s%s  %s%s / %s / %s%s", tui.Cyan, t.Partner, r, tui.Dim, t.Direction, t.Type, trans, r)
			if len(t.Attributes) > 0 {
				fmt.Printf("  [%s]", strings.Join(t.Attributes, ","))
			}
			fmt.Println()
		}
	}
	if len(rep.LAPS) > 0 {
		fmt.Printf("\n  %sLAPS passwords%s %s(recovered — treat as loot)%s\n", tui.BrightRed, r, tui.Dim, r)
		for _, l := range rep.LAPS {
			acct := ""
			if l.Account != "" {
				acct = tui.Dim + " " + l.Account + ":" + r
			}
			fmt.Printf("    %s%s%s%s %s%s%s", tui.Cyan, l.Computer, r, acct, tui.BrightGreen, l.Password, r)
			if l.Expiration != "" {
				fmt.Printf("  %s(exp %s)%s", tui.Dim, l.Expiration, r)
			}
			fmt.Printf("  %s[%s]%s\n", tui.Dim, l.Source, r)
		}
	}

	if len(rep.Errors) > 0 {
		fmt.Printf("\n  %sSection errors:%s\n", tui.Yellow, r)
		for _, e := range rep.Errors {
			fmt.Printf("    %s! %s%s\n", tui.Dim, e, r)
		}
	}
	if len(rep.RestGaps) > 0 {
		fmt.Printf("\n  %sRest-gaps (out of scope / not attempted):%s\n", tui.Gray, r)
		for _, g := range rep.RestGaps {
			fmt.Printf("    %s· %s%s\n", tui.Dim, g, r)
		}
	}
	fmt.Println()
}

// printWinRMResults renders the WinRM execution report: the command,
// its exit status, stdout/stderr, and the always-present rest-gaps. Falls back
// to raw output if the payload is not the report.
func printWinRMResults(raw string) {
	var rep recon.WinRMReport
	if err := json.Unmarshal([]byte(raw), &rep); err != nil {
		fmt.Println(raw)
		return
	}
	r := tui.Reset

	status := tui.BrightGreen + "OK" + r
	if !rep.Succeeded {
		status = tui.BrightRed + "FAIL" + r
	}
	fmt.Printf("\n  %sWinRM EXEC%s %s%s://%s:%d%s  %s%s%s  exit=%s%d%s  [%s]\n",
		tui.BrightWhite, r, tui.Dim, rep.Transport, rep.Host, rep.Port, r,
		tui.Cyan, rep.Shell, r, tui.Yellow, rep.ExitCode, r, status)
	fmt.Printf("  %s$ %s%s\n", tui.Dim, rep.Command, r)

	if rep.Error != "" {
		fmt.Printf("\n  %s! %s%s\n", tui.BrightRed, rep.Error, r)
	}
	if rep.Stdout != "" {
		fmt.Printf("\n  %sstdout%s\n", tui.BrightWhite, r)
		for _, line := range strings.Split(rep.Stdout, "\n") {
			fmt.Printf("    %s\n", line)
		}
	}
	if rep.Stderr != "" {
		fmt.Printf("\n  %sstderr%s\n", tui.Yellow, r)
		for _, line := range strings.Split(rep.Stderr, "\n") {
			fmt.Printf("    %s%s%s\n", tui.Dim, line, r)
		}
	}
	if len(rep.RestGaps) > 0 {
		fmt.Printf("\n  %sRest-gaps (out of scope / not attempted):%s\n", tui.Gray, r)
		for _, g := range rep.RestGaps {
			fmt.Printf("    %s· %s%s\n", tui.Dim, g, r)
		}
	}
	fmt.Println()
}

// printWQLResults renders a WQLReport: the resolved query + namespace, the
// exact remote PowerShell, the returned rows, and rest-gaps. Falls back to raw
// output if the payload is not the expected envelope.
func printWQLResults(raw string) {
	var rep recon.WQLReport
	if err := json.Unmarshal([]byte(raw), &rep); err != nil {
		fmt.Println(raw)
		return
	}
	r := tui.Reset

	status := tui.BrightGreen + "OK" + r
	if !rep.Succeeded {
		status = tui.BrightRed + "FAIL" + r
	}
	name := rep.QueryName
	if name == "" {
		name = "raw"
	}
	fmt.Printf("\n  %sWQL RECON%s %s%s://%s:%d%s  %s%s%s  ns=%s%s%s  fmt=%s%s%s  [%s]\n",
		tui.BrightWhite, r, tui.Dim, rep.Transport, rep.Host, rep.Port, r,
		tui.Cyan, name, r, tui.Cyan, rep.Namespace, r, tui.Dim, rep.Format, r, status)
	fmt.Printf("  %s%s%s\n", tui.Dim, rep.Query, r)
	if rep.PSCommand != "" {
		fmt.Printf("  %sps> %s%s\n", tui.Dim, rep.PSCommand, r)
	}

	if rep.Opsec != "" {
		fmt.Printf("\n  %s⚠ OpSec: %s%s\n", tui.Yellow, rep.Opsec, r)
	}
	if rep.Error != "" {
		fmt.Printf("\n  %s! %s%s\n", tui.BrightRed, rep.Error, r)
	}
	if rep.Rows != "" {
		fmt.Printf("\n  %srows%s\n", tui.BrightWhite, r)
		for _, line := range strings.Split(rep.Rows, "\n") {
			fmt.Printf("    %s\n", line)
		}
	} else if rep.Error == "" && rep.Succeeded {
		fmt.Printf("\n  %s(no matching instances)%s\n", tui.Dim, r)
	}
	if rep.Stderr != "" {
		fmt.Printf("\n  %sstderr%s\n", tui.Yellow, r)
		for _, line := range strings.Split(rep.Stderr, "\n") {
			fmt.Printf("    %s%s%s\n", tui.Dim, line, r)
		}
	}
	if len(rep.RestGaps) > 0 {
		fmt.Printf("\n  %sRest-gaps (out of scope / not attempted):%s\n", tui.Gray, r)
		for _, g := range rep.RestGaps {
			fmt.Printf("    %s· %s%s\n", tui.Dim, g, r)
		}
	}
	fmt.Println()
}

// queueStatusText renders a fixed-width, colored status label for the queue list.
func queueStatusText(s cmdStatus) string {
	switch s {
	case cmdDone:
		return tui.BrightGreen + "done   " + tui.Reset
	case cmdError:
		return tui.BrightRed + "error  " + tui.Reset
	default:
		return tui.Yellow + "running" + tui.Reset
	}
}

// printCommandQueue renders the command queue for the REPL `queue` command.
// Bare `queue` lists tracked commands (newest first); `queue <id>` shows one
// command's full output. The queue holds web-UI commands and every async /
// long-running result (results that would otherwise only flash by inline).
func printCommandQueue(args []string) {
	r := tui.Reset
	if len(args) >= 1 && args[0] != "" && args[0] != "list" {
		it, ok := commandQueue.get(args[0])
		if !ok {
			fmt.Println(tui.Err("No tracked command matching " + args[0] + " (run bare `queue` to list)"))
			return
		}
		peer := ""
		if it.PeerShort != "" {
			peer = fmt.Sprintf("  %s@%s%s", tui.Dim, it.PeerShort, r)
		}
		fmt.Printf("\n  %s[%s]%s %s  %s%s%s%s\n", tui.Gray, it.Short, r, queueStatusText(it.Status), tui.Cyan, it.Command, r, peer)
		switch {
		case it.Output != "":
			fmt.Printf("\n%s\n", it.Output)
		case it.Status == cmdRunning:
			fmt.Printf("\n  %s(still running — no output yet)%s\n", tui.Dim, r)
		default:
			fmt.Printf("\n  %s(no output)%s\n", tui.Dim, r)
		}
		return
	}

	items := commandQueue.list()
	if len(items) == 0 {
		fmt.Printf("  %sNo commands tracked yet. Async/long-running and web-UI commands appear here.%s\n", tui.Dim, r)
		return
	}
	running, done, errored := commandQueue.counts()
	fmt.Printf("\n  %sCommand queue%s  (%s%d running%s · %s%d done%s · %s%d error%s)\n",
		tui.BrightWhite, r, tui.Yellow, running, r, tui.BrightGreen, done, r, tui.BrightRed, errored, r)
	for _, it := range items {
		age := time.Since(it.Updated).Round(time.Second)
		size := ""
		if it.OutputLen > 0 {
			size = fmt.Sprintf("  %s%dB%s", tui.Dim, it.OutputLen, r)
		}
		peer := ""
		if it.PeerShort != "" {
			peer = fmt.Sprintf("  %s@%s%s", tui.Dim, it.PeerShort, r)
		}
		fmt.Printf("  %s[%s]%s %s  %s%s ago%s  %s%s%s%s%s\n",
			tui.Gray, it.Short, r, queueStatusText(it.Status), tui.Dim, age, r, tui.Cyan, it.Command, r, peer, size)
	}
	fmt.Printf("  %squeue <id>%s to view a command's full output.\n", tui.Dim, r)
}

// printJSONResult pretty-prints a JSON payload (indented), falling back to the
// raw string for error messages or non-JSON output.
func printJSONResult(raw string) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return
	}
	if trimmed[0] != '{' && trimmed[0] != '[' {
		fmt.Println(raw) // error string or plain text
		return
	}
	var buf bytes.Buffer
	if err := json.Indent(&buf, []byte(trimmed), "  ", "  "); err != nil {
		fmt.Println(raw)
		return
	}
	fmt.Println("  " + buf.String())
}

// printNetshareResults renders the netshare-search JSON envelope: a share list,
// a directory/search entry table, a text preview (cat), or a downloaded-file
// summary (get). Falls back to raw output if the payload is not the envelope.
func printNetshareResults(raw string) {
	var res struct {
		Host    string   `json:"host"`
		Action  string   `json:"action"`
		Shares  []string `json:"shares"`
		Entries []struct {
			Share string `json:"share"`
			Path  string `json:"path"`
			Size  int64  `json:"size"`
			IsDir bool   `json:"dir"`
		} `json:"entries"`
		Content string `json:"content"`
		File    *struct {
			Path string `json:"path"`
			Size int    `json:"size"`
			Data string `json:"data"`
		} `json:"file"`
	}
	if err := json.Unmarshal([]byte(raw), &res); err != nil {
		fmt.Println(raw) // error string or unexpected payload
		return
	}

	box, r := tui.Gray, tui.Reset

	switch {
	case len(res.Shares) > 0:
		fmt.Printf("\n  %s%s%s — %s%d%s share(s) on %s%s%s\n", tui.BrightWhite, "SMB SHARES", r, tui.BrightGreen, len(res.Shares), r, tui.Cyan, res.Host, r)
		for _, s := range res.Shares {
			fmt.Printf("    %s•%s %s\n", box, r, s)
		}
		fmt.Println()

	case len(res.Entries) > 0:
		files, dirs := 0, 0
		for _, e := range res.Entries {
			if e.IsDir {
				dirs++
			} else {
				files++
			}
		}
		fmt.Printf("\n  %s%s%s — %s%d%s file(s), %s%d%s dir(s) on %s%s%s\n", tui.BrightWhite, strings.ToUpper(res.Action), r, tui.BrightGreen, files, r, tui.Yellow, dirs, r, tui.Cyan, res.Host, r)
		for _, e := range res.Entries {
			kind := tui.BrightCyan + "FILE" + r
			size := fmt.Sprintf("%d", e.Size)
			if e.IsDir {
				kind = tui.Yellow + "DIR " + r
				size = "-"
			}
			fmt.Printf("    %s[%s]%s %s\\%s  %s(%s)%s\n", box, kind, r, e.Share, e.Path, tui.Dim, size, r)
		}
		fmt.Println()

	case res.Content != "":
		fmt.Printf("\n  %s── %s (%d bytes preview) ──%s\n", box, res.Action, len(res.Content), r)
		fmt.Println(res.Content)
		fmt.Println()

	case res.File != nil:
		fmt.Printf("\n  %s✓%s Downloaded %s%s%s (%s%d%s bytes). Base64 in raw result.\n\n", tui.Green, r, tui.Cyan, res.File.Path, r, tui.BrightGreen, res.File.Size, r)

	default:
		fmt.Printf("\n  %sNo shares/entries matched on %s.%s\n\n", box, res.Host, r)
	}
}

func printScanResults(raw string) {
	var results []ScanResult
	if err := json.Unmarshal([]byte(raw), &results); err != nil {
		// Might be an error string
		fmt.Println(raw)
		return
	}

	box := tui.Gray
	r := tui.Reset

	if len(results) == 0 {
		fmt.Printf("\n  %s╭────────────────────────────────────╮%s\n", box, r)
		fmt.Printf("  %s│%s  SCAN - No alive hosts detected    %s│%s\n", box, r, box, r)
		fmt.Printf("  %s╰────────────────────────────────────╯%s\n\n", box, r)
		return
	}

	fmt.Printf("\n  %s╭──────────────────────────────────────────────────────────────────────────╮%s\n", box, r)
	fmt.Printf("  %s│%s                  NETWORK SCAN  %s·%s  %s%d%s alive host(s)                       %s│%s\n", box, r, tui.Gray, r, tui.BrightGreen, len(results), r, box, r)
	fmt.Printf("  %s├──────────────────────────────────────────────────────────────────────────┤%s\n", box, r)

	for i, res := range results {
		portsStr := ""
		for j, p := range res.OpenPorts {
			if j > 0 {
				portsStr += ","
			}
			portsStr += fmt.Sprintf("%d", p)
		}
		if len(portsStr) > 24 {
			portsStr = portsStr[:21] + "..."
		}

		host := res.Hostname
		if host == "" {
			host = "-"
		}
		if len(host) > 20 {
			host = host[:17] + "..."
		}

		latencyColor := tui.BrightWhite
		if res.Latency > 500 {
			latencyColor = tui.Red
		} else if res.Latency > 100 {
			latencyColor = tui.Yellow
		}

		fmt.Printf("  %s│%s  %s%2d.%s %s%-15s%s  %s%4dms%s  ports: %s%-24s%s  %s%-20s%s  %s│%s\n",
			box, r, tui.Gray, i+1, r, tui.BrightCyan, res.IP, r,
			latencyColor, res.Latency, r,
			tui.BrightGreen, portsStr, r,
			tui.Dim, host, r,
			box, r)
	}

	fmt.Printf("  %s╰──────────────────────────────────────────────────────────────────────────╯%s\n\n", box, r)
}

// lateralTarget mirrors pkg/lateral.Target for pretty-printing discover output.
type lateralTarget struct {
	IP       string   `json:"ip,omitempty"`
	Hostname string   `json:"hostname,omitempty"`
	MAC      string   `json:"mac,omitempty"`
	Ports    []int    `json:"ports,omitempty"`
	Sources  []string `json:"sources,omitempty"`
}

// lateralValidateResult mirrors pkg/lateral.ValidateResult.
type lateralValidateResult struct {
	Target   string `json:"target"`
	Protocol string `json:"protocol"`
	User     string `json:"user"`
	Success  bool   `json:"success"`
	Detail   string `json:"detail,omitempty"`
}

func printDiscoverResults(raw string) {
	var targets []lateralTarget
	if err := json.Unmarshal([]byte(raw), &targets); err != nil {
		fmt.Println(raw) // likely an error string
		return
	}

	box := tui.Gray
	r := tui.Reset

	if len(targets) == 0 {
		fmt.Printf("\n  %s╭────────────────────────────────────────╮%s\n", box, r)
		fmt.Printf("  %s│%s  DISCOVER - No lateral targets found    %s│%s\n", box, r, box, r)
		fmt.Printf("  %s╰────────────────────────────────────────╯%s\n\n", box, r)
		return
	}

	fmt.Printf("\n  %s╭──────────────────────────────────────────────────────────────────────────╮%s\n", box, r)
	fmt.Printf("  %s│%s               LATERAL DISCOVERY  %s·%s  %s%d%s target(s)                        %s│%s\n", box, r, tui.Gray, r, tui.BrightGreen, len(targets), r, box, r)
	fmt.Printf("  %s├──────────────────────────────────────────────────────────────────────────┤%s\n", box, r)

	for i, t := range targets {
		id := t.IP
		if id == "" {
			id = t.Hostname
		}
		if len(id) > 22 {
			id = id[:19] + "..."
		}

		portsStr := ""
		for j, p := range t.Ports {
			if j > 0 {
				portsStr += ","
			}
			portsStr += fmt.Sprintf("%d", p)
		}
		if portsStr == "" {
			portsStr = "-"
		}
		if len(portsStr) > 16 {
			portsStr = portsStr[:13] + "..."
		}

		src := strings.Join(t.Sources, ",")
		if len(src) > 22 {
			src = src[:19] + "..."
		}

		fmt.Printf("  %s│%s  %s%2d.%s %s%-22s%s  ports: %s%-16s%s  %s%-22s%s  %s│%s\n",
			box, r, tui.Gray, i+1, r, tui.BrightCyan, id, r,
			tui.BrightGreen, portsStr, r,
			tui.Dim, src, r,
			box, r)
	}

	fmt.Printf("  %s╰──────────────────────────────────────────────────────────────────────────╯%s\n\n", box, r)
}

func printValidateResults(raw string) {
	var results []lateralValidateResult
	if err := json.Unmarshal([]byte(raw), &results); err != nil {
		fmt.Println(raw) // likely an error string
		return
	}

	box := tui.Gray
	r := tui.Reset

	if len(results) == 0 {
		fmt.Printf("\n  %s╭────────────────────────────────────╮%s\n", box, r)
		fmt.Printf("  %s│%s  VALIDATE - No results              %s│%s\n", box, r, box, r)
		fmt.Printf("  %s╰────────────────────────────────────╯%s\n\n", box, r)
		return
	}

	hits := 0
	for _, res := range results {
		if res.Success {
			hits++
		}
	}

	fmt.Printf("\n  %s╭──────────────────────────────────────────────────────────────────────────╮%s\n", box, r)
	fmt.Printf("  %s│%s            CREDENTIAL VALIDATION  %s·%s  %s%d%s hit(s) / %s%d%s tried                 %s│%s\n", box, r, tui.Gray, r, tui.BrightGreen, hits, r, tui.BrightWhite, len(results), r, box, r)
	fmt.Printf("  %s├──────────────────────────────────────────────────────────────────────────┤%s\n", box, r)

	for i, res := range results {
		mark := tui.Red + "✗" + r
		if res.Success {
			mark = tui.BrightGreen + "✓" + r
		}

		target := res.Target
		if len(target) > 22 {
			target = target[:19] + "..."
		}
		user := res.User
		if len(user) > 14 {
			user = user[:11] + "..."
		}
		detail := res.Detail
		if len(detail) > 26 {
			detail = detail[:23] + "..."
		}

		fmt.Printf("  %s│%s  %s%2d.%s %s  %s%-22s%s  %s%-14s%s  %s%-26s%s  %s│%s\n",
			box, r, tui.Gray, i+1, r, mark,
			tui.BrightCyan, target, r,
			tui.Yellow, user, r,
			tui.Dim, detail, r,
			box, r)
	}

	fmt.Printf("  %s╰──────────────────────────────────────────────────────────────────────────╯%s\n\n", box, r)
}

// lateralDeployResult mirrors pkg/lateral.DeployResult.
type lateralDeployResult struct {
	Target     string `json:"target"`
	User       string `json:"user"`
	Success    bool   `json:"success"`
	RemotePath string `json:"remote_path,omitempty"`
	Detail     string `json:"detail,omitempty"`
}

func printDeployResults(raw string) {
	var res lateralDeployResult
	if err := json.Unmarshal([]byte(raw), &res); err != nil {
		fmt.Println(raw) // likely an error string (e.g. out-of-scope refusal)
		return
	}

	box := tui.Gray
	r := tui.Reset

	status := tui.Red + "✗ FAILED" + r
	if res.Success {
		status = tui.BrightGreen + "✓ DEPLOYED" + r
	}

	fmt.Printf("\n  %s╭──────────────────────────────────────────────────────────────────────────╮%s\n", box, r)
	fmt.Printf("  %s│%s  LATERAL DEPLOY  %s·%s  %s                                                 %s│%s\n", box, r, tui.Gray, r, status, box, r)
	fmt.Printf("  %s├──────────────────────────────────────────────────────────────────────────┤%s\n", box, r)
	fmt.Printf("  %s│%s  target: %s%-30s%s  user: %s%-20s%s   %s│%s\n", box, r, tui.BrightCyan, trunc(res.Target, 30), r, tui.Yellow, trunc(res.User, 20), r, box, r)
	if res.RemotePath != "" {
		fmt.Printf("  %s│%s  path:   %s%-63s%s %s│%s\n", box, r, tui.Dim, trunc(res.RemotePath, 63), r, box, r)
	}
	if res.Detail != "" {
		fmt.Printf("  %s│%s  detail: %s%-63s%s %s│%s\n", box, r, tui.Dim, trunc(res.Detail, 63), r, box, r)
	}
	fmt.Printf("  %s╰──────────────────────────────────────────────────────────────────────────╯%s\n\n", box, r)
}

func trunc(s string, n int) string {
	if len(s) <= n {
		return s
	}
	if n <= 3 {
		return s[:n]
	}
	return s[:n-3] + "..."
}

// harvestFinding mirrors pkg/harvest.Finding for pretty-printing.
type harvestFinding struct {
	Collector string `json:"collector"`
	Type      string `json:"type"`
	Path      string `json:"path,omitempty"`
	Encrypted bool   `json:"encrypted,omitempty"`
	Preview   string `json:"preview,omitempty"`
	Detail    string `json:"detail,omitempty"`
	Value     string `json:"value,omitempty"`
}

// harvestResult mirrors pkg/harvest.Result.
type harvestResult struct {
	Findings []harvestFinding `json:"findings"`
	Warnings []string         `json:"warnings,omitempty"`
	Errors   []string         `json:"errors,omitempty"`
	Full     bool             `json:"full"`
}

func printHarvestResults(raw string) {
	var res harvestResult
	if err := json.Unmarshal([]byte(raw), &res); err != nil {
		fmt.Println(raw) // likely an error string
		return
	}

	box := tui.Gray
	r := tui.Reset

	// OpSec warnings first — they are the whole point of the loud/full options.
	for _, w := range res.Warnings {
		fmt.Println(tui.Warn(w))
	}

	if len(res.Findings) == 0 {
		fmt.Printf("\n  %s╭────────────────────────────────────────╮%s\n", box, r)
		fmt.Printf("  %s│%s  HARVEST - No credentials found         %s│%s\n", box, r, box, r)
		fmt.Printf("  %s╰────────────────────────────────────────╯%s\n\n", box, r)
		for _, e := range res.Errors {
			fmt.Printf("  %s· %s%s\n", tui.Dim, e, r)
		}
		return
	}

	title := "CREDENTIAL HARVEST"
	if res.Full {
		title += "  (FULL MATERIAL)"
	}
	fmt.Printf("\n  %s╭──────────────────────────────────────────────────────────────────────────╮%s\n", box, r)
	fmt.Printf("  %s│%s  %s%-40s%s  %s·%s  %s%d%s finding(s)          %s│%s\n", box, r, tui.BrightWhite, title, r, tui.Gray, r, tui.BrightGreen, len(res.Findings), r, box, r)
	fmt.Printf("  %s├──────────────────────────────────────────────────────────────────────────┤%s\n", box, r)

	for i, f := range res.Findings {
		enc := " "
		if f.Encrypted {
			enc = tui.Yellow + "🔒" + r
		}
		typ := f.Type
		if len(typ) > 22 {
			typ = typ[:19] + "..."
		}
		// Prefer the redacted preview; the collector guarantees it is safe.
		info := f.Preview
		if f.Detail != "" {
			info = f.Detail + " · " + info
		}
		if len(info) > 40 {
			info = info[:37] + "..."
		}
		fmt.Printf("  %s│%s  %s%2d.%s %s %s%-10s%s %s%-22s%s %s%-40s%s %s│%s\n",
			box, r, tui.Gray, i+1, r, enc,
			tui.Cyan, f.Collector, r,
			tui.BrightCyan, typ, r,
			tui.Dim, info, r,
			box, r)
	}

	fmt.Printf("  %s╰──────────────────────────────────────────────────────────────────────────╯%s\n", box, r)

	// Paths (full width) under the table for reference.
	for i, f := range res.Findings {
		if f.Path != "" {
			fmt.Printf("    %s%2d.%s %s%s%s\n", tui.Gray, i+1, r, tui.Dim, trunc(f.Path, 90), r)
		}
	}
	if res.Full {
		fmt.Printf("  %sFull secret material is present in the JSON response (value fields).%s\n", tui.Yellow, r)
	}
	for _, e := range res.Errors {
		fmt.Printf("  %s· %s%s\n", tui.Dim, e, r)
	}
	fmt.Println()
}
