package main

// Crackcoon — Transportable Detonation Chamber (TDC) driver.
//
// The analog of the Cheshire relay for Adaptix: an operator-host command that
// submits a payload to a self-contained detonation lab, runs it for real, and
// pretty-prints the combined verdict + per-scanner findings. It drives the TDC's
// web API (DetonatorAgent for execution, LitterBox for static/dynamic/beacon
// scanning, Fibratus/Rustinel for EDR/Sigma) through one endpoint — see pkg/tdc.
//
// This is operator-LOCAL, exactly like the external-tool runner (external.go):
// it runs in the controller process and hits the lab host directly. It touches
// neither the mesh nor a peer, so it is a global command, not a peer command.
//
// HONEST CAVEATS (surfaced to the operator):
//   - The lab web API has no auth by design; only point Crackcoon at a TDC you
//     control (LAN / localhost). The base URL is treated as trusted.
//   - The verdict is the LAB's aggregate (its EDR + LitterBox + beacon scanners),
//     NOT production EDR coverage. A CLEAN here means "the lab's detectors did not
//     fire", not "undetectable".
//   - The sample is uploaded to the lab; the TDC web proxy exposes no delete
//     route, so Crackcoon does not scrub it — reset the lab when done.

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"internal/sync-mesh/pkg/audit"
	"internal/sync-mesh/pkg/tdc"
	"internal/sync-mesh/pkg/tui"
)

// crackcoonURL is the session-scoped TDC base URL. Default is the local lab
// (env TDC_URL wins if set at startup). In-memory only, per P4 (ephemeral).
var crackcoonURL = func() string {
	if u := strings.TrimSpace(os.Getenv("TDC_URL")); u != "" {
		return u
	}
	return tdc.DefaultBaseURL
}()

// runCrackcoon is the `crackcoon` REPL entry point.
func runCrackcoon(args []string) {
	if len(args) == 0 {
		crackcoonUsage()
		return
	}
	switch args[0] {
	case "help", "-h", "--help":
		crackcoonUsage()
		return
	case "url":
		if len(args) >= 2 {
			crackcoonURL = strings.TrimRight(strings.TrimSpace(args[1]), "/")
			fmt.Println(tui.Ok("TDC base URL set: " + tui.C(tui.BrightCyan, crackcoonURL)))
		} else {
			fmt.Println(tui.Table("TDC URL", tui.C(tui.BrightCyan, crackcoonURL)))
			fmt.Println(tui.Gray + "  set with: " + tui.Reset + tui.Cmd("crackcoon url <http://host:9000>"))
		}
		return
	case "status", "health":
		crackcoonStatus()
		return
	}

	// Otherwise: <file> [flags]
	file := args[0]
	target := "both"
	timeout := 180 * time.Second
	jsonOut := false

	rest := args[1:]
	for i := 0; i < len(rest); i++ {
		switch rest[i] {
		case "--target", "-t":
			if i+1 < len(rest) {
				target = strings.ToLower(rest[i+1])
				i++
			}
		case "--timeout":
			if i+1 < len(rest) {
				if n, err := strconv.Atoi(rest[i+1]); err == nil && n > 0 {
					timeout = time.Duration(n) * time.Second
				}
				i++
			}
		case "--url":
			if i+1 < len(rest) {
				crackcoonURL = strings.TrimRight(rest[i+1], "/")
				i++
			}
		case "--json":
			jsonOut = true
		default:
			fmt.Println(tui.Warn("unknown flag: " + rest[i]))
		}
	}

	if !tdc.ValidTargets[target] {
		fmt.Println(tui.Err("invalid --target " + strconv.Quote(target) + " (want agent|litterbox|both)"))
		return
	}
	if _, err := os.Stat(file); err != nil {
		fmt.Println(tui.Err("payload not found: " + file))
		return
	}

	crackcoonDetonate(file, target, timeout, jsonOut)
}

func crackcoonUsage() {
	fmt.Println(tui.Section("Crackcoon — Detonation Chamber"))
	fmt.Println()
	fmt.Println(tui.Table("crackcoon <file>", "Detonate a payload and show the verdict"))
	fmt.Println(tui.Table("", tui.Gray+"[--target both|agent|litterbox] [--timeout <sec>] [--url <url>] [--json]"+tui.Reset))
	fmt.Println(tui.Table("crackcoon status", "Show TDC service health (alias: health)"))
	fmt.Println(tui.Table("crackcoon url [<url>]", "Show or set the TDC base URL"))
	fmt.Println()
	fmt.Println(tui.Gray + "  Current TDC: " + tui.Reset + tui.C(tui.BrightCyan, crackcoonURL))
	fmt.Println(tui.Gray + "  The TDC is your own local detonation lab; point Crackcoon only at a TDC you control." + tui.Reset)
}

// crackcoonStatus prints the lab service health grid.
func crackcoonStatus() {
	c := tdc.NewClient(crackcoonURL)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	st, err := c.Status(ctx)
	if err != nil {
		fmt.Println(tui.Err(err.Error()))
		fmt.Println(tui.Gray + "  Is the TDC web UI up? " + tui.Reset + tui.Cmd("crackcoon url <http://host:9000>"))
		return
	}
	fmt.Println(tui.Section("Crackcoon — TDC Status"))
	fmt.Println(tui.Table("Endpoint", tui.C(tui.BrightCyan, c.BaseURL)))
	dot := func(on bool) string {
		if on {
			return tui.Green + "● online" + tui.Reset
		}
		return tui.Gray + "○ offline" + tui.Reset
	}
	fmt.Println(tui.Table("DetonatorAgent", dot(st.DetonatorAgent.Online)+tui.Gray+"  (real execution)"+tui.Reset))
	fmt.Println(tui.Table("LitterBox", dot(st.LitterBox.Online)+tui.Gray+"  (static/dynamic/beacon)"+tui.Reset))
	fmt.Println(tui.Table("Fibratus", dot(st.Fibratus.Online)+tui.Gray+"  (kernel ETW / Sigma)"+tui.Reset))
	fmt.Println(tui.Table("Rustinel", dot(st.Rustinel.Online)+tui.Gray+fmt.Sprintf("  (%d alerts buffered)", st.Rustinel.AlertsCount)+tui.Reset))
	fmt.Println(tui.Table("Sysmon", dot(st.Sysmon.Online)))
	if !st.DetonatorAgent.Online && !st.LitterBox.Online {
		fmt.Println(tui.Warn("Neither execution nor scanning is online — a detonation will have nothing to report."))
	}
}

// crackcoonDetonate runs the full submit -> poll -> render flow.
func crackcoonDetonate(file, target string, timeout time.Duration, jsonOut bool) {
	c := tdc.NewClient(crackcoonURL)

	fmt.Printf("%s┌─ crackcoon%s detonating %s%s%s → %s (TDC %s)\n",
		tui.Gray, tui.Reset, tui.Bold, file, tui.Reset, tui.C(tui.BrightCyan, target), c.BaseURL)

	// Submit: give it a generous deadline (real execution + LB upload are slow).
	subCtx, subCancel := context.WithTimeout(context.Background(), timeout+60*time.Second)
	sr, err := c.Submit(subCtx, file, target)
	subCancel()
	if err != nil {
		fmt.Println(tui.Err(err.Error()))
		return
	}

	fi := sr.FileInfo
	fmt.Printf("%s│%s  uploaded %s (%s), sha256 %s\n",
		tui.Gray, tui.Reset, fi.Name, humanSize(fi.Size), tui.C(tui.Gray, short64(fi.SHA256)))
	if pid := fi.PID(); pid != "" {
		fmt.Printf("%s│%s  executing under PID %s\n", tui.Gray, tui.Reset, tui.C(tui.BrightYellow, pid))
	} else if target != "litterbox" {
		fmt.Printf("%s│%s  %s\n", tui.Gray, tui.Reset, tui.Warn("agent did not return a PID — dynamic/EDR correlation limited"))
	}

	// Audit (no secrets — just what was detonated where).
	if auditLog != nil {
		auditLog.Log(audit.EventExternalTool, "", "crackcoon "+fi.Name,
			"tdc="+c.BaseURL+" target="+target+" sha256="+short64(fi.SHA256))
	}
	recordLoudOp("crackcoon detonate " + fi.Name + " (target=" + target + ")")

	// Poll with a live progress line.
	pollCtx, pollCancel := context.WithTimeout(context.Background(), timeout+15*time.Second)
	defer pollCancel()
	lastTick := ""
	res, err := c.PollUntilReady(pollCtx, sr, 3*time.Second, timeout, func(r *tdc.Results) {
		line := crackcoonProgress(r)
		if line != lastTick {
			fmt.Printf("%s│%s  %s\n", tui.Gray, tui.Reset, line)
			lastTick = line
		}
	})
	if err != nil {
		fmt.Printf("%s└─ %s\n", tui.Gray, tui.Err("polling: "+err.Error()))
		if res == nil {
			return
		}
	}
	fmt.Printf("%s└─ done%s\n\n", tui.Gray, tui.Reset)

	if jsonOut {
		crackcoonPrintJSON(res)
		return
	}
	crackcoonRender(sr, res)
}

// crackcoonProgress renders a one-line "waiting for X…" status from ready flags.
func crackcoonProgress(r *tdc.Results) string {
	mark := func(name string, ok bool) string {
		if ok {
			return tui.Green + "✓" + tui.Reset + " " + name
		}
		return tui.Gray + "…" + " " + name + tui.Reset
	}
	return fmt.Sprintf("%s   %s   %s   (%d EDR alert(s))",
		mark("static", r.Ready.Static),
		mark("dynamic", r.Ready.Dynamic),
		mark("edr", r.Ready.Fibratus),
		r.AlertCount)
}

// crackcoonRender prints the Cheshire-style report: verdict banner, sample info,
// detection summary, EDR alerts, LitterBox findings, and honest caveats.
func crackcoonRender(sr *tdc.SubmitResult, r *tdc.Results) {
	crackcoonBanner(r.Verdict)

	// --- Sample -------------------------------------------------------------
	fmt.Println(tui.Section("Sample"))
	fi := sr.FileInfo
	fmt.Println(tui.Table("File", fi.Name))
	fmt.Println(tui.Table("Size", humanSize(fi.Size)))
	fmt.Println(tui.Table("SHA-256", tui.C(tui.Gray, fi.SHA256)))
	if pid := fi.PID(); pid != "" {
		fmt.Println(tui.Table("Agent PID", pid))
	}
	if fi.LitterboxHash != "" && fi.LitterboxHash != fi.SHA256 {
		fmt.Println(tui.Table("LitterBox", tui.C(tui.Gray, fi.LitterboxHash)))
	}

	// --- Detection summary --------------------------------------------------
	fmt.Println(tui.Section("Detection Summary"))
	crit, high, low := severityBreakdown(r.Alerts)
	fmt.Println(tui.Table("EDR alerts", severitySummary(r.AlertCount, crit, high, low)))
	if score, ok := r.LitterBoxScore(); ok {
		fmt.Println(tui.Table("LitterBox", scoreBar(score)))
	}
	fmt.Println(tui.Table("Dynamic", boolField(r.HasDynamic(), "LitterBox dynamic analysis ran", "no dynamic data")))
	if r.HasBeaconHits() {
		fmt.Println(tui.Table("Beacons", tui.C(tui.BrightRed, "sleeping-beacon / CobaltStrike indicators found")))
	}

	// --- EDR alert detail ---------------------------------------------------
	if len(r.Alerts) > 0 {
		fmt.Println(tui.Section(fmt.Sprintf("EDR / Sigma Alerts (%d)", r.AlertCount)))
		max := len(r.Alerts)
		if max > 20 {
			max = 20
		}
		for _, a := range r.Alerts[:max] {
			sev := severityTag(a.Severity)
			proc := a.ProcessImage
			if proc == "" {
				proc = a.ProcessName
			}
			fmt.Printf("  %s %s%s%s\n", sev, tui.Bold, a.Name(), tui.Reset)
			meta := []string{}
			if proc != "" {
				meta = append(meta, "proc="+proc)
			}
			if pid := anyToStr(a.PID); pid != "" {
				meta = append(meta, "pid="+pid)
			}
			if len(meta) > 0 {
				fmt.Printf("      %s%s%s\n", tui.Gray, strings.Join(meta, "  "), tui.Reset)
			}
			if cl := strings.TrimSpace(a.CommandLine); cl != "" {
				fmt.Printf("      %s%s%s\n", tui.Gray, truncate(cl, 100), tui.Reset)
			}
		}
		if r.AlertCount > max {
			fmt.Printf("  %s… %d more (open the TDC web UI for the full list)%s\n", tui.Gray, r.AlertCount-max, tui.Reset)
		}
	}

	// --- Agent execution output --------------------------------------------
	ex := r.Agent.Execution
	if s := strings.TrimSpace(ex.Stdout); s != "" {
		fmt.Println(tui.Section("Agent stdout"))
		fmt.Println(indent(truncate(s, 1500)))
	}
	if s := strings.TrimSpace(ex.Stderr); s != "" {
		fmt.Println(tui.Section("Agent stderr"))
		fmt.Println(indent(truncate(s, 800)))
	}

	// --- Honest caveats -----------------------------------------------------
	fmt.Println()
	if !r.Ready.Done() {
		fmt.Println(tui.Warn("Results incomplete — polling timed out before every scanner finished. Re-run with a larger --timeout."))
	}
	if !r.LitterBoxOnline {
		fmt.Println(tui.Gray + "  Note: LitterBox was offline — static/dynamic/beacon findings are absent, not clean." + tui.Reset)
	}
	if !r.EDRStatus.FibratusOnline && !r.EDRStatus.RustinelOnline {
		fmt.Println(tui.Gray + "  Note: no EDR collector was live — a lack of alerts here means nothing was watching." + tui.Reset)
	}
	fmt.Println(tui.Gray + "  Verdict reflects THIS lab's detectors, not production EDR. Reset the lab to scrub the sample." + tui.Reset)
}

// --- verdict banner ----------------------------------------------------------

func crackcoonBanner(v tdc.Verdict) {
	var bg, fg, glyph string
	switch strings.ToUpper(v.Label) {
	case "MALICIOUS":
		bg, fg, glyph = tui.BgRed, tui.BrightWhite, "✖"
	case "SUSPICIOUS":
		bg, fg, glyph = "\033[43m", tui.Bold+"\033[30m", "▲" // yellow bg, black fg
	case "CLEAN":
		bg, fg, glyph = tui.BgGreen, tui.Bold+"\033[30m", "✔"
	default:
		bg, fg, glyph = tui.BgBlue, tui.BrightWhite, "•"
	}
	label := v.Label
	if label == "" {
		label = "UNKNOWN"
	}
	fmt.Println()
	fmt.Printf("  %s%s %s  VERDICT: %s  (score %d) %s\n",
		bg, fg, tui.Bold, glyph+" "+label, v.Score, tui.Reset)
	for _, reason := range v.Reasons {
		fmt.Printf("    %s• %s%s\n", tui.Gray, reason, tui.Reset)
	}
}

// --- small render helpers ----------------------------------------------------

func severityBreakdown(alerts []tdc.Alert) (crit, high, low int) {
	for _, a := range alerts {
		switch strings.ToLower(a.Severity) {
		case "critical", "crit":
			crit++
		case "high", "medium":
			high++
		default:
			low++
		}
	}
	return
}

func severitySummary(total, crit, high, low int) string {
	if total == 0 {
		return tui.Green + "none" + tui.Reset
	}
	parts := []string{}
	if crit > 0 {
		parts = append(parts, tui.C(tui.BrightRed, fmt.Sprintf("%d critical", crit)))
	}
	if high > 0 {
		parts = append(parts, tui.C(tui.Yellow, fmt.Sprintf("%d high/med", high)))
	}
	if low > 0 {
		parts = append(parts, tui.C(tui.Gray, fmt.Sprintf("%d low/other", low)))
	}
	return fmt.Sprintf("%s%d%s  (%s)", tui.Bold, total, tui.Reset, strings.Join(parts, ", "))
}

func severityTag(sev string) string {
	switch strings.ToLower(sev) {
	case "critical", "crit":
		return tui.BgRed + tui.BrightWhite + tui.Bold + " CRIT " + tui.Reset
	case "high":
		return tui.C(tui.BrightRed, "[HIGH]")
	case "medium":
		return tui.C(tui.Yellow, "[MED ]")
	case "low":
		return tui.C(tui.Gray, "[LOW ]")
	default:
		return tui.C(tui.Gray, "[----]")
	}
}

func scoreBar(score float64) string {
	n := int(score + 0.5)
	if n < 0 {
		n = 0
	}
	if n > 10 {
		n = 10
	}
	bar := strings.Repeat("█", n) + strings.Repeat("░", 10-n)
	col := tui.Green
	switch {
	case score >= 7:
		col = tui.BrightRed
	case score >= 4:
		col = tui.Yellow
	}
	return fmt.Sprintf("%s%s%s %.0f/10", col, bar, tui.Reset, score)
}

func boolField(ok bool, yes, no string) string {
	if ok {
		return tui.Green + yes + tui.Reset
	}
	return tui.Gray + no + tui.Reset
}

func crackcoonPrintJSON(r *tdc.Results) {
	// Re-marshal the decoded results for a stable, indented dump.
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		fmt.Println(tui.Err("marshal: " + err.Error()))
		return
	}
	fmt.Println(string(b))
}

func short64(h string) string {
	if len(h) > 16 {
		return h[:16] + "…"
	}
	return h
}

func humanSize(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for x := n / unit; x >= unit; x /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}

func truncate(s string, max int) string {
	s = strings.TrimRight(s, "\n")
	if len(s) <= max {
		return s
	}
	return s[:max] + " …"
}

func indent(s string) string {
	lines := strings.Split(s, "\n")
	for i := range lines {
		lines[i] = "    " + lines[i]
	}
	return tui.Gray + strings.Join(lines, "\n") + tui.Reset
}

func anyToStr(v any) string {
	switch t := v.(type) {
	case nil:
		return ""
	case string:
		return t
	case float64:
		if t == 0 {
			return ""
		}
		return strconv.FormatFloat(t, 'f', -1, 64)
	default:
		return fmt.Sprintf("%v", t)
	}
}
