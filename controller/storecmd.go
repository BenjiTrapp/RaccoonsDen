package main

import (
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"

	"internal/sync-mesh/pkg/engagement"
	"internal/sync-mesh/pkg/store"
	"internal/sync-mesh/pkg/tui"
)

// Store-backed engagement commands: audit search, findings, planning, clients,
// report writeups and legacy migration. All are LOCAL controller commands (not
// peer commands), operating on the active engagement's encrypted SQLite DB.
//
// Every handler first resolves the store via requireStore(), which prints a
// clear reason and bails when none is open (no active engagement, no $MESH_PSK,
// or a nosqlite build). That keeps the fail-open posture explicit at the UI.

// requireStore returns the active store or nil (after printing why). The bool is
// the "usable" flag so callers can `if s, ok := requireStore(); !ok { return }`.
func requireStore() (*store.Store, bool) {
	s := getStore()
	if s == nil {
		if getActiveEngagement() == "" {
			fmt.Println(tui.Warn("No active engagement. " + tui.Cmd("use <engagement>") + tui.Yellow + " or launch with -engagement first"))
		} else if os.Getenv("MESH_PSK") == "" {
			fmt.Println(tui.Warn("Engagement store closed: export $MESH_PSK to enable encrypted persistence"))
		} else {
			fmt.Println(tui.Warn("Engagement store unavailable in this build (nosqlite) — using legacy JSON persistence"))
		}
		return nil, false
	}
	return s, true
}

// ── audit ────────────────────────────────────────────────────────────────

func runAuditCommand(args []string) {
	s, ok := requireStore()
	if !ok {
		return
	}
	f := store.AuditFilter{Limit: 50}
	for i := 0; i < len(args); i++ {
		a := args[i]
		next := func() string {
			if i+1 < len(args) {
				i++
				return args[i]
			}
			return ""
		}
		switch a {
		case "--peer":
			f.Peer = next()
		case "--event":
			f.Event = next()
		case "--actor":
			f.Actor = next()
		case "--ttp", "--technique":
			f.Technique = next()
		case "--since":
			f.Since = next()
		case "--until":
			f.Until = next()
		case "--limit":
			f.Limit, _ = strconv.Atoi(next())
		default:
			// bare words are a free-text search over cmd/detail
			if f.Text == "" {
				f.Text = a
			} else {
				f.Text += " " + a
			}
		}
	}
	entries, err := s.QueryAudit(f)
	if err != nil {
		fmt.Println(tui.Err("audit query: " + err.Error()))
		return
	}
	total, _ := s.CountAudit()
	if len(entries) == 0 {
		fmt.Println(tui.Info(fmt.Sprintf("no matching audit entries (%d total in store)", total)))
		return
	}
	fmt.Printf("  %s%-24s %-14s %-12s %-10s %s%s\n", tui.Gray, "TIME", "EVENT", "ACTOR", "PEER", "CMD/DETAIL", tui.Reset)
	for _, e := range entries {
		detail := e.Command
		if detail == "" {
			detail = e.Detail
		} else if e.Detail != "" {
			detail += "  " + e.Detail
		}
		ttp := ""
		if len(e.Techniques) > 0 {
			ttp = tui.Gray + " [" + strings.Join(e.Techniques, ",") + "]" + tui.Reset
		}
		fmt.Printf("  %-24s %-14s %-12s %-10s %s%s\n",
			e.Timestamp, truncate(e.Event, 14), truncate(e.Actor, 12), truncate(shortHash(e.Peer), 10), truncate(detail, 60), ttp)
	}
	fmt.Printf("  %s%d shown / %d total%s\n", tui.Gray, len(entries), total, tui.Reset)
}

// ── findings ──────────────────────────────────────────────────────────────

func runFindingCommand(args []string) {
	if len(args) > 0 && args[0] == "import" {
		runFindingImport(args[1:])
		return
	}
	if len(args) > 0 && args[0] == "config" {
		runFindingConfig(args[1:])
		return
	}
	s, ok := requireStore()
	if !ok {
		return
	}
	f := store.FindingFilter{Limit: 100}
	showValue := false
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--collector":
			if i+1 < len(args) {
				i++
				f.Collector = args[i]
			}
		case "--peer":
			if i+1 < len(args) {
				i++
				f.Peer = args[i]
			}
		case "--type":
			if i+1 < len(args) {
				i++
				f.Type = args[i]
			}
		case "--show-value", "--reveal":
			showValue = true
		default:
			f.Text = args[i]
		}
	}
	rows, err := s.Findings(f)
	if err != nil {
		fmt.Println(tui.Err("findings: " + err.Error()))
		return
	}
	if len(rows) == 0 {
		fmt.Println(tui.Info("no matching findings"))
		return
	}
	gate := "OFF"
	if s.PersistFull() {
		gate = "ON"
	}
	fmt.Printf("  %spersist-full: %s   (%d findings)%s\n", tui.Gray, gate, len(rows), tui.Reset)
	for _, r := range rows {
		fmt.Printf("  %s#%d%s %s/%s  %s%s%s\n", tui.BrightWhite, r.ID, tui.Reset,
			r.Collector, r.Type, tui.Gray, shortHash(r.Peer), tui.Reset)
		if r.Path != "" {
			fmt.Printf("      path: %s\n", r.Path)
		}
		if r.Preview != "" {
			fmt.Printf("      preview: %s\n", r.Preview)
		}
		if showValue && r.Value != "" {
			fmt.Printf("      %svalue: %s%s\n", tui.Yellow, r.Value, tui.Reset)
		} else if r.Value != "" {
			fmt.Printf("      %svalue: <stored, use --show-value to reveal>%s\n", tui.Gray, tui.Reset)
		}
	}
}

func runFindingConfig(args []string) {
	s, ok := requireStore()
	if !ok {
		return
	}
	if len(args) == 0 {
		gate := "off"
		if s.PersistFull() {
			gate = "on"
		}
		fmt.Printf("  persist-full = %s\n", gate)
		fmt.Println(tui.Gray + "  finding config --full on|off   (persist cleartext credential material into the encrypted DB)" + tui.Reset)
		return
	}
	if args[0] == "--full" && len(args) >= 2 {
		on := args[1] == "on" || args[1] == "true" || args[1] == "1"
		s.SetPersistFull(on)
		if on {
			fmt.Println(tui.Warn("persist-full ENABLED — cleartext credentials will be written to the encrypted engagement DB (operator host only)"))
		} else {
			fmt.Println(tui.Ok("persist-full disabled — findings keep redacted previews only"))
		}
		return
	}
	fmt.Println(tui.Err("usage: finding config --full on|off"))
}

func runFindingImport(args []string) {
	s, ok := requireStore()
	if !ok {
		return
	}
	format := ""
	var path string
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--format":
			if i+1 < len(args) {
				i++
				format = args[i]
			}
		default:
			path = args[i]
		}
	}
	if path == "" {
		fmt.Println(tui.Err("usage: finding import <scan-file> [--format nmap|nessus|nuclei|burp]"))
		return
	}
	data, err := os.ReadFile(path)
	if err != nil {
		fmt.Println(tui.Err("read scan file: " + err.Error()))
		return
	}
	rep, err := s.ImportScan(data, format)
	if err != nil {
		fmt.Println(tui.Err("import: " + err.Error()))
		return
	}
	fmt.Println(tui.Ok(fmt.Sprintf("imported %d %s findings across %d host(s), skipped %d — review with %s",
		rep.Findings, rep.Format, rep.Hosts, rep.Skipped, tui.Cmd("report-finding list"))))
}

// ── plan ─────────────────────────────────────────────────────────────────

// planKeys is the curated ordering for `plan` display.
var planKeys = []string{
	"client_id", "charge_code", "type", "location", "focus", "objectives",
	"targets", "exclusions", "phase",
	// TIBER-EU phase windows (see phasesFromPlan in store.go).
	"start_preparation", "end_preparation", "start_ti", "end_ti",
	"start_redteam", "end_redteam", "start_closure", "end_closure", "outbrief",
}

func runPlanCommand(args []string) {
	s, ok := requireStore()
	if !ok {
		return
	}
	if len(args) == 0 {
		plan, err := s.GetPlan()
		if err != nil {
			fmt.Println(tui.Err("plan: " + err.Error()))
			return
		}
		if len(plan) == 0 {
			fmt.Println(tui.Info("no plan set — " + tui.Cmd("plan set <key> <value>")))
			return
		}
		fmt.Printf("  %sengagement plan (%s)%s\n", tui.Gray, getActiveEngagement(), tui.Reset)
		seen := map[string]bool{}
		for _, k := range planKeys {
			if v, ok := plan[k]; ok {
				fmt.Printf("    %-16s %s\n", k, v)
				seen[k] = true
			}
		}
		var extra []string
		for k := range plan {
			if !seen[k] {
				extra = append(extra, k)
			}
		}
		sort.Strings(extra)
		for _, k := range extra {
			fmt.Printf("    %-16s %s\n", k, plan[k])
		}
		return
	}
	switch args[0] {
	case "set":
		if len(args) < 3 {
			fmt.Println(tui.Err("usage: plan set <key> <value...>"))
			return
		}
		key := args[1]
		val := strings.Join(args[2:], " ")
		if err := s.SetPlan(key, val); err != nil {
			fmt.Println(tui.Err("plan set: " + err.Error()))
			return
		}
		fmt.Println(tui.Ok(fmt.Sprintf("plan.%s set", key)))
	default:
		fmt.Println(tui.Err("usage: plan [set <key> <value>]"))
	}
}

// ── client ───────────────────────────────────────────────────────────────

func runClientCommand(args []string) {
	s, ok := requireStore()
	if !ok {
		return
	}
	if len(args) == 0 {
		args = []string{"list"}
	}
	switch args[0] {
	case "list":
		clients, err := s.Clients()
		if err != nil {
			fmt.Println(tui.Err("clients: " + err.Error()))
			return
		}
		if len(clients) == 0 {
			fmt.Println(tui.Info("no clients — " + tui.Cmd("client add <id> <company...>")))
			return
		}
		for _, c := range clients {
			fmt.Printf("  %s%s%s  %s\n", tui.BrightWhite, c.ID, tui.Reset, c.Company)
			if c.Website != "" || c.City != "" {
				fmt.Printf("      %s%s %s%s\n", tui.Gray, c.City, c.Website, tui.Reset)
			}
			contacts, _ := s.Contacts(c.ID)
			for _, k := range contacts {
				fmt.Printf("      • %s  %s  %s\n", k.Name, k.Title, k.Email)
			}
		}
	case "add":
		if len(args) < 3 {
			fmt.Println(tui.Err("usage: client add <id> <company...>"))
			return
		}
		c := store.Client{ID: args[1], Company: strings.Join(args[2:], " ")}
		if err := s.UpsertClient(c); err != nil {
			fmt.Println(tui.Err("client add: " + err.Error()))
			return
		}
		fmt.Println(tui.Ok("client " + c.ID + " saved"))
	case "contact":
		// client contact <client-id> <contact-id> <name...>
		if len(args) < 5 {
			fmt.Println(tui.Err("usage: client contact <client-id> <contact-id> <name...>"))
			return
		}
		k := store.Contact{ClientID: args[1], ID: args[2], Name: strings.Join(args[3:], " ")}
		if err := s.UpsertContact(k); err != nil {
			fmt.Println(tui.Err("client contact: " + err.Error()))
			return
		}
		fmt.Println(tui.Ok("contact " + k.ID + " saved"))
	case "rm":
		if len(args) < 2 {
			fmt.Println(tui.Err("usage: client rm <id>"))
			return
		}
		if err := s.DeleteClient(args[1]); err != nil {
			fmt.Println(tui.Err("client rm: " + err.Error()))
			return
		}
		fmt.Println(tui.Ok("client " + args[1] + " removed"))
	default:
		fmt.Println(tui.Err("usage: client [list|add|contact|rm]"))
	}
}

// ── report-finding ─────────────────────────────────────────────────────────

func runReportFindingCommand(args []string) {
	s, ok := requireStore()
	if !ok {
		return
	}
	if len(args) == 0 {
		args = []string{"list"}
	}
	switch args[0] {
	case "list":
		rfs, err := s.ReportFindings()
		if err != nil {
			fmt.Println(tui.Err("report-finding: " + err.Error()))
			return
		}
		if len(rfs) == 0 {
			fmt.Println(tui.Info("no report findings — " + tui.Cmd("report-finding add <severity> <title...>") + tui.Yellow + " or " + tui.Cmd("finding import <scan>")))
			return
		}
		for _, f := range rfs {
			fmt.Printf("  %s#%-4d%s %s%-9s%s %s  %s(%s)%s\n",
				tui.BrightWhite, f.ID, tui.Reset, severityColor(f.Severity), f.Severity, tui.Reset,
				f.Title, tui.Gray, f.Status, tui.Reset)
			if f.Affected != "" {
				fmt.Printf("        affected: %s\n", f.Affected)
			}
		}
	case "add":
		if len(args) < 3 {
			fmt.Println(tui.Err("usage: report-finding add <critical|high|medium|low|info> <title...>"))
			return
		}
		f := store.ReportFinding{Severity: args[1], Title: strings.Join(args[2:], " ")}
		id, err := s.AddReportFinding(f)
		if err != nil {
			fmt.Println(tui.Err("report-finding add: " + err.Error()))
			return
		}
		fmt.Println(tui.Ok(fmt.Sprintf("report finding #%d added — edit fields via the web UI", id)))
	case "rm":
		if len(args) < 2 {
			fmt.Println(tui.Err("usage: report-finding rm <id>"))
			return
		}
		id, _ := strconv.ParseInt(args[1], 10, 64)
		if err := s.DeleteReportFinding(id); err != nil {
			fmt.Println(tui.Err("report-finding rm: " + err.Error()))
			return
		}
		fmt.Println(tui.Ok("report finding removed"))
	default:
		fmt.Println(tui.Err("usage: report-finding [list|add|rm]"))
	}
}

// ── migrate ────────────────────────────────────────────────────────────────

func runMigrateCommand(args []string) {
	s, ok := requireStore()
	if !ok {
		return
	}
	name := getActiveEngagement()
	dir, err := engagement.Dir(name)
	if err != nil {
		fmt.Println(tui.Err("migrate: " + err.Error()))
		return
	}
	if s.Migrated() && (len(args) == 0 || args[0] != "--force") {
		fmt.Println(tui.Info("already migrated (" + tui.Cmd("migrate --force") + tui.Cyan + " to re-run; audit rows will duplicate)"))
		return
	}
	rep, err := s.MigrateEngagementDir(dir)
	if err != nil {
		fmt.Println(tui.Err("migrate: " + err.Error()))
		return
	}
	_ = s.MarkMigrated()
	fmt.Println(tui.Ok(fmt.Sprintf("migrated: %d audit, %d notes, %d bluecheck (skipped %d malformed)",
		rep.AuditImported, rep.NotesImported, rep.BlueCheckImported, rep.Skipped)))
}

// ── small helpers ──────────────────────────────────────────────────────────

func severityColor(sev string) string {
	switch strings.ToLower(sev) {
	case "critical", "high":
		return tui.Red
	case "medium":
		return tui.Yellow
	case "low":
		return tui.Cyan
	default:
		return tui.Gray
	}
}
