package main

import (
	"fmt"
	"os"
	"strings"

	"internal/sync-mesh/pkg/engagement"
)

// cmdEngagement implements `kitgen engagement <new|use|list|close|show>`.
// Engagement state lives under the obfuscated operator home (~/.cache/app-build/
// engagements) or $RD_ENGAGEMENTS_DIR. Secrets are never accepted here — scope is
// an allowlist of hosts/CIDRs only.
func cmdEngagement() {
	args := os.Args[2:]
	if len(args) == 0 {
		printEngagementUsage()
		os.Exit(1)
	}
	switch args[0] {
	case "new":
		engagementNew(args[1:])
	case "use":
		engagementUse(args[1:])
	case "list", "ls":
		engagementList()
	case "show":
		engagementShow(args[1:])
	case "close":
		engagementClose(args[1:])
	case "--help", "-h", "help":
		printEngagementUsage()
	default:
		fmt.Fprintf(os.Stderr, "unknown engagement subcommand: %s\n\n", args[0])
		printEngagementUsage()
		os.Exit(1)
	}
}

func engagementNew(args []string) {
	var (
		name  string
		scope []string
	)
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--scope":
			i++
			if i < len(args) {
				scope = append(scope, splitCSV(args[i])...)
			}
		case "--help", "-h":
			printEngagementUsage()
			return
		default:
			if strings.HasPrefix(args[i], "-") {
				fmt.Fprintf(os.Stderr, "unknown flag: %s\n", args[i])
				os.Exit(1)
			}
			if name == "" {
				name = args[i]
			}
		}
	}
	if name == "" {
		fmt.Fprintln(os.Stderr, "error: engagement name is required")
		printEngagementUsage()
		os.Exit(1)
	}
	cfg, err := engagement.New(name, scope)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[✗] %v\n", err)
		os.Exit(1)
	}
	dir, _ := engagement.Dir(name)
	fmt.Printf("[✓] engagement %q created at %s\n", cfg.Name, dir)
	if len(cfg.Scope) > 0 {
		fmt.Printf("    scope (allowlist): %s\n", strings.Join(cfg.Scope, ", "))
	} else {
		fmt.Println("    scope: EMPTY — deploy is default-deny until you add scope entries")
	}
	fmt.Printf("\nRoute the controller's audit log here with:\n  controller ... -engagement %s\n", name)
}

func engagementUse(args []string) {
	if len(args) == 0 || args[0] == "" {
		fmt.Fprintln(os.Stderr, "error: usage: kitgen engagement use <name>")
		os.Exit(1)
	}
	if err := engagement.Use(args[0]); err != nil {
		fmt.Fprintf(os.Stderr, "[✗] %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("[✓] active engagement set to %q\n", args[0])
}

func engagementList() {
	cfgs, err := engagement.List()
	if err != nil {
		fmt.Fprintf(os.Stderr, "[✗] %v\n", err)
		os.Exit(1)
	}
	active, _ := engagement.Active()
	if len(cfgs) == 0 {
		fmt.Println("no engagements yet — create one with: kitgen engagement new <name> [--scope a,b]")
		return
	}
	fmt.Println()
	fmt.Printf("  %-2s %-24s %-8s %-20s %s\n", "", "NAME", "STATUS", "CREATED", "SCOPE")
	fmt.Println("  " + strings.Repeat("─", 78))
	for _, c := range cfgs {
		marker := " "
		if c.Name == active {
			marker = "*"
		}
		fmt.Printf("  %-2s %-24s %-8s %-20s %s\n",
			marker, c.Name, c.Status, c.Created, strings.Join(c.Scope, ","))
	}
	fmt.Println()
	if active != "" {
		fmt.Printf("  * = active engagement (%s)\n\n", active)
	}
}

func engagementShow(args []string) {
	name := activeOrArg(args)
	cfg, err := engagement.Open(name)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[✗] %v\n", err)
		os.Exit(1)
	}
	dir, _ := engagement.Dir(name)
	fmt.Printf("engagement: %s\n", cfg.Name)
	fmt.Printf("  status:  %s\n", cfg.Status)
	fmt.Printf("  created: %s\n", cfg.Created)
	if cfg.Closed != "" {
		fmt.Printf("  closed:  %s\n", cfg.Closed)
	}
	fmt.Printf("  dir:     %s\n", dir)
	fmt.Printf("  scope:   %s\n", strings.Join(cfg.Scope, ", "))
}

func engagementClose(args []string) {
	if len(args) == 0 || args[0] == "" {
		fmt.Fprintln(os.Stderr, "error: usage: kitgen engagement close <name>")
		os.Exit(1)
	}
	rep, err := engagement.Close(args[0])
	if err != nil {
		fmt.Fprintf(os.Stderr, "[✗] %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("[✓] engagement %q closed\n", rep.Name)
	for _, s := range rep.Steps {
		fmt.Printf("    • %s\n", s)
	}
	if len(rep.Warnings) > 0 {
		fmt.Println("\n[!] manual follow-ups (Close cannot do these offline):")
		for _, w := range rep.Warnings {
			fmt.Printf("    ⚠ %s\n", w)
		}
	}
}

// cmdReport implements `kitgen report generate --engagement <name> [--format markdown|json|html] [--out path]`.
func cmdReport() {
	args := os.Args[2:]
	if len(args) == 0 || args[0] != "generate" {
		printReportUsage()
		os.Exit(1)
	}
	var (
		name   string
		format = "markdown"
		out    string
	)
	rest := args[1:]
	for i := 0; i < len(rest); i++ {
		switch rest[i] {
		case "--engagement", "-e":
			i++
			if i < len(rest) {
				name = rest[i]
			}
		case "--format", "-f":
			i++
			if i < len(rest) {
				format = rest[i]
			}
		case "--out", "-o":
			i++
			if i < len(rest) {
				out = rest[i]
			}
		case "--help", "-h":
			printReportUsage()
			return
		default:
			fmt.Fprintf(os.Stderr, "unknown flag: %s\n", rest[i])
			printReportUsage()
			os.Exit(1)
		}
	}
	if name == "" {
		if a, _ := engagement.Active(); a != "" {
			name = a
		} else {
			fmt.Fprintln(os.Stderr, "error: --engagement <name> is required (or set an active engagement)")
			os.Exit(1)
		}
	}
	report, err := engagement.Generate(name, format)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[✗] %v\n", err)
		os.Exit(1)
	}
	if out == "" {
		fmt.Print(report)
		return
	}
	if err := os.WriteFile(out, []byte(report), 0o600); err != nil {
		fmt.Fprintf(os.Stderr, "[✗] write report: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("[✓] report for %q written to %s\n", name, out)
}

// activeOrArg returns args[0] if present, else the active engagement.
func activeOrArg(args []string) string {
	if len(args) > 0 && args[0] != "" {
		return args[0]
	}
	a, _ := engagement.Active()
	if a == "" {
		fmt.Fprintln(os.Stderr, "error: no engagement name given and no active engagement set")
		os.Exit(1)
	}
	return a
}

func splitCSV(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func printEngagementUsage() {
	fmt.Println()
	fmt.Println("Usage: kitgen engagement <subcommand> [args]")
	fmt.Println()
	fmt.Println("Subcommands:")
	fmt.Println("  new <name> [--scope a,b,c]   Create an isolated engagement (keys/armory/audit/notes)")
	fmt.Println("  use <name>                   Mark <name> as the active engagement")
	fmt.Println("  list                         List engagements (* = active)")
	fmt.Println("  show [name]                  Show engagement metadata (defaults to active)")
	fmt.Println("  close <name>                 Archive + wind down (prints honest manual follow-ups)")
	fmt.Println()
	fmt.Println("State root: $RD_ENGAGEMENTS_DIR, else ~/.cache/app-build/engagements")
	fmt.Println("--scope is an allowlist of hosts/CIDRs (ROE). Never pass secrets here.")
}

func printReportUsage() {
	fmt.Println()
	fmt.Println("Usage: kitgen report generate --engagement <name> [--format markdown|json|html] [--out path]")
	fmt.Println()
	fmt.Println("Builds a redacted report from the engagement's isolated audit log.")
	fmt.Println("Secrets are masked by construction; a report is a shareable artifact.")
	fmt.Println("If --engagement is omitted, the active engagement is used.")
}
