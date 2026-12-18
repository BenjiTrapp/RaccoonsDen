// Package privesc is a clean-room, read-only LOCAL privilege-escalation enumerator
// for the host the rascal runs on. It is the "Traitor" half of the racoon kit: where
// pkg/harvest collects credentials and pkg/lateral reaches other hosts, privesc
// answers "how does THIS process become root?".
//
// DESIGN CONTRACT
//
//   - `Enumerate` is READ-ONLY: it stats paths and reads /proc and a handful of
//     config files. It never writes, never changes a permission and never mints a
//     SUID binary. That is what makes a scan safe to run on a live target.
//   - Exploitation is a SEPARATE, explicit step (`Exploit`), reachable only through
//     the command's `exploit` sub-command and only for vectors the engine can drive
//     NON-INTERACTIVELY (pkg/privesc/gtfobins.go).
//   - Exploits that live as a memory-corruption binary (PwnKit, Baron Samedit,
//     Dirty Pipe, Dirty COW, Polkit) are REPORTED, never smuggled: the finding says
//     which CVE, which version range, and that no proof-of-concept ships with this
//     build. Claiming a runnable exploit that is not there would be a lie in the
//     operator's report.
//
// The package is stdlib-only so gating it (nocap_privesc) costs no dependency the
// profile system has to track.
package privesc

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"
)

// Severity ranks a finding for triage. The order here is the sort order of the
// report (most severe first).
type Severity string

const (
	SevCritical Severity = "critical"
	SevHigh     Severity = "high"
	SevMedium   Severity = "medium"
	SevLow      Severity = "low"
	SevInfo     Severity = "info"
)

var sevRank = map[Severity]int{
	SevCritical: 0, SevHigh: 1, SevMedium: 2, SevLow: 3, SevInfo: 4,
}

// ExploitKind describes how (or whether) a finding can be driven.
type ExploitKind string

const (
	// ExploitGTFOBins: a table-driven SUID/sudo/capability command (run via `exploit`).
	ExploitGTFOBins ExploitKind = "gtfobins"
	// ExploitCommand: a concrete command the engine can run directly (docker/lxd/…).
	ExploitCommand ExploitKind = "command"
	// ExploitExternal: a real vector, but the proof-of-concept is not shipped here
	// (a CVE binary, or an interactive-only GTFOBins form). Reported, not run.
	ExploitExternal ExploitKind = "external"
)

// Finding is one escalation vector (or one informational observation).
type Finding struct {
	ID          string      `json:"id"`
	Title       string      `json:"title"`
	Category    string      `json:"category"`
	Severity    Severity    `json:"severity"`
	Description string      `json:"description"`
	Evidence    []string    `json:"evidence,omitempty"`
	Exploitable bool        `json:"exploitable"`
	ExploitKind ExploitKind `json:"exploit_kind,omitempty"`
	// ExploitHint is the operator-facing method: a concrete command, or the reason
	// the vector is manual/external.
	ExploitHint string   `json:"exploit_hint,omitempty"`
	References  []string `json:"references,omitempty"`
}

// Report is the result of a scan.
type Report struct {
	Hostname   string    `json:"hostname"`
	Platform   string    `json:"platform"`
	Kernel     string    `json:"kernel"`
	User       string    `json:"user"`
	UID        int       `json:"uid"`
	GID        int       `json:"gid"`
	Groups     []string  `json:"groups,omitempty"`
	Elevated   bool      `json:"elevated"`
	Container  string    `json:"container,omitempty"`
	Findings   []Finding `json:"findings"`
	ChecksRun  int       `json:"checks_run"`
	Gaps       []string  `json:"gaps,omitempty"`
	DurationMS int64     `json:"duration_ms"`
	Summary    string    `json:"summary"`
}

// Options tunes a scan.
type Options struct {
	// Categories, when non-empty, keeps only findings in those categories.
	Categories []string
	// MaxFindings caps the (already severity-sorted) finding list. 0 = no cap.
	MaxFindings int
}

// Enumerate runs every check for the current platform and returns a sorted report.
func Enumerate(ctx context.Context, opts Options) *Report {
	start := time.Now()
	rep := enumerate(ctx, opts)
	if rep == nil {
		rep = &Report{}
	}
	if len(opts.Categories) > 0 {
		keep := map[string]bool{}
		for _, c := range opts.Categories {
			keep[strings.ToLower(strings.TrimSpace(c))] = true
		}
		var filtered []Finding
		for _, f := range rep.Findings {
			if keep[f.Category] {
				filtered = append(filtered, f)
			}
		}
		rep.Findings = filtered
	}
	sortFindings(rep.Findings)
	if opts.MaxFindings > 0 && len(rep.Findings) > opts.MaxFindings {
		rep.Findings = rep.Findings[:opts.MaxFindings]
	}
	rep.DurationMS = time.Since(start).Milliseconds()
	rep.Summary = summarize(rep)
	return rep
}

func sortFindings(fs []Finding) {
	sort.SliceStable(fs, func(i, j int) bool {
		ri, rj := sevRank[fs[i].Severity], sevRank[fs[j].Severity]
		if ri != rj {
			return ri < rj
		}
		return fs[i].ID < fs[j].ID
	})
}

func summarize(rep *Report) string {
	if rep.Elevated {
		return fmt.Sprintf("already root (uid=%d); %d additional observation(s)", rep.UID, len(rep.Findings))
	}
	var crit, high int
	for _, f := range rep.Findings {
		switch f.Severity {
		case SevCritical:
			crit++
		case SevHigh:
			high++
		}
	}
	if crit == 0 && high == 0 {
		return fmt.Sprintf("%d finding(s), none high-impact", len(rep.Findings))
	}
	return fmt.Sprintf("%d finding(s): %d critical, %d high", len(rep.Findings), crit, high)
}

// String renders a human-readable report: identity, then findings grouped by
// severity, then the honest gaps.
func (r *Report) String() string {
	var b strings.Builder
	fmt.Fprintf(&b, "privesc scan — %s@%s (%s)\n", r.User, orDash(r.Hostname), orDash(r.Platform))
	fmt.Fprintf(&b, "  kernel: %s   uid=%d gid=%d", orDash(r.Kernel), r.UID, r.GID)
	if r.Elevated {
		b.WriteString("   [already root]")
	}
	if r.Container != "" {
		fmt.Fprintf(&b, "   container=%s", r.Container)
	}
	b.WriteString("\n")
	if len(r.Groups) > 0 {
		fmt.Fprintf(&b, "  groups: %s\n", strings.Join(r.Groups, ","))
	}
	fmt.Fprintf(&b, "  %d check(s) in %dms — %s\n", r.ChecksRun, r.DurationMS, r.Summary)

	if len(r.Findings) == 0 {
		b.WriteString("\n  no escalation vectors found by these checks (not a guarantee).\n")
		return b.String()
	}
	b.WriteString("\n")
	var lastSev Severity
	for _, f := range r.Findings {
		if f.Severity != lastSev {
			fmt.Fprintf(&b, "[%s]\n", strings.ToUpper(string(f.Severity)))
			lastSev = f.Severity
		}
		flag := " "
		if f.Exploitable {
			flag = "*"
		}
		fmt.Fprintf(&b, "  %s %s  (%s) — %s\n", flag, f.Title, f.ID, f.Category)
		if f.Description != "" {
			fmt.Fprintf(&b, "      %s\n", f.Description)
		}
		for _, ev := range f.Evidence {
			fmt.Fprintf(&b, "      · %s\n", ev)
		}
		if f.Exploitable {
			fmt.Fprintf(&b, "      → exploit: privesc exploit %s%s\n", f.ID, cmdHint(f))
		} else if f.ExploitHint != "" {
			fmt.Fprintf(&b, "      → %s\n", f.ExploitHint)
		}
	}
	b.WriteString("\n  (* = runnable via `privesc exploit <id>`; other vectors are reported only)\n")
	if len(r.Gaps) > 0 {
		b.WriteString("\n  rest-gaps (checks NOT performed / vectors NOT shipped):\n")
		for _, g := range r.Gaps {
			fmt.Fprintf(&b, "    - %s\n", g)
		}
	}
	return b.String()
}

func cmdHint(f Finding) string {
	if f.ExploitKind == ExploitCommand {
		return ""
	}
	return " [--cmd '<command to run as root>']"
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
