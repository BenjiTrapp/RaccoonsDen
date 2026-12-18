package reconcmd

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"internal/sync-mesh/pkg/recon"
)

// DylibScanCommand inspects a Mach-O binary (or .app bundle) for dylib-sideload
// / hijack opportunities — the macOS analogue of DLL search-order hijacking.
// mac-8 of the macOS hardening track. Read-only situational awareness: it parses
// the Mach-O with the pure-Go debug/macho package (no cgo, no otool/codesign
// shell-out) and reports weak-missing dylibs and @rpath/@loader_path loads whose
// search directory is writable — candidate plant sites for an attacker dylib.
//
// HONESTY: a "hijackable" finding is a candidate PENDING a Library-Validation
// check. The parser does not decode code-signing flags; a hardened, LV-enabled
// target rejects an unsigned planted dylib. The report says so explicitly and
// points at `codesign -dv --entitlements -`.
type DylibScanCommand struct{}

func NewDylibScanCommand() *DylibScanCommand { return &DylibScanCommand{} }

func (c *DylibScanCommand) Name() string { return "dylibscan" }
func (c *DylibScanCommand) Description() string {
	return "scan a Mach-O binary/.app for dylib-sideload (hijack) candidates: weak-missing + writable @rpath/@loader_path loads"
}

// Execute usage:
//
//	dylibscan <path>          → human-readable report
//	dylibscan <path> json     → machine-readable JSON
//	dylibscan <path> all      → include non-hijackable references too
//
// The Mach-O parse works on any host (the format is OS-independent); the
// writable-directory verdicts are only meaningful when run ON the target macOS
// host (off-unix they report "unknown" — an honest under-claim, never a false
// yes or a false no).
func (c *DylibScanCommand) Execute(ctx context.Context, args string) (string, error) {
	var (
		path    string
		asJSON  bool
		showAll bool
	)
	for _, p := range strings.Fields(args) {
		switch {
		case flagIs(p, "json"):
			asJSON = true
		case flagIs(p, "all"):
			showAll = true
		case path == "":
			path = p
		}
	}
	if path == "" {
		return "", fmt.Errorf("usage: dylibscan <mach-o path | .app bundle> [all] [json]")
	}

	reports := recon.ScanMachO(path)

	if asJSON {
		data, _ := json.Marshal(reports)
		return string(data), nil
	}
	return formatDylibReports(reports, showAll), nil
}

func formatDylibReports(reports []*recon.DylibReport, showAll bool) string {
	var b strings.Builder
	for i, rep := range reports {
		if i > 0 {
			b.WriteString("\n")
		}
		fmt.Fprintf(&b, "Mach-O: %s", rep.Path)
		if rep.ArchSlices > 1 {
			fmt.Fprintf(&b, "  (%d arch slices)", rep.ArchSlices)
		}
		b.WriteString("\n")
		if rep.Err != "" {
			fmt.Fprintf(&b, "  error: %s\n", rep.Err)
			// still fall through to print any notes we accumulated
		}
		if len(rep.Rpaths) > 0 {
			fmt.Fprintf(&b, "  LC_RPATH: %s\n", strings.Join(rep.Rpaths, ", "))
		}

		hijackable, unknown, other := splitFindings(rep.Findings)
		if len(hijackable) > 0 {
			b.WriteString("  Hijack candidates (PENDING library-validation check):\n")
			for _, f := range hijackable {
				writeDylibFinding(&b, f)
			}
		} else if rep.Err == "" {
			b.WriteString("  No confirmed hijack candidates.\n")
		}
		if len(unknown) > 0 {
			fmt.Fprintf(&b, "  Could not determine (%d): presence or writability could not be measured here — NEVER promoted to a candidate:\n", len(unknown))
			for _, f := range unknown {
				writeDylibFinding(&b, f)
			}
		}
		if showAll && len(other) > 0 {
			b.WriteString("  Other dylib references:\n")
			for _, f := range other {
				writeDylibFinding(&b, f)
			}
		} else if len(other) > 0 {
			fmt.Fprintf(&b, "  (%d non-candidate references hidden — add 'all' to show)\n", len(other))
		}

		for _, n := range rep.Notes {
			fmt.Fprintf(&b, "  ⚠  %s\n", n)
		}
	}
	return strings.TrimRight(b.String(), "\n")
}

// splitFindings is a THREE-way split, not two: a finding whose Hijackable is
// VerdictUnknown must not fall into "other" (where it would only surface
// behind the "all" flag, printing as a silent, confident "not a candidate")
// and must not fall into "hijackable" either. It gets its own bucket so
// formatDylibReports can show it — unconditionally, not behind "all" — as
// what it is: a measurement that was never taken, not a clean negative.
func splitFindings(all []recon.DylibFinding) (hijackable, unknown, other []recon.DylibFinding) {
	for _, f := range all {
		switch f.Hijackable {
		case recon.VerdictYes:
			hijackable = append(hijackable, f)
		case recon.VerdictUnknown:
			unknown = append(unknown, f)
		default:
			other = append(other, f)
		}
	}
	return
}

func writeDylibFinding(b *strings.Builder, f recon.DylibFinding) {
	weak := ""
	if f.Weak {
		weak = " [weak]"
	}
	fmt.Fprintf(b, "    %s%s  (%s)\n", f.Dylib, weak, f.Kind)
	if f.ResolvedPath != "" {
		fmt.Fprintf(b, "      → %s  [dir-writable=%v exists=%v]\n", f.ResolvedPath, f.DirWritable, f.Exists)
	}
	if f.Note != "" {
		fmt.Fprintf(b, "      %s\n", f.Note)
	}
}
