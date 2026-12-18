// Command gofp names the Go-toolchain fingerprints in a binary.
//
// It answers one question — "was this file built by the Go toolchain, and which
// of the runtime's constants can be read out of it?" — and it is a REPORTING
// tool, not a detector and not a scanner. It names markers and counts them; it
// does not score them and it does not decide maliciousness. cmd/scanengine's
// built-in engine is the one that scores, and it does not look for these markers
// at all (see docs/GO_RUNTIME_FINGERPRINTS.md).
//
// This is now a thin CLI wrapper: the detection logic lives in pkg/gofp, so a
// caller that wants the report in-process (a build pipeline, pkg/scanengine's
// optional informational overlay) can call pkg/gofp.Inspect directly instead of
// shelling out to this binary. See pkg/gofp's own doc comment for the full
// honesty contract and the "why it exists" rationale this file used to carry.
//
// Usage:
//
//	gofp <file> [<file> ...]        # one report per file
//	gofp -json <file>...            # machine-readable
//	gofp -all <file>                # also list markers that were NOT found
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"

	"internal/sync-mesh/pkg/gofp"
)

func main() {
	asJSON := flag.Bool("json", false, "emit JSON instead of a table")
	showAll := flag.Bool("all", false, "also list markers that were NOT found")
	flag.Usage = usage
	flag.Parse()
	if flag.NArg() == 0 {
		flag.Usage()
		os.Exit(2)
	}

	var reports []gofp.Report
	for _, path := range flag.Args() {
		rep, err := gofp.Inspect(path)
		if err != nil {
			fmt.Fprintf(os.Stderr, "gofp: %s: %v\n", path, err)
			continue
		}
		reports = append(reports, rep)
	}
	if len(reports) == 0 {
		os.Exit(1)
	}

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(reports); err != nil {
			fmt.Fprintf(os.Stderr, "gofp: %v\n", err)
			os.Exit(1)
		}
	} else {
		for i, rep := range reports {
			if i > 0 {
				fmt.Println()
			}
			printReport(rep, *showAll)
		}
	}
	// Non-zero when nothing looked like a Go build, so a shell can gate on it.
	for _, rep := range reports {
		if rep.Verdict == "confirmed" {
			return
		}
	}
	os.Exit(1)
}

func usage() {
	fmt.Fprint(os.Stderr, `gofp — name the Go-toolchain fingerprints in a binary.

usage: gofp [-json] [-all] <file>...

  -json   emit JSON instead of a table
  -all    also list markers that were NOT found

It reports what it can read, not a score: cmd/scanengine scores, gofp explains.
Exit status is 0 if any input looked like a Go build, 1 otherwise.
`)
}

func printReport(rep gofp.Report, showAll bool) {
	fmt.Printf("%s\n", rep.Path)
	fmt.Printf("  format : %s%s (%d bytes)\n", rep.Format, machineSuffix(rep.Machine), rep.Bytes)
	if rep.Format == "pe" {
		plaus := "implausible"
		if rep.TimestampPlausible {
			plaus = "plausible"
		}
		fmt.Printf("  header : TimeDateStamp=0x%08X (%s) CheckSum=0x%08X linker=%s\n",
			rep.TimeDateStamp, plaus, rep.CheckSum, rep.LinkerVersion)
		fmt.Printf("  debug  : dir=%d bytes", rep.DebugDirSize)
		if rep.PDBPath != "" {
			fmt.Printf("  pdb=%s", rep.PDBPath)
		} else if rep.DebugDirSize == 0 {
			fmt.Printf("  (no debug directory -> no PDB path)")
		}
		fmt.Println()
	}
	if len(rep.Sections) > 0 {
		var names []string
		for _, s := range rep.Sections {
			names = append(names, fmt.Sprintf("%s(%d)", s.Name, s.Size))
		}
		fmt.Printf("  sections: %s\n", strings.Join(names, " "))
	}
	if rep.Format == "pe" {
		fmt.Printf("  imports : %d", rep.ImportCount)
		if rep.UniformKernel {
			fmt.Printf(" — all from kernel32.dll (the Go-runtime constant)")
		}
		fmt.Println()
	}
	fmt.Printf("  verdict : %s\n", rep.Verdict)
	if rep.GoVersion != "" {
		fmt.Printf("  go      : %s\n", rep.GoVersion)
	}
	for _, f := range rep.Findings {
		fmt.Printf("    %-20s x%-6d %s\n", f.Marker, f.Count, f.Note)
	}
	if showAll {
		found := map[string]bool{}
		for _, f := range rep.Findings {
			found[f.Marker] = true
		}
		for _, m := range gofp.AllMarkerIDs() {
			if !found[m.ID] {
				fmt.Printf("    %-20s %-7s %s\n", m.ID, "absent", m.Note)
			}
		}
	}
	for _, n := range rep.Notes {
		fmt.Printf("  note    : %s\n", n)
	}
}

func machineSuffix(m string) string {
	if m == "" {
		return ""
	}
	return " " + m
}
