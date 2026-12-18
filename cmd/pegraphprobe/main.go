// Command pegraphprobe runs pkg/pegraph over a directory of PEs.
//
// A verification harness, not a product surface: it exists so the queries can
// be measured against real Windows binaries before any of this is wired into
// the console.
package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"internal/sync-mesh/pkg/pegraph"
)

func main() {
	dir := os.Args[1]
	var bins []*pegraph.Binary
	var failed int
	filepath.Walk(dir, func(p string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return nil
		}
		b, perr := pegraph.Parse(p)
		if perr != nil {
			failed++
			fmt.Printf("  parse %-18s %v\n", filepath.Base(p), perr)
			return nil
		}
		bins = append(bins, b)
		return nil
	})

	g := pegraph.NewGraph(bins, "real System32 corpus, "+dir)
	o := g.Overview()
	fmt.Printf("\n== Korpus: %d Binaries (%d exe, %d dll, %d sys), %d Kanten, %d nicht geparst\n",
		o.Binaries, o.EXEs, o.DLLs, o.Drivers, o.Edges, failed)
	fmt.Printf("   fehlende Namen: %d  davon API-Sets %d, KnownDLLs %d, echte Dateien %d\n",
		o.MissingDLL, o.MissingAPISets, o.MissingKnownDLLs, o.MissingFiles)

	fmt.Println("\n== meistimportierte DLLs")
	for i, s := range g.MostImportedDLLs() {
		if i >= 8 {
			break
		}
		fmt.Printf("   %-42s %2d Importeure  %3d Funktionen  [%s]\n", s.DLL, s.Importers, s.Functions, s.Class)
	}

	fmt.Println("\n== meiste Exports")
	for i, s := range g.MostExports() {
		if i >= 6 {
			break
		}
		fmt.Printf("   %-18s %5d Exports (%d benannt, %d ordinal, %d forwarded)  %s\n",
			s.Name, s.Exports, s.Named, s.Nameless, s.Forwarded, s.Kind)
	}

	fmt.Println("\n== EXE-Importketten")
	for _, c := range g.ImportChains() {
		fmt.Printf("   %-16s direkt %2d  transitiv %2d  Tiefe %d  unauflösbar %d\n",
			c.Root, len(c.Direct), len(c.Transitive), c.Depth, len(c.Unresolved))
	}

	fmt.Println("\n== Zyklen")
	cyc := g.CircularDependencies()
	if len(cyc) == 0 {
		fmt.Println("   keine")
	}
	for i, c := range cyc {
		if i >= 4 {
			break
		}
		tag := ""
		if c.Expected {
			tag = "  (erwartet: so ist Windows gebaut)"
		}
		fmt.Printf("   Länge %d: %s%s\n", c.Length, strings.Join(c.Members, " → "), tag)
	}

	fmt.Println("\n== isoliert")
	for i, is := range g.IsolatedBinaries() {
		if i >= 4 {
			break
		}
		fmt.Printf("   %-18s %4d Exports  %s\n", is.Name, is.Exports, trunc(is.Why, 78))
	}

	s := g.AnalyzeSurface()
	fmt.Printf("\n== Angriffsfläche: %d Funde (high %d, medium %d, low %d, info %d)\n",
		len(s.Findings), s.Counts[pegraph.SevHigh], s.Counts[pegraph.SevMedium],
		s.Counts[pegraph.SevLow], s.Counts[pegraph.SevInfo])
	shown := map[string]int{}
	for _, f := range s.Findings {
		if shown[f.Kind] >= 3 {
			continue
		}
		shown[f.Kind]++
		fmt.Printf("   [%-6s] %-18s %s\n", f.Severity, f.Kind, trunc(f.Summary, 96))
	}
}

func trunc(s string, n int) string {
	if len(s) > n {
		return s[:n-1] + "…"
	}
	return s
}
