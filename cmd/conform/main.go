// Command conform measures how far a binary sits from the population of
// ordinary binaries on a real system.
//
// WHAT IT ANSWERS. pkg/mutate's ml-hygiene goal changes the header and
// structure features a static classifier reads, and that package proves nothing
// about any product because it consults no model. This answers the other half,
// the half that needs no licensed engine: of the binaries actually installed on
// a system, how many look like the artefact being examined?
//
// The useful output is not a score. It is a line like
//
//	elf.has_section_headers  false  ALONE — 0 of 724 share this.
//
// which is the measurement that made the ELF mutation goal change direction.
//
// WHAT IT IS NOT. Not a malware scanner, not a verdict, not a statement about
// any product. A file that matches the population may still be detected by
// everything; a file that stands out may be detected by nothing. It has no
// trained parameters, which is also why it can live in this tree.
//
//	conform -population /usr/bin -file ./artefact
//	conform -population /usr/bin -file a.exe -file b.exe
package main

import (
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"internal/sync-mesh/pkg/conform"
)

type multiFlag []string

func (m *multiFlag) String() string     { return fmt.Sprint(*m) }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

func main() {
	var (
		popDirs multiFlag
		files   multiFlag
	)
	flag.Var(&popDirs, "population", "directory of reference binaries (repeatable)")
	flag.Var(&files, "file", "binary to compare (repeatable)")
	limit := flag.Int("limit", 5000, "stop after this many reference binaries")
	describe := flag.Bool("describe", false,
		"print the population's own distributions and exit, comparing nothing")
	flag.Parse()

	if len(popDirs) == 0 || (len(files) == 0 && !*describe) {
		fmt.Fprintln(os.Stderr, "usage: conform -population <dir> [-population <dir>] -file <binary> [-file <binary>]")
		fmt.Fprintln(os.Stderr, "       conform -population <dir> -describe")
		fmt.Fprintln(os.Stderr, "  Compares a binary's structural features with the population of")
		fmt.Fprintln(os.Stderr, "  binaries installed under the given directories. Conformity, not a")
		fmt.Fprintln(os.Stderr, "  verdict: no model is consulted and nothing here knows what malicious")
		fmt.Fprintln(os.Stderr, "  means.")
		os.Exit(2)
	}

	var paths []string
	for _, root := range popDirs {
		filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !d.Type().IsRegular() || len(paths) >= *limit {
				return nil
			}
			paths = append(paths, p)
			return nil
		})
	}
	source := fmt.Sprint(popDirs)
	pop, err := conform.BuildPopulation(source, paths)
	if err != nil {
		fmt.Fprintf(os.Stderr, "conform: %v\n", err)
		os.Exit(1)
	}

	if *describe {
		// What the population looks like, which is what designing a mutation
		// needs. Separate from Compare because it answers a different question
		// and must not be read as a judgement about any file.
		fmt.Print(pop.Describe())
		return
	}

	exit := 0
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			fmt.Fprintf(os.Stderr, "conform: %s: %v\n", f, err)
			exit = 1
			continue
		}
		fs, format, err := conform.Extract(raw)
		if err != nil {
			fmt.Fprintf(os.Stderr, "conform: %s: %v\n", f, err)
			exit = 1
			continue
		}
		if format != pop.Format {
			fmt.Fprintf(os.Stderr, "conform: %s is %s but the population is %s — a section "+
				"count means different things in different containers, so this is refused "+
				"rather than compared\n", f, format, pop.Format)
			exit = 1
			continue
		}
		fmt.Printf("\n=== %s ===\n", f)
		fmt.Print(conform.Summary(pop, pop.Compare(fs)))
	}
	os.Exit(exit)
}
