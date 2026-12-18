// Command texcover reports which LaTeX constructs the console's built-in
// renderer can handle in a given set of documents.
//
// It exists to answer "is it worth adapting more LaTeX?" with counts instead of
// taste. Point it at the documents that actually have to compile — the shipped
// template, an engagement's project, a .tex somebody sent you — and it prints
// what is handled, what is not, and how often each appears. The unsupported
// list, sorted by use count, is the work queue.
//
// The verdict for each construct is the RENDERER'S OWN: texcover compiles a
// minimal document per construct and reports whether the renderer complained.
// There is no table of supported features anywhere to fall out of date.
//
//	texcover pkg/reportdoc/skel                 # the shipped template
//	texcover demos/report-engine/prose main.tex # a mix of dirs and files
//	texcover -json project/                     # for a script
//
// OPERATOR-SIDE TOOL. It reads files and renders in memory; it touches no
// engagement store and no network.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"internal/sync-mesh/pkg/texpdf"
)

func main() {
	asJSON := flag.Bool("json", false, "emit the survey as JSON")
	all := flag.Bool("all", false, "list supported constructs too, not only the gaps")
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "usage: texcover [-json] [-all] <file-or-dir>...\n\n"+
			"Reports which LaTeX constructs the built-in renderer handles.\n")
		flag.PrintDefaults()
	}
	flag.Parse()
	if flag.NArg() == 0 {
		flag.Usage()
		os.Exit(2)
	}

	files := map[string]string{}
	for _, arg := range flag.Args() {
		if err := collect(arg, files); err != nil {
			fmt.Fprintln(os.Stderr, "texcover:", err)
			os.Exit(1)
		}
	}
	if len(files) == 0 {
		fmt.Fprintln(os.Stderr, "texcover: no .tex files found in", strings.Join(flag.Args(), " "))
		os.Exit(1)
	}

	res := texpdf.Survey(files)

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(res); err != nil {
			fmt.Fprintln(os.Stderr, "texcover:", err)
			os.Exit(1)
		}
		return
	}

	fmt.Printf("%d file(s), %d construct use(s), %.1f%% handled by the built-in renderer\n\n",
		res.Files, res.SupportedUses+res.UnsupportedUses, res.Coverage()*100)

	gaps := res.Gaps()
	if len(gaps) == 0 {
		fmt.Println("No gaps: every construct in these documents renders without a complaint.")
		fmt.Println("(Coverage is not quality — a construct can render and still look wrong.)")
	} else {
		fmt.Println("NOT HANDLED, most used first — this is the work queue:")
		for _, c := range gaps {
			fmt.Println("  " + c.String())
			if c.Note != "" && c.Note != "\\"+c.Name {
				fmt.Println("      " + c.Note)
			}
		}
		if n := res.UnknownUses(); n > 0 {
			fmt.Printf("\n%d of those use(s) are macros with NO definition in the surveyed\n"+
				"files (marked \"?\"). Those are usually not renderer gaps at all — a\n"+
				"project's own \\rd… macros live in config.tex and preamble.tex. Survey the\n"+
				"whole project, not one chapter, to resolve them.\n", n)
		}
	}

	if *all {
		fmt.Println("\nHANDLED:")
		for _, c := range res.Constructs {
			if c.Supported {
				fmt.Println("  " + c.String())
			}
		}
	}
	fmt.Printf("\n%d construct(s) distinct; %d use(s) handled, %d not.\n",
		len(res.Constructs), res.SupportedUses, res.UnsupportedUses)
}

// collect reads one path — a file or a directory tree — into files.
func collect(path string, files map[string]string) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		files[path] = string(b)
		return nil
	}
	return filepath.WalkDir(path, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		if !strings.HasSuffix(p, ".tex") && !strings.HasSuffix(p, ".sty") {
			return nil
		}
		b, readErr := os.ReadFile(p)
		if readErr != nil {
			return readErr
		}
		files[p] = string(b)
		return nil
	})
}
