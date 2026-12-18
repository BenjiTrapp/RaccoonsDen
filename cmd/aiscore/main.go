// Command aiscore reads a static-AI engine's own score and verdict for a file.
//
// WHY IT EXISTS. pkg/mutate's ml-hygiene goal changes the header features a
// static classifier reads, and that package is deliberate about proving
// nothing: it consults no model, so it claims no verdict. pkg/conform answers
// the half that needs no engine — how far an artefact sits from the population
// of ordinary binaries. This answers the other half, the one that needs a real
// engine: what a product's own model says, before and after.
//
// THE ENGINE IS SUPPLIED BY THE OPERATOR, BY PATH. Nothing about which engine
// is baked in here, and no engine ships with this tree: they are third-party
// licensed binaries. The harness binds to a documented C API and prints the
// engine's OWN self-reported version strings, so a measurement is attributable
// at runtime without this repository naming anything.
//
// WHAT IT PROVES, AND WHAT IT DOES NOT. It reports one engine's score and
// verdict for one file. That is a product statement, which is more than
// anything else here can offer — and it is still one engine, one version, one
// file. It says nothing about any other product, and a score is not a detection:
// what a deployed agent does with a score depends on policy this harness cannot
// see.
//
// SAFETY. The engine is unverified native code being handed our own artefacts.
// Run it on a disposable host, with no credentials and no engagement data in
// the process, and remove it afterwards.
//
//	aiscore -engine <path-to-engine.dll> -file a.exe -file b.exe
//	aiscore -engine <path> -file a.exe -json
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
)

// result is one file's measurement. Shared by both builds so the JSON shape does
// not depend on the platform that produced it.
type result struct {
	File    string  `json:"file"`
	Bytes   int     `json:"bytes"`
	SHA256  string  `json:"sha256"`
	Score   float64 `json:"score"`
	Verdict string  `json:"verdict"`
	Raw     uint32  `json:"verdictRaw"`
	ScanRes int32   `json:"scanResult"`
	Err     string  `json:"error,omitempty"`
}

type run struct {
	// Engine records what the ENGINE says about itself, not what we were told
	// it is: a measurement whose engine cannot be identified from its own
	// output is not attributable.
	EngineAPIVersion string   `json:"engineApiVersion"`
	EngineVersion    string   `json:"engineVersion"`
	EngineHash       string   `json:"engineHash"`
	EnginePath       string   `json:"enginePath"`
	InitConfig       string   `json:"initConfig"`
	Results          []result `json:"results"`
	Note             string   `json:"note"`
}

const disclaimer = "One engine, one version, one file per row. A score is not a " +
	"detection: what a deployed agent does with it depends on policy this harness " +
	"cannot see. Nothing here generalises to any other product."

func main() {
	var files multiFlag
	engine := flag.String("engine", "", "path to an operator-supplied static-AI engine")
	asJSON := flag.Bool("json", false, "emit JSON instead of a table")
	flag.Var(&files, "file", "file to score (repeatable)")
	flag.Parse()

	if *engine == "" || len(files) == 0 {
		fmt.Fprintln(os.Stderr, "usage: aiscore -engine <engine.dll> -file <path> [-file <path>] [-json]")
		fmt.Fprintln(os.Stderr, "  Reads a static-AI engine's own score and verdict for each file.")
		fmt.Fprintln(os.Stderr, "  The engine is supplied by YOU: none ships with this tree, and this")
		fmt.Fprintln(os.Stderr, "  tool names none. It prints the engine's self-reported version so a")
		fmt.Fprintln(os.Stderr, "  measurement stays attributable.")
		fmt.Fprintln(os.Stderr, "")
		fmt.Fprintln(os.Stderr, "  The engine is unverified native code handed your own artefacts.")
		fmt.Fprintln(os.Stderr, "  Run it on a disposable host and remove it afterwards.")
		os.Exit(2)
	}

	r, err := measure(*engine, files)
	if err != nil {
		fmt.Fprintf(os.Stderr, "aiscore: %v\n", err)
		os.Exit(1)
	}
	r.EnginePath = *engine
	r.Note = disclaimer

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(r)
		return
	}
	fmt.Printf("engine: api=%s version=%s hash=%s\n",
		dash(r.EngineAPIVersion), dash(r.EngineVersion), dash(r.EngineHash))
	fmt.Printf("init:   %s\n\n", r.InitConfig)
	fmt.Printf("  %-34s %10s %9s  %-10s %s\n", "file", "bytes", "score", "verdict", "sha256")
	for _, x := range r.Results {
		if x.Err != "" {
			fmt.Printf("  %-34s %10d %9s  %-10s %s\n", trunc(x.File, 34), x.Bytes, "-", "ERROR", x.Err)
			continue
		}
		fmt.Printf("  %-34s %10d %9.6f  %-10s %s\n",
			trunc(x.File, 34), x.Bytes, x.Score, x.Verdict, x.SHA256[:16])
	}
	fmt.Printf("\n%s\n", disclaimer)
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func trunc(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return "…" + s[len(s)-n+1:]
}

type multiFlag []string

func (m *multiFlag) String() string     { return fmt.Sprint(*m) }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }
