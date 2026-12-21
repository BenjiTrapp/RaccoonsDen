package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"time"
)

type testEvent struct {
	Action  string  `json:"Action"`
	Package string  `json:"Package"`
	Test    string  `json:"Test"`
	Elapsed float64 `json:"Elapsed"`
	Output  string  `json:"Output"`
}

type testResult struct {
	Name    string  `json:"n"`
	Status  string  `json:"s"`
	Elapsed float64 `json:"t,omitempty"`
}

type pkgResult struct {
	Coverage float64      `json:"cov"`
	Prev     float64      `json:"prev"`
	Status   string       `json:"status"`
	Elapsed  float64      `json:"elapsed"`
	Tests    []testResult `json:"tests"`
}

type meta struct {
	GoVersion string `json:"goVersion"`
	Platform  string `json:"platform"`
	Timestamp string `json:"timestamp"`
	Branch    string `json:"branch"`
	Commit    string `json:"commit"`
}

func main() {
	jsonFile := flag.String("json", "", "go test -json output file")
	tmplFile := flag.String("template", "static/test-report.html", "HTML template")
	outFile := flag.String("o", "", "output HTML file (default: stdout)")
	branch := flag.String("branch", "main", "git branch")
	commit := flag.String("commit", "unknown", "commit hash")
	flag.Parse()

	if *jsonFile == "" {
		fmt.Fprintln(os.Stderr, "usage: genreport -json <test-output.json> [-o output.html]")
		os.Exit(1)
	}

	packages := parseTestOutput(*jsonFile)
	dataJSON := buildDataJSON(packages, *branch, *commit)

	tmpl, err := os.ReadFile(*tmplFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "read template: %v\n", err)
		os.Exit(1)
	}

	result := replaceData(string(tmpl), dataJSON)

	if *outFile != "" {
		if err := os.MkdirAll(filepath.Dir(*outFile), 0o755); err != nil {
			fmt.Fprintf(os.Stderr, "mkdir: %v\n", err)
			os.Exit(1)
		}
		if err := os.WriteFile(*outFile, []byte(result), 0o644); err != nil {
			fmt.Fprintf(os.Stderr, "write: %v\n", err)
			os.Exit(1)
		}
		writeBadgeJSON(filepath.Dir(*outFile), packages)
	} else {
		fmt.Print(result)
	}
}

func parseTestOutput(path string) map[string]*pkgResult {
	f, err := os.Open(path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "open %s: %v\n", path, err)
		os.Exit(1)
	}
	defer f.Close()

	packages := make(map[string]*pkgResult)
	covRe := regexp.MustCompile(`coverage: (\d+\.?\d*)% of statements`)

	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 1024*1024), 1024*1024)

	for scanner.Scan() {
		line := scanner.Bytes()
		if len(line) == 0 {
			continue
		}
		var ev testEvent
		if err := json.Unmarshal(line, &ev); err != nil {
			continue
		}
		if ev.Package == "" {
			continue
		}

		pkg := ev.Package
		if idx := strings.LastIndex(pkg, "/pkg/"); idx >= 0 {
			pkg = pkg[idx+1:]
		}

		if _, ok := packages[pkg]; !ok {
			packages[pkg] = &pkgResult{Status: "pass", Tests: []testResult{}}
		}
		pr := packages[pkg]

		switch ev.Action {
		case "pass", "fail", "skip":
			if ev.Test != "" {
				pr.Tests = append(pr.Tests, testResult{
					Name:    ev.Test,
					Status:  ev.Action,
					Elapsed: ev.Elapsed,
				})
			} else {
				pr.Status = ev.Action
				pr.Elapsed = ev.Elapsed
			}
		case "output":
			if m := covRe.FindStringSubmatch(ev.Output); m != nil {
				fmt.Sscanf(m[1], "%f", &pr.Coverage)
			}
		}
	}

	return packages
}

func buildDataJSON(packages map[string]*pkgResult, branch, commit string) string {
	type dataObj struct {
		Meta *meta `json:"_meta"`
	}

	m := &meta{
		GoVersion: runtime.Version(),
		Platform:  fmt.Sprintf("%s-%s", runtime.GOOS, runtime.GOARCH),
		Timestamp: time.Now().UTC().Format("2006-01-02 15:04 UTC"),
		Branch:    branch,
		Commit:    commit,
	}

	var names []string
	for name := range packages {
		names = append(names, name)
	}
	sort.Strings(names)

	var sb strings.Builder
	sb.WriteString("{\n")
	metaJSON, _ := json.Marshal(m)
	sb.WriteString(fmt.Sprintf("  \"_meta\": %s,\n", metaJSON))

	for i, name := range names {
		pkgJSON, _ := json.Marshal(packages[name])
		comma := ","
		if i == len(names)-1 {
			comma = ""
		}
		sb.WriteString(fmt.Sprintf("  %q: %s%s\n", name, pkgJSON, comma))
	}
	sb.WriteString("}")
	return sb.String()
}

func replaceData(html, dataJSON string) string {
	marker := "const DATA = "
	start := strings.Index(html, marker)
	if start < 0 {
		fmt.Fprintln(os.Stderr, "warning: DATA marker not found in template")
		return html
	}

	afterMarker := start + len(marker)
	depth := 0
	end := afterMarker
	found := false
	for i := afterMarker; i < len(html); i++ {
		switch html[i] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				end = i + 1
				found = true
			}
		}
		if found {
			break
		}
	}
	if end < len(html) && html[end] == ';' {
		end++
	}

	return html[:start] + marker + dataJSON + ";" + html[end:]
}

func writeBadgeJSON(dir string, packages map[string]*pkgResult) {
	var totalPass, totalFail int
	for _, pr := range packages {
		for _, t := range pr.Tests {
			switch t.Status {
			case "pass":
				totalPass++
			case "fail":
				totalFail++
			}
		}
	}

	color := "brightgreen"
	message := fmt.Sprintf("%d passed", totalPass)
	if totalFail > 0 {
		color = "yellow"
		message = fmt.Sprintf("%d passed, %d failed", totalPass, totalFail)
	}

	badge := map[string]interface{}{
		"schemaVersion": 1,
		"label":         "tests",
		"message":       message,
		"color":         color,
	}
	data, _ := json.MarshalIndent(badge, "", "  ")
	os.WriteFile(filepath.Join(dir, "badge.json"), data, 0o644)
}
