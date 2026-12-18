package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	yaml "go.yaml.in/yaml/v2"
)

// cmdDetect dispatches the `detect` subverbs. Today only `validate` exists — a
// pure-Go structural check of the paired detection rules under detection/.
func cmdDetect() {
	args := os.Args[2:]
	if len(args) == 0 {
		printDetectUsage()
		os.Exit(1)
	}
	switch args[0] {
	case "validate":
		os.Exit(cmdDetectValidate(args[1:]))
	case "--help", "-h", "help":
		printDetectUsage()
	default:
		fmt.Fprintf(os.Stderr, "unknown detect subcommand: %s\n\n", args[0])
		printDetectUsage()
		os.Exit(1)
	}
}

// fileReport is the per-file validation result. Errors fail the run; warnings do
// not (they flag convention drift, not broken rules).
type fileReport struct {
	Path     string   `json:"path"`
	Kind     string   `json:"kind"` // "sigma" | "yara"
	RuleID   string   `json:"rule_id,omitempty"`
	Title    string   `json:"title,omitempty"`
	Errors   []string `json:"errors,omitempty"`
	Warnings []string `json:"warnings,omitempty"`
}

func (r *fileReport) err(format string, a ...any) {
	r.Errors = append(r.Errors, fmt.Sprintf(format, a...))
}
func (r *fileReport) warn(format string, a ...any) {
	r.Warnings = append(r.Warnings, fmt.Sprintf(format, a...))
}

type detectSummary struct {
	Dir      string       `json:"dir"`
	Files    []fileReport `json:"files"`
	NumOK    int          `json:"ok"`
	NumWarn  int          `json:"warn"`
	NumError int          `json:"error"`
}

func cmdDetectValidate(args []string) int {
	dir := "detection"
	jsonOut := false
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--dir":
			i++
			if i < len(args) {
				dir = args[i]
			}
		case "--json":
			jsonOut = true
		case "--help", "-h":
			printDetectUsage()
			return 0
		default:
			fmt.Fprintf(os.Stderr, "unknown flag: %s\n", args[i])
			printDetectUsage()
			return 1
		}
	}

	sigmaDir := filepath.Join(dir, "sigma")
	yaraDir := filepath.Join(dir, "yara")
	if _, err := os.Stat(sigmaDir); err != nil {
		fmt.Fprintf(os.Stderr, "error: %s not found — pass --dir <detection-root>\n", sigmaDir)
		return 1
	}

	sum := detectSummary{Dir: dir}

	// Sigma: parse + schema/convention check, then a cross-file duplicate-ID pass.
	sigmaFiles := globAny(sigmaDir, ".yml", ".yaml")
	idOwners := map[string]string{} // id -> first file that used it
	for _, f := range sigmaFiles {
		rep := validateSigmaFile(f)
		if rep.RuleID != "" {
			if prev, dup := idOwners[rep.RuleID]; dup {
				rep.err("duplicate rule id %s (also in %s)", rep.RuleID, filepath.Base(prev))
			} else {
				idOwners[rep.RuleID] = f
			}
		}
		sum.Files = append(sum.Files, rep)
	}

	// YARA: structural lint only (honest: NOT a libyara compile).
	for _, f := range globAny(yaraDir, ".yar", ".yara") {
		sum.Files = append(sum.Files, lintYaraFile(f))
	}

	for i := range sum.Files {
		switch {
		case len(sum.Files[i].Errors) > 0:
			sum.NumError++
		case len(sum.Files[i].Warnings) > 0:
			sum.NumWarn++
		default:
			sum.NumOK++
		}
	}

	if jsonOut {
		b, _ := json.MarshalIndent(sum, "", "  ")
		fmt.Println(string(b))
	} else {
		printDetectSummary(&sum)
	}
	if sum.NumError > 0 {
		return 1
	}
	return 0
}

var uuidRE = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

const conventionAuthor = "raccoons-den (paired detection)"

type sigmaDoc struct {
	Title          string                 `yaml:"title"`
	ID             string                 `yaml:"id"`
	Status         string                 `yaml:"status"`
	Description    string                 `yaml:"description"`
	References     []string               `yaml:"references"`
	Author         string                 `yaml:"author"`
	Date           string                 `yaml:"date"`
	LogSource      map[string]interface{} `yaml:"logsource"`
	Detection      map[string]interface{} `yaml:"detection"`
	FalsePositives interface{}            `yaml:"falsepositives"`
	Level          string                 `yaml:"level"`
	Tags           []string               `yaml:"tags"`
}

func validateSigmaFile(path string) fileReport {
	rep := fileReport{Path: path, Kind: "sigma"}
	data, err := os.ReadFile(path)
	if err != nil {
		rep.err("read: %v", err)
		return rep
	}
	var doc sigmaDoc
	// Non-strict: Sigma permits many optional standard fields (fields, related,
	// license, ...) beyond what we introspect — only a real syntax error fails.
	if err := yaml.Unmarshal(data, &doc); err != nil {
		rep.err("yaml parse: %v", err)
		return rep
	}
	rep.RuleID = doc.ID
	rep.Title = doc.Title

	// Required (Sigma-load-bearing) — these are ERRORS.
	if strings.TrimSpace(doc.Title) == "" {
		rep.err("missing required field: title")
	}
	if doc.ID == "" {
		rep.err("missing required field: id")
	} else if !uuidRE.MatchString(doc.ID) {
		rep.warn("id %q is not a UUID (Sigma convention)", doc.ID)
	}
	if len(doc.LogSource) == 0 {
		rep.err("missing required field: logsource")
	} else if doc.LogSource["product"] == nil && doc.LogSource["category"] == nil && doc.LogSource["service"] == nil {
		rep.warn("logsource has none of product/category/service")
	}
	if len(doc.Detection) == 0 {
		rep.err("missing required field: detection")
	} else {
		validateSigmaDetection(&rep, doc.Detection)
	}

	// Convention fields — WARNINGS (this repo's paired-detection house style).
	if doc.Status == "" {
		rep.warn("missing status (convention: experimental)")
	}
	if strings.TrimSpace(doc.Description) == "" {
		rep.warn("missing description")
	}
	if len(doc.References) == 0 {
		rep.warn("missing references (convention: cite the offensive source file)")
	}
	if doc.Author == "" {
		rep.warn("missing author")
	} else if doc.Author != conventionAuthor {
		rep.warn("author %q != convention %q", doc.Author, conventionAuthor)
	}
	if doc.Date == "" {
		rep.warn("missing date")
	}
	if doc.Level == "" {
		rep.warn("missing level")
	}
	if len(doc.Tags) == 0 {
		rep.warn("missing tags (convention: attack.* MITRE tags)")
	}
	if doc.FalsePositives == nil {
		rep.warn("missing falsepositives")
	}
	return rep
}

var identRE = regexp.MustCompile(`[A-Za-z_][A-Za-z0-9_]*`)

// sigmaCondKeywords are Sigma condition grammar tokens, not selection names.
var sigmaCondKeywords = map[string]bool{
	"and": true, "or": true, "not": true, "of": true, "all": true,
	"them": true, "1": true, "x": true, "by": true, "count": true, "gt": true,
	"lt": true, "gte": true, "lte": true, "eq": true, "near": true,
}

// validateSigmaDetection checks a `condition` exists, at least one selection is
// defined, and (best-effort) that every named selection is referenced.
func validateSigmaDetection(rep *fileReport, det map[string]interface{}) {
	condRaw, ok := det["condition"]
	if !ok {
		rep.err("detection has no `condition`")
	}
	// Selections = every detection key except the Sigma-reserved keys
	// (`condition` and the aggregation `timeframe`).
	var selections []string
	for k := range det {
		if k != "condition" && k != "timeframe" {
			selections = append(selections, k)
		}
	}
	if len(selections) == 0 {
		rep.err("detection defines no selection (only `condition`)")
		return
	}
	cond, isStr := condRaw.(string)
	if !isStr {
		// A list condition (aggregation) is valid Sigma but we don't cross-check it.
		if condRaw != nil {
			rep.warn("non-string condition — reference check skipped")
		}
		return
	}
	// Wildcard forms (`1 of them`, `all of sel*`) make exact-name matching
	// unreliable — skip the unreferenced-selection check honestly.
	if strings.Contains(cond, "them") || strings.Contains(cond, "*") {
		return
	}
	refs := map[string]bool{}
	for _, tok := range identRE.FindAllString(cond, -1) {
		if !sigmaCondKeywords[tok] {
			refs[tok] = true
		}
	}
	sort.Strings(selections)
	for _, s := range selections {
		if !refs[s] {
			rep.warn("selection %q is defined but not referenced by the condition", s)
		}
	}
}

// lintYaraFile is a structural sanity check, NOT a compile. Without libyara we
// cannot verify semantics; we only confirm the file has well-formed rule blocks.
func lintYaraFile(path string) fileReport {
	rep := fileReport{Path: path, Kind: "yara"}
	data, err := os.ReadFile(path)
	if err != nil {
		rep.err("read: %v", err)
		return rep
	}
	src := stripYaraComments(string(data))

	ruleRE := regexp.MustCompile(`(?m)^\s*(?:private\s+|global\s+)*rule\s+([A-Za-z_]\w*)`)
	names := ruleRE.FindAllStringSubmatch(src, -1)
	if len(names) == 0 {
		rep.err("no `rule <name> { ... }` declaration found")
	}
	rep.Title = fmt.Sprintf("%d rule(s)", len(names))

	// Balanced braces across the file — counted by countYaraBraces, which
	// reads the RAW file with its own string/comment state machine rather
	// than trusting the comment-stripped text (see that function for the
	// two separate ways this check was wrong).
	if o, c := countYaraBraces(string(data)); o != c {
		rep.err("unbalanced braces: %d '{' vs %d '}'", o, c)
	}
	// Every rule needs a condition section; meta/strings are advisory.
	if len(names) > 0 && strings.Count(src, "condition:") < len(names) {
		rep.err("fewer `condition:` sections (%d) than rules (%d)", strings.Count(src, "condition:"), len(names))
	}
	if !strings.Contains(src, "meta:") {
		rep.warn("no `meta:` block (convention: description/reference/author/confidence)")
	}
	// Duplicate rule names within the file.
	seen := map[string]bool{}
	for _, m := range names {
		if seen[m[1]] {
			rep.err("duplicate rule name %q", m[1])
		}
		seen[m[1]] = true
	}
	return rep
}

// countYaraBraces counts the braces that belong to the rule GRAMMAR, which
// means neither of the two places a brace can hide: inside a double-quoted
// text string, and inside a comment. It walks the raw source with its own
// state machine instead of reusing stripYaraComments, because the two
// defects it fixes compound in opposite directions:
//
//   - Counting braces in the whole file makes any rule that signatures a
//     line of JavaScript, JSON or C a hard ERROR.
//     vscode_extension_builder.yar:78 signatures the literal
//     `function activate(context) {`, a brace with no partner anywhere in
//     the file, and this check failed that valid rule 6-vs-5.
//   - Counting them in stripYaraComments' output is worse, because that
//     function is not string-aware: uefi_bootkit_esp.yar:45 has
//     `reference = "...; https://attack.mitre.org/techniques/T1542/003/"`,
//     whose `//` starts a "comment" that eats the string's own closing
//     quote. Stripping strings from THAT text then runs off the end of an
//     unterminated string and swallows real grammar braces — three files
//     that pass today started failing when the string strip was layered on
//     top of the comment strip.
//
// Backslash escapes inside a string are honoured, which is load-bearing:
// the builder rule signatures
// `const { spawn } = require(\"child_process\");`, and a scanner that
// treated the escaped quote as a terminator would resume "outside" a
// string in the middle of one.
//
// Regex strings (/x{2,8}/) are NOT given a state of their own: their braces
// are quantifiers, balanced by construction, so they cost this count
// nothing. A `//` inside one would be misread as a comment — the same
// pre-existing limitation stripYaraComments has — and no rule in this
// directory has that shape today (the one regex string, in
// bitb_fake_browser_window.yar:105, escapes its slash as `\/`).
func countYaraBraces(raw string) (open, closed int) {
	const (
		code = iota
		inString
		inLineComment
		inBlockComment
	)
	state := code
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		switch state {
		case inString:
			switch c {
			case '\\':
				i++ // skip the escaped byte, whatever it is
			case '"':
				state = code
			}
		case inLineComment:
			if c == '\n' {
				state = code
			}
		case inBlockComment:
			if c == '*' && i+1 < len(raw) && raw[i+1] == '/' {
				i++
				state = code
			}
		default:
			switch {
			case c == '"':
				state = inString
			case c == '/' && i+1 < len(raw) && raw[i+1] == '/':
				i++
				state = inLineComment
			case c == '/' && i+1 < len(raw) && raw[i+1] == '*':
				i++
				state = inBlockComment
			case c == '{':
				open++
			case c == '}':
				closed++
			}
		}
	}
	return open, closed
}

// stripYaraComments removes /* */ and // comments so brace/keyword counting is
// not thrown off by text inside comments (e.g. a `{` in a doc block).
func stripYaraComments(s string) string {
	block := regexp.MustCompile(`(?s)/\*.*?\*/`)
	s = block.ReplaceAllString(s, "")
	line := regexp.MustCompile(`//[^\n]*`)
	return line.ReplaceAllString(s, "")
}

func globAny(dir string, exts ...string) []string {
	var out []string
	for _, e := range exts {
		m, _ := filepath.Glob(filepath.Join(dir, "*"+e))
		out = append(out, m...)
	}
	sort.Strings(out)
	return out
}

func printDetectSummary(sum *detectSummary) {
	fmt.Printf("\n  Detection rule validation — %s\n", sum.Dir)
	fmt.Println("  ─────────────────────────────────────────────")
	for _, f := range sum.Files {
		base := filepath.Base(f.Path)
		switch {
		case len(f.Errors) > 0:
			fmt.Printf("  ✗ %-42s (%s)\n", base, f.Kind)
			for _, e := range f.Errors {
				fmt.Printf("      ERROR: %s\n", e)
			}
			for _, w := range f.Warnings {
				fmt.Printf("      warn:  %s\n", w)
			}
		case len(f.Warnings) > 0:
			fmt.Printf("  ⚠ %-42s (%s)\n", base, f.Kind)
			for _, w := range f.Warnings {
				fmt.Printf("      warn:  %s\n", w)
			}
		default:
			fmt.Printf("  ✓ %-42s (%s)\n", base, f.Kind)
		}
	}
	fmt.Println("  ─────────────────────────────────────────────")
	fmt.Printf("  %d ok, %d with warnings, %d with errors  (%d files)\n\n",
		sum.NumOK, sum.NumWarn, sum.NumError, len(sum.Files))
	fmt.Println("  Note: YARA checks are a structural lint, not a libyara compile;")
	fmt.Println("        Sigma checks validate schema + house conventions, not backend logic.")
	fmt.Println()
}

func printDetectUsage() {
	fmt.Println()
	fmt.Println("Usage: kitgen detect validate [--dir <detection-root>] [--json]")
	fmt.Println()
	fmt.Println("  Structurally validate the paired detection rules:")
	fmt.Println("    sigma/*.yml   — required schema (title/id/logsource/detection+condition),")
	fmt.Println("                    unique UUID ids, and repo conventions (author/date/level/tags…).")
	fmt.Println("    yara/*.yar    — structural lint (rule blocks, balanced braces, condition:).")
	fmt.Println()
	fmt.Println("Flags:")
	fmt.Println("  --dir <path>   Detection root containing sigma/ and yara/ (default: detection)")
	fmt.Println("  --json         Machine-readable report")
	fmt.Println()
	fmt.Println("Exit status is non-zero if any rule has an ERROR (warnings do not fail).")
	fmt.Println("Honest scope: this does NOT compile rules against a Sigma/YARA backend.")
}
