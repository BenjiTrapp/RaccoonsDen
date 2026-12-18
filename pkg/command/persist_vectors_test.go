package command

// Conformance vectors for `persist`'s verb surface and its probe catalogue.
//
// WHY THESE TWO TOGETHER. `persist` is ten verbs over the whole of
// pkg/command/persist*.go, and it is
// being ported in pieces. These are the two that everything else hangs on: how
// a verb is recognised at all, and what the read-only `probe` verb reports. The
// install/apply/proxy machinery gets its own files.
//
// WHAT A PORT GETS WRONG HERE, which is what these vectors are chosen to catch:
//
//   - AN UNKNOWN VERB IS NOT AN ERROR. `persist nonsense` returns the usage
//     line with a nil error, and so does `persist` with no verb at all. A port
//     that refused would turn a typo into a failure the console reports
//     differently — and the surface is pinned by
//     TestPersistAdvertisedVerbSurfacesStayInSync on the Go side, so it is a
//     contract and not an accident.
//   - THE PROBE CATALOGUE IS A CONTRACT, not an implementation detail. The
//     technique NAMES, their RISK levels and their DETECTION hints are what an
//     operator chooses by and what a detection engineer builds from. They are
//     extracted here from the source of all three platform files by parsing it,
//     not transcribed — a hand-copied table is the thing that drifts.
//   - `recommend` PREFERS A LOW-RISK FEASIBLE TECHNIQUE and names its detection
//     hint in parentheses; failing that it returns the first feasible NAME
//     ALONE, with no hint. Two different shapes from one function, and a port
//     that always added the hint would produce a line the console renders
//     differently.
//   - RenderProbes COLUMN-ALIGNS the names to the longest one. A port that did
//     not would still be readable and would not match.
//
// Regenerate with: go test ./pkg/command/ -run TestPersistVectorsFileIsCurrent -update-persist

import (
	"bytes"
	"encoding/json"
	"flag"
	"go/ast"
	"go/parser"
	"go/token"
	"internal/sync-mesh/pkg/vectorcount"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"testing"
)

var updatePersistVectors = flag.Bool("update-persist", false,
	"rewrite pkg/command/testdata/persist-vectors.json from this implementation")

const persistVectorsPath = "testdata/persist-vectors.json"
const persistVectorsRustCopy = "../../core-rs/testdata/persist-vectors.json"

type persistVectorFile struct {
	Note      string                    `json:"note"`
	Constants map[string]any            `json:"constants"`
	Verbs     []persistVerbVec          `json:"verbs"`
	Split     []persistSplitVec         `json:"split_subcommand"`
	Catalogue map[string][]probeTechVec `json:"probe_catalogue"`
	Renders   []probeRenderVec          `json:"probe_renders"`
	Recommend []probeRecommendVec       `json:"recommend"`
}

type persistVerbVec struct {
	Args  string `json:"args"`
	Verb  string `json:"verb"`
	Rest  string `json:"rest"`
	Known bool   `json:"known"`
	Why   string `json:"why"`
}

type persistSplitVec struct {
	Args string `json:"args"`
	Sub  string `json:"sub"`
	Rest string `json:"rest"`
	Why  string `json:"why"`
}

// probeTechVec is one technique's metadata: the part that is a contract rather
// than host state.
type probeTechVec struct {
	Name      string `json:"name"`
	RiskLevel string `json:"risk_level"`
	Detection string `json:"detection"`
}

type probeRenderVec struct {
	Name    string        `json:"name"`
	GOOS    string        `json:"goos"`
	Results []probeOneVec `json:"results"`
	Text    string        `json:"text"`
	Why     string        `json:"why"`
}

type probeOneVec struct {
	Name      string `json:"name"`
	Feasible  bool   `json:"feasible"`
	Reason    string `json:"reason"`
	RiskLevel string `json:"risk_level"`
	Detection string `json:"detection"`
}

type probeRecommendVec struct {
	Name    string        `json:"name"`
	Results []probeOneVec `json:"results"`
	Want    string        `json:"want"`
	Why     string        `json:"why"`
}

// probeCatalogueFromSource parses the platform probe files and returns each
// technique's static metadata.
//
// PARSED, NOT TRANSCRIBED. The tables live in three files behind build tags, so
// only one of them is ever compiled — and a hand-copied catalogue in a vectors
// file is exactly the second list that drifts from the first. The AST is
// available on every host, which is also what lets a port be checked for
// Windows's table from a Mac.
func probeCatalogueFromSource(t *testing.T) map[string][]probeTechVec {
	t.Helper()
	out := map[string][]probeTechVec{}
	for goos, file := range map[string]string{
		"linux":   "persist_probe_linux.go",
		"darwin":  "persist_probe_darwin.go",
		"windows": "persist_probe_windows.go",
		"other":   "persist_probe_other.go",
	} {
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, file, nil, 0)
		if err != nil {
			t.Fatalf("parsing %s: %v", file, err)
		}
		var techs []probeTechVec
		// A ProbeResult literal appears in TWO shapes: named
		// (`ProbeResult{...}`) and ELIDED inside a slice literal
		// (`[]ProbeResult{{...}}`), which is what the off-platform stub uses.
		// Handling only the named form found nothing there and the guard said
		// so — which is why it is a Fatalf and not a silent empty table.
		fields := func(lit *ast.CompositeLit) probeTechVec {
			tech := probeTechVec{}
			for _, el := range lit.Elts {
				kv, ok := el.(*ast.KeyValueExpr)
				if !ok {
					continue
				}
				key, ok := kv.Key.(*ast.Ident)
				if !ok {
					continue
				}
				bl, ok := kv.Value.(*ast.BasicLit)
				if !ok || bl.Kind != token.STRING {
					continue
				}
				v, err := strconv.Unquote(bl.Value)
				if err != nil {
					continue
				}
				switch key.Name {
				case "Name":
					tech.Name = v
				case "RiskLevel":
					tech.RiskLevel = v
				case "Detection":
					tech.Detection = v
				}
			}
			return tech
		}
		isProbeResult := func(e ast.Expr) bool {
			id, ok := e.(*ast.Ident)
			return ok && id.Name == "ProbeResult"
		}
		ast.Inspect(f, func(n ast.Node) bool {
			lit, ok := n.(*ast.CompositeLit)
			if !ok {
				return true
			}
			// `[]ProbeResult{{...}, {...}}`: each element is a ProbeResult with
			// its type elided. Handled here and NOT descended into, so a
			// literal is never counted twice.
			if arr, ok := lit.Type.(*ast.ArrayType); ok && isProbeResult(arr.Elt) {
				for _, el := range lit.Elts {
					if inner, ok := el.(*ast.CompositeLit); ok {
						if tech := fields(inner); tech.Name != "" {
							techs = append(techs, tech)
						}
					}
				}
				return false
			}
			if isProbeResult(lit.Type) {
				if tech := fields(lit); tech.Name != "" {
					techs = append(techs, tech)
				}
				return false
			}
			return true
		})
		if len(techs) == 0 {
			t.Fatalf("%s: no ProbeResult literals with a Name found; the parse is reading the "+
				"wrong thing or the file changed shape", file)
		}
		out[goos] = techs
	}
	return out
}

func buildPersistVectors(t *testing.T) persistVectorFile {
	t.Helper()

	splits := []persistSplitVec{
		{Args: "install", Sub: "install", Rest: "", Why: "a verb alone"},
		{Args: "apply --locator=x", Sub: "apply", Rest: "--locator=x",
			Why: "the verb is everything up to the first space, and the rest is trimmed"},
		{Args: "  status  ", Sub: "status", Rest: "",
			Why: "the whole string is trimmed first, so padding does not become a verb"},
		{Args: "probe\t--wire", Sub: "probe", Rest: "--wire",
			Why: "a TAB separates too, which matters because the console may send one"},
		{Args: "probe\n--wire", Sub: "probe", Rest: "--wire", Why: "and a newline"},
		{Args: "", Sub: "", Rest: "", Why: "nothing at all gives an empty verb, which is the usage path"},
		{Args: "   ", Sub: "", Rest: "", Why: "and so does whitespace alone"},
	}
	for _, s := range splits {
		sub, rest := splitSubcommand(s.Args)
		if sub != s.Sub || rest != s.Rest {
			t.Fatalf("splitSubcommand(%q) = (%q, %q), the vector says (%q, %q)",
				s.Args, sub, rest, s.Sub, s.Rest)
		}
	}

	known := map[string]bool{
		"install": true, "remove": true, "status": true, "probe": true,
		"apply": true, "revert": true, "verify": true,
		"probe-locator": true, "scan": true, "facts": true,
	}
	verbs := []persistVerbVec{
		{Args: "", Verb: "", Known: false,
			Why: "NO VERB RETURNS THE USAGE with a nil error — not a failure. The console " +
				"renders the two differently"},
		{Args: "nonsense", Verb: "nonsense", Known: false,
			Why: "AND SO DOES AN UNKNOWN VERB. A port that refused would turn a typo into an " +
				"error the operator reads as a broken command"},
		{Args: "INSTALL", Verb: "INSTALL", Known: false,
			Why: "THE VERBS ARE CASE-SENSITIVE: `INSTALL` is unknown and gets the usage line. " +
				"Recorded because every other flag on this command surface is folded"},
		{Args: "install", Verb: "install", Known: true, Why: "…"},
		{Args: "remove", Verb: "remove", Known: true, Why: "…"},
		{Args: "status", Verb: "status", Known: true, Why: "…"},
		{Args: "probe", Verb: "probe", Known: true, Why: "the human form"},
		{Args: "probe --wire", Verb: "probe", Rest: "--wire", Known: true,
			Why: "--wire is a FLAG, not a verb: the usage line does not grow, and anything " +
				"that is not exactly `--wire` — including a typo — keeps the human output. " +
				"That is the honest degradation path for a rascal older than the flag"},
		{Args: "probe --wirre", Verb: "probe", Rest: "--wirre", Known: true,
			Why: "the typo, which must NOT be read as --wire"},
		{Args: "apply", Verb: "apply", Known: true, Why: "…"},
		{Args: "revert", Verb: "revert", Known: true, Why: "…"},
		{Args: "verify", Verb: "verify", Known: true, Why: "…"},
		{Args: "probe-locator", Verb: "probe-locator", Known: true,
			Why: "a verb WITH A DASH, which a port splitting on dashes would break"},
		{Args: "scan", Verb: "scan", Known: true,
			Why: "`persist scan` is a different thing from the top-level `scan` command, and a " +
				"port that routed on the word alone would run a port sweep"},
		{Args: "facts", Verb: "facts", Known: true, Why: "…"},
	}
	for i := range verbs {
		sub, rest := splitSubcommand(verbs[i].Args)
		if sub != verbs[i].Verb || rest != verbs[i].Rest {
			t.Fatalf("verb %q: split gave (%q, %q), the vector says (%q, %q)",
				verbs[i].Args, sub, rest, verbs[i].Verb, verbs[i].Rest)
		}
		if known[sub] != verbs[i].Known {
			t.Fatalf("verb %q: known=%v, the vector says %v", verbs[i].Args, known[sub], verbs[i].Known)
		}
	}

	// The render and recommend rules are platform-independent, so they are
	// exercised on invented results rather than the host's.
	mk := func(name string, feasible bool, reason, risk, det string) probeOneVec {
		return probeOneVec{Name: name, Feasible: feasible, Reason: reason, RiskLevel: risk, Detection: det}
	}
	renders := []probeRenderVec{
		{
			Name: "aligned-and-recommended",
			Results: []probeOneVec{
				mk("crontab-user", true, "crontab binary present", "medium", "auditd watch; T1053.003"),
				mk("systemd-user", true, "unit dir creatable", "low", "systemctl --user list-units"),
				mk("systemd-system", false, "needs root", "high", "n/a"),
			},
			Why: "THE COLUMN ALIGNMENT is to the longest NAME, and the recommendation is the " +
				"low-risk one WITH its detection hint in parentheses — even though a " +
				"medium-risk technique came first",
		},
		{
			Name: "no-low-risk-feasible",
			Results: []probeOneVec{
				mk("crontab-user", true, "crontab binary present", "medium", "auditd watch; T1053.003"),
				mk("bashrc", true, "~/.bashrc writable", "medium", "rc integrity; T1546.004"),
			},
			Why: "with nothing low-risk, the FIRST feasible technique is recommended BY NAME " +
				"ALONE — no hint, no parentheses. Two shapes from one function",
		},
		{
			Name: "nothing-feasible",
			Results: []probeOneVec{
				mk("crontab-user", false, "crontab not found in PATH", "medium", "auditd watch"),
			},
			Why: "no recommendation line AT ALL, rather than an empty one: the operator must " +
				"not read a blank recommendation as a technique",
		},
		{
			Name: "single-unsupported",
			Results: []probeOneVec{
				mk("unsupported", false, "no persistence probes implemented for plan9", "low", "n/a"),
			},
			Why: "the off-platform stub, which reports one infeasible technique rather than " +
				"pretending any are available",
		},
	}
	// EVERY PLATFORM'S RENDERING, MEASURED rather than derived: renderProbesFor
	// takes the platform as a parameter, so the same four cases are produced
	// for all three. Before that extraction the vectors carried only the
	// generating host's, and a replay elsewhere compared nothing — which is
	// what the Rust side's own "compared nothing" guard caught on Linux.
	base := renders
	renders = nil
	for _, goos := range []string{"linux", "darwin", "windows"} {
		for _, r := range base {
			r.GOOS = goos
			r.Text = renderProbesFor(goos, toProbeResults(r.Results))
			renders = append(renders, r)
		}
	}

	recs := []probeRecommendVec{
		{
			Name: "low-risk-wins-over-order",
			Results: []probeOneVec{
				mk("a", true, "", "medium", "hint-a"),
				mk("b", true, "", "low", "hint-b"),
			},
			Want: "b (hint-b)",
			Why:  "the low-risk one, with its hint, even though it is second",
		},
		{
			Name: "first-low-risk-wins",
			Results: []probeOneVec{
				mk("a", true, "", "low", "hint-a"),
				mk("b", true, "", "low", "hint-b"),
			},
			Want: "a (hint-a)",
			Why:  "and with two low-risk ones, the FIRST",
		},
		{
			Name: "infeasible-low-risk-is-skipped",
			Results: []probeOneVec{
				mk("a", false, "", "low", "hint-a"),
				mk("b", true, "", "high", "hint-b"),
			},
			Want: "b",
			Why: "a technique that cannot be used is not recommended however quiet it is — and " +
				"the fallback names it WITHOUT a hint",
		},
		{
			Name: "none-feasible",
			Results: []probeOneVec{
				mk("a", false, "", "low", "hint-a"),
			},
			Want: "",
			Why:  "the empty string, which RenderProbes turns into no line at all",
		},
	}
	for i := range recs {
		if got := recommend(toProbeResults(recs[i].Results)); got != recs[i].Want {
			t.Fatalf("recommend/%s = %q, the vector says %q", recs[i].Name, got, recs[i].Want)
		}
	}

	cat := probeCatalogueFromSource(t)

	return persistVectorFile{
		Note: "Conformance vectors for `persist`'s VERB SURFACE and its read-only `probe` verb " +
			"(pkg/command/persist.go, persist_probe*.go). `persist` is ten verbs over the " +
			"whole of pkg/command/persist*.go, and a count here would rot: it said 6,417 and " +
			"is 9,793 today, falsified partly by the branch that shipped it. The dated " +
			"measurement belongs in the ledger. lines and is ported in pieces; these are the two everything else hangs on. " +
			"NORMATIVE: an implementation is correct when it splits every `split_subcommand` " +
			"line the same way, treats exactly the `known_verbs` as known, renders every " +
			"`probe_renders` case byte for byte, returns every `recommend` answer, and carries " +
			"the same `probe_catalogue` — names, risk levels and detection hints — for each " +
			"platform. " +
			"AN UNKNOWN VERB IS NOT AN ERROR: it returns the usage line with no error, and so " +
			"does no verb at all. The console renders a usage line and a failure differently, " +
			"so a port that refused would change what an operator sees for a typo. THE VERBS " +
			"ARE CASE-SENSITIVE, unlike every flag on this surface. " +
			"`--wire` IS A FLAG AND NOT A VERB: the usage line does not grow, and anything that " +
			"is not exactly `--wire` keeps the human output — which is the honest degradation " +
			"path for a rascal older than the flag. " +
			"`persist scan` IS NOT THE TOP-LEVEL `scan` COMMAND. A port that routed on the word " +
			"alone would run a port sweep when asked about persistence locators. " +
			"THE PROBE CATALOGUE IS A CONTRACT: the technique names are what an operator " +
			"chooses by, and the risk levels and detection hints are what a detection engineer " +
			"builds from. It is EXTRACTED FROM THE SOURCE by parsing all four platform files, " +
			"not transcribed, because only one of them is ever compiled and a hand-copied table " +
			"is the second list that drifts. The FEASIBILITY of each technique is host state " +
			"and is not pinned here. " +
			"`recommend` PREFERS A LOW-RISK FEASIBLE TECHNIQUE and names it with its detection " +
			"hint in parentheses; failing that it returns the first feasible NAME ALONE. Two " +
			"shapes from one function. With nothing feasible it returns the empty string and " +
			"RenderProbes emits NO recommendation line, so a blank line cannot be read as a " +
			"technique. " +
			"RenderProbes COLUMN-ALIGNS the names to the longest one and marks feasibility with " +
			"U+2713 and U+2717. " +
			"WHAT THIS FILE DOES NOT DEFINE: every other verb's behaviour — install, remove, " +
			"status, apply, revert, verify, probe-locator, scan and facts each get their own " +
			"file; whether a technique is feasible on a given host; and the --wire encoding " +
			"(pkg/persistwire). " +
			"Regenerate with: go test ./pkg/command/ -run TestPersistVectorsFileIsCurrent -update-persist",
		Constants: map[string]any{
			"usage":                 persistUsage,
			"known_verbs":           sortedKeys(known),
			"verbs_case_sensitive":  true,
			"unknown_verb_is_usage": true,
			"no_verb_is_usage":      true,
			"wire_flag":             "--wire",
			"feasible_mark":         "✓",
			"infeasible_mark":       "✗",
			"risk_levels":           []string{"low", "medium", "high"},
			"recommend_prefers":     "the first feasible technique whose risk is low, named with its detection hint; otherwise the first feasible technique's name alone",

			// THE TWO "CANNOT BE JUDGED" REASONS, emitted so a port is held to
			// the exact sentence rather than to its own paraphrase.
			//
			// THEY WERE NOT IN THIS FILE, and that was a gap with a witness:
			// core-rs carries PROXY_UNPROBEABLE as a hand-copied constant, its
			// test asserts the probe rows equal THAT constant, and nothing
			// compared the constant to this side. Two implementations agreeing
			// with themselves. A character's drift in either would have changed
			// what an operator reads about why a row is greyed out, with every
			// test still green.
			//
			// Both are a REASON AND NOT A VERDICT: the row is infeasible
			// because this probe takes no arguments, not because the technique
			// is unavailable — so the text has to carry the operator to the
			// probe that can answer (probe-locator).
			"proxy_unprobeable_reason":      proxyFeasibilityUnprobeableReason,
			"vscode_ext_unprobeable_reason": vscodeExtFeasibilityUnprobeableReason,
		},
		Verbs:     verbs,
		Split:     splits,
		Catalogue: cat,
		Renders:   renders,
		Recommend: recs,
	}
}

func toProbeResults(in []probeOneVec) []ProbeResult {
	out := make([]ProbeResult, 0, len(in))
	for _, r := range in {
		out = append(out, ProbeResult{
			Name:      r.Name,
			Feasible:  r.Feasible,
			Reason:    r.Reason,
			RiskLevel: r.RiskLevel,
			Detection: r.Detection,
		})
	}
	return out
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func TestPersistVectorsFileIsCurrent(t *testing.T) {
	enc, err := json.MarshalIndent(buildPersistVectors(t), "", "  ")
	if err != nil {
		t.Fatalf("encoding the persist vectors: %v", err)
	}
	enc = append(enc, '\n')

	if *updatePersistVectors {
		if err := os.MkdirAll(filepath.Dir(persistVectorsPath), 0o755); err != nil {
			t.Fatalf("mkdir testdata: %v", err)
		}
		if err := os.WriteFile(persistVectorsPath, enc, 0o644); err != nil {
			t.Fatalf("writing the persist vectors: %v", err)
		}
		t.Logf("wrote %s (%d bytes); now: cp %s %s",
			persistVectorsPath, len(enc), persistVectorsPath, persistVectorsRustCopy)
		return
	}

	have, err := os.ReadFile(persistVectorsPath)
	if err != nil {
		t.Fatalf("reading %s: %v — regenerate with -update-persist", persistVectorsPath, err)
	}
	if !bytes.Equal(have, enc) {
		t.Errorf("%s is stale. Regenerate with: go test ./pkg/command/ -run TestPersistVectorsFileIsCurrent -update-persist",
			persistVectorsPath)
	}
}

// TestPersistVectorsAreSatisfiedByThisImplementation replays the file.
func TestPersistVectorsAreSatisfiedByThisImplementation(t *testing.T) {
	raw, err := os.ReadFile(persistVectorsPath)
	if err != nil {
		t.Fatalf("reading %s: %v", persistVectorsPath, err)
	}
	var vf persistVectorFile
	if err := json.Unmarshal(raw, &vf); err != nil {
		t.Fatalf("parsing %s: %v", persistVectorsPath, err)
	}
	// THE EXPECTATION EXISTS ONCE PER ROW, and the message is generated from
	// the rows that drifted (review A-M7): this guard used to write every
	// count twice, in the condition and in the prose, so the two could
	// disagree -- and in six of twenty-three sites they did.
	if msg := vectorcount.Mismatch(persistVectorsPath, []vectorcount.Row{
		{What: "verbs", Got: len(vf.Verbs), Want: 15},
		{What: "split_subcommand", Got: len(vf.Split), Want: 7},
		{What: "probe_renders", Got: len(vf.Renders), Want: 12},
		{What: "recommend", Got: len(vf.Recommend), Want: 4},
	}); msg != "" {
		t.Fatal(msg)
	}
	if got := vf.Constants["usage"]; got != persistUsage {
		t.Errorf("the file's usage line is %q", got)
	}

	for _, s := range vf.Split {
		sub, rest := splitSubcommand(s.Args)
		if sub != s.Sub || rest != s.Rest {
			t.Errorf("splitSubcommand(%q) = (%q, %q), the file says (%q, %q). %s",
				s.Args, sub, rest, s.Sub, s.Rest, s.Why)
		}
	}

	for _, r := range vf.Recommend {
		if got := recommend(toProbeResults(r.Results)); got != r.Want {
			t.Errorf("recommend/%s = %q, the file says %q. %s", r.Name, got, r.Want, r.Why)
		}
	}

	// EVERY row, on every host: renderProbesFor takes the platform as a
	// parameter, so a Linux rendering is checkable from a Mac.
	for _, r := range vf.Renders {
		if got := renderProbesFor(r.GOOS, toProbeResults(r.Results)); got != r.Text {
			t.Errorf("probe_renders/%s:\n  got\n%s\n  file\n%s\n  %s", r.Name, got, r.Text, r.Why)
		}
	}

	// The catalogue is parsed from source, so it replays on every host.
	want := probeCatalogueFromSource(t)
	for goos, techs := range want {
		got := vf.Catalogue[goos]
		if len(got) != len(techs) {
			t.Errorf("probe_catalogue/%s: the file carries %d techniques and the source has %d",
				goos, len(got), len(techs))
			continue
		}
		for i := range techs {
			if got[i] != techs[i] {
				t.Errorf("probe_catalogue/%s[%d]: the file says %+v and the source has %+v",
					goos, i, got[i], techs[i])
			}
		}
	}
}

// TestEveryProbeTechniqueHasARiskAndADetectionHint is a content guard, not a
// drift guard: a technique with no risk level renders as "[risk: ]" and one with
// no detection hint produces a recommendation that names nothing useful. Both
// are the kind of empty field that passes every structural test.
func TestEveryProbeTechniqueHasARiskAndADetectionHint(t *testing.T) {
	for goos, techs := range probeCatalogueFromSource(t) {
		for _, tech := range techs {
			if tech.RiskLevel == "" {
				t.Errorf("%s/%s has no risk level: it renders as \"[risk: ]\" and an operator "+
					"cannot choose by it", goos, tech.Name)
			}
			switch tech.RiskLevel {
			case "low", "medium", "high":
			default:
				t.Errorf("%s/%s has risk %q, which is not one of low/medium/high — `recommend` "+
					"only ever prefers \"low\", so any other spelling is silently never preferred",
					goos, tech.Name, tech.RiskLevel)
			}
			if tech.Detection == "" {
				t.Errorf("%s/%s has no detection hint: a low-risk technique would be recommended "+
					"as \"name ()\"", goos, tech.Name)
			}
		}
	}
}

// The byte-identity guard for this file's Rust copy lives in ONE table now,
// docs/vectorcopies_test.go, together with the twenty-nine others and a check
// that the table names every vectors file the crate carries. Twenty-nine
// hand-written copies of this guard could not notice the thirtieth file, which
// is how persist-facts-vectors.json went unguarded.

// THE ROWS THIS PROBE CANNOT JUDGE SAY SO IN THE EXACT WORDS THE FILE PINS.
//
// `probeAll()` takes no arguments. Two families therefore cannot be judged by
// it at all: the proxies need a dllhunt/dylibscan finding, and
// `vscode-extension` needs a publisher/name/version triple to derive a locator
// from. Both report `Feasible: false` WITH A REASON, because a greyed-out row
// with no reason is worse than either answer — it may still be the best
// technique on the host and the operator is told nothing.
//
// WHY THIS IS CHECKED AGAINST THE FILE AND NOT AGAINST THE CONSTANT. core-rs
// carries both sentences as its own constants and its test asserts its probe
// rows equal THOSE. Until the reasons were emitted into the vectors, that was
// two implementations each agreeing with itself: a character's drift in either
// would have changed what an operator reads, with every test on both sides
// still green. Now both sides are held to the same bytes.
func TestTheUnjudgeableRowsCarryTheReasonTheVectorsPin(t *testing.T) {
	vf := buildPersistVectors(t)
	want := map[string]string{
		"proxy":            vf.Constants["proxy_unprobeable_reason"].(string),
		"vscode-extension": vf.Constants["vscode_ext_unprobeable_reason"].(string),
	}

	seen := map[string]int{}
	for _, r := range ProbeAll() {
		var family string
		switch {
		case strings.Contains(r.Name, "vscode-extension"):
			family = "vscode-extension"
		case strings.Contains(r.Name, "proxy"):
			family = "proxy"
		default:
			continue
		}
		seen[family]++
		if r.Feasible {
			t.Errorf("%s claims feasibility, which this parameterless probe has no basis "+
				"for — the locator is what can answer it", r.Name)
		}
		if r.Reason != want[family] {
			t.Errorf("%s's reason is %q, the vectors pin %q. An operator reads this to decide "+
				"whether to pursue the technique anyway.", r.Name, r.Reason, want[family])
		}
	}

	// AND THE ROWS WERE ACTUALLY REACHED, as many as the vectors carry for THIS
	// platform, or the loop above is a test that cannot fail.
	//
	// COUNTED FROM THE FILE, NOT WRITTEN. This read
	// `map[string]int{"proxy": 2, "vscode-extension": 1}`, which is true on
	// darwin and windows and FALSE ON LINUX: linux has no proxy technique at
	// all — its catalogue is crontab, two shell rc files, two systemd scopes,
	// xdg-autostart, rc-local and ssh-authorized. The literal passed on the
	// host that wrote it and would have failed on the first linux run. Its twin
	// in core-rs/tests/persist.rs carried the identical mistake and was caught
	// by running the linux test binary in a container.
	wantRows := map[string]int{}
	for _, r := range vf.Catalogue[runtime.GOOS] {
		switch {
		case strings.Contains(r.Name, "vscode-extension"):
			wantRows["vscode-extension"]++
		case strings.Contains(r.Name, "proxy"):
			wantRows["proxy"]++
		}
	}
	for family, n := range wantRows {
		if seen[family] != n {
			t.Errorf("%s/%s: %d rows reached, the vectors carry %d. A row the vectors carry "+
				"and ProbeAll does not emit is a technique an operator cannot pick; with none, "+
				"the reason check above passes vacuously.", runtime.GOOS, family, seen[family], n)
		}
	}
	// A platform with NEITHER family would make both loops vacuous, and there is
	// no such platform: every one carries the vscode-extension row.
	if wantRows["vscode-extension"] == 0 {
		t.Errorf("%s's catalogue carries no vscode-extension row at all, so this test checks "+
			"nothing on it", runtime.GOOS)
	}
}
