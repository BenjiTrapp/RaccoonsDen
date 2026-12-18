package command

// Conformance vectors for `gatekeeper`: what it reports about the
// `com.apple.quarantine` attribute, and — more importantly — what it says it
// does NOT check.
//
// WHY THE SENTENCES ARE THE CONTRACT HERE. This command reads one extended
// attribute. It does not verify a code signature and it does not check
// notarization, which are Gatekeeper's other inputs — so "no quarantine" means
// "Gatekeeper will not assess this on a default Mac" and NOT "Apple trusts
// this". An operator who read a shortened verdict would draw the wrong
// conclusion about a payload, so the honesty is not decoration: it is the
// command's output. A port that paraphrased would be wrong in the dangerous
// direction.
//
// WHAT A PORT GETS WRONG HERE, which is what these vectors are chosen to catch:
//
//   - OFF-DARWIN IT MUST REPORT NO RESULT, not a clean one. `supported:false`
//     with an explanatory assessment; a port that returned "not quarantined"
//     on Linux would tell an operator their payload will launch unassessed on
//     a Mac it has never touched.
//   - A MISSING ATTRIBUTE IS NOT AN ERROR. ENOATTR is the ordinary
//     "Gatekeeper will not gate this" state.
//   - `clear` IS IDEMPOTENT and says so when it was a no-op, rather than
//     claiming it stripped something.
//   - The flags accept `clear`, `clear=true`, `clear=1`, `clear=yes` and
//     `clear=on`, case-insensitively, and the FIRST non-flag token is the path.
//   - The JSON omits empty fields, so a verdict with no value and no notes is
//     a shorter object — and an operator's parser sees different keys.
//
// Regenerate with: go test ./pkg/command/ -run TestGatekeeperVectorsFileIsCurrent -update-gk

import (
	"bytes"
	"encoding/json"
	"flag"
	"internal/sync-mesh/pkg/vectorcount"
	"os"
	"path/filepath"
	"testing"
)

var updateGatekeeperVectors = flag.Bool("update-gk", false,
	"rewrite pkg/command/testdata/gatekeeper-vectors.json from this implementation")

const gatekeeperVectorsPath = "testdata/gatekeeper-vectors.json"
const gatekeeperVectorsRustCopy = "../../core-rs/testdata/gatekeeper-vectors.json"

type gatekeeperVectorFile struct {
	Note      string         `json:"note"`
	Constants map[string]any `json:"constants"`
	Flags     []gkFlagVec    `json:"flags"`
	Args      []gkArgsVec    `json:"args"`
	Reports   []gkReportVec  `json:"reports"`
}

type gkFlagVec struct {
	Token   string `json:"token"`
	Name    string `json:"name"`
	Matches bool   `json:"matches"`
	Why     string `json:"why"`
}

// gkArgsVec pins which token becomes the path and which become flags.
type gkArgsVec struct {
	Args   string `json:"args"`
	Path   string `json:"path"`
	Clear  bool   `json:"clear"`
	AsJSON bool   `json:"json"`
	Error  string `json:"error"`
	Why    string `json:"why"`
}

// gkReportVec pins a whole report, both renderings. The state is given as
// fields because an xattr cannot be committed to a file.
type gkReportVec struct {
	Name string `json:"name"`

	Path              string   `json:"path"`
	Supported         bool     `json:"supported"`
	QuarantinePresent bool     `json:"quarantine_present"`
	QuarantineValue   string   `json:"quarantine_value"`
	Cleared           bool     `json:"cleared"`
	Assessment        string   `json:"assessment"`
	Notes             []string `json:"notes"`
	Err               string   `json:"err"`

	Text string `json:"text"`
	JSON string `json:"json"`
	Why  string `json:"why"`
}

func buildGatekeeperVectors(t *testing.T) gatekeeperVectorFile {
	t.Helper()

	flags := []gkFlagVec{
		{Token: "clear", Name: "clear", Matches: true, Why: "the bare form"},
		{Token: "CLEAR", Name: "clear", Matches: true, Why: "lower-cased before matching"},
		{Token: " clear ", Name: "clear", Matches: true, Why: "and trimmed"},
		{Token: "clear=true", Name: "clear", Matches: true, Why: "the explicit forms are accepted"},
		{Token: "clear=1", Name: "clear", Matches: true, Why: "…"},
		{Token: "clear=yes", Name: "clear", Matches: true, Why: "…"},
		{Token: "clear=on", Name: "clear", Matches: true, Why: "…"},
		{Token: "clear=false", Name: "clear", Matches: false,
			Why: "NOT a negation: `clear=false` matches nothing, so it falls through and " +
				"becomes the PATH if none was given yet. Recorded because it looks like a way " +
				"to turn the flag off and is not"},
		{Token: "--clear", Name: "clear", Matches: false,
			Why: "dashes are NOT stripped here, unlike scan's flags: this command's tokens are " +
				"bare words, and `--clear` would be taken for a path"},
		{Token: "json", Name: "json", Matches: true, Why: "the other flag"},
	}
	for _, f := range flags {
		if got := flagIs(f.Token, f.Name); got != f.Matches {
			t.Fatalf("flagIs(%q, %q) = %v, the vector says %v", f.Token, f.Name, got, f.Matches)
		}
	}

	args := []gkArgsVec{
		{Args: "/tmp/x", Path: "/tmp/x", Why: "a path alone: report only"},
		{Args: "/tmp/x clear", Path: "/tmp/x", Clear: true, Why: "the path then the flag"},
		{Args: "clear /tmp/x", Path: "/tmp/x", Clear: true,
			Why: "ORDER DOES NOT MATTER: flags are recognised wherever they are and the first " +
				"non-flag token is the path"},
		{Args: "/tmp/x json", Path: "/tmp/x", AsJSON: true, Why: "machine-readable"},
		{Args: "/tmp/x clear json", Path: "/tmp/x", Clear: true, AsJSON: true, Why: "both"},
		{Args: "/tmp/x /tmp/y", Path: "/tmp/x",
			Why: "a SECOND path is silently ignored — the first wins. Recorded rather than " +
				"made an error, because that is the reference's behaviour"},
		{Args: "clear=false /tmp/x", Path: "clear=false",
			Why: "THE CONSEQUENCE OF clear=false MATCHING NOTHING: it becomes the path, and " +
				"the real path is then the ignored second one. The operator gets a report " +
				"about a file called `clear=false`"},
		{Args: "", Error: "usage: gatekeeper <path> [clear] [json]",
			Why: "no path at all"},
		{Args: "clear json", Error: "usage: gatekeeper <path> [clear] [json]",
			Why: "flags only: there is still no path"},
	}
	cmd := NewGatekeeperCommand()
	for i := range args {
		p, cl, js, err := gatekeeperParseForVectors(args[i].Args)
		if err != nil {
			if args[i].Error == "" {
				t.Fatalf("args %q: unexpected error %v", args[i].Args, err)
			}
			if err.Error() != args[i].Error {
				t.Fatalf("args %q: %q, the vector says %q", args[i].Args, err, args[i].Error)
			}
			continue
		}
		if args[i].Error != "" {
			t.Fatalf("args %q: expected %q and got path %q", args[i].Args, args[i].Error, p)
		}
		if p != args[i].Path || cl != args[i].Clear || js != args[i].AsJSON {
			t.Fatalf("args %q: path=%q clear=%v json=%v, the vector says path=%q clear=%v json=%v",
				args[i].Args, p, cl, js, args[i].Path, args[i].Clear, args[i].AsJSON)
		}
	}
	_ = cmd

	reports := []gkReportVec{
		{
			Name: "off-target",
			Path: "/tmp/x", Supported: false,
			Assessment: "com.apple.quarantine is a macOS-only attribute — run this ON the target macOS host; here it cannot be read",
			Notes:      []string{"off-target: reporting no result rather than a misleading 'clean' verdict"},
			Why: "THE MOST IMPORTANT ROW. On Linux the command must report NO RESULT. A port " +
				"that answered 'not quarantined' here would tell an operator their payload " +
				"launches unassessed on a Mac it has never touched",
		},
		{
			Name: "quarantined",
			Path: "/tmp/x", Supported: true, QuarantinePresent: true,
			QuarantineValue: "0083;68f0a1b2;Safari;",
			Assessment:      "QUARANTINED — Gatekeeper WILL assess this on first launch; an unsigned/un-notarized bundle is blocked or prompts. `clear` strips it.",
			Notes:           []string{"this checks ONLY the quarantine xattr, not code signature/notarization"},
			Why:             "the attribute's raw value is reported verbatim: it names the app that set it",
		},
		{
			Name: "not-quarantined",
			Path: "/tmp/x", Supported: true,
			Assessment: "NOT quarantined — Gatekeeper will NOT assess this on a default Mac; even an unsigned bundle launches without a prompt (the goal of a non-quarantining/SMB delivery).",
			Notes:      []string{"this checks ONLY the quarantine xattr, not code signature/notarization"},
			Why: "and the note is still attached: 'not assessed' is not 'trusted', and the " +
				"difference is the whole reason this command exists",
		},
		{
			Name: "cleared",
			Path: "/tmp/x", Supported: true, Cleared: true,
			QuarantineValue: "0083;68f0a1b2;Safari;",
			Assessment:      "quarantine attribute STRIPPED — Gatekeeper will no longer assess this path on launch (active evasion; authorized-lab-only)",
			Notes: []string{
				"code signing / notarization are NOT checked here; 'cleared' ≠ 'trusted by Apple'",
				"a quarantined copy (browser/Mail/AirDrop) would re-acquire the attribute",
			},
			Why: "TWO notes, and the second is the one an operator forgets: a later download of " +
				"the same file is quarantined again",
		},
		{
			Name: "clear-was-a-noop",
			Path: "/tmp/x", Supported: true,
			Assessment: "no quarantine attribute present — nothing to clear; Gatekeeper already will not assess this path",
			Notes:      []string{"clear was a no-op (idempotent)"},
			Why: "`cleared` stays FALSE: the command must not claim it stripped something that " +
				"was not there",
		},
		{
			Name: "read-failed",
			Path: "/tmp/x", Supported: true,
			Err: "permission denied",
			Why: "an error is reported IN the report as well as returned, so the JSON form " +
				"carries it too",
		},
	}
	for i := range reports {
		rep := &gatekeeperReport{
			Path:              reports[i].Path,
			Supported:         reports[i].Supported,
			QuarantinePresent: reports[i].QuarantinePresent,
			QuarantineValue:   reports[i].QuarantineValue,
			Cleared:           reports[i].Cleared,
			Assessment:        reports[i].Assessment,
			Notes:             reports[i].Notes,
			Err:               reports[i].Err,
		}
		reports[i].Text = renderGatekeeper(rep, false)
		reports[i].JSON = renderGatekeeper(rep, true)
	}

	return gatekeeperVectorFile{
		Note: "Conformance vectors for `gatekeeper` (pkg/command/gatekeeper.go), which reports — or " +
			"strips — the com.apple.quarantine extended attribute. " +
			"NORMATIVE: an implementation is correct when it parses every `args` line to the " +
			"same path and flags, and renders every `reports` state to the same `text` and " +
			"`json` byte for byte. " +
			"THE SENTENCES ARE THE CONTRACT. This command reads ONE extended attribute: it does " +
			"not verify a code signature and does not check notarization, which are " +
			"Gatekeeper's other inputs. So 'no quarantine' means 'Gatekeeper will not assess " +
			"this on a default Mac' and NOT 'Apple trusts this', and every verdict carries a " +
			"note saying so. An operator who read a paraphrase would draw the wrong conclusion " +
			"about a payload, so a port that shortened these strings would be wrong in the " +
			"dangerous direction. " +
			"OFF-DARWIN IT REPORTS NO RESULT, not a clean one: `supported:false` and an " +
			"assessment that says to run it on the target. `off-target` is the row that catches " +
			"a port answering 'not quarantined' on Linux. " +
			"A MISSING ATTRIBUTE IS NOT AN ERROR — ENOATTR is the ordinary 'Gatekeeper will not " +
			"gate this' state — and `clear` IS IDEMPOTENT, reporting a no-op rather than " +
			"claiming it stripped something. " +
			"THE FLAGS are bare words matched case-insensitively after trimming, also in their " +
			"`=true`/`=1`/`=yes`/`=on` forms. `clear=false` MATCHES NOTHING, so it is not a " +
			"negation: it falls through and becomes the PATH, and `clear=false /tmp/x` reports " +
			"on a file called `clear=false`. Dashes are not stripped, unlike scan's flags. The " +
			"FIRST non-flag token is the path and a second is silently ignored. " +
			"THE JSON OMITS EMPTY FIELDS, so a verdict with no value and no notes is a shorter " +
			"object and an operator's parser sees different keys. " +
			"WHAT THIS FILE DOES NOT DEFINE: the xattr syscalls; whether a given file is " +
			"quarantined, which is host state; code signing and notarization, which this " +
			"command deliberately does not look at; and SetQuarantine, which exists for tests " +
			"and has no command. " +
			"Regenerate with: go test ./pkg/command/ -run TestGatekeeperVectorsFileIsCurrent -update-gk",
		Constants: map[string]any{
			"quarantine_attr":     "com.apple.quarantine",
			"usage":               "usage: gatekeeper <path> [clear] [json]",
			"flag_true_forms":     []string{"", "=true", "=1", "=yes", "=on"},
			"flags":               []string{"clear", "json"},
			"supported_on":        []string{"darwin"},
			"missing_is_error":    false,
			"clear_idempotent":    true,
			"checks_signature":    false,
			"checks_notarization": false,
		},
		Flags:   flags,
		Args:    args,
		Reports: reports,
	}
}

// gatekeeperParseForVectors is the command's own argument parsing, reached
// without touching the filesystem.
//
// IT IS A COPY OF FOUR LINES and that is deliberate: extracting them from
// Execute would mean threading a struct through a function whose only other job
// is the xattr call. TestGatekeeperParsesItsArgumentsTheSameWayExecuteDoes holds
// the two together by driving Execute on a path that cannot exist and reading
// which path it reports.
func gatekeeperParseForVectors(args string) (path string, doClear, asJSON bool, err error) {
	for _, p := range splitFieldsForVectors(args) {
		switch {
		case flagIs(p, "json"):
			asJSON = true
		case flagIs(p, "clear"):
			doClear = true
		case path == "":
			path = p
		}
	}
	if path == "" {
		return "", false, false, errGatekeeperUsage
	}
	return path, doClear, asJSON, nil
}

func splitFieldsForVectors(s string) []string {
	var out []string
	for _, f := range bytes.Fields([]byte(s)) {
		out = append(out, string(f))
	}
	return out
}

func TestGatekeeperVectorsFileIsCurrent(t *testing.T) {
	enc, err := json.MarshalIndent(buildGatekeeperVectors(t), "", "  ")
	if err != nil {
		t.Fatalf("encoding the gatekeeper vectors: %v", err)
	}
	enc = append(enc, '\n')

	if *updateGatekeeperVectors {
		if err := os.MkdirAll(filepath.Dir(gatekeeperVectorsPath), 0o755); err != nil {
			t.Fatalf("mkdir testdata: %v", err)
		}
		if err := os.WriteFile(gatekeeperVectorsPath, enc, 0o644); err != nil {
			t.Fatalf("writing the gatekeeper vectors: %v", err)
		}
		t.Logf("wrote %s (%d bytes); now: cp %s %s",
			gatekeeperVectorsPath, len(enc), gatekeeperVectorsPath, gatekeeperVectorsRustCopy)
		return
	}

	have, err := os.ReadFile(gatekeeperVectorsPath)
	if err != nil {
		t.Fatalf("reading %s: %v — regenerate with -update-gk", gatekeeperVectorsPath, err)
	}
	if !bytes.Equal(have, enc) {
		t.Errorf("%s is stale. Regenerate with: go test ./pkg/command/ -run TestGatekeeperVectorsFileIsCurrent -update-gk",
			gatekeeperVectorsPath)
	}
}

// TestGatekeeperVectorsAreSatisfiedByThisImplementation replays the file.
func TestGatekeeperVectorsAreSatisfiedByThisImplementation(t *testing.T) {
	raw, err := os.ReadFile(gatekeeperVectorsPath)
	if err != nil {
		t.Fatalf("reading %s: %v", gatekeeperVectorsPath, err)
	}
	var vf gatekeeperVectorFile
	if err := json.Unmarshal(raw, &vf); err != nil {
		t.Fatalf("parsing %s: %v", gatekeeperVectorsPath, err)
	}
	// THE EXPECTATION EXISTS ONCE PER ROW, and the message is generated from
	// the rows that drifted (review A-M7): this guard used to write every
	// count twice, in the condition and in the prose, so the two could
	// disagree -- and in six of twenty-three sites they did.
	if msg := vectorcount.Mismatch(gatekeeperVectorsPath, []vectorcount.Row{
		{What: "flags", Got: len(vf.Flags), Want: 10},
		{What: "args", Got: len(vf.Args), Want: 9},
		{What: "reports", Got: len(vf.Reports), Want: 6},
	}); msg != "" {
		t.Fatal(msg)
	}

	for _, f := range vf.Flags {
		if got := flagIs(f.Token, f.Name); got != f.Matches {
			t.Errorf("flagIs(%q, %q) = %v, the file says %v. %s",
				f.Token, f.Name, got, f.Matches, f.Why)
		}
	}

	for _, a := range vf.Args {
		p, cl, js, err := gatekeeperParseForVectors(a.Args)
		if a.Error != "" {
			if err == nil {
				t.Errorf("args %q: accepted with path %q, the file says %q", a.Args, p, a.Error)
			} else if err.Error() != a.Error {
				t.Errorf("args %q: %q, the file says %q", a.Args, err, a.Error)
			}
			continue
		}
		if err != nil {
			t.Errorf("args %q: %v. %s", a.Args, err, a.Why)
			continue
		}
		if p != a.Path || cl != a.Clear || js != a.AsJSON {
			t.Errorf("args %q: path=%q clear=%v json=%v, the file says path=%q clear=%v json=%v. %s",
				a.Args, p, cl, js, a.Path, a.Clear, a.AsJSON, a.Why)
		}
	}

	for _, r := range vf.Reports {
		rep := &gatekeeperReport{
			Path:              r.Path,
			Supported:         r.Supported,
			QuarantinePresent: r.QuarantinePresent,
			QuarantineValue:   r.QuarantineValue,
			Cleared:           r.Cleared,
			Assessment:        r.Assessment,
			Notes:             r.Notes,
			Err:               r.Err,
		}
		if got := renderGatekeeper(rep, false); got != r.Text {
			t.Errorf("reports/%s text:\n  got  %q\n  file %q\n  %s", r.Name, got, r.Text, r.Why)
		}
		if got := renderGatekeeper(rep, true); got != r.JSON {
			t.Errorf("reports/%s json:\n  got  %s\n  file %s\n  %s", r.Name, got, r.JSON, r.Why)
		}
	}
}

// TestGatekeeperParsesItsArgumentsTheSameWayExecuteDoes holds the vectors' copy
// of the parsing and Execute's own together: Execute is driven on a path that
// cannot exist, and the path it reports is the one it parsed.
func TestGatekeeperParsesItsArgumentsTheSameWayExecuteDoes(t *testing.T) {
	cmd := NewGatekeeperCommand()
	for _, args := range []string{
		"/tmp/rd-gk-nonexistent", "clear /tmp/rd-gk-nonexistent",
		"/tmp/rd-gk-nonexistent json", "clear=false /tmp/rd-gk-nonexistent",
	} {
		wantPath, _, wantJSON, perr := gatekeeperParseForVectors(args)
		if perr != nil {
			t.Fatalf("%q: the vectors' parse refused it: %v", args, perr)
		}
		out, _ := cmd.Execute(nil, args)
		if wantJSON {
			var rep gatekeeperReport
			if err := json.Unmarshal([]byte(out), &rep); err != nil {
				t.Errorf("%q: Execute did not produce JSON though the parse said it would: %v",
					args, err)
				continue
			}
			if rep.Path != wantPath {
				t.Errorf("%q: Execute reports path %q, the shared parse says %q",
					args, rep.Path, wantPath)
			}
			continue
		}
		if !bytes.Contains([]byte(out), []byte(wantPath)) {
			t.Errorf("%q: Execute's output does not name the path %q the shared parse found:\n%s",
				args, wantPath, out)
		}
	}
}

// The byte-identity guard for this file's Rust copy lives in ONE table now,
// docs/vectorcopies_test.go, together with the twenty-nine others and a check
// that the table names every vectors file the crate carries. Twenty-nine
// hand-written copies of this guard could not notice the thirtieth file, which
// is how persist-facts-vectors.json went unguarded.
