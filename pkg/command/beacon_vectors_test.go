package command

// Conformance vectors for the two commands that reconfigure a running HTTPS
// beacon — and for what they say on a rascal that has none.
//
// WHY THIS FILE IS MOSTLY ERRORS, and why that is the point. `retime` and
// `reident` both reach a hook the rascal registers at startup, and the hook is
// nil unless the agent was launched with a polling beacon. On a beaconless
// rascal EVERY invocation ends in the same "unavailable" sentence — which is the
// honest answer and NOT a capability refusal: the command is carried, the beacon
// is absent, and the operator's next step differs (launch with -poll-url, rather
// than rebuild a wider profile).
//
// WHAT A PORT GETS WRONG HERE, which is what these vectors are chosen to catch:
//
//   - THE ARGUMENTS ARE VALIDATED BEFORE THE HOOK IS CONSULTED. A port that
//     checked "do I have a beacon?" first — the obvious shortcut, and on a
//     beaconless core the answer is always no — would report "unavailable" for
//     a typed argument and the operator would go hunting for a beacon instead
//     of fixing their own flag.
//   - A FLAG PARSE FAILURE RETURNS THE USAGE LINE, not the flag package's own
//     prose. So an unknown flag, a missing value and a malformed duration all
//     produce the SAME constant string, which is portable; a port that passed
//     through its own parser's wording would not match any of them.
//   - Validation runs only on flags the operator actually SET. A default value
//     is never checked, so `retime` with no arguments does not fail on an empty
//     --jitter-burst.
//   - `reident` splits its arguments HONOURING QUOTES, because a User-Agent and
//     a header value contain spaces; `retime`'s are all token-shaped and it
//     splits on whitespace. A port that used one rule for both loses every
//     multi-word identity.
//   - An unclosed quote is an ERROR, not a silent truncation — and its message
//     is not the usage line.
//   - A header separator may be ":" OR "=", whichever comes FIRST in the
//     string, and an empty value is legal (it means delete).
//
// Regenerate with: go test ./pkg/command/ -run TestBeaconVectorsFileIsCurrent -update-beacon

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"internal/sync-mesh/pkg/vectorcount"
	"os"
	"path/filepath"
	"testing"
)

var updateBeaconVectors = flag.Bool("update-beacon", false,
	"rewrite pkg/command/testdata/beacon-vectors.json from this implementation")

const beaconVectorsPath = "testdata/beacon-vectors.json"
const beaconVectorsRustCopy = "../../core-rs/testdata/beacon-vectors.json"

type beaconVectorFile struct {
	Note      string         `json:"note"`
	Constants map[string]any `json:"constants"`
	Vectors   []beaconVec    `json:"vectors"`
	SplitArgs []splitArgsVec `json:"split_args"`
}

type beaconVec struct {
	Name    string `json:"name"`
	Command string `json:"command"`
	Args    string `json:"args"`
	// ErrText is what the command returns on a rascal with NO beacon. Every
	// vector here is an error, because every path on such a rascal is one.
	ErrText string `json:"err_text"`
	Why     string `json:"why"`
}

// splitArgsVec pins reident's quote-aware tokeniser on its own, because it runs
// before the flag parser and its failure is not the usage line.
type splitArgsVec struct {
	Name  string   `json:"name"`
	Raw   string   `json:"raw"`
	Toks  []string `json:"tokens"`
	Error string   `json:"error"`
	Why   string   `json:"why"`
}

func buildBeaconVectors(t *testing.T) beaconVectorFile {
	t.Helper()

	// No hook is registered in a test binary, which is exactly the beaconless
	// rascal this file describes. Asserted rather than assumed: a leaked hook
	// from another test would turn every vector below into a success and the
	// file would record the wrong contract.
	retimeMu.RLock()
	rh := retimeHook
	retimeMu.RUnlock()
	reidentMu.RLock()
	ih := reidentHook
	reidentMu.RUnlock()
	if rh != nil || ih != nil {
		t.Fatal("a beacon hook is registered, so these vectors would record a beaconful " +
			"rascal's answers under a beaconless rascal's name")
	}

	cases := []beaconVec{
		{
			Name: "retime-bare", Command: "retime",
			Why: "a bare retime reports the current cadence on a beaconful rascal; here it is " +
				"the unavailable sentence, and NOT a capability refusal — the command is " +
				"carried and the beacon is missing",
		},
		{
			Name: "retime-valid-flags", Command: "retime", Args: "--poll-min 30s --poll-max 2m --poll-jitter 20",
			Why: "well-formed arguments still end in unavailable: the hook is what is absent",
		},
		{
			Name: "retime-burst-on", Command: "retime", Args: "--jitter-burst on",
			Why: "on|off|true|false|1|0|yes|no are all accepted, case-insensitively",
		},
		{
			Name: "retime-burst-garbage", Command: "retime", Args: "--jitter-burst maybe",
			Why: "THE ORDERING VECTOR. The argument is rejected on a rascal with no beacon at " +
				"all, because validation runs BEFORE the hook is consulted. A port that " +
				"checked the hook first answers \"unavailable\" and sends the operator " +
				"looking for a beacon instead of their own typo",
		},
		{
			Name: "retime-work-hours-ok", Command: "retime", Args: "--work-hours 9-17",
			Why: "a valid window still reaches the unavailable answer",
		},
		{
			Name: "retime-work-hours-not-a-range", Command: "retime", Args: "--work-hours 9",
			Why: "the --work-hours prefix is added by the caller and the inner message is the " +
				"parser's own: two layers of wording that a port must join the same way",
		},
		{
			Name: "retime-work-hours-bad-start", Command: "retime", Args: "--work-hours x-17",
			Why: "the bad component is quoted back, and it is the UNTRIMMED one",
		},
		{
			Name: "retime-work-hours-out-of-range", Command: "retime", Args: "--work-hours 9-25",
			Why: "0..23, and the message echoes the parsed pair rather than the raw string",
		},
		{
			Name: "retime-sleep-hours-equal-is-valid", Command: "retime", Args: "--sleep-hours 3-3",
			Why: "start == end is a legal \"disabled\" window, so this is unavailable and not a " +
				"range error. A port that refused it would reject a setting the reference takes",
		},
		{
			Name: "retime-wrapping-window-is-valid", Command: "retime", Args: "--sleep-hours 23-7",
			Why: "a window that wraps midnight is fine; the scheduler handles it",
		},
		{
			Name: "retime-unknown-flag", Command: "retime", Args: "--nope 1",
			Why: "a parse failure is the USAGE line, not the flag package's prose — which is " +
				"what makes it portable",
		},
		{
			Name: "retime-malformed-duration", Command: "retime", Args: "--poll-min soon",
			Why: "same usage line: the duration parser's own wording never reaches the operator",
		},
		{
			Name: "retime-missing-value", Command: "retime", Args: "--poll-min",
			Why: "and again, so a port needs no duration parser error text at all",
		},
		// THE FLAG SYNTAX ITSELF, which is the flag package's and not obvious.
		{
			Name: "retime-positional-argument", Command: "retime", Args: "nonsense",
			Why: "PARSING STOPS at the first non-flag argument and the rest are left as " +
				"positionals — it is NOT an error. So a stray word reaches the hook check " +
				"and answers unavailable, while an unknown FLAG answers with the usage line. " +
				"A port that refused any unrecognised token conflates the two",
		},
		{
			Name: "retime-flag-after-positional-is-ignored", Command: "retime", Args: "nonsense --jitter-burst maybe",
			Why: "and because parsing stopped, the invalid --jitter-burst is never seen: this " +
				"is unavailable, not the burst error. The vector exists because it looks like " +
				"a validation hole and is the reference's behaviour",
		},
		{
			Name: "retime-equals-form", Command: "retime", Args: "--poll-min=30s",
			Why: "name=value is accepted as well as name value",
		},
		{
			Name: "retime-single-dash", Command: "retime", Args: "-poll-min 30s",
			Why: "ONE dash is the same flag: Go's flag package does not distinguish, so a port " +
				"that required two would answer the usage line for a form operators type",
		},
		{
			Name: "retime-double-dash-ends-flags", Command: "retime", Args: "-- --jitter-burst maybe",
			Why: "a bare -- ends flag parsing, so the invalid value is a positional and never " +
				"validated",
		},
		// THE PARSER'S ACCEPT SET, probed rather than assumed. Go's flag package
		// parses an int with base 0 and a float with ParseFloat, so it takes
		// shapes nobody types on purpose — and the reply differs by which line
		// comes back, so a port that guessed would disagree on all of them.
		{
			Name: "retime-jitter-hex", Command: "retime", Args: "--poll-jitter 0x14",
			Why: "flag parses an int with BASE 0, so a 0x prefix is a number. A port using a " +
				"decimal-only parser answers with the usage line instead",
		},
		{
			Name: "retime-jitter-underscores", Command: "retime", Args: "--poll-jitter 1_0",
			Why: "base 0 also permits digit separators",
		},
		{
			Name: "retime-jitter-negative", Command: "retime", Args: "--poll-jitter -5",
			Why: "a negative count parses here; the hook is what would have rejected it, and " +
				"on a beaconless rascal nothing does",
		},
		{
			Name: "retime-sigma-exponent", Command: "retime", Args: "--jitter-sigma 1e-3",
			Why: "ParseFloat takes exponent form",
		},
		{
			Name: "retime-sigma-hex-float", Command: "retime", Args: "--jitter-sigma 0x1p-2",
			Why: "ParseFloat takes HEX FLOATS and Rust's own parser does not, so this row is " +
				"the only thing holding that branch of the port honest. Nobody types one; " +
				"without the row the branch would be untested code guessing at a reference",
		},
		{
			Name: "retime-sigma-nan", Command: "retime", Args: "--jitter-sigma NaN",
			Why: "and NaN, which is a float as far as the parser is concerned",
		},
		{
			Name: "retime-duration-zero-needs-no-unit", Command: "retime", Args: "--poll-min 0",
			Why: "a bare 0 is the ONE duration that needs no unit; 5 alone is not",
		},
		{
			Name: "retime-duration-bare-number", Command: "retime", Args: "--poll-min 5",
			Why: "a missing unit IS a parse failure, so this is the usage line while 0 is not — " +
				"the pair a port gets wrong in one direction or the other",
		},
		{
			Name: "retime-duration-compound", Command: "retime", Args: "--poll-min 1h30m",
			Why: "several unit groups in one value",
		},
		{
			Name: "retime-duration-fractional", Command: "retime", Args: "--poll-min 1.5h",
			Why: "a decimal mantissa is legal",
		},
		{
			Name: "retime-duration-leading-dot", Command: "retime", Args: "--poll-min .5s",
			Why: "digits may be absent before the point",
		},
		{
			Name: "retime-duration-micro-sign", Command: "retime", Args: "--poll-min 100µs",
			Why: "the micro unit has three spellings and this is the non-ASCII one, which a " +
				"port matching bytes rather than units would miss",
		},
		{
			Name: "retime-duration-negative", Command: "retime", Args: "--poll-min -5s",
			Why: "a negative duration parses; again the hook is what would refuse it",
		},
		{
			Name: "reident-bare", Command: "reident",
			Why: "the same shape as retime's: carried command, absent beacon",
		},
		{
			Name: "reident-user-agent-with-spaces", Command: "reident",
			Args: "--user-agent \"Mozilla/5.0 (Windows NT 10.0) Gecko\"",
			Why: "THE QUOTE VECTOR. reident splits honouring quotes, so this is ONE token. A " +
				"port that split on whitespace sees --user-agent \"Mozilla/5.0 and then four " +
				"stray arguments, and reports the usage line for a correct command",
		},
		{
			Name: "reident-tls-hello-ok", Command: "reident", Args: "--tls-hello firefox",
			Why: "an accepted token, matched case-insensitively after trimming",
		},
		{
			Name: "reident-tls-hello-unknown", Command: "reident", Args: "--tls-hello netscape",
			Why: "the rejected value is quoted back RAW, not lower-cased: the operator sees " +
				"what they typed",
		},
		{
			Name: "reident-tls-hello-empty-is-valid", Command: "reident", Args: "--tls-hello \"\"",
			Why: "empty is the Chrome default and IS in the accepted set, so this is " +
				"unavailable and not a value error — the kind of row a port drops",
		},
		{
			Name: "reident-header-colon", Command: "reident", Args: "--header \"X-Foo: bar\"",
			Why: "the ordinary form",
		},
		{
			Name: "reident-header-equals", Command: "reident", Args: "--header X-Foo=bar",
			Why: "\"=\" is a separator too, and IndexAny takes whichever comes FIRST",
		},
		{
			Name: "reident-header-empty-value-is-a-delete", Command: "reident", Args: "--header \"X-Foo:\"",
			Why: "an empty value is legal and means delete, so this reaches the hook check",
		},
		{
			Name: "reident-header-no-separator", Command: "reident", Args: "--header XFoo",
			Why: "and this does not: the header error comes before the hook, like retime's",
		},
		{
			Name: "reident-header-empty-name", Command: "reident", Args: "--header \": bar\"",
			Why: "a nameless header is refused with its own message, not the no-separator one",
		},
		{
			Name: "reident-unclosed-quote", Command: "reident", Args: "--user-agent \"Mozilla",
			Why: "NOT the usage line: the tokeniser fails before the flag parser runs, and its " +
				"message names the quote character. A port that returned usage here would " +
				"hide a truncated argument",
		},
		{
			Name: "reident-clear-headers", Command: "reident", Args: "--clear-headers",
			Why: "a bool flag needs no value and is still only visited when set",
		},
	}

	rc := NewRetimeCommand()
	ic := NewReidentCommand()
	for i := range cases {
		var err error
		switch cases[i].Command {
		case "retime":
			_, err = rc.Execute(context.Background(), cases[i].Args)
		case "reident":
			_, err = ic.Execute(context.Background(), cases[i].Args)
		default:
			t.Fatalf("vector %q names an unknown command %q", cases[i].Name, cases[i].Command)
		}
		if err == nil {
			t.Fatalf("vector %q succeeded on a beaconless rascal; every path here is an error",
				cases[i].Name)
		}
		cases[i].ErrText = err.Error()
	}

	splits := []splitArgsVec{
		{Name: "plain", Raw: "--a b --c d", Toks: []string{"--a", "b", "--c", "d"},
			Why: "whitespace separates when nothing is quoted"},
		{Name: "double-quoted-value-with-spaces", Raw: "--ua \"a b c\"",
			Toks: []string{"--ua", "a b c"},
			Why:  "the quotes are REMOVED and the spaces kept"},
		{Name: "single-quoted", Raw: "--ua 'a b'", Toks: []string{"--ua", "a b"},
			Why: "either quote character works"},
		{Name: "adjacent-quotes-join", Raw: "--ua \"a\"\"b\"", Toks: []string{"--ua", "ab"},
			Why: "quoting does not start a new token, so these concatenate — a port that " +
				"emitted two tokens would split one argument in half"},
		{Name: "empty-quoted-token-survives", Raw: "--ua \"\"", Toks: []string{"--ua", ""},
			Why: "an explicitly empty argument is a token, which is how --tls-hello \"\" " +
				"reaches the parser at all. A tokeniser that dropped empties would turn it " +
				"into a bare --tls-hello and change the error"},
		{Name: "tabs-and-newlines-separate", Raw: "--a\tb\n--c", Toks: []string{"--a", "b", "--c"},
			Why: "all three whitespace characters the reference lists, and no others"},
		{Name: "leading-and-trailing-space", Raw: "  --a  ", Toks: []string{"--a"},
			Why: "no empty tokens from padding"},
		{Name: "quote-inside-a-word", Raw: "a\"b c\"d", Toks: []string{"ab cd"},
			Why: "the quote toggles mid-token; nothing is escaped and a backslash is literal"},
		{Name: "unclosed-double", Raw: "--ua \"abc", Error: "unclosed \" quote in arguments",
			Why: "an error rather than a silent truncation, and the message names the character"},
		{Name: "unclosed-single", Raw: "--ua 'abc", Error: "unclosed ' quote in arguments",
			Why: "the same for the other quote"},
		{Name: "nothing", Raw: "", Toks: nil,
			Why: "an empty argument string is no tokens, not one empty token"},
	}
	for i := range splits {
		got, err := splitArgs(splits[i].Raw)
		if err != nil {
			if splits[i].Error == "" {
				t.Fatalf("split_args/%s: unexpected error %v", splits[i].Name, err)
			}
			if err.Error() != splits[i].Error {
				t.Fatalf("split_args/%s: error is %q, the vector says %q",
					splits[i].Name, err, splits[i].Error)
			}
			continue
		}
		if splits[i].Error != "" {
			t.Fatalf("split_args/%s: expected the error %q and got tokens %q",
				splits[i].Name, splits[i].Error, got)
		}
		splits[i].Toks = got
	}

	return beaconVectorFile{
		Note: "Conformance vectors for `retime` and `reident` (pkg/command/retime.go, reident.go) " +
			"on a rascal with NO HTTPS-polling beacon — which is every rascal launched without " +
			"-poll-url or a profile poll_url, and every build of the Rust core. " +
			"NORMATIVE: an implementation is correct when, for every vector, it produces " +
			"`err_text` byte for byte from `command` and `args`; and when its tokeniser " +
			"reproduces `split_args`. " +
			"THESE ARE NOT CAPABILITY REFUSALS. The command is CARRIED and the beacon is " +
			"absent, so the answer is the `unavailable` sentence and the operator's next step " +
			"is to launch with a beacon — not to rebuild a wider profile. A core that answered " +
			"the capability stub here would send them to the wrong fix. " +
			"ARGUMENTS ARE VALIDATED BEFORE THE HOOK IS CONSULTED, which is the ordering a port " +
			"gets wrong: on a beaconless rascal the hook is always absent, so checking it first " +
			"is the obvious shortcut and it reports `unavailable` for a mistyped flag. " +
			"`retime-burst-garbage` and `reident-header-no-separator` are the rows that catch it. " +
			"A FLAG PARSE FAILURE IS THE USAGE LINE (`retime_usage`, `reident_usage`) and not the " +
			"flag package's own prose, so an unknown flag, a missing value and a malformed " +
			"duration all produce the same constant — a port needs no duration-parser error text. " +
			"VALIDATION RUNS ONLY ON FLAGS THAT WERE SET, so defaults are never checked. " +
			"`reident` SPLITS HONOURING QUOTES and `retime` splits on whitespace: a User-Agent " +
			"and a header value contain spaces and retime's arguments are all token-shaped. An " +
			"unclosed quote is an error with its OWN message, before the parser runs. " +
			"A HEADER SEPARATOR IS \":\" OR \"=\", whichever appears first, and an empty value is " +
			"legal and means delete. " +
			"WHAT THIS FILE DOES NOT DEFINE: anything a rascal WITH a beacon answers — the " +
			"cadence report, the applied-change summary, and the hook's own validation of the " +
			"merged timing — because a second implementation with no beacon can never reach it; " +
			"the accepted --tls-hello tokens beyond their presence in `tls_hellos`; and the " +
			"effect of either command, which is a beacon's behaviour and not a reply. " +
			"Regenerate with: go test ./pkg/command/ -run TestBeaconVectorsFileIsCurrent -update-beacon",
		Constants: map[string]any{
			"retime_usage":        retimeUsage,
			"reident_usage":       reidentUsage,
			"retime_unavailable":  "retime unavailable: this rascal has no HTTPS-polling beacon (launch with -poll-url or a profile poll_url)",
			"reident_unavailable": "reident unavailable: this rascal has no HTTPS-polling beacon (launch with -poll-url or a profile poll_url)",
			"on_off_true":         []string{"on", "true", "1", "yes"},
			"on_off_false":        []string{"off", "false", "0", "no"},
			"hour_range":          []int{0, 23},
			"tls_hellos": []string{
				"", "chrome", "chromium", "firefox", "safari", "edge", "ios", "randomized", "random",
			},
			"header_separators":    []string{":", "="},
			"quote_characters":     []string{"'", "\""},
			"whitespace":           []string{" ", "\t", "\n"},
			"retime_splits_quotes": false,
		},
		Vectors:   cases,
		SplitArgs: splits,
	}
}

func TestBeaconVectorsFileIsCurrent(t *testing.T) {
	enc, err := json.MarshalIndent(buildBeaconVectors(t), "", "  ")
	if err != nil {
		t.Fatalf("encoding the beacon vectors: %v", err)
	}
	enc = append(enc, '\n')

	if *updateBeaconVectors {
		if err := os.MkdirAll(filepath.Dir(beaconVectorsPath), 0o755); err != nil {
			t.Fatalf("mkdir testdata: %v", err)
		}
		if err := os.WriteFile(beaconVectorsPath, enc, 0o644); err != nil {
			t.Fatalf("writing the beacon vectors: %v", err)
		}
		t.Logf("wrote %s (%d bytes); now: cp %s %s",
			beaconVectorsPath, len(enc), beaconVectorsPath, beaconVectorsRustCopy)
		return
	}

	have, err := os.ReadFile(beaconVectorsPath)
	if err != nil {
		t.Fatalf("reading %s: %v — regenerate with -update-beacon", beaconVectorsPath, err)
	}
	if !bytes.Equal(have, enc) {
		t.Errorf("%s is stale. Regenerate with: go test ./pkg/command/ -run TestBeaconVectorsFileIsCurrent -update-beacon",
			beaconVectorsPath)
	}
}

// TestBeaconVectorsAreSatisfiedByThisImplementation replays the committed file,
// so an emitter bug cannot become the contract.
func TestBeaconVectorsAreSatisfiedByThisImplementation(t *testing.T) {
	raw, err := os.ReadFile(beaconVectorsPath)
	if err != nil {
		t.Fatalf("reading %s: %v", beaconVectorsPath, err)
	}
	var vf beaconVectorFile
	if err := json.Unmarshal(raw, &vf); err != nil {
		t.Fatalf("parsing %s: %v", beaconVectorsPath, err)
	}
	// THE EXPECTATION EXISTS ONCE PER ROW, and the message is generated from
	// the rows that drifted (review A-M7): this guard used to write every
	// count twice, in the condition and in the prose, so the two could
	// disagree -- and in six of twenty-three sites they did.
	if msg := vectorcount.Mismatch(beaconVectorsPath, []vectorcount.Row{
		{What: "vectors", Got: len(vf.Vectors), Want: 43},
		{What: "split_args", Got: len(vf.SplitArgs), Want: 11},
	}); msg != "" {
		t.Fatal(msg)
	}
	if got := vf.Constants["retime_usage"]; got != retimeUsage {
		t.Errorf("retime_usage in the file is %q", got)
	}
	if got := vf.Constants["reident_usage"]; got != reidentUsage {
		t.Errorf("reident_usage in the file is %q", got)
	}

	rc := NewRetimeCommand()
	ic := NewReidentCommand()
	for _, v := range vf.Vectors {
		var err error
		switch v.Command {
		case "retime":
			_, err = rc.Execute(context.Background(), v.Args)
		case "reident":
			_, err = ic.Execute(context.Background(), v.Args)
		default:
			t.Errorf("%s: unknown command %q", v.Name, v.Command)
			continue
		}
		if err == nil {
			t.Errorf("%s: succeeded, the file says %q", v.Name, v.ErrText)
			continue
		}
		if err.Error() != v.ErrText {
			t.Errorf("%s: %q, the file says %q. %s", v.Name, err, v.ErrText, v.Why)
		}
	}

	for _, v := range vf.SplitArgs {
		got, err := splitArgs(v.Raw)
		if v.Error != "" {
			if err == nil {
				t.Errorf("split_args/%s: accepted %q, the file says %q", v.Name, v.Raw, v.Error)
			} else if err.Error() != v.Error {
				t.Errorf("split_args/%s: %q, the file says %q", v.Name, err, v.Error)
			}
			continue
		}
		if err != nil {
			t.Errorf("split_args/%s: %v", v.Name, err)
			continue
		}
		if len(got) != len(v.Toks) {
			t.Errorf("split_args/%s: %d tokens %q, the file says %d %q",
				v.Name, len(got), got, len(v.Toks), v.Toks)
			continue
		}
		for i := range got {
			if got[i] != v.Toks[i] {
				t.Errorf("split_args/%s: token %d is %q, the file says %q",
					v.Name, i, got[i], v.Toks[i])
			}
		}
	}
}

// The byte-identity guard for this file's Rust copy lives in ONE table now,
// docs/vectorcopies_test.go, together with the twenty-nine others and a check
// that the table names every vectors file the crate carries. Twenty-nine
// hand-written copies of this guard could not notice the thirtieth file, which
// is how persist-facts-vectors.json went unguarded.
