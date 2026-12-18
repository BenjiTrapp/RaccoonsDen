package command

// Conformance vectors for the shared `persist apply` layer: the argument
// parsing, the two injection refusals, the renderers, and the two locator
// inverses that decide whether a `revert` may touch a path at all.
//
// THE SINGLE MOST IMPORTANT THING IN THIS FILE IS THAT THE TWO REFUSAL SETS
// DIFFER ON PURPOSE.
//
//   - unitFieldRefused is `"\$%` — because ExecStart= wraps the payload in
//     DOUBLE quotes, inside which systemd still performs quoted-string
//     escaping, environment substitution and specifier expansion.
//   - shellProfileLineRefused is `'` ALONE — because the profile line wraps the
//     payload in SINGLE quotes, inside which a POSIX shell interprets nothing
//     at all except the quote character itself.
//
// A port that reused the unit set for the profile would refuse characters that
// cannot do anything there. A port that reused the PROFILE set for the unit
// would UNDER-refuse and allow a real injection: `$` alone is enough. They are
// one shared constant away from each other, which is exactly why both are
// pinned here, character by character, with the reason each is in or out.
//
// WHAT ELSE A PORT GETS WRONG HERE:
//
//   - THE PAYLOAD IS QUOTED UNCONDITIONALLY in both renderers, independently of
//     validation. That is a second line of defence, not spacing support:
//     systemd treats `-`, `@`, `+`, `!` and `:` as ExecStart= PREFIX characters
//     when they are the FIRST byte of the field, and the shared validator does
//     not constrain a leading one in a path. The quote makes the byte systemd
//     reads after `ExecStart=` always our own `"`, never the payload's.
//   - THE TWO LOCATOR INVERSES DIFFER IN STRICTNESS, also on purpose.
//     scopeAndNameFromUnitPath compares the locator's DIRECTORY against two
//     exact absolute directories; shellProfileFromPath compares the WHOLE PATH
//     byte for byte. A unit name is one component inside a known directory, so
//     "which directory, exactly" is that family's invariant; a profile has no
//     sub-structure, so `$HOME/.bashrc2` and `$HOME/.bashrc/evil` must be
//     refused as readily as another user's home. Both exist so a forged
//     `persist revert` cannot make the tool delete something it did not create.
//   - appendShellProfileLine INSERTS ITS SEPARATOR UNCONDITIONALLY, even into
//     an empty file, leaving a cosmetic leading blank line. That is the point:
//     a conditional rule cannot be inverted from the result alone, and
//     stripShellProfileLine must invert it knowing nothing about the original.
//   - THE MARKER IS A BARE 16-HEX TOKEN, not a labelled one. An earlier
//     `[marker:xxxx]` form was itself a fixed cross-engagement string — one
//     grep that finds this tool's artefacts anywhere, independent of the hex.
//
// Regenerate with: go test ./pkg/command/ -run TestApplyVectorsFileIsCurrent -update-apply

import (
	"bytes"
	"encoding/json"
	"flag"
	"internal/sync-mesh/pkg/vectorcount"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
)

var updateApplyVectors = flag.Bool("update-apply", false,
	"rewrite pkg/command/testdata/persist-apply-vectors.json from this implementation")

const applyVectorsPath = "testdata/persist-apply-vectors.json"
const applyVectorsRustCopy = "../../core-rs/testdata/persist-apply-vectors.json"

type applyVectorFile struct {
	Note        string           `json:"note"`
	Constants   map[string]any   `json:"constants"`
	Flags       []kvFlagVec      `json:"kv_flags"`
	Requires    []requireVec     `json:"require_exec_artefact"`
	Verbs       []applyVerbVec   `json:"verb_errors"`
	UnitFields  []refusalVec     `json:"unit_field_refusals"`
	ProfLines   []refusalVec     `json:"profile_line_refusals"`
	UnitPaths   []unitPathVec    `json:"unit_paths"`
	Markers     []markerVec      `json:"markers"`
	UnitBodies  []unitBodyVec    `json:"unit_bodies"`
	UnitInv     []unitInverseVec `json:"unit_path_inverses"`
	ProfPaths   []profPathVec    `json:"profile_paths"`
	ProfInv     []profInverseVec `json:"profile_path_inverses"`
	ProfLineGen []profLineVec    `json:"profile_lines"`
	Bookkeep    []bookkeepVec    `json:"profile_bookkeeping"`
	Previous    []previousVec    `json:"profile_previous"`
	Occupied    []occupiedVec    `json:"occupied_reasons"`
}

type kvFlagVec struct {
	Name  string            `json:"name"`
	Raw   string            `json:"raw"`
	Flags map[string]string `json:"flags"`
	Error string            `json:"error"`
	Why   string            `json:"why"`
}

type requireVec struct {
	Flags    map[string]string `json:"flags"`
	Key      string            `json:"key"`
	Artefact string            `json:"artefact"`
	Error    string            `json:"error"`
	Why      string            `json:"why"`
}

type applyVerbVec struct {
	Verb  string `json:"verb"`
	Raw   string `json:"raw"`
	Error string `json:"error"`
	Why   string `json:"why"`
}

// refusalVec pins one character's verdict, with the reason it is in or out.
type refusalVec struct {
	Char    string `json:"char"`
	Refused bool   `json:"refused"`
	Error   string `json:"error"`
	Why     string `json:"why"`
}

type unitPathVec struct {
	Scope string `json:"scope"`
	Name  string `json:"name"`
	Home  string `json:"home"`
	Path  string `json:"path"`
	Error string `json:"error"`
	Why   string `json:"why"`
}

type markerVec struct {
	Description string `json:"description"`
	Marker      string `json:"marker"`
	Tagged      string `json:"tagged"`
	Extracted   string `json:"extracted_back"`
	Why         string `json:"why"`
}

type unitBodyVec struct {
	Name        string `json:"name"`
	Payload     string `json:"payload"`
	Description string `json:"description"`
	Marker      string `json:"marker"`
	Text        string `json:"text"`
	ReadBack    string `json:"description_read_back"`
	Why         string `json:"why"`
}

type unitInverseVec struct {
	Locator string `json:"locator"`
	Home    string `json:"home"`
	Scope   string `json:"scope"`
	Name    string `json:"name"`
	Error   string `json:"error"`
	Why     string `json:"why"`
}

type profPathVec struct {
	Profile string `json:"profile"`
	Home    string `json:"home"`
	Path    string `json:"path"`
	Error   string `json:"error"`
	Why     string `json:"why"`
}

type profInverseVec struct {
	Locator string `json:"locator"`
	Home    string `json:"home"`
	Profile string `json:"profile"`
	Error   string `json:"error"`
	Why     string `json:"why"`
}

type profLineVec struct {
	Name      string `json:"name"`
	Payload   string `json:"payload"`
	Marker    string `json:"marker"`
	Line      string `json:"line"`
	Extracted string `json:"marker_read_back"`
	Why       string `json:"why"`
}

type bookkeepVec struct {
	Name     string `json:"name"`
	Original string `json:"original"`
	Line     string `json:"line"`
	Appended string `json:"appended"`
	Contains bool   `json:"contains_after_append"`
	Stripped string `json:"stripped_back"`
	StripOK  bool   `json:"strip_ok"`
	Why      string `json:"why"`
}

type previousVec struct {
	Name    string `json:"name"`
	Existed bool   `json:"existed"`
	Hash    string `json:"hash"`
	Line    string `json:"line"`
	Encoded string `json:"encoded"`
	Why     string `json:"why"`
}

type occupiedVec struct {
	Occupied bool   `json:"occupied"`
	Locator  string `json:"locator"`
	Reason   string `json:"reason"`
	Text     string `json:"text"`
	Why      string `json:"why"`
}

func buildApplyVectors(t *testing.T) applyVectorFile {
	t.Helper()

	kv := []kvFlagVec{
		{Name: "empty", Raw: "", Flags: map[string]string{}, Why: "no flags is an empty map, not an error"},
		{Name: "one", Raw: "--exec=systemd-unit", Flags: map[string]string{"exec": "systemd-unit"}, Why: "…"},
		{Name: "several", Raw: "--exec=x --scope=user --name=y",
			Flags: map[string]string{"exec": "x", "scope": "user", "name": "y"}, Why: "…"},
		{Name: "quoted-value-with-spaces", Raw: `--description="background helper service"`,
			Flags: map[string]string{"description": "background helper service"},
			Why: "THE TOKENIZER HONOURS QUOTES, which strings.Fields would not — a description " +
				"is prose and a payload may be a path with a space in it"},
		{Name: "value-starting-with-dashes", Raw: "--payload=--not-a-flag",
			Flags: map[string]string{"payload": "--not-a-flag"},
			Why: "AND THIS IS WHY ONLY THE `=` FORM IS ACCEPTED: a bare `--name value` would be " +
				"ambiguous once a value may itself start with `--`, which a path or a " +
				"description legitimately may"},
		{Name: "empty-value", Raw: "--description=", Flags: map[string]string{"description": ""},
			Why: "an empty value is a value; the key is present and empty"},
		{Name: "value-with-equals", Raw: "--payload=/x?a=b",
			Flags: map[string]string{"payload": "/x?a=b"},
			Why:   "only the FIRST `=` separates, so a value may contain more"},
		{Name: "repeated-key", Raw: "--name=a --name=b", Flags: map[string]string{"name": "b"},
			Why: "THE LAST WINS, silently. Recorded rather than made an error, because that is " +
				"the map assignment's behaviour and a port using a multimap would differ"},
		{Name: "not-a-flag", Raw: "bare", Error: `unexpected argument "bare" (want --flag=value)`,
			Why: "a positional argument is refused rather than ignored"},
		{Name: "flag-without-value", Raw: "--exec",
			Error: `flag "--exec" needs a value (want --flag=value)`,
			Why:   "and so is a flag with no `=`"},
		{Name: "single-dash", Raw: "-exec=x", Error: `unexpected argument "-exec=x" (want --flag=value)`,
			Why: "ONE DASH IS NOT TWO here, unlike sanitizeArgs' sensitive-flag list which " +
				"accepts both. Recorded because the inconsistency is real"},
	}
	for i := range kv {
		got, err := parseKVFlags(kv[i].Raw)
		if kv[i].Error != "" {
			if err == nil {
				t.Fatalf("kv/%s: accepted %v", kv[i].Name, got)
			}
			if err.Error() != kv[i].Error {
				t.Fatalf("kv/%s: %q, the vector says %q", kv[i].Name, err, kv[i].Error)
			}
			continue
		}
		if err != nil {
			t.Fatalf("kv/%s: %v", kv[i].Name, err)
		}
		if len(got) != len(kv[i].Flags) {
			t.Fatalf("kv/%s: %v, the vector says %v", kv[i].Name, got, kv[i].Flags)
		}
		for k, v := range kv[i].Flags {
			if got[k] != v {
				t.Fatalf("kv/%s: %s=%q, the vector says %q", kv[i].Name, k, got[k], v)
			}
		}
	}

	requires := []requireVec{
		{Flags: map[string]string{"exec": "x", "artefact": "d"}, Key: "x", Artefact: "d",
			Why: "both present"},
		{Flags: map[string]string{"artefact": "d"}, Error: "--exec=<key> is required",
			Why: "THE EXEC KEY IS CHECKED FIRST, so a line missing both is told about the exec"},
		{Flags: map[string]string{"exec": "x"}, Error: "--artefact=<descriptor> is required",
			Why: "and the descriptor second"},
		{Flags: map[string]string{}, Error: "--exec=<key> is required", Why: "…"},
		{Flags: map[string]string{"exec": "", "artefact": "d"}, Error: "--exec=<key> is required",
			Why: "AN EMPTY VALUE IS AS GOOD AS ABSENT: `--exec=` is refused, not accepted as a " +
				"family named \"\""},
	}
	for _, r := range requires {
		k, a, err := requireExecAndArtefact(r.Flags)
		if r.Error != "" {
			if err == nil || err.Error() != r.Error {
				t.Fatalf("require %v: (%q,%q,%v), the vector says %q", r.Flags, k, a, err, r.Error)
			}
			continue
		}
		if err != nil || k != r.Key || a != r.Artefact {
			t.Fatalf("require %v: (%q,%q,%v)", r.Flags, k, a, err)
		}
	}

	// THE VERB ERROR PREFIXES. Each verb names itself, so an operator reading a
	// log knows which one refused — and `no such executor` is the answer on a
	// platform where the family is not registered, which is every platform for
	// a family built for another one.
	verbs := []applyVerbVec{
		{Verb: "apply", Raw: "", Error: "persist apply: --exec=<key> is required",
			Why: "the verb prefixes its own name onto the shared parse error"},
		{Verb: "apply", Raw: "--exec=nope", Error: `persist apply: no such executor "nope"`,
			Why: "AN UNREGISTERED FAMILY IS NAMED, not collapsed into a generic failure: on a " +
				"platform without it, that IS the honest answer"},
		{Verb: "apply", Raw: "bare", Error: `persist apply: unexpected argument "bare" (want --flag=value)`,
			Why: "…"},
		{Verb: "revert", Raw: "--exec=nope --artefact=x", Error: `persist revert: no such executor "nope"`,
			Why: "revert looks the family up BEFORE decoding the descriptor, so an unknown " +
				"family is reported as such rather than as a bad descriptor"},
		{Verb: "revert", Raw: "--artefact=x", Error: "persist revert: --exec=<key> is required", Why: "…"},
		{Verb: "revert", Raw: "--exec=x", Error: "persist revert: --artefact=<descriptor> is required", Why: "…"},
		{Verb: "verify", Raw: "--exec=nope --artefact=x", Error: `persist verify: no such executor "nope"`, Why: "…"},
		{Verb: "verify", Raw: "--exec=x", Error: "persist verify: --artefact=<descriptor> is required", Why: "…"},
		{Verb: "probe-locator", Raw: "--exec=nope", Error: `persist probe-locator: no such executor "nope"`, Why: "…"},
		{Verb: "probe-locator", Raw: "", Error: "persist probe-locator: --exec=<key> is required", Why: "…"},
		{Verb: "scan", Raw: "--exec=nope", Error: `persist scan: no such executor "nope"`, Why: "…"},
		{Verb: "scan", Raw: "", Error: "persist scan: --exec=<key> is required", Why: "…"},
		{Verb: "scan", Raw: "--exec=x --name=y",
			Error: "persist scan: takes no params beyond --exec, got map[name:y]",
			Why: "SCAN TAKES NOTHING ELSE, and the rejected params are echoed back so the " +
				"operator sees what was refused. Go prints a map, whose keys are SORTED"},
	}
	for _, v := range verbs {
		var err error
		switch v.Verb {
		case "apply":
			_, err = persistApplyVerb(v.Raw)
		case "revert":
			_, err = persistRevertVerb(v.Raw)
		case "verify":
			_, err = persistVerifyVerb(v.Raw)
		case "probe-locator":
			_, err = persistProbeLocatorVerb(v.Raw)
		case "scan":
			_, err = persistScanVerb(v.Raw)
		}
		if err == nil {
			t.Fatalf("verb %s %q: accepted", v.Verb, v.Raw)
		}
		if err.Error() != v.Error {
			t.Fatalf("verb %s %q: %q, the vector says %q", v.Verb, v.Raw, err, v.Error)
		}
	}

	// ── The two refusal sets, character by character ────────────────────────
	unitChars := []refusalVec{
		{Char: `"`, Refused: true,
			Why: "it CLOSES the double quotes ExecStart= wraps the payload in, so whatever " +
				"follows is read as further arguments"},
		{Char: `\`, Refused: true,
			Why: "it starts a systemd quoted-string escape sequence, so a literal backslash is " +
				"not literal once inside those quotes"},
		{Char: "$", Refused: true,
			Why: "THE ONE A PORT REUSING THE PROFILE SET WOULD MISS: it triggers ExecStart='s " +
				"own environment-variable substitution"},
		{Char: "%", Refused: true,
			Why: "specifier expansion, and NOT only in ExecStart= — Description= honours " +
				"%-specifiers too"},
		{Char: "\n", Refused: true, Why: "it injects a second unit-file directive"},
		{Char: "\r", Refused: true, Why: "a control character, and the other half of a CRLF"},
		{Char: "\t", Refused: true, Why: "also a control character"},
		{Char: "\x00", Refused: true, Why: "…"},
		{Char: "\u2028", Refused: true,
			Why: "the Unicode LINE separator: not a Go control character, so it is listed " +
				"explicitly"},
		{Char: "\u2029", Refused: true, Why: "and the paragraph separator"},
		{Char: "'", Refused: false,
			Why: "ALLOWED HERE AND REFUSED IN THE PROFILE LINE — the asymmetry, stated. Inside " +
				"systemd's DOUBLE quotes a single quote is an ordinary character"},
		{Char: " ", Refused: false,
			Why: "a path may contain a space; the unconditional quoting is what keeps it one word"},
		{Char: "-", Refused: false,
			Why: "NOT refused, and this is why the quoting is unconditional: systemd reads a " +
				"LEADING `-` as \"ignore this unit's exit status\", and the quote is what " +
				"makes it a literal path byte instead"},
		{Char: "@", Refused: false, Why: "another ExecStart= prefix character, allowed for the same reason"},
		{Char: "+", Refused: false, Why: "\"run with full privileges\", likewise"},
		{Char: "!", Refused: false, Why: "likewise"},
		{Char: ":", Refused: false, Why: "likewise"},
		{Char: ";", Refused: false, Why: "not a systemd metacharacter in this position"},
		{Char: "&", Refused: false, Why: "nor this"},
		{Char: "Ü", Refused: false, Why: "non-ASCII is ordinary text"},
	}
	for i := range unitChars {
		err := refuseUnitFieldInjection("payload", unitChars[i].Char)
		if (err != nil) != unitChars[i].Refused {
			t.Fatalf("unit char %q: refused=%v, the vector says %v",
				unitChars[i].Char, err != nil, unitChars[i].Refused)
		}
		if err != nil {
			unitChars[i].Error = err.Error()
		}
	}

	profChars := []refusalVec{
		{Char: "'", Refused: true,
			Why: "THE ONLY CHARACTER THE SINGLE QUOTING DOES NOT NEUTRALISE: it closes the " +
				"quoting early, so whatever follows runs as live shell syntax rather than " +
				"being read as part of the path"},
		{Char: "\n", Refused: true,
			Why: "NOT because it escapes the quotes — an embedded newline stays inside them in " +
				"POSIX shell syntax — but because it turns ONE managed line into two on disk, " +
				"which breaks this family's own bookkeeping: contains and strip both assume " +
				"the inserted text is exactly one line, and idempotency and byte-exact undo " +
				"both depend on it"},
		{Char: "\r", Refused: true, Why: "a control character, for the same bookkeeping reason"},
		{Char: "\x00", Refused: true,
			Why: "and this one doubly: it is also the separator shellProfilePrevious uses, " +
				"which is safe ONLY because this refusal keeps it out of the line"},
		{Char: "\u2028", Refused: true, Why: "the Unicode line separator"},
		{Char: "\u2029", Refused: true, Why: "and the paragraph separator"},
		{Char: "$", Refused: false,
			Why: "THE ASYMMETRY THAT MATTERS: refused in a unit field, ALLOWED here. Inside " +
				"single quotes a POSIX shell does not expand it, so refusing it would reject " +
				"a payload that cannot do anything"},
		{Char: "`", Refused: false, Why: "command substitution does not happen inside single quotes"},
		{Char: `\`, Refused: false, Why: "nor does backslash escaping"},
		{Char: `"`, Refused: false, Why: "a double quote is ordinary inside single quotes"},
		{Char: ";", Refused: false, Why: "…"},
		{Char: "&", Refused: false, Why: "…"},
		{Char: "|", Refused: false, Why: "…"},
		{Char: "(", Refused: false, Why: "…"},
		{Char: " ", Refused: false, Why: "a path may contain a space, which the quoting keeps as one word"},
		{Char: "%", Refused: false, Why: "ALLOWED here and refused in a unit field: there are no systemd specifiers in a shell"},
	}
	for i := range profChars {
		err := refuseShellProfileLineInjection("payload", profChars[i].Char)
		if (err != nil) != profChars[i].Refused {
			t.Fatalf("profile char %q: refused=%v, the vector says %v",
				profChars[i].Char, err != nil, profChars[i].Refused)
		}
		if err != nil {
			profChars[i].Error = err.Error()
		}
	}

	unitPaths := []unitPathVec{
		{Scope: "system", Name: "x", Why: "the system scope is an absolute constant and needs no $HOME"},
		{Scope: "user", Name: "x", Home: "/home/op", Why: "the user scope is under $HOME"},
		{Scope: "user", Name: "x", Home: "",
			Error: "systemd-unit scope=user needs $HOME set, and refuses to guess",
			Why: "REFUSING IS THE ONLY HONEST OPTION: expanding against an empty HOME would " +
				"silently turn a user-scoped unit into a root-scoped one, which is the bug " +
				"persist.go's older linuxUnitPath had when it fell back to /root"},
		{Scope: "user", Name: "", Home: "/home/op", Error: "systemd-unit needs a name",
			Why: "THE NAME IS CHECKED BEFORE THE SCOPE, so a line missing both is told about the name"},
		{Scope: "nowhere", Name: "x", Home: "/home/op",
			Error: `systemd-unit scope must be "user" or "system", got "nowhere"`, Why: "…"},
		{Scope: "system", Name: "a/b", Error: `systemd-unit name "a/b" is not a safe unit name`,
			Why: "A PATH SEPARATOR WOULD LET THE NAME ESCAPE THE DIRECTORY. The console's own " +
				"validation refuses it too, but this is the last place that can stop a " +
				"DIRECTLY INVOKED apply that bypassed it"},
		{Scope: "system", Name: `a\b`, Error: `systemd-unit name "a\\b" is not a safe unit name`,
			Why: "the Windows separator too, because a name travels as text"},
		{Scope: "system", Name: "..", Error: `systemd-unit name ".." is not a safe unit name`,
			Why: "and the parent directory"},
		{Scope: "system", Name: ".", Error: `systemd-unit name "." is not a safe unit name`, Why: "…"},
		{Scope: "system", Name: "..x", Why: "NOT refused: two leading dots are not `..`, and `..x.service` is an ordinary file name"},
	}
	for i := range unitPaths {
		withHome(t, unitPaths[i].Home, func() {
			p, err := systemdUnitPath(unitPaths[i].Scope, unitPaths[i].Name)
			if unitPaths[i].Error != "" {
				if err == nil {
					t.Fatalf("unit path %+v: accepted %q", unitPaths[i], p)
				}
				if err.Error() != unitPaths[i].Error {
					t.Fatalf("unit path %+v: %q, the vector says %q", unitPaths[i], err, unitPaths[i].Error)
				}
				return
			}
			if err != nil {
				t.Fatalf("unit path %+v: %v", unitPaths[i], err)
			}
			unitPaths[i].Path = p
		})
	}

	markers := []markerVec{
		{Description: "background helper service", Marker: "0123456789abcdef",
			Why: "THE MARKER IS A BARE TOKEN appended after a space. An earlier `[marker:xxxx]` " +
				"form was itself a fixed cross-engagement string — one grep that finds this " +
				"tool's artefacts anywhere, independent of the hex inside it"},
		{Description: "", Marker: "0123456789abcdef",
			Why: "an empty description gets the plausible default first, so Description= always " +
				"has something ordinary to say"},
		{Description: "", Marker: "",
			Why: "and with no marker it is the default alone, with no trailing space"},
		{Description: "a sentence", Marker: "",
			Why: "a description with no marker is returned unchanged"},
		{Description: "ends in 0123456789abcdef", Marker: "",
			Why: "AND IT READS BACK: a description that already ends in a 16-hex token is " +
				"indistinguishable from a marked one. Measured rather than hidden — it is why " +
				"extraction is by SHAPE and a human description must not end in one"},
		{Description: "0123456789abcdef in the middle here", Marker: "",
			Why: "but a token in the MIDDLE is not extracted, because the pattern is anchored " +
				"to end-of-string"},
		{Description: "x\t", Marker: "0123456789abcdef",
			Why: "A TAB SEPARATES, which matters because the next rows show what does NOT"},
		{Description: "x\v0123456789abcdef", Marker: "",
			Why: "MEASURED, AND THE REASON THIS IS HAND-ROLLED RATHER THAN A REGEX IN A PORT: " +
				"Go's `\\s` is the ASCII set [\\t\\n\\f\\r ] and EXCLUDES the vertical tab " +
				"(0x0B). Rust's regex crate uses Unicode whitespace, which includes it — so a " +
				"regex port would extract a marker here where Go extracts nothing"},
		{Description: "x\u00a00123456789abcdef", Marker: "",
			Why: "and a non-breaking space is not a separator either, for the same reason"},
		{Description: "x\u30000123456789abcdef", Marker: "",
			Why: "nor an ideographic space"},
		{Description: "x0123456789abcdef", Marker: "",
			Why: "NO SEPARATOR AT ALL is not a marker: the character before the token must be " +
				"whitespace or the start of the string, so an ordinary word ending in 16 hex " +
				"characters is not misread"},
		{Description: "x 0123456789abcdef0", Marker: "",
			Why: "SEVENTEEN hex characters is not sixteen — and the pattern does not match the " +
				"last sixteen of them, because the character before those is a hex digit " +
				"rather than whitespace"},
		{Description: "x 0123456789abcde", Marker: "",
			Why: "and fifteen is not sixteen"},
		{Description: "x", Marker: "0123456789ABCDEF",
			Why: "UPPERCASE HEX IS NOT EXTRACTED: the pattern is [0-9a-f] only, so an " +
				"upper-case marker would be appended and then never found again"},
	}
	for i := range markers {
		markers[i].Tagged = withMarkerTag(markers[i].Description, markers[i].Marker)
		markers[i].Extracted = extractMarker(markers[i].Tagged)
	}

	unitBodies := []unitBodyVec{
		{Name: "with-everything", Payload: "/opt/x/agent", Description: "background helper service",
			Marker: "0123456789abcdef", Why: "the ordinary unit"},
		{Name: "no-description", Payload: "/opt/x/agent", Description: "", Marker: "0123456789abcdef",
			Why: "the default description, with the marker appended"},
		{Name: "no-marker", Payload: "/opt/x/agent", Description: "a sentence", Marker: "",
			Why: "no token appended"},
		{Name: "payload-with-a-space", Payload: "/home/user/My Documents/agent",
			Description: "x", Marker: "",
			Why: "THE QUOTING KEEPS IT ONE WORD; without it systemd would read two arguments"},
		{Name: "payload-with-a-leading-dash", Payload: "-/opt/x", Description: "x", Marker: "",
			Why: "THE WHOLE REASON THE QUOTING IS UNCONDITIONAL. systemd reads a leading `-` as " +
				"\"ignore this unit's exit status\" when it is the FIRST byte of the field, and " +
				"the shared validator does not constrain one in a path. The quote makes the " +
				"byte systemd reads after `ExecStart=` always our own `\"`"},
	}
	for i := range unitBodies {
		unitBodies[i].Text = systemdUnitContent(
			unitBodies[i].Payload, unitBodies[i].Description, unitBodies[i].Marker)
		unitBodies[i].ReadBack = unitDescription(unitBodies[i].Text)
	}

	unitInv := []unitInverseVec{
		{Locator: "/etc/systemd/system/x.service", Scope: "system", Name: "x",
			Why: "the system directory, exactly"},
		{Locator: "/home/op/.config/systemd/user/x.service", Home: "/home/op", Scope: "user", Name: "x",
			Why: "and the user one"},
		{Locator: "/etc/systemd/system/sub/x.service",
			Error: "/etc/systemd/system/sub/x.service: not a systemd-unit location this family would have created",
			Why: "NESTED BELOW A KNOWN DIRECTORY IS REFUSED: the comparison is the locator's " +
				"DIRECTORY against two exact strings, never a prefix"},
		{Locator: "/etc/systemd/system2/x.service",
			Error: "/etc/systemd/system2/x.service: not a systemd-unit location this family would have created",
			Why:   "and so is a directory that merely shares the leading characters"},
		{Locator: "/etc/systemd/system/x.txt",
			Error: "/etc/systemd/system/x.txt: not a .service unit path",
			Why: "THE SUFFIX IS CHECKED BEFORE THE DIRECTORY, and has its own message — so a " +
				"file in the right directory with the wrong extension is told about the " +
				"extension, which is the thing the operator can fix"},
		{Locator: "/etc/systemd/system/.service",
			Error: "/etc/systemd/system/.service: not a .service unit path",
			Why:   "a bare suffix leaves an empty name, which is the same refusal"},
		{Locator: "/home/op/.config/systemd/user/x.service", Home: "",
			Error: "/home/op/.config/systemd/user/x.service: not a systemd-unit location this family would have created",
			Why: "AN ASYMMETRY WITH shellProfileFromPath, measured: with no $HOME this one " +
				"SKIPS the user-directory comparison and reports the generic refusal, while " +
				"shellProfileFromPath refuses with \"needs $HOME set\". Both refuse, so " +
				"neither can delete the wrong thing — but only one tells the operator WHY, " +
				"and a legitimate user-scoped locator is refused here when $HOME happens " +
				"to be unset"},
		{Locator: "/tmp/x.service",
			Error: "/tmp/x.service: not a systemd-unit location this family would have created",
			Why: "THE POINT OF THE WHOLE FUNCTION: revert must never delete something this " +
				"family did not create, and a forged locator from a directly-invoked " +
				"`persist revert` is exactly the input it guards against"},
	}
	for i := range unitInv {
		withHome(t, unitInv[i].Home, func() {
			scope, name, err := scopeAndNameFromUnitPath(unitInv[i].Locator)
			if unitInv[i].Error != "" {
				if err == nil {
					t.Fatalf("unit inverse %q: accepted (%q,%q)", unitInv[i].Locator, scope, name)
				}
				// The message carries a parenthetical listing the two
				// directories, which would make the vector brittle; the prefix
				// is the contract.
				if !strings.HasPrefix(err.Error(), unitInv[i].Error) {
					t.Fatalf("unit inverse %q: %q, the vector says it starts with %q",
						unitInv[i].Locator, err, unitInv[i].Error)
				}
				return
			}
			if err != nil || scope != unitInv[i].Scope || name != unitInv[i].Name {
				t.Fatalf("unit inverse %q: (%q,%q,%v)", unitInv[i].Locator, scope, name, err)
			}
		})
	}

	profPaths := []profPathVec{
		{Profile: "bashrc", Home: "/home/op", Why: "…"},
		{Profile: "zshrc", Home: "/home/op", Why: "…"},
		{Profile: "bashrc", Home: "", Error: "shell-profile needs $HOME set, and refuses to guess",
			Why: "the same refusal as the unit's user scope, for the same reason"},
		{Profile: "profile-d", Home: "/home/op",
			Error: `shell-profile profile must be "bashrc" or "zshrc", got "profile-d"`,
			Why: "REFUSED BY NAME: /etc/profile.d/x.sh is a brand-new file in a root-owned " +
				"directory — a DISCRETE artefact, not the slot this family produces. The " +
				"catalogue dropped it for that reason and the refusal stays here anyway, " +
				"because `persist apply` is directly invocable"},
		{Profile: "", Home: "/home/op",
			Error: `shell-profile profile must be "bashrc" or "zshrc", got ""`, Why: "…"},
	}
	for i := range profPaths {
		withHome(t, profPaths[i].Home, func() {
			p, err := shellProfilePath(profPaths[i].Profile)
			if profPaths[i].Error != "" {
				if err == nil || err.Error() != profPaths[i].Error {
					t.Fatalf("profile path %+v: (%q,%v)", profPaths[i], p, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("profile path %+v: %v", profPaths[i], err)
			}
			profPaths[i].Path = p
		})
	}

	profInv := []profInverseVec{
		{Locator: "/home/op/.bashrc", Home: "/home/op", Profile: "bashrc", Why: "exactly the path apply writes"},
		{Locator: "/home/op/.zshrc", Home: "/home/op", Profile: "zshrc", Why: "…"},
		{Locator: "/home/op/.bashrc2", Home: "/home/op",
			Error: "/home/op/.bashrc2: not a shell-profile location this family would have created",
			Why: "A WHOLE-PATH COMPARISON, not a prefix: a profile has no sub-structure to nest " +
				"anything under, so \"exactly\" here means the entire path byte for byte"},
		{Locator: "/home/op/.bashrc/evil", Home: "/home/op",
			Error: "/home/op/.bashrc/evil: not a shell-profile location this family would have created",
			Why:   "and nothing may be nested below it either"},
		{Locator: "/home/other/.bashrc", Home: "/home/op",
			Error: "/home/other/.bashrc: not a shell-profile location this family would have created",
			Why:   "someone else's home is refused as readily"},
		{Locator: "/home/op/.bashrc", Home: "",
			Error: "shell-profile needs $HOME set, and refuses to guess",
			Why: "with no HOME there is nothing to compare against, so it refuses rather than " +
				"matching a guess"},
	}
	for i := range profInv {
		withHome(t, profInv[i].Home, func() {
			prof, err := shellProfileFromPath(profInv[i].Locator)
			if profInv[i].Error != "" {
				if err == nil {
					t.Fatalf("profile inverse %q: accepted %q", profInv[i].Locator, prof)
				}
				if !strings.HasPrefix(err.Error(), profInv[i].Error) {
					t.Fatalf("profile inverse %q: %q, the vector says it starts with %q",
						profInv[i].Locator, err, profInv[i].Error)
				}
				return
			}
			if err != nil || prof != profInv[i].Profile {
				t.Fatalf("profile inverse %q: (%q,%v)", profInv[i].Locator, prof, err)
			}
		})
	}

	profLines := []profLineVec{
		{Name: "with-marker", Payload: "/opt/x/agent", Marker: "0123456789abcdef",
			Why: "THE SHAPE: single-quoted payload, a trailing `&` so a login shell is not left " +
				"blocked waiting for it to exit, and the marker as a bare `#` comment holding " +
				"ONLY the token"},
		{Name: "no-marker", Payload: "/opt/x/agent", Marker: "",
			Why: "with no marker the line ends at the `&`"},
		{Name: "payload-with-a-space", Payload: "/home/user/My Documents/agent", Marker: "",
			Why: "the single quoting keeps it one shell word"},
		{Name: "payload-with-a-dollar", Payload: "/opt/$HOME/x", Marker: "",
			Why: "ALLOWED AND INERT: inside single quotes a POSIX shell does not expand it, " +
				"which is why the profile's refusal set does not list it"},
		{Name: "marker-uppercase", Payload: "/x", Marker: "0123456789ABCDEF",
			Why: "appended but NOT read back, because the pattern is [0-9a-f] only — the same " +
				"asymmetry the unit marker has"},
	}
	for i := range profLines {
		profLines[i].Line = shellProfileLine(profLines[i].Payload, profLines[i].Marker)
		profLines[i].Extracted = extractShellProfileMarker(profLines[i].Line)
	}

	line := shellProfileLine("/opt/x/agent", "0123456789abcdef")
	book := []bookkeepVec{
		{Name: "into-an-existing-file", Original: "export PATH=/usr/bin\n", Line: line,
			Why: "the ordinary case: one separating newline, the line, one trailing newline"},
		{Name: "into-an-empty-file", Original: "", Line: line,
			Why: "THE SEPARATOR IS UNCONDITIONAL, so this leaves a LEADING BLANK LINE. " +
				"Cosmetically odd and harmless — bash ignores blank lines — and it is the " +
				"point: a conditional rule cannot be inverted from the result alone, and " +
				"strip must invert it knowing nothing about the original"},
		{Name: "into-a-file-with-no-trailing-newline", Original: "export PATH=/usr/bin", Line: line,
			Why: "the separator supplies the missing newline, and strip gives back exactly " +
				"what was there"},
	}
	for i := range book {
		got := appendShellProfileLine([]byte(book[i].Original), book[i].Line)
		book[i].Appended = string(got)
		book[i].Contains = containsShellProfileLine(got, book[i].Line)
		back, ok := stripShellProfileLine(got, book[i].Line)
		book[i].StripOK = ok
		book[i].Stripped = string(back)
		if ok && string(back) != book[i].Original {
			t.Fatalf("bookkeeping/%s: strip gave %q, not the original %q",
				book[i].Name, back, book[i].Original)
		}
	}

	previous := []previousVec{
		{Name: "existed-with-content", Existed: true,
			Hash: shellProfileContentHash([]byte("export PATH=/usr/bin\n")), Line: line,
			Why: "A HASH, NEVER THE CONTENT. Storing somebody's whole .bashrc is both a privacy " +
				"problem and stale by the time revert runs, since they may have edited it; a " +
				"hash lets revert VERIFY nothing else changed without ever holding a copy"},
		{Name: "did-not-exist", Existed: false, Hash: shellProfileContentHash(nil), Line: line,
			Why: "THE DISTINCTION A HASH CANNOT CARRY: sha256(\"\") is identical whether the " +
				"file was absent or present-but-empty, and revert's two outcomes for those " +
				"differ — delete it, or write back an empty one. So `existed` is kept separate"},
	}
	for i := range previous {
		previous[i].Encoded = shellProfilePrevious{
			existed: previous[i].Existed,
			hash:    previous[i].Hash,
			line:    previous[i].Line,
		}.encode()
		back, err := decodeShellProfilePrevious(previous[i].Encoded)
		if err != nil {
			t.Fatalf("previous/%s: %v", previous[i].Name, err)
		}
		if back.existed != previous[i].Existed || back.hash != previous[i].Hash || back.line != previous[i].Line {
			t.Fatalf("previous/%s: round trip gave %+v", previous[i].Name, back)
		}
	}

	occupied := []occupiedVec{
		{Occupied: false, Locator: "/etc/systemd/system/x.service", Reason: "unit dir writable",
			Why: "when nothing is in the way the reason is returned unchanged"},
		{Occupied: true, Locator: "/etc/systemd/system/x.service", Reason: "unit dir writable",
			Why: "and when something IS, the locator is named — because overwriting something " +
				"already on the host and then deleting it during cleanup is the worst outcome " +
				"this tool can produce, so the operator has to see WHAT is in the way"},
	}
	for i := range occupied {
		occupied[i].Text = withOccupiedLocator(
			occupied[i].Occupied, occupied[i].Locator, occupied[i].Reason)
	}

	return applyVectorFile{
		Note: "Conformance vectors for the shared `persist apply` layer " +
			"(pkg/command/persist_apply.go): argument parsing, the two injection refusals, the " +
			"renderers, and the two locator inverses that decide whether a `revert` may touch a " +
			"path at all. Every function here is PURE — no filesystem beyond reading $HOME, no " +
			"shell, no systemctl — so every row is checkable on every platform. " +
			"NORMATIVE: an implementation is correct when it parses every `kv_flags` line the " +
			"same way, refuses every `verb_errors` line with the same text, gives every " +
			"`unit_field_refusals` and `profile_line_refusals` character the same verdict, and " +
			"renders every path, marker, unit body, profile line, bookkeeping case and previous " +
			"value byte for byte. " +
			"THE TWO REFUSAL SETS DIFFER ON PURPOSE, and this is the single most important " +
			"thing in the file. unitFieldRefused is `\"\\$%` because ExecStart= wraps the " +
			"payload in DOUBLE quotes, inside which systemd still performs quoted-string " +
			"escaping, environment substitution and specifier expansion. " +
			"shellProfileLineRefused is `'` ALONE because the profile line wraps the payload in " +
			"SINGLE quotes, inside which a POSIX shell interprets nothing except the quote " +
			"itself. A port that reused the unit set for the profile would refuse characters " +
			"that cannot do anything there; a port that reused the PROFILE set for the unit " +
			"would UNDER-refuse and allow a real injection — `$` alone is enough. Both sets are " +
			"pinned character by character with the reason each is in or out. " +
			"THE PAYLOAD IS QUOTED UNCONDITIONALLY in both renderers, independently of " +
			"validation, and that is a second line of defence rather than spacing support: " +
			"systemd treats `-`, `@`, `+`, `!` and `:` as ExecStart= PREFIX characters when " +
			"they are the FIRST byte of the field, and the shared validator does not constrain " +
			"a leading one in a path. `payload-with-a-leading-dash` is that row. " +
			"THE TWO LOCATOR INVERSES DIFFER IN STRICTNESS, also on purpose: " +
			"scopeAndNameFromUnitPath compares the locator's DIRECTORY against two exact " +
			"absolute directories, and shellProfileFromPath compares the WHOLE PATH byte for " +
			"byte. A unit name is one component inside a known directory; a profile has no " +
			"sub-structure, so `$HOME/.bashrc2` and `$HOME/.bashrc/evil` must be refused as " +
			"readily as another user's home. Both exist so a forged `persist revert` cannot " +
			"make the tool delete something it did not create. " +
			"appendShellProfileLine INSERTS ITS SEPARATOR UNCONDITIONALLY, even into an empty " +
			"file, leaving a cosmetic leading blank line — because a conditional rule cannot be " +
			"inverted from the result alone, and stripShellProfileLine must invert it knowing " +
			"nothing about the original's shape. " +
			"THE MARKER IS A BARE 16-HEX TOKEN at end-of-string, recoverable by SHAPE alone, " +
			"and UPPERCASE HEX IS NOT RECOVERED — the pattern is [0-9a-f] only, so an " +
			"upper-case marker would be appended and never found again. A human description " +
			"that happens to END in 16 hex characters reads back as marked; measured rather " +
			"than hidden. " +
			"Artefact.Previous for this family carries a HASH, never the file's prior content, " +
			"and keeps `existed` DISTINCT from it because sha256(\"\") is identical for absent " +
			"and present-but-empty while revert's two outcomes for those differ. " +
			"ONLY THE `=` FLAG FORM IS ACCEPTED, because a bare `--name value` would be " +
			"ambiguous once a value may itself start with `--`, which a path or a description " +
			"legitimately may. A repeated key silently takes the LAST value. " +
			"WHAT THIS FILE DOES NOT DEFINE: any family's actual apply/revert/verify, which " +
			"are platform code; the registry's contents, which are empty on a platform that " +
			"registers nothing — `no such executor` is then the honest answer; and the wire " +
			"encodings, which are pkg/persistwire's. " +
			"Regenerate with: go test ./pkg/command/ -run TestApplyVectorsFileIsCurrent -update-apply",
		Constants: map[string]any{
			"unit_field_refused":             unitFieldRefused,
			"profile_line_refused":           shellProfileLineRefused,
			"unit_refuses_control_chars":     true,
			"profile_refuses_control_chars":  true,
			"unit_default_description":       systemdUnitDefaultDescription,
			"marker_shape":                   "a bare 16-character lowercase hex token at end-of-string",
			"marker_hex_lowercase_only":      true,
			"marker_separator_class":         []string{"\t", "\n", "\f", "\r", " "},
			"marker_separator_is_ascii_only": true,
			"unit_scopes":                    []string{"user", "system"},
			"unit_system_dir":                "/etc/systemd/system",
			"unit_user_dir_under_home":       ".config/systemd/user",
			"unit_suffix":                    ".service",
			"profiles":                       []string{"bashrc", "zshrc"},
			"profile_previous_separator":     "NUL",
			"profile_previous_parts":         3,
			"flag_form":                      "--name=value only",
			"repeated_key_wins":              "last",
			"payload_quoted_unconditionally": true,
			"unit_payload_quote":             `"`,
			"profile_payload_quote":          "'",
		},
		Flags:       kv,
		Requires:    requires,
		Verbs:       verbs,
		UnitFields:  unitChars,
		ProfLines:   profChars,
		UnitPaths:   unitPaths,
		Markers:     markers,
		UnitBodies:  unitBodies,
		UnitInv:     unitInv,
		ProfPaths:   profPaths,
		ProfInv:     profInv,
		ProfLineGen: profLines,
		Bookkeep:    book,
		Previous:    previous,
		Occupied:    occupied,
	}
}

func TestApplyVectorsFileIsCurrent(t *testing.T) {
	enc, err := json.MarshalIndent(buildApplyVectors(t), "", "  ")
	if err != nil {
		t.Fatalf("encoding the apply vectors: %v", err)
	}
	enc = append(enc, '\n')

	if *updateApplyVectors {
		if err := os.MkdirAll(filepath.Dir(applyVectorsPath), 0o755); err != nil {
			t.Fatalf("mkdir testdata: %v", err)
		}
		if err := os.WriteFile(applyVectorsPath, enc, 0o644); err != nil {
			t.Fatalf("writing the apply vectors: %v", err)
		}
		t.Logf("wrote %s (%d bytes); now: cp %s %s",
			applyVectorsPath, len(enc), applyVectorsPath, applyVectorsRustCopy)
		return
	}

	have, err := os.ReadFile(applyVectorsPath)
	if err != nil {
		t.Fatalf("reading %s: %v — regenerate with -update-apply", applyVectorsPath, err)
	}
	if !bytes.Equal(have, enc) {
		t.Errorf("%s is stale. Regenerate with: go test ./pkg/command/ -run TestApplyVectorsFileIsCurrent -update-apply",
			applyVectorsPath)
	}
}

// TestApplyVectorsAreSatisfiedByThisImplementation replays the committed file.
func TestApplyVectorsAreSatisfiedByThisImplementation(t *testing.T) {
	raw, err := os.ReadFile(applyVectorsPath)
	if err != nil {
		t.Fatalf("reading %s: %v", applyVectorsPath, err)
	}
	var vf applyVectorFile
	if err := json.Unmarshal(raw, &vf); err != nil {
		t.Fatalf("parsing %s: %v", applyVectorsPath, err)
	}
	// THE EXPECTATION EXISTS ONCE PER ROW, and the message is generated from
	// the rows that drifted (review A-M7): this guard used to write every
	// count twice, in the condition and in the prose, so the two could
	// disagree -- and in six of twenty-three sites they did.
	if msg := vectorcount.Mismatch(applyVectorsPath, []vectorcount.Row{
		{What: "kv_flags", Got: len(vf.Flags), Want: 11},
		{What: "verb_errors", Got: len(vf.Verbs), Want: 13},
		{What: "unit_field_refusals", Got: len(vf.UnitFields), Want: 20},
		{What: "profile_line_refusals", Got: len(vf.ProfLines), Want: 16},
		{What: "unit_paths", Got: len(vf.UnitPaths), Want: 10},
		{What: "markers", Got: len(vf.Markers), Want: 14},
	}); msg != "" {
		t.Fatal(msg)
	}

	for _, c := range vf.UnitFields {
		if got := refuseUnitFieldInjection("payload", c.Char) != nil; got != c.Refused {
			t.Errorf("unit_field_refusals/%q: refused=%v, the file says %v. %s",
				c.Char, got, c.Refused, c.Why)
		}
	}
	for _, c := range vf.ProfLines {
		if got := refuseShellProfileLineInjection("payload", c.Char) != nil; got != c.Refused {
			t.Errorf("profile_line_refusals/%q: refused=%v, the file says %v. %s",
				c.Char, got, c.Refused, c.Why)
		}
	}
	for _, m := range vf.Markers {
		if got := withMarkerTag(m.Description, m.Marker); got != m.Tagged {
			t.Errorf("markers/%q+%q: %q, the file says %q. %s",
				m.Description, m.Marker, got, m.Tagged, m.Why)
		}
		if got := extractMarker(m.Tagged); got != m.Extracted {
			t.Errorf("markers/%q: extracted %q, the file says %q. %s",
				m.Tagged, got, m.Extracted, m.Why)
		}
	}
	for _, u := range vf.UnitBodies {
		if got := systemdUnitContent(u.Payload, u.Description, u.Marker); got != u.Text {
			t.Errorf("unit_bodies/%s:\n  got\n%s\n  file\n%s\n  %s", u.Name, got, u.Text, u.Why)
		}
		if got := unitDescription(u.Text); got != u.ReadBack {
			t.Errorf("unit_bodies/%s description: %q, the file says %q", u.Name, got, u.ReadBack)
		}
	}
	for _, l := range vf.ProfLineGen {
		if got := shellProfileLine(l.Payload, l.Marker); got != l.Line {
			t.Errorf("profile_lines/%s: %q, the file says %q. %s", l.Name, got, l.Line, l.Why)
		}
		if got := extractShellProfileMarker(l.Line); got != l.Extracted {
			t.Errorf("profile_lines/%s marker: %q, the file says %q", l.Name, got, l.Extracted)
		}
	}
	for _, b := range vf.Bookkeep {
		got := appendShellProfileLine([]byte(b.Original), b.Line)
		if string(got) != b.Appended {
			t.Errorf("profile_bookkeeping/%s: appended %q, the file says %q. %s",
				b.Name, got, b.Appended, b.Why)
			continue
		}
		if containsShellProfileLine(got, b.Line) != b.Contains {
			t.Errorf("profile_bookkeeping/%s: contains differs", b.Name)
		}
		back, ok := stripShellProfileLine(got, b.Line)
		if ok != b.StripOK || string(back) != b.Stripped {
			t.Errorf("profile_bookkeeping/%s: strip gave (%q,%v), the file says (%q,%v)",
				b.Name, back, ok, b.Stripped, b.StripOK)
		}
	}
	for _, p := range vf.Previous {
		got := shellProfilePrevious{existed: p.Existed, hash: p.Hash, line: p.Line}.encode()
		if got != p.Encoded {
			t.Errorf("profile_previous/%s: %q, the file says %q. %s", p.Name, got, p.Encoded, p.Why)
		}
	}
	for _, o := range vf.Occupied {
		if got := withOccupiedLocator(o.Occupied, o.Locator, o.Reason); got != o.Text {
			t.Errorf("occupied_reasons: %q, the file says %q. %s", got, o.Text, o.Why)
		}
	}
	for _, v := range vf.Verbs {
		var err error
		switch v.Verb {
		case "apply":
			_, err = persistApplyVerb(v.Raw)
		case "revert":
			_, err = persistRevertVerb(v.Raw)
		case "verify":
			_, err = persistVerifyVerb(v.Raw)
		case "probe-locator":
			_, err = persistProbeLocatorVerb(v.Raw)
		case "scan":
			_, err = persistScanVerb(v.Raw)
		}
		if err == nil {
			t.Errorf("verb_errors/%s %q: accepted. %s", v.Verb, v.Raw, v.Why)
			continue
		}
		if err.Error() != v.Error {
			t.Errorf("verb_errors/%s %q: %q, the file says %q. %s", v.Verb, v.Raw, err, v.Error, v.Why)
		}
	}
}

// TestTheTwoRefusalSetsAreNotTheSameSet is the claim the whole file is built
// around, stated so it cannot be lost in the rows: there is at least one
// character each set treats differently, in BOTH directions.
func TestTheTwoRefusalSetsAreNotTheSameSet(t *testing.T) {
	unitOnly := []string{"$", `"`, `\`, "%"}
	for _, c := range unitOnly {
		if refuseUnitFieldInjection("p", c) == nil {
			t.Errorf("a unit field accepts %q; it must refuse it, because ExecStart='s double "+
				"quotes still expand and escape", c)
		}
		if refuseShellProfileLineInjection("p", c) != nil {
			t.Errorf("a profile line refuses %q; inside single quotes it cannot do anything, "+
				"and refusing it rejects a payload that is fine", c)
		}
	}
	if refuseShellProfileLineInjection("p", "'") == nil {
		t.Error("a profile line accepts a single quote, which CLOSES its own quoting")
	}
	if refuseUnitFieldInjection("p", "'") != nil {
		t.Error("a unit field refuses a single quote, which is ordinary inside double quotes")
	}
	// And the one thing both refuse, so the test cannot pass by them being
	// unrelated.
	for _, c := range []string{"\n", "\u2028"} {
		if refuseUnitFieldInjection("p", c) == nil || refuseShellProfileLineInjection("p", c) == nil {
			t.Errorf("%q must be refused by BOTH: it injects a directive in a unit and splits "+
				"one managed line into two in a profile", c)
		}
	}
}

// TestEveryRefusedCharacterIsRefusedInsideARealisticValue guards against a
// refusal that only works when the character is the whole value.
func TestEveryRefusedCharacterIsRefusedInsideARealisticValue(t *testing.T) {
	for _, c := range strings.Split(unitFieldRefused, "") {
		if refuseUnitFieldInjection("p", "/opt/x"+c+"agent") == nil {
			t.Errorf("a unit field accepts %q in the middle of a path", c)
		}
	}
	for _, c := range strings.Split(shellProfileLineRefused, "") {
		if refuseShellProfileLineInjection("p", "/opt/x"+c+"agent") == nil {
			t.Errorf("a profile line accepts %q in the middle of a path", c)
		}
	}
}

// TestTheRegistryIsReportedRatherThanGuessed records which families this binary
// carries, so a platform's registry is a measured fact in the vectors' own
// terms rather than something a reader has to infer from build tags.
func TestTheRegistryIsReportedRatherThanGuessed(t *testing.T) {
	keys := make([]string, 0, len(execFamilies))
	for k := range execFamilies {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	t.Logf("GOOS=%s registers %d executor families: %v", runtime.GOOS, len(keys), keys)
	for _, k := range keys {
		if _, ok := FamilyArtefactKind(k); !ok {
			t.Errorf("%s is registered but declares no artefact kind", k)
		}
	}
	if _, ok := FamilyArtefactKind("definitely-not-a-family"); ok {
		t.Error("an unregistered key reported an artefact kind; the third state was collapsed")
	}
}

// The byte-identity guard for this file's Rust copy lives in ONE table now,
// docs/vectorcopies_test.go, together with the twenty-nine others and a check
// that the table names every vectors file the crate carries. Twenty-nine
// hand-written copies of this guard could not notice the thirtieth file, which
// is how persist-facts-vectors.json went unguarded.
