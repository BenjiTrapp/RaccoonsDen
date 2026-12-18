package command

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"testing"

	"internal/sync-mesh/pkg/tunnel"
)

// Conformance vectors for `tunnel` (pkg/command/tunnel.go and the pure half of
// pkg/tunnel).
//
// WHY THIS FILE EXISTS AT ALL, and it is a reversal worth naming: the approved
// spec lists **"Any Tier B or Tier C command implemented in Rust"** as an
// explicit NON-GOAL, and `tunnel` is Tier C. The operator asked for it on
// 2026-11-27 after being shown the measured price. The reversal is theirs; this
// comment is so the next reader does not mistake it for drift.
//
// AND THE EXCEPTION GUARD IS WHY THE VECTORS COME FIRST.
// `core-rs/tests/refusal.rs` pins the carried command set at *Tier A plus ONE
// named exception* (`info`), deliberately written as a single name, with the
// reason: "carrying one means two implementations now answer it and may
// disagree". That is the risk this file answers. Nothing else does.
//
// WHAT IS PINNED HERE IS THE PURE LAYER, and the line is drawn where the
// measurements are, not where it is convenient:
//
//   - the verb dispatch and both usage strings, byte for byte;
//   - `applyTunnelOpts`: five keys, a hex seed, and `force`'s own truthiness;
//   - `ParseProfileMode`'s four cases;
//   - the per-platform Chrome and user-data path TABLES, which are data and so
//     compile everywhere — the same rule the persistence catalogues follow;
//   - `Status()`'s rendering, line by line, for every combination of what the
//     three host probes can answer.
//
// WHAT IS NOT PINNED, with its price, so the gap is a decision and not a
// silence: `deploy`'s actual work — `tunnel.DeployWithOptions`, which edits
// Chrome's Secure Preferences and installs an Isolated Web App. That is
// the whole of `pkg/tunnel` behind it — CDP, the preference hash, the profile
// install — it is Chrome-version-dependent, and it has no vectors of its own on
// either side.
//
// THE SIZE IS NAMED BY ITS PARTS AND NOT BY A LINE COUNT, deliberately. This
// comment said "1,339 lines" and the `StatusText` extraction in this same
// commit made it 1,363: a number falsified by the change that shipped it. The
// measured count is in the ledger with its date, where a historical claim can
// stay true. A Rust core refuses `tunnel deploy` BY NAME with that reason, which is
// this branch's Approach-C precedent, rather than answering `no such executor`.
var updateTunnelVectors = flag.Bool("update-tunnel", false,
	"rewrite testdata/tunnel-vectors.json from this implementation")

const (
	tunnelVectorsPath     = "testdata/tunnel-vectors.json"
	tunnelVectorsRustCopy = "../../core-rs/testdata/tunnel-vectors.json"
)

// tunnelOptVec is one `key=value` token and what it does to the options.
type tunnelOptVec struct {
	Tokens      []string `json:"tokens"`
	ProfileName string   `json:"profile_name,omitempty"`
	SeedHex     string   `json:"seed_hex,omitempty"`
	DeviceID    string   `json:"device_id,omitempty"`
	BackupExt   string   `json:"backup_ext,omitempty"`
	Force       bool     `json:"force"`
	Err         string   `json:"err,omitempty"`
	Why         string   `json:"why,omitempty"`
}

// tunnelModeVec is one `ParseProfileMode` case.
type tunnelModeVec struct {
	In   string `json:"in"`
	Mode string `json:"mode,omitempty"`
	Err  string `json:"err,omitempty"`
	Why  string `json:"why,omitempty"`
}

// tunnelVerbVec is one argument line and the error it produces WITHOUT touching
// the host.
type tunnelVerbVec struct {
	Args string `json:"args"`
	Err  string `json:"err"`
	Why  string `json:"why,omitempty"`
}

// tunnelOrderVec is one verb's steps, in the order the reference performs them.
//
// THE ORDER IS PART OF THE CONTRACT because it decides WHICH fault an operator
// is told about when there are two. `revert colour=blue` on a host with no
// Chrome user data answers about the user data, not about the typo — measured,
// and the opposite of what a reader of `deploy`'s code would assume.
type tunnelOrderVec struct {
	Verb  string   `json:"verb"`
	Steps []string `json:"steps"`
	Why   string   `json:"why,omitempty"`
}

// tunnelPathVec is one platform's candidate list.
type tunnelPathVec struct {
	GOOS       string   `json:"goos"`
	Candidates []string `json:"candidates"`
	Why        string   `json:"why,omitempty"`
}

// tunnelStatusVec is one rendering of `Status()`.
type tunnelStatusVec struct {
	ChromeFound   bool   `json:"chrome_found"`
	ChromePath    string `json:"chrome_path,omitempty"`
	ChromeRunning bool   `json:"chrome_running"`
	UserDataFound bool   `json:"user_data_found"`
	UserDataPath  string `json:"user_data_path,omitempty"`
	Text          string `json:"text"`
	Why           string `json:"why,omitempty"`
}

type tunnelVectorFile struct {
	Note      string            `json:"note"`
	Constants map[string]any    `json:"constants"`
	Verbs     []tunnelVerbVec   `json:"verbs"`
	Options   []tunnelOptVec    `json:"options"`
	Modes     []tunnelModeVec   `json:"modes"`
	ChromeBin []tunnelPathVec   `json:"chrome_binaries"`
	UserData  []tunnelPathVec   `json:"user_data_dirs"`
	Status    []tunnelStatusVec `json:"status_lines"`
	Order     []tunnelOrderVec  `json:"verb_order"`
}

// tunnelOptionKeysFromSource reads the keys applyTunnelOpts actually accepts
// out of its own switch, sorted.
//
// PARSED, NOT TRANSCRIBED. A sixth `case "x":` in that switch has to reach this
// contract by itself, or the list says "exactly these five" while the parser
// knows six — and the Rust port, held to the list, refuses the one a Go peer
// accepts. Review B-M6.
//
// THE PARSE IS DELIBERATELY NARROW: the case labels of the ONE switch inside
// applyTunnelOpts, found by walking the file's AST rather than by a regex over
// the whole text, because `case "deploy":` in the verb dispatch two functions
// away is a string in a case label too.
func tunnelOptionKeysFromSource() []string {
	const self = "tunnel.go"
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, self, nil, 0)
	if err != nil {
		panic(fmt.Sprintf("vectors: parsing %s for the option keys: %v", self, err))
	}
	var keys []string
	for _, d := range f.Decls {
		fn, ok := d.(*ast.FuncDecl)
		if !ok || fn.Name.Name != "applyTunnelOpts" || fn.Body == nil {
			continue
		}
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			cc, ok := n.(*ast.CaseClause)
			if !ok {
				return true
			}
			for _, e := range cc.List {
				lit, ok := e.(*ast.BasicLit)
				if !ok || lit.Kind != token.STRING {
					continue
				}
				v, uerr := strconv.Unquote(lit.Value)
				if uerr == nil && v != "" {
					keys = append(keys, v)
				}
			}
			return true
		})
	}
	if len(keys) == 0 {
		panic("vectors: applyTunnelOpts has no string case labels; this parse is reading the " +
			"wrong thing and the contract would ship an empty option list")
	}
	sort.Strings(keys)
	return keys
}

func buildTunnelVectors() tunnelVectorFile {
	const (
		usageShort = "usage: tunnel deploy <base64_swbn> <ws://proxy:port> [mode] [opts] | " +
			"tunnel revert | tunnel status"
		usageDeploy = "usage: tunnel deploy <base64_swbn> <ws://proxy:port> [temp|real|auto] " +
			"[profile= seed= sid= force= backupext=]"
	)

	verbs := []tunnelVerbVec{
		{Args: "", Err: usageShort,
			Why: "no verb at all is the short usage, which names all three verbs"},
		{Args: "   ", Err: usageShort,
			Why: "and whitespace is no verb: strings.Fields gives an empty slice"},
		{Args: "deploy", Err: usageDeploy,
			Why: "deploy needs the payload AND the proxy, so its own usage is the longer one"},
		{Args: "deploy AAAA", Err: usageDeploy,
			Why: "one argument short is the same answer, not a different one"},
		{Args: "deploy !!!! ws://127.0.0.1:9", Err: "decode .swbn data: illegal base64 data at input byte 0",
			Why: "the payload is base64 and a bad one is named before anything touches Chrome"},
		{Args: "deploy a!bc ws://127.0.0.1:9", Err: "decode .swbn data: illegal base64 data at input byte 1",
			Why: "THE OFFSET IS THE OFFENDING BYTE'S, so an operator can find it in a long " +
				"payload — measured, not assumed"},
		{Args: "deploy AAA ws://127.0.0.1:9", Err: "decode .swbn data: illegal base64 data at input byte 0",
			Why: "AN INCOMPLETE FINAL QUANTUM reports the QUANTUM'S start, not the end of the " +
				"input: three characters cannot be padded, and the error points at byte 0 " +
				"rather than byte 3. Measured 2026-11-27"},
		{Args: "deploy AA==AA ws://127.0.0.1:9", Err: "decode .swbn data: illegal base64 data at input byte 4",
			Why: "and data AFTER the padding is named where it starts"},
		// THE PADDING FAULTS, which a review on 2026-11-28 found diverging in
		// the Rust port while the comment above it claimed the offset rule was
		// the module's whole point. Go's decodeQuantum has FOUR error returns
		// and this file covered two.
		{Args: "deploy AA= ws://127.0.0.1:9", Err: "decode .swbn data: illegal base64 data at input byte 3",
			Why: "ONE PAD AND THEN THE END reports len(src) — the END of the input, not the " +
				"quantum's start. Measured 2026-11-28; the port said byte 0"},
		{Args: "deploy AA=x ws://127.0.0.1:9", Err: "decode .swbn data: illegal base64 data at input byte 2",
			Why: "a NON-PAD where the second pad belongs reports the FIRST pad's position, not " +
				"the offender's. Measured; the port said byte 3"},
		{Args: "deploy ab=c ws://127.0.0.1:9", Err: "decode .swbn data: illegal base64 data at input byte 2",
			Why: "the same rule with different letters, so it is the rule and not the bytes"},
		{Args: "deploy A=== ws://127.0.0.1:9", Err: "decode .swbn data: illegal base64 data at input byte 1",
			Why: "PADDING AT POSITION 1 is illegal outright and named where it sits"},
		{Args: "deploy =AAA ws://127.0.0.1:9", Err: "decode .swbn data: illegal base64 data at input byte 0",
			Why: "and at position 0"},
		{Args: "deploy A=AA ws://127.0.0.1:9", Err: "decode .swbn data: illegal base64 data at input byte 1",
			Why: "a pad at position 1 even with data after it"},
		{Args: "frobnicate", Err: `unknown subcommand: frobnicate (use: deploy, revert, status)`,
			Why: "AN UNKNOWN VERB NAMES THE THREE THAT EXIST. A bare \"unknown subcommand\" " +
				"leaves a caller guessing which word was wrong. NOT reachable from the " +
				"controller console, measured live 2026-11-29: repl.go's own `tunnel` case has " +
				"a default arm that prints the CONSOLE's usage, so this answers whoever " +
				"delivers the raw line — a script, a relayed --via line, another console build"},
		{Args: "DEPLOY", Err: `unknown subcommand: DEPLOY (use: deploy, revert, status)`,
			Why: "and the verbs are case-SENSITIVE, like every other command in this tree"},
	}

	opts := []tunnelOptVec{
		{Tokens: nil, Why: "no tokens leaves every field at its zero"},
		{Tokens: []string{"profile=Work"}, ProfileName: "Work",
			Why: "the Chrome profile directory to install into; empty means Default"},
		{Tokens: []string{"sid=S-1-5-21-7"}, DeviceID: "S-1-5-21-7",
			Why: "the Windows SID the preference hash is keyed on"},
		{Tokens: []string{"backupext=.rdbak"}, BackupExt: ".rdbak",
			Why: "what revert looks for, so the two verbs must agree on it"},
		{Tokens: []string{"seed=0a0b0c"}, SeedHex: "0a0b0c",
			Why: "HEX, and decoded here rather than passed through: a seed that is not hex is " +
				"a typo and must be refused before Chrome is touched"},
		{Tokens: []string{"seed=0A0B0C"}, SeedHex: "0a0b0c",
			Why: "hex is case-insensitive on the way in and normalises on the way out"},
		{Tokens: []string{"seed=zz"}, Err: "seed must be hex: encoding/hex: invalid byte: U+007A 'z'",
			Why: "and the refusal names the byte, which is how an operator finds the typo"},
		{Tokens: []string{"seed=0a0"}, Err: "seed must be hex: encoding/hex: odd length hex string",
			Why: "an odd number of digits is not half a byte"},
		{Tokens: []string{"seed=0aZ"}, Err: "seed must be hex: encoding/hex: invalid byte: U+005A 'Z'",
			Why: "ALSO odd, and ALSO invalid — and the INVALID BYTE wins. Measured 2026-11-27: " +
				"Go scans pairs left to right and only reports the length when the trailing " +
				"byte is itself legal hex. A port that checked the length first would name " +
				"the wrong fault"},
		{Tokens: []string{"seed=0a 0b"}, Err: "seed must be hex: encoding/hex: invalid byte: U+0020 ' '",
			Why: "a space is a byte like any other, named with its code point"},
		{Tokens: []string{"seed=0aG0"}, Err: "seed must be hex: encoding/hex: invalid byte: U+0047 'G'",
			Why: "and the FIRST offending byte is the one named, not the last"},
		{Tokens: []string{"seed=ä"}, Err: "seed must be hex: encoding/hex: invalid byte: U+00C3 'Ã'",
			Why: "MEASURED, and it is the half a port gets wrong: Go reports the BYTE read as " +
				"a rune, not the character. 'ä' is two bytes and the error names U+00C3 'Ã', " +
				"which is byte 0xC3 — so the rule is over bytes, not over chars"},
		{Tokens: []string{"seed="}, Why: "an empty seed decodes to nothing and is not an error"},
		// THE QUOTED CHARACTER IS CONDITIONAL, and a review on 2026-11-28 found
		// the port appending it to every byte — wrong for 68 of 256. Go's
		// InvalidByteError renders with `%#U`, and fmt appends ` 'c'` ONLY when
		// `strconv.IsPrint` says so.
		//
		// ONLY THE TWO VALID-UTF-8 CASES RIDE AS TOKENS, and that is a finding
		// about this file rather than about the rule: `json.Marshal` replaces
		// INVALID UTF-8 with U+FFFD, so a token carrying raw 0xA0, 0xAD or 0xFF
		// arrives on the other side as a replacement character and the row
		// measures the encoder. The rule over all 256 bytes is pinned by
		// `hex_unquoted_bytes` below instead, which is stronger than five
		// examples would have been.
		{Tokens: []string{"seed=\x01a"}, Err: "seed must be hex: encoding/hex: invalid byte: U+0001",
			Why: "A CONTROL BYTE GETS NO QUOTED CHARACTER. The port appended it raw, which both " +
				"differs from a Go peer and injects a control byte into console output"},
		{Tokens: []string{"seed=\x7fa"}, Err: "seed must be hex: encoding/hex: invalid byte: U+007F",
			Why: "DEL is not printable either, and it is the boundary above the ASCII range"},
		{Tokens: []string{"force=1"}, Force: true,
			Why: "FORCE HAS ITS OWN TRUTHINESS: \"1\" or \"true\" in any case, and nothing else"},
		{Tokens: []string{"force=true"}, Force: true},
		{Tokens: []string{"force=TRUE"}, Force: true, Why: "case-folded, unlike the verbs"},
		{Tokens: []string{"force=True"}, Force: true},
		{Tokens: []string{"force=0"}, Force: false},
		{Tokens: []string{"force=yes"}, Force: false,
			Why: "\"yes\" is NOT true here. A port that accepted it would force an install an " +
				"operator did not ask to force"},
		{Tokens: []string{"force="}, Force: false,
			Why: "and an empty value is false rather than an error, because the token parsed"},
		{Tokens: []string{"profile=Work", "force=1", "backupext=.bak"},
			ProfileName: "Work", Force: true, BackupExt: ".bak",
			Why: "several tokens apply in order"},
		{Tokens: []string{"profile"}, Err: `bad option "profile" (want key=value)`,
			Why: "a token with no \"=\" names itself in the refusal"},
		{Tokens: []string{"colour=blue"}, Err: `unknown option "colour"`,
			Why: "AN UNKNOWN KEY IS REFUSED, not ignored: a silently dropped option is an " +
				"install configured differently from what the operator typed"},
		{Tokens: []string{"profile=a=b"}, ProfileName: "a=b",
			Why: "SplitN with 2 means the VALUE may contain \"=\" — only the first one splits"},
	}

	modes := []tunnelModeVec{
		{In: "", Mode: string(tunnel.ProfileModeAuto),
			Why: "an absent mode is auto, so the common line needs no token"},
		{In: "temp", Mode: string(tunnel.ProfileModeTemp)},
		{In: "real", Mode: string(tunnel.ProfileModeReal)},
		{In: "auto", Mode: string(tunnel.ProfileModeAuto)},
		{In: "Temp", Err: `invalid profile mode "Temp" (want temp|real|auto)`,
			Why: "the modes are case-SENSITIVE and the refusal lists the three that exist"},
		{In: "permanent", Err: `invalid profile mode "permanent" (want temp|real|auto)`},
	}

	// THE PATH TABLES ARE DATA, so they are emitted for every platform from any
	// host — the same rule the persistence catalogues follow. WHAT IS HOST CODE
	// DIFFERS BY ROW, which this comment used to flatten into "only the
	// existence check is host code" (review B-M7): it sat immediately above the
	// LINUX row, and there the check is `exec.LookPath` — existence AND the
	// mode bits AND not-a-directory. The darwin bundle arm and the Windows arm
	// do stat only. The Rust side's wording was corrected when the port's own
	// check was fixed to match LookPath; this one was not, and it is the
	// NORMATIVE copy.
	chromeBin := []tunnelPathVec{
		{GOOS: "darwin", Candidates: []string{
			"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
			"/Applications/Chromium.app/Contents/MacOS/Chromium",
			"/Applications/Google Chrome Canary.app/Contents/MacOS/Google Chrome Canary",
			"/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
		}, Why: "the app bundles are tried IN ORDER and before $PATH, because a Mac with " +
			"both installed should get Chrome rather than whichever came first on PATH"},
		{GOOS: "linux", Candidates: []string{
			"google-chrome", "google-chrome-stable", "chromium-browser", "chromium",
		}, Why: "PATH names rather than absolute paths: a distribution's package may put the " +
			"binary anywhere, and LookPath is what answers that"},
		{GOOS: "windows", Candidates: []string{
			`%PROGRAMFILES%\Google\Chrome\Application\chrome.exe`,
			`%PROGRAMFILES(X86)%\Google\Chrome\Application\chrome.exe`,
			`%LOCALAPPDATA%\Google\Chrome\Application\chrome.exe`,
		}, Why: "ENVIRONMENT-ROOTED, written with the variable names rather than expanded: " +
			"the expansion is the host's answer and this table is the same on every host"},
	}

	userData := []tunnelPathVec{
		{GOOS: "windows", Candidates: []string{`%LOCALAPPDATA%\Google\Chrome\User Data`}},
		{GOOS: "darwin", Candidates: []string{`$HOME/Library/Application Support/Google/Chrome`}},
		{GOOS: "linux", Candidates: []string{`$HOME/.config/google-chrome`},
			Why: "the default arm, so every non-windows non-darwin platform lands here"},
	}

	status := []tunnelStatusVec{
		{ChromeFound: false,
			Text: "Chrome: not found",
			Why: "NO TRAILING NEWLINE on this one, and that is not an accident of the code: " +
				"the early return writes the whole answer, while the normal path builds three " +
				"lines each ending in \\n. A port that unified them would change what an " +
				"operator sees"},
		{ChromeFound: true, ChromePath: "/usr/bin/google-chrome", ChromeRunning: false,
			UserDataFound: false,
			Text:          "Chrome: /usr/bin/google-chrome\nChrome: not running\nUser data: not found\n"},
		{ChromeFound: true, ChromePath: "/usr/bin/google-chrome", ChromeRunning: true,
			UserDataFound: false,
			Text:          "Chrome: /usr/bin/google-chrome\nChrome: running\nUser data: not found\n"},
		{ChromeFound: true, ChromePath: "/usr/bin/google-chrome", ChromeRunning: true,
			UserDataFound: true, UserDataPath: "/home/op/.config/google-chrome",
			Text: "Chrome: /usr/bin/google-chrome\nChrome: running\n" +
				"User data: /home/op/.config/google-chrome\n",
			Why: "THE WORD \"Chrome:\" OPENS TWO DIFFERENT LINES — the path and the running " +
				"state — which is worth pinning because a port that renamed one would still " +
				"look right to a reader skimming the output"},
	}

	// THE STEP NAMES ARE TOKENS BOTH SIDES AGREE ON, so the order can be checked
	// without either side exposing its internals. `chrome_work` is the step a
	// second core does not have.
	order := []tunnelOrderVec{
		{Verb: "deploy", Steps: []string{
			"decode_payload", "parse_mode", "parse_options", "chrome_work",
		}, Why: "EVERYTHING AN OPERATOR TYPED IS CHECKED BEFORE THE HOST IS TOUCHED, so a " +
			"typo in the payload or in `seed=` is named as a typo"},
		{Verb: "revert", Steps: []string{
			"find_user_data_dir", "parse_options", "chrome_work",
		}, Why: "AND REVERT IS THE OTHER WAY ROUND, which is the row most worth having here. " +
			"MEASURED 2026-11-28 with HOME pointed at an empty directory: `revert " +
			"colour=blue` answers \"Chrome user data dir: …\" and NOT `unknown option " +
			"\"colour\"`. The host read comes FIRST. A port that followed deploy's shape — " +
			"as the first version of core-rs/src/tunnel.rs did — gives a different answer " +
			"from a Go peer for the same line on the same host"},
		{Verb: "status", Steps: []string{
			"find_chrome", "return_early_if_absent", "find_user_data_dir", "chrome_running",
			"render",
		}, Why: "CORRECTED 2026-12-08 (review B-M1): this row said " +
			"`find_chrome, chrome_running, find_user_data_dir, render` and had been false of " +
			"the reference since the StatusText extraction. deploy.go:153 RETURNS the moment " +
			"FindChrome fails — `return StatusText(\"\", false, \"\")` — so on a host " +
			"without Chrome there is NO pgrep and NO stat; and when Chrome is there, " +
			"`userDataDir` is computed on its own line BEFORE `IsChromeRunning()` is " +
			"evaluated as StatusText's second argument. " +
			"THE EARLY RETURN IS THE STEP THAT MATTERS: `chrome_running` spawns pgrep or " +
			"tasklist, which is a process-creation event an EDR records, and core-rs made it " +
			"unconditionally until the same day (review B-M9). `status` takes no options at " +
			"all, so there is nothing to parse"},
	}

	return tunnelVectorFile{
		Note: "Conformance vectors for `tunnel` (pkg/command/tunnel.go and the pure half of " +
			"pkg/tunnel). NORMATIVE: an implementation is correct when every `verbs` line " +
			"produces its error byte for byte, every `options` token list yields the named " +
			"fields or the named error, every `modes` case answers as given, the `status_lines` " +
			"render exactly, and the path tables are carried as DATA on every platform. " +
			"THIS FILE EXISTS BECAUSE core-rs/tests/refusal.rs PINS THE CARRIED SET AT TIER A " +
			"PLUS ONE NAMED EXCEPTION, with the reason \"carrying one means two implementations " +
			"now answer it and may disagree\" — these vectors are the answer to that, and " +
			"nothing else is. " +
			"NOT PINNED, with its price so the gap is a decision: the Chrome work behind " +
			"`deploy` and `revert` (tunnel.DeployWithOptions and RevertProfile — Chrome's " +
			"Secure Preferences, the preference hash, the Isolated Web App install) is " +
			"Chrome-version-dependent and has no vectors on either side. A second core " +
			"refuses both BY NAME with that reason rather than answering `no such executor`. " +
			"TWO CLASSES OF CONSTANT, because calling them all normative was a claim this " +
			"file could not keep: everything above is satisfiable by a second core TODAY and " +
			"is asserted on both sides, except `default_profile_name`, which belongs to the " +
			"unported Chrome work and is pinned AHEAD of it — read from " +
			"tunnel.DefaultProfileName so it cannot be a guess.",
		Constants: map[string]any{
			"usage_short":          usageShort,
			"usage_deploy":         usageDeploy,
			"unknown_subcommand":   "unknown subcommand: <verb> (use: deploy, revert, status)",
			"bad_option":           `bad option "<token>" (want key=value)`,
			"unknown_option":       `unknown option "<key>"`,
			"verbs_case_sensitive": true,
			"modes_case_sensitive": true,
			"force_true_values":    []string{"1", "true"},
			"force_case_folded":    true,
			// PARSED OUT OF applyTunnelOpts, not listed here. Review B-M6:
			// a hand-written list cannot establish "exactly" — a SIXTH case
			// added to that switch would be accepted by a Go peer and refused
			// by a Rust one with nothing failing on either side, which is the
			// divergence this contract exists to prevent. The sites are case
			// labels in one switch, so the source is the only list that cannot
			// drift from itself. Same rule as `registrarsFromSource` in
			// persist_registry_vectors_test.go.
			"option_keys": tunnelOptionKeysFromSource(),
			// THE RUNNING PROBE'S ARGV, per platform, from the reference's own
			// map. Review B-M8: the port omitted `/NH` on the Windows arm and
			// ignored the exit status there, and nothing on either side carried
			// the argv — so a Mac could not see either. Windows BEHAVIOUR stays
			// unverified (no host), which is why what is pinned is the argv and
			// the status rule rather than an observed answer.
			"chrome_running_probe":                 tunnel.ChromeRunningProbe,
			"chrome_running_false_on_nonzero_exit": true,
			// EVERY BYTE Go's hex error gives NO quoted character to, measured
			// over all 256 rather than sampled. `%#U` appends ` 'c'` only when
			// strconv.IsPrint says the rune is printable, and a port that
			// appended it always differed for exactly these — and injected raw
			// control bytes into console output. Emitted as NUMBERS because a
			// string cannot carry them: json.Marshal replaces invalid UTF-8
			// with U+FFFD.
			"hex_unquoted_bytes": hexUnquotedBytes(),
			"profile_modes":      []string{"auto", "real", "temp"},
			"default_mode":       string(tunnel.ProfileModeAuto),
			"revert_reply":       "Profile reverted from backups",
			"deploy_is_ported":   false,
			"revert_is_ported":   false,
			// READ FROM THE IMPLEMENTATION, not typed out: it belongs to the
			// Chrome work, which no second core carries, so it is pinned AHEAD of
			// that port rather than being something to satisfy today. The note
			// says which class each constant is in.
			"default_profile_name": tunnel.DefaultProfileName,
			// REVERT'S HOST READ, and it happens BEFORE the options are parsed —
			// see `verb_order`, which is where that order is pinned and why.
			"user_data_dir_error_prefix": "Chrome user data dir: ",
			"user_data_not_found":        "Chrome user data not found at <path>",
			// WHAT A SECOND IMPLEMENTATION ANSWERS for the work it cannot do.
			//
			// ONE SENTENCE PER VERB, because one shared sentence lied about
			// both. It said "tunnel.DeployWithOptions AND RevertProfile edit
			// Chrome's Secure Preferences AND install an Isolated Web App",
			// attributing both verbs' work to both functions. RevertProfile
			// installs nothing — read at pkg/tunnel/profile_install.go:162 it
			// restores Preferences and Secure Preferences from their .bak files
			// and removes the backups. An operator running `tunnel revert` was
			// told the verb they just invoked installs an Isolated Web App, in
			// the text whose only job is to be honest about what is missing.
			// Found by review 2026-11-28.
			//
			// NO LINE COUNT IN EITHER. They said "1,339 lines of pkg/tunnel",
			// and this branch's own StatusText extraction made that 1,363 — a
			// number falsified by the change that shipped it. The magnitude is
			// carried by naming the work; the count is in the ledger, dated.
			"second_impl_refusal_prefix": "tunnel <verb>: ",
			// NAMING ALL THREE MODES AND THE BROWSER LAUNCH. Review B-M10: the
			// old text said "edits Chrome's Secure Preferences", which is
			// `real`'s path only — in `temp` the reference calls
			// EnableIWADevMode, which edits `Local State` in a throwaway
			// profile (pkg/tunnel/chrome.go:74) — and NEITHER refusal mentioned
			// that DeployWithOptions ends in LaunchChromeWithIWA, i.e. it
			// STARTS A BROWSER. That is the most consequential thing an
			// operator is not getting and the largest footprint on the host; a
			// refusal that undersells the work makes --via look optional.
			"deploy_not_carried": "this core parses the arguments but does not carry the Chrome " +
				"work — tunnel.DeployWithOptions enables Chrome's IWA developer mode (Local " +
				"State in `temp`, Secure Preferences with a recomputed MAC in `real`), " +
				"installs an Isolated Web App and LAUNCHES THE BROWSER. Run it from a peer " +
				"that has it (--via).",
			"revert_not_carried": "this core parses the arguments but does not carry the Chrome " +
				"work — tunnel.RevertProfile restores Preferences and Secure Preferences from " +
				"their backups and removes them. Run it from a peer that has it (--via).",
		},
		Verbs:     verbs,
		Options:   opts,
		Modes:     modes,
		ChromeBin: chromeBin,
		UserData:  userData,
		Status:    status,
		Order:     order,
	}
}

func TestTunnelVectorsFileIsCurrent(t *testing.T) {
	enc, err := json.MarshalIndent(buildTunnelVectors(), "", "  ")
	if err != nil {
		t.Fatalf("encoding the tunnel vectors: %v", err)
	}
	enc = append(enc, '\n')

	if *updateTunnelVectors {
		if err := os.MkdirAll(filepath.Dir(tunnelVectorsPath), 0o755); err != nil {
			t.Fatalf("mkdir testdata: %v", err)
		}
		if err := os.WriteFile(tunnelVectorsPath, enc, 0o644); err != nil {
			t.Fatalf("writing the tunnel vectors: %v", err)
		}
		t.Logf("wrote %s (%d bytes); now: cp %s %s",
			tunnelVectorsPath, len(enc), tunnelVectorsPath, tunnelVectorsRustCopy)
		return
	}

	have, err := os.ReadFile(tunnelVectorsPath)
	if err != nil {
		t.Fatalf("reading %s: %v — regenerate with -update-tunnel", tunnelVectorsPath, err)
	}
	if !bytes.Equal(have, enc) {
		t.Errorf("%s is stale. Regenerate with: go test ./pkg/command/ -run TestTunnelVectorsFileIsCurrent -update-tunnel",
			tunnelVectorsPath)
	}
}

// AND THIS IMPLEMENTATION SATISFIES THEM, which is the half that makes the file
// a contract rather than a snapshot.
//
// The verbs and the options are driven through the REAL code — `applyTunnelOpts`
// and `TunnelCommand.Execute` — so a vectors file that drifted from either would
// fail here before the Rust side ever read it.
func TestTheTunnelVectorsAreSatisfiedByThisImplementation(t *testing.T) {
	vf := buildTunnelVectors()

	for _, v := range vf.Options {
		var got tunnel.InstallOptions
		err := applyTunnelOpts(&got, v.Tokens)
		if v.Err != "" {
			if err == nil {
				t.Errorf("options %v: wanted %q, got no error", v.Tokens, v.Err)
			} else if err.Error() != v.Err {
				t.Errorf("options %v: error is %q, the file says %q. %s",
					v.Tokens, err, v.Err, v.Why)
			}
			continue
		}
		if err != nil {
			t.Errorf("options %v: unexpected error %v", v.Tokens, err)
			continue
		}
		if got.ProfileName != v.ProfileName {
			t.Errorf("options %v: profile %q, file says %q", v.Tokens, got.ProfileName, v.ProfileName)
		}
		if h := hex.EncodeToString(got.Hash.Seed); h != v.SeedHex {
			t.Errorf("options %v: seed %q, file says %q. %s", v.Tokens, h, v.SeedHex, v.Why)
		}
		if got.Hash.DeviceID != v.DeviceID {
			t.Errorf("options %v: sid %q, file says %q", v.Tokens, got.Hash.DeviceID, v.DeviceID)
		}
		if got.BackupExt != v.BackupExt {
			t.Errorf("options %v: backupext %q, file says %q", v.Tokens, got.BackupExt, v.BackupExt)
		}
		if got.Force != v.Force {
			t.Errorf("options %v: force %v, file says %v. %s", v.Tokens, got.Force, v.Force, v.Why)
		}
	}

	for _, m := range vf.Modes {
		got, err := tunnel.ParseProfileMode(m.In)
		if m.Err != "" {
			if err == nil || err.Error() != m.Err {
				t.Errorf("mode %q: error is %v, the file says %q. %s", m.In, err, m.Err, m.Why)
			}
			continue
		}
		if err != nil {
			t.Errorf("mode %q: unexpected error %v", m.In, err)
			continue
		}
		if string(got) != m.Mode {
			t.Errorf("mode %q resolved to %q, the file says %q. %s", m.In, got, m.Mode, m.Why)
		}
	}

	// THE VERBS, through the real Execute. Only the lines that cannot reach the
	// host are driven here: a `deploy` with a legal payload would try to find
	// Chrome, and a test that depends on whether this machine has Chrome
	// installed is a test that reports the machine.
	c := NewTunnelCommand()
	for _, v := range vf.Verbs {
		_, err := c.Execute(t.Context(), v.Args)
		if err == nil {
			t.Errorf("tunnel %q returned no error; the file says %q", v.Args, v.Err)
			continue
		}
		if err.Error() != v.Err {
			t.Errorf("tunnel %q: error is %q, the file says %q. %s", v.Args, err, v.Err, v.Why)
		}
	}

	// THE STATUS LINES ARE DRIVEN THROUGH THE RENDERER, not transcribed.
	//
	// They WERE transcribed, and that is the defect this drives out: `Status()`
	// reads the host (FindChrome, IsChromeRunning, FindChromeUserDataDir) and
	// cannot be called from a test without reporting the machine — so four
	// renderings sat in this file as my reading of the code, with nothing able
	// to disagree. `tunnel.StatusText` is the pure half now, and `Status()`
	// calls it, so the file and the implementation cannot drift.
	for _, v := range vf.Status {
		got := tunnel.StatusText(v.ChromePath, v.ChromeRunning, v.UserDataPath)
		if got != v.Text {
			t.Errorf("StatusText(%q, %v, %q) =\n%q\nthe file says\n%q\n%s",
				v.ChromePath, v.ChromeRunning, v.UserDataPath, got, v.Text, v.Why)
		}
	}

	// AND THE OPTION KEYS ARE THE ONES THE PARSER KNOWS, derived rather than
	// listed twice: a key in the constant with no arm would be a flag an
	// operator believes exists.
	keys, _ := vf.Constants["option_keys"].([]string)
	// THE EXACT TEXT THE FILE DECLARES, not a `contains "unknown option"`.
	// Review B-M12: the file carries `unknown_option` as a template, so a
	// substring search here was a looser check than the contract it is
	// checking, and a refusal that reworded everything AROUND those two words
	// would have passed.
	unknownOption, ok := vf.Constants["unknown_option"].(string)
	if !ok {
		t.Fatalf("unknown_option is not a string in the file")
	}
	for _, k := range keys {
		var o tunnel.InstallOptions
		err := applyTunnelOpts(&o, []string{k + "=x"})
		if err == nil {
			continue
		}
		if err.Error() == strings.ReplaceAll(unknownOption, "<key>", k) {
			t.Errorf("option_keys names %q and the parser does not know it: %v", k, err)
		}
	}
	// AND A KEY THE PARSER DOES NOT KNOW PRODUCES EXACTLY THAT TEXT, so the
	// comparison above is a real one rather than a string that never matches.
	{
		var o tunnel.InstallOptions
		err := applyTunnelOpts(&o, []string{"colour=x"})
		if err == nil {
			t.Fatal("an unlisted option key was accepted")
		}
		if want := strings.ReplaceAll(unknownOption, "<key>", "colour"); err.Error() != want {
			t.Errorf("an unknown key answers %q; the file declares %q, so the check above "+
				"would never match and option_keys would be unguarded", err, want)
		}
	}
	sorted := append([]string(nil), keys...)
	sort.Strings(sorted)
	if !sortedEqual(keys, sorted) {
		t.Errorf("option_keys is %v, which is not sorted; the order would then depend on who "+
			"typed it", keys)
	}
}

func sortedEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// THE PATH TABLES MATCH THIS PLATFORM'S OWN ANSWER, where it can be checked.
//
// The tables are data and travel for all three platforms; this asserts the one
// row belonging to the host, which is the only row whose expansion can be
// verified without being on the other platforms. `runtime.GOOS` is read
// DELIBERATELY and only here — the generator above reads nothing host-specific,
// which is what lets the file be identical everywhere.
func TestThisPlatformsChromePathsAreTheOnesTheFileCarries(t *testing.T) {
	vf := buildTunnelVectors()

	var row *tunnelPathVec
	for i := range vf.UserData {
		g := vf.UserData[i].GOOS
		if g == runtime.GOOS || (g == "linux" && runtime.GOOS != "windows" && runtime.GOOS != "darwin") {
			row = &vf.UserData[i]
			break
		}
	}
	if row == nil {
		t.Fatalf("the file carries no user-data row for %s", runtime.GOOS)
	}
	if len(row.Candidates) != 1 {
		t.Fatalf("%s has %d user-data candidates; the implementation has exactly one",
			runtime.GOOS, len(row.Candidates))
	}

	// Expand the row the way the implementation does, and compare against what
	// it would build — NOT against whether the directory exists, which is a fact
	// about this machine rather than about the code.
	home, herr := os.UserHomeDir()
	if herr != nil {
		t.Skipf("no home directory on this host, so the expansion cannot be compared: %v", herr)
	}
	want := strings.NewReplacer(
		"$HOME", home,
		"%LOCALAPPDATA%", os.Getenv("LOCALAPPDATA"),
	).Replace(row.Candidates[0])
	want = filepath.FromSlash(want)

	// FindChromeUserDataDir reports the path inside its error when the directory
	// is absent, which is how this can be checked on a host with no Chrome.
	got, err := tunnel.FindChromeUserDataDir()
	if err != nil {
		msg := err.Error()
		if !strings.Contains(msg, want) {
			t.Errorf("FindChromeUserDataDir looked at a path its error reports as %q; the "+
				"file's row expands to %q", msg, want)
		}
		return
	}
	if got != want {
		t.Errorf("FindChromeUserDataDir returned %q; the file's row expands to %q", got, want)
	}
}

// hexUnquotedBytes is every byte value whose hex error carries NO quoted
// character, measured by asking Go rather than by reasoning about IsPrint.
//
// ALL 256, NOT A SAMPLE, because the rule is what a port needs and five
// examples are what it would guess from. Measured 2026-11-28: exactly 67 —
// 0x00-0x1F, 0x7F, 0x80-0xA0 and 0xAD.
func hexUnquotedBytes() []int {
	var out []int
	for b := 0; b < 256; b++ {
		// Paired with a legal digit so the fault is the byte and not the length.
		_, err := hex.DecodeString(string([]byte{byte(b), 'a'}))
		if err == nil {
			continue
		}
		if !strings.Contains(err.Error(), "'") {
			out = append(out, b)
		}
	}
	return out
}

// AND THE RULE HOLDS OVER EVERY BYTE, on both sides.
//
// The Rust port asserts the same list against its own `go_is_print_latin1`, so
// neither side can drift from Go's answer without the other noticing.
func TestTheHexQuotedCharacterRuleIsTheWholeByteRange(t *testing.T) {
	got := hexUnquotedBytes()
	if len(got) != 67 {
		t.Errorf("%d bytes carry no quoted character; measured 2026-11-28 it is 67. If Go's "+
			"strconv.IsPrint changed, re-measure and say so rather than widening this.", len(got))
	}
	// The ranges, named, so a reader does not have to decode 67 numbers.
	want := map[int]bool{}
	for b := 0x00; b <= 0x1F; b++ {
		want[b] = true
	}
	want[0x7F] = true
	for b := 0x80; b <= 0xA0; b++ {
		want[b] = true
	}
	want[0xAD] = true
	for _, b := range got {
		if !want[b] {
			t.Errorf("0x%02X carries no quoted character and is outside the measured ranges", b)
		}
		delete(want, b)
	}
	for b := range want {
		t.Errorf("0x%02X is in the measured ranges and DOES carry a quoted character", b)
	}
}

// thisPlatformsUserDataRow is the file's user-data row belonging to the host.
func thisPlatformsUserDataRow(t *testing.T, vf tunnelVectorFile) string {
	t.Helper()
	for _, r := range vf.UserData {
		if r.GOOS == runtime.GOOS ||
			(r.GOOS == "linux" && runtime.GOOS != "windows" && runtime.GOOS != "darwin") {
			if len(r.Candidates) != 1 {
				t.Fatalf("%s has %d user-data candidates; the implementation has one", r.GOOS,
					len(r.Candidates))
			}
			return r.Candidates[0]
		}
	}
	t.Fatalf("the file carries no user-data row for %s", runtime.GOOS)
	return ""
}

// REVERT READS THE HOST BEFORE IT READS THE OPTIONS, which `deploy` does the
// other way round.
//
// WHY THIS TEST EXISTS: the Rust port was written to `deploy`'s shape — parse
// everything, then refuse the work — and its module doc stated that order as the
// module's own decision, with a good reason attached. The reason was sound and
// the order was wrong: for `revert` the reference finds Chrome's user data
// FIRST, so `revert colour=blue` on a host without Chrome answers about the
// user data and never mentions the typo. A Go peer and a Rust peer gave
// different answers to the same line on the same host. Found by review
// 2026-11-28, and this is what makes it stay fixed.
//
// THE HOST IS FORCED RATHER THAN OBSERVED: HOME (and the Windows pair) point at
// an empty temp directory, so the answer is the same on every machine and this
// test measures the CODE rather than whether the developer has Chrome.
func TestRevertReadsTheHostBeforeTheOptions(t *testing.T) {
	vf := buildTunnelVectors()
	row := thisPlatformsUserDataRow(t, vf)

	empty := t.TempDir()
	t.Setenv("HOME", empty)
	t.Setenv("USERPROFILE", empty)
	t.Setenv("LOCALAPPDATA", empty)

	want := filepath.FromSlash(strings.NewReplacer(
		"$HOME", empty,
		"%LOCALAPPDATA%", empty,
	).Replace(row))

	prefix, _ := vf.Constants["user_data_dir_error_prefix"].(string)
	shape, _ := vf.Constants["user_data_not_found"].(string)
	wantErr := prefix + strings.Replace(shape, "<path>", want, 1)

	c := NewTunnelCommand()
	// EVERY ONE OF THESE HAS A SECOND FAULT IN IT, and the host fault must win
	// each time — otherwise the order is not what the file says.
	for _, line := range []string{
		"revert",
		"revert colour=blue",
		"revert seed=0aZ",
		"revert profile",
	} {
		_, err := c.Execute(t.Context(), line)
		if err == nil {
			t.Errorf("tunnel %q succeeded with no Chrome user data directory", line)
			continue
		}
		if err.Error() != wantErr {
			t.Errorf("tunnel %q answered\n  %q\nwant\n  %q\nIf the option fault won, the host "+
				"read no longer comes first and `verb_order` is stale.", line, err, wantErr)
		}
	}

	// AND WITH THE DIRECTORY PRESENT the options ARE parsed, which is the other
	// half of the order: the host read is first, not instead.
	present := filepath.Join(t.TempDir(), "ud")
	if err := os.MkdirAll(filepath.FromSlash(strings.NewReplacer(
		"$HOME", present, "%LOCALAPPDATA%", present,
	).Replace(row)), 0o755); err != nil {
		t.Fatalf("building a user data dir: %v", err)
	}
	t.Setenv("HOME", present)
	t.Setenv("USERPROFILE", present)
	t.Setenv("LOCALAPPDATA", present)

	if _, err := c.Execute(t.Context(), "revert colour=blue"); err == nil ||
		err.Error() != `unknown option "colour"` {
		t.Errorf("with the directory present, tunnel %q answered %v; the options must be parsed "+
			"once the host read succeeds", "revert colour=blue", err)
	}

	// AND THE SUCCESS REPLY, which is the only place it can be driven: the work
	// is a no-op on an empty profile directory and reports success.
	reply, _ := vf.Constants["revert_reply"].(string)
	got, err := c.Execute(t.Context(), "revert")
	if err != nil {
		t.Fatalf("revert on an empty user data dir: %v", err)
	}
	if got != reply {
		t.Errorf("revert replied %q; the file says %q", got, reply)
	}
}

// EVERY CONSTANT THE FILE CALLS NORMATIVE IS DRIVEN THROUGH THE REFERENCE HERE.
//
// WHY: the note claimed "an implementation is correct when …" over twenty
// constants, and a review on 2026-11-28 counted that 13 of them were read by
// NOTHING on either side — templates with placeholders, three booleans and two
// string lists that no test ever compared against behaviour. A constant nobody
// checks is not normative, it is a comment in a JSON file, and a port that got
// one wrong would ship green.
//
// THE FIVE THAT ARE NOT HERE belong to the OTHER side and are asserted in
// `core-rs/tests/tunnel.rs` and `core-rs/tests/tunnel_host.rs`:
// `deploy_is_ported`, `revert_is_ported`, `second_impl_refusal_prefix`,
// `deploy_not_carried` and `revert_not_carried` describe what a core WITHOUT
// the Chrome work does, which this reference is not.
// `TestEveryConstantInTheFileIsReadBySomething` is what keeps that from
// becoming an excuse.
//
// THE NAME WAS STALE: this paragraph said `second_impl_refusal`, and the
// constant was split into `second_impl_refusal_prefix` plus the two
// `*_not_carried` texts by the commit that wrote the refusals (review B-M11).
// A reader greps for the name they are given, finds nothing, and concludes the
// exception is gone.
func TestEveryNormativeConstantIsDrivenThroughTheReference(t *testing.T) {
	vf := buildTunnelVectors()
	c := NewTunnelCommand()
	str := func(k string) string {
		v, ok := vf.Constants[k].(string)
		if !ok {
			t.Fatalf("%s is not a string in the file", k)
		}
		return v
	}
	list := func(k string) []string {
		v, ok := vf.Constants[k].([]string)
		if !ok {
			t.Fatalf("%s is not a string list in the file", k)
		}
		return v
	}

	// THE THREE TEMPLATES, each with its placeholder filled the way an operator
	// would provoke it.
	if _, err := c.Execute(t.Context(), "frobnicate"); err == nil ||
		err.Error() != strings.Replace(str("unknown_subcommand"), "<verb>", "frobnicate", 1) {
		t.Errorf("the unknown_subcommand template does not describe %v", err)
	}
	var o tunnel.InstallOptions
	if err := applyTunnelOpts(&o, []string{"profile"}); err == nil ||
		err.Error() != strings.Replace(str("bad_option"), "<token>", "profile", 1) {
		t.Errorf("the bad_option template does not describe %v", err)
	}
	if err := applyTunnelOpts(&o, []string{"colour=blue"}); err == nil ||
		err.Error() != strings.Replace(str("unknown_option"), "<key>", "colour", 1) {
		t.Errorf("the unknown_option template does not describe %v", err)
	}

	// THE VERBS ARE CASE-SENSITIVE, over every verb rather than the one the
	// `verbs` table happens to carry.
	if vf.Constants["verbs_case_sensitive"] != true {
		t.Fatal("verbs_case_sensitive is not true; this test asserts the opposite")
	}
	for _, v := range vf.Order {
		up := strings.ToUpper(v.Verb)
		_, err := c.Execute(t.Context(), up)
		if err == nil || err.Error() !=
			strings.Replace(str("unknown_subcommand"), "<verb>", up, 1) {
			t.Errorf("tunnel %q answered %v; an upper-case verb must be unknown", up, err)
		}
	}

	// THE MODES ARE CASE-SENSITIVE, and each legal one resolves to itself.
	if vf.Constants["modes_case_sensitive"] != true {
		t.Fatal("modes_case_sensitive is not true; this test asserts the opposite")
	}
	for _, m := range list("profile_modes") {
		got, err := tunnel.ParseProfileMode(m)
		if err != nil || string(got) != m {
			t.Errorf("profile_modes lists %q, which resolved to %q / %v", m, got, err)
		}
		title := strings.ToUpper(m[:1]) + m[1:]
		if _, err := tunnel.ParseProfileMode(title); err == nil {
			t.Errorf("%q was accepted, so the modes are not case-sensitive after all", title)
		}
	}
	if got, err := tunnel.ParseProfileMode(""); err != nil || string(got) != str("default_mode") {
		t.Errorf("an absent mode resolved to %q / %v; the file says %q", got, err,
			str("default_mode"))
	}

	// FORCE'S TRUTHINESS, derived from the two constants that describe it rather
	// than from a handful of example rows.
	folded := vf.Constants["force_case_folded"] == true
	for _, v := range list("force_true_values") {
		variants := []string{v}
		if folded {
			variants = append(variants, strings.ToUpper(v), strings.Title(v)) //nolint:staticcheck
		}
		for _, variant := range variants {
			var opt tunnel.InstallOptions
			if err := applyTunnelOpts(&opt, []string{"force=" + variant}); err != nil {
				t.Errorf("force=%s: %v", variant, err)
				continue
			}
			if !opt.Force {
				t.Errorf("force=%s is false; force_true_values lists %q and force_case_folded "+
					"is %v", variant, v, folded)
			}
		}
	}
	// AND NOTHING ELSE IS TRUE. "yes" and "on" are the two a reasonable person
	// would expect to work, and accepting either would force an install the
	// operator did not ask to force.
	for _, v := range []string{"yes", "on", "2", "y", "enable", ""} {
		var opt tunnel.InstallOptions
		if err := applyTunnelOpts(&opt, []string{"force=" + v}); err != nil {
			t.Errorf("force=%s: %v", v, err)
			continue
		}
		if opt.Force {
			t.Errorf("force=%q is TRUE and is not in force_true_values %v", v,
				list("force_true_values"))
		}
	}

	// THE DEFAULT PROFILE NAME IS THE IMPLEMENTATION'S OWN, read rather than
	// typed. It belongs to the unported Chrome work, so the tie is that a change
	// in `pkg/tunnel` makes the file stale — not that a second core exhibits it.
	if str("default_profile_name") != tunnel.DefaultProfileName {
		t.Errorf("default_profile_name is %q, the implementation says %q",
			str("default_profile_name"), tunnel.DefaultProfileName)
	}
}

// AND NO CONSTANT IS READ BY NOTHING, which is the guard that found the gap.
//
// THIS IS THE META-CHECK. Thirteen constants sat in the file under the word
// NORMATIVE with no reader on either side; the sentence was doing the work a
// test should have been doing. This looks for each constant's name in the two
// files that READ the vectors — this file's test half and the crate's test —
// and fails on one nobody consults. A new constant now arrives with its
// assertion or not at all.
//
// THE GENERATOR'S HALF IS EXCLUDED on purpose: it WRITES every name, so
// searching the whole file would make this pass by construction, which is the
// shape of guard this branch keeps removing.
func TestEveryConstantInTheFileIsReadBySomething(t *testing.T) {
	const self = "tunnel_vectors_test.go"
	raw, err := os.ReadFile(self)
	if err != nil {
		t.Fatalf("reading %s: %v", self, err)
	}
	cut := bytes.Index(raw, []byte("func TestTunnelVectorsFileIsCurrent"))
	if cut < 0 {
		t.Fatalf("%s has no test half to look in", self)
	}
	readers := string(raw[cut:])

	// BOTH crate test files: the host-dependent half lives in its own binary
	// because those tests mutate the process environment, and a constant only it
	// reads is read all the same.
	for _, rustTest := range []string{
		"../../core-rs/tests/tunnel.rs",
		"../../core-rs/tests/tunnel_host.rs",
	} {
		rb, err := os.ReadFile(rustTest)
		if err != nil {
			t.Fatalf("reading %s: %v — the crate's tests are half of what reads these",
				rustTest, err)
		}
		readers += string(rb)
	}

	var orphans []string
	for k := range buildTunnelVectors().Constants {
		if !strings.Contains(readers, `"`+k+`"`) {
			orphans = append(orphans, k)
		}
	}
	sort.Strings(orphans)
	if len(orphans) > 0 {
		t.Errorf("the file calls these constants normative and NOTHING reads them: %v\n"+
			"Assert each against behaviour on the Go side, on the Rust side, or move it out of "+
			"`constants` into the note's prose. A constant nobody checks is a comment in a JSON "+
			"file, and a port that got one wrong would ship green.", orphans)
	}
}
