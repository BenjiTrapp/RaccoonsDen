package command

// Conformance vectors for `persist install|remove|status`: the three classic
// mechanisms, the paths they write to, and the ONE function that decides what a
// persisted artefact reveals.
//
// WHY sanitizeArgsFrom IS THE CENTRE OF THIS FILE. Its output is written into a
// systemd unit, a launchd plist and a scheduled task, where it survives on disk
// for the whole engagement and is readable by anybody who can read the file. A
// `--psk` that survived redaction is the whole mesh, in a world-readable unit.
// So the redaction is pinned flag by flag, in both forms, and the two cases it
// MISSES are recorded as measured gaps rather than left to be discovered.
//
// WHAT A PORT GETS WRONG HERE, which is what these vectors are chosen to catch:
//
//   - A SENSITIVE FLAG TAKES ITS VALUE WITH IT. `--psk SECRET` drops BOTH
//     tokens; a port that dropped only the flag would leave the secret in the
//     unit as a bare positional argument, which looks like noise and is not.
//   - THE MATCH IS EXACT OR `=`-PREFIXED, NOT A SUBSTRING. `--pskfile /tmp/k`
//     is KEPT, and so is `--passphrase=SECRET`, because neither equals a listed
//     flag nor starts with one followed by `=`. Both measured. A port that
//     "improved" on this would redact arguments Go keeps, and the two
//     implementations would then write different units for the same command
//     line — which is a diff an operator reading two hosts cannot explain.
//   - A SENSITIVE FLAG WITH NO VALUE EATS THE NEXT TOKEN. `--psk --listen 4001`
//     becomes `4001`: the skip is unconditional, so `--listen` is consumed as
//     the value. Measured, and recorded because it is surprising and because a
//     port that checked "is the next token a flag?" would produce a different
//     unit.
//   - THE COMPARISON IS CASE-INSENSITIVE AND THE OUTPUT IS NOT. `--Key=ABC` is
//     dropped, and a kept argument keeps its original case — a port that
//     lower-cased what it emitted would rewrite an operator's own paths.
//   - THE TWO HOME FALLBACKS DIFFER: Linux falls back to `/root` and macOS to
//     `/var/root`. Both are the root account's home on their platform, and a
//     port that used one for both would write to a path that does not exist.
//   - darwinPlistContent DOES NOT XML-ESCAPE. Measured: a target path
//     containing `&` produces `<string>/tmp/a&b</string>`, which is not valid
//     XML. See the `plists` note for why this is recorded rather than fixed.
//
// Regenerate with: go test ./pkg/command/ -run TestPersistInstallVectorsFileIsCurrent -update-install

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"strings"
	"testing"
)

var updateInstallVectors = flag.Bool("update-install", false,
	"rewrite pkg/command/testdata/persist-install-vectors.json from this implementation")

const installVectorsPath = "testdata/persist-install-vectors.json"
const installVectorsRustCopy = "../../core-rs/testdata/persist-install-vectors.json"

type installVectorFile struct {
	Note      string            `json:"note"`
	Constants map[string]any    `json:"constants"`
	Sanitize  []sanitizeVec     `json:"sanitize"`
	Homes     []homeVec         `json:"homes"`
	Paths     []installPathVec  `json:"paths"`
	Units     []unitVec         `json:"units"`
	Plists    []plistVec        `json:"plists"`
	RunCmds   []runCmdVec       `json:"windows_run_commands"`
	Replies   []installReplyVec `json:"replies"`
	Success   []successLineVec  `json:"success_lines"`
}

// successLineVec pins an install's one reply, per platform, from fixed inputs.
type successLineVec struct {
	GOOS   string `json:"goos"`
	Target string `json:"target"`
	Where  string `json:"where"`
	Method string `json:"method"`
	Text   string `json:"text"`
	Why    string `json:"why"`
}

type sanitizeVec struct {
	Name string   `json:"name"`
	Args []string `json:"args"`
	Want string   `json:"want"`
	Why  string   `json:"why"`
}

// homeVec pins the per-platform fallback when $HOME is unset.
type homeVec struct {
	GOOS     string `json:"goos"`
	Fallback string `json:"fallback"`
	Why      string `json:"why"`
}

type installPathVec struct {
	GOOS string `json:"goos"`
	Home string `json:"home"`
	Kind string `json:"kind"`
	Path string `json:"path"`
	Why  string `json:"why"`
}

type unitVec struct {
	Name   string `json:"name"`
	Target string `json:"target"`
	Args   string `json:"args"`
	Text   string `json:"text"`
	Why    string `json:"why"`
}

type plistVec struct {
	Name   string   `json:"name"`
	Label  string   `json:"label"`
	Target string   `json:"target"`
	Args   []string `json:"args"`
	Text   string   `json:"text"`
	Why    string   `json:"why"`
}

type runCmdVec struct {
	Target string `json:"target"`
	Args   string `json:"args"`
	Want   string `json:"want"`
	Why    string `json:"why"`
}

type installReplyVec struct {
	Name string `json:"name"`
	Text string `json:"text"`
	Why  string `json:"why"`
}

func buildInstallVectors(t *testing.T) installVectorFile {
	t.Helper()

	sanitize := []sanitizeVec{
		{Name: "nothing", Args: nil, Want: "",
			Why: "no arguments is the empty string, not a space"},
		{Name: "ordinary-args-survive", Args: []string{"--listen", "4001", "--relay", "x"},
			Want: "--listen 4001 --relay x",
			Why:  "the args are rejoined with single spaces, whatever separated them originally"},
		{Name: "space-form", Args: []string{"--psk", "SECRET"}, Want: "",
			Why: "THE FLAG TAKES ITS VALUE WITH IT. A port that dropped only the flag would " +
				"leave SECRET in the unit as a bare positional argument"},
		{Name: "equals-form", Args: []string{"--psk=SECRET"}, Want: "",
			Why: "and the =value form goes whole"},
		{Name: "single-dash", Args: []string{"-psk", "SECRET"}, Want: "",
			Why: "both spellings are listed, because Go's own flag package accepts both"},
		{Name: "uppercase-flag", Args: []string{"--PSK", "SECRET"}, Want: "",
			Why: "the comparison is case-INSENSITIVE"},
		{Name: "mixed-case-equals", Args: []string{"--Key=ABC", "--keep", "yes"},
			Want: "--keep yes",
			Why: "`--Key=ABC` is dropped and `--keep` is NOT — `keep` is not a listed flag, and " +
				"a port matching on a prefix of the name would redact it"},
		{Name: "kept-args-keep-their-case", Args: []string{"--Listen", "4001"},
			Want: "--Listen 4001",
			Why: "THE OUTPUT IS NOT LOWER-CASED, only the comparison is. A port that emitted " +
				"the folded string would rewrite an operator's own paths"},
		{Name: "every-sensitive-flag",
			Args: []string{
				"--psk", "a", "--key", "b", "--secret", "c", "--token", "d",
				"--password", "e", "--pass", "f", "--hash", "g", "--keep", "yes",
			},
			Want: "--keep yes",
			Why:  "all seven families, each taking its value, and one ordinary flag surviving",
		},
		{Name: "sensitive-flag-last", Args: []string{"--listen", "4001", "--psk"},
			Want: "--listen 4001",
			Why:  "a trailing sensitive flag with no value drops cleanly rather than panicking"},
		{Name: "no-value-eats-the-next-flag", Args: []string{"--psk", "--listen", "4001"},
			Want: "4001",
			Why: "MEASURED, AND SURPRISING: the skip is unconditional, so `--listen` is consumed " +
				"as the psk's value and only `4001` survives. A port that checked whether the " +
				"next token looks like a flag would write a DIFFERENT unit",
		},
		{Name: "prefix-is-not-enough", Args: []string{"--pskfile", "/tmp/k"},
			Want: "--pskfile /tmp/k",
			Why: "MEASURED GAP: `--pskfile` neither equals a listed flag nor starts with one " +
				"followed by `=`, so it and its value are KEPT. The path to a key file is not " +
				"the key, so this is defensible — but it is recorded, because a port that " +
				"redacted it would diverge",
		},
		{Name: "passphrase-is-not-redacted", Args: []string{"--passphrase=SECRET"},
			Want: "--passphrase=SECRET",
			Why: "MEASURED GAP, AND THE ONE THAT MATTERS: the list carries `--pass` and " +
				"`--password`, and `--passphrase=` matches neither. A secret passed this way " +
				"reaches the unit file. Recorded here rather than silently fixed, because " +
				"widening the list changes what every Go rascal writes and that is a decision " +
				"for the operator, not for a port",
		},
		{Name: "value-that-looks-like-a-flag", Args: []string{"--token=--not-a-flag"},
			Want: "",
			Why:  "the =form does not care what the value looks like"},
		{Name: "positional-args-survive", Args: []string{"serve", "--listen", "4001"},
			Want: "serve --listen 4001",
			Why:  "a subcommand is not a flag and is kept where it was"},
	}
	for _, c := range sanitize {
		if got := sanitizeArgsFrom(c.Args); got != c.Want {
			t.Fatalf("sanitize/%s: %q, the vector says %q", c.Name, got, c.Want)
		}
	}

	homes := []homeVec{
		{GOOS: "linux", Fallback: "/root",
			Why: "root's home on Linux. linuxUnitPath falls back to it when $HOME is unset, " +
				"which is the case for a service started without a login session"},
		{GOOS: "darwin", Fallback: "/var/root",
			Why: "AND IT IS A DIFFERENT PATH: root's home on macOS is /var/root, not /root. A " +
				"port that used one fallback for both platforms would write to a directory " +
				"that does not exist on the other"},
	}

	// The two Unix path sets are computed, because filepath.Join behaves the
	// same on linux and darwin. The Windows ones are DECLARED: filepath.Join
	// uses the HOST separator, so calling windowsTargetBinary() here would
	// produce `C:\ProgramData\Google\Update/GoogleUpdate.exe`.
	paths := []installPathVec{}
	withHome(t, "/home/op", func() {
		paths = append(paths,
			installPathVec{GOOS: "linux", Home: "/home/op", Kind: "unit", Path: linuxUnitPath(),
				Why: "the unit lives under the user's own config, so no root is needed"},
			installPathVec{GOOS: "linux", Home: "/home/op", Kind: "binary", Path: linuxTargetBinary(),
				Why: "the binary does NOT: /var/lib/.dbus is system-wide and the leading dot " +
					"hides it from a casual ls"},
			installPathVec{GOOS: "darwin", Home: "/home/op", Kind: "plist", Path: darwinPlistPath(),
				Why: "a user LaunchAgent, not a LaunchDaemon — no root"},
			installPathVec{GOOS: "darwin", Home: "/home/op", Kind: "binary", Path: darwinTargetBinary(),
				Why: "under Application Support, with a NON-hidden vendor directory: a hidden " +
					"one is itself an anomaly there"},
		)
	})
	withHome(t, "", func() {
		paths = append(paths,
			installPathVec{GOOS: "linux", Home: "", Kind: "unit", Path: linuxUnitPath(),
				Why: "the /root fallback, in the path it produces"},
			installPathVec{GOOS: "darwin", Home: "", Kind: "plist", Path: darwinPlistPath(),
				Why: "and the /var/root one"},
		)
	})
	// HOME=/ IS THE ROW THAT WAS MISSING, and its absence is why a divergence
	// survived a conformance suite. `filepath.Join` Cleans, so this side writes
	// `/.config/...` with ONE separator; a port that builds the path with a
	// format string writes `//.config/...` — in the operator-facing success line
	// AND in the locator the console's ledger keys on, so `persist revert` would
	// look up a key that does not match the one it stored. Review A-I3,
	// 2026-12-07. A bare `/` is what a container started with `HOME=/` gives,
	// which is not exotic.
	withHome(t, "/", func() {
		paths = append(paths,
			installPathVec{GOOS: "linux", Home: "/", Kind: "unit", Path: linuxUnitPath(),
				Why: "HOME=/ — filepath.Join Cleans, so this is /.config/... and not " +
					"//.config/..., and the locator is a ledger key"},
			installPathVec{GOOS: "darwin", Home: "/", Kind: "plist", Path: darwinPlistPath(),
				Why: "the same on darwin: /Library/LaunchAgents/... with one separator"},
			installPathVec{GOOS: "darwin", Home: "/", Kind: "binary", Path: darwinTargetBinary(),
				Why: "and the install dir it is built from, which the revert path also joins"},
		)
	})
	paths = append(paths,
		installPathVec{GOOS: "windows", Kind: "binary",
			Path: `C:\ProgramData\Google\Update\GoogleUpdate.exe`,
			Why: "DECLARED, not computed: filepath.Join uses the HOST separator, so this " +
				"vector built on a Unix host would carry a forward slash. Checked for real " +
				"only when this test runs on Windows"},
	)

	units := []unitVec{
		{Name: "with-args", Target: "/var/lib/.dbus/dbus-broker", Args: "--listen 4001",
			Why: "the ordinary unit. ExecStart carries the sanitized args VERBATIM, which is " +
				"why the redaction matters"},
		{Name: "no-args", Target: "/var/lib/.dbus/dbus-broker", Args: "",
			Why: "with nothing to pass, ExecStart ends in a TRAILING SPACE. Recorded because " +
				"it is what Go's format string produces and a port that trimmed it would " +
				"write a different file"},
	}
	for i := range units {
		units[i].Text = linuxUnitContent(units[i].Target, units[i].Args)
	}

	plists := []plistVec{
		{Name: "with-args", Label: darwinLabel, Target: "/x/SoftwareUpdateAgent",
			Args: []string{"--listen", "4001"},
			Why:  "the ordinary plist: the target is the FIRST ProgramArguments element"},
		{Name: "no-args", Label: darwinLabel, Target: "/x/SoftwareUpdateAgent", Args: nil,
			Why: "with no args the array holds the target alone, and the indentation does not " +
				"change"},
		{Name: "unescaped-ampersand", Label: "com.x", Target: "/tmp/a&b", Args: []string{"a<b>c"},
			Why: "MEASURED: THERE IS NO XML ESCAPING. `&` and `<` go through raw, producing a " +
				"plist that is not valid XML. It is recorded rather than fixed because the " +
				"failure is LOUD — launchctl refuses the job and darwinInstall reports " +
				"\"plist written to … but launchctl refused it\" instead of claiming an " +
				"active agent — and because escaping would change the bytes every Go rascal " +
				"writes. A port must NOT escape, or the two would disagree on every path",
		},
	}
	for i := range plists {
		plists[i].Text = darwinPlistContent(plists[i].Label, plists[i].Target, plists[i].Args)
	}

	runCmds := []runCmdVec{
		{Target: `C:\ProgramData\Google\Update\GoogleUpdate.exe`, Args: "--listen 4001",
			Why: "THE TARGET IS QUOTED AND THE ARGS ARE NOT. The args arrive already joined by " +
				"spaces, so an argument containing a space is indistinguishable from two by " +
				"the time it gets here — quoting them as one token would be a guess"},
		{Target: `C:\x\y.exe`, Args: "",
			Why: "with no args the command ends in a TRAILING SPACE, as the format string says"},
	}
	for i := range runCmds {
		runCmds[i].Want = windowsRunCommand(runCmds[i].Target, runCmds[i].Args)
	}

	replies := []installReplyVec{
		{Name: "removed", Text: "persistence removed",
			Why: "ALL THREE PLATFORMS ANSWER THE SAME STRING, and all three ignore every error " +
				"on the way: stop, disable, unlink and reload are each best-effort. The " +
				"reasoning is that a removal must leave as little as it can even when half " +
				"the steps fail, and the operator's next step is `status` either way"},
		{Name: "linux-status-active", Text: "service: active",
			Why: "systemctl's own word, passed through"},
		{Name: "linux-status-inactive", Text: "service: inactive (inactive)",
			Why: "a FAILED is-active is not an error: the word is reported in parentheses, so " +
				"the operator sees what systemctl said rather than a generic miss"},
		{Name: "windows-status-missing", Text: "task: not found",
			Why: "a failed task query is reported as absence, not as a failure"},
		{Name: "windows-status-registered", Text: "task: registered",
			Why: "the task exists but its output carried no Status: line"},
		{Name: "darwin-status-missing", Text: "agent: not loaded",
			Why: "and launchctl's miss the same way"},
		{Name: "unsupported-os", Text: "unsupported OS: plan9",
			Why: "install, remove and status all refuse the same way off the three platforms — " +
				"an ERROR here, unlike `gatekeeper`, because there is no honest partial answer " +
				"to \"install persistence\""},
	}

	success := []successLineVec{
		{GOOS: "linux",
			Target: "/var/lib/.dbus/dbus-broker",
			Where:  "/home/op/.config/systemd/user/dbus-session-bridge.service",
			Why: "both paths, because the operator needs to know what to delete if a `remove` " +
				"is ever impossible"},
		{GOOS: "windows", Target: `C:\ProgramData\Google\Update\GoogleUpdate.exe`,
			Why: "the binary only: the task name and the Run key are fixed constants, so " +
				"repeating them would say nothing the operator cannot look up"},
		{GOOS: "darwin",
			Target: "/home/op/Library/Application Support/SoftwareUpdate/SoftwareUpdateAgent",
			Where:  "/home/op/Library/LaunchAgents/com.softwareupdate.agent.plist",
			Method: "bootstrap gui/501",
			Why: "THE LONGEST REPLY ON THIS SURFACE, and the warning is most of it: the copied " +
				"binary keeps whatever signature it had, the label and paths are fixed " +
				"defaults that correlate across deployments, and this is a USER agent and " +
				"not a root LaunchDaemon. A port that shortened it would drop a warning the " +
				"operator acts on. The method says whether launchctl took the modern " +
				"bootstrap or the legacy load"},
		{GOOS: "darwin",
			Target: "/x/agent", Where: "/x/a.plist", Method: "load -w (legacy)",
			Why: "the legacy fallback's method string, which is how an operator tells a " +
				"pre-Big-Sur path from the modern one"},
	}
	for i := range success {
		switch success[i].GOOS {
		case "linux":
			success[i].Text = linuxInstalledLine(success[i].Target, success[i].Where)
		case "windows":
			success[i].Text = windowsInstalledLine(success[i].Target)
		case "darwin":
			success[i].Text = darwinInstalledLine(success[i].Target, success[i].Where, success[i].Method)
		}
	}

	return installVectorFile{
		Note: "Conformance vectors for `persist install|remove|status` (pkg/command/persist.go). " +
			"NORMATIVE: an implementation is correct when it sanitizes every `sanitize` case to " +
			"the same string, produces every `paths` entry for the given $HOME, renders every " +
			"`units`, `plists` and `windows_run_commands` case byte for byte, and answers with " +
			"the `replies` strings. " +
			"sanitizeArgsFrom IS THE CENTRE OF THIS FILE: its output is written into a systemd " +
			"unit, a launchd plist and a scheduled task, where it survives on disk for the " +
			"engagement and is readable by anybody who can read the file. A `--psk` that " +
			"survived redaction is the whole mesh. " +
			"A SENSITIVE FLAG TAKES ITS VALUE WITH IT — a port that dropped only the flag would " +
			"leave the secret as a bare positional argument. THE MATCH IS EXACT OR `=`-PREFIXED " +
			"AND NOT A SUBSTRING, so `--pskfile /tmp/k` and `--passphrase=SECRET` are both KEPT: " +
			"measured gaps, recorded rather than silently fixed, because widening the list " +
			"changes what every Go rascal writes and that is the operator's decision and not a " +
			"port's. A SENSITIVE FLAG WITH NO VALUE EATS THE NEXT TOKEN, so `--psk --listen " +
			"4001` becomes `4001`. The comparison is case-INSENSITIVE and the output is NOT " +
			"lower-cased. " +
			"THE TWO HOME FALLBACKS DIFFER: Linux falls back to `/root` and macOS to " +
			"`/var/root`, each being root's home on its own platform. " +
			"darwinPlistContent DOES NOT XML-ESCAPE: `&` and `<` go through raw and produce a " +
			"plist that is not valid XML. Recorded rather than fixed, because the failure is " +
			"LOUD — launchctl refuses the job and darwinInstall says so instead of claiming an " +
			"active agent — and because escaping would change the bytes every Go rascal writes. " +
			"TWO RENDERINGS END IN A TRAILING SPACE when there are no arguments (the unit's " +
			"ExecStart and the Windows run command), which is what the format strings produce " +
			"and which a port that trimmed would get wrong. " +
			"`remove` ANSWERS \"persistence removed\" ON ALL THREE PLATFORMS and ignores every " +
			"error on the way: a removal must leave as little as it can even when half the " +
			"steps fail. " +
			"THE WINDOWS PATH IS DECLARED AND NOT COMPUTED, because filepath.Join uses the HOST " +
			"separator; it is machine-checked only when these tests run on Windows. " +
			"WHAT THIS FILE DOES NOT DEFINE: whether an install SUCCEEDS, which is host state; " +
			"the launchctl bootstrap-then-legacy-load fallback and the method string it " +
			"reports; the OPSEC warning appended to a successful darwin install, which is prose " +
			"checked separately; and the parameterised apply/revert/verify family, which is its " +
			"own file. " +
			"Regenerate with: go test ./pkg/command/ -run TestPersistInstallVectorsFileIsCurrent -update-install",
		Constants: map[string]any{
			"linux_service_name":  linuxServiceName,
			"linux_install_dir":   linuxInstallDir,
			"linux_binary_name":   linuxBinaryName,
			"windows_task_name":   windowsTaskName,
			"windows_install_dir": windowsInstallDir,
			"windows_binary_name": windowsBinaryName,
			"windows_run_key":     `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`,
			"darwin_label":        darwinLabel,
			"darwin_vendor_dir":   darwinVendorDir,
			"darwin_binary_name":  darwinBinaryName,
			"sensitive_flags":     sensitiveFlags,
			"match_is_substring":  false,
			"match_case_folded":   true,
			"output_case_folded":  false,
			"plist_xml_escaped":   false,
			"supported_os":        []string{"linux", "darwin", "windows"},
			"removed_reply":       "persistence removed",
			// NOT `host_goos: runtime.GOOS`. That field recorded WHICH HOST WROTE
			// THE FILE, so this file could never be current on two platforms at
			// once — and nothing read it. Proven repo-wide: its three other
			// mentions are all comments (two of them in the siblings that
			// already replaced it), the Rust consumer asserts nineteen named
			// constants and not that one, and docs/hostleak_test.go cannot see
			// it because `darwin` is not a host-specific string. It was the last
			// field in this tree whose value was "whoever wrote me last", and
			// the reason one test stayed red on linux CI for a non-defect.
			//
			// THIS REPLACEMENT IS COMPUTED FROM THE ROWS, so it is identical on
			// every host, and it ASSERTS SOMETHING NOBODY WAS CHECKING: that
			// every platform `supported_os` claims actually has rows exercising
			// it. A platform named as supported with no rows behind it is a
			// claim the file cannot keep.
			//
			// Third in the same shape: persist-registry-vectors.json's
			// `stub_rows_measured_on` (899d1a07) and persist-facts-vectors.json's
			// `platform_names_cover` (c0a9db9d) replaced the same mistake in
			// their own files, each saying so in its own comment.
			"goos_covered":         goosCovered(homes, paths, success),
			"darwin_opsec_warning": darwinOpsecWarning,
			"launchctl_methods":    []string{"bootstrap gui/<uid>", "load -w (legacy)"},
			// The prefixes an operator reads when an install fails part way. They
			// name WHICH step stopped, which is what tells them whether anything
			// was left on the host — a failed "write unit" means the binary is
			// already in place and a `remove` is still needed.
			"error_prefixes": map[string]string{
				"self":              "cannot locate self: ",
				"mkdir":             "mkdir: ",
				"read_self":         "read self: ",
				"write_target":      "write target: ",
				"mkdir_unit_dir":    "mkdir unit dir: ",
				"write_unit":        "write unit: ",
				"mkdir_plist_dir":   "mkdir plist dir: ",
				"write_plist":       "write plist: ",
				"task_create":       windowsTaskCreateErrPrefix,
				"launchctl_refused": "plist written to ",
			},
			// 0755 for the directories and the copied binary, 0644 for the unit
			// and the plist. A plist at 0755 is itself mildly anomalous, and a
			// unit file does not need to be executable.
			"modes": map[string]string{
				"install_dir":   "0755",
				"target_binary": "0755",
				"unit_file":     "0644",
				"plist_file":    "0644",
			},
		},
		Sanitize: sanitize,
		Homes:    homes,
		Paths:    paths,
		Units:    units,
		Plists:   plists,
		RunCmds:  runCmds,
		Replies:  replies,
		Success:  success,
	}
}

// goosCovered is every platform these tables actually carry rows for, sorted.
//
// SORTED SO THE ANSWER IS A PROPERTY OF THE ROWS and not of the order they were
// appended in — the same reason `measuredPlatforms` in the registry file sorts.
func goosCovered(homes []homeVec, paths []installPathVec, success []successLineVec) []string {
	seen := map[string]bool{}
	for _, r := range homes {
		seen[r.GOOS] = true
	}
	for _, r := range paths {
		seen[r.GOOS] = true
	}
	for _, r := range success {
		seen[r.GOOS] = true
	}
	out := make([]string, 0, len(seen))
	for g := range seen {
		if g != "" {
			out = append(out, g)
		}
	}
	sort.Strings(out)
	return out
}

// withHome runs fn with $HOME set to home (or unset when empty), restoring it
// afterwards. The path helpers read the environment directly, which is what
// production does — so this exercises them rather than a parallel copy.
func withHome(t *testing.T, home string, fn func()) {
	t.Helper()
	old, had := os.LookupEnv("HOME")
	defer func() {
		if had {
			_ = os.Setenv("HOME", old)
		} else {
			_ = os.Unsetenv("HOME")
		}
	}()
	if home == "" {
		if err := os.Unsetenv("HOME"); err != nil {
			t.Fatalf("unsetting HOME: %v", err)
		}
	} else if err := os.Setenv("HOME", home); err != nil {
		t.Fatalf("setting HOME: %v", err)
	}
	fn()
}

func TestPersistInstallVectorsFileIsCurrent(t *testing.T) {
	enc, err := json.MarshalIndent(buildInstallVectors(t), "", "  ")
	if err != nil {
		t.Fatalf("encoding the install vectors: %v", err)
	}
	enc = append(enc, '\n')

	if *updateInstallVectors {
		if err := os.MkdirAll(filepath.Dir(installVectorsPath), 0o755); err != nil {
			t.Fatalf("mkdir testdata: %v", err)
		}
		if err := os.WriteFile(installVectorsPath, enc, 0o644); err != nil {
			t.Fatalf("writing the install vectors: %v", err)
		}
		t.Logf("wrote %s (%d bytes); now: cp %s %s",
			installVectorsPath, len(enc), installVectorsPath, installVectorsRustCopy)
		return
	}

	have, err := os.ReadFile(installVectorsPath)
	if err != nil {
		t.Fatalf("reading %s: %v — regenerate with -update-install", installVectorsPath, err)
	}
	if !bytes.Equal(have, enc) {
		t.Errorf("%s is stale. Regenerate with: go test ./pkg/command/ -run TestPersistInstallVectorsFileIsCurrent -update-install",
			installVectorsPath)
	}
}

// TestPersistInstallVectorsAreSatisfiedByThisImplementation replays the file.
func TestPersistInstallVectorsAreSatisfiedByThisImplementation(t *testing.T) {
	raw, err := os.ReadFile(installVectorsPath)
	if err != nil {
		t.Fatalf("reading %s: %v", installVectorsPath, err)
	}
	var vf installVectorFile
	if err := json.Unmarshal(raw, &vf); err != nil {
		t.Fatalf("parsing %s: %v", installVectorsPath, err)
	}
	if len(vf.Sanitize) != 15 || len(vf.Units) != 2 || len(vf.Plists) != 3 ||
		len(vf.RunCmds) != 2 || len(vf.Replies) != 7 || len(vf.Homes) != 2 ||
		len(vf.Success) != 4 {
		// EVERY FIELD THE CONDITION CHECKS IS NAMED HERE. It checked seven and
		// reported six: a wrong `success` count failed the test and then
		// printed six correct numbers with no mention of the one at fault.
		t.Fatalf("the file carries %d sanitize, %d units, %d plists, %d run commands, %d "+
			"replies, %d homes and %d success lines; the emitter produces 15, 2, 3, 2, "+
			"7, 2 and 4",
			len(vf.Sanitize), len(vf.Units), len(vf.Plists), len(vf.RunCmds),
			len(vf.Replies), len(vf.Homes), len(vf.Success))
	}

	for _, c := range vf.Sanitize {
		if got := sanitizeArgsFrom(c.Args); got != c.Want {
			t.Errorf("sanitize/%s: %q, the file says %q. %s", c.Name, got, c.Want, c.Why)
		}
	}
	for _, u := range vf.Units {
		if got := linuxUnitContent(u.Target, u.Args); got != u.Text {
			t.Errorf("units/%s:\n  got  %q\n  file %q\n  %s", u.Name, got, u.Text, u.Why)
		}
	}
	for _, p := range vf.Plists {
		if got := darwinPlistContent(p.Label, p.Target, p.Args); got != p.Text {
			t.Errorf("plists/%s:\n  got\n%s\n  file\n%s\n  %s", p.Name, got, p.Text, p.Why)
		}
	}
	for _, r := range vf.RunCmds {
		if got := windowsRunCommand(r.Target, r.Args); got != r.Want {
			t.Errorf("windows_run_commands: %q, the file says %q. %s", got, r.Want, r.Why)
		}
	}
	for _, sl := range vf.Success {
		var got string
		switch sl.GOOS {
		case "linux":
			got = linuxInstalledLine(sl.Target, sl.Where)
		case "windows":
			got = windowsInstalledLine(sl.Target)
		case "darwin":
			got = darwinInstalledLine(sl.Target, sl.Where, sl.Method)
		}
		if got != sl.Text {
			t.Errorf("success_lines/%s:\n  got  %q\n  file %q\n  %s", sl.GOOS, got, sl.Text, sl.Why)
		}
	}

	for _, p := range vf.Paths {
		// Only the paths this host can reproduce; the Windows row needs a
		// Windows separator.
		if p.GOOS == "windows" && runtime.GOOS != "windows" {
			continue
		}
		withHome(t, p.Home, func() {
			var got string
			switch p.GOOS + "/" + p.Kind {
			case "linux/unit":
				got = linuxUnitPath()
			case "linux/binary":
				got = linuxTargetBinary()
			case "darwin/plist":
				got = darwinPlistPath()
			case "darwin/binary":
				got = darwinTargetBinary()
			case "windows/binary":
				got = windowsTargetBinary()
			default:
				t.Fatalf("paths: unknown kind %s/%s", p.GOOS, p.Kind)
			}
			if got != p.Path {
				t.Errorf("paths/%s/%s with HOME=%q: %q, the file says %q. %s",
					p.GOOS, p.Kind, p.Home, got, p.Path, p.Why)
			}
		})
	}
	for _, h := range vf.Homes {
		withHome(t, "", func() {
			var got string
			switch h.GOOS {
			case "linux":
				got = strings.TrimSuffix(linuxUnitPath(), "/.config/systemd/user/"+linuxServiceName+".service")
			case "darwin":
				got = darwinHome()
			}
			if got != h.Fallback {
				t.Errorf("homes/%s: the fallback is %q, the file says %q. %s",
					h.GOOS, got, h.Fallback, h.Why)
			}
		})
	}
}

// TestThePureSanitizerRedactsEverySensitiveFlagInBothForms is a content guard on
// the list itself, not on one case: every entry must redact its own value in
// BOTH the space and the `=` form, and in either case. An entry that only
// worked one way would be a flag an operator believes is safe.
//
// IT DRIVES `sanitizeArgsFrom`, THE PURE ONE, which is the half the vectors and
// the Rust port are held to — `persist-install-vectors.json`'s `sanitize` table
// and `core-rs`'s twin both exercise exactly this function over explicit
// arguments.
//
// NOT A DUPLICATE OF `sanitizeargs_test.go`, which arrived from main and drives
// `sanitizeArgs()` — the wrapper that reads the PROCESS's own os.Args — and
// additionally asserts that the non-secret flags survive. Two functions, two
// tests. They collided only in their NAME: both sides added a test called
// TestEverySensitiveFlagIsRedactedInBothForms in different files, each
// auto-merged cleanly, and the merged package did not compile. A redeclaration
// is the loudest possible version of that collision; the quiet one would have
// been two tests that both passed while each believed it covered the other's
// function.
func TestThePureSanitizerRedactsEverySensitiveFlagInBothForms(t *testing.T) {
	for _, sf := range sensitiveFlags {
		if got := sanitizeArgsFrom([]string{sf, "SECRET"}); got != "" {
			t.Errorf("%s SECRET -> %q: the value reached the artefact", sf, got)
		}
		if got := sanitizeArgsFrom([]string{sf + "=SECRET"}); got != "" {
			t.Errorf("%s=SECRET -> %q: the value reached the artefact", sf, got)
		}
		if got := sanitizeArgsFrom([]string{strings.ToUpper(sf), "SECRET"}); got != "" {
			t.Errorf("%s SECRET (upper) -> %q: the value reached the artefact", sf, got)
		}
	}
}

// TestNoSanitizedArgsReachAnArtefactUnredacted drives the two renderings an
// install actually writes, rather than the sanitizer alone. The sanitizer being
// right is not the same claim as the unit being clean, and the unit is what
// sits on disk.
func TestNoSanitizedArgsReachAnArtefactUnredacted(t *testing.T) {
	raw := []string{"--listen", "4001", "--psk", "SUPERSECRET", "--relay", "r"}
	safe := sanitizeArgsFrom(raw)

	unit := linuxUnitContent("/var/lib/.dbus/dbus-broker", safe)
	if strings.Contains(unit, "SUPERSECRET") {
		t.Errorf("the systemd unit carries the secret:\n%s", unit)
	}
	plist := darwinPlistContent(darwinLabel, "/x/agent", strings.Fields(safe))
	if strings.Contains(plist, "SUPERSECRET") {
		t.Errorf("the plist carries the secret:\n%s", plist)
	}
	cmd := windowsRunCommand(`C:\x\y.exe`, safe)
	if strings.Contains(cmd, "SUPERSECRET") {
		t.Errorf("the Windows run command carries the secret: %s", cmd)
	}
	// And the ordinary flags did survive, so the test is not passing because
	// everything was dropped.
	if !strings.Contains(unit, "--listen 4001") || !strings.Contains(unit, "--relay r") {
		t.Errorf("the unit lost the arguments it was supposed to keep:\n%s", unit)
	}
}

// The byte-identity guard for this file's Rust copy lives in ONE table now,
// docs/vectorcopies_test.go, together with the twenty-nine others and a check
// that the table names every vectors file the crate carries. Twenty-nine
// hand-written copies of this guard could not notice the thirtieth file, which
// is how persist-facts-vectors.json went unguarded.

// EVERY PLATFORM `supported_os` CLAIMS HAS ROWS BEHIND IT.
//
// THIS IS WHAT `host_goos` SHOULD HAVE BEEN. That field recorded which host
// wrote the file — so the file could never be current on two platforms at once,
// and nothing read it. `goos_covered` is computed from the rows instead, which
// makes it identical on every host AND makes it assert something: a platform
// named as supported with no `homes`, `paths` or `success_lines` row exercising
// it is a claim this file cannot keep.
//
// Both sides check it. The Rust replay carries the same assertion, because a
// constant only one implementation reads is a constant that can drift.
func TestEverySupportedPlatformHasRowsBehindIt(t *testing.T) {
	vf := buildInstallVectors(t)

	covered, ok := vf.Constants["goos_covered"].([]string)
	if !ok {
		t.Fatalf("goos_covered is %T, not []string", vf.Constants["goos_covered"])
	}
	supported, ok := vf.Constants["supported_os"].([]string)
	if !ok {
		t.Fatalf("supported_os is %T, not []string", vf.Constants["supported_os"])
	}

	want := append([]string(nil), supported...)
	sort.Strings(want)
	if !reflect.DeepEqual(covered, want) {
		t.Errorf("supported_os sorts to %v and the rows exercise %v. A platform claimed as "+
			"supported with no row behind it is a claim this file cannot keep; a platform with "+
			"rows and no claim is a table nobody knows to read.", want, covered)
	}

	// AND IT IS NOT HOST-DEPENDENT, which is the whole point of the
	// replacement: every value in it comes from a row, so two hosts emit the
	// same bytes. `runtime.GOOS` appearing anywhere in the generator would undo
	// that, which is what the thirteen `*VectorsFileIsCurrent` failures on
	// non-darwin hosts were.
	for _, g := range covered {
		if g == "" {
			t.Error("goos_covered carries an empty platform, so a row has no goos")
		}
	}
}
