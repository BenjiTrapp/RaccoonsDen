package command

// Conformance vectors for the Linux families' two PURE decisions, their
// parameter defaults, and the strings an operator reads from them.
//
// WHAT IS PINNED HERE AND WHAT IS NOT. `systemd-unit` and `shell-profile` are
// mostly I/O over the pure layer persist-apply-vectors.json already covers:
// they stat, read, write and shell out. What is NOT I/O is the handful of
// DECISIONS those calls feed, and every one of them returns a plausible answer
// when it is wrong — nothing crashes, an operator simply reads a verdict that
// is not true. Those are here.
//
// WHAT A PORT GETS WRONG HERE:
//
//   - PRESENT AND ABSENT TOGETHER IS UNKNOWN, not "mostly there". One install
//     can leave several artefacts, and a descriptor where some survived and
//     some did not has no honest single verdict — either one would tell the
//     operator a cleanup finished or never started.
//   - A FAILED OCCUPANCY PROBE REPORTS OCCUPIED, not free. If `systemctl cat`
//     fails with anything other than systemd's own "no files found" sentence,
//     the search that would let anybody say the name is free never ran. A false
//     "occupied" costs the operator a rename; a false "free" means installing
//     over somebody else's unit and then deleting it during cleanup.
//   - THE SENTINEL IS THE EXACT SENTENCE FOR THIS NAME, not a loose "No files
//     found for". An unanchored check would accept a stderr that merely carried
//     the phrase and fall through to the stat fallback — the unsafe direction.
//   - systemctl's STDERR IS COLLAPSED TO ONE LINE, which is measured and not
//     tidiness: systemd's "Failed to connect to bus" prints TWICE with a
//     newline between the copies, and that interior newline would otherwise
//     reach a single-line locate reply.
//   - THE OCCUPANCY DETAIL IS NOT RUN THROUGH withOccupiedLocator. That generic
//     "; occupied by X" would assert a collision at the fallback path even in
//     the could-not-ask case, when the honest fact is that the search allowing
//     anybody to say that never ran.
//   - EVERY PARAMETER HAS A FALLBACK and `persist apply` is directly
//     invocable, so a port that required them would refuse lines the reference
//     accepts.
//
// Regenerate with: go test ./pkg/command/ -run TestLinuxFamilyVectorsFileIsCurrent -update-linuxfam

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"internal/sync-mesh/pkg/persistwire"
	"internal/sync-mesh/pkg/vectorcount"
)

var updateLinuxFamVectors = flag.Bool("update-linuxfam", false,
	"rewrite pkg/command/testdata/persist-linuxfam-vectors.json from this implementation")

const linuxFamVectorsPath = "testdata/persist-linuxfam-vectors.json"
const linuxFamVectorsRustCopy = "../../core-rs/testdata/persist-linuxfam-vectors.json"

type linuxFamVectorFile struct {
	Note      string            `json:"note"`
	Constants map[string]any    `json:"constants"`
	Scopes    []scopeArgsVec    `json:"systemctl_scope_args"`
	Verdicts  []combineVec      `json:"combined_verdicts"`
	Occupancy []occupancyVec    `json:"occupancy_from_systemctl_cat"`
	Details   []detailVec       `json:"occupancy_details"`
	Defaults  []paramDefaultVec `json:"parameter_defaults"`
	Errors    []famErrorVec     `json:"error_strings"`
	ScanRules []scanRuleVec     `json:"scan_rules"`
}

type scopeArgsVec struct {
	Scope string   `json:"scope"`
	Args  []string `json:"args"`
	Why   string   `json:"why"`
}

type combineVec struct {
	SawPresent bool   `json:"saw_present"`
	SawAbsent  bool   `json:"saw_absent"`
	Verdict    string `json:"verdict"`
	Why        string `json:"why"`
}

type occupancyVec struct {
	Name           string `json:"name"`
	OK             bool   `json:"systemctl_ok"`
	Stdout         string `json:"stdout"`
	Stderr         string `json:"stderr"`
	ErrText        string `json:"err_text"`
	Fallback       string `json:"fallback_path"`
	FallbackExists bool   `json:"fallback_exists"`
	Occupied       bool   `json:"occupied"`
	Detail         string `json:"detail"`
	Why            string `json:"why"`
}

type detailVec struct {
	Reason string `json:"reason"`
	Detail string `json:"detail"`
	Text   string `json:"text"`
	Why    string `json:"why"`
}

type paramDefaultVec struct {
	Family  string `json:"family"`
	Param   string `json:"param"`
	Default string `json:"default"`
	Why     string `json:"why"`
}

type famErrorVec struct {
	Name string `json:"name"`
	Text string `json:"text"`
	Why  string `json:"why"`
}

type scanRuleVec struct {
	Family string `json:"family"`
	Rule   string `json:"rule"`
	Why    string `json:"why"`
}

func buildLinuxFamVectors(t *testing.T) linuxFamVectorFile {
	t.Helper()

	scopes := []scopeArgsVec{
		{Scope: "user", Args: []string{"--user"},
			Why: "the per-user instance, which needs no root"},
		{Scope: "system", Args: []string{"--system"},
			Why: "the system instance"},
		{Scope: "", Args: []string{"--system"},
			Why: "ANYTHING THAT IS NOT \"user\" IS SYSTEM, including the empty string. Recorded " +
				"because it looks like a default and is a FALLTHROUGH: the callers default " +
				"scope to \"user\" before they get here, so this branch is reachable only " +
				"from a scope the path builder would already have refused"},
		{Scope: "nonsense", Args: []string{"--system"}, Why: "the same fallthrough"},
	}
	for _, s := range scopes {
		got := systemctlArgsForScope(s.Scope)
		if len(got) != len(s.Args) || got[0] != s.Args[0] {
			t.Fatalf("systemctlArgsForScope(%q) = %v, the vector says %v", s.Scope, got, s.Args)
		}
	}

	verdicts := []combineVec{
		{SawPresent: true, SawAbsent: false, Why: "every artefact is still there"},
		{SawPresent: false, SawAbsent: true, Why: "every artefact is gone"},
		{SawPresent: true, SawAbsent: true,
			Why: "PARTIALLY THERE IS UNKNOWN, not \"mostly there\". One install can leave " +
				"several artefacts, and either single verdict would tell the operator a " +
				"cleanup finished or never started"},
		{SawPresent: false, SawAbsent: false,
			Why: "nothing seen at all reads as ABSENT, reachable only from an empty loop — the " +
				"callers refuse an empty descriptor before they get here, so this is the " +
				"shape of the fallthrough rather than a reachable answer"},
	}
	for i := range verdicts {
		verdicts[i].Verdict = string(combineVerdicts(verdicts[i].SawPresent, verdicts[i].SawAbsent))
	}

	const name = "dbus-session-bridge"
	const fallback = "/home/op/.config/systemd/user/dbus-session-bridge.service"
	occ := []occupancyVec{
		{
			Name: name, OK: true,
			Stdout: "# /etc/systemd/system/dbus-session-bridge.service\n[Unit]\nDescription=x\n",
			Why: "THE DETAIL IS THE FIRST `# ` LINE, which is how systemctl prints the path " +
				"above a unit body — so the operator is told WHICH file occupies the name",
		},
		{
			Name: name, OK: true, Stdout: "[Unit]\nDescription=x\n",
			Why: "systemctl succeeded but printed no path header: still occupied, because it " +
				"found SOMETHING, just without a path this reader can parse out",
		},
		{
			Name: name, OK: false,
			Stderr:   "No files found for dbus-session-bridge.service.\n",
			Fallback: fallback, FallbackExists: false,
			Why: "THE ONE SENTENCE THAT MEANS FREE. The name is free as far as systemd is " +
				"concerned and nothing sits at the path this family would write to",
		},
		{
			Name: name, OK: false,
			Stderr:   "No files found for dbus-session-bridge.service.\n",
			Fallback: fallback, FallbackExists: true,
			Why: "systemd knows nothing about the name, but a FILE is already at the path — a " +
				"genuine collision systemd cannot see, because the unit was never loaded",
		},
		{
			Name: name, OK: false,
			Stderr:  "Failed to connect to bus: No such file or directory\nFailed to connect to bus: No such file or directory\n",
			ErrText: "exit status 1", Fallback: fallback, FallbackExists: false,
			Why: "THE MEASURED DOUBLE PRINT: systemd retries once internally, so this failure " +
				"arrives TWICE with a newline between the copies. It is collapsed to one line, " +
				"because an interior newline would otherwise reach a single-line locate reply. " +
				"And it reports OCCUPIED: the broad search never ran, so nobody may say the " +
				"name is free",
		},
		{
			Name: name, OK: false, Stderr: "", ErrText: "exec: \"systemctl\": executable file not found in $PATH",
			Fallback: fallback, FallbackExists: false,
			Why: "WITH NO STDERR AT ALL the error's own text is used, so the reason is never " +
				"an empty parenthesis",
		},
		{
			Name: name, OK: false,
			Stderr:   "No files found for some-other-unit.service.\n",
			Fallback: fallback, FallbackExists: false,
			Why: "THE ANCHOR, AND THE UNSAFE DIRECTION IT CLOSES: the phrase is there but for " +
				"a DIFFERENT unit, so this is not systemd's answer about ours. An unanchored " +
				"check would read it as a genuine miss and report the name free",
		},
		{
			Name: name, OK: false,
			Stderr:   "No files found for dbus-session-bridge.service",
			Fallback: fallback, FallbackExists: false,
			Why: "AND THE TRAILING FULL STOP IS PART OF THE ANCHOR. Without it this does not " +
				"match, so it falls into the conservative branch — which is the safe side, " +
				"and is recorded so a port does not \"helpfully\" loosen it",
		},
	}
	for i := range occ {
		o, d := occupancyFromSystemctlCat(
			occ[i].OK, occ[i].Stdout, occ[i].Stderr, occ[i].ErrText,
			occ[i].Name, occ[i].Fallback, func() bool { return occ[i].FallbackExists })
		occ[i].Occupied, occ[i].Detail = o, d
	}

	details := []detailVec{
		{Reason: "systemd-unit location creatable", Detail: "",
			Why: "with nothing to add the reason is returned unchanged"},
		{Reason: "systemd-unit location creatable", Detail: "occupied by /etc/x.service",
			Why: "joined with \"; \", so a single-line reply carries both facts"},
		{Reason: "scope=system needs root",
			Detail: "could not determine occupancy, refusing conservatively (systemctl cat: x)",
			Why: "THE CASE withOccupiedLocator WOULD GET WRONG: its generic \"; occupied by X\" " +
				"would assert a collision AT the fallback path, when the honest fact is that " +
				"the search allowing anybody to say that never ran"},
	}
	for i := range details {
		details[i].Text = appendOccupancyDetail(details[i].Reason, details[i].Detail)
	}

	defaults := []paramDefaultVec{
		{Family: "systemd-unit", Param: "payload", Default: linuxTargetBinary(),
			Why: "the console supplied nothing, so the implant copies ITSELF in rather than " +
				"refusing outright. No longer the technique's identity — the catalogue carries " +
				"that — only a last-resort default"},
		{Family: "systemd-unit", Param: "name", Default: linuxServiceName,
			Why: "and the same for the unit name"},
		{Family: "systemd-unit", Param: "scope", Default: "user",
			Why: "USER, NOT SYSTEM: the default needs no root, so a bare `persist apply` " +
				"installs something that works rather than something that fails on privilege"},
		{Family: "systemd-unit", Param: "description", Default: "",
			Why: "empty, and systemdUnitContent then substitutes its own plausible sentence — " +
				"so the default lives in the renderer, not here"},
		{Family: "systemd-unit", Param: "marker", Default: "",
			Why: "empty means no marker is appended at all, which is a third party's shape"},
		{Family: "shell-profile", Param: "payload", Default: linuxTargetBinary(),
			Why: "the same self-copy fallback"},
		{Family: "shell-profile", Param: "profile", Default: "bashrc",
			Why: "bashrc, not zshrc: the reference's choice, and a port that picked the other " +
				"would edit a different file for the same command"},
		{Family: "shell-profile", Param: "marker", Default: "", Why: "…"},
	}

	errs := []famErrorVec{
		{Name: "no-artefacts", Text: "no artefacts in descriptor",
			Why: "BOTH families refuse an empty descriptor with an error AND the UNKNOWN " +
				"verdict — there is nothing to look for, which is not the same as having " +
				"looked and found nothing"},
		{Name: "systemd-wrong-kind",
			Text: "/x: systemd-unit only produces discrete artefacts, got \"slot\"",
			Why: "a descriptor claiming a kind this family never writes is refused rather than " +
				"acted on: removing a discrete artefact means DELETING and removing a slot " +
				"means RESTORING, so acting on the wrong one destroys the wrong thing"},
		{Name: "profile-wrong-kind",
			Text: "/x: shell-profile only produces slot artefacts, got \"discrete\"",
			Why:  "and the mirror image"},
		{Name: "revert-incomplete", Text: "revert incomplete: a; b",
			Why: "a revert COLLECTS its problems and carries on to the next artefact, rather " +
				"than stopping at the first — leaving as little behind as it can is the goal, " +
				"and the operator gets every reason at once"},
		{Name: "profile-line-moved",
			Text: "/x: our line is not where install left it — changed since install, refusing to rewrite it",
			Why: "THE CONSERVATIVE HALF OF revert: the file is somebody's own, so a shape the " +
				"install would not have produced means \"cannot safely tell what changed\", " +
				"never licence to guess"},
		{Name: "profile-rest-changed",
			Text: "/x: content besides our line no longer matches what install recorded — changed since install, refusing to rewrite it",
			Why: "and the same refusal when the line IS where it was but the rest of the file " +
				"moved — which is what the recorded hash is for"},
		{Name: "unit-written-no-systemctl",
			Text: "unit written to /x: but systemctl is not available",
			Why: "THE FILE IS REAL FROM THAT POINT ON, so every later failure names it. A " +
				"descriptor that disagrees with its own error text is one the teardown ledger " +
				"cannot act on, which is worse than the activation failure itself"},
	}

	scanRules := []scanRuleVec{
		{Family: "systemd-unit",
			Rule: "the USER directory is searched first, then /etc/systemd/system",
			Why: "the order is the output's order, and a console showing the first hit shows " +
				"the one an unprivileged install would have made"},
		{Family: "systemd-unit", Rule: "only *.service files, never directories",
			Why: "that is what apply writes"},
		{Family: "systemd-unit", Rule: "a file with no marker is still a HIT, with an empty marker",
			Why: "a third party's unit is reported as present-and-unmarked, which is what lets " +
				"the console tell our artefacts from theirs — dropping it would hide the " +
				"collision"},
		{Family: "systemd-unit", Rule: "a missing directory is not a problem; any other read error is",
			Why: "an absent user unit directory is the ordinary case on a host with no units"},
		{Family: "systemd-unit", Rule: "with no $HOME the user directory is skipped AND reported as a problem",
			Why: "the system directory is still searched, so the scan returns hits AND an " +
				"error — a partial answer labelled as partial"},
		{Family: "shell-profile", Rule: "with no $HOME it refuses outright, with no hits",
			Why: "AN ASYMMETRY WITH systemd-unit, measured: this family has no path that does " +
				"not start at $HOME, so there is nothing to return a partial answer about"},
		{Family: "shell-profile", Rule: "EVERY marked line is its own hit, at the same locator",
			Why: "a profile can carry several of our lines from several installs, and each " +
				"marker has to reach the console separately"},
		{Family: "shell-profile", Rule: "a profile with NO marked line is one hit with an empty marker",
			Why: "the file exists and is a place we would install, so the console must see it — " +
				"the same reason an unmarked unit is still a hit"},
		{Family: "shell-profile", Rule: "a missing profile file is skipped entirely",
			Why: "nothing at that locator to report, which is different from a file with no marker"},
	}

	return linuxFamVectorFile{
		Note: "Conformance vectors for the Linux families' PURE decisions and operator-facing " +
			"strings (pkg/command/persist_apply_linux.go, persist_verdict.go). " +
			"NORMATIVE: an implementation is correct when it folds every `combined_verdicts` " +
			"pair the same way, reads every `occupancy_from_systemctl_cat` outcome to the same " +
			"two facts, joins every `occupancy_details` pair the same way, applies the same " +
			"`parameter_defaults`, and produces the `error_strings`. The `scan_rules` are prose " +
			"and are checked by the families' own tests. " +
			"WHAT IS PINNED AND WHAT IS NOT: these two families are mostly I/O over the pure " +
			"layer persist-apply-vectors.json already covers. What is NOT I/O is the handful " +
			"of DECISIONS those calls feed, and every one returns a plausible answer when it " +
			"is wrong — nothing crashes, an operator simply reads a verdict that is not true. " +
			"PRESENT AND ABSENT TOGETHER IS UNKNOWN, not \"mostly there\": one install can " +
			"leave several artefacts, and either single verdict would tell the operator a " +
			"cleanup finished or never started. " +
			"A FAILED OCCUPANCY PROBE REPORTS OCCUPIED, not free. If `systemctl cat` fails " +
			"with anything other than systemd's own \"No files found for <name>.service.\" " +
			"sentence, the search that would let anybody say the name is free never ran. A " +
			"false \"occupied\" costs the operator a rename; a false \"free\" means installing " +
			"over somebody else's unit and then deleting it during cleanup. " +
			"THE SENTINEL IS THE EXACT SENTENCE FOR THIS NAME, trailing full stop included — " +
			"two rows prove an unanchored check would fall through to the stat fallback, which " +
			"is the unsafe direction. " +
			"systemctl's STDERR IS COLLAPSED TO ONE LINE, measured rather than tidy: systemd's " +
			"\"Failed to connect to bus\" prints TWICE, because it retries once internally, " +
			"and that interior newline would otherwise reach a single-line locate reply. " +
			"THE OCCUPANCY DETAIL IS NOT RUN THROUGH withOccupiedLocator: that generic " +
			"\"; occupied by X\" would assert a collision AT the fallback path even in the " +
			"could-not-ask case. " +
			"EVERY PARAMETER HAS A FALLBACK, because `persist apply` is directly invocable — " +
			"and scope defaults to USER, so a bare invocation installs something that works " +
			"rather than something that fails on privilege. " +
			"AN UNMARKED FILE IS STILL A SCAN HIT in both families: a third party's unit or " +
			"profile is reported as present-and-unmarked, which is what lets the console tell " +
			"our artefacts from theirs. Dropping it would hide the collision. " +
			"WHAT THIS FILE DOES NOT DEFINE: whether any file exists, which is host state; the " +
			"renderers and refusals, which are persist-apply-vectors.json's; and the wire " +
			"encodings, which are persistwire's. " +
			"Regenerate with: go test ./pkg/command/ -run TestLinuxFamilyVectorsFileIsCurrent -update-linuxfam",
		Constants: map[string]any{
			"systemd_scope_default":       "user",
			"profile_default":             "bashrc",
			"payload_default":             linuxTargetBinary(),
			"name_default":                linuxServiceName,
			"systemd_kind":                string(persistwire.KindDiscrete),
			"profile_kind":                string(persistwire.KindSlot),
			"no_such_unit_sentinel":       systemctlNoSuchUnit("<name>"),
			"sentinel_is_anchored":        true,
			"stderr_whitespace_collapsed": true,
			"failed_probe_reports":        "occupied",
			"unmarked_file_is_a_hit":      true,
			"unit_file_mode":              fmt.Sprintf("%04o", unitFileMode),
			"unit_dir_mode":               fmt.Sprintf("%04o", unitDirMode),
			"profile_file_mode":           fmt.Sprintf("%04o", profileFileMode),
			"empty_descriptor_verdict":    string(persistwire.VerdictUnknown),
		},
		Scopes:    scopes,
		Verdicts:  verdicts,
		Occupancy: occ,
		Details:   details,
		Defaults:  defaults,
		Errors:    errs,
		ScanRules: scanRules,
	}
}

func TestLinuxFamilyVectorsFileIsCurrent(t *testing.T) {
	enc, err := json.MarshalIndent(buildLinuxFamVectors(t), "", "  ")
	if err != nil {
		t.Fatalf("encoding the linux family vectors: %v", err)
	}
	enc = append(enc, '\n')

	if *updateLinuxFamVectors {
		if err := os.MkdirAll(filepath.Dir(linuxFamVectorsPath), 0o755); err != nil {
			t.Fatalf("mkdir testdata: %v", err)
		}
		if err := os.WriteFile(linuxFamVectorsPath, enc, 0o644); err != nil {
			t.Fatalf("writing the linux family vectors: %v", err)
		}
		t.Logf("wrote %s (%d bytes); now: cp %s %s",
			linuxFamVectorsPath, len(enc), linuxFamVectorsPath, linuxFamVectorsRustCopy)
		return
	}

	have, err := os.ReadFile(linuxFamVectorsPath)
	if err != nil {
		t.Fatalf("reading %s: %v — regenerate with -update-linuxfam", linuxFamVectorsPath, err)
	}
	if !bytes.Equal(have, enc) {
		t.Errorf("%s is stale. Regenerate with: go test ./pkg/command/ -run TestLinuxFamilyVectorsFileIsCurrent -update-linuxfam",
			linuxFamVectorsPath)
	}
}

// TestLinuxFamilyVectorsAreSatisfiedByThisImplementation replays the file.
func TestLinuxFamilyVectorsAreSatisfiedByThisImplementation(t *testing.T) {
	raw, err := os.ReadFile(linuxFamVectorsPath)
	if err != nil {
		t.Fatalf("reading %s: %v", linuxFamVectorsPath, err)
	}
	var vf linuxFamVectorFile
	if err := json.Unmarshal(raw, &vf); err != nil {
		t.Fatalf("parsing %s: %v", linuxFamVectorsPath, err)
	}
	// THE EXPECTATION EXISTS ONCE PER ROW, and the message is generated from
	// the rows that drifted (review A-M7): this guard used to write every
	// count twice, in the condition and in the prose, so the two could
	// disagree -- and in six of twenty-three sites they did.
	if msg := vectorcount.Mismatch(linuxFamVectorsPath, []vectorcount.Row{
		{What: "combined_verdicts", Got: len(vf.Verdicts), Want: 4},
		{What: "occupancy_from_systemctl_cat", Got: len(vf.Occupancy), Want: 8},
		{What: "parameter_defaults", Got: len(vf.Defaults), Want: 8},
		{What: "error_strings", Got: len(vf.Errors), Want: 7},
		{What: "scan_rules", Got: len(vf.ScanRules), Want: 9},
	}); msg != "" {
		t.Fatal(msg)
	}

	for _, s := range vf.Scopes {
		got := systemctlArgsForScope(s.Scope)
		if len(got) != len(s.Args) || got[0] != s.Args[0] {
			t.Errorf("systemctl_scope_args/%q: %v, the file says %v. %s",
				s.Scope, got, s.Args, s.Why)
		}
	}
	for _, v := range vf.Verdicts {
		if got := string(combineVerdicts(v.SawPresent, v.SawAbsent)); got != v.Verdict {
			t.Errorf("combined_verdicts/%v,%v: %q, the file says %q. %s",
				v.SawPresent, v.SawAbsent, got, v.Verdict, v.Why)
		}
	}
	for i, o := range vf.Occupancy {
		occupied, detail := occupancyFromSystemctlCat(
			o.OK, o.Stdout, o.Stderr, o.ErrText, o.Name, o.Fallback,
			func() bool { return o.FallbackExists })
		if occupied != o.Occupied || detail != o.Detail {
			t.Errorf("occupancy_from_systemctl_cat[%d]: (%v,%q), the file says (%v,%q). %s",
				i, occupied, detail, o.Occupied, o.Detail, o.Why)
		}
	}
	for _, d := range vf.Details {
		if got := appendOccupancyDetail(d.Reason, d.Detail); got != d.Text {
			t.Errorf("occupancy_details: %q, the file says %q. %s", got, d.Text, d.Why)
		}
	}
	// The defaults are constants on this side; checking them keeps the file
	// from drifting when one is renamed.
	wantDefaults := map[string]string{
		"systemd-unit/payload":  linuxTargetBinary(),
		"systemd-unit/name":     linuxServiceName,
		"systemd-unit/scope":    "user",
		"shell-profile/payload": linuxTargetBinary(),
		"shell-profile/profile": "bashrc",
	}
	for _, d := range vf.Defaults {
		key := d.Family + "/" + d.Param
		if want, ok := wantDefaults[key]; ok && want != d.Default {
			t.Errorf("parameter_defaults/%s: the file says %q and the constant is %q. %s",
				key, d.Default, want, d.Why)
		}
	}
}

// TestTheFailedOccupancyProbeAlwaysReportsOccupied states the safety direction
// as its own claim: every way `systemctl cat` can fail EXCEPT systemd's own
// "no files found" sentence must come back occupied.
func TestTheFailedOccupancyProbeAlwaysReportsOccupied(t *testing.T) {
	for _, stderr := range []string{
		"Failed to connect to bus: No such file or directory",
		"Unknown operation cat.",
		"No files found for a-different-unit.service.",
		"No files found for x.service", // the trailing stop is part of the anchor
		"",
	} {
		occupied, detail := occupancyFromSystemctlCat(
			false, "", stderr, "exit status 1", "x", "/tmp/nope", func() bool { return false })
		if !occupied {
			t.Errorf("stderr %q was read as FREE; the broad search did not run, so nobody may "+
				"say the name is free. A false \"free\" means installing over somebody "+
				"else's unit and then deleting it during cleanup", stderr)
		}
		if detail == "" {
			t.Errorf("stderr %q produced an occupied verdict with NO reason, which greys out "+
				"the row and tells the operator nothing", stderr)
		}
	}
	// And the one that does mean free.
	occupied, detail := occupancyFromSystemctlCat(
		false, "", "No files found for x.service.", "exit status 1", "x", "/tmp/nope", func() bool { return false })
	if occupied || detail != "" {
		t.Errorf("systemd's own \"no files found\" sentence for THIS name must mean free; "+
			"got (%v,%q)", occupied, detail)
	}
}

// TestTheCollapsedStderrNeverCarriesANewline guards the measured double print:
// an interior newline reaching Reason would break the single-line locate reply.
func TestTheCollapsedStderrNeverCarriesANewline(t *testing.T) {
	doubled := "Failed to connect to bus: No such file or directory\n" +
		"Failed to connect to bus: No such file or directory\n"
	_, detail := occupancyFromSystemctlCat(false, "", doubled, "exit status 1", "x", "/tmp/n", func() bool { return false })
	if bytes.ContainsRune([]byte(detail), '\n') {
		t.Errorf("the detail carries a newline: %q. systemd prints that failure twice, and a "+
			"locate reply is one line", detail)
	}
	if !bytes.Contains([]byte(detail), []byte("No such file or directory")) {
		t.Errorf("the detail lost systemd's own words: %q", detail)
	}
}

// The byte-identity guard for this file's Rust copy lives in ONE table now,
// docs/vectorcopies_test.go, together with the twenty-nine others and a check
// that the table names every vectors file the crate carries. Twenty-nine
// hand-written copies of this guard could not notice the thirtieth file, which
// is how persist-facts-vectors.json went unguarded.

// THE FALLBACK STAT IS NOT MADE WHEN systemctl HAS ALREADY ANSWERED.
//
// A stat on `/etc/systemd/system/<name>.service` is an OBSERVABLE ARTEFACT —
// that directory is what an auditd watch is pointed at — and only one of the
// four outcomes needs it. `fallbackExists` was a bool, so the caller performed
// the stat on every occupancy check, including the three where systemctl's own
// answer was definitive. One extra filesystem access per check, on the one path
// a detection rule is watching.
//
// COUNTED RATHER THAN ASSERTED IN A COMMENT: the parameter is a closure now, so
// the test can simply see whether it was called.
func TestTheFallbackStatIsOnlyMadeWhenSystemctlDidNotAnswer(t *testing.T) {
	const name = "testsvc"
	const fallback = "/etc/systemd/system/testsvc.service"

	for _, tc := range []struct {
		why    string
		ok     bool
		stdout string
		stderr string
		err    string
		want   int
	}{
		{why: "systemctl printed the unit: it is occupied and the path is irrelevant",
			ok: true, stdout: "# /etc/systemd/system/testsvc.service\n[Unit]\n", want: 0},
		{why: "systemctl could not be asked at all: the middle outcome reports occupancy " +
			"without needing the path",
			ok: false, stderr: "Failed to connect to bus: No such file or directory",
			err: "exit status 1", want: 0},
		{why: "no stderr at all is also a could-not-ask",
			ok: false, err: "exec: \"systemctl\": executable file not found in $PATH", want: 0},
		{why: "AND THE ONE CASE THAT NEEDS IT: systemd said this name is free, so a leftover " +
			"file at exactly that path is the only remaining collision",
			ok:     false,
			stderr: "No files found for " + name + ".service.",
			err:    "exit status 1", want: 1},
	} {
		calls := 0
		occupancyFromSystemctlCat(tc.ok, tc.stdout, tc.stderr, tc.err, name, fallback,
			func() bool { calls++; return false })
		if calls != tc.want {
			t.Errorf("the fallback was stat'ed %d time(s), want %d — %s", calls, tc.want, tc.why)
		}
	}
}

// THE THREE FILE MODES ARE A CONFORMANCE CONTRACT AND WERE PINNED BY NOTHING.
// Review A-I7, 2026-11-30: `unit_file_mode`, `unit_dir_mode` and
// `profile_file_mode` were string literals in the emitter above, bare octal
// literals in persist_apply_linux.go, and a third literal in the crate's
// tests/persist_linux_families.rs. Change one and the other two stay green
// while the two cores write different modes on a file in /etc/systemd/system.
//
// The emitter now renders the constants in persist.go, so changing a constant
// makes the committed vectors file STALE, which TestLinuxFamilyVectorsFileIsCurrent
// fails on, and the crate compares the file's value to its own constant.
// THIS test closes the remaining link: that the IMPLEMENTATION asks for the
// named constant and not a literal that happens to agree today.
//
// WHY A SOURCE READ AND NOT A BEHAVIOUR DRIVE. persist_apply_linux.go is
// //go:build linux and this suite's host is a Mac, so the writes cannot be made
// here; TestTheLinuxFamiliesWriteExactlyTheModesTheVectorsName in
// persist_apply_linux_test.go drives them for real where they compile. A source
// read is the half that works on every host, and it is a TOKEN search rather
// than a prose one — no normalisation needed, noted because the prose guards on
// this branch have twice fired on correct text.
func TestTheLinuxFamiliesAskForTheNamedModesRatherThanLiterals(t *testing.T) {
	const impl = "persist_apply_linux.go"
	raw, err := os.ReadFile(impl)
	if err != nil {
		t.Fatalf("reading %s: %v", impl, err)
	}
	src := string(raw)

	// Each call site, by the exact argument it must now pass.
	for _, want := range []string{
		"os.MkdirAll(filepath.Dir(unitPath), unitDirMode)",
		"os.WriteFile(unitPath, []byte(content), unitFileMode)",
		"os.WriteFile(path, appendShellProfileLine(content, line), profileFileMode)",
		"os.WriteFile(a.Locator, original, profileFileMode)",
	} {
		if !strings.Contains(src, want) {
			t.Errorf("%s does not contain %q. The mode is a conformance contract carried in "+
				"persist-linuxfam-vectors.json and written by two cores on the same host; a "+
				"literal here can be changed without the vectors or the Rust side noticing",
				impl, want)
		}
	}

	// AND NO BARE OCTAL MODE IS LEFT. These are the two spellings the file used
	// before the fix; a new write that reintroduces either is the same defect.
	for _, forbidden := range []string{", 0644)", ", 0755)", ", 0o644)", ", 0o755)"} {
		if strings.Contains(src, forbidden) {
			t.Errorf("%s still passes a bare mode %q. Name it in persist.go so the emitter and "+
				"the crate read the same number", impl, forbidden)
		}
	}
}
