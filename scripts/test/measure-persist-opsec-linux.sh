#!/usr/bin/env bash
# ──────────────────────────────────────────────────────────────────────────
#  measure-persist-opsec-linux.sh — Task 15: the reproducible method for
#  raising a Linux persistence technique from "paired-rule" to "measured"
#  (pkg/persist/opsec.go's Tier, decision C3) — detonated against a named
#  detection stack (Sysmon-for-Linux + the two shipped Sigma rules), with
#  what fired written down as a pkg/persist.Detonation record.
#
#  THE CONDITION THIS FILE EXISTS TO MEET (decision C1, named against this
#  project's own history): "Reproducibility for someone else is the
#  condition, not a nice-to-have... A number that exists only on one
#  machine is not a measurement." An earlier task in this project's own
#  history reported "358 tests pass... in a Linux container" with nothing
#  committed that could reproduce the claim — a reproducibility debt this
#  project is still paying down elsewhere. THIS task does not repeat that:
#  every artefact the measurement depends on (the Sysmon config, the
#  artefact list, the expected events, how credentials are fed in) is
#  committed, and `--self-check` (below) proves the method is internally
#  consistent with NO lab host and NO credentials at all.
#
#  WHY SYSMON, NOT AUDITD (do not re-decide this here — see Task 15's
#  dispatch for the full reasoning): both shipped rules
#  (detection/sigma/linux_systemd_unit_persistence.yml,
#  detection/sigma/linux_shell_profile_persistence.yml) select on SYSMON
#  field names — TargetFilename, Image, CommandLine — under
#  `logsource: product: linux`. auditd's own event model (syscall, path,
#  exe) does not carry those names, so measuring with auditd would
#  validate a RE-EXPRESSION of the rules, not the rules as shipped.
#
#  THIS TASK BUILDS THE METHOD, NOT THE MEASUREMENT. `--self-check` is
#  the only mode this task's own verification runs or is allowed to run
#  (see Step 4 of the brief). The `--host` mode below — install Sysmon,
#  detonate, collect, evaluate, write the Detonation record — is real,
#  committed code, but it is Task 16's to RUN: that run is attended, and
#  the operator has reserved it. Running `--host` here would be exactly
#  the thing the dispatch says to stop and not do.
#
#  REVIEW ROUND 1 FOUND THREE CRITICAL DEFECTS IN `--host`, ALL FIXED HERE
#  (see the task report's amendment for the full falsification of each):
#    - the detonation log was captured via command substitution, which
#      swallowed the live test output into a variable instead of a path —
#      every detonation was unconditionally "NOT PROVEN", and the operator
#      never saw the output at all. Fixed: the log path is now built by
#      the caller and passed in; the function writes to it via `tee`
#      without ever being wrapped in `$( )`.
#    - `require_test_ran` accepted PASS, FAIL *or* SKIP as proof, so an
#      environment-limited skip (systemd-system, needing root) would have
#      been recorded as "detonated, nothing fired" — an environment limit
#      reported as a measurement. Fixed: every technique is gated on its
#      OWN subtest's outcome against an explicit allowed-outcomes list
#      (DETONATION_SUBTESTS below); only a PASS gets a record at all.
#    - an unparseable or absent Sysmon log collapsed into the same
#      "nothing fired" outcome as a real negative, with the ssh error and
#      exit code silently discarded. Fixed: a canary artefact is planted
#      and confirmed captured BEFORE the real detonation runs (so a
#      silent sensor is caught before it can be misread as "nothing
#      fired"), and `collect_sysmon_events` fails loudly, by name, on a
#      failed collection rather than returning empty text.
#
#  THE JUDGEMENT CALL THIS FILE MAKES, STATED PLAINLY: "detonate through
#  the real console lifecycle" is done by reusing the SAME mechanism
#  scripts/test/live-test-persist-linux.sh's own [2/3] live-VM arm already
#  uses — cross-compile the `./controller` test binary for the host's
#  GOARCH, ship it to a `mktemp`-created remote path (that script's own
#  symlink-race fix, reused verbatim), and run it with `-test.run` scoped
#  to exactly `TestLiveLinuxPersistShellProfileFamily` and
#  `TestLiveLinuxPersistSystemdUnitFamily` (RD_LIVE=1) — the real
#  pkg/persist console lifecycle (Install/Verify/VerifyCallback/
#  Reconfigure/Remove/Discover) against the real pkg/command implant
#  families, on the real host. That is "the live round trip's own
#  RD_LIVE-gated Go test" route the dispatch names as one option, chosen
#  over the other (a second, parallel shell-driven sequence of console
#  verbs) because it reuses reviewed, already-tested infrastructure
#  instead of duplicating it, and a reviewer can see directly from the
#  repo that Task 16 would run the identical test names this script runs.
#  It is NOT re-invoking the whole 3-arm live-test-persist-linux.sh
#  script: that script's [1/3] (Docker) and [3/3] (local race suite) arms
#  would force an unrelated, hard Docker dependency onto this rig and
#  would blur the Sysmon capture window across a container run on a
#  completely different machine. The cost of the choice actually made:
#  this script's own `detonate_via_console_lifecycle` duplicates a small
#  amount of that script's cross-compile/scp/ssh boilerplate rather than
#  calling it as a shared subroutine — accepted because refactoring an
#  already-reviewed script is not this task's job.
#
#  PROVEN, NOT MERELY EXITED ZERO — the house pattern, named by
#  scripts/test/live-test-persist-linux.sh's own header, applies here
#  without modification: a step whose expected evidence never appears
#  FAILS BY NAME, and an environment limit (no systemd, Sysmon
#  unavailable for this host's architecture, no passwordless sudo) SKIPS
#  LOUDLY as an environment limit and is never reported as a measurement.
#  `--self-check` applies the identical discipline to the METHOD itself:
#  each of its FOUR conditions (grown from three in round 1 — see below)
#  fails with a message naming exactly what drifted, never a bare
#  non-zero exit.
#
#  `--self-check`'s FOUR conditions (round 1 shipped three; round 2 added
#  the fourth and made the second bidirectional — both review findings):
#    [1/4] the Sysmon config parses.
#    [2/4] the config and the two shipped rules name the SAME selector
#          values, in BOTH directions — a watched path with no matching
#          rule selector, AND a rule selector the config does not watch,
#          both fail by name. Also refuses to pass vacuously: a config
#          (or a rule file) that yields zero selector values is a named
#          failure, not a trivially-satisfied empty check.
#    [3/4] every catalogue Linux technique (read live via `go run`) has
#          exactly one entry in this script's own artefact list.
#    [4/4] `evaluate_events_for` — the function that decides what
#          "fired" means — matches a committed, table-driven set of
#          fixtures covering both renderings it claims to support (colon
#          "Field: value" and Sysmon's own XML `<Data Name="Field">`),
#          cross-line deduplication, the writer-exclusion's own
#          same-event correlation, and both of its error paths (an
#          unrecognised rendering, an unknown technique ID). This costs
#          no host and no credentials — the exact reason round 1's
#          report had no excuse not to commit it, and round 2 does.
#
#  CREDENTIALS: environment variables only, never on argv, never
#  committed — the cmd/tdcwinrm / RD_TDC_PASS precedent ("because the
#  TDC's OpenSSH service wedged mid-session and the measurements still
#  had to be finished"). UNLIKE that precedent, this script defines NO
#  password variable at all: the documented lab host
#  (ssh benji@192.168.64.5, Ubuntu, aarch64, systemd 259) already has an
#  SSH key installed, so plain public-key auth (BatchMode=yes, exactly
#  like live-test-persist-linux.sh's own SSH_BASE_OPTS) is enough — no
#  password, for SSH or for sudo, is needed on that host today. Naming
#  that explicitly here, instead of defining an RD_..._PASS variable
#  nothing reads, is itself the point: an unused credential variable
#  invites someone to believe one is required when it is not.
#
#  PREREQUISITES: the Go toolchain this repo already requires to build
#  (go.yaml.in/yaml/v2 is already vendored, used here to parse the two
#  Sigma rule files with a real YAML parser rather than a hand-rolled
#  one), and python3 (the XML parse, and the event evaluator — checked
#  explicitly at startup; its absence is a named ENVIRONMENT LIMIT, exit
#  3, never reported as a content defect).
#
#  Usage:
#     ./scripts/test/measure-persist-opsec-linux.sh --self-check
#         # No host, no credentials, no network. See the four conditions
#         # above. This is the one mode this task's own verification runs.
#
#     ./scripts/test/measure-persist-opsec-linux.sh --host benji@192.168.64.5
#         # TASK 16 ONLY, ATTENDED. Installs Sysmon-for-Linux + this
#         # repo's config on the named host over SSH (public-key auth,
#         # no SSH password needed on the documented lab host — but as of
#         # the 2026-11-05 attended run, sudo on that host is NOT free any
#         # more; see docs/wiki/Persistence-OpSec-Measurement.md's own
#         # correction and the scoped sudoers drop-in it names), plants and
#         # confirms a canary artefact, detonates all four catalogue
#         # Linux techniques through the real console lifecycle (see the
#         # judgement-call note above), collects the Sysmon events the
#         # detonation produced, evaluates the two shipped Sigma rules'
#         # own selection logic against them, and merges a Detonation
#         # record per technique into the output file (RD_MEASURE_OUT
#         # below; default: pkg/persist/opsec_evidence.json) for EVERY
#         # technique whose own subtest PASSed — never for one that only
#         # skipped or failed, so an environment limit can never become a
#         # recorded measurement.
#
#  Env overrides (--host mode only):
#     RD_PERSIST_GOARCH=arm64             # the host's architecture (cross-compile target)
#     RD_PERSIST_SSH_OPTS="-i ~/.ssh/id"  # extra ssh/scp options, space-separated
#     RD_MEASURE_OUT=/path/to/file.json   # where to merge the Detonation records (default: pkg/persist/opsec_evidence.json)
# ──────────────────────────────────────────────────────────────────────────
set -euo pipefail
# ──────────────────────────────────────────────────────────────────────────
#  pmatch — grep for the END of a pipeline, where `grep -q` is a trap.
#
#  With `set -o pipefail` above, `grep -q` exits on the FIRST match and closes
#  the pipe. An upstream with more to write gets EPIPE, dies on SIGPIPE, and the
#  pipeline returns 141 — so a FOUND match is reported as a FAILURE.
#
#  Measured 2026-11-25 in scripts/test/join-windows-rascal.sh (commit e6866a34):
#  a 163-line body matched on line 13, and the self-check reported the opposite
#  of the truth — green on macOS and red in golang:1.27.4 for the identical
#  input, because whether the upstream finishes before the reader closes is
#  TIMING, not platform. A synthetic 10001-line body returns 141 on both.
#
#  `grep -c` reads to EOF, so nothing closes early, and its exit status carries
#  the same truth: 0 when the count is non-zero, 1 when it is zero. The count
#  itself is discarded. The redirect lives in here so no call site has to place
#  it after a variable argument list.
#
#  Only pipeline-ENDING greps need this. A `grep -q PATTERN file` reads a file,
#  has no upstream to kill, and is left alone on purpose.
# ──────────────────────────────────────────────────────────────────────────
pmatch() { grep -c "$@" >/dev/null; }


REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SYSMON_CONFIG="${REPO_ROOT}/detection/lab/sysmon-linux-persistence.xml"
RULE_SYSTEMD="${REPO_ROOT}/detection/sigma/linux_systemd_unit_persistence.yml"
RULE_SHELL="${REPO_ROOT}/detection/sigma/linux_shell_profile_persistence.yml"
OPSEC_EVIDENCE="${REPO_ROOT}/pkg/persist/opsec_evidence.json"

# require_python3 — checked once, up front, for both modes: python3 backs
# the XML parse, the event evaluator and the fixture-driven self-check
# step. Its absence is a named ENVIRONMENT LIMIT (exit 3), never folded
# into a content-defect failure (exit 1) — Review I7's own finding: an
# earlier version let a missing interpreter surface as "is not
# well-formed XML — … python3: command not found", which is an
# environment limit dressed as a content defect.
require_python3() {
  if ! command -v python3 >/dev/null 2>&1; then
    echo "ENVIRONMENT LIMIT: no python3 on this host — this script needs it (XML parsing, the" >&2
    echo "  rendering-robust event evaluator, the fixture-driven self-check step) to run at" >&2
    echo "  all; not a defect in the rig itself. Install python3 and re-run." >&2
    exit 3
  fi
}

# ──────────────────────────────────────────────────────────────────────────
#  THE ARTEFACT LIST (committed-artefact requirement 2): for each catalogue
#  Linux technique, the exact file its install writes and the process that
#  writes it — so a reader (and, below, `--self-check`'s third condition)
#  can tell a MISSING EVENT apart from an ABSENT ARTEFACT. A plain
#  pipe-delimited table, deliberately NOT a bash associative array:
#  `declare -A` is a bash-4-only feature, and this script is invoked as
#  plain `bash scripts/test/measure-persist-opsec-linux.sh` — on macOS
#  that resolves to the system /bin/bash, which is 3.2. Every array use in
#  this file is an ordinary indexed array for the same reason
#  (scripts/test/live-test-persist-linux.sh notes the identical
#  constraint for its own RD_PERSIST_SSH_OPTS handling).
#
#  <name> below is the per-engagement randomised unit name
#  (pkg/persist/technique.go's Randomize:true on the "name" param) — there
#  is deliberately nothing stable in it to key a detection rule on, which
#  is also why neither shipped rule tries to.
# ──────────────────────────────────────────────────────────────────────────
#  Built with `read -r -d ''` rather than `VAR="$(cat <<'EOF' ... )"` —
#  NOT a style choice. bash 3.2 (the system /bin/bash this script is
#  actually invoked under — see the header above) mis-parses a quoted
#  heredoc body that contains an apostrophe WHEN that heredoc is
#  lexically nested inside a `$( ... )` command substitution: it reports
#  "unexpected EOF while looking for matching `''" and refuses to parse
#  the whole script, even though the apostrophe is plain literal content
#  of a `<<'EOF'`-quoted body. Confirmed by hand against both
#  /bin/bash (3.2.57) and a bash 5.3 build on this machine: the same
#  heredoc parses cleanly under 5.x and breaks only under 3.2, and only
#  when wrapped in `$( )`. `read -r -d ''` never wraps the heredoc in a
#  command substitution.
read -r -d '' ARTEFACT_LIST <<'EOF' || true
systemd-user|$HOME/.config/systemd/user/<name>.service|the agent process itself (pkg/command/persist_apply_linux.go, systemdUnitFamily.apply), via a direct os.WriteFile — then `systemctl --user daemon-reload` and `systemctl --user enable --now <name>`
systemd-system|/etc/systemd/system/<name>.service|the agent process itself (pkg/command/persist_apply_linux.go, systemdUnitFamily.apply; needs root), via a direct os.WriteFile — then `systemctl --system daemon-reload` and `systemctl --system enable --now <name>`
bashrc|$HOME/.bashrc|the agent process itself (pkg/command/persist_apply_linux.go, shellProfileFamily.apply), via a direct os.WriteFile — no sub-shell, no editor, a single appended line
zshrc|$HOME/.zshrc|the agent process itself (pkg/command/persist_apply_linux.go, shellProfileFamily.apply), via a direct os.WriteFile — no sub-shell, no editor, a single appended line
vscode-extension-linux|$HOME/.vscode/extensions/<publisher>.<name>-<version>/package.json|the agent process itself (pkg/command/persist_apply_vscodeext.go, vscodeExtFamily.apply), via direct os.MkdirAll/os.WriteFile calls — plus a read-modify-write of the sibling $HOME/.vscode/extensions/extensions.json index; no sub-shell, no editor (vscode-extension-dual plan 2, task 5: this rig's own ARTEFACT_LIST entry, not yet joined by a DETONATION_SUBTESTS/evaluate_events_for case — --host detonation of this row is out of this task's scope, named rather than silently assumed to work)
EOF

artefact_ids() { printf '%s\n' "$ARTEFACT_LIST" | awk -F'|' 'NF>=3 {print $1}'; }
artefact_file_for() { printf '%s\n' "$ARTEFACT_LIST" | awk -F'|' -v id="$1" 'NF>=3 && $1==id {print $2}'; }
artefact_writer_for() { printf '%s\n' "$ARTEFACT_LIST" | awk -F'|' -v id="$1" 'NF>=3 && $1==id {print $3}'; }

# ──────────────────────────────────────────────────────────────────────────
#  THE EXPECTED EVENTS (committed-artefact requirement 3): named by Sysmon
#  event ID and the exact field values the corresponding rule selects on.
#  Also the authoritative source Persistence-OpSec-Measurement.md's own
#  table is written from — including the sample raw lines next to it
#  (one per rendering `evaluate_events_for` supports), so a stranger
#  debugging an empty `Fired` has something concrete to diff reality
#  against instead of guessing at the log format.
# ──────────────────────────────────────────────────────────────────────────
read -r -d '' EXPECTED_EVENTS <<'EOF' || true
systemd-user|11 FileCreate|TargetFilename contains "/.config/systemd/user/" and ends with ".service"
systemd-user|1 ProcessCreate|Image ends with "/systemctl" and CommandLine contains "enable --now"
systemd-system|11 FileCreate|TargetFilename contains "/etc/systemd/system/" and ends with ".service"
systemd-system|1 ProcessCreate|Image ends with "/systemctl" and CommandLine contains "enable --now"
bashrc|11 FileCreate|TargetFilename ends with "/.bashrc", and Image is NOT one of the expected_writers editor images (vim, vi, nvim, nano, emacs, code, code-insiders, subl, gedit, gnome-text-editor, kate)
zshrc|11 FileCreate|TargetFilename ends with "/.zshrc", and Image is NOT one of the expected_writers editor images (vim, vi, nvim, nano, emacs, code, code-insiders, subl, gedit, gnome-text-editor, kate)
EOF

usage() {
  cat <<EOF
usage: $(basename "$0") --self-check
       $(basename "$0") --host <user@host>

  --self-check          verify the method with no host, no credentials, no network
  --host <user@host>    TASK 16 ONLY, ATTENDED — see this script's own header

See this script's own header comment for env overrides, the credentials
story, and the judgement call this script makes about HOW it detonates.
EOF
}

# ──────────────────────────────────────────────────────────────────────────
#  extract_watched_fields <sysmon-config.xml>
#  Prints one "TAG<TAB>VALUE" line per TargetFilename/Image/CommandLine
#  element the config carries, via a real XML parse (python3's
#  xml.etree, not a regex over angle brackets) — the same parse that
#  proves condition 1 of --self-check (the file is well-formed XML) also
#  supplies condition 2's raw material, so a malformed file fails loudly
#  at condition 1 rather than feeding condition 2 a guess.
# ──────────────────────────────────────────────────────────────────────────
extract_watched_fields() {
  python3 - "$1" <<'PY'
import sys
import xml.etree.ElementTree as ET

tree = ET.parse(sys.argv[1])
for el in tree.iter():
    if el.tag in ("TargetFilename", "Image", "CommandLine") and el.text:
        print(f"{el.tag}\t{el.text.strip()}")
PY
}

# xml_parses <file> — condition 1 in isolation, so run_measurement (below)
# can also gate on it without duplicating the parse.
xml_parses() {
  python3 - "$1" 2>&1 <<'PY'
import sys
import xml.etree.ElementTree as ET
try:
    ET.parse(sys.argv[1])
except ET.ParseError as e:
    print(f"{e}", file=sys.stderr)
    sys.exit(1)
PY
}

# ──────────────────────────────────────────────────────────────────────────
#  extract_rule_selectors <rule.yml>...
#  Review I5/I6's fix: condition 2 used to `grep` the WHOLE rule file,
#  prose included — `/etc/profile.d/` appears twice in
#  linux_shell_profile_persistence.yml's own HONEST SCOPE bullets, stating
#  it is explicitly NOT COVERED, and a naive whole-file grep would have
#  treated that prose mention as a real selector. This parses the YAML
#  for real (go.yaml.in/yaml/v2, already vendored — the same library
#  kitgen/detect.go uses for `kitgen detect validate`) and prints one
#  "FILE<TAB>BLOCK<TAB>SKIP<TAB>FIELD<TAB>MODIFIER<TAB>VALUE" line per
#  selector value under the file's own `detection:` map — never the
#  surrounding prose.
#
#  SKIP is "skip" for a block named in a `not <block>` position of the
#  file's own `condition:` string (`expected_writers`, for the
#  shell-profile rule), "keep" otherwise — a column, NOT a dropped row:
#  condition 2's own bidirectional pairing check (below) filters to
#  SKIP=="keep" only, because those values (vim, nano, ...) are
#  exclusion criteria the EVALUATOR checks against an already-captured
#  event's Image field, not something the Sysmon config itself needs to
#  watch for at capture time — the config's own top comment already
#  states this choice, and review called it "correct and well argued".
#  Review round 2's own Minor finding is what the SKIP==skip rows are
#  for instead: `editors_from_rule` (below) reads exactly the
#  `expected_writers` block's own values — which condition 2 must NOT
#  demand the config watch, but which `evaluate_events_for`'s own
#  hand-copied `EDITORS` tuple must still be checked against, or that
#  hand copy is the one rule value in this whole rig with no guard at
#  all.
# ──────────────────────────────────────────────────────────────────────────
extract_rule_selectors() {
  local scratch
  scratch="$(mktemp -d "${TMPDIR:-/tmp}/measure-persist-opsec-selectors.XXXXXX")"
  cat > "${scratch}/extract_rule_selectors.go" <<'EOF'
package main

import (
	"fmt"
	"os"
	"regexp"
	"strings"

	yaml "go.yaml.in/yaml/v2"
)

func main() {
	for _, path := range os.Args[1:] {
		raw, err := os.ReadFile(path)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		var doc map[string]interface{}
		if err := yaml.Unmarshal(raw, &doc); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		detectionRaw, ok := doc["detection"]
		if !ok {
			continue
		}
		detection, ok := detectionRaw.(map[interface{}]interface{})
		if !ok {
			continue
		}
		condition, _ := detection["condition"].(string)
		skip := map[string]bool{}
		re := regexp.MustCompile(`\bnot\s+([A-Za-z0-9_]+)\b`)
		for _, m := range re.FindAllStringSubmatch(condition, -1) {
			skip[m[1]] = true
		}
		for blockKey, blockVal := range detection {
			name, _ := blockKey.(string)
			if name == "condition" {
				continue
			}
			fields, ok := blockVal.(map[interface{}]interface{})
			if !ok {
				continue
			}
			skipTag := "keep"
			if skip[name] {
				skipTag = "skip"
			}
			for fk, fv := range fields {
				fieldKey, _ := fk.(string)
				field, modifier := fieldKey, ""
				if i := strings.Index(fieldKey, "|"); i >= 0 {
					field, modifier = fieldKey[:i], fieldKey[i+1:]
				}
				switch v := fv.(type) {
				case string:
					fmt.Printf("%s\t%s\t%s\t%s\t%s\t%s\n", path, name, skipTag, field, modifier, v)
				case []interface{}:
					for _, item := range v {
						s, _ := item.(string)
						fmt.Printf("%s\t%s\t%s\t%s\t%s\t%s\n", path, name, skipTag, field, modifier, s)
					}
				}
			}
		}
	}
}
EOF
  local out rc
  # Bracketed with set +e/set -e, NOT left to depend on the caller
  # suspending errexit (review Minor 6: the round-1 version of this
  # function reproduced the exact call-site-dependent shape the deferred
  # minor already named for linux_catalogue_techniques — newly duplicated
  # rather than avoided. Fixed here; linux_catalogue_techniques itself is
  # left exactly as deferred).
  set +e
  out="$(cd "${REPO_ROOT}" && go run "${scratch}/extract_rule_selectors.go" "$@" 2>&1)"
  rc=$?
  set -e
  rm -rf "${scratch}"
  if [[ ${rc} -ne 0 ]]; then
    echo "${out}" >&2
    return 1
  fi
  printf '%s\n' "${out}"
}

# ──────────────────────────────────────────────────────────────────────────
#  extract_evaluator_editors — review's out-of-scope-folded-in finding:
#  `evaluate_events_for`'s own `EDITORS` tuple (the shell-profile rule's
#  `expected_writers` images, hand-copied into the python heredoc) had no
#  guard at all — condition 2 deliberately exempts `expected_writers`
#  from the config-pairing check (correctly; see extract_rule_selectors's
#  own doc), which means adding an editor to the rule would red nothing,
#  and the evaluator would silently keep excluding the OLD list forever.
#
#  Rather than hand-copy the tuple a SECOND time into bash (creating a
#  second drift surface instead of closing the first), this reads the
#  literal `EDITORS = (...)` tuple straight out of THIS SCRIPT'S OWN
#  source text — the one place it is actually defined — via
#  `${BASH_SOURCE[0]}`, so there is exactly one place the list is typed
#  and one place self-check reads it back from, never two independently
#  maintained copies.
# ──────────────────────────────────────────────────────────────────────────
extract_evaluator_editors() {
  sed -n '/^EDITORS = (/,/)$/p' "${BASH_SOURCE[0]}" | grep -o '"[^"]*"' | tr -d '"'
}

# editors_from_rule <rule-selector-rows> — the shell-profile rule's own
# `expected_writers.Image|endswith` values, stripped of their leading
# "/" (the rule names "/vim"; EDITORS names "vim", matched against the
# bare writer-image basename `evaluate_events_for` actually computes).
editors_from_rule() {
  printf '%s\n' "$1" | awk -F'\t' '$2=="expected_writers" && $4=="Image" {print $6}' | sed 's#^/##' | sort -u
}

# ──────────────────────────────────────────────────────────────────────────
#  linux_catalogue_techniques — the authoritative list of Linux technique
#  IDs, read straight from pkg/persist.Catalogue() via `go run` rather
#  than re-typed or regex-scraped out of technique.go. "Measured, not
#  chosen by taste" applies to this script's own data about itself, not
#  only to the choice of detection stack: a hand-maintained duplicate of
#  the catalogue is exactly the kind of drift this rig exists to catch
#  elsewhere.
# ──────────────────────────────────────────────────────────────────────────
linux_catalogue_techniques() {
  local scratch
  scratch="$(mktemp -d "${TMPDIR:-/tmp}/measure-persist-opsec.XXXXXX")"
  cat > "${scratch}/list_linux_techniques.go" <<'EOF'
package main

import (
	"fmt"

	"internal/sync-mesh/pkg/persist"
)

func main() {
	for _, t := range persist.Catalogue() {
		if t.Platform == persist.PlatformLinux {
			fmt.Println(t.ID)
		}
	}
}
EOF
  local out rc
  out="$(cd "${REPO_ROOT}" && go run "${scratch}/list_linux_techniques.go" 2>&1)"
  rc=$?
  rm -rf "${scratch}"
  if [[ ${rc} -ne 0 ]]; then
    echo "${out}" >&2
    return 1
  fi
  printf '%s\n' "${out}"
}

# ──────────────────────────────────────────────────────────────────────────
#  evaluate_events_for <technique-id> <events-file>
#  Applies the shipped rules' own selection logic over the collected
#  Sysmon text and prints the names of whichever selection(s) fired,
#  space-separated, deduplicated. Review C3/I8's fix: handles BOTH
#  renderings Sysmon-for-Linux might plausibly use — colon "Field: value"
#  (syslog-native; traditional syslog disallows an embedded newline
#  inside one message) and Sysmon's own classic XML
#  `<Data Name="Field">value</Data>` rendering (the SysmonCommon /
#  Windows-Sysmon shape; `sysmonLogView`, which the Linux port ships,
#  exists specifically because the raw syslog output is this XML) — and
#  treats a NON-EMPTY input with NEITHER recognised as a named failure
#  (exit 3), never a silent empty result. An unknown technique ID is
#  exit 4, also never a silent empty result (review I11).
#
#  Exit codes: 0 = ran, prints fired (possibly empty — genuinely "nothing
#  fired" is a real, legal outcome, e.g. the writer-exclusion correctly
#  suppressing an editor's own edit). 3 = UNRECOGNISED_RENDERING. 4 =
#  UNKNOWN_TECHNIQUE.
#
#  Every one of the behaviours below (both renderings, cross-line
#  deduplication, the writer-exclusion's own same-event correlation, both
#  error paths) is pinned by a committed fixture `--self-check` runs —
#  see EVALUATOR_FIXTURES and run_evaluator_fixtures below.
# ──────────────────────────────────────────────────────────────────────────
evaluate_events_for() {
  local tech="$1" events_file="$2"
  python3 - "${tech}" "${events_file}" <<'PY'
import re
import sys

FIELDS = ("TargetFilename", "Image", "CommandLine")
EDITORS = ("vim", "vi", "nvim", "nano", "emacs", "code", "code-insiders",
           "subl", "gedit", "gnome-text-editor", "kate")

XML_RE = re.compile(r'Data Name="(' + "|".join(FIELDS) + r')">(.*?)<')
COLON_RE = re.compile(r'\b(' + "|".join(FIELDS) + r'):\s*')
# ANY capitalised identifier followed by ": " — not only the three we
# care about. Review's own critical finding: bounding a recognised
# field's value only at the NEXT RECOGNISED field (or end of line)
# absorbs every intervening, unrecognised Sysmon field — CreationUtcTime,
# User, ProcessGuid, UtcTime, ProcessId, RuleName — into the preceding
# recognised field's value. Reproduced: "TargetFilename: /home/x/.bashrc
# CreationUtcTime: ... User: ..." parsed TargetFilename as
# "/home/x/.bashrc CreationUtcTime: ... User: ...", which fails
# `.endswith("/.bashrc")` — a SILENT empty Fired, not the loud
# UNRECOGNISED_RENDERING failure this function exists to raise, because
# the three whitelisted fields WERE found; they were just bounded wrong.
# Sysmon's own field names are consistently capitalised, so requiring the
# boundary identifier's first letter to be uppercase is enough to avoid
# tripping on a lowercase word inside a path or command line value.
ANY_FIELD_BOUNDARY_RE = re.compile(r'\b[A-Z][A-Za-z0-9]*:\s')


def fields_in_line(line):
    xml_hits = XML_RE.findall(line)
    if xml_hits:
        d = {}
        for name, val in xml_hits:
            d[name] = val.strip()
        return d
    boundaries = sorted(m.start() for m in ANY_FIELD_BOUNDARY_RE.finditer(line))
    d = {}
    for m in COLON_RE.finditer(line):
        name = m.group(1)
        start = m.end()
        end = next((b for b in boundaries if b > start), len(line))
        d[name] = line[start:end].strip()
    return d


def main():
    tech = sys.argv[1]
    with open(sys.argv[2], "r", encoding="utf-8", errors="replace") as f:
        text = f.read()

    any_recognized = False
    lines_fields = []
    for line in text.splitlines():
        d = fields_in_line(line)
        if d:
            any_recognized = True
        lines_fields.append(d)

    if text.strip() and not any_recognized:
        print("UNRECOGNISED_RENDERING: no TargetFilename/Image/CommandLine field recognised "
              "in any line (tried colon \"Field: value\" and XML "
              "<Data Name=\"Field\">value</Data> — neither matched)", file=sys.stderr)
        sys.exit(3)

    fired = []

    def add(name):
        if name not in fired:
            fired.append(name)

    if tech in ("systemd-user", "systemd-system"):
        directory = "/.config/systemd/user/" if tech == "systemd-user" else "/etc/systemd/system/"
        for d in lines_fields:
            tf = d.get("TargetFilename", "")
            if directory in tf and tf.endswith(".service"):
                add("systemd_unit_drop")
            img = d.get("Image", "")
            cmd = d.get("CommandLine", "")
            if img.endswith("/systemctl") and "enable --now" in cmd:
                add("systemctl_enable")
    elif tech in ("bashrc", "zshrc"):
        suffix = "/.bashrc" if tech == "bashrc" else "/.zshrc"
        for d in lines_fields:
            tf = d.get("TargetFilename", "")
            if tf.endswith(suffix):
                img = d.get("Image", "")
                writer = img.rsplit("/", 1)[-1]
                if writer not in EDITORS:
                    add("shell_profile_write")
    else:
        print(f"UNKNOWN_TECHNIQUE: {tech!r} is not one of systemd-user/systemd-system/bashrc/zshrc",
              file=sys.stderr)
        sys.exit(4)

    print(" ".join(fired))


if __name__ == "__main__":
    main()
PY
}

# ──────────────────────────────────────────────────────────────────────────
#  EVALUATOR_FIXTURES (review I8): table-driven cases run entirely
#  locally — no host, no credentials — by run_evaluator_fixtures below,
#  which is --self-check's own fourth condition. A literal "\n" inside
#  the input field becomes a real newline before the fixture runs, since
#  this table's own row format cannot carry an embedded newline.
#
#  Includes the EXACT case review's own repro used to find the original
#  bug (xml_bashrc_real_write — XML rendering, a real non-editor write —
#  which the pre-fix version of this function returned empty for), the
#  writer-exclusion's own same-event correlation in both directions
#  (an editor's write is excluded; a real write on a DIFFERENT line is
#  not masked by an editor's write elsewhere in the same capture), both
#  error paths, AND (review round 2's own Critical finding) realistic
#  colon-rendered FileCreate lines where TargetFilename is followed by
#  OTHER, unrecognised Sysmon fields (CreationUtcTime, User, ProcessGuid,
#  RuleName, UtcTime, ProcessId) for BOTH a shell-profile position and a
#  systemd position — the exact shape that silently broke every
#  `endswith`/`contains` check before the field-boundary fix, with every
#  one of the eight original fixtures either ending the line at
#  TargetFilename or placing it immediately before another RECOGNISED
#  field, so none of them could have caught it. Also pins the SAFE
#  direction of that same boundary fix (review round 3's own Minor
#  finding): a lowercase-initial word before a colon (a path component,
#  a quoted command argument), and an ISO timestamp embedded inside a
#  tracked field's own value, must NOT be truncated — only an
#  uppercase-initial identifier immediately followed by ": " is a
#  boundary. Without a fixture pinning this, a future tightening of the
#  boundary (e.g. to also catch the lowercase case, which this function
#  openly does not) could silently re-truncate legitimate values and
#  ship unnoticed.
# ──────────────────────────────────────────────────────────────────────────
read -r -d '' EVALUATOR_FIXTURES <<'EOF' || true
colon_both_arms_fire|systemd-user|TargetFilename: /home/x/.config/systemd/user/foo.service Image: /usr/bin/systemctl CommandLine: systemctl --user enable --now foo.service|systemctl_enable systemd_unit_drop
xml_bashrc_real_write|bashrc|<Event><EventData><Data Name="Image">/opt/agent/implant</Data><Data Name="TargetFilename">/home/x/.bashrc</Data></EventData></Event>|shell_profile_write
xml_bashrc_excluded_writer|bashrc|<Event><EventData><Data Name="Image">/usr/bin/vim</Data><Data Name="TargetFilename">/home/x/.bashrc</Data></EventData></Event>|
nothing_fires_but_recognised|systemd-user|TargetFilename: /home/x/some-other-file.txt Image: /bin/cp|
false_correlation_guard|systemd-user|TargetFilename: /home/x/.config/systemd/user/foo.config some other line mentioning .service in passing|
cross_line_dedup|bashrc|Image: /opt/agent/implant TargetFilename: /home/x/.bashrc\nImage: /opt/agent/implant TargetFilename: /home/x/.bashrc|shell_profile_write
vim_does_not_mask_other_line|bashrc|Image: /usr/bin/vim TargetFilename: /home/x/.bashrc\nImage: /opt/agent/implant TargetFilename: /home/x/.bashrc|shell_profile_write
empty_input|systemd-user||
colon_bashrc_realistic_filecreate|bashrc|Image: /opt/agent/implant TargetFilename: /home/x/.bashrc CreationUtcTime: 2026-11-05 10:22:01.000 User: benji|shell_profile_write
colon_systemd_realistic_filecreate|systemd-user|RuleName: - UtcTime: 2026-11-05 10:22:01.000 ProcessGuid: {deadbeef-0000-0000-0000-000000000000} ProcessId: 4821 TargetFilename: /home/benji/.config/systemd/user/rd-a1b2c3.service CreationUtcTime: -|systemd_unit_drop
colon_lowercase_word_before_colon_in_path_survives|bashrc|Image: /opt/agent/implant TargetFilename: /home/benji/weird: dir/.bashrc CreationUtcTime: 2026-11-05 10:22:01.000|shell_profile_write
colon_lowercase_word_before_colon_in_commandline_survives|systemd-user|Image: /usr/bin/systemctl CommandLine: systemctl --user note: appended enable --now foo.service|systemctl_enable
colon_iso_timestamp_in_value_survives|systemd-user|TargetFilename: /home/x/.config/systemd/user/foo-2026-11-05T10:22:01Z.service Image: /usr/bin/systemctl|systemd_unit_drop
colon_enable_now_precedes_truncatable_suffix_still_fires|systemd-user|TargetFilename: /home/x/.config/systemd/user/foo.service Image: /usr/bin/systemctl CommandLine: systemctl --user enable --now foo.service ExecStart=/usr/bin/foo: bar|systemd_unit_drop systemctl_enable
EOF

run_evaluator_fixtures() {
  local overall=0
  local scratch
  scratch="$(mktemp -d "${TMPDIR:-/tmp}/measure-persist-opsec-fixtures.XXXXXX")"
  local id tech input expected
  while IFS='|' read -r id tech input expected; do
    [[ -z "${id}" ]] && continue
    local infile="${scratch}/${id}.txt"
    printf '%b' "${input//\\n/$'\n'}" > "${infile}"
    local got rc
    set +e
    got="$(evaluate_events_for "${tech}" "${infile}" 2>&1)"
    rc=$?
    set -e
    if [[ ${rc} -ne 0 ]]; then
      echo "  NOT PROVEN: fixture '${id}' (${tech}) errored unexpectedly (exit ${rc}): ${got}" >&2
      overall=1
      continue
    fi
    local got_sorted expected_sorted
    got_sorted="$(printf '%s\n' ${got} | sort | tr '\n' ' ')"; got_sorted="${got_sorted% }"
    expected_sorted="$(printf '%s\n' ${expected} | sort | tr '\n' ' ')"; expected_sorted="${expected_sorted% }"
    if [[ "${got_sorted}" != "${expected_sorted}" ]]; then
      echo "  NOT PROVEN: fixture '${id}' (${tech}) expected fired=[${expected_sorted}], got=[${got_sorted}]" >&2
      overall=1
    fi
  done <<<"${EVALUATOR_FIXTURES}"
  rm -rf "${scratch}"

  # The two error paths, checked by exit code — these are NOT "fired"
  # comparisons, they are the UNRECOGNISED_RENDERING / UNKNOWN_TECHNIQUE
  # contract itself.
  local errfile
  errfile="$(mktemp "${TMPDIR:-/tmp}/measure-persist-opsec-fixture-err.XXXXXX")"
  printf 'garbage garbage garbage, no recognisable Sysmon field anywhere' > "${errfile}"
  local rc_unrec
  set +e
  evaluate_events_for systemd-user "${errfile}" >/dev/null 2>/dev/null
  rc_unrec=$?
  set -e
  if [[ ${rc_unrec} -ne 3 ]]; then
    echo "  NOT PROVEN: fixture 'unrecognised_rendering' expected exit 3, got ${rc_unrec}" >&2
    overall=1
  fi

  printf 'TargetFilename: /x Image: /y CommandLine: /z' > "${errfile}"
  local rc_unknown
  set +e
  evaluate_events_for not-a-real-technique "${errfile}" >/dev/null 2>/dev/null
  rc_unknown=$?
  set -e
  if [[ ${rc_unknown} -ne 4 ]]; then
    echo "  NOT PROVEN: fixture 'unknown_technique' expected exit 4, got ${rc_unknown}" >&2
    overall=1
  fi
  rm -f "${errfile}"

  return ${overall}
}

# ──────────────────────────────────────────────────────────────────────────
#  self_check — the four conditions, each failing LOUDLY and by name.
#  No host, no credentials, no network: every input is a file already in
#  this checkout plus the Go toolchain and python3 this repo already
#  requires to build and run its own tests.
# ──────────────────────────────────────────────────────────────────────────
self_check() {
  local overall=0

  echo "==> [1/4] the Sysmon config parses"
  local parse_err
  if parse_err="$(xml_parses "${SYSMON_CONFIG}")"; then
    echo "    ${SYSMON_CONFIG#"${REPO_ROOT}"/} is well-formed XML."
  else
    echo "  NOT PROVEN: ${SYSMON_CONFIG#"${REPO_ROOT}"/} is not well-formed XML — ${parse_err}" >&2
    overall=1
  fi

  echo
  echo "==> [2/4] the config and the two shipped rules name the same selector values, both directions"
  if [[ ${overall} -ne 0 ]]; then
    echo "  SKIPPED — the config did not parse (see [1/4] above); nothing to extract." >&2
    overall=1
  else
    local watched watched_count
    watched="$(extract_watched_fields "${SYSMON_CONFIG}" | awk -F'\t' '{print $2}' | sort -u)"
    watched_count="$(printf '%s\n' "${watched}" | grep -c . || true)"
    if [[ "${watched_count}" -eq 0 ]]; then
      echo "  NOT PROVEN: the config watches NOTHING at all — 0 TargetFilename/Image/CommandLine" >&2
      echo "    values found. A config that watches nothing would make this condition pass" >&2
      echo "    VACUOUSLY (zero iterations, zero mismatches found) — exactly the failure mode" >&2
      echo "    this guard exists to catch, not fall into itself." >&2
      overall=1
    else
      local rule_selectors
      if ! rule_selectors="$(extract_rule_selectors "${RULE_SYSTEMD}" "${RULE_SHELL}")"; then
        echo "  NOT PROVEN: could not read the two rule files' own selector values via 'go run'" >&2
        echo "    (see the error above) — needs the Go toolchain this repo already requires" >&2
        overall=1
      else
        local selector_values selector_count
        selector_values="$(printf '%s\n' "${rule_selectors}" | awk -F'\t' '$3=="keep" {print $6}' | sort -u)"
        selector_count="$(printf '%s\n' "${selector_values}" | grep -c . || true)"
        if [[ "${selector_count}" -eq 0 ]]; then
          echo "  NOT PROVEN: the two shipped rules' own detection: blocks named 0 selector" >&2
          echo "    values — the extractor is broken, or the rules changed shape and this" >&2
          echo "    script's parser needs updating; this condition cannot check anything" >&2
          echo "    against an empty set without it being a vacuous pass too." >&2
          overall=1
        else
          local drifted=0 value
          while IFS= read -r value; do
            [[ -z "${value}" ]] && continue
            if ! printf '%s\n' "${selector_values}" | pmatch -xF -- "${value}"; then
              echo "  NOT PROVEN: the config watches \"${value}\", which is NOT a selector value in" >&2
              echo "    either shipped rule's own detection: block — this config would capture an" >&2
              echo "    event neither rule selects on, so the measurement would test a rule this" >&2
              echo "    repo does not ship" >&2
              drifted=1
            fi
          done <<<"${watched}"
          while IFS= read -r value; do
            [[ -z "${value}" ]] && continue
            if ! printf '%s\n' "${watched}" | pmatch -xF -- "${value}"; then
              echo "  NOT PROVEN: a shipped rule selects on \"${value}\", which the Sysmon config does" >&2
              echo "    NOT watch — the measurement would silently stop capturing an event the rule" >&2
              echo "    actually fires on, and every 'nothing fired' result after that would be" >&2
              echo "    unattributable (which rule selection never got the chance to fire, vs." >&2
              echo "    which one fired and found nothing)" >&2
              drifted=1
            fi
          done <<<"${selector_values}"
          if [[ ${drifted} -ne 0 ]]; then
            overall=1
          else
            echo "    every watched value (${watched_count}) is a rule selector, and every rule" \
                 "selector (${selector_count}) is watched — both directions clean."
          fi
          # The EDITORS guard: the shell-profile rule's own
          # `expected_writers` values vs. evaluate_events_for's hand-copied
          # EDITORS tuple — the one rule value in this rig condition 2's own
          # pairing check deliberately never touches (correctly; see
          # extract_rule_selectors's own doc), and so the one value with
          # no guard at all until now.
          local rule_editors script_editors editors_drift
          rule_editors="$(editors_from_rule "${rule_selectors}")"
          script_editors="$(extract_evaluator_editors | sort -u)"
          editors_drift=0
          if [[ -z "${rule_editors}" ]]; then
            echo "  NOT PROVEN: the shell-profile rule's own expected_writers.Image|endswith" >&2
            echo "    block named 0 editor images — the extractor or the rule changed shape" >&2
            echo "    and this guard cannot check anything against an empty set" >&2
            editors_drift=1
          elif [[ "${rule_editors}" != "${script_editors}" ]]; then
            echo "  NOT PROVEN: evaluate_events_for's own EDITORS tuple does not match" >&2
            echo "    linux_shell_profile_persistence.yml's own expected_writers images —" >&2
            echo "    rule: [$(printf '%s' "${rule_editors}" | tr '\n' ' ')]" >&2
            echo "    EDITORS: [$(printf '%s' "${script_editors}" | tr '\n' ' ')]" >&2
            echo "    an editor added to the rule's own exclusion would silently never be" >&2
            echo "    excluded by the evaluator, or vice versa" >&2
            editors_drift=1
          else
            echo "    evaluate_events_for's own EDITORS tuple matches the shell-profile rule's" \
                 "own expected_writers images exactly."
          fi
          if [[ ${editors_drift} -ne 0 ]]; then
            overall=1
          fi
        fi
      fi
    fi
  fi

  echo
  echo "==> [3/4] every catalogue Linux technique has an artefact-list entry"
  local catalogue_ids
  if ! catalogue_ids="$(linux_catalogue_techniques)"; then
    echo "  NOT PROVEN: could not read pkg/persist.Catalogue() via 'go run' (see the error above) —" >&2
    echo "    this check needs the Go toolchain this repo already requires to build, never a lab host" >&2
    echo "    or lab credentials" >&2
    overall=1
  else
    local known_ids id missing="" extra=""
    known_ids="$(artefact_ids)"
    while IFS= read -r id; do
      [[ -z "${id}" ]] && continue
      if ! grep -qxF "${id}" <<<"${known_ids}"; then
        missing="${missing} ${id}"
      fi
    done <<<"${catalogue_ids}"
    while IFS= read -r id; do
      [[ -z "${id}" ]] && continue
      if ! grep -qxF "${id}" <<<"${catalogue_ids}"; then
        extra="${extra} ${id}"
      fi
    done <<<"${known_ids}"
    if [[ -n "${missing}" ]]; then
      echo "  NOT PROVEN: pkg/persist.Catalogue() ships a Linux technique with no entry in this" >&2
      echo "    script's own ARTEFACT_LIST:${missing} — a reader could not tell a missing event from" >&2
      echo "    an absent artefact for ${missing# }, because this script never says what its install writes" >&2
      overall=1
    fi
    if [[ -n "${extra}" ]]; then
      echo "  NOT PROVEN: this script's ARTEFACT_LIST names a technique the catalogue no longer" >&2
      echo "    ships:${extra} — stale entry, remove it" >&2
      overall=1
    fi
    if [[ -z "${missing}" && -z "${extra}" ]]; then
      echo "    every catalogue Linux technique (${catalogue_ids//$'\n'/, }) has exactly one" \
           "artefact-list entry, and the artefact list names nothing stale."
    fi
  fi

  echo
  echo "==> [4/4] the event evaluator matches its own committed fixtures, on every rendering it claims to support"
  if run_evaluator_fixtures; then
    echo "    every committed fixture (colon rendering, XML rendering, cross-line dedup, the" \
         "writer-exclusion's same-event correlation, both error paths) matches what" \
         "evaluate_events_for actually does."
  else
    overall=1
  fi

  echo
  if [[ ${overall} -eq 0 ]]; then
    echo "==> self-check PASSED — the method is internally consistent; nothing here proves the" \
         "measurement itself ran (that is --host, Task 16, attended)."
  else
    echo "==> self-check NOT PROVEN — see the lines above. A self-check that only fails when a" \
         "file is missing is not the guard this script exists to be." >&2
  fi
  return ${overall}
}

# SUPPORTED_ARCHES — the architectures Sysmon-for-Linux's own Microsoft
# packaging ships for. Checked LOCALLY, before ever attempting an
# install, so an unsupported architecture is reported as exactly that —
# never blamed on "the package repo is unreachable", review I9's own
# finding against the round-1 version.
SUPPORTED_ARCHES="x86_64 amd64 aarch64 arm64"

# ──────────────────────────────────────────────────────────────────────────
#  install_sysmon <host> <ssh_opts> — best-effort, environment-limit-aware.
#  Returns 0 on a confirmed install (and sets the global SYSMON_VERSION,
#  review M1), 2 for a named environment limit (architecture, no
#  systemd, no passwordless sudo), 1 for anything else — each with its
#  OWN exit code on the remote side, so the local message names exactly
#  which step failed rather than folding every non-sudo failure into one
#  "architecture, or the repo is unreachable" guess (review I9).
#  NOT exercised by this task — see this file's own header.
# ──────────────────────────────────────────────────────────────────────────
SYSMON_VERSION=""

install_sysmon() {
  local host="$1" ssh_opts="$2"
  local ssh_base="-o BatchMode=yes -o ConnectTimeout=8"
  local arch
  arch="$(ssh ${ssh_base} ${ssh_opts} "${host}" 'uname -m')" || {
    echo "  NOT PROVEN: could not reach ${host} over ssh (public-key auth; no password is" >&2
    echo "    configured or needed for the documented lab host)" >&2
    return 1
  }
  echo "  host architecture: ${arch}"
  if ! grep -qxF -- "${arch}" <<<"${SUPPORTED_ARCHES// /$'\n'}"; then
    echo "  ENVIRONMENT LIMIT: ${host} reports architecture \"${arch}\", which is not one of" >&2
    echo "    [${SUPPORTED_ARCHES}] — Sysmon-for-Linux's own packaging does not ship for it;" >&2
    echo "    not a tool defect" >&2
    return 2
  fi

  # Captured directly via set +e/set -e bracketing, NOT via
  # `if ! ssh ...; then rc=$?; fi` — `$?` right after a negated
  # `if ! cmd; then` is the NEGATION's own exit status (always 0 inside
  # that branch), never the original command's. Confirmed by hand:
  # `if ! false; then echo "$?"; fi` prints 0, not false's own status.
  set +e
  local out
  out="$(ssh ${ssh_base} ${ssh_opts} "${host}" '
      set -e
      if command -v sysmon >/dev/null 2>&1; then echo STEP=already-installed; exit 0; fi
      if [ ! -d /run/systemd/system ]; then echo STEP=no-systemd >&2; exit 10; fi
      if ! sudo -n true 2>/dev/null; then echo STEP=no-sudo >&2; exit 30; fi
      rel=$(lsb_release -rs 2>/dev/null) || { echo STEP=no-lsb-release >&2; exit 25; }
      if ! curl -fsSL "https://packages.microsoft.com/config/ubuntu/${rel}/packages-microsoft-prod.deb" -o /tmp/packages-microsoft-prod.deb; then
        echo STEP=curl-failed >&2; exit 40
      fi
      if ! sudo dpkg -i /tmp/packages-microsoft-prod.deb; then echo STEP=dpkg-failed >&2; exit 41; fi
      if ! sudo apt-get update -qq; then echo STEP=apt-update-failed >&2; exit 42; fi
      if ! sudo apt-get install -y -qq sysmonforlinux; then echo STEP=apt-install-failed >&2; exit 43; fi
      echo STEP=installed
    ' 2>&1)"
  local rc=$?
  set -e
  if [[ ${rc} -ne 0 ]]; then
    case "${rc}" in
      10) echo "  ENVIRONMENT LIMIT: ${host} has no systemd (/run/systemd/system absent) —" >&2
          echo "    Sysmon-for-Linux's own packaging assumes systemd; not a tool defect" >&2
          return 2 ;;
      30) echo "  ENVIRONMENT LIMIT: ${host} has no passwordless sudo — Sysmon cannot be" >&2
          echo "    installed unattended; not a tool defect" >&2
          return 2 ;;
      25) echo "  FAILED: could not determine the Ubuntu release (lsb_release -rs) on ${host} —" >&2
          echo "    needed to build the Microsoft package-repo URL. Output: ${out}" >&2
          return 1 ;;
      40) echo "  FAILED: downloading the Microsoft package-repo config from ${host} (curl)." >&2
          echo "    Output: ${out}" >&2
          return 1 ;;
      41) echo "  FAILED: dpkg -i packages-microsoft-prod.deb on ${host}. Output: ${out}" >&2
          return 1 ;;
      42) echo "  FAILED: apt-get update on ${host} after adding the Microsoft repo." >&2
          echo "    Output: ${out}" >&2
          return 1 ;;
      43) echo "  FAILED: apt-get install sysmonforlinux on ${host} — the package name or repo" >&2
          echo "    contents may be out of date (unverified by this task; see its report)." >&2
          echo "    Output: ${out}" >&2
          return 1 ;;
      *)  echo "  FAILED: installing Sysmon-for-Linux on ${host} (exit ${rc}). Output: ${out}" >&2
          return 1 ;;
    esac
  fi
  echo "  ${out}"

  SYSMON_VERSION="$(ssh ${ssh_base} ${ssh_opts} "${host}" \
    "dpkg-query -W -f='\${Version}' sysmonforlinux 2>/dev/null || echo unknown")"
  return 0
}

# push_sysmon_config <host> <ssh_opts>
# Review I10's fix: resolves the sysmon binary via `command -v sysmon`
# instead of hardcoding /opt/sysmon/sysmon (install_sysmon only ever
# PROVES "sysmon" is on PATH, never that specific path), and every step
# is explicitly guarded so a failure is reported by name rather than a
# bare `set -e` abort with no context — bash suspends `errexit` for the
# whole body of a function called as an `if`/`!` target (confirmed by
# hand: a `false` on line 2 of such a function did NOT stop line 3 from
# running), so relying on implicit propagation here would have been
# silently wrong regardless of how the caller wraps the call.
push_sysmon_config() {
  local host="$1" ssh_opts="$2"
  local ssh_base="-o BatchMode=yes -o ConnectTimeout=8"
  local sysmon_bin
  sysmon_bin="$(ssh ${ssh_base} ${ssh_opts} "${host}" 'command -v sysmon')" || {
    echo "  FAILED: could not resolve the sysmon binary's own path on ${host} via" >&2
    echo "    'command -v sysmon' — install_sysmon reported success but the binary is not" >&2
    echo "    on PATH" >&2
    return 1
  }
  local remote
  remote="$(ssh ${ssh_base} ${ssh_opts} "${host}" 'f=$(mktemp /tmp/sysmon-linux-persistence.XXXXXX.xml) && chmod 644 "$f" && echo "$f"')" || {
    echo "  FAILED: could not create a remote temp path for the config on ${host}" >&2
    return 1
  }
  scp ${ssh_base} ${ssh_opts} "${SYSMON_CONFIG}" "${host}:${remote}" || {
    echo "  FAILED: scp of ${SYSMON_CONFIG} to ${host}:${remote}" >&2
    return 1
  }
  ssh ${ssh_base} ${ssh_opts} "${host}" \
    "sudo '${sysmon_bin}' -accepteula -c '${remote}' || sudo '${sysmon_bin}' -accepteula -i '${remote}'" || {
    echo "  FAILED: applying the Sysmon config via ${sysmon_bin} on ${host}" >&2
    return 1
  }
  return 0
}

# ──────────────────────────────────────────────────────────────────────────
#  write_canary / collect_sysmon_events — review C3's fix: before trusting
#  ANY "nothing fired" result, confirm Sysmon is actually capturing
#  something on this host at all. Without this, four entirely different
#  failure modes (Sysmon never started, the collection command itself
#  failed, the capture window missed the write, the log rendering does
#  not match what evaluate_events_for expects) all collapsed into the
#  identical, LEGAL "Fired: []" outcome (C3's own rule 2: empty Fired is
#  paired-rule, not measured, by design) — making an unattributable
#  negative indistinguishable from a real one.
# ──────────────────────────────────────────────────────────────────────────
write_canary() {
  local host="$1" ssh_opts="$2" name="$3"
  local ssh_base="-o BatchMode=yes -o ConnectTimeout=8"
  ssh ${ssh_base} ${ssh_opts} "${host}" \
    "mkdir -p \$HOME/.config/systemd/user && p=\$HOME/.config/systemd/user/${name} && echo canary > \"\$p\" && sleep 1 && rm -f \"\$p\"" || {
    echo "  NOT PROVEN: could not plant the canary artefact on ${host}" >&2
    return 1
  }
  return 0
}

# collect_sysmon_events <host> <ssh_opts> <since> — unlike round 1, a
# failed collection is a named, loud failure (return 1), never silently
# swallowed into an empty string via `2>/dev/null || true`.
collect_sysmon_events() {
  local host="$1" ssh_opts="$2" since="$3"
  local ssh_base="-o BatchMode=yes -o ConnectTimeout=8"
  local out rc
  set +e
  out="$(ssh ${ssh_base} ${ssh_opts} "${host}" "journalctl -t sysmon --no-pager -o cat --since '${since}'" 2>&1)"
  rc=$?
  set -e
  if [[ ${rc} -ne 0 ]]; then
    echo "  NOT PROVEN: collecting Sysmon events from ${host} failed (journalctl exit ${rc}):" >&2
    echo "    ${out}" >&2
    return 1
  fi
  printf '%s' "${out}"
}

# ──────────────────────────────────────────────────────────────────────────
#  detonate_via_console_lifecycle <host> <goarch> <ssh_opts> <workdir> <log>
#  THE judgement call, implemented: mirrors
#  scripts/test/live-test-persist-linux.sh's own [2/3] arm exactly (same
#  cross-compile, same mktemp-on-remote symlink-race fix, same -test.run
#  pattern) rather than re-running that whole 3-arm script.
#
#  Review C1's fix: this function used to be called as
#  `log="$(detonate_via_console_lifecycle ...)"`, so the `tee`'d test
#  output INSIDE it landed in the `log` variable ahead of the path — the
#  operator never saw the live output at all, and the caller's
#  `require_test_ran` then grepped a multi-line blob as if it were a
#  filename, which can only ever report NOT PROVEN. The log PATH is now
#  built by the CALLER and passed in (the house pattern's own shape,
#  live-test-persist-linux.sh:269/274); this function writes to it via
#  `tee` and is never wrapped in `$( )`, so the operator sees the test
#  run live on the terminal, exactly as it would running the Go test
#  directly.
# ──────────────────────────────────────────────────────────────────────────
detonate_via_console_lifecycle() {
  local host="$1" goarch="$2" ssh_opts="$3" workdir="$4" log="$5"
  local ssh_base="-o BatchMode=yes -o ConnectTimeout=8"
  local bin="${workdir}/persist-measure-rig"
  if ! ( cd "${REPO_ROOT}" && GOOS=linux GOARCH="${goarch}" GOFLAGS=-mod=vendor go test -c -o "${bin}" ./controller/ ); then
    echo "  FAILED: cross-compiling the controller test binary (GOOS=linux GOARCH=${goarch})" >&2
    return 1
  fi
  local remote_bin
  remote_bin="$(ssh ${ssh_base} ${ssh_opts} "${host}" 'f=$(mktemp /tmp/persist-measure-rig.XXXXXX) && chmod 700 "$f" && echo "$f"')" || {
    echo "  FAILED: could not create a remote temp path for the test binary on ${host}" >&2
    return 1
  }
  scp ${ssh_base} ${ssh_opts} "${bin}" "${host}:${remote_bin}" || {
    echo "  FAILED: scp of the test binary to ${host}:${remote_bin}" >&2
    return 1
  }
  # Deliberately NOT `|| true`'d into silence and deliberately NOT
  # wrapped in a command substitution anywhere in this call chain — the
  # caller inspects ${log}'s CONTENT afterward (require_test_ran), never
  # this function's own exit code, because a FAIL here is a legitimate,
  # expected outcome this rig has to be able to see and name, not a
  # reason to abort before the operator gets to read why.
  ssh ${ssh_base} ${ssh_opts} "${host}" \
    "RD_LIVE=1 '${remote_bin}' -test.v -test.run '^(TestLiveLinuxPersistShellProfileFamily|TestLiveLinuxPersistSystemdUnitFamily)\$'; rc=\$?; rm -f '${remote_bin}'; exit \$rc" \
    2>&1 | tee "${log}"
  return 0
}

# test_outcome <logfile> <name> — prints PASS|FAIL|SKIP, or nothing if
# <name> never ran at all (no --- PASS/FAIL/SKIP line for it anywhere).
test_outcome() {
  local logfile="$1" name="$2" o
  for o in PASS FAIL SKIP; do
    if grep -qF -- "--- ${o}: ${name} (" "${logfile}"; then
      echo "${o}"
      return 0
    fi
  done
  echo ""
}

# require_test_ran <logfile> <name> <allowed-outcomes...> — review C2's
# restored house-pattern signature (scripts/test/live-test-persist-linux.sh's
# own require_test_ran): round 1 dropped the allowed-outcome parameter
# entirely and discarded the caller's own check of it, so PASS, FAIL
# *and* SKIP were all accepted as "ran" with no distinction. <allowed-
# outcomes...> is a single space-separated string (never a bash array —
# the same bash-3.2 empty-array hazard this file avoids everywhere else).
require_test_ran() {
  local logfile="$1" name="$2"
  shift 2
  local allowed="$*"
  local got
  got="$(test_outcome "${logfile}" "${name}")"
  if [[ -z "${got}" ]]; then
    echo "  NOT PROVEN: ${name} never ran — no --- PASS/FAIL/SKIP line for it in this run's output" >&2
    return 1
  fi
  if [[ " ${allowed} " == *" ${got} "* ]]; then
    return 0
  fi
  echo "  NOT PROVEN: ${name} reported ${got}, this rig only accepts [${allowed}] as proof here" >&2
  return 1
}

# ──────────────────────────────────────────────────────────────────────────
#  DETONATION_SUBTESTS (review C2, amended in round 2 per Minor 4): which
#  SUBTEST proves which technique, and which outcomes this rig accepts as
#  proof for it. Both systemd techniques are allowed to SKIP, for two
#  DIFFERENT documented environment limits in
#  `controller/persist_live_linux_test.go`: `systemd-system` skips when
#  not running as root (the documented lab host, `benji`, always hits
#  this), and `systemd-user` skips when no user session bus is reachable
#  for `systemctl --user` (`looksLikeNoSessionBus`, called at
#  `persist_live_linux_test.go:808` inside `runSystemdUnitRoundTrip` —
#  the function both systemd subtests actually run; `:1003` inside
#  `TestLiveLinuxPersistDiscoverRecoversWithoutTheLedger` is the same
#  helper used by a DIFFERENT test this rig never gates on) — a real,
#  named environment limit
#  the brief itself requires to "skip loudly", not a rig defect. Getting
#  this wrong is not Critical (the rig still writes no record either
#  way — it only ever misnames a real limit as NOT PROVEN instead of
#  SKIPPED), but the message matters: an operator reading "NOT PROVEN"
#  for a documented, expected environment limit would go looking for a
#  bug that is not there.
# ──────────────────────────────────────────────────────────────────────────
read -r -d '' DETONATION_SUBTESTS <<'EOF' || true
systemd-user|TestLiveLinuxPersistSystemdUnitFamily/systemd-user|PASS SKIP
systemd-system|TestLiveLinuxPersistSystemdUnitFamily/systemd-system|PASS SKIP
bashrc|TestLiveLinuxPersistShellProfileFamily/bashrc|PASS
zshrc|TestLiveLinuxPersistShellProfileFamily/zshrc|PASS
EOF

detonation_subtest_for() { printf '%s\n' "$DETONATION_SUBTESTS" | awk -F'|' -v id="$1" 'NF>=3 && $1==id {print $2}'; }
detonation_allowed_outcomes_for() { printf '%s\n' "$DETONATION_SUBTESTS" | awk -F'|' -v id="$1" 'NF>=3 && $1==id {print $3}'; }

# merge_detonation <out-file> <technique-id> <stack> <ran-at> <fired-csv> <note>
# Writes the Detonation record (pkg/persist.Detonation's own JSON shape —
# "ranAt" camelCase, verified against pkg/persist/opsec.go, NOT re-derived
# here) into --out, preserving every entry already there and the file's
# own "_comment" field.
merge_detonation() {
  local out="$1" tech="$2" stack="$3" ranat="$4" fired_csv="$5" note="$6"
  python3 - "${out}" "${tech}" "${stack}" "${ranat}" "${fired_csv}" "${note}" <<'PY'
import json
import sys

path, tech, stack, ranat, fired_csv, note = sys.argv[1:7]
with open(path, "r", encoding="utf-8") as f:
    doc = json.load(f)
doc.setdefault("detonations", {})
fired = [s for s in fired_csv.split(",") if s]
doc["detonations"][tech] = {"stack": stack, "ranAt": ranat, "fired": fired, "note": note}
with open(path, "w", encoding="utf-8") as f:
    json.dump(doc, f, indent=2, sort_keys=False)
    f.write("\n")
PY
}

# ──────────────────────────────────────────────────────────────────────────
#  run_measurement <host> — TASK 16 ONLY. See this file's own header.
# ──────────────────────────────────────────────────────────────────────────
run_measurement() {
  local host="$1"
  local goarch="${RD_PERSIST_GOARCH:-arm64}"
  local ssh_opts="${RD_PERSIST_SSH_OPTS:-}"
  local out="${RD_MEASURE_OUT:-${OPSEC_EVIDENCE}}"

  echo "==> installing Sysmon-for-Linux + $(basename "${SYSMON_CONFIG}") on ${host}"
  local install_rc=0
  install_sysmon "${host}" "${ssh_opts}" || install_rc=$?
  if [[ ${install_rc} -eq 2 ]]; then
    echo "==> SKIPPED (environment limit, not a tool defect) — see above." >&2
    return 2
  elif [[ ${install_rc} -ne 0 ]]; then
    echo "==> FAILED to install Sysmon-for-Linux on ${host}" >&2
    return 1
  fi
  echo "    Sysmon-for-Linux version: ${SYSMON_VERSION:-unknown}"

  if ! push_sysmon_config "${host}" "${ssh_opts}"; then
    echo "==> FAILED to push/apply the Sysmon config on ${host}" >&2
    return 1
  fi

  local workdir
  workdir="$(mktemp -d "${TMPDIR:-/tmp}/measure-persist-opsec-run.XXXXXX")"
  trap 'rm -rf "${workdir}"' RETURN

  echo
  echo "==> planting a canary artefact to confirm Sysmon is actually capturing, before trusting any 'nothing fired' result"
  local canary_name="measure-canary-$$-${RANDOM}.service"
  if ! write_canary "${host}" "${ssh_opts}" "${canary_name}"; then
    echo "==> NOT PROVEN — could not plant the canary artefact; aborting rather than running a" >&2
    echo "    detonation whose own 'nothing fired' outcome could not be trusted either way." >&2
    return 1
  fi
  sleep 2
  local canary_events
  if ! canary_events="$(collect_sysmon_events "${host}" "${ssh_opts}" "2 minutes ago")"; then
    echo "==> NOT PROVEN — collecting Sysmon events to confirm the canary failed; see above." >&2
    return 1
  fi
  # Routed through evaluate_events_for, NOT a raw `grep -qF -- "${canary_name}"`
  # (review round 2's own R120 ruling, both halves required together): the
  # canary artefact IS itself a systemd_unit_drop match (a .service file
  # under the watched ~/.config/systemd/user/ directory), so this is the
  # one place that can prove the FULL pipeline — collection AND parsing —
  # before any real detonation runs, rather than only proving Sysmon wrote
  # SOME line containing the canary's name. A parser that cannot read the
  # log (the exact regression this ruling closed) now fails here, by
  # name, before a single real technique is detonated.
  #
  # Review round 3's own Important finding, fixed here: checking ONLY
  # "did systemd_unit_drop fire anywhere in the window" is satisfiable by
  # an event this run never planted — any unrelated .service write under
  # ~/.config/systemd/user/, or (the realistic Task 16 shape: an attended
  # fix/re-run loop within the same "2 minutes ago" window) a STALE
  # canary from a PRIOR run. Filtering the collected text down to lines
  # that literally mention THIS run's own ${canary_name} FIRST, then
  # routing only those lines through the evaluator, ties both properties
  # together: a systemd_unit_drop result can now only come from a line
  # naming this exact, freshly-planted artefact (unique per run via `$$`
  # and `$RANDOM`), never an unrelated service and never a differently-
  # named canary from an earlier invocation.
  local canary_events_file="${workdir}/canary-events.txt"
  grep -F -- "${canary_name}" <<<"${canary_events}" > "${canary_events_file}" || true
  local canary_fired rc_canary
  set +e
  canary_fired="$(evaluate_events_for systemd-user "${canary_events_file}" 2>&1)"
  rc_canary=$?
  set -e
  if [[ ${rc_canary} -ne 0 ]]; then
    echo "==> NOT PROVEN: evaluating the canary's own collected events failed (exit ${rc_canary}:" >&2
    echo "    ${canary_fired}) — the parser cannot read this host's Sysmon log at all; aborting" >&2
    echo "    rather than running a detonation whose 'nothing fired' could not be trusted." >&2
    return 1
  fi
  if [[ " ${canary_fired} " != *" systemd_unit_drop "* ]]; then
    echo "==> NOT PROVEN: planted ${canary_name}, but no line naming it was both collected AND" >&2
    echo "    parsed by evaluate_events_for as systemd_unit_drop (fired=[${canary_fired}] over" >&2
    echo "    the lines that mention it) — either Sysmon did not capture the write, or the" >&2
    echo "    collected log's rendering does not match what this parser expects. An empty" >&2
    echo "    Fired for the real detonation below would be unfalsifiable without this;" >&2
    echo "    aborting rather than recording an unattributable 'nothing fired'." >&2
    return 1
  fi
  echo "    canary confirmed — a Sysmon event naming ${canary_name} specifically (not an" \
       "unrelated service, not a stale canary from an earlier run) was both collected and" \
       "correctly parsed by evaluate_events_for as systemd_unit_drop; an empty Fired below can" \
       "now only mean the shipped rules did not fire on the real detonation."

  echo
  echo "==> detonating all four catalogue Linux techniques through the real console lifecycle"
  local log="${workdir}/detonation.log"
  if ! detonate_via_console_lifecycle "${host}" "${goarch}" "${ssh_opts}" "${workdir}" "${log}"; then
    echo "==> FAILED — the detonation itself could not run (rig-mechanical failure, see above)." >&2
    return 1
  fi

  local parent_ok=0
  require_test_ran "${log}" TestLiveLinuxPersistShellProfileFamily PASS || parent_ok=1
  require_test_ran "${log}" TestLiveLinuxPersistSystemdUnitFamily PASS || parent_ok=1
  if [[ ${parent_ok} -ne 0 ]]; then
    echo "==> NOT PROVEN — the detonation's own parent tests did not both PASS; nothing below is a measurement." >&2
    return 1
  fi

  echo
  echo "==> collecting Sysmon events from the detonation window and evaluating the two shipped rules"
  local events
  if ! events="$(collect_sysmon_events "${host}" "${ssh_opts}" "5 minutes ago")"; then
    echo "==> NOT PROVEN — collecting the detonation's own Sysmon events failed; see above." >&2
    return 1
  fi
  local events_file="${workdir}/events.txt"
  printf '%s' "${events}" > "${events_file}"

  local ran_at stack
  ran_at="$(date -u +%Y-%m-%d)"
  stack="sysmon-for-linux ${SYSMON_VERSION:-unknown} + sigma $(basename "${RULE_SYSTEMD}") + $(basename "${RULE_SHELL}")"

  # Iterates artefact_ids(), NOT a fourth hand-typed copy of
  # "systemd-user systemd-system bashrc zshrc" (review I11) — a new
  # catalogue technique added to ARTEFACT_LIST now reaches this loop for
  # free; the old hardcoded list would have silently never detonated or
  # recorded it even after --self-check's [3/4] went green on the
  # artefact list alone.
  local id problems=0
  for id in $(artefact_ids); do
    local subtest allowed got
    subtest="$(detonation_subtest_for "${id}")"
    allowed="$(detonation_allowed_outcomes_for "${id}")"
    if [[ -z "${subtest}" ]]; then
      echo "  NOT PROVEN: ${id} has no entry in DETONATION_SUBTESTS — cannot gate its own record, no record written" >&2
      problems=1
      continue
    fi
    got="$(test_outcome "${log}" "${subtest}")"
    if [[ "${got}" == "PASS" ]]; then
      local fired rc
      set +e
      fired="$(evaluate_events_for "${id}" "${events_file}" 2>&1)"
      rc=$?
      set -e
      if [[ ${rc} -ne 0 ]]; then
        echo "  NOT PROVEN: evaluating ${id}'s own events failed (exit ${rc}: ${fired}) — no record written" >&2
        problems=1
        continue
      fi
      local fired_csv
      fired_csv="$(printf '%s' "${fired}" | tr ' ' ',')"
      if ! merge_detonation "${out}" "${id}" "${stack}" "${ran_at}" "${fired_csv}" \
        "attended run via measure-persist-opsec-linux.sh --host ${host}"; then
        echo "  NOT PROVEN: writing the Detonation record for ${id} into ${out} failed — no" >&2
        echo "    record written (the technique genuinely detonated and fired=[${fired_csv}]," >&2
        echo "    but that result could not be committed; see any Python error above)" >&2
        problems=1
        continue
      fi
      echo "  ${id}: ${subtest} PASSed — recorded fired=[${fired_csv}]"
    elif [[ -n "${got}" ]] && [[ " ${allowed} " == *" ${got} "* ]]; then
      echo "  SKIPPED (environment limit): ${subtest} reported ${got} — no record written for ${id}" >&2
    else
      echo "  NOT PROVEN: ${subtest} reported '${got:-<never ran>}', this rig only accepts [${allowed}]" \
           "as proof for ${id} — no record written" >&2
      problems=1
    fi
  done

  echo
  if [[ ${problems} -ne 0 ]]; then
    echo "==> NOT PROVEN overall — see the lines above; any record written above for a technique" >&2
    echo "    that genuinely PASSed is still trustworthy on its own, but this run as a whole did" >&2
    echo "    not prove everything it set out to." >&2
    return 1
  fi
  echo "==> wrote Detonation records into ${out} for every technique whose own subtest PASSed."
}

case "${1:-}" in
  --self-check)
    require_python3
    self_check
    ;;
  --host)
    [[ -n "${2:-}" ]] || { usage; exit 2; }
    require_python3
    run_measurement "$2"
    ;;
  -h|--help|"")
    usage
    exit 2
    ;;
  *)
    usage
    exit 2
    ;;
esac
