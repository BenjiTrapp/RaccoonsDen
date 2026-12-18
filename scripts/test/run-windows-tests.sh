#!/usr/bin/env bash
# ──────────────────────────────────────────────────────────────────────────
#  run-windows-tests.sh — Task 1 (2026-11-11 pre-merge remediation): the
#  thing that makes the Windows half of this branch's test suite
#  EXECUTABLE at all. A `test-windows` CI job has named required tests
#  since this branch's early commits and has never run once, because no
#  GitHub Action can run on this repository at present (R153) — see this
#  task's own report for the measured push/trigger state. This script is
#  the local substitute: it cross-compiles the four platform-dependent
#  test packages for windows/arm64, ships them plus a real repo checkout
#  to a lab host over SSH, runs them there, and applies the IDENTICAL
#  required-test gate .github/workflows/ci.yml applies — from the SAME
#  list file (scripts/test/windows-required-tests.txt), so the two
#  consumers can never silently disagree about what "ran" means.
#
#  LAB PLUMBING, NOT A MEASUREMENT RUN. This task builds the runner; it
#  does not execute it against the host — that is Task 2's job,
#  attended. Running `go test ./scripts/test/` (below) only proves the
#  GUARD around the required-test list; it never touches RD_WIN_HOST.
#  `bash -n` and, where available, `shellcheck` are this task's own
#  verification of THIS file.
#
#  REVIEW ROUND 2 (two Critical, eight Important) FIXED HERE:
#    C-1  each binary now runs with its CWD set to its OWN package
#         directory inside the checkout, not the checkout root. The
#         brief's step 6.3 said "from the checkout root"; the controller's
#         own ruling records that the brief was wrong, not the
#         implementation of it — `go test` (and therefore ci.yml) sets the
#         CWD to the package directory, and 17 of 55 required tests read
#         `testdata/…` or `../../docs/…` relative to IT, not the repo
#         root. See run_lines below, generated per package.
#    C-2  the pulled-back combined log now lands in
#         docs/superpowers/evidence/2026-11-11-windows-run/ (tracked, per
#         the Global Constraints), never inside WORKDIR — the local
#         scratch dir `cleanup` below deletes on every exit path. The
#         previous version printed the log's path and then deleted it in
#         the same breath.
#    I-1  the pass/fail gate (name_passed, below) anchors to the START of
#         a line and requires the trailing " (" a top-level "--- PASS:
#         Name (0.00s)" line carries — a subtest's own indented
#         "    --- PASS: Name/row (...)" line no longer satisfies its
#         FAILED parent. ci.yml's own pwsh reader got the matching fix.
#    I-2  required_test_names (below) now strips a trailing \r, an inline
#         '#' comment, and leading/trailing whitespace — matching ci.yml's
#         pwsh reader exactly instead of only matching it on files that
#         happen not to exercise the difference. windows_required_test.go
#         now ALSO shells out to this function and to ci.yml's own pwsh
#         pipeline and asserts all three agree — tested, not just
#         commented as equivalent.
#    I-4  a missing or unreadable list file is a hard error at the top of
#         this script (not three cross-compiles and a scp away from one),
#         and a list that parses to zero names after filtering is a hard
#         error at gate time — this script had NEITHER check before and
#         would print "all 0 Windows-only tests ran and passed" and exit 0.
#    I-5  REMOTE_ROOT is stripped of the trailing \r that PowerShell's own
#         CRLF line ending leaves behind after `$(...)` strips only the
#         final \n — uncaught, that \r broke `tar -x -C` and made
#         `cleanup`'s own Test-Path false, silently leaving the scratch
#         dir on the host while reporting it "already gone".
#    I-8  refuses to run against a dirty working tree (git archive ships
#         HEAD; go test -c compiles the working tree — on a dirty tree
#         those are two different revisions) unless RD_WIN_ALLOW_DIRTY=1,
#         and prints the shipped HEAD sha in the shipping banner either
#         way, so the log says which revision was measured.
#  I-3 and I-7 are fixed in scripts/test/windows_required_test.go, not
#  here (the reverse-direction guard, and a guard over .gitignore).
#  I-6 (four hand-maintained copies of "the four platform-dependent
#  packages") is PARTIALLY closed: the per-package run commands below are
#  now GENERATED from PACKAGES in a loop, not a second hardcoded list.
#  Two other copies remain and are named, not closed, in the PACKAGES
#  comment below, because closing them crosses a shell/YAML or shell/Go
#  boundary with no shared machine-readable format.
#
#  WHICH ARCHITECTURE, AND WHY IT IS A KNOB NOW (RD_WIN_GOARCH, default
#  arm64): the documented lab host (tdc@192.168.64.4) is Windows 11 Pro
#  ARM64 build 10.0.26200 — native arm64 execution, no emulation to
#  confound a result, the same reasoning
#  scripts/test/join-windows-rascal.sh's own header gives for its pure-Go
#  rascal build on this identical host. All four packages here are pure
#  Go (confirmed: `GOOS=windows GOARCH=arm64 CGO_ENABLED=0 go test -c`
#  builds all four clean — 7.1M / 5.7M / 42M / 8.5M, measured the same
#  day this file was written). The GOAD range that finally produced a
#  measurement is amd64 (`win2019-server-x64-template`, read out of the
#  range's own configuration rather than guessed), and a hardcoded arm64
#  simply could not run there — hence the knob, defaulted to the value
#  this file was written with so no existing invocation changes.
#
#  WHICH TRANSPORT (RD_WIN_TRANSPORT, default ssh): SSH was the only
#  transport this script had, because Task 1's own brief named it — "Ship
#  a checkout with `git archive HEAD | ssh … tar x`", default host
#  `tdc@192.168.64.4`, key already installed — over
#  .claude/memories/build-and-test.md's older preference for WinRM. That
#  default is unchanged and that reasoning still stands.
#
#  A WINRM PATH EXISTS BECAUSE A REAL LAB COULD NOT BE REACHED ANY OTHER
#  WAY, measured 2026-11-23, not anticipated: all three Windows hosts in
#  the GOAD range have port 22 CLOSED and only WinRM-HTTPS (5986) open;
#  the range is reachable only through a SOCKS5 proxy on a jump host; and
#  that jump host's own sshd refuses port forwarding ("administratively
#  prohibited"), so the WinRM client cannot run on the operator's machine
#  at all — it runs ON the jump host, which also stages the archives the
#  Windows host then pulls over HTTP. Every one of those four facts was
#  established by a read-only probe before a line of this was written.
#  See remote_ps, ship_payload and serve_start for the mechanics and for
#  the measurements that chose them.
#
#  WHY SHIP A CHECKOUT AT ALL, rather than just the four compiled test
#  binaries: some pkg/command tests parse the repo's OWN docs (R153
#  triage item 4), and `actions/checkout@v4` is what the CI lane this
#  script substitutes for would have given them. A bare test binary with
#  no checkout beside it would fail those tests for a reason that has
#  nothing to do with the thing under test. `git archive HEAD` measured
#  118.3 MB / 2850 files the day this was written — local network, no
#  concern.
#
#  WHY POWERSHELL EXPLICITLY ON EVERY REMOTE INVOCATION, rather than
#  relying on whatever OpenSSH's own configured default shell is: this
#  script does not know, and should not have to know, whether the
#  server's `DefaultShell` registry value is cmd.exe or powershell.exe.
#  Every remote command below is `ssh … powershell -NoProfile
#  -NonInteractive -Command -`, with the actual script fed over stdin —
#  which runs correctly whether the outer shell cmd.exe invokes it or an
#  outer powershell.exe nests it, and avoids the quoting hazards of
#  passing a whole script as one argv string through two shells.
#
#  PROVEN BY NAME, NOT BY EXIT STATUS — the same discipline ci.yml's own
#  "Prove the Windows-only tests actually ran" step states for itself:
#  a `go test` exit code from the remote run is not trusted on its own
#  (a build-tag mistake could compile a windows-only test out and still
#  exit 0 with nothing to show it happened). Every name in
#  scripts/test/windows-required-tests.txt must appear as its own
#  top-level "--- PASS: <name> (" line in the pulled-back combined log, or
#  this script prints the missing names and exits non-zero — the exact
#  same check ci.yml's pwsh step applies, read from the exact same file.
#
#  Usage:
#     ./scripts/test/run-windows-tests.sh
#
#  Env overrides:
#     RD_WIN_HOST=tdc@192.168.64.4        the lab host (user@host for the ssh
#                                          transport; a bare address for winrm)
#     RD_WIN_TRANSPORT=ssh|winrm          how to reach it (default ssh)
#     RD_WIN_GOARCH=arm64|amd64           what to cross-compile for (default
#                                          arm64 — the documented host)
#     RD_WIN_SSH_OPTS="-i ~/.ssh/id"      extra ssh/scp options, space-separated
#
#   winrm transport only:
#     RD_WIN_STAGE=user@jumphost          runs the WinRM client and stages the
#                                          archives; required
#     RD_WIN_USER / RD_WIN_DOMAIN         the Windows account; USER required
#     RD_WIN_PASS                         its password — env only, never argv,
#                                          never a file; required
#     RD_WIN_HTTP_HOST                    the address the WINDOWS host uses to
#                                          reach RD_WIN_STAGE; required
#     RD_WIN_SOCKS=127.0.0.1:1080         a SOCKS5 proxy on RD_WIN_STAGE
#     RD_WIN_CLIENT=/tmp/.rd-winrm        the cmd/tdcwinrm binary there
#     RD_WIN_HTTP_PORT=18080              the staging HTTP port
#     RD_WIN_STAGE_DIR=/tmp/rd-winstage   where the archives are staged
#     RD_WIN_SERVE_TTL=1800               seconds the stager may serve for
#     RD_WIN_WINRM_TIMEOUT=3000s          per-command WinRM timeout
#
#     RD_WIN_LOG_OUT=/path/to/out.log     where the pulled-back combined log is
#                                          written (default: a timestamped file
#                                          under docs/superpowers/evidence/
#                                          2026-11-11-windows-run/, which is
#                                          TRACKED — see C-2 above)
#     RD_WIN_ALLOW_DIRTY=1                proceed despite a dirty working tree
#                                          (see I-8 above); off by default
#     RD_FORCE_REGISTRY_RUN_KEY_TESTS=1   forwarded to the remote test run
#                                          verbatim, only when set here —
#                                          Task 4's A/B kill experiment needs
#                                          this path; a runner that silently
#                                          dropped it would make that proof
#                                          impossible
#     RD_SKIP_REGISTRY_RUN_KEY_TESTS=1    forwarded the same way
# ──────────────────────────────────────────────────────────────────────────
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
REQUIRED_LIST="${REPO_ROOT}/scripts/test/windows-required-tests.txt"

# I-4: a missing or unreadable list file used to surface only as a bare,
# uncaptioned `grep` stderr line buried inside a process substitution, with
# the script then reporting "all 0 Windows-only tests ran and passed" and
# exiting 0 — the "always passes" half of the dispatch's own worry about
# this exact gate. Checked here, first, before a single cross-compile runs.
[[ -r "${REQUIRED_LIST}" ]] || {
  echo "missing or unreadable required-test list: ${REQUIRED_LIST}" >&2
  exit 1
}

RD_WIN_HOST="${RD_WIN_HOST:-tdc@192.168.64.4}"
# Deliberately a plain, UNQUOTED string rather than a bash array — see
# scripts/test/live-test-persist-linux.sh's own header for why: an empty
# bash array's "${arr[@]}" expansion is unbound under `set -u` on bash 3.2
# (macOS's shipped /bin/bash), and this value is meant to word-split when
# an operator actually sets it (e.g. "-i ~/.ssh/id_ed25519").
RD_WIN_SSH_OPTS="${RD_WIN_SSH_OPTS:-}"
SSH_BASE_OPTS="-o BatchMode=yes -o ConnectTimeout=8"
RD_WIN_ALLOW_DIRTY="${RD_WIN_ALLOW_DIRTY:-}"

# ── TRANSPORT ─────────────────────────────────────────────────────────────
# RD_WIN_TRANSPORT selects how this script reaches the host, and DEFAULTS TO
# `ssh` so that an invocation written against the documented host keeps
# behaving exactly as it did. `winrm` exists because the lab that finally
# produced a measurement could not be reached any other way: all three Windows
# hosts in it have port 22 CLOSED and only WinRM-HTTPS (5986) open, they sit
# behind a SOCKS5 proxy on a jump host, and that jump host's own sshd refuses
# port forwarding ("administratively prohibited"), so the WinRM client has to
# run ON the jump host rather than on the operator's machine.
#
# WHAT EACH TRANSPORT NEEDS:
#   ssh    RD_WIN_HOST=user@host, a key, and OpenSSH on the host.
#   winrm  RD_WIN_HOST=<bare address>, RD_WIN_STAGE=<ssh target that runs the
#          client and serves the archives>, RD_WIN_USER, RD_WIN_PASS (env
#          only — never argv), RD_WIN_HTTP_HOST=<address the Windows host uses
#          to reach RD_WIN_STAGE>, and optionally RD_WIN_DOMAIN /
#          RD_WIN_SOCKS / RD_WIN_CLIENT.
RD_WIN_TRANSPORT="${RD_WIN_TRANSPORT:-ssh}"

# RD_WIN_GOARCH was a hardcoded `arm64` until a lab with amd64 hosts turned up.
# It is a knob rather than a detection because the right answer is a property
# of the HOST, which this script cannot ask before it has already cross-
# compiled: the documented Windows 11 host is arm64 (native, no emulation to
# confound a result), the GOAD range's win2019-server-x64 hosts are amd64, and
# the range's own configuration is where that was read rather than guessed.
RD_WIN_GOARCH="${RD_WIN_GOARCH:-arm64}"

RD_WIN_STAGE="${RD_WIN_STAGE:-}"
RD_WIN_CLIENT="${RD_WIN_CLIENT:-/tmp/.rd-winrm}"
RD_WIN_USER="${RD_WIN_USER:-}"
RD_WIN_DOMAIN="${RD_WIN_DOMAIN:-}"
RD_WIN_SOCKS="${RD_WIN_SOCKS:-}"
RD_WIN_HTTP_HOST="${RD_WIN_HTTP_HOST:-}"
RD_WIN_HTTP_PORT="${RD_WIN_HTTP_PORT:-18080}"
# A FIXED, DISCOVERABLE NAME, for sweep_stale_scratch_dirs' own reason (R152's
# inversion): a killed run cannot clean up after itself, so the NEXT run has to
# be able to find what it left. A fresh random name per run would accumulate
# one orphan per kill.
RD_WIN_STAGE_DIR="${RD_WIN_STAGE_DIR:-/tmp/rd-winstage}"
# The staging HTTP server's hard upper bound, enforced ON THE STAGING HOST by
# `timeout`, not by a promise from this script — see serve_start.
RD_WIN_SERVE_TTL="${RD_WIN_SERVE_TTL:-1800}"
RD_WIN_WINRM_TIMEOUT="${RD_WIN_WINRM_TIMEOUT:-3000s}"
# Never defaulted to a visible value and never passed on argv: remote_ps feeds
# it to the staging shell's stdin, so it appears in no process table on either
# machine.
RD_WIN_PASS="${RD_WIN_PASS:-}"

case "${RD_WIN_TRANSPORT}" in
ssh) ;;
winrm)
  missing_cfg=()
  [[ -n "${RD_WIN_STAGE}" ]] || missing_cfg+=("RD_WIN_STAGE")
  [[ -n "${RD_WIN_USER}" ]] || missing_cfg+=("RD_WIN_USER")
  [[ -n "${RD_WIN_PASS}" ]] || missing_cfg+=("RD_WIN_PASS")
  [[ -n "${RD_WIN_HTTP_HOST}" ]] || missing_cfg+=("RD_WIN_HTTP_HOST")
  if [[ ${#missing_cfg[@]} -gt 0 ]]; then
    echo "RD_WIN_TRANSPORT=winrm needs these unset variables: ${missing_cfg[*]}" >&2
    echo "See this script's TRANSPORT section for what each one is." >&2
    exit 1
  fi
  # RD_WIN_HOST IS CHECKED FOR ITS SHAPE, NOT ONLY FOR BEING SET, and this gate
  # did not look at it at all. Its default is `tdc@192.168.64.4` -- the
  # `user@host` form the SSH transport needs -- and the winrm client is handed it
  # as `-host ${RD_WIN_HOST}`, which is not an address. So the script's own
  # documented default, under the transport this gate exists for, produces a
  # client that cannot connect, while four other variables were checked.
  #
  # The TRANSPORT section above already says "RD_WIN_HOST=<bare address>" for
  # winrm. This is that sentence made enforceable.
  case "${RD_WIN_HOST}" in
  *@*)
    echo "RD_WIN_TRANSPORT=winrm needs RD_WIN_HOST as a BARE address, got '${RD_WIN_HOST}'." >&2
    echo "The user@host form belongs to the ssh transport; winrm takes the user in" >&2
    echo "RD_WIN_USER and the address alone in RD_WIN_HOST -- it is passed to the" >&2
    echo "client as '-host <address>'. Note that this script's own default is the" >&2
    echo "ssh form, so the default is wrong for this transport and always was." >&2
    exit 1
    ;;
  "")
    echo "RD_WIN_TRANSPORT=winrm needs RD_WIN_HOST set to the Windows host's address." >&2
    exit 1
    ;;
  esac
  ;;
*)
  echo "RD_WIN_TRANSPORT must be 'ssh' or 'winrm', got '${RD_WIN_TRANSPORT}'" >&2
  exit 1
  ;;
esac

# Built once, here, rather than inside remote_ps: an empty flag must expand to
# NOTHING, and `${x:+-flag $x}` inside a command line is where that goes wrong
# quietly.
WINRM_FLAGS=""
if [[ -n "${RD_WIN_SOCKS}" ]]; then
  WINRM_FLAGS="${WINRM_FLAGS} -socks ${RD_WIN_SOCKS}"
fi
if [[ -n "${RD_WIN_DOMAIN}" ]]; then
  WINRM_FLAGS="${WINRM_FLAGS} -domain ${RD_WIN_DOMAIN}"
fi
HTTP_BASE="http://${RD_WIN_HTTP_HOST}:${RD_WIN_HTTP_PORT}"

# PACKAGES — this script's own single copy of "the four platform-
# dependent packages". The per-package run commands built in step 3 below
# are GENERATED from this array in a loop (review finding I-6's partial
# fix); before this fix they were a second, independently hand-maintained
# list fifteen lines below this one in the same file.
#
# Two OTHER copies of this same four-element set still exist, named here
# rather than closed, because closing either crosses a format boundary
# this script cannot read or write at setup time:
#   - .github/workflows/ci.yml's own `go test -v -count=1 ./pkg/persist/
#     ./pkg/persistwire/ ./pkg/command/ ./pkg/dllhunt/` invocation — a
#     different file, a different language, consumed by GitHub Actions.
#   - scripts/test/windows_required_test.go's own `windowsOnlyPackages`
#     — same shape, across a shell/Go boundary.
# Cheapest break for either: add a fifth gated package here without also
# adding it there. It would be cross-compiled and shipped by THIS script
# but never run by CI (copy 1 stale) or never checked for windows-only
# gate membership by guard 3 (copy 4 stale) — two silent omissions from
# one addition, neither of which this script or its own guard suite can
# detect on its own.
PACKAGES=(pkg/persist pkg/persistwire pkg/command pkg/dllhunt)

# I-8: `git archive HEAD` (step 2) ships the last COMMIT; `go test -c`
# (step 1) compiles the WORKING TREE. On a clean tree these are the same
# revision; on a dirty one — the normal state while Task 2/Task 4 are
# mid-edit — they silently are not, and a failure that produces reads as
# a Windows defect rather than "you ran this with uncommitted changes".
#
# N-1 (round-2 re-review): the ORIGINAL form of this check used `git
# status --porcelain`, which also flags UNTRACKED files — and C-2's own
# fix writes this script's pulled-back log into a tracked-but-often-
# empty-until-then directory, and this repo's own
# scripts/test/join-windows-rascal.sh.orig sits untracked beside this
# script by design (left alone on purpose, per this task's own dispatch).
# Both meant every ordinary invocation refused by default, forcing
# RD_WIN_ALLOW_DIRTY=1 — the exact override whose use is how this round's
# own accidental host contact happened — even though neither an
# untracked log this run is about to write NOR an untracked file this
# task was told not to touch can ever cause the "shipped a different
# revision than compiled" hazard this check exists to catch:
# `git archive HEAD` only ever ships TRACKED content, so an untracked
# file can never disagree between what is shipped and what is compiled.
# `git diff --quiet HEAD` checks exactly that — tracked modifications
# against HEAD, staged or not — and is blind to untracked files by
# construction, which is what makes it the right predicate rather than a
# weaker version of the same one.
set +e
( cd "${REPO_ROOT}" && git diff --quiet HEAD )
tree_dirty=$?
set -e
if [[ ${tree_dirty} -ne 0 ]]; then
  dirty="$(cd "${REPO_ROOT}" && git diff --name-only HEAD)"
  if [[ "${RD_WIN_ALLOW_DIRTY}" != "1" ]]; then
    echo "refusing to run: TRACKED files differ from HEAD. 'git archive HEAD' (step 2) ships the" >&2
    echo "last COMMIT; 'go test -c' (step 1) compiles the WORKING TREE — with tracked" >&2
    echo "modifications present, those are two different revisions, silently. (An UNTRACKED" >&2
    echo "file, such as this script's own evidence log before its first write, or a file this" >&2
    echo "task was told not to touch, is not the hazard this check is for: git archive HEAD" >&2
    echo "never ships one, so it can never disagree with what go test -c compiles.) Modified" >&2
    echo "tracked paths:" >&2
    echo "${dirty}" >&2
    echo "Commit or stash first, or set RD_WIN_ALLOW_DIRTY=1 to proceed anyway (the shipped" >&2
    echo "HEAD sha is printed in the step-2 banner either way, so the log still says which" >&2
    echo "revision was measured)." >&2
    exit 1
  fi
  echo "WARNING: tracked files differ from HEAD (RD_WIN_ALLOW_DIRTY=1, proceeding anyway). Modified tracked paths:" >&2
  echo "${dirty}" >&2
fi
HEAD_SHA="$(cd "${REPO_ROOT}" && git rev-parse HEAD)"

# C-2: the combined log this script pulls back from the host is the ONE
# deliverable Task 2 exists to produce. It must never land inside WORKDIR
# (below), which `cleanup`'s trap removes on every exit path — the defect
# this review round caught: the previous version printed the log's local
# path and then deleted it in the same breath, on both the pass and the
# fail path. docs/superpowers/evidence/2026-11-11-windows-run/ is
# TRACKED (the Global Constraints require evidence there, not under the
# git-ignored .superpowers/), created here if it does not exist yet.
EVIDENCE_DIR="${REPO_ROOT}/docs/superpowers/evidence/2026-11-11-windows-run"
mkdir -p "${EVIDENCE_DIR}"
RUN_TIMESTAMP="$(date -u +%Y%m%dT%H%M%SZ)"
LOG_OUT="${RD_WIN_LOG_OUT:-${EVIDENCE_DIR}/win-test-${RUN_TIMESTAMP}.log}"

# ──────────────────────────────────────────────────────────────────────────
#  required_test_names — I-2's fix: strips a trailing '\r' (CRLF line
#  endings), an inline '#' comment (not only a whole-line one), and
#  leading/trailing whitespace, in that order — the EXACT reader shape
#  .github/workflows/ci.yml's pwsh pipeline and
#  scripts/test/windows_required_test.go's own readRequiredList must also
#  use. windows_required_test.go's TestAllThreeRequiredListReadersAgree
#  shells out to THIS function (not a re-implementation of it) and
#  asserts its output matches the other two readers — tested agreement,
#  not an asserted one.
# ──────────────────────────────────────────────────────────────────────────
required_test_names() {
  sed -e 's/\r$//' -e 's/#.*$//' -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//' "${REQUIRED_LIST}" | grep -v '^$'
}

# name_passed <name> <logfile> — I-1's fix: anchored to the START of a
# line (grep -E "^...") and requiring the trailing " (" that only a
# top-level "--- PASS: Name (0.00s)" line carries. The previous
# `grep -qF -- "--- PASS: ${name}"` was an unanchored substring match, so
# a FAILED parent's own indented "    --- PASS: Name/row (...)" subtest
# line satisfied it — four required names are subtest parents, two of
# them (TestSlotRevertIsIdempotentWhenTheGenuineIsAlreadyBack,
# TestSlotVerifyUsesTheRecordedGenuineHash) added by controller ruling
# P11. Extracted and run directly by
# windows_required_test.go's TestGateAnchorsOnTopLevelPassLinesNotSubtests
# against a synthetic log carrying exactly that shape.
name_passed() {
  local name="$1" logfile="$2"
  grep -qE "^--- PASS: ${name} \(" "${logfile}"
}

WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/run-windows-tests.XXXXXX")"
REMOTE_ROOT=""
SERVE_PID=""

# ──────────────────────────────────────────────────────────────────────────
#  remote_ps — THE ONE SEAM. Reads a PowerShell script on stdin, runs it on
#  the host, and passes its stdout and stderr straight through, so a caller
#  can capture it with "$(...)" or let it stream. Every remote call in this
#  file goes through here; before this function there were five independent
#  `ssh … powershell -NoProfile -NonInteractive -Command -` call sites, and a
#  second transport would have meant editing all five.
#
#  WHY -EncodedCommand ON THE WINRM PATH, rather than the same stdin trick:
#  there is no stdin to use. The WinRM client takes its command as argv, and
#  that argv has to survive this shell, the staging host's shell AND cmd.exe
#  on the other side. Base64 of UTF-16LE is [A-Za-z0-9+/=] only, so it crosses
#  all three untouched — and it is exactly the encoding `powershell
#  -EncodedCommand` already expects, so nothing on the host has to decode it.
#
#  $ProgressPreference IS SILENCED on the winrm path because PowerShell 5.1
#  writes its progress records to the stderr stream as CLIXML when it has no
#  console, and a `Test-NetConnection` or a `WebClient` download then buries
#  the real output under several kilobytes of XML. Measured, not feared.
# ──────────────────────────────────────────────────────────────────────────
remote_ps() {
  case "${RD_WIN_TRANSPORT}" in
  ssh)
    ssh ${SSH_BASE_OPTS} ${RD_WIN_SSH_OPTS} "${RD_WIN_HOST}" powershell -NoProfile -NonInteractive -Command -
    ;;
  winrm)
    local b64
    b64="$({ printf '%s\n' "\$ProgressPreference='SilentlyContinue'"; cat; } |
      iconv -f UTF-8 -t UTF-16LE | base64 | tr -d '\n')"
    # The credential goes to the STAGING SHELL'S STDIN and nowhere else: not
    # argv (readable in /proc on the staging host), not a file, not this
    # script's own environment on the far side beyond the one process.
    printf '%s\n' "${RD_WIN_PASS}" |
      ssh ${SSH_BASE_OPTS} "${RD_WIN_STAGE}" \
        "read -r p; RD_TDC_PASS=\"\$p\" ${RD_WIN_CLIENT} -host ${RD_WIN_HOST} -https -insecure${WINRM_FLAGS} -user ${RD_WIN_USER} -timeout ${RD_WIN_WINRM_TIMEOUT} powershell -NoProfile -NonInteractive -EncodedCommand ${b64}"
    ;;
  esac
}

# serve_start / serve_stop — the staging host serves the two archives over
# HTTP for the length of the pull, and only then.
#
# WHY A PULL AT ALL: WinRM cannot carry 200 MB. The WS-Management envelope is
# capped at 153600 bytes by the client's own parameters, so pushing the
# checkout plus four test binaries as base64 would be some 1,800 round trips
# through a SOCKS proxy. Measured on the lab topology instead: 137 MiB
# operator → staging in 25 s over scp, staging → Windows host in under two
# seconds, extract 4 s. The Windows host was confirmed able to reach the
# staging host before any of this was built, by a read-only probe.
#
# `timeout` RUNS ON THE STAGING HOST, not here. If this local process is
# killed its EXIT trap never runs — the same hazard sweep_stale_scratch_dirs
# exists for — and an HTTP server left listening on a lab host is worse than
# a leftover scratch directory. The TTL bounds it without this script having
# to survive to enforce it.
serve_start() {
  ssh ${SSH_BASE_OPTS} "${RD_WIN_STAGE}" \
    "cd '${RD_WIN_STAGE_DIR}' && exec timeout ${RD_WIN_SERVE_TTL} python3 -m http.server ${RD_WIN_HTTP_PORT} --bind 0.0.0.0" \
    >/dev/null 2>&1 &
  SERVE_PID=$!

  # CONFIRMED BY ss, AS THE STOP IS. This used to be `sleep 2` and nothing else:
  # a backgrounded ssh whose own failure is invisible, so a server that never
  # started left serve_stop reporting "port free, confirmed by ss" -- a true
  # statement about a port nothing had ever bound, printed as if it described a
  # server being shut down. The ssh is backgrounded, so its exit status is not
  # available here; the port is.
  local waited=0
  while [ "${waited}" -lt 10 ]; do
    if ssh ${SSH_BASE_OPTS} "${RD_WIN_STAGE}" \
      "ss -tln | grep -q ':${RD_WIN_HTTP_PORT} '" >/dev/null 2>&1; then
      printf '%s\n' "    staging HTTP server listening on port ${RD_WIN_HTTP_PORT} (confirmed by ss)"
      return 0
    fi
    sleep 1
    waited=$((waited + 1))
  done

  printf '%s\n' "FATAL: the staging HTTP server is not listening on port ${RD_WIN_HTTP_PORT}" >&2
  printf '%s\n' "       after ${waited}s. The host PULLS its payload over this port, so" >&2
  printf '%s\n' "       nothing downstream can work -- and without this check the failure" >&2
  printf '%s\n' "       surfaces as a Windows host that cannot fetch its archives, which is" >&2
  printf '%s\n' "       a different fault from the one that happened." >&2
  return 1
}

# PROVEN BY QUERY, exactly like cleanup()'s own removal check and for the same
# reason: killing the local ssh client does not by itself prove the remote
# python process exited, and `ss` is the only thing that can say so.
serve_stop() {
  if [[ -n "${SERVE_PID}" ]]; then
    kill "${SERVE_PID}" 2>/dev/null || true
    SERVE_PID=""
  fi
  # `http[.]server`, NOT `http.server` — AND THAT BRACKET IS THE WHOLE POINT.
  # `pkill -f` matches against full command lines, including the command line
  # of the very shell running the pkill, which contains the pattern as a
  # literal. Spelled plainly, this remote shell kills ITSELF before reaching
  # the `ss` check below, the `|| true` swallows it, and the function reports
  # nothing at all while looking like it ran — an empty answer that passes for
  # a verified one. Measured the hard way: a hand-run cleanup with the plain
  # spelling produced no output whatsoever and left the staging directory in
  # place. As a regex `http[.]server` matches the server's `http.server`,
  # while the killer's own literal `http[.]server` does not match it back.
  #
  # AND THE `|| true` IS NOT BARE. A failed ssh -- a dropped network, a refused
  # key -- used to make this function print NOTHING and return 0, which is the
  # same "empty answer that passes for a verified one" the paragraph above
  # describes, one line below the paragraph. The status is swallowed on purpose,
  # because this runs from the exit trap and must not replace the real exit
  # code; what it may not do is stay silent.
  if ! ssh ${SSH_BASE_OPTS} "${RD_WIN_STAGE}" \
    "pkill -f 'http[.]server ${RD_WIN_HTTP_PORT}' >/dev/null 2>&1; sleep 1; if ss -tln | grep -q ':${RD_WIN_HTTP_PORT} '; then echo '    FAILED to stop the staging HTTP server on port ${RD_WIN_HTTP_PORT} - still listening'; else echo '    staging HTTP server stopped (port ${RD_WIN_HTTP_PORT} free, confirmed by ss)'; fi"; then
    printf '%s\n' "    COULD NOT REACH ${RD_WIN_STAGE} to stop the staging HTTP server on port ${RD_WIN_HTTP_PORT} - it may still be listening"
  fi
}

# stage_cleanup — the staging host's half of the mess, kept OUT of cleanup()
# deliberately: cleanup()'s body is extracted and executed by
# scripts/test/windows_required_test.go against real local directories with
# remote_ps stubbed, and a second, unstubbed ssh call inside it would turn
# that guard into a network call.
stage_cleanup() {
  [[ "${RD_WIN_TRANSPORT}" == "winrm" ]] || return 0
  serve_stop
  # The same shape as serve_stop: the status is swallowed because this runs from
  # the exit trap, and silence is not an option.
  if ! ssh ${SSH_BASE_OPTS} "${RD_WIN_STAGE}" \
    "rm -rf '${RD_WIN_STAGE_DIR}'; if [ -e '${RD_WIN_STAGE_DIR}' ]; then echo '    FAILED to remove staging dir ${RD_WIN_STAGE_DIR} - still present'; else echo '    removed staging dir ${RD_WIN_STAGE_DIR}'; fi"; then
    printf '%s\n' "    COULD NOT REACH ${RD_WIN_STAGE} to remove the staging dir ${RD_WIN_STAGE_DIR} - it is still there"
  fi
}

# ship_payload — the checkout and the compiled binaries onto the host.
#
# COPYFILE_DISABLE=1 on the winrm path because macOS tar otherwise writes an
# AppleDouble `._name` sidecar beside every file carrying extended
# attributes, and those arrive in the host's bin/ directory looking like four
# extra test binaries. Measured on the first real pull, which produced eight
# names where four were expected.
ship_payload() {
  case "${RD_WIN_TRANSPORT}" in
  ssh)
    ( cd "${REPO_ROOT}" && git archive HEAD ) | \
      ssh ${SSH_BASE_OPTS} ${RD_WIN_SSH_OPTS} "${RD_WIN_HOST}" \
        "tar -x -C \"${REMOTE_ROOT}/checkout\""
    echo "    checkout shipped to ${REMOTE_ROOT}/checkout"
    scp ${SSH_BASE_OPTS} ${RD_WIN_SSH_OPTS} "${WORKDIR}"/bin/*.exe "${RD_WIN_HOST}:${REMOTE_ROOT}/bin/"
    echo "    binaries shipped to ${REMOTE_ROOT}/bin"
    ;;
  winrm)
    ( cd "${REPO_ROOT}" && git archive HEAD --format=tar.gz -o "${WORKDIR}/checkout.tar.gz" )
    ( cd "${WORKDIR}/bin" && COPYFILE_DISABLE=1 tar -czf "${WORKDIR}/bin.tar.gz" ./*.test.exe )
    ssh ${SSH_BASE_OPTS} "${RD_WIN_STAGE}" "mkdir -p '${RD_WIN_STAGE_DIR}'"
    scp -q ${SSH_BASE_OPTS} "${WORKDIR}/checkout.tar.gz" "${WORKDIR}/bin.tar.gz" \
      "${RD_WIN_STAGE}:${RD_WIN_STAGE_DIR}/"
    echo "    archives staged on ${RD_WIN_STAGE}:${RD_WIN_STAGE_DIR}"
    serve_start
    remote_ps <<PS1
\$ErrorActionPreference = 'Stop'
\$wc = New-Object Net.WebClient
\$wc.DownloadFile('${HTTP_BASE}/bin.tar.gz', "${REMOTE_ROOT}\\bin.tar.gz")
\$wc.DownloadFile('${HTTP_BASE}/checkout.tar.gz', "${REMOTE_ROOT}\\checkout.tar.gz")
& tar.exe -xzf "${REMOTE_ROOT}\\bin.tar.gz" -C "${REMOTE_ROOT}\\bin"
& tar.exe -xzf "${REMOTE_ROOT}\\checkout.tar.gz" -C "${REMOTE_ROOT}\\checkout"
Write-Output ("    pulled and extracted: " + ((Get-ChildItem "${REMOTE_ROOT}\\bin").Name -join ', '))
Write-Output ("    checkout files: " + (Get-ChildItem -Recurse "${REMOTE_ROOT}\\checkout" -File -ErrorAction SilentlyContinue | Measure-Object).Count)
PS1
    serve_stop
    ;;
  esac
}

# pull_log — the combined log back to LOG_OUT.
#
# The winrm path reads the file THROUGH the same seam rather than over a file
# transfer, because there is no inbound path from the Windows host to this
# machine at all: the pull in ship_payload only works in the other direction.
# The log's own CRLF line endings are left alone — name_passed's anchored
# pattern does not care, and rewriting the bytes would make the local copy
# something other than what the host actually wrote.
pull_log() {
  case "${RD_WIN_TRANSPORT}" in
  ssh)
    scp -O ${SSH_BASE_OPTS} ${RD_WIN_SSH_OPTS} "${RD_WIN_HOST}:${remote_log}" "${LOG_OUT}"
    ;;
  winrm)
    # \$ErrorActionPreference = 'Stop' IS THE WHOLE POINT, and its absence here
    # was the same defect this file already documents for Remove-Item under
    # N-2: Get-Content's failure on a missing or unreadable file is a
    # NON-TERMINATING error. Without 'Stop' PowerShell writes it to stderr,
    # produces no stdout, and EXITS 0 -- so \${LOG_OUT} became a 0-byte file,
    # the gate parsed it, found none of the 57 required tests, and reported all
    # 57 as failures. A missing log read as 57 broken tests.
    remote_ps > "${LOG_OUT}" <<PS1
\$ErrorActionPreference = 'Stop'
Get-Content -Raw -LiteralPath "${remote_log}"
PS1
    ;;
  esac

  # AND THE PULL IS VERIFIED BY LOOKING, not by the absence of an error. The
  # transport can succeed while delivering nothing: an ssh scp of a file the
  # remote user cannot read, or a winrm round trip whose output was swallowed.
  # An empty log is not "no tests passed" -- it is "no evidence", and the two
  # must not reach the gate as the same thing.
  if [ ! -s "${LOG_OUT}" ]; then
    printf '%s\n' "FATAL: the remote log was pulled but ${LOG_OUT} is empty." >&2
    printf '%s\n' "       The run's own output is the only evidence this gate has, so an" >&2
    printf '%s\n' "       empty file is reported as a transport failure rather than as 57" >&2
    printf '%s\n' "       failing tests. Remote path was: ${remote_log}" >&2
    return 1
  fi
}

# cleanup — removes BOTH the local scratch dir and, if it was ever
# created, the host's scratch dir, and prints what it removed on the
# remote side (brief step 6: "print what it removed"). Runs on every
# exit path, success or failure, via the trap below. Never touches
# EVIDENCE_DIR/LOG_OUT — see C-2 above.
#
# N-2 (round-2 re-review, and the mechanism the accidental host contact
# this task disclosed actually hit): the previous version printed
# "removed <path>" UNCONDITIONALLY after calling Remove-Item, and
# Remove-Item's own failure is a NON-TERMINATING error — so a locked
# file (an exited-but-not-yet-released test binary, Defender's own
# real-time scan, a long path) makes Remove-Item fail, PowerShell carry
# on to the next statement anyway, print "removed <path>", and exit 0 —
# the `|| echo "(could not confirm removal …)"` fallback never fires,
# because nothing failed from the shell's point of view. Reproduced
# locally, no host: `chmod 500` a parent dir so Remove-Item on a child is
# denied — "removed <path>" still printed, exit 0, directory still
# present. This is PROVEN BY QUERY now, not by assuming Remove-Item's own
# silence means success: Test-Path runs AFTER Remove-Item regardless of
# whether it errored (-ErrorAction SilentlyContinue), and ONLY a
# Test-Path that reports the path gone is reported as removed. A FAILED
# removal now prints "FAILED to remove <path> — still present" and the
# remote PowerShell process exits 1, which the `if ! ssh …; then …; fi`
# below turns into a loud, unmissable local message — a runner that
# misreports cleanup on a host that holds real persistence artefacts is
# the exact failure mode (t.Cleanup trusted, not verified) this whole
# plan exists to close.
#
# I-2 (Task 2 review): this trap is ALSO a guarantee only for a process
# that survives — a failure mode N-2 above does not cover, and worse in
# kind. If the LOCAL bash running this script is itself killed (a tool's
# timeout, a signal), this EXIT trap never runs at all, and measured
# twice on this one host in one day: Windows OpenSSH does not tear down
# the remote PowerShell child when the client disconnects, so the
# remote run keeps going, unsupervised, and ${REMOTE_ROOT} is never
# removed by this function, by this invocation, ever. See
# sweep_stale_scratch_dirs (below this function in the file, run before
# THIS invocation ever creates its own ${REMOTE_ROOT}) for the fix: the
# mitigation is not making THIS trap more reliable — it can't be, the
# process running it is gone — it is making the NEXT invocation remove
# what this one couldn't, the same inversion R152 applied to the
# registry Run-key leak.
cleanup() {
  if [[ -n "${REMOTE_ROOT}" ]]; then
    echo "==> removing host scratch dir ${REMOTE_ROOT}"
    if ! remote_ps <<PS1
Remove-Item -LiteralPath '${REMOTE_ROOT}' -Recurse -Force -ErrorAction SilentlyContinue
if (Test-Path -LiteralPath '${REMOTE_ROOT}') {
    Write-Output "FAILED to remove ${REMOTE_ROOT} -- still present"
    exit 1
} else {
    Write-Output "removed ${REMOTE_ROOT}"
}
PS1
    then
      echo "    CLEANUP FAILED: ${REMOTE_ROOT} is still present on ${RD_WIN_HOST} (or the ssh call itself failed — see any error above). Remove it by hand; it may still hold the 118 MB checkout and the compiled test binaries." >&2
    fi
  fi
  rm -rf "${WORKDIR}"
}
# stage_cleanup runs AFTER cleanup, so the host's own scratch dir is removed
# before the staging host's — the order a reader would expect, and the one
# that leaves the shorter-lived thing standing if the first call hangs.
trap 'cleanup; stage_cleanup' EXIT

# defender_detection_count — a READ-ONLY query of
# (Get-MpThreatDetection | Measure-Object).Count on ${RD_WIN_HOST}. Added
# after the controller's own host verification found this run's own
# checkout tripping a THIRD Defender detection against the project's
# published two-detection baseline — the checkout this script ships
# contains the catalogue's own evasion content (static/evasion.gohtml
# was the one named), and Defender's real-time scan can flag it out of
# the checkout mid-run. This function and its two call sites below
# MEASURE and ATTRIBUTE that, never suppress it: no Defender preference,
# no exclusion path, and no detection-history cmdlet appears anywhere in
# this file. Adding an exclusion for the scratch dir so this script's own
# shipped content stops being seen, or clearing detection history, would
# be exactly the dishonesty this project forbids — manufacturing a clean
# reading rather than reporting the real one — and the 21-exclusion
# baseline this project publishes is itself tracked, not a knob this
# script is allowed to turn.
defender_detection_count() {
  remote_ps <<'PS1'
(Get-MpThreatDetection | Measure-Object).Count
PS1
}

# defender_realtime_state — THE HONESTY THAT MAKES THE COUNT MEAN ANYTHING.
#
# The lab host this branch was finally measured on reported ZERO detections
# before the run and zero after, and that zero says nothing at all: the range
# builder disables Defender on its Windows templates, so a count of zero from
# a host whose real-time protection is off is not a clean reading, it is no
# reading. Reporting the delta without this would have let an absent antivirus
# masquerade as a quiet one — the same class of dishonesty as adding an
# exclusion, arrived at by omission instead of by action.
#
# Read-only, like every other Defender call here, and never allowed to abort
# the run it only annotates.
defender_realtime_state() {
  # THE TRANSPORT'S OWN FAILURE IS A THIRD ANSWER, and it used to be none.
  # `remote_ps … || true` swallows an ssh or winrm failure, so a dropped
  # connection made this function emit NOTHING and `echo "    $(…)"` printed
  # four spaces. An empty line where the honesty paragraph above promises a
  # state reads as nothing-to-report rather than as nothing-was-asked — the
  # same defect as the zero this function exists to qualify.
  local out
  out="$(remote_ps <<'PS1' || true
try {
    $s = Get-MpComputerStatus -ErrorAction Stop
    Write-Output ("real-time protection: " + $s.RealTimeProtectionEnabled + ", antivirus enabled: " + $s.AntivirusEnabled)
} catch {
    Write-Output "real-time protection: unknown, and WHY matters: $($_.Exception.Message). The counts below are unattributable either way."
}
PS1
  )"
  if [[ -z "${out//[[:space:]]/}" ]]; then
    printf '%s\n' "real-time protection: NOT ASKED - ${RD_WIN_TRANSPORT} to ${RD_WIN_HOST} produced no answer at all, so the counts below are unqualified for a different reason than a disabled antivirus"
    return 0
  fi
  printf '%s\n' "${out}"
}

# defender_count_or_unknown — round-2 re-review N-3/N-4's fix, in one
# function used by both call sites below:
#   N-3 (Critical): defender_detection_count's own "$(ssh … powershell
#   …)" capture carries the SAME trailing '\r' this script already
#   learned to strip for REMOTE_ROOT (PowerShell's Write-Output
#   terminates with CRLF; "$(...)" strips only the '\n'). Left unstripped,
#   `defender_delta=$(( after - before ))` fails arithmetic expansion on
#   the literal '\r', leaves defender_delta UNSET, and the next line's
#   `${defender_delta}` reference then kills the shell under `set -u` —
#   measured by the re-review with the shipped lines verbatim: the log
#   is pulled back, then the run dies on "invalid arithmetic operator"
#   BEFORE the 55-name gate ever runs, for every invocation. The `//
#   [^0-9]/}` strip below removes the '\r' (and anything else that is
#   not a digit) by construction, not by anchoring to one specific
#   control character.
#   N-4 (Important): a read-only diagnostic must never be able to abort
#   the run it is only annotating — a sleeping host, a non-elevated
#   Defender WMI session, or an absent module would otherwise exit the
#   whole script under `set -euo pipefail` before step [1/4] ever
#   cross-compiles anything. Failure (or a non-numeric answer) reports
#   the honest third state "unknown" — never zero, never a silent skip —
#   and the caller is responsible for not computing a delta against it.
defender_count_or_unknown() {
  local raw
  raw="$(defender_detection_count 2>/dev/null || true)"
  raw="${raw//[^0-9]/}"
  printf '%s' "${raw:-unknown}"
}

# report_defender_delta <before> <after> — prints the delta only when
# BOTH endpoints are numeric (N-4: "unknown" on either side reports
# "unknown", never a guessed or zeroed delta), and, for a genuine
# non-zero delta, the required attribution naming the shipped checkout's
# own evasion content as the expected cause. Factored out of the two
# call sites into its own function so it is extractable and testable the
# same way cleanup() and name_passed() are, not left as inline script
# logic nothing can exercise in isolation.
report_defender_delta() {
  local before="$1" after="$2"
  if [[ "${before}" =~ ^[0-9]+$ && "${after}" =~ ^[0-9]+$ ]]; then
    local delta=$(( after - before ))
    echo "    detections after: ${after} (before: ${before}, delta: ${delta})"
    if [[ ${delta} -ne 0 ]]; then
      echo "    a non-zero delta is EXPECTED here, not an anomaly to chase: the checkout this run" >&2
      echo "    just shipped contains the catalogue's own evasion content (e.g." >&2
      echo "    static/evasion.gohtml), which Defender's real-time scan can flag out of the" >&2
      echo "    checkout mid-run. This script never adds a Defender exclusion for the scratch dir" >&2
      echo "    and never clears detection history to make that stop happening — see this script's" >&2
      echo "    own defender_detection_count comment for why doing either would be dishonest" >&2
      echo "    measurement rather than a fix." >&2
    fi
  else
    echo "    detections after: ${after} (before: ${before}, delta: unknown — count query failed or was unreadable; not suppressed, just unavailable)" >&2
  fi
}

# sweep_stale_scratch_dirs — TASK 2 FIX (review finding I-2). RULING: this
# is R152's exact class, one layer out. R152 was `t.Cleanup` failing
# because an EDR killed the test PROCESS before its deferred cleanup ran;
# the mechanism measured here is `trap cleanup EXIT` (above) failing
# because the LOCAL ssh CLIENT was killed (a tool's own timeout, an
# operator ^C that lands as a signal, a dropped network path) — bash does
# not run an EXIT trap when it is itself killed, and Windows OpenSSH does
# NOT tear down the remote PowerShell child process when the client
# disconnects, so the remote run keeps executing, UNSUPERVISED, on the
# host, and ${REMOTE_ROOT} is never removed by the invocation that
# created it. Measured TWICE in one day on this one host, independently:
# Task 2's own first invocation (scratch rdwintest-f37f5e7c…, 187 MB,
# found still running 15+ minutes later and removed by hand) and a
# second, earlier, unrelated invocation found already dead and stale at
# session start (scratch rdwintest-52ee86b6…). Both are the same
# guarantee-only-for-a-survivor failure R152 closed for the registry
# Run-key value.
#
# THE REMEDY HAS R152'S OWN SHAPE: do not make removal depend on the
# process that made the mess still being alive to remove it. R152 did
# this by giving the leaked value a FIXED, DISCOVERABLE name, so the
# NEXT run's own write path removes what a killed run left, rather than
# a fresh <unixnano> name accumulating one orphan per kill. This
# function applies the identical inversion at this script's own layer:
# every invocation sweeps whatever a PRIOR killed invocation left behind
# on the host, on the way IN — before creating its own scratch dir —
# so a killed run is cleaned by the NEXT run rather than accumulating.
# This does not reduce the PROBABILITY of an orphan (a keepalive or a
# remote watchdog would, and neither is added here, deliberately: they
# reduce a probability; this sweep removes the consequence, which is
# the cheaper and more durable property to hold) — it bounds the
# CONSEQUENCE to "one extra scratch dir, for at most one run's length."
#
# Verified BY QUERY (Test-Path after Remove-Item), exactly like
# cleanup()'s own N-2 discipline above and for the identical reason:
# Remove-Item's failure is non-terminating, so trusting its exit status
# (or the mere absence of a thrown error) can report a directory as gone
# when it is still there. This function's own result is never inferred
# from ssh's exit status — every line below comes from a Test-Path run
# AFTER the removal attempt, win or lose, and prints which.
sweep_stale_scratch_dirs() {
  remote_ps <<'PS1'
$stale = Get-ChildItem -Path $env:TEMP -Filter 'rdwintest-*' -Directory -ErrorAction SilentlyContinue
if (-not $stale) {
    Write-Output "    no stale rdwintest-* scratch dir found"
} else {
    foreach ($d in $stale) {
        Remove-Item -LiteralPath $d.FullName -Recurse -Force -ErrorAction SilentlyContinue
        if (Test-Path -LiteralPath $d.FullName) {
            Write-Output "    FAILED to sweep stale scratch dir $($d.FullName) -- still present (left by an earlier, unrelated invocation; not this run's own output)"
        } else {
            Write-Output "    swept stale scratch dir $($d.FullName) (left by an earlier, unrelated invocation; not this run's own output)"
        }
    }
}
PS1
}

echo "==> sweeping any stale rdwintest-* scratch dir a previous KILLED invocation could not clean up after itself (I-2 fix, on the way IN)"
sweep_stale_scratch_dirs

echo "==> Defender detection count on ${RD_WIN_HOST} before this run (read-only)"
echo "    $(defender_realtime_state)"
defender_before="$(defender_count_or_unknown)"
echo "    detections before: ${defender_before}"

echo "==> [1/4] cross-compiling the four platform-dependent packages for windows/${RD_WIN_GOARCH}"
mkdir -p "${WORKDIR}/bin"
for pkg in "${PACKAGES[@]}"; do
  name="$(basename "${pkg}")"
  bin="${WORKDIR}/bin/${name}.test.exe"
  ( cd "${REPO_ROOT}" && GOOS=windows GOARCH="${RD_WIN_GOARCH}" CGO_ENABLED=0 go test -c -o "${bin}" "./${pkg}/" )
  echo "    ./${pkg}/ -> ${name}.test.exe ($(du -h "${bin}" | cut -f1 | tr -d ' \t'))"
done

echo
echo "==> [2/4] creating a scratch dir on ${RD_WIN_HOST} over ${RD_WIN_TRANSPORT} and shipping a checkout of HEAD=${HEAD_SHA} + the compiled binaries"
REMOTE_ROOT="$(remote_ps <<'PS1'
$p = Join-Path $env:TEMP ("rdwintest-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $p | Out-Null
New-Item -ItemType Directory -Path (Join-Path $p "checkout") | Out-Null
New-Item -ItemType Directory -Path (Join-Path $p "bin") | Out-Null
Write-Output $p
PS1
)"
# I-5: PowerShell's Write-Output terminates with CRLF; `$(...)` strips
# only the trailing '\n', leaving REMOTE_ROOT ending in a literal '\r'.
# Uncaught, that breaks `tar -x -C "${REMOTE_ROOT}/checkout"` (the path
# tar sees has a stray control character in it) and makes `cleanup`'s own
# `Test-Path -LiteralPath '<path><CR>'` evaluate false — so cleanup prints
# "was already gone" and leaves the real 118 MB scratch dir on the host,
# a cleanup that reports success while doing nothing.
REMOTE_ROOT="${REMOTE_ROOT%$'\r'}"
if [[ -z "${REMOTE_ROOT}" ]]; then
  echo "could not create a scratch dir on ${RD_WIN_HOST} (no path printed)" >&2
  exit 1
fi
echo "    remote scratch dir: ${REMOTE_ROOT}"

# See this file's header for why a bare test binary is not enough and a whole
# checkout travels with it. tar.exe has shipped in-box since Windows 10 1803,
# so no extra tooling is required on the host beyond what is already
# documented as present — which is what lets the winrm path use the same
# archive shape as the ssh one.
ship_payload

echo
echo "==> [3/4] running the four compiled test binaries on ${RD_WIN_HOST}, each from its own package directory"
# RD_FORCE_REGISTRY_RUN_KEY_TESTS / RD_SKIP_REGISTRY_RUN_KEY_TESTS: forwarded
# to the remote process environment ONLY when the caller actually set them
# — never force-defined as an empty string, which would be indistinguishable
# from "set to empty" rather than "unset" to a remote os.Getenv call. Task 4's
# A/B kill experiment needs the force path to reach the host; silently
# dropping it here would make that proof impossible.
remote_env_lines=""
if [[ -n "${RD_FORCE_REGISTRY_RUN_KEY_TESTS:-}" ]]; then
  remote_env_lines+="\$env:RD_FORCE_REGISTRY_RUN_KEY_TESTS = '${RD_FORCE_REGISTRY_RUN_KEY_TESTS}'"$'\n'
fi
if [[ -n "${RD_SKIP_REGISTRY_RUN_KEY_TESTS:-}" ]]; then
  remote_env_lines+="\$env:RD_SKIP_REGISTRY_RUN_KEY_TESTS = '${RD_SKIP_REGISTRY_RUN_KEY_TESTS}'"$'\n'
fi

# C-1 fix: `go test` sets its process CWD to the PACKAGE directory, never
# the module root — ci.yml's own `go test -v … ./pkg/persist/ …` does this
# automatically; a precompiled test binary does not, so this script must
# set it explicitly, per binary, to the matching directory INSIDE the
# shipped checkout. Generated from PACKAGES (I-6's partial fix) rather
# than hardcoded a second time.
#
# "-test.v" and "-test.count=1" are individually QUOTED below — found and
# fixed during this round's own falsification pass, reproduced LOCALLY
# with no host involved: `& "/bin/echo" -test.v -test.count=1` under pwsh
# prints "-test .v -test .count=1" — PowerShell's native-command
# tokenizer splits an unquoted "-flag.subflag"-shaped argument at the
# dot, which is exactly `go test`'s own compiled-binary flag shape. Every
# remote test invocation would have failed at flag parsing before this
# fix, independent of C-1's own CWD fix. `& "/bin/echo" "-test.v"
# "-test.count=1"` prints the two tokens intact; ci.yml's own `go test -v
# -count=1 …` never hits this at all, because it invokes the `go` command
# literally rather than constructing a native-exe argv from a variable.
#
# `Out-File -Encoding ascii`, NOT `Tee-Object`: the remote run is `ssh …
# powershell …` — Windows PowerShell 5.1, not pwsh — and 5.1's own
# Tee-Object has no `-Encoding` parameter (added only in PowerShell 6) and
# defaults to UTF-16LE ("Unicode"). A UTF-16LE log defeats BOTH this
# script's own gate and ci.yml's identically: every "--- PASS: Name ("
# byte sequence this side greps for is two bytes per character on the
# wire, so a single-byte-assuming `grep` never matches a single name,
# which reads as "the Windows path is comprehensively broken" rather
# than a byte-order mark. ci.yml is immune only because its own step runs
# under `shell: pwsh` (PowerShell 7, UTF8NoBOM by default); this script's
# remote step is the one place that distinction matters, and it is fixed
# at the source — plain ASCII, no BOM at all — rather than by detecting
# and decoding the encoding after the fact. Falsified against a
# byte-accurate UTF-16LE-with-BOM fixture by
# windows_required_test.go's own TestRemoteLogIsNeverUTF16Encoded.
remote_log="${REMOTE_ROOT}/win-test.log"
run_lines=""
first=1
total_pkgs=${#PACKAGES[@]}
idx=0
for pkg in "${PACKAGES[@]}"; do
  idx=$((idx + 1))
  name="$(basename "${pkg}")"
  # [Console]::Error.WriteLine, NOT Write-Host and NOT Out-File: this is
  # console progress for an operator watching a long remote run, so it must
  # never land in ${remote_log} (which the gate below reads) or interleave
  # with it — and over WinRM it must not be Write-Host either. PowerShell 5.1
  # routes Write-Host through the INFORMATION stream, and with no console
  # attached the remote shell serialises that stream as CLIXML: the first real
  # winrm run answered with four kilobytes of `<Objs Version="1.1.0.1">`
  # wrapped around four progress lines. Writing straight to the process's own
  # stderr handle crosses as plain text on both transports.
  #
  # Needed at all because `Out-File` (the UTF-16LE/N-3 fix below) does not
  # pass its input through the pipeline the way `Tee-Object` did, so without
  # this line step [3/4] runs four binaries with no visible progress between
  # "shipping..." and the final pull-back.
  run_lines+="[Console]::Error.WriteLine(\"==> [${idx}/${total_pkgs}] running ${pkg}/${name}.test.exe\")"$'\n'
  run_lines+="Set-Location -LiteralPath \"${REMOTE_ROOT}/checkout/${pkg}\""$'\n'
  if [[ ${first} -eq 1 ]]; then
    run_lines+="& \"${REMOTE_ROOT}/bin/${name}.test.exe\" \"-test.v\" \"-test.count=1\" 2>&1 | Out-File -FilePath \"${remote_log}\" -Encoding ascii"$'\n'
    first=0
  else
    run_lines+="& \"${REMOTE_ROOT}/bin/${name}.test.exe\" \"-test.v\" \"-test.count=1\" 2>&1 | Out-File -FilePath \"${remote_log}\" -Encoding ascii -Append"$'\n'
  fi
done

# -test.v so the run is PROVEN rather than merely exited zero (see this
# file's header); -test.count=1 so a cached result from an earlier run on
# this same host image can never stand in for this run.
set +e
remote_ps <<PS1
${remote_env_lines}\$ErrorActionPreference = 'Continue'
${run_lines}
PS1
remote_run_status=$?
set -e
echo "    remote run finished (exit ${remote_run_status} — not trusted on its own; the name gate below is)"

echo
echo "==> [4/4] pulling the combined log back to ${LOG_OUT} and proving every required test ran and passed, by name"
# TASK-2 FIX (runner mechanics, not a Windows code defect): this macOS scp
# defaults to the SFTP protocol (OpenSSH >= 9.0), and pulling a single named
# file FROM this host's own Windows OpenSSH sftp-server under that protocol
# fails with "No such file or directory" even though the file demonstrably
# exists — reproduced by hand against a one-line test file at a freshly
# created path, independent of this script, before touching this line.
# Forcing `-O` (the legacy SCP protocol, which runs a remote shell command
# rather than an SFTP request) pulls the identical file successfully.
# MECHANISM, named precisely (Task 2 review M-6, correcting the first cut
# of this comment): scp(1)'s own justification for `-O` is "backwards
# compatibility for particular filename wildcard patterns" — in SFTP mode
# scp glob-expands the SOURCE path locally against shell wildcard rules,
# `\` is a glob escape character, and ${remote_log} is a backslash-bearing
# Windows path (${REMOTE_ROOT} comes from PowerShell's Join-Path). `-O`
# skips that expansion. The OUTBOUND scp four lines above this one
# (shipping the compiled binaries INTO ${REMOTE_ROOT}/bin/) does not hit
# this: reproduced by hand that an SFTP-protocol upload to a directory
# destination on this same host succeeds without -O — SFTP does not glob
# a literal destination path the same way. So only the download direction
# needs the flag; adding it to the upload call as well would be an
# unmeasured, unmotivated change to a call site this run never found
# broken.
# M-5 (Task 2 review): `-O` exists from OpenSSH 9.0 onward. This script
# does not check the local client's version; on an older client the
# failure mode is a hard error at this, the FINAL step, after a full
# cross-compile, ship and remote run already completed. Measured local
# client the day this was written: OpenSSH_10.2p1 (`ssh -V`). No CI
# workflow invokes this script, so the exposure is operator machines only.
pull_log
echo "    log saved to ${LOG_OUT} (tracked evidence path — not touched by this script's own cleanup)"

echo "==> Defender detection count on ${RD_WIN_HOST} after this run (read-only)"
echo "    $(defender_realtime_state)"
defender_after="$(defender_count_or_unknown)"
report_defender_delta "${defender_before}" "${defender_after}"

# I-4 (second half): required_test_names is captured into a plain
# variable, NOT fed through a process substitution — a process
# substitution's own exit status is discarded by the shell that reads it,
# which is exactly how an earlier version of this script could report
# "all 0 Windows-only tests ran and passed" and exit 0 when the list file
# was missing or emptied. A plain `x="$(...)"` assignment DOES propagate
# the inner command's failure under `set -e` (confirmed by hand before
# relying on it), and the explicit checks below are a second, more
# diagnostic line of defence on top of that.
required_list="$(required_test_names)"
if [[ -z "${required_list}" ]]; then
  echo "required list ${REQUIRED_LIST} produced zero test names after stripping comments/blank lines — refusing to report success vacuously" >&2
  exit 1
fi

missing=()
total=0
while IFS= read -r name; do
  [[ -z "${name}" ]] && continue
  total=$((total + 1))
  if ! name_passed "${name}" "${LOG_OUT}"; then
    missing+=("${name}")
  fi
done <<< "${required_list}"

if (( total == 0 )); then
  echo "required list ${REQUIRED_LIST} produced zero test names after stripping comments/blank lines — refusing to report success vacuously" >&2
  exit 1
fi

if [[ ${#missing[@]} -gt 0 ]]; then
  echo "these Windows-only tests did not run or did not pass: ${missing[*]}" >&2
  echo "see ${LOG_OUT} for the full remote output" >&2
  exit 1
fi
echo "all ${total} Windows-only tests ran and passed (HEAD=${HEAD_SHA}, log: ${LOG_OUT})"
