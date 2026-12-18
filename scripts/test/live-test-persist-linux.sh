#!/usr/bin/env bash
# ──────────────────────────────────────────────────────────────────────────
#  live-test-persist-linux.sh — Task 17: the live Linux round trip for the
#  catalogue-driven persistence spine (pkg/persist + pkg/command +
#  pkg/persistwire + the controller mesh adapters) — the first time any of
#  it has met a real init system.
#
#  WHAT THIS PROVES, AND WHAT IT DOES NOT (Ruling R67 — see
#  controller/persist_live_linux_test.go's own header for the reasoning in
#  full): the REAL console lifecycle (install / verify / reconfigure /
#  remove / discover / verify-callback, pkg/persist) driven straight into
#  the REAL implant verbs (pkg/command's apply/revert/verify/probe-locator/
#  scan/facts), on a REAL init system, writing REAL files to a REAL
#  filesystem. It does NOT drive a real mesh — there is no controller<->
#  rascal connection anywhere in this run, no selected peer, no IPC round
#  trip — persist_adapters_test.go's fakeMesh tests already cover that seam
#  thoroughly, and this script is not trying to re-prove it.
#
#  PROVEN, NOT MERELY EXITED ZERO (Important 3 and 4, review round): a
#  passing `go test` exit code is not, on its own, trusted here. Every
#  expected test name is looked up by its OWN "--- PASS/SKIP/FAIL: name"
#  line in that arm's captured output, and an arm fails LOUDLY if a name
#  never shows up at all (the exact failure mode of `go test -run` matching
#  NOTHING — which exits 0 with nothing but a "testing: warning" line, so a
#  renamed test would otherwise silently turn an arm into a no-op that
#  still reports success) or reports an outcome this script does not accept
#  as proof for that name (a SKIP where only a PASS was ever supposed to be
#  possible — the MAC tie-break in the Docker arm, specifically, since that
#  arm's whole job is to GIVE the tie-break two real candidates to choose
#  between; see require_test_ran below).
#
#  THREE ARMS, because no single environment available to this task can
#  prove everything the dispatch asks for:
#
#    [1/3] Docker (default — needs only `docker`, runs unconditionally): a
#          bare container has NO systemd, so neither systemd-unit technique
#          can run there — the test detects that and SKIPS it loudly as an
#          ENVIRONMENT LIMIT, never a tool defect. What this arm DOES prove,
#          reproducibly, from a clean checkout, with nothing beyond Docker
#          required:
#            - the shell-profile family's full round trip (bashrc, zshrc) —
#              Gap 1's reproduction. An earlier task reported "358 tests
#              pass, root and non-root, in a Linux container" for exactly
#              this family, with nothing committed that could reproduce the
#              claim. This is that reproduction, committed and runnable.
#            - the MAC tie-break (Gap 4, Ruling R69). The live VM in [2/3] has
#              only one non-loopback interface and so can never exercise the
#              tie-break rule at all — this arm adds a second interface
#              (a macvlan named "eth1") before the test runs, and ASSERTS
#              (before `go test` is even invoked) that at least two such
#              candidates actually exist — not merely that adding one did
#              not error out loudly enough to trip `set -e`. It is a
#              macvlan, deliberately NOT a "dummy" interface: an earlier
#              version of this fixture used dummy0, and the live run on
#              THAT fixture elected dummy0's MAC as "primary" — the deny
#              list did not yet deny the "dummy" prefix, so a kernel-
#              synthesised, reboot-unstable address won the tie-break this
#              test exists to check (Ruling R69; fixed at the source,
#              pkg/command/persist_facts.go). "eth1" carries no name the
#              deny list has an opinion about, so this test can assert the
#              RIGHT interface wins (the lower-sorting "eth0"), not merely
#              a stable one.
#
#    [2/3] The live VM — OPT IN, via RD_PERSIST_HOST (e.g.
#          benji@192.168.64.5) — reached by the same cross-compile-then-ship
#          pattern scripts/test/live-test-sprint6.sh's own live arms use.
#          This is the one real systemd this plan has ever been tested
#          against end to end:
#            - BOTH systemd-unit techniques. systemd-system has NO reachable
#              arm anywhere in this script, by design (Minor 13, review
#              round) — proving it for real needs a host that is both a
#              real systemd AND root, which neither this script's Docker arm
#              (no systemd) nor its live-VM arm (never assumes or requests
#              root on the operator's own machine) ever provides; this is a
#              permanent property of the harness, not a fact about whichever
#              host RD_PERSIST_HOST happens to name. systemd-user is
#              REQUIRED to pass here (not merely "allowed to"), including its
#              verify-callback proof — if a host given to RD_PERSIST_HOST
#              cannot run it, this arm now says NOT PROVEN rather than
#              quietly accepting a skip as if it were success.
#            - the shell-profile family again, on a second, independent
#              real host (Gap 1's other half: BOTH families proven on a
#              real init system, not only in a container). REQUIRED to pass.
#            - the ledger-deletion recovery scenario, which needs a real
#              systemd unit to plant — REQUIRED to pass, for the same reason
#              systemd-user is.
#            - the MAC tie-break, ALLOWED to environment-skip here (this
#              host has exactly one non-loopback interface — see [1/3] for
#              why that rule is still proven somewhere in this script
#              rather than left entirely unexercised).
#
#    [3/3] the ordinary controller unit suite (-race), proving every new
#          file in this change compiles cleanly on Linux. The two guard
#          tests this suite also runs (self-skip, no production pkg/command
#          import) live in an UNTAGGED file
#          (controller/persist_live_test.go) specifically so they ALSO run
#          in the plain darwin/any-platform baseline this plan gates on —
#          this arm is not their only coverage.
#
#  Usage:
#     ./scripts/test/live-test-persist-linux.sh                       # Docker arm only
#     RD_PERSIST_HOST=benji@192.168.64.5 ./scripts/test/live-test-persist-linux.sh
#
#  Env overrides:
#     DOCKER=/opt/homebrew/bin/docker    # bypass a `docker`→`sudo docker` alias
#     GO_IMAGE=golang:1.27                # toolchain image (match go.mod)
#     RD_PERSIST_HOST=user@host           # opt in to the live-VM arm
#     RD_PERSIST_GOARCH=arm64             # the live host's architecture
#     RD_PERSIST_SSH_OPTS="-i ~/.ssh/id"  # extra ssh/scp options, space-separated
# ──────────────────────────────────────────────────────────────────────────
set -euo pipefail

DOCKER="${DOCKER:-docker}"
GO_IMAGE="${GO_IMAGE:-golang:1.27}"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
RD_PERSIST_GOARCH="${RD_PERSIST_GOARCH:-arm64}"
# Deliberately a plain, UNQUOTED string rather than a bash array: an empty
# bash array's "${arr[@]}" expansion is unbound under `set -u` on bash 3.2
# (macOS's shipped /bin/bash), and this value is meant to word-split when an
# operator actually sets it (e.g. "-i ~/.ssh/id_ed25519").
RD_PERSIST_SSH_OPTS="${RD_PERSIST_SSH_OPTS:-}"
SSH_BASE_OPTS="-o BatchMode=yes -o ConnectTimeout=8"

WORKDIR="$(mktemp -d /tmp/persist-live-test.XXXXXX)"
cleanup_workdir() { rm -rf "${WORKDIR}"; }
trap cleanup_workdir EXIT

docker_env=(
  -v "${REPO_ROOT}":/src -w /src
  -e GOFLAGS=-mod=vendor
  -e GOCACHE=/tmp/gocache
  -e HOME=/tmp
)

# require_test_ran <logfile> <test-name> <allowed-outcome>...
#
# Important 3's fix, in full: a passing `go test` exit code alone is not
# accepted as proof that <test-name> ran and proved what this script's own
# header claims it does. This greps <logfile> (the arm's own captured
# `-v` output) for <test-name>'s own "--- PASS/FAIL/SKIP: <name> (" line —
# the trailing " (" guards against a parent test's name being matched by
# one of its own subtests' longer name (e.g. "Foo" vs "Foo/bar") — and:
#
#   - if NONE of PASS/FAIL/SKIP appears for this name at all, the test
#     never ran. That is exactly what `go test -run` matching nothing looks
#     like (exit 0, a bare "testing: warning: no tests to run" line, and
#     every name this script expected simply absent) — a renamed test, a
#     typo in the pattern, or the arm aborting before it got there would
#     all look identical, and all are reported here as NOT PROVEN rather
#     than silently passed over.
#   - if the outcome it DID report is not one of the caller's own allowed
#     outcomes (Important 4's own case: the MAC tie-break in the Docker arm
#     must PASS, because that arm's whole job is handing it two real
#     candidates — a SKIP there means the arm's own setup silently failed
#     to do that), it is likewise NOT PROVEN.
require_test_ran() {
  local logfile="$1" name="$2"
  shift 2
  local allowed=("$@")
  local got=""
  local o
  for o in PASS FAIL SKIP; do
    if grep -qF -- "--- ${o}: ${name} (" "${logfile}"; then
      got="${o}"
      break
    fi
  done
  if [[ -z "${got}" ]]; then
    echo "  NOT PROVEN: ${name} never ran — no --- PASS/FAIL/SKIP line for it in this arm's output (a renamed test, a -run pattern matching nothing, or the arm aborting before it got there all look exactly like this)" >&2
    return 1
  fi
  local a
  for a in "${allowed[@]}"; do
    if [[ "${got}" == "${a}" ]]; then
      return 0
    fi
  done
  echo "  NOT PROVEN: ${name} reported ${got}, this script only accepts ${allowed[*]} as proof here" >&2
  return 1
}

echo "==> [1/3] Docker: shell-profile family round trip + MAC tie-break (macvlan eth1 added)"
echo "    (no systemd here — both systemd-unit techniques are expected to be absent from this arm's run;"
echo "     see [2/3] for them)"
LOG1="${WORKDIR}/docker-arm.log"
"${DOCKER}" run --rm --cap-add=NET_ADMIN "${docker_env[@]}" -e RD_LIVE=1 "${GO_IMAGE}" sh -c '
  set -e
  apt-get update -qq >/dev/null 2>&1 || true
  apt-get install -y -qq iproute2 >/dev/null 2>&1 || true
  # A macvlan, NOT a "dummy" interface — Ruling R69: a dummy interfaces MAC
  # is generated fresh at kernel-module load (reboot-unstable, exactly what
  # Ruling R53 already names as worse than no MAC at all), and an earlier
  # version of this fixture used one, which the live run then elected as
  # "primary" because the deny list did not yet deny it. "eth1" is a name
  # the deny list has no opinion about, so this fixture now lets the test
  # assert the RIGHT interface wins (the lower-sorting "eth0"), not merely
  # a stable one.
  ip link add link eth0 name eth1 type macvlan
  ip link set eth1 up
  # Important 4: assert the precondition this arm exists to provide BEFORE
  # go test ever runs. "ip link add/set did not error" is not the same
  # fact as "two real candidates now exist" — a changed base image, a
  # Docker network mode that refuses a macvlan, or a kernel without the
  # macvlan module could each leave this arm with only one candidate
  # (same as the live VM) while every `ip link` command above still exits
  # 0, and the MAC tie-break test would then SKIP rather than PASS —
  # silently proving nothing about the only part of the MAC rule that can
  # be wrong, while this whole arm still reported success. Checked here,
  # loudly, instead of trusting that absence of an error means presence of
  # the thing this arm actually needs.
  candidates=$(ip -o link show | grep -c "link/ether" || true)
  if [ "$candidates" -lt 2 ]; then
    echo "NOT PROVEN: expected >=2 non-loopback hardware-address interfaces for the MAC tie-break in this arm, found $candidates" >&2
    exit 1
  fi
  # -count=1 is load-bearing, not decoration: without it, `go test` is free
  # to replay a CACHED result — including its stored "--- PASS: name" lines
  # — for a binary/environment combination it has already seen, which would
  # satisfy require_test_ran below for a run that never touched the
  # filesystem a second time. Do not remove this flag as a "cleanup".
  go test -count=1 -v -run "^(TestLiveLinuxPersistShellProfileFamily|TestLiveLinuxPersistMACTieBreak|TestLiveLinuxFactsProbe)\$" ./controller/
' 2>&1 | tee "${LOG1}"

arm1_status=0
require_test_ran "${LOG1}" TestLiveLinuxFactsProbe PASS || arm1_status=1
require_test_ran "${LOG1}" TestLiveLinuxPersistMACTieBreak PASS || arm1_status=1
require_test_ran "${LOG1}" TestLiveLinuxPersistShellProfileFamily PASS || arm1_status=1
require_test_ran "${LOG1}" "TestLiveLinuxPersistShellProfileFamily/bashrc" PASS || arm1_status=1
require_test_ran "${LOG1}" "TestLiveLinuxPersistShellProfileFamily/zshrc" PASS || arm1_status=1
if [[ "${arm1_status}" -ne 0 ]]; then
  echo
  echo "==> [1/3] NOT PROVEN — see the lines above. This exits non-zero: a skip-shaped or missing"
  echo "    result in this arm is treated exactly as seriously as a FAIL, never papered over."
  exit 1
fi
echo "==> [1/3] proven — every expected test above actually ran and reported an outcome this script accepts."

echo
if [[ -n "${RD_PERSIST_HOST:-}" ]]; then
  echo "==> [2/3] Live VM ${RD_PERSIST_HOST}: full round trip against a real systemd"
  BIN="${WORKDIR}/persist-live-test"
  ( cd "${REPO_ROOT}" && GOOS=linux GOARCH="${RD_PERSIST_GOARCH}" GOFLAGS=-mod=vendor go test -c -o "${BIN}" ./controller/ )
  # Important (review round): the remote path used to be a predictable
  # "/tmp/persist-live-test.$$" (~15 bits of entropy from the PID, in a
  # world-writable directory) that `scp` would then overwrite
  # UNCONDITIONALLY — the same write-a-path-we-did-not-create capability
  # C1 was rated Critical for, here on the REMOTE host instead of $HOME,
  # and exploitable by pre-planting a symlink at that exact path for `scp`
  # to follow. `mktemp` on the REMOTE side creates the path itself,
  # atomically and exclusively (O_CREAT|O_EXCL), before this script ever
  # names it — there is no window in which a guessable or pre-planted path
  # is written to. mktemp's own default mode (0600) is not executable, so
  # chmod 700 right after it is not optional — verified by hand: without
  # it, the ssh invocation below fails with "Permission denied" even
  # though scp's copy succeeded.
  REMOTE_BIN="$(ssh ${SSH_BASE_OPTS} ${RD_PERSIST_SSH_OPTS} "${RD_PERSIST_HOST}" 'f=$(mktemp /tmp/persist-live-test.XXXXXX) && chmod 700 "$f" && echo "$f"')"
  scp ${SSH_BASE_OPTS} ${RD_PERSIST_SSH_OPTS} "${BIN}" "${RD_PERSIST_HOST}:${REMOTE_BIN}"
  # The remote binary has no repo beside it (it is a bare test binary shipped
  # to /tmp), so -test.run is scoped to exactly the live tests in this file —
  # any test that reads a repo-relative path (go.mod-walking tests elsewhere
  # in this module) would fail there for a reason that has nothing to do with
  # this task; this binary does not build those tests in at all (go test -c
  # only compiles ./controller/ and its own _test.go files), but the pattern
  # is kept narrow on principle.
  #
  # No -count=1 needed here, unlike the Docker arm's `go test` invocation:
  # this runs a PRECOMPILED test binary directly, not the `go` tool, so
  # there is no test-result cache in the loop at all to bypass — every
  # invocation genuinely executes.
  LOG2="${WORKDIR}/live-vm-arm.log"
  ssh ${SSH_BASE_OPTS} ${RD_PERSIST_SSH_OPTS} "${RD_PERSIST_HOST}" \
    "RD_LIVE=1 '${REMOTE_BIN}' -test.v -test.run '^(TestLiveLinuxPersistShellProfileFamily|TestLiveLinuxPersistSystemdUnitFamily|TestLiveLinuxPersistDiscoverRecoversWithoutTheLedger|TestLiveLinuxPersistMACTieBreak|TestLiveLinuxFactsProbe)\$'; rc=\$?; rm -f '${REMOTE_BIN}'; exit \$rc" \
    2>&1 | tee "${LOG2}"

  arm2_status=0
  # REQUIRED to pass — this is what [2/3] exists to prove.
  require_test_ran "${LOG2}" TestLiveLinuxFactsProbe PASS || arm2_status=1
  require_test_ran "${LOG2}" TestLiveLinuxPersistShellProfileFamily PASS || arm2_status=1
  require_test_ran "${LOG2}" "TestLiveLinuxPersistShellProfileFamily/bashrc" PASS || arm2_status=1
  require_test_ran "${LOG2}" "TestLiveLinuxPersistShellProfileFamily/zshrc" PASS || arm2_status=1
  require_test_ran "${LOG2}" TestLiveLinuxPersistSystemdUnitFamily PASS || arm2_status=1
  require_test_ran "${LOG2}" "TestLiveLinuxPersistSystemdUnitFamily/systemd-user" PASS || arm2_status=1
  require_test_ran "${LOG2}" TestLiveLinuxPersistDiscoverRecoversWithoutTheLedger PASS || arm2_status=1
  # ALLOWED to environment-skip, by design — see this script's own header
  # (Minor 13: systemd-system has no reachable arm anywhere in this script)
  # and the MAC tie-break's own doc (the documented host has one interface).
  require_test_ran "${LOG2}" "TestLiveLinuxPersistSystemdUnitFamily/systemd-system" PASS SKIP || arm2_status=1
  require_test_ran "${LOG2}" TestLiveLinuxPersistMACTieBreak PASS SKIP || arm2_status=1
  if [[ "${arm2_status}" -ne 0 ]]; then
    echo
    echo "==> [2/3] NOT PROVEN — see the lines above. This exits non-zero: this arm's whole reason to"
    echo "    exist is the systemd-unit family and the recovery scenario, and a skip-shaped or missing"
    echo "    result for either of those is treated exactly as seriously as a FAIL here."
    exit 1
  fi
  echo "==> [2/3] proven — every expected test above actually ran and reported an outcome this script accepts."
else
  echo "==> [2/3] Live VM arm SKIPPED — RD_PERSIST_HOST is unset."
  echo "    Set RD_PERSIST_HOST=user@host to run the systemd-unit family and the ledger-deletion"
  echo "    recovery scenario against a real systemd. Without it, this run has NOT exercised"
  echo "    either systemd technique end to end — see this script's header before trusting a green exit."
fi

echo
echo "==> [3/3] controller unit suite (-race) — proves the new files compile on Linux; the two guard"
echo "    tests (self-skip, no production pkg/command import) run in the plain baseline too, see the header"
"${DOCKER}" run --rm "${docker_env[@]}" "${GO_IMAGE}" go test -race ./controller/...

echo
echo "==> live-test-persist-linux.sh finished. Re-read the [2/3] line above: a skipped live-VM arm"
echo "    means the systemd-unit family and the recovery scenario were NOT proven in this run."
