#!/usr/bin/env bash
# ──────────────────────────────────────────────────────────────────────────
#  join-windows-rascal.sh — Task 13: a repeatable way to join a Windows
#  rascal to the mesh (spec §10, gap 10). docs/E2E_TESTLOG.md:119-163 (Test
#  3) did this once by hand and it was never committed: a windows/amd64
#  rascal was built, staged, pulled onto the TDC over HTTP, started with
#  --discovery dht --bootstrap … --relay, and the operator's own topology
#  went from 5 nodes to 6. THIS file is that procedure made repeatable.
#
#  LAB PLUMBING, NOT PRODUCT. This task builds the method; it does not run
#  the measurement. `--host` is real, committed code, but running it is
#  Task 14's job — attended, and the operator has reserved it. This task's
#  own verification runs `--self-check` only (see Step 4 of its brief).
#
#  THE MODEL THIS FILE FOLLOWS, NAMED PLAINLY:
#  scripts/test/measure-persist-opsec-linux.sh — the previous plan's own
#  measurement rig, same shape: a `--self-check` mode that proves the
#  METHOD with no host and no credentials, and a `--host` mode that is
#  real but reserved. Its own words for the standard, repeated here because
#  they are the standard this file is held to as well: "a step whose
#  expected evidence never appears FAILS BY NAME, and an environment limit
#  … SKIPS LOUDLY as an environment limit and is never reported as a
#  measurement." scripts/test/live-test-persist-linux.sh calls that the
#  house pattern and says it "refuses to treat exit 0 as proof."
#
#  ──────────────────────────────────────────────────────────────────────
#  THE ARCH CHOICE: `GOOS=windows GOARCH=arm64`, matching the brief's own
#  literal text — NOT what this file originally shipped with, and the
#  correction is recorded here rather than silently made.
#
#  The first version of this file built GOARCH=amd64 instead, reasoning
#  from two real facts: CI only builds windows/amd64 (windows-latest's
#  own native runner), and docs/E2E_TESTLOG.md's Test 3 — the one time
#  this exact procedure has ever succeeded, against this exact host —
#  used amd64 under emulation without incident. Review found that
#  reasoning backwards, and it was right to:
#
#  .claude/memories/build-and-test.md:84-85 is a rule for THIS HOST,
#  stated plainly: pure-Go code → `GOOS=windows GOARCH=arm64`, because it
#  "runs natively, no emulation to confound the result"; amd64 is
#  reserved for the ONE thing that genuinely needs it — anything driving
#  the COFF loader, which is AMD64/I386-only. The rascal is pure Go, with
#  no COFF-loader dependency. The first version of this file read that
#  exact fact correctly and then drew the OPPOSITE conclusion from it —
#  treating "no COFF dependency" as license to pick amd64, when the
#  table's own reason for preferring arm64 ("no emulation to confound the
#  result") applies to EXACTLY a binary like this one, with nothing about
#  COFF in it at all. Task 14's attended join IS "the result" that rule
#  protects: running the rascal under x64 emulation on an ARM64 host
#  adds a confound (does it behave identically under Prism translation?)
#  that native execution never introduces, for no benefit this task can
#  name beyond "it happened to work once" (Test 3) and "CI happens to
#  compile the other one" — neither of which bears on whether THIS run,
#  on THIS host, measures the real thing.
#
#  The CI-coverage argument was factually accurate but miscalibrated:
#  compile-coverage of a PURE-GO cross-compile target is weak evidence
#  for the fidelity of an attended, rare, high-stakes measurement — it
#  proves the source compiles for that GOARCH (which `go build` for any
#  pure-Go package already guarantees, CI or not), not that running it
#  under emulation is representative of running it natively. Naming the
#  real gap instead of papering over it: windows/arm64 is not vetted by
#  this repo's CI at all (no build, no vet, no test, on any platform,
#  schedule, tag, or dispatch) — worth fixing in `.github/workflows/
#  ci.yml` on its own merits, but that is a CI-coverage gap, not a reason
#  to sacrifice the fidelity of the one real run this script exists to
#  support.
#
#  THE TWO QUESTIONS ARE SEPARABLE, which is what actually unblocks
#  keeping arm64 despite the CI gap: the dll-proxy family's own
#  architecture (the proxy-library persistence technique this plan's
#  other tasks shipped) is derived from the HOST BINARY it proxies on the
#  TARGET machine, never from the rascal that delivers/drives it — so
#  building this script's OWN rascal as arm64 disturbs nothing Task 14
#  decides about that family's own architecture.
#
#  RASCAL_GOARCH below is the single source of truth self-check's own
#  [1/6] condition reads back — see check_cross_compile_target. Because
#  it is arm64 (not CI-covered), [1/6] requires an explicit
#  not-CI-covered acknowledgment naming that exact arch value, and the
#  acknowledgment lives in RASCAL_GOARCH's OWN declaration comment, which
#  is the only place [1/6] looks for it. THIS paragraph deliberately does
#  not spell that marker out: it used to, and it was the only line in the
#  whole file that matched, so [1/6] passed on its own description of the
#  requirement rather than on the requirement being met (the final
#  review's Important 6 — the same defect this file's own
#  extract_function_body comment records for [3/6], [4/6] and [5/6], left
#  unfixed in [1/6]). The substance is unchanged: CI does not build or
#  test windows/arm64 anywhere, and that is accepted here because native
#  execution fidelity for the one real measurement matters more than
#  compile-time coverage of a cross-compile target nothing in this repo
#  runs.
#
#  ──────────────────────────────────────────────────────────────────────
#  THE THREE THINGS THAT HAVE COST THIS PROJECT TIME BEFORE — CARRIED HERE:
#
#    1. THE DoH-ONLY RESOLVER, NO SYSTEM FALLBACK (pkg/resolver.InstallGlobal
#       replaces net.DefaultResolver; scripts/full-live-demo.sh:710-724
#       records an evening lost to a hostname in a bootstrap multiaddr that
#       the mesh's own resolver could never reach). validate_bootstrap_addr
#       below REFUSES any /dns4, /dns6 or /dnsaddr component and requires a
#       bare dotted-quad under /ip4/ — enforced structurally, not just
#       documented, and self-check's [2/6] proves the enforcement with a
#       committed, fixture-driven table (never trusting "it looks right").
#    2. THE OPERATOR KEY MUST BE BAKED IN, OR EVERY COMMAND IS REJECTED
#       SILENTLY. pkg/signing.go: a binary built with no -X …publicKeyB64=
#       runs fail-closed — "no operator signing key present … FAIL-CLOSED
#       (nothing will be trusted)" (rascal/main.go:853) — and
#       docs/E2E_TESTLOG.md:12842-12845 names the cost in this exact
#       project's own history: "20 minutes went into that before the
#       startup warning was read." This script makes RD_OPERATOR_PUBKEY
#       REQUIRED (not the optional `${VAR:+...}` form scripts/start/
#       start-agent.sh and start-controller.sh use for a build that is
#       ALLOWED to run unsigned) — a rascal that joins and then refuses
#       every command is not a joined rascal. self-check's [4/6] checks
#       the requirement is actually enforced, by name.
#    3. PROVEN, NOT MERELY EXITED ZERO. scripts/full-live-demo.sh's own
#       do_add reads /api/peers before and after and refuses to call a
#       started container a joined node — "A container being up is not a
#       node being in the mesh." This script goes one step further: it
#       does not merely compare COUNTS (a count can rise for an unrelated
#       reason), it computes the SET DIFFERENCE of peer IDs and requires a
#       genuinely NEW peer ID to appear, and fails BY NAME if none does.
#
#  ──────────────────────────────────────────────────────────────────────
#  WINRM, NOT SSH — AND WHY THAT IS STRUCTURAL HERE, NOT JUST A COMMENT.
#  .claude/memories/build-and-test.md, for this exact host: "Use WinRM,
#  not SSH. Port 22 runs OpenSSH 9.5 and works, but it wedged mid-session
#  (authenticates, then never returns) and cost a lot of time." This
#  script therefore NEVER shells to ssh/scp against the TDC anywhere in
#  its executable code — only cmd/tdcwinrm (which itself exists, by its
#  own doc comment, because of that exact wedge). self-check's [5/6]
#  greps this file's own source (comments excluded, so documenting the
#  lesson in prose — as in this very paragraph — cannot trip it) and fails
#  by name if an ssh/scp invocation is ever added.
#
#  CREDENTIALS: RD_TDC_PASS, from the environment, NEVER on argv — the
#  cmd/tdcwinrm precedent exactly (its own doc comment: "argv lands in
#  shell history and in the audit log"). cmd/tdcwinrm reads RD_TDC_PASS
#  from ITS OWN process environment (inherited automatically from this
#  script's environment via `go run`); this script therefore never needs
#  to reference the credential's VALUE at all, only check that it is SET.
#  self-check's [6/6] proves that discipline is actually followed: the
#  literal token RD_TDC_PASS appears in exactly one executable line in
#  this whole file (the presence check), never built into a command
#  string — the "unused credential variable invites someone to believe
#  one is required when it is not" trap run the other way: a credential
#  that IS required but gets silently built into an argv-visible string
#  is the mirror-image mistake, and is what this condition actually
#  guards against. RD_OPERATOR_PUBKEY is NOT a credential (it is a public
#  key — the thing it protects against being forged is the OPERATOR's
#  identity, not this script's own secrecy) and is not subject to the
#  same "never on argv" rule; it is still read from the environment only,
#  per pkg/signing.go's own explicit policy against ever committing a
#  default key to source.
#
#  THREE-STATE DISCIPLINE (found collapsed in every one of the eleven
#  prior tasks in this plan, per this task's own dispatch): a peer list
#  this script could not FETCH is not an empty peer list, and a host it
#  could not REACH is not a host that refused a command. Both
#  distinctions are made explicitly below (see fetch_peers' own curl-exit
#  check, and call_tdcwinrm's "winrm dial:" vs "run:" stderr-prefix
#  classification — cmd/tdcwinrm's own two distinct error sites,
#  main.go:49 and main.go:62, are the only place that distinction can be
#  read from, since both currently exit 1).
#
#  BASH 3.2 (this host's own /bin/bash, confirmed by hand: 3.2.57). Every
#  fixture table below is built with `read -r -d ''` rather than a quoted
#  heredoc inside `$( )` — measure-persist-opsec-linux.sh's own header
#  explains why that specific nesting breaks only under 3.2; the same
#  avoidance is used here even though none of these fixtures happen to
#  contain an apostrophe yet, so a future edit that adds one does not
#  silently reintroduce the bug this avoidance exists to prevent.
#
#  Usage:
#     ./scripts/test/join-windows-rascal.sh --self-check
#         # No host, no credentials, no network. See the six conditions
#         # below. This is the one mode this task's own verification runs.
#
#     ./scripts/test/join-windows-rascal.sh --host <user@host>
#         # TASK 14 ONLY, ATTENDED. Cross-compiles the rascal with the
#         # operator key baked in, stages it over a short-lived HTTP
#         # server, pulls and starts it on <host> via WinRM
#         # (cmd/tdcwinrm), then PROVES the join by watching for a new
#         # peer ID in the mesh's own /api/peers — never by a bare
#         # Start-Process exit code. Do not run this before Task 14.
#
#  Required env (--host mode only — each one's absence is an ENVIRONMENT
#  LIMIT that is named and skipped loudly, never guessed at or defaulted):
#     RD_TDC_PASS         the WinRM password for <user@host> (never argv)
#     RD_OPERATOR_PUBKEY  the running mesh's operator public key (base64
#                         Ed25519) — the same variable scripts/start/
#                         start-agent.sh already uses; REQUIRED here, see
#                         "the operator key must be baked in" above
#     RD_MESH_BOOTSTRAP   the full bootstrap multiaddr of the already-
#                         running mesh's own operator, e.g.
#                         /ip4/192.168.64.1/tcp/4001/p2p/<peerid> — an IP
#                         LITERAL, never a hostname (see above). This is
#                         the full string rather than separate --ip/
#                         --peerid flags because the operator already has
#                         it whole, straight from their own controller's
#                         "Node started: <peerid>" log line (the same
#                         source scripts/full-live-demo.sh's do_add reads
#                         the anchor's own peer id from) — splitting it
#                         into two flags would only make them reassemble
#                         a string they already hold.
#
#  Env overrides (--host mode only, all optional, sane lab defaults):
#     RD_STAGE_IP=192.168.64.1    the Mac-side IP the HTTP stage binds to
#                                 (this specific lab's documented bridge
#                                 address — .claude/memories/build-and-
#                                 test.md)
#     RD_STAGE_PORT=8099          the stage server's port
#     RD_MESH_UI=http://127.0.0.1:8666   the operator console's own base
#                                 URL, queried for /api/peers before/after
# ──────────────────────────────────────────────────────────────────────────
set -euo pipefail

# ──────────────────────────────────────────────────────────────────────────
#  WHY THE CHECKS BELOW END A PIPELINE WITH `grep -c … >/dev/null` AND NEVER
#  `grep -q`. With `set -o pipefail` above, `grep -q` is a trap: it exits on
#  the FIRST match and closes the pipe, so an upstream `grep`/`printf` with
#  more to write gets EPIPE and dies on SIGPIPE, and pipefail then makes the
#  whole pipeline return 141 — a FOUND match reported as a failure.
#
#  Measured 2026-11-25. Self-check [4/6] greps run_join's extracted body
#  (210 lines, 163 after the comment filter) for its RD_OPERATOR_PUBKEY
#  guard. The guard is on line 13 of that body, so `grep -q` matched early
#  and left ~150 lines unwritten:
#
#      this macOS host        self-check PASSED  (exit 0)
#      golang:1.27.4 (Debian) self-check NOT PROVEN at [4/6], every run
#
#  It is a race, not a platform difference: whether the upstream finishes
#  before the reader closes is timing, and a synthetic 10001-line body
#  returns 141 on BOTH. The guard blamed run_join for a missing guard that
#  had been there all along, which is the worst thing a self-check can do —
#  accuse the code it is meant to validate.
#
#  `grep -c` reads to EOF, so nothing closes early, and its exit status
#  carries the same truth as -q: 0 when the count is non-zero, 1 when it is
#  zero. The count itself is discarded. Verified after the change: the
#  self-check passes on the host AND in golang:1.27.4, and with run_join's
#  guard deliberately deleted it still reports NOT PROVEN at [4/6] — the
#  plumbing was fixed without blinding the check.
# ──────────────────────────────────────────────────────────────────────────


REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SELF="${BASH_SOURCE[0]}"
CI_WORKFLOW="${REPO_ROOT}/.github/workflows/ci.yml"

# RASCAL_GOARCH — the single source of truth for the cross-compile target,
# read back by check_cross_compile_target below via this script's OWN
# source text (the same self-referential pattern measure-persist-opsec-
# linux.sh's extract_evaluator_editors uses for its EDITORS tuple) rather
# than duplicated into the check as a second literal — one place typed,
# one place read back, never two independently maintained copies.
#
# arm64, matching the brief's own literal text and the TDC's own native
# architecture — see this file's own header, "THE ARCH CHOICE", for the
# full reasoning and the correction it records.
#
# The acknowledgment [1/6] requires for any non-amd64 value, on ONE line
# because the check matches it as a single literal and a line-wrapped one
# never matched at all (the final review's Important 6: the wrapped
# version below was the real acknowledgment, and deleting it left [1/6]
# green because the HEADER's own description of the requirement was the
# line actually matching):
# NOT CI-COVERED: RASCAL_GOARCH=arm64
# .github/workflows/ci.yml's build job only ever compiles windows/amd64
# (windows-latest's native runner); accepted here because native
# execution fidelity for Task 14's one real, attended measurement matters
# more than compile-time coverage of a cross-compile target nothing in
# this repo runs.
RASCAL_GOARCH="arm64"

usage() {
  cat <<EOF
usage: $(basename "$0") --self-check
       $(basename "$0") --host <user@host>

  --self-check          verify the method with no host, no credentials, no network
  --host <user@host>    TASK 14 ONLY, ATTENDED — see this script's own header

See this script's own header comment for the required/optional env vars,
the arch-choice reasoning, and the three carried-forward lessons.
EOF
}

# ──────────────────────────────────────────────────────────────────────────
#  is_ipv4_literal <token> — a real dotted-quad check (four 0-255 octets),
#  not merely "contains four dots and some digits": "999.999.999.999"
#  matches a naive digit-and-dot regex but is not a routable address, and a
#  bootstrap step built on the OTHER half of that check (that it merely
#  LOOKS like an IP) is not the guard lesson 1 above needs.
# ──────────────────────────────────────────────────────────────────────────
is_ipv4_literal() {
  local token="$1" octet
  [[ "${token}" =~ ^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$ ]] || return 1
  for octet in ${token//./ }; do
    [[ "${octet}" -ge 0 && "${octet}" -le 255 ]] || return 1
  done
  return 0
}

# ──────────────────────────────────────────────────────────────────────────
#  validate_bootstrap_addr <multiaddr> — lesson 1, enforced structurally.
#  Prints nothing on success; on failure prints, by name, exactly which
#  property is missing, to stderr, and returns non-zero. Checked, in
#  order: no DNS multiaddr component at all (the exact shape that cost an
#  evening per scripts/full-live-demo.sh:710-724), the right overall shape
#  (/ip4/<ip>/tcp/<port>/p2p/<peerid>), and the /ip4/ component itself is
#  a genuine dotted-quad (is_ipv4_literal above).
# ──────────────────────────────────────────────────────────────────────────
validate_bootstrap_addr() {
  local addr="$1"
  case "${addr}" in
    /dns4/*|/dns6/*|/dnsaddr/*)
      echo "bootstrap address \"${addr}\" uses a DNS multiaddr component (/dns4, /dns6 or" >&2
      echo "  /dnsaddr) — the rascal installs a DoH-only resolver with no system fallback" >&2
      echo "  (scripts/full-live-demo.sh:710-724 records an evening lost to exactly this);" >&2
      echo "  use an IP literal (/ip4/<ip>/...) instead" >&2
      return 1
      ;;
  esac
  if [[ ! "${addr}" =~ ^/ip4/([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3})/tcp/[0-9]+/p2p/.+$ ]]; then
    echo "bootstrap address \"${addr}\" is not shaped /ip4/<ip-literal>/tcp/<port>/p2p/<peerid>" >&2
    return 1
  fi
  local ip="${BASH_REMATCH[1]}"
  if ! is_ipv4_literal "${ip}"; then
    echo "bootstrap address \"${addr}\"'s own /ip4/ component \"${ip}\" is not a valid IPv4" \
         "literal (an octet is out of 0-255 range)" >&2
    return 1
  fi
  return 0
}

# BOOTSTRAP_FIXTURES: id|addr|expect(pass|fail). Covers both the DNS-
# component refusal (lesson 1's own regression surface) and the plain
# shape/range checks, so a future edit that weakens EITHER the DNS check
# or the octet-range check is caught by a DIFFERENT row, not silently
# absorbed by the other.
read -r -d '' BOOTSTRAP_FIXTURES <<'EOF' || true
plain_ip_literal_passes|/ip4/192.168.64.1/tcp/4001/p2p/12D3KooWL1HzxhyFJKkB6jdxkrrTKfNt5z7GJ5YPygnym3ndk7WG|pass
dns4_hostname_is_refused|/dns4/fld-a-op/tcp/4001/p2p/12D3KooWL1HzxhyFJKkB6jdxkrrTKfNt5z7GJ5YPygnym3ndk7WG|fail
dns6_hostname_is_refused|/dns6/example.internal/tcp/4001/p2p/12D3KooWL1HzxhyFJKkB6jdxkrrTKfNt5z7GJ5YPygnym3ndk7WG|fail
dnsaddr_is_refused|/dnsaddr/bootstrap.libp2p.io/p2p/12D3KooWL1HzxhyFJKkB6jdxkrrTKfNt5z7GJ5YPygnym3ndk7WG|fail
out_of_range_octet_is_refused|/ip4/192.168.64.999/tcp/4001/p2p/12D3KooWL1HzxhyFJKkB6jdxkrrTKfNt5z7GJ5YPygnym3ndk7WG|fail
missing_p2p_component_is_refused|/ip4/192.168.64.1/tcp/4001|fail
missing_tcp_component_is_refused|/ip4/192.168.64.1/p2p/12D3KooWL1HzxhyFJKkB6jdxkrrTKfNt5z7GJ5YPygnym3ndk7WG|fail
bare_hostname_no_scheme_is_refused|fld-a-op|fail
EOF

run_bootstrap_fixtures() {
  local overall=0 ran=0
  local id addr expect
  while IFS='|' read -r id addr expect; do
    [[ -z "${id}" ]] && continue
    ran=$((ran + 1))
    local rc
    set +e
    validate_bootstrap_addr "${addr}" >/dev/null 2>&1
    rc=$?
    set -e
    if [[ "${expect}" == "pass" && ${rc} -ne 0 ]]; then
      echo "  NOT PROVEN: fixture '${id}' expected validate_bootstrap_addr to PASS \"${addr}\", it" \
           "did not" >&2
      overall=1
    elif [[ "${expect}" == "fail" && ${rc} -eq 0 ]]; then
      echo "  NOT PROVEN: fixture '${id}' expected validate_bootstrap_addr to REFUSE \"${addr}\"," \
           "it accepted it" >&2
      overall=1
    fi
  done <<<"${BOOTSTRAP_FIXTURES}"
  if [[ ${ran} -eq 0 ]]; then
    echo "  NOT PROVEN: BOOTSTRAP_FIXTURES parsed to zero rows — this condition would pass" >&2
    echo "    VACUOUSLY (nothing was ever checked against validate_bootstrap_addr)" >&2
    overall=1
  fi
  return ${overall}
}

# ──────────────────────────────────────────────────────────────────────────
#  parse_peer_ids <file> — reads /api/peers' own response from a FILE (an
#  argv path, deliberately NOT a stdin pipe — `python3 - <<'PY' … PY`
#  feeds the heredoc itself to python3 as its SCRIPT SOURCE via stdin, so
#  a second pipe into the same stdin has nothing left to read; the exact
#  bug this function shipped with until it was caught by running this
#  script's own self-check, which the report for this task names) and
#  prints one peer ID per line. The REAL shape (rascal/main.go's
#  "peerlist" handler, controller/graph.go's /api/peers, confirmed by
#  reading both): a BARE JSON ARRAY OF STRINGS, e.g.
#  ["12D3Koo...","12D3Koo..."] — NOT an object, and NOT an array of
#  {"id": "..."} objects. Parsed via python3's real json module for the
#  same reason measure-persist-opsec-linux.sh's extract_watched_fields
#  uses a real XML parser rather than a regex over angle brackets: a
#  hand-rolled extractor that assumed the WRONG shape (e.g. looked for an
#  "id"/"peerId" KEY, the much more common shape elsewhere in this same
#  controller's own JSON responses) would silently extract nothing from
#  the real response forever — exactly the "greps the wrong field"
#  failure self-check's [3/6] exists to catch, which is why PEER_FIXTURES
#  below pins the bare-string-array shape explicitly rather than trusting
#  this docstring alone.
#
#  Exit codes: 0 = parsed, printed zero or more lines (zero is a real,
#  legal outcome — an empty mesh). 3 = the input was not valid JSON at
#  all. 4 = valid JSON but not a bare array (e.g. an object-shaped
#  response, or an array of objects) — never silently treated as "no
#  peers", because that would make an API-shape change indistinguishable
#  from a genuinely empty mesh.
# ──────────────────────────────────────────────────────────────────────────
parse_peer_ids() {
  python3 - "$1" <<'PY'
import json
import sys

with open(sys.argv[1], "r", encoding="utf-8", errors="replace") as f:
    raw = f.read()
try:
    doc = json.loads(raw)
except Exception as e:
    print(f"UNPARSEABLE: /api/peers did not answer with valid JSON: {e}", file=sys.stderr)
    sys.exit(3)

if not isinstance(doc, list):
    print(f"UNEXPECTED_SHAPE: /api/peers returned a {type(doc).__name__}, not the bare JSON "
          f"array rascal/main.go's own \"peerlist\" handler produces — raw: {raw[:200]!r}",
          file=sys.stderr)
    sys.exit(4)

for item in doc:
    if not isinstance(item, str):
        print(f"UNEXPECTED_SHAPE: /api/peers' own array contains a non-string element "
              f"({item!r}) — expected a bare array of peer-ID strings", file=sys.stderr)
        sys.exit(4)
    print(item)
PY
}

# new_peer_ids <before-ids> <after-ids> — the set DIFFERENCE (after minus
# before), not a count comparison: a count can rise for a reason that has
# nothing to do with the node this script just started (another peer
# joining independently, in the attended run's own window). `comm -13`
# rather than `diff -u`, which would also print lines REMOVED from before
# — a peer dropping out is not a "new" peer and must never be counted as
# one. Blank lines are stripped before sorting so an empty peer list on
# either side (a real, legal state) does not get treated as a phantom
# single "" element that could spuriously match or mismatch the other side.
new_peer_ids() {
  comm -13 \
    <(printf '%s\n' "$1" | grep -v '^$' | sort -u) \
    <(printf '%s\n' "$2" | grep -v '^$' | sort -u)
}

# PEER_FIXTURES: id|before-json|after-json|expected-new-ids(comma, empty=none)
# ERROR rows use the literal marker "ERROR" and are checked separately
# below (their own dedicated exit-code assertions), the same two-tier shape
# measure-persist-opsec-linux.sh's EVALUATOR_FIXTURES uses for its own two
# error paths.
read -r -d '' PEER_FIXTURES <<'EOF' || true
one_new_peer_appears|["12D3KooWAbc"]|["12D3KooWAbc","12D3KooWXyz"]|12D3KooWXyz
no_new_peer_is_legal_and_not_proof|["12D3KooWAbc"]|["12D3KooWAbc"]|
empty_before_one_after|[]|["12D3KooWXyz"]|12D3KooWXyz
a_peer_leaving_is_not_counted_as_new|["12D3KooWAbc","12D3KooWXyz"]|["12D3KooWXyz"]|
both_empty_is_legal|[]|[]|
EOF

run_peer_fixtures() {
  local overall=0 ran=0
  local scratch
  scratch="$(mktemp -d "${TMPDIR:-/tmp}/join-windows-rascal-peer-fixtures.XXXXXX")"
  local id before after expected
  while IFS='|' read -r id before after expected; do
    [[ -z "${id}" ]] && continue
    ran=$((ran + 1))
    local before_file="${scratch}/${id}.before" after_file="${scratch}/${id}.after"
    printf '%s' "${before}" >"${before_file}"
    printf '%s' "${after}" >"${after_file}"
    local before_ids after_ids brc arc
    set +e
    before_ids="$(parse_peer_ids "${before_file}" 2>&1)"; brc=$?
    after_ids="$(parse_peer_ids "${after_file}" 2>&1)"; arc=$?
    set -e
    if [[ ${brc} -ne 0 || ${arc} -ne 0 ]]; then
      echo "  NOT PROVEN: fixture '${id}' expected both before/after to parse cleanly, got" \
           "before-rc=${brc} after-rc=${arc} (${before_ids} / ${after_ids})" >&2
      overall=1
      continue
    fi
    local got
    got="$(new_peer_ids "${before_ids}" "${after_ids}" | tr '\n' ',' | sed 's/,$//')"
    if [[ "${got}" != "${expected}" ]]; then
      echo "  NOT PROVEN: fixture '${id}' expected new peer id(s) \"${expected}\", got \"${got}\"" >&2
      overall=1
    fi
  done <<<"${PEER_FIXTURES}"
  if [[ ${ran} -eq 0 ]]; then
    echo "  NOT PROVEN: PEER_FIXTURES parsed to zero rows — this condition would pass VACUOUSLY" >&2
    overall=1
  fi

  # The two error paths — an object-shaped array (the single most likely
  # real-world drift: another endpoint in this same controller DOES use
  # {"id": ...} objects) and malformed JSON — checked by exit code, never
  # folded into "zero peers found".
  local rc errfile="${scratch}/err-case"
  printf '%s' '[{"id":"12D3KooWXyz"}]' >"${errfile}"
  set +e
  parse_peer_ids "${errfile}" >/dev/null 2>/dev/null
  rc=$?
  set -e
  if [[ ${rc} -ne 4 ]]; then
    echo "  NOT PROVEN: fixture 'object_shaped_array_is_rejected' expected exit 4, got ${rc} —" \
         "a response shaped like OTHER endpoints in this controller (array of {\"id\":...}" \
         "objects) must be a NAMED shape mismatch, never silently read as zero peers" >&2
    overall=1
  fi
  printf '%s' 'not json at all' >"${errfile}"
  set +e
  parse_peer_ids "${errfile}" >/dev/null 2>/dev/null
  rc=$?
  set -e
  if [[ ${rc} -ne 3 ]]; then
    echo "  NOT PROVEN: fixture 'malformed_json_is_rejected' expected exit 3, got ${rc}" >&2
    overall=1
  fi

  rm -rf "${scratch}"
  return ${overall}
}

# ──────────────────────────────────────────────────────────────────────────
#  check_peer_verification_wired_in — self-check [3/6]'s OTHER half. The
#  brief's own condition is "the peer-verification step EXISTS and greps
#  the right field" — run_peer_fixtures above proves parse_peer_ids/
#  new_peer_ids do the right thing WHEN CALLED, but never proves they are
#  actually called from anywhere. Review's own reproduction: deleting the
#  ENTIRE peer-verification block from run_join (no fetch_peers call left
#  anywhere in the file) still left this condition green, because nothing
#  checked the "exists" half at all — a guard titled "the step exists"
#  that only ever tests the step's own internals, never whether anything
#  calls them, is not proof the step exists.
#
#  Scoped to run_join's own extracted body (the same extract_function_body
#  technique [4/6] uses) for the same reason: this function's own source
#  must never be the thing satisfying its own count.
# ──────────────────────────────────────────────────────────────────────────
check_peer_verification_wired_in() {
  local body
  body="$(extract_function_body run_join)"
  if [[ -z "${body}" ]]; then
    echo "  NOT PROVEN: could not extract run_join's own body from this file — the extractor" >&2
    echo "    or the function's own declaration drifted; cannot check what it calls at all" >&2
    return 1
  fi
  local stripped calls
  stripped="$(printf '%s\n' "${body}" | grep -vE '^[[:space:]]*#')"
  calls="$(printf '%s\n' "${stripped}" | grep -c 'fetch_peers' || true)"
  if [[ "${calls}" -lt 2 ]]; then
    echo "  NOT PROVEN: run_join calls fetch_peers ${calls} time(s), not at least 2 — the" >&2
    echo "    peer-verification step has to read /api/peers BEFORE starting the rascal AND" >&2
    echo "    AFTER, or there is nothing to compute a set difference between" >&2
    return 1
  fi
  if ! printf '%s\n' "${stripped}" | grep -c 'new_peer_ids' >/dev/null; then
    echo "  NOT PROVEN: run_join never calls new_peer_ids — a before/after peer list with" >&2
    echo "    nothing computing the set difference between them proves nothing (a count, or" >&2
    echo "    nothing at all, would silently replace the real proof)" >&2
    return 1
  fi
  echo "    run_join calls fetch_peers ${calls} times (before the join, and again while" \
       "polling after) and computes the set difference via new_peer_ids — the" \
       "peer-verification step is actually wired in, not merely defined and never called."
  return 0
}

# ──────────────────────────────────────────────────────────────────────────
#  check_cross_compile_target — self-check [1/6]. Reads RASCAL_GOARCH back
#  from THIS SCRIPT'S OWN source (never a second hardcoded "amd64" literal
#  here — the same one-definition discipline measure-persist-opsec-
#  linux.sh's extract_evaluator_editors uses), then checks it against what
#  .github/workflows/ci.yml's build job ACTUALLY compiles — never merely
#  asserting "amd64 == amd64", which would pass even if CI's own matrix
#  changed out from under this script. If RASCAL_GOARCH is ever changed
#  to something other than amd64, this condition requires an explicit
#  not-CI-covered marker naming that exact value — the brief's own stated
#  alternative ("or, if you choose arm64, that the script says plainly it
#  is not CI-covered and why") — so a drift to an uncovered arch can
#  still pass, but only with the acknowledgment present, never silently.
#
#  THE MARKER IS LOOKED FOR IN RASCAL_GOARCH's OWN DECLARATION COMMENT
#  BLOCK, never anywhere in this file, and that is the final review's
#  Important 6 fixed. The first version grepped the WHOLE file, and the
#  literal appeared on exactly one line — inside the HEADER paragraph
#  that DESCRIBES the requirement. So deleting the real acknowledgment
#  beside the declaration left [1/6] green: the check passed on its own
#  documentation. This is R33's structural lesson, the one
#  extract_function_body below records for [3/6], [4/6] and [5/6] and
#  which was never applied here: a whole-file grep for a bare pattern
#  cannot be a guard in a file that must MENTION that pattern.
#  extract_declaration_comment_block scopes the search to the contiguous
#  comment lines immediately above `^RASCAL_GOARCH=`, which is where an
#  acknowledgment for that declaration belongs and the one place neither
#  this function's own source nor the header can reach.
# ──────────────────────────────────────────────────────────────────────────
check_cross_compile_target() {
  local goarch
  goarch="$(grep -m1 '^RASCAL_GOARCH=' "${SELF}" | sed -E 's/^RASCAL_GOARCH="([^"]*)".*/\1/')"
  if [[ -z "${goarch}" ]]; then
    echo "  NOT PROVEN: could not read this script's own RASCAL_GOARCH= declaration — the" >&2
    echo "    extractor or the declaration itself drifted; cannot check anything against an" >&2
    echo "    unknown target" >&2
    return 1
  fi
  if [[ "${goarch}" == "amd64" ]]; then
    if ! grep -qF 'os: [ubuntu-latest, windows-latest]' "${CI_WORKFLOW}"; then
      echo "  NOT PROVEN: .github/workflows/ci.yml's build job matrix no longer reads" >&2
      echo "    \"os: [ubuntu-latest, windows-latest]\" — this script's own amd64 choice was" >&2
      echo "    justified by windows-latest being in that matrix; the justification itself" >&2
      echo "    needs re-checking, not merely re-asserting" >&2
      return 1
    fi
    if ! grep -qF -- '-o bin/rascal ./rascal' "${CI_WORKFLOW}"; then
      echo "  NOT PROVEN: .github/workflows/ci.yml's build job no longer builds ./rascal as" >&2
      echo "    bin/rascal — the exact build this script's amd64 choice is meant to mirror" >&2
      return 1
    fi
    echo "    RASCAL_GOARCH=amd64 matches what CI actually builds: .github/workflows/ci.yml's" \
         "build job (matrix includes windows-latest, native amd64 runner) compiles ./rascal" \
         "with no GOOS/GOARCH override."
    return 0
  fi
  local decl_comment
  decl_comment="$(extract_declaration_comment_block RASCAL_GOARCH)"
  if [[ -z "${decl_comment}" ]]; then
    echo "  NOT PROVEN: could not extract the comment block immediately above this script's" >&2
    echo "    own RASCAL_GOARCH= declaration — the extractor or the declaration's own" >&2
    echo "    surroundings drifted; cannot check for an acknowledgment that has nowhere to be" >&2
    return 1
  fi
  if printf '%s\n' "${decl_comment}" | grep -cF "NOT CI-COVERED: RASCAL_GOARCH=${goarch}" >/dev/null; then
    echo "    RASCAL_GOARCH=${goarch} is NOT CI-covered, and the declaration's own comment says" \
         "so explicitly, on one line, where this check reads it."
    return 0
  fi
  echo "  NOT PROVEN: RASCAL_GOARCH=${goarch}, which .github/workflows/ci.yml's build job never" >&2
  echo "    compiles (only windows-latest's native amd64 runner) — and the comment block" >&2
  echo "    immediately above the RASCAL_GOARCH= declaration carries no single-line" >&2
  echo "    not-CI-covered acknowledgment naming that value. Add one there, or revert to" >&2
  echo "    amd64. (Anywhere else in this file does not count: see this function's own" >&2
  echo "    doc comment for the measured reason.)" >&2
  return 1
}

# ──────────────────────────────────────────────────────────────────────────
#  extract_declaration_comment_block <name> — prints the contiguous
#  comment lines immediately preceding this file's own `^<name>=`
#  assignment, and nothing else.
#
#  It is extract_function_body's line-scoped sibling, written for the
#  same structural reason (see that function's own doc comment, and
#  [1/6]'s): a self-check condition whose NOT-PROVEN message must NAME
#  the pattern it looks for cannot look for that pattern across the whole
#  file. A declaration's own comment block is somewhere neither the
#  checking function's source nor this file's header paragraphs can
#  appear, which makes the scoping structural rather than another pattern
#  to get subtly wrong.
#
#  The buffer resets on any line that is neither a comment nor the
#  declaration — a blank line included — so "immediately preceding" is
#  literal: a comment paragraph separated from the declaration by
#  anything at all is not this declaration's comment and does not count.
# ──────────────────────────────────────────────────────────────────────────
extract_declaration_comment_block() {
  local name="$1"
  awk -v decl="^${name}=" '
    /^[[:space:]]*#/ { buf = buf $0 "\n"; next }
    $0 ~ decl { printf "%s", buf; exit }
    { buf = "" }
  ' "${SELF}"
}

# executable_code_lines — this file's own source with comment-only lines
# and `echo`-message lines stripped. Shared by every self-referential
# self-check condition below, because a NOT-PROVEN message necessarily
# has to NAME the exact pattern it is checking for in its own prose, and
# without this stripping each such message would trip the very check it
# explains (measured: this happened three separate times while writing
# this file, once per condition below — see this task's own report).
executable_code_lines() {
  grep -vE '^[[:space:]]*#' "${SELF}" | grep -v 'echo '
}

# ──────────────────────────────────────────────────────────────────────────
#  extract_function_body <name> — prints the lines strictly between
#  "<name>() {" and that function's own closing "}" (a bare brace at
#  column 0 — this file's own indentation convention, confirmed never
#  used by a NESTED function's closing brace, e.g. run_join's own
#  `cleanup() { … }`, which is always indented). Never trusted a plain
#  `grep` over the WHOLE file for a self-check condition again after a
#  review caught FOUR separate guards (this script's own first-round
#  [3/6], [4/6], and half of [5/6]) passing on a build/invocation/
#  verification step that had been DELETED ENTIRELY, because the check
#  FUNCTION'S OWN pattern-matching code — a grep argument, not a comment,
#  not an echo line — textually contains the very name it searches for,
#  and a whole-file scan cannot tell that apart from a real reference.
#  Scoping the search to ONE OTHER function's body, which can never
#  contain the checking function's own source, is structural immunity,
#  not another pattern to get subtly wrong — the same reason [1/6]'s own
#  `grep -m1 '^RASCAL_GOARCH='` anchors on a declaration rather than a
#  bare mention, generalised to a whole function body instead of one line.
# ──────────────────────────────────────────────────────────────────────────
extract_function_body() {
  local name="$1"
  awk -v fn="${name}() {" '
    $0 == fn { infn=1; next }
    infn && /^}/ { exit }
    infn { print }
  ' "${SELF}"
}

# ──────────────────────────────────────────────────────────────────────────
#  check_operator_key_required — self-check [4/6]. Lesson 2: the operator
#  key must be REQUIRED, never the optional `${VAR:+...}` ldflags form
#  scripts/start/start-agent.sh and start-controller.sh use for a build
#  that is intentionally ALLOWED to ship unsigned.
#
#  ANCHORED ON run_join's OWN `-ldflags` DECLARATION via
#  extract_function_body, never a whole-file `grep -q 'RD_OPERATOR_PUBKEY'`
#  — review's own finding against the first version: that whole-file
#  check was satisfied by THIS FUNCTION'S OWN pattern-matching code (the
#  literal string "RD_OPERATOR_PUBKEY" inside this check's own grep
#  arguments is executable code, not a comment or an echo line, so it
#  was never stripped), which meant replacing the build's ldflags with a
#  plain `-s -w` AND deleting the presence check — leaving ZERO real
#  references anywhere in the file — still left the bare name "found"
#  (inside this very function) and the condition passed on a build that
#  bakes nothing in at all. Scoping to run_join's own extracted body
#  closes that: this function's source lives in a DIFFERENT function and
#  can never appear inside what extract_function_body('run_join') returns.
# ──────────────────────────────────────────────────────────────────────────
check_operator_key_required() {
  local body ldflags_line
  body="$(extract_function_body run_join)"
  if [[ -z "${body}" ]]; then
    echo "  NOT PROVEN: could not extract run_join's own body from this file — the extractor" >&2
    echo "    or the function's own declaration drifted; cannot check its build line at all" >&2
    return 1
  fi
  ldflags_line="$(printf '%s\n' "${body}" | grep -vE '^[[:space:]]*#' | grep -F -- '-ldflags')"
  if [[ -z "${ldflags_line}" ]]; then
    echo "  NOT PROVEN: run_join's own body contains no '-ldflags' declaration at all — a" >&2
    echo "    build could silently ship with no baked operator key, which rascal/main.go's" >&2
    echo "    own startup warning calls FAIL-CLOSED (docs/E2E_TESTLOG.md:12842-12845 names 20" >&2
    echo "    minutes lost to exactly that in this project's own history)" >&2
    return 1
  fi
  if ! printf '%s\n' "${body}" | grep -vE '^[[:space:]]*#' | grep -cF 'missing="${missing} RD_OPERATOR_PUBKEY"' >/dev/null; then
    echo "  NOT PROVEN: run_join's own body has no explicit presence-check guard for" >&2
    echo "    RD_OPERATOR_PUBKEY (expected it required alongside RD_TDC_PASS and" >&2
    echo "    RD_MESH_BOOTSTRAP, before any build runs)" >&2
    return 1
  fi
  if ! printf '%s\n' "${ldflags_line}" | grep -cF -- 'signing.publicKeyB64=${RD_OPERATOR_PUBKEY}' >/dev/null; then
    echo "  NOT PROVEN: run_join's own -ldflags declaration is" >&2
    echo "    \"$(printf '%s' "${ldflags_line}" | sed 's/^[[:space:]]*//')\", which does not" >&2
    echo "    reference \${RD_OPERATOR_PUBKEY} directly — the required (never optional) form" >&2
    echo "    this script's whole job depends on" >&2
    return 1
  fi
  # THE -X SYMBOL PATH ITSELF, checked against the real declaration — the
  # deferred minor the final-review triage marked merge-blocking, and it
  # matters most right now, with the attended run next: `go build -X
  # pkg/path.Name=value` SILENTLY IGNORES a symbol it cannot find. There
  # is no error, no warning and no non-zero exit. So a typo anywhere in
  # "internal/sync-mesh/pkg/signing.publicKeyB64" — a renamed package, a
  # renamed variable, a dropped path segment — produces a rascal that
  # builds, joins, and then rejects every operator command fail-closed,
  # with all six of these conditions green. That is exactly the cost
  # docs/E2E_TESTLOG.md:12842-12845 records 20 minutes lost to, and the
  # one thing the attended run cannot afford to rediscover.
  #
  # The check is one grep against pkg/signing's own NON-TEST source: the
  # package path must be the real import path AND the variable must
  # actually be declared there. Reading the DECLARATION (an assignment at
  # the start of a line inside the var block) rather than any mention of
  # the name, for the same reason [1/6] and extract_function_body both
  # give — a doc comment in that file mentions the ldflags form too.
  #
  # NON-TEST, deliberately: `go build` (the command run_join actually
  # invokes; this is not `go test`) never compiles `_test.go` files into
  # the binary, so a declaration that lives only in one is invisible to
  # the real build and the -X flag would still be silently ignored at
  # runtime — the exact failure this whole check exists to catch. A glob
  # of `*.go` that includes `_test.go` would let that shape through as
  # "declared", which is a guard that cannot fail on the one case it
  # matters most for; excluding `_test.go` here is load-bearing, not
  # cosmetic.
  local xflag pkgpath symbol
  xflag="$(printf '%s\n' "${ldflags_line}" | grep -oE -- '-X [^ "]*signing\.publicKeyB64' | head -1)"
  pkgpath="${xflag#-X }"
  symbol="${pkgpath##*.}"
  pkgpath="${pkgpath%.*}"
  if [[ -z "${pkgpath}" || -z "${symbol}" ]]; then
    echo "  NOT PROVEN: could not split run_join's own -X flag into a package path and a" >&2
    echo "    symbol name; the flag read \"${xflag}\"" >&2
    return 1
  fi
  local pkgdir="${REPO_ROOT}/${pkgpath#internal/sync-mesh/}"
  if [[ ! -d "${pkgdir}" ]]; then
    echo "  NOT PROVEN: the -X flag names package \"${pkgpath}\", which is not a directory in" >&2
    echo "    this repo (looked for ${pkgdir}). go build IGNORES an -X it cannot resolve, with" >&2
    echo "    no error and no non-zero exit, so this would ship a rascal that rejects every" >&2
    echo "    operator command fail-closed while every condition here stayed green" >&2
    return 1
  fi
  local src_files=() src_file
  for src_file in "${pkgdir}"/*.go; do
    case "${src_file}" in
      *_test.go) continue ;;
    esac
    src_files+=("${src_file}")
  done
  if [[ ${#src_files[@]} -eq 0 ]]; then
    echo "  NOT PROVEN: ${pkgpath} has no non-test .go files at ${pkgdir} — nothing a real" >&2
    echo "    build compiles could declare \"${symbol}\" at all" >&2
    return 1
  fi
  if ! grep -qE "^[[:space:]]*${symbol}[[:space:]]*=" "${src_files[@]}"; then
    echo "  NOT PROVEN: the -X flag names symbol \"${symbol}\" in ${pkgpath}, but no non-test" >&2
    echo "    .go file there DECLARES it (no \"${symbol} =\" assignment at the start of a" >&2
    echo "    line). go build IGNORES an -X whose symbol does not exist — silently — so the" >&2
    echo "    built rascal would run fail-closed and reject every operator command" >&2
    return 1
  fi
  # ONLY the `:+` form (the optional ldflags interpolation
  # scripts/start/start-agent.sh uses for a build ALLOWED to ship
  # unsigned) is checked here — this sub-check already worked correctly
  # in the first version and is kept unchanged.
  if printf '%s\n' "${ldflags_line}" | grep -cE '\$\{RD_OPERATOR_PUBKEY:\+' >/dev/null; then
    echo "  NOT PROVEN: run_join's own -ldflags declaration uses the OPTIONAL" >&2
    echo "    \${RD_OPERATOR_PUBKEY:+...} interpolation — the same form scripts/start/" >&2
    echo "    start-agent.sh uses for a build that is ALLOWED to run unsigned. This script's" >&2
    echo "    job is to join a rascal that is actually controllable, so the key must be" >&2
    echo "    REQUIRED, never optional" >&2
    return 1
  fi
  echo "    run_join's own -ldflags declaration references \${RD_OPERATOR_PUBKEY} directly" \
       "(never the optional \${VAR:+...} interpolation), its -X target resolves to a symbol" \
       "pkg/signing actually declares (go build would ignore one that did not, silently), and" \
       "run_join also refuses up front, before any build runs, if RD_OPERATOR_PUBKEY is unset" \
       "at all."
  return 0
}

# ──────────────────────────────────────────────────────────────────────────
#  check_winrm_only — self-check [5/6]. Lesson/operator-note: WinRM, not
#  SSH, for this host, because OpenSSH wedged mid-session
#  (.claude/memories/build-and-test.md).
#
#  The ssh/scp-absence half (below) scans the WHOLE file via
#  executable_code_lines, which is safe here because its pattern
#  (`(ssh|scp)[[:space:]]`) never appears inside THIS check's own source
#  — but the "cmd/tdcwinrm is actually invoked" half must NOT use the
#  same whole-file scan: a review caught the first version's
#  `grep -q 'cmd/tdcwinrm'` matching its OWN grep argument (literal text
#  in a non-comment, non-echo line) even after the real invocation at
#  call_tdcwinrm's own `go run ./cmd/tdcwinrm …` line was replaced with
#  `true`. Scoped instead via extract_function_body('call_tdcwinrm') —
#  this check's own source cannot appear inside that OTHER function's
#  body, so there is nothing left for the pattern to self-match against.
# ──────────────────────────────────────────────────────────────────────────
check_winrm_only() {
  local code
  code="$(executable_code_lines)"
  if printf '%s\n' "${code}" | grep -cE '(^|[^[:alnum:]_])(ssh|scp)[[:space:]]' >/dev/null; then
    echo "  NOT PROVEN: this script invokes ssh or scp against the TDC somewhere OUTSIDE a" >&2
    echo "    comment line — the operator notes for this host say use WinRM, not SSH, because" >&2
    echo "    port 22's OpenSSH wedged mid-session and cost a lot of time" >&2
    echo "    (.claude/memories/build-and-test.md)" >&2
    return 1
  fi
  local body
  body="$(extract_function_body call_tdcwinrm)"
  if [[ -z "${body}" ]]; then
    echo "  NOT PROVEN: could not extract call_tdcwinrm's own body from this file — the" >&2
    echo "    extractor or the function's own declaration drifted" >&2
    return 1
  fi
  if ! printf '%s\n' "${body}" | grep -vE '^[[:space:]]*#' | grep -c 'go run \./cmd/tdcwinrm' >/dev/null; then
    echo "  NOT PROVEN: call_tdcwinrm's own body no longer invokes 'go run ./cmd/tdcwinrm' at" >&2
    echo "    all — nothing would actually reach the TDC" >&2
    return 1
  fi
  echo "    no ssh/scp invocation found outside a comment, and call_tdcwinrm's own body" \
       "still invokes 'go run ./cmd/tdcwinrm' for real — the only thing this script ever" \
       "shells out to against the TDC."
  return 0
}

# ──────────────────────────────────────────────────────────────────────────
#  check_credential_discipline — self-check [6/6]. RD_TDC_PASS must be
#  checked for PRESENCE in exactly one executable line (never referenced
#  anywhere else, since cmd/tdcwinrm reads it from its OWN process
#  environment and this script therefore never needs its VALUE at all).
#  Zero occurrences is the "unused credential variable" trap this task's
#  own constraints warn against run forward (nothing would ever check it
#  is set); more than one is the trap run BACKWARD — a second reference is
#  exactly where a future edit could accidentally build the value into an
#  argv-visible command string. Comment lines are excluded for the same
#  reason check_winrm_only excludes them: this header's own prose names
#  RD_TDC_PASS repeatably to explain the rule, and documenting a rule is
#  not the same as breaking it.
# ──────────────────────────────────────────────────────────────────────────
check_credential_discipline() {
  local code hits
  code="$(grep -vE '^[[:space:]]*#' "${SELF}" | grep -v '^[[:space:]]*$')"
  # Dollar-prefixed only (`$RD_TDC_PASS` / `${RD_TDC_PASS...}`) — an ACTUAL
  # shell variable reference, never a bare mention of the name in a
  # message string (this function's own NOT-PROVEN text, and its own
  # grep pattern literal below, both say "RD_TDC_PASS" without a `$` and
  # must not count as a reference to the credential's VALUE).
  hits="$(printf '%s\n' "${code}" | grep -cE '\$\{?RD_TDC_PASS\b' || true)"
  if [[ "${hits}" -eq 0 ]]; then
    echo "  NOT PROVEN: RD_TDC_PASS is never checked anywhere in this script's executable" >&2
    echo "    code — nothing would stop --host mode from running with no WinRM credential in" >&2
    echo "    the environment at all, and cmd/tdcwinrm's own failure in that case would not be" >&2
    echo "    attributed to the missing variable by THIS script" >&2
    return 1
  fi
  if [[ "${hits}" -gt 1 ]]; then
    echo "  NOT PROVEN: RD_TDC_PASS appears in ${hits} executable lines, not exactly 1 — it" >&2
    echo "    must be checked for PRESENCE in one place only and never otherwise referenced:" >&2
    printf '%s\n' "${code}" | grep -nE '\$\{?RD_TDC_PASS\b' >&2
    return 1
  fi
  echo "    RD_TDC_PASS is referenced in exactly one executable line (a presence check) — never" \
       "built into a command string anywhere in this file."
  return 0
}

# ──────────────────────────────────────────────────────────────────────────
#  self_check — the six conditions, each failing LOUDLY and by name. No
#  host, no credentials, no network: every input is a file already in
#  this checkout, this script's own source text, and bash/grep/python3 —
#  not even the Go toolchain --host mode needs is required here.
#
#  The brief names three ([1/6] cross-compile target, [2/6] bootstrap IP
#  literal, [3/6]'s own intent folded into "the peer-verification step
#  exists and greps the right field" → implemented as [3/6] below) and
#  asks this task to judge sufficiency. THREE WERE ADDED, each tied to one
#  of the three carried-forward lessons or the credentials/WinRM
#  constraint, because a self-check that verified only the bootstrap
#  address and the arch choice would still let a build silently ship
#  unsigned (lesson 2, a measured 20-minute cost in this exact project's
#  history) or quietly grow an SSH fallback (the documented OpenSSH wedge)
#  with nothing here ever noticing either.
# ──────────────────────────────────────────────────────────────────────────
self_check() {
  local overall=0

  echo "==> [1/6] the cross-compile target is one CI actually builds"
  if ! check_cross_compile_target; then overall=1; fi

  echo
  echo "==> [2/6] the bootstrap address is an IP literal, never a hostname"
  if run_bootstrap_fixtures; then
    echo "    every committed fixture (plain IP literal, each DNS-component shape, an" \
         "out-of-range octet, a missing /tcp/ or /p2p/ segment, a bare hostname) matches" \
         "what validate_bootstrap_addr actually does."
  else
    overall=1
  fi

  echo
  echo "==> [3/6] the peer-verification step exists and greps the right field"
  if run_peer_fixtures; then
    echo "    parse_peer_ids correctly reads /api/peers' own bare-string-array shape, both" \
         "error paths (an object-shaped array, malformed JSON) are named failures rather" \
         "than silent empty results, and new_peer_ids' own set-difference logic (never a" \
         "count) matches every committed fixture, including a peer LEAVING not being" \
         "miscounted as a peer arriving."
  else
    overall=1
  fi
  if ! check_peer_verification_wired_in; then
    overall=1
  fi

  echo
  echo "==> [4/6] the operator public key is required to be baked in, never optional"
  if ! check_operator_key_required; then overall=1; fi

  echo
  echo "==> [5/6] WinRM only — no ssh/scp invocation against the TDC anywhere in this file"
  if ! check_winrm_only; then overall=1; fi

  echo
  echo "==> [6/6] RD_TDC_PASS is checked for presence only, never built into a command string"
  if ! check_credential_discipline; then overall=1; fi

  echo
  if [[ ${overall} -eq 0 ]]; then
    echo "==> self-check PASSED — the method is internally consistent; nothing here proves a" \
         "Windows rascal has actually joined anything (that is --host, Task 14, attended)."
  else
    echo "==> self-check NOT PROVEN — see the lines above. A self-check that only fails when a" \
         "file is missing is not the guard this script exists to be." >&2
  fi
  return ${overall}
}

# ──────────────────────────────────────────────────────────────────────────
#  call_tdcwinrm <user> <host> <powershell-command> — the WinRM round trip,
#  classified into the three states this file's three-state-discipline
#  section promises: reached-and-succeeded (0), could-not-reach-at-all
#  (2, an ENVIRONMENT LIMIT — cmd/tdcwinrm's own "winrm dial: …" prefix,
#  main.go:49), and reached-but-the-remote-command-failed (1, a NAMED
#  failure — cmd/tdcwinrm's own "run: …" prefix, main.go:62). Both error
#  sites exit 1 from cmd/tdcwinrm itself, so stderr's own prefix is the
#  ONLY place that distinction can be read from — collapsing them back
#  into one bucket here would be exactly the "a host it could not reach is
#  not a host that refused" failure this task's own dispatch warns about.
# ──────────────────────────────────────────────────────────────────────────
call_tdcwinrm() {
  local user="$1" host="$2" ps_cmd="$3"
  local out errfile rc
  errfile="$(mktemp "${TMPDIR:-/tmp}/join-windows-rascal-tdcwinrm-err.XXXXXX")"
  set +e
  out="$(cd "${REPO_ROOT}" && go run ./cmd/tdcwinrm -host "${host}" -user "${user}" -ps "${ps_cmd}" 2>"${errfile}")"
  rc=$?
  set -e
  local errtext
  errtext="$(cat "${errfile}")"
  rm -f "${errfile}"
  if [[ ${rc} -eq 0 ]]; then
    printf '%s' "${out}"
    return 0
  fi
  if [[ "${errtext}" == *"winrm dial:"* ]]; then
    echo "  ENVIRONMENT LIMIT: could not reach ${user}@${host} over WinRM (port 5985) — ${errtext}" >&2
    return 2
  fi
  echo "  FAILED: the remote PowerShell command on ${user}@${host} did not succeed — ${errtext}" \
       "${out:+(stdout: ${out})}" >&2
  return 1
}

# parse_user_host <user@host> — a single space-separated line on success,
# so the caller can split it with plain shell parameter expansion rather
# than `read` (which only reads ONE line from a here-string and would
# silently drop the second field if this printed two lines instead).
parse_user_host() {
  local spec="$1"
  case "${spec}" in
    *@*) printf '%s %s\n' "${spec%%@*}" "${spec#*@}" ;;
    *) return 1 ;;
  esac
}

# fetch_peers <ui-base-url> — THREE-STATE, not two: prints the raw ids
# (possibly zero lines — a real, legal "mesh currently has nobody")
# on success, and returns non-zero WITHOUT printing anything, by name,
# when the fetch itself failed OR the response was not the expected
# shape. A caller must never treat this function's silence+failure as
# "zero peers" — it is "unknown", and the caller (run_join) treats it
# that way.
fetch_peers() {
  local ui="$1"
  local raw rc
  set +e
  raw="$(curl -s -m 45 "${ui}/api/peers" 2>/dev/null)"
  rc=$?
  set -e
  if [[ ${rc} -ne 0 || -z "${raw}" ]]; then
    echo "could not fetch ${ui}/api/peers (curl exit ${rc}) — a peer list this script could not" \
         "fetch is NOT an empty peer list" >&2
    return 1
  fi
  local rawfile ids prc
  rawfile="$(mktemp "${TMPDIR:-/tmp}/join-windows-rascal-peers.XXXXXX")"
  printf '%s' "${raw}" >"${rawfile}"
  set +e
  ids="$(parse_peer_ids "${rawfile}" 2>&1)"
  prc=$?
  set -e
  rm -f "${rawfile}"
  if [[ ${prc} -ne 0 ]]; then
    echo "${ui}/api/peers answered but was not the expected shape: ${ids}" >&2
    return 1
  fi
  printf '%s\n' "${ids}"
  return 0
}

# ──────────────────────────────────────────────────────────────────────────
#  run_join <user@host> — TASK 14 ONLY, ATTENDED. See this file's own
#  header for the full reasoning behind every choice below.
# ──────────────────────────────────────────────────────────────────────────
run_join() {
  local hostspec="$1"
  local uh user host
  if ! uh="$(parse_user_host "${hostspec}")"; then
    echo "--host expects <user@host>, got \"${hostspec}\" (no @)" >&2
    usage
    return 2
  fi
  user="${uh%% *}"
  host="${uh#* }"

  local missing=""
  [[ -n "${RD_TDC_PASS:-}" ]] || missing="${missing} RD_TDC_PASS"
  [[ -n "${RD_OPERATOR_PUBKEY:-}" ]] || missing="${missing} RD_OPERATOR_PUBKEY"
  [[ -n "${RD_MESH_BOOTSTRAP:-}" ]] || missing="${missing} RD_MESH_BOOTSTRAP"
  if [[ -n "${missing}" ]]; then
    echo "ENVIRONMENT LIMIT: not set in this environment:${missing}" >&2
    echo "  RD_TDC_PASS         the WinRM password for ${user}@${host} (cmd/tdcwinrm; never argv)" >&2
    echo "  RD_OPERATOR_PUBKEY  the running mesh's own operator public key, base64 Ed25519 —" >&2
    echo "                      REQUIRED, never optional (see this script's own header)" >&2
    echo "  RD_MESH_BOOTSTRAP   the full bootstrap multiaddr of the running mesh's operator," >&2
    echo "                      e.g. /ip4/192.168.64.1/tcp/4001/p2p/<peerid> — an IP literal" >&2
    echo "  This is an environment limit, not a defect in this script — Task 14 (attended)" >&2
    echo "  supplies all three. Skipping loudly rather than guessing or inventing a default." >&2
    return 3
  fi

  if ! validate_bootstrap_addr "${RD_MESH_BOOTSTRAP}"; then
    echo "NOT PROVEN: RD_MESH_BOOTSTRAP failed validation (see above) — refusing to build a" >&2
    echo "  rascal that would dial a hostname its own DoH-only resolver could never resolve" >&2
    return 1
  fi

  local tool
  for tool in go python3; do
    command -v "${tool}" >/dev/null 2>&1 || {
      echo "ENVIRONMENT LIMIT: no ${tool} on this host — needed to build/verify the join; not" >&2
      echo "  a defect in this script" >&2
      return 3
    }
  done

  local stage_ip="${RD_STAGE_IP:-192.168.64.1}" stage_port="${RD_STAGE_PORT:-8099}"
  local ui="${RD_MESH_UI:-http://127.0.0.1:8666}"

  local workdir server_pid=""
  workdir="$(mktemp -d "${TMPDIR:-/tmp}/join-windows-rascal.XXXXXX")"
  # Review's own finding, reproduced by hand: `set` is not function-scoped,
  # so `cleanup` is written with `${server_pid:-}`/`${workdir:-}` (nounset-
  # safe defaults), never a bare `${server_pid}`/`${workdir}` — this exact
  # function gets called a SECOND time, by the EXIT trap below, AFTER
  # run_join has already returned and its own `local` variables have gone
  # out of scope entirely; without the `:-` defaults that second call
  # would itself abort with "unbound variable" under this file's own
  # `set -u`. Confirmed by hand against bash 3.2.57.
  cleanup() {
    [[ -n "${server_pid:-}" ]] && { kill "${server_pid}" >/dev/null 2>&1 || true; }
    [[ -n "${workdir:-}" ]] && { rm -rf "${workdir}" || true; }
    return 0
  }
  # TWO traps, not one — review's own Important 5 finding, reproduced by
  # hand: `trap cleanup RETURN` alone never fires on an errexit-triggered
  # ABORT (as opposed to a normal `return`), because bash's RETURN trap
  # only runs when a function actually executes `return` or falls off its
  # own end. An EXIT trap DOES fire in both cases (confirmed by hand), so
  # it is the one that actually protects the leftover `python3 -m
  # http.server` (serving rascal.exe on ${stage_ip}:${stage_port}) and the
  # temp workdir from being orphaned if something below aborts instead of
  # returning cleanly. The call_tdcwinrm call sites below are ALSO fixed
  # (see their own comment) so that an abort should not happen via THAT
  # path specifically any more — the EXIT trap is defense in depth for
  # every other way this function could still abort, not a substitute for
  # fixing the call sites themselves.
  trap cleanup RETURN EXIT

  echo "==> [1/6] cross-compiling the rascal (GOOS=windows GOARCH=${RASCAL_GOARCH}) with the" \
       "operator key baked in"
  if ! ( cd "${REPO_ROOT}" && CGO_ENABLED=0 GOOS=windows GOARCH="${RASCAL_GOARCH}" go build -trimpath \
        -ldflags "-s -w -X internal/sync-mesh/pkg/signing.publicKeyB64=${RD_OPERATOR_PUBKEY}" \
        -o "${workdir}/rascal.exe" ./rascal/ ); then
    echo "  FAILED: cross-compiling ./rascal for windows/${RASCAL_GOARCH}" >&2
    return 1
  fi
  echo "    built: ${workdir}/rascal.exe"

  echo
  echo "==> [2/6] staging it over a short-lived HTTP server on ${stage_ip}:${stage_port}"
  ( cd "${workdir}" && exec python3 -m http.server "${stage_port}" --bind "${stage_ip}" \
      >"${workdir}/httpd.log" 2>&1 ) &
  server_pid=$!
  sleep 1
  if ! kill -0 "${server_pid}" 2>/dev/null; then
    echo "  FAILED: python3 -m http.server on ${stage_ip}:${stage_port} did not start —" \
         "$(cat "${workdir}/httpd.log" 2>/dev/null)" >&2
    server_pid=""
    return 1
  fi
  if ! curl -fsS -o /dev/null "http://${stage_ip}:${stage_port}/rascal.exe"; then
    echo "  FAILED: the staging server started but will not serve rascal.exe from THIS side —" >&2
    echo "    confirmed before telling the TDC to pull it, so a staging failure is never" >&2
    echo "    misreported as a TDC-side problem" >&2
    return 1
  fi
  echo "    confirmed servable from this side before telling the TDC to pull it"

  echo
  echo "==> [3/6] reading the mesh's peer list BEFORE (${ui}/api/peers)"
  local before_ids
  if ! before_ids="$(fetch_peers "${ui}")"; then
    echo "NOT PROVEN: could not establish a peer-list baseline (see above) — refusing to" >&2
    echo "  proceed on a guess" >&2
    return 1
  fi
  local before_count
  before_count="$(printf '%s\n' "${before_ids}" | grep -v '^$' | grep -c . || true)"
  echo "    ${before_count} peer(s) before"

  echo
  echo "==> [4/6] pulling rascal.exe onto ${user}@${host} via WinRM (Invoke-WebRequest," \
       "cmd/tdcwinrm)"
  local remote_name="rd-rascal-$$-${RANDOM}.exe"
  local pull_ps pull_rc=0
  pull_ps="Invoke-WebRequest -Uri http://${stage_ip}:${stage_port}/rascal.exe -OutFile \"\$env:TEMP\\${remote_name}\" -UseBasicParsing"
  # `|| pull_rc=$?`, NOT `set +e; call_tdcwinrm ...; pull_rc=$?; set -e` —
  # review's own Important 5 finding, reproduced by hand: `set` is not
  # function-scoped, so call_tdcwinrm's OWN internal `set -e` (needed to
  # capture `go run`'s exit code without aborting INSIDE call_tdcwinrm)
  # re-enables errexit for the REST of this shell, including the instant
  # it returns 1 or 2 back here. A bare top-level statement at that point
  # aborts the whole script on that non-zero return, BEFORE `pull_rc=$?`,
  # the "giving up" message, or the `return` below ever run — confirmed
  # by hand, and the exact way the model script's own `install_sysmon
  # ... || install_rc=$?` call site (measure-persist-opsec-linux.sh)
  # avoids this: the LHS of `||`/`&&`, and the condition of `if`, are
  # BOTH exempt from errexit by bash's own documented rule, REGARDLESS of
  # what the called function does to the `-e` option internally — this is
  # the one syntactic shape that is actually safe here. `pull_rc=0` is
  # initialised above for the same reason this file avoids bash-3.2
  # unset-variable hazards everywhere else.
  call_tdcwinrm "${user}" "${host}" "${pull_ps}" >/dev/null || pull_rc=$?
  if [[ ${pull_rc} -ne 0 ]]; then
    echo "==> giving up — see above." >&2
    return ${pull_rc}
  fi
  echo "    pulled to %TEMP%\\${remote_name} on ${host}"

  echo
  echo "==> [5/6] starting it (--discovery dht --bootstrap ${RD_MESH_BOOTSTRAP} --relay)," \
       "detached"
  local start_ps start_rc=0
  start_ps="Start-Process -FilePath \"\$env:TEMP\\${remote_name}\" -ArgumentList '--discovery','dht','--bootstrap','${RD_MESH_BOOTSTRAP}','--relay' -WindowStyle Hidden"
  call_tdcwinrm "${user}" "${host}" "${start_ps}" >/dev/null || start_rc=$?
  if [[ ${start_rc} -ne 0 ]]; then
    echo "==> giving up — see above." >&2
    return ${start_rc}
  fi
  echo "    Start-Process returned — launched detached. Windows accepting the launch does NOT" \
       "prove it joined the mesh; only [6/6] below does."

  echo
  echo "==> [6/6] reading the mesh's peer list AFTER, polling for a NEW peer ID (proven, not" \
       "merely exited zero)"
  # fetched_ok tracks a THIRD state explicitly — review's own Important 4
  # finding, reproduced by hand against a dead controller UI: the first
  # version's `2>/dev/null` discarded fetch_peers' own by-name diagnostic
  # on every attempt, so 20 straight curl failures (an unreachable
  # controller — an ENVIRONMENT LIMIT) printed the IDENTICAL "NOT PROVEN:
  # no new peer ID appeared" this file's own header promises never to
  # confuse with a real negative. The BEFORE half already got this right
  # (fetch_peers' own three-state return, checked via `if ! before_ids=
  # ...`, just above); this mirrors it for the AFTER half instead of
  # silently dropping the distinction under a loop.
  local attempt new_ids="" after_ids fetched_ok=0 last_fetch_err=""
  for attempt in $(seq 1 20); do
    sleep 3
    local fetch_err
    fetch_err="$(mktemp "${TMPDIR:-/tmp}/join-windows-rascal-fetch-err.XXXXXX")"
    if after_ids="$(fetch_peers "${ui}" 2>"${fetch_err}")"; then
      fetched_ok=1
      rm -f "${fetch_err}"
      new_ids="$(new_peer_ids "${before_ids}" "${after_ids}")"
      [[ -n "${new_ids}" ]] && break
    else
      last_fetch_err="$(cat "${fetch_err}" 2>/dev/null)"
      rm -f "${fetch_err}"
    fi
  done

  if [[ ${fetched_ok} -eq 0 ]]; then
    echo "ENVIRONMENT LIMIT: could not re-read ${ui}/api/peers at all in $((20 * 3))s of" >&2
    echo "  polling after starting the rascal on ${host} — the controller UI may be" >&2
    echo "  unreachable; last error: ${last_fetch_err}" >&2
    echo "  A peer list this script could not fetch is NOT an empty peer list (this file's" >&2
    echo "  own three-state discipline) — this is NOT reported as a failed join, it is an" >&2
    echo "  inability to check at all; the rascal may have joined successfully with no way" >&2
    echo "  for this script to see it" >&2
    return 2
  fi

  if [[ -z "${new_ids}" ]]; then
    echo "NOT PROVEN: no new peer ID appeared in ${ui}/api/peers within $((20 * 3))s of" >&2
    echo "  starting it on ${host} — a process being started on the TDC is not a node being in" >&2
    echo "  the mesh (scripts/full-live-demo.sh's own do_add makes exactly this distinction);" >&2
    echo "  this is a FAILURE, named, not a bare non-zero exit" >&2
    return 1
  fi
  echo "    PROVEN — new peer ID(s) in ${ui}/api/peers: ${new_ids}"
  echo
  echo "==> joined. The rascal keeps running on ${host} (detached) until stopped there" \
       "deliberately — that is the point of this exercise, not a thing to clean up" \
       "automatically."
}

case "${1:-}" in
  --self-check)
    self_check
    ;;
  --host)
    [[ -n "${2:-}" ]] || { usage; exit 2; }
    run_join "$2"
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
