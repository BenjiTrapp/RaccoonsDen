#!/usr/bin/env bash
# ──────────────────────────────────────────────────────────────────────────
#  redeploy-demo.sh — rebuild the controller and the AD probe rascal, swap
#  them into the running demo, and verify the console answers.
#
#  WHY THIS IS A SCRIPT. It was done twenty times by hand in one session and
#  leaked every time, until the container held 810 processes:
#
#      631 zombie socat · 65 live socat for ONE listener · 22 zombie controllers
#
#  The leak was one word. The by-hand recipe read:
#
#      OLDSOC=$(... | head -1); kill -9 $OLDSOC
#
#  `head -1` kills ONE socat. Every redeploy started another, so nineteen
#  parents stayed alive; when some were later killed their `fork` children were
#  reparented to PID 1 — which is the rascal, and a rascal does not wait() for
#  other people's children. Zombies accumulate, and nothing short of restarting
#  the container clears them.
#
#  The symptom was not an error. The controller came up, the console answered
#  200, and /api/topology quietly timed out because the mesh control channel was
#  starved. An operator filling in the AD Breaker form got a DNS error twenty
#  seconds later and no reason to suspect the console.
#
#  So: kill ALL of them, COUNT what is left, and refuse to continue if the count
#  is not zero.
#
#  Usage:  ./scripts/redeploy-demo.sh [--controller-only] [--check]
# ──────────────────────────────────────────────────────────────────────────
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

OP="${OP:-fld-a-op}"           # the container running the operator console
PROBE="${PROBE:-rd-ad-probe}"  # the rascal used as the AD vantage point
PORT="${PORT:-8676}"           # where the console is published on this machine
KEYS="${KEYS:-bin/full-live-demo/demo-keys.env}"
MORPHKEY="${MORPHKEY:-bin/full-live-demo/morphkey}"

C_GRAY='\033[90m'; C_GREEN='\033[32m'; C_RED='\033[31m'; C_YEL='\033[33m'; C_OFF='\033[0m'
say() { echo -e "  ${C_GRAY}$*${C_OFF}"; }
ok()  { echo -e "  ${C_GREEN}✓${C_OFF} $*"; }
bad() { echo -e "  ${C_RED}✗${C_OFF} $*"; }
warn(){ echo -e "  ${C_YEL}!${C_OFF} $*"; }

# proc_counts prints the three numbers that matter. It is a separate function so
# the same check runs before a redeploy and after it: a leak that only shows up
# on the tenth run is one nobody attributes to the first.
# COUNTING LISTENERS MEANS COUNTING PARENTS, NOT PROCESSES.
#
# `socat ... fork` forks a child per connection, and a child inherits the
# parent's command line verbatim. The first version of this check counted every
# process matching "socat TCP-LISTEN" and reported 20 listeners where there was
# ONE parent with nineteen children — a confident wrong answer, printed in red,
# about the exact thing this script exists to get right.
#
# A parent is a socat whose own parent is not a socat. That is computable from
# ps alone, which matters because this container has neither ss nor netstat.
proc_counts() {
    "$DOCKER" exec "$OP" sh -c '
        total=$(ps -o pid | wc -l)
        # All socat PIDs, then the ones whose PPID is not among them.
        ps -o pid,ppid,args | grep "socat TCP-LISTEN" | grep -v grep \
            | awk "{print \$1, \$2}" > /tmp/.socats 2>/dev/null || true
        liveso=$(awk "NR==FNR{pid[\$1]=1; next} !(\$2 in pid)" /tmp/.socats /tmp/.socats 2>/dev/null | wc -l)
        kids=$(wc -l < /tmp/.socats 2>/dev/null)
        zomso=$(ps -o args | grep -c "^\[socat\]" || true)
        zomctl=$(ps -o args | grep -c "^\[controller\]" || true)
        rm -f /tmp/.socats
        echo "$total $liveso $zomso $zomctl $kids"
    ' 2>/dev/null | tr -d '\r'
}

DOCKER="${DOCKER:-docker}"

cmd_check() {
    local c; c="$(proc_counts)"
    set -- $c
    local total="${1:-0}" liveso="${2:-0}" zomso="${3:-0}" zomctl="${4:-0}" kids="${5:-0}"
    say "processes in ${OP}: ${total}"
    printf "  %-26s %s  %s\n" "socat listeners" "$liveso" \
        "$([ "${kids:-0}" -gt "${liveso:-0}" ] && echo "(+$((kids - liveso)) fork children, which is normal)")"
    printf "  %-26s %s\n" "zombie socat" "$zomso"
    printf "  %-26s %s\n" "zombie controllers" "$zomctl"

    # ONE listener is correct. More than one means a previous redeploy left its
    # own behind, and they take turns answering — which produces a console that
    # works intermittently for no visible reason.
    if [ "${liveso:-0}" -eq 0 ]; then
        bad "no socat listener at all: nothing is forwarding :${PORT} to the controller"
    elif [ "${liveso:-0}" -gt 1 ]; then
        bad "${liveso} socat PARENTS: a previous redeploy leaked. Two listeners on one"
        say "   port take turns answering, and the console then works intermittently"
        say "   for no visible reason. Run this script instead of swapping by hand."
    fi
    if [ "$zomso" -gt 20 ] || [ "$zomctl" -gt 5 ]; then
        bad "zombies have accumulated. PID 1 in this container is the rascal and it"
        say "   does not reap other people's children, so only a container restart"
        say "   clears them:  docker restart ${OP}"
    fi
    if [ "$total" -gt 400 ]; then
        bad "${total} processes. At this point /api/topology starts timing out while"
        say "   the console still answers 200 — which looks like a network problem"
        say "   in whatever the operator was doing."
    fi

    local code
    code="$(curl -s -o /dev/null -m 15 -w '%{http_code}' "http://127.0.0.1:${PORT}/" 2>/dev/null)"
    [ "$code" = "200" ] && ok "console answers 200 on :${PORT}" \
                        || bad "console answered ${code:-nothing} on :${PORT}"

    # THE CONSOLE ANSWERING IS NOT THE CONSOLE WORKING. /api/topology goes over
    # the mesh control channel, which is the part that starves first.
    local topo
    topo="$(curl -s -m 45 "http://127.0.0.1:${PORT}/api/topology" 2>/dev/null)"
    if echo "$topo" | grep -q '"nodes"'; then
        local n
        n="$(echo "$topo" | python3 -c 'import json,sys; print(len((json.load(sys.stdin).get("nodes") or [])))' 2>/dev/null)"
        ok "the mesh answers: ${n:-?} peer(s)"
    else
        bad "/api/topology did not return a peer list: $(echo "$topo" | head -c 80)"
        say "   The console serving HTML proves nothing about the mesh behind it."
    fi
}

cmd_deploy() {
    local controllerOnly="${1:-}"

    say "before:"
    cmd_check >/dev/null 2>&1 || true
    local c; c="$(proc_counts)"; set -- $c
    [ "${1:-0}" -gt 400 ] && warn "${1} processes before starting; a restart of ${OP} would be cleaner"

    # ── build ────────────────────────────────────────────────────────────
    if [ ! -f "$KEYS" ]; then
        bad "no $KEYS — a rascal built without the demo's baked operator pubkeys"
        say "   DISCARDS SIGNED COMMANDS SILENTLY, which looks like a dead peer."
        return 1
    fi
    # THE SAME GUARD FOR THE TOOL, because its absence is worse than the keys'.
    # KEYS was checked and MORPHKEY, declared on the line below it, was not. With
    # the tool missing the three `kid` calls below print nothing, $A/$B/$C are
    # empty, -ldflags carries `operatorLabels=:alice,:bob,:carol`, and the
    # controller PANICS IN init():
    #
    #     panic: invalid operator label entry (want KID:label): :alice
    #     internal/sync-mesh/pkg/signing.init.0() labels.go:42
    #
    # Measured on 2026-11-25: the script printed three "No such file or
    # directory" lines, reported the build as ✓ twice, stopped the old controller
    # and every socat listener, and only then found that the new one never logs a
    # listen address. The console was down until the run was repeated with the
    # tool. This file exists because a redeploy must refuse rather than half-land.
    if [ ! -x "$MORPHKEY" ]; then
        bad "no executable $MORPHKEY — the operator KIDs cannot be derived"
        say "   The build would bake operatorLabels=:alice,:bob,:carol and the controller"
        say "   would PANIC in init(), AFTER this script has stopped the running one."
        return 1
    fi
    set -a; . "$KEYS"; set +a
    local A B C SP LD
    A="$("$MORPHKEY" kid "$OPA_PUB" | awk '/^KID/{print $2}')"
    B="$("$MORPHKEY" kid "$OPB_PUB" | awk '/^KID/{print $2}')"
    C="$("$MORPHKEY" kid "$OPC_PUB" | awk '/^KID/{print $2}')"
    # A PRESENT TOOL THAT ANSWERS NOTHING produces the identical panic, so the
    # values are checked rather than the file. An empty KID is the whole fault.
    for kid in "A=$A" "B=$B" "C=$C"; do
        if [ -z "${kid#*=}" ]; then
            bad "$MORPHKEY produced an empty KID for operator ${kid%%=*}"
            say "   operatorLabels would carry a bare \":label\" and the controller would PANIC"
            say "   in init(). Refusing before anything is stopped."
            return 1
        fi
    done
    SP=internal/sync-mesh/pkg/signing
    LD="-s -w -X ${SP}.publicKeyB64=${OPA_PUB},${OPB_PUB},${OPC_PUB}"
    LD="$LD -X ${SP}.operatorLabels=${A}:alice,${B}:bob,${C}:carol"

    say "building controller…"
    if ! CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags "$LD" \
         -o /tmp/redeploy-ctl ./controller; then
        bad "the controller did not build; nothing was swapped"
        return 1
    fi
    ok "controller $(stat -f%z /tmp/redeploy-ctl 2>/dev/null || stat -c%s /tmp/redeploy-ctl) bytes"

    if [ "$controllerOnly" != "--controller-only" ]; then
        say "building rascal…"
        if ! CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags "$LD" \
             -o /tmp/redeploy-rascal ./rascal; then
            bad "the rascal did not build; nothing was swapped"
            return 1
        fi
        ok "rascal $(stat -f%z /tmp/redeploy-rascal 2>/dev/null || stat -c%s /tmp/redeploy-rascal) bytes"
    fi

    # ── SMOKE TEST, BEFORE ANYTHING IS OVERWRITTEN ───────────────────────
    #
    #  `go build` exiting 0 says the binary COMPILES, not that it STARTS, and
    #  this script used to report ✓ on that alone. Measured 2026-11-25: a missing
    #  $MORPHKEY produced two green build lines, a copy into the container, the
    #  old controller and every socat listener stopped, and only then "the
    #  controller never logged a listen address" — it was panicking in init() on
    #  operatorLabels=:alice, which happens before a single flag is parsed. The
    #  input guards above stop that exact cause; this stops the CLASS, because any
    #  build that succeeds and cannot run takes the console away the same way.
    #
    #  -h is the probe: a usable binary prints "Usage of …" and exits 0, a broken
    #  one prints its panic. BOTH are asserted. "No panic" alone would pass a
    #  binary that never ran at all — wrong architecture, not executable — and
    #  that failure looks identical from here.
    #
    #  It runs in the live container under a temporary name, so nothing is
    #  overwritten and the running console is untouched until this passes.
    #  To reproduce the control: build a deliberately broken one over the same
    #  path and run the script.
    #      CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -ldflags \
    #        "-X internal/sync-mesh/pkg/signing.operatorLabels=:alice" \
    #        -o /tmp/redeploy-ctl ./controller
    #  It refuses with the panic quoted and nothing swapped. Verified 2026-11-26,
    #  console still answering 200 afterwards.
    local smoke
    smoke_one() { # smoke_one <container> <local-binary> <what>
        local c="$1" bin="$2" what="$3" out
        "$DOCKER" cp "$bin" "$c":/tmp/redeploy-smoke >/dev/null 2>&1
        out="$("$DOCKER" exec "$c" sh -c \
              'chmod +x /tmp/redeploy-smoke && timeout 20 /tmp/redeploy-smoke -h 2>&1 | head -40; rm -f /tmp/redeploy-smoke' 2>&1 || true)"
        if [[ "$out" == *"panic:"* ]]; then
            bad "the freshly built ${what} PANICS before it can parse a flag:"
            printf '%s\n' "$out" | head -4 | sed 's/^/       /' >&2
            say "   Nothing was swapped. The running console is untouched."
            return 1
        fi
        if [[ "$out" != *"Usage of"* ]]; then
            bad "the freshly built ${what} did not print its usage, so it may not run at all:"
            printf '%s\n' "$out" | head -4 | sed 's/^/       /' >&2
            say "   Nothing was swapped. The running console is untouched."
            return 1
        fi
        ok "${what} starts and parses flags (smoke test in ${c})"
        return 0
    }
    smoke_one "$OP" /tmp/redeploy-ctl "controller" || return 1
    if [ "$controllerOnly" != "--controller-only" ]; then
        smoke_one "$PROBE" /tmp/redeploy-rascal "rascal" || return 1
    fi

    # ── swap ─────────────────────────────────────────────────────────────
    local PSK
    PSK="$("$DOCKER" exec "$OP" sh -c 'cat /proc/1/cmdline | tr "\0" " "' \
          | grep -o '\-\-psk [A-Za-z0-9]*' | awk '{print $2}')"
    if [ -z "$PSK" ]; then
        bad "could not read the mesh PSK from ${OP}'s PID 1"
        return 1
    fi

    "$DOCKER" cp /tmp/redeploy-ctl "$OP":/usr/local/bin/controller >/dev/null 2>&1 \
        && ok "controller copied into ${OP}"

    if [ "$controllerOnly" != "--controller-only" ]; then
        "$DOCKER" cp /tmp/redeploy-rascal "$PROBE":/usr/local/bin/rascal >/dev/null 2>&1 \
            && ok "rascal copied into ${PROBE}"
        # RESTART, not pkill. The rascal IS PID 1 in that container, so pkill
        # kills the container — measured the hard way earlier in this project.
        "$DOCKER" restart "$PROBE" >/dev/null 2>&1 && ok "${PROBE} restarted"
    fi

    # ── stop EVERYTHING, and verify it stopped ───────────────────────────
    #
    # This is the part the by-hand recipe got wrong. All of them, then count.
    "$DOCKER" exec "$OP" sh -c "pkill -9 socat 2>/dev/null; pkill -f 'controller --graph' 2>/dev/null; sleep 2" >/dev/null 2>&1
    local left
    left="$("$DOCKER" exec "$OP" sh -c 'ps -o args | grep "socat TCP-LISTEN" | grep -cv grep || true' 2>/dev/null | tr -d '\r')"
    if [ "${left:-0}" -gt 0 ]; then
        bad "${left} socat listener(s) survived the kill. Refusing to start another:"
        say "   two listeners on one port take turns answering, and the console then"
        say "   works intermittently for no visible reason."
        return 1
    fi
    ok "old controller and all socat listeners stopped"

    # ── start exactly one ────────────────────────────────────────────────
    "$DOCKER" exec -d -e MESH_PSK="$PSK" "$OP" sh -c \
      '{ for d in 3 3 4 5 8; do sleep "$d"; echo "sign -path /op.key"; done; sleep infinity; } | controller --graph --audit /tmp/audit.jsonl > /tmp/controller.log 2>&1'
    say "waiting for the controller to pick a port…"
    local inner=""
    for _ in $(seq 1 15); do
        sleep 3
        inner="$("$DOCKER" exec "$OP" sh -c 'grep -oE "127.0.0.1:[0-9]+" /tmp/controller.log 2>/dev/null | head -1 | cut -d: -f2' 2>/dev/null | tr -d '\r')"
        [ -n "$inner" ] && break
    done
    if [ -z "$inner" ]; then
        bad "the controller never logged a listen address; see /tmp/controller.log in ${OP}"
        return 1
    fi
    ok "controller listening on 127.0.0.1:${inner}"

    "$DOCKER" exec -d "$OP" sh -c "socat TCP-LISTEN:${PORT},fork,reuseaddr TCP:127.0.0.1:${inner}"
    sleep 6

    echo
    say "after:"
    cmd_check
}

case "${1:-deploy}" in
    --check|check) cmd_check ;;
    deploy)        cmd_deploy ;;
    --controller-only) cmd_deploy --controller-only ;;
    *) echo "usage: $0 [deploy|--controller-only|--check]"; exit 2 ;;
esac
