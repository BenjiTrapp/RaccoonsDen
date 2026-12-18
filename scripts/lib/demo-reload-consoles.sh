#!/usr/bin/env bash
# Redeploy the committed controller into all THREE operator consoles of the
# running full-live demo, mirroring scripts/full-live-demo.sh's own
# start_operator_graph() rather than inventing a second procedure.
#
# WHY THIS EXISTS INSTEAD OF `full-live-demo.sh start`. The demo is already up
# (23 containers, hours of state: the privesc lab peer, the SMB pivot, both
# meshes, the VNC victims). A restart would throw all of that away to replace one
# binary. What is stale is only the controller inside the three anchors.
#
# THE TRAP THIS AVOIDS. Only fld-a-op had been rebuilt by hand; fld-b-op (bob)
# and fld-a-op2 (carol) were still serving the OLD console, so opening either of
# them would have shown a BITB card with no Window-content field and no
# post-capture selector — looking like the work was never done.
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


cd "$(dirname "${BASH_SOURCE[0]}")/../.."
export DOCKER_HOST="${DOCKER_HOST:-unix:///Users/derbenji/.colima/default/docker.sock}"
DOCKER="${DOCKER:-/opt/homebrew/bin/docker}"

. bin/full-live-demo/demo-keys.env
MK=./bin/full-live-demo/morphkey
OPA_KID=$($MK kid "$OPA_PUB" | awk '/^KID/{print $2}')
OPB_KID=$($MK kid "$OPB_PUB" | awk '/^KID/{print $2}')
OPC_KID=$($MK kid "$OPC_PUB" | awk '/^KID/{print $2}')
SP=internal/sync-mesh/pkg/signing
ENG="${SEED_ENGAGEMENT:-demo-nordbruecke}"

echo "── building the controller (all three operator keys + labels)"
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags \
  "-s -w -X ${SP}.publicKeyB64=${OPA_PUB},${OPB_PUB},${OPC_PUB} \
   -X ${SP}.operatorLabels=${OPA_KID}:alice,${OPB_KID}:bob,${OPC_KID}:carol" \
  -o bin/full-live-demo/arm64/controller ./controller/

# The SMB card's prefill, reconstructed rather than dropped: it rides as a
# CONTAINER env var so the lab secret stays out of `docker inspect` and out of
# any process listing, which is also why it cannot simply be read back.
PIVOT=$($DOCKER logs fld-a-smbpivot 2>&1 \
  | grep -oE 'Node started: 12D3Koo[A-Za-z0-9]+' | head -1 | cut -d' ' -f3 || true)
# Space-separated, first address only: a bare range has no separator, so a
# target that gains a second network would hand the SMB card one unusable
# string instead of an address.
TGT=$($DOCKER inspect fld-smb-target \
  --format '{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}' 2>/dev/null \
  | awk '{print $1}' || true)
PREFILLS=""
if [ -n "$PIVOT" ] && [ -n "$TGT" ]; then
  PREFILLS=$(printf '[{"label":"fld-a-smbpivot → %s (segment)","node":"%s","host":"%s","user":"%s","secret":"%s","scope":"%s","autoconnect":true}]' \
    "$TGT" "$PIVOT" "$TGT" "${SMB_USER:-demo}" "${SMB_PASS:-Passw0rd!}" "$TGT")
  echo "   SMB prefill rebuilt for $TGT via ${PIVOT:0:16}…"
else
  echo "   ! no SMB prefill (pivot or target not resolvable) — the SMB card starts empty"
fi

# one <container> <priv> <host-port-hint> <label> <psk> [prefills]
one() {
  local c="$1" priv="$2" port="$3" label="$4" psk="$5" pf="${6:-}"

  # THE PORT COMES FROM THE CONTAINER, NOT FROM THIS ARGUMENT.
  #
  # MEASURED THE HARD WAY: full-live-demo.sh steps a console to the next free
  # host port when something already owns the default — a stray python
  # http.server on 8731 moved carol to 8732. This script hardcoded 8731, so the
  # reload put socat on container port 8731 while the container published 8732,
  # and carol's console went from working to dead silence. The published mapping
  # is the authority; the argument is only a fallback for a container that
  # publishes nothing.
  local pub
  pub="$($DOCKER port "$c" 2>/dev/null | sed -n 's|^\([0-9]\{1,5\}\)/tcp .*|\1|p' | head -1)"
  if [ -n "$pub" ] && [ "$pub" != "$port" ]; then
    echo "── $label ($c): published port is :$pub, not the expected :$port — using :$pub"
    port="$pub"
  fi
  echo "── $label ($c) on :$port"
  $DOCKER cp bin/full-live-demo/arm64/controller "$c:/usr/local/bin/controller" >/dev/null
  printf '%s' "$priv" | $DOCKER exec -i "$c" sh -c 'umask 077; cat > /op.key'

  # KILL BY PROCESS NAME, NEVER WITH `pkill -f`.
  #
  # `sh -c 'pkill -f "controller --graph"; killall socat'` KILLS ITS OWN SHELL.
  # The shell's own command line contains the string "controller --graph", so
  # `pkill -f` matches it, and the shell dies before reaching the second
  # command. Every hand-rolled redeploy in this session hit that: the controller
  # went down, socat survived pointing at the now-dead graph port, the console
  # answered HTTP 000, and the obvious conclusion — "the new build is broken" —
  # was wrong every time. `killall` matches the process NAME, so a shell called
  # `sh` is never a candidate.
  #
  # The stale keeper shells go too. PID 1 in these containers is `rascal`, which
  # does not reap, so an unkilled keeper leaves a `[controller]` zombie and its
  # `sleep infinity` behind for the life of the container.
  $DOCKER exec "$c" sh -c 'killall -q controller 2>/dev/null; killall -q socat 2>/dev/null; sleep 1' >/dev/null 2>&1 || true

  # VERIFY, COUNTING ONLY THE LIVING.
  #
  # `pgrep -x socat` IS NOT A LIVENESS TEST IN THIS CONTAINER. PID 1 is `rascal`,
  # which does not reap, and socat runs with `,fork` — so every connection the
  # open console makes spawns a child that becomes a PERMANENT ZOMBIE when it
  # finishes. Measured: twelve socat entries, all of them state Z, growing while
  # being watched, and `killall -9 socat` returning 0 while killing nothing,
  # because a zombie is already dead. The first version of this guard read that
  # as "a socat will not die", refused to rebind, and `set -e` then aborted the
  # run — which left this console with no controller at all and never reached
  # the other two. The symptom it was written for is real; the test for it was
  # not.
  local alive k
  for k in 1 2 3 4 5; do
    alive=$($DOCKER exec "$c" sh -c 'n=0; for p in $(pgrep -x socat 2>/dev/null); do s=$(awk "{print \$3}" /proc/$p/stat 2>/dev/null); [ "$s" = "Z" ] || n=$((n+1)); done; echo $n' 2>/dev/null || echo 0)
    [ "${alive:-0}" -eq 0 ] && break
    $DOCKER exec "$c" sh -c 'killall -9 socat 2>/dev/null; sleep 1' >/dev/null 2>&1 || true
  done
  if [ "${alive:-0}" -ne 0 ]; then
    echo "   ! $alive live socat(s) remain in $c; rebinding anyway and verifying the result"
  fi

  if [ -n "$pf" ]; then
    $DOCKER exec -d -e MESH_PSK="$psk" -e "RD_SMB_PREFILLS=${pf}" "$c" sh -c \
      '{ for d in 3 3 4 5 8; do sleep "$d"; echo "sign -path /op.key"; done; sleep infinity; } | controller --graph -engagement '"$ENG"' --audit /tmp/audit.jsonl > /tmp/controller.log 2>&1'
  else
    $DOCKER exec -d -e MESH_PSK="$psk" "$c" sh -c \
      '{ for d in 3 3 4 5 8; do sleep "$d"; echo "sign -path /op.key"; done; sleep infinity; } | controller --graph -engagement '"$ENG"' --audit /tmp/audit.jsonl > /tmp/controller.log 2>&1'
  fi

  local gport="" i
  for i in $(seq 1 60); do
    gport=$($DOCKER exec "$c" sh -c 'cat /tmp/controller.log 2>/dev/null' \
      | sed 's/\x1b\[[0-9;]*m//g' | grep -oE '127\.0\.0\.1:[0-9]+' | head -1 | cut -d: -f2 || true)
    [ -n "$gport" ] && break
    sleep 1
  done
  [ -n "$gport" ] || { echo "   ✗ no graph port reported"; $DOCKER exec "$c" sh -c 'tail -6 /tmp/controller.log'; return 1; }
  $DOCKER exec -d "$c" sh -c "socat TCP-LISTEN:${port},fork,reuseaddr TCP:127.0.0.1:${gport}"

  # Confirm against the AUTHORITATIVE view the browser uses, not against the log:
  # /api/auth-status is the daemon's sign-in state as the page sees it on load.
  local j code signed=""
  for j in $(seq 1 25); do
    # The field is "signed", NOT "signedIn" — the first version of this check
    # looked for the latter and reported all three consoles as unauthenticated
    # while they were in fact signed in. A health check that is wrong in the
    # pessimistic direction is still wrong, and it sent me looking at the
    # controller logs instead of at the check.
    signed=$(curl -s -m 3 "http://127.0.0.1:${port}/api/auth-status" 2>/dev/null | grep -o '"signed":true' || true)
    [ -n "$signed" ] && break
    sleep 1
  done
  code=$(curl -s -m 8 -o /dev/null -w '%{http_code}' "http://127.0.0.1:${port}/" || echo 000)
  if [ -n "$signed" ]; then
    echo "   ✓ HTTP $code · signed in as $label · http://127.0.0.1:${port}/"
  else
    echo "   ! HTTP $code but NOT signed in — commands will be rejected; check 'docker exec $c tail /tmp/controller.log'"
  fi
}

one fld-a-op  "$OPA_PRIV" 8729 alice "$PSK_A" "$PREFILLS"
one fld-b-op  "$OPB_PRIV" 8730 bob   "$PSK_B"
one fld-a-op2 "$OPC_PRIV" 8731 carol "$PSK_A"

echo
echo "── the privesc lab peer (its own image: rascal as an UNPRIVILEGED account)"
if $DOCKER ps --format '{{.Names}}' | pmatch '^fld-a-pe$'; then
  PE=$($DOCKER logs fld-a-pe 2>&1 | grep -oE 'Node started: 12D3Koo[A-Za-z0-9]+' | head -1 | cut -d' ' -f3)
  echo "   use ${PE:0:16}   → then: privesc scan"
else
  echo "   not running — ./scripts/lib/privesc-lab.sh up"
fi
