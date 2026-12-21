#!/usr/bin/env bash
# ──────────────────────────────────────────────────────────────────────────
#  rdp-mesh-demo.sh — RDP *and* VNC to a host you have no implant on,
#                     reached through a pivot rascal
#
#  WHAT THIS SHOWS, and why it is a separate demo from vnc-bof. The vnc-bof demo
#  serves a desktop OUT of a rascal's own memory — the implant IS the VNC server.
#  This demo is the other direction and the far more common engagement shape: a
#  desktop host you have NO code on (a jump box, a workstation, a management
#  server), sitting in a segment the operator cannot route to, reached because a
#  rascal somewhere else can.
#
#    • RDP  — the console's in-browser viewer with `peer=<pivot>`, which opens a
#             `forward` on the operator's own rascal, dials the local port, and
#             stops the forward again when the session ends (pkg/rdpclient).
#    • VNC  — the same desktop over RFB, via an explicit `forward` plus the
#             viewer's `bind` mode (pkg/vncview). The asymmetry is real and the
#             README says so: only the RDP viewer takes a `peer` parameter.
#
#  NO WINDOWS NEEDED. The target is a Debian container running xrdp (3389) and
#  x11vnc (5900) against one Xvfb desktop, so the whole demo is Linux containers.
#  That is not a compromise — it found a fault no Windows test could:
#
#    pkg/rdpclient called Client.Authenticate() UNCONDITIONALLY. Dial offers
#    protocolHybrid|protocolSSL on purpose and records what came back, because
#    (pkg/rdp's own words) "a host that has NLA disabled answers protocolSSL and
#    the CredSSP stage must then be skipped". Authenticate returns a hard error
#    for a non-Hybrid session, so EVERY server with NLA off — xrdp and most
#    Linux RDP servers by default, and any Windows host with "Require NLA"
#    unticked — died with "there is nothing to authenticate at this layer" while
#    pkg/rdp was perfectly able to carry on. Every previous test ran against a
#    Windows host with NLA on, where the bug is invisible.
#
#  TOPOLOGY — the operator genuinely cannot reach the target
#
#    raccoon-desk-ops                 raccoon-desk-seg  (isolated)
#      desk-operator  rascal+console    desk-target   xrdp :3389
#      desk-pivot  ───────────────────────────────────  x11vnc :5900
#                   (legs in BOTH)                      one Xvfb desktop
#
#    `smoke` PROVES the isolation rather than asserting it: it first checks that
#    desk-operator cannot open :3389 on the target at all, and only then brings
#    both protocols up through the pivot.
#
#  Usage:
#     ./demos/rdp-mesh/rdp-mesh-demo.sh start    # build + bring up, print URLs
#     ./demos/rdp-mesh/rdp-mesh-demo.sh smoke    # headless proof, no browser
#     ./demos/rdp-mesh/rdp-mesh-demo.sh status
#     ./demos/rdp-mesh/rdp-mesh-demo.sh stop
#
#  Env overrides:
#     DOCKER=/opt/homebrew/bin/docker   # if `docker` is a `sudo docker` alias
#     PORT=8669                         # host port for the console
#     ARCH=arm64|amd64                  # default: host arch
#     RDP_USER / RDP_PASS               # target account (default demo/Passw0rd!)
#     MESH_PSK                          # PSK shared by every mesh container
# ──────────────────────────────────────────────────────────────────────────
set -euo pipefail

DOCKER="${DOCKER:-docker}"
NET_OPS="${NET_OPS:-raccoon-desk-ops}"
NET_SEG="${NET_SEG:-raccoon-desk-seg}"
IMAGE_REPO="${IMAGE_REPO:-raccoon-desk-demo}"
PORT="${PORT:-8669}"
RDP_USER="${RDP_USER:-demo}"
RDP_PASS="${RDP_PASS:-Passw0rd!}"
GEOMETRY="${GEOMETRY:-1024x768x16}"
# One PSK for the whole mesh: rascal uses it as the libp2p pnet swarm key and
# for PSK-derived topics/rendezvous; the controller uses it for its store.
# Every rascal container MUST get the same value, or the libp2p handshake fails.
MESH_PSK="${MESH_PSK:-rdp-mesh-demo-psk}"
SIGN_PKG="internal/sync-mesh/pkg/signing"

_host_arch="$(uname -m)"
case "$_host_arch" in x86_64 | amd64) HOST_ARCH=amd64 ;; *) HOST_ARCH=arm64 ;; esac
case "${ARCH:-$HOST_ARCH}" in
  amd64 | x86_64) ARCH=amd64 ;;
  arm64 | aarch64) ARCH=arm64 ;;
  *) echo "unsupported ARCH ${ARCH:-}" >&2; exit 2 ;;
esac

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
DEMO_DIR="$ROOT/bin/rdp-mesh-demo"
OUT="$DEMO_DIR/$ARCH"
KEY_ENV="$DEMO_DIR/demo-key.env"

C_GRAY='\033[90m'; C_CYAN='\033[36m'; C_GREEN='\033[32m'; C_YELLOW='\033[33m'
C_RED='\033[31m'; C_BOLD='\033[1m'; C_RESET='\033[0m'

step() { echo -e "  ${C_GRAY}$*${C_RESET}"; }
ok()   { echo -e "  ${C_GREEN}✓${C_RESET} $*"; }
warn() { echo -e "  ${C_YELLOW}!${C_RESET} $*"; }
die()  { echo -e "  ${C_RED}✗${C_RESET} $*"; exit 1; }

image_ops()  { echo "${IMAGE_REPO}:operator-${ARCH}"; }
image_desk() { echo "${IMAGE_REPO}:desktop-${ARCH}"; }

# ── Fresh operator signing keypair (baked pubkey), as the other demos do ─────
resolve_keypair() {
  mkdir -p "$DEMO_DIR"
  if [ -n "${MORPH_PUB:-}" ] && [ -n "${MORPH_PRIV:-}" ]; then
    PUB="$MORPH_PUB"; PRIV="$MORPH_PRIV"
    step "Using keypair from environment."; return
  fi
  step "[keys] Generating fresh Ed25519 operator keypair..."
  ( cd "$ROOT" && go build -o "$DEMO_DIR/morphkey" ./cmd/morphkey/ )
  local kp; kp="$("$DEMO_DIR/morphkey" gen)"
  PUB="$(echo "$kp" | awk '/^PUB/{print $2}')"
  PRIV="$(echo "$kp" | awk '/^PRIV/{print $2}')"
  umask 077
  printf 'MORPH_PUB=%s\nMORPH_PRIV=%s\n' "$PUB" "$PRIV" > "$KEY_ENV"
  ok "keypair saved to ${KEY_ENV} (gitignored, chmod 600)"
}

build_binaries() {
  mkdir -p "$OUT"
  local ld="-s -w -X ${SIGN_PKG}.publicKeyB64=${PUB}"

  # A STATIC rascal is enough here: nothing in this demo needs the cgo ELF BOF
  # loader, because the desktop comes from the TARGET's own xrdp/x11vnc rather
  # than from a BOF inside an implant. That is the whole difference from
  # demos/vnc-bof, and it means this demo needs no cgo cross-compiler.
  step "[build] rascal + controller + deskprobe (linux/${ARCH}, static)..."
  ( cd "$ROOT" && CGO_ENABLED=0 GOOS=linux GOARCH="$ARCH" \
      go build -trimpath -ldflags "$ld" -o "$OUT/rascal" ./rascal/ )
  ( cd "$ROOT" && CGO_ENABLED=0 GOOS=linux GOARCH="$ARCH" \
      go build -trimpath -ldflags "$ld" -o "$OUT/controller" ./controller/ )
  # deskprobe is the headless self-check: it drives pkg/rdp and a minimal RFB
  # client, so `smoke` can prove a session without a browser in the loop.
  ( cd "$ROOT" && CGO_ENABLED=0 GOOS=linux GOARCH="$ARCH" \
      go build -trimpath -o "$OUT/deskprobe" ./cmd/deskprobe/ )
  ok "binaries in $OUT/"

  cat > "$OUT/Dockerfile.operator" <<'DOCKERFILE'
FROM debian:stable-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates socat \
    && rm -rf /var/lib/apt/lists/*
COPY rascal /usr/local/bin/rascal
COPY controller /usr/local/bin/controller
COPY deskprobe /usr/local/bin/deskprobe
RUN chmod +x /usr/local/bin/rascal /usr/local/bin/controller /usr/local/bin/deskprobe
ENTRYPOINT ["rascal"]
DOCKERFILE

  # The target: ONE Xvfb desktop served two ways. xrdp runs its own session via
  # sesman; x11vnc shares the same :0. The GUI clients are font-free on purpose
  # (no fontconfig needed) and they MOVE — xeyes tracks the pointer and xclock
  # ticks — so a viewer proves capture and input rather than showing a still
  # frame that could equally be a frozen decoder.
  cat > "$OUT/Dockerfile.desktop" <<'DOCKERFILE'
FROM debian:stable-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
      xrdp xorgxrdp x11vnc xvfb x11-apps x11-xserver-utils openbox dbus-x11 procps \
    && rm -rf /var/lib/apt/lists/*
ARG RDP_USER=demo
ARG RDP_PASS=Passw0rd!
RUN useradd -m -s /bin/bash "$RDP_USER" \
    && echo "${RDP_USER}:${RDP_PASS}" | chpasswd \
    && echo 'openbox-session' > "/home/${RDP_USER}/.xsession" \
    && chown "${RDP_USER}:${RDP_USER}" "/home/${RDP_USER}/.xsession"
COPY desktop-entrypoint.sh /usr/local/bin/desktop-entrypoint.sh
RUN chmod +x /usr/local/bin/desktop-entrypoint.sh
EXPOSE 3389 5900
ENTRYPOINT ["/usr/local/bin/desktop-entrypoint.sh"]
DOCKERFILE

  cat > "$OUT/desktop-entrypoint.sh" <<'ENTRY'
#!/bin/sh
set -e
export DISPLAY=:0
: "${GEOMETRY:=1024x768x16}"
Xvfb :0 -screen 0 "$GEOMETRY" -ac -nolisten tcp >/tmp/xvfb.log 2>&1 &
i=0; while [ ! -e /tmp/.X11-unix/X0 ] && [ "$i" -lt 60 ]; do i=$((i+1)); sleep 0.1; done
xsetroot -solid '#20304a' 2>/dev/null || true
openbox >/tmp/openbox.log 2>&1 &
xeyes  -geometry 320x320+60+60            >/dev/null 2>&1 &
xclock -update 1 -geometry 220x220+480+60 >/dev/null 2>&1 &
xlogo  -geometry 240x200+60+420           >/dev/null 2>&1 &
# -nopw: RFB security type "None", which is what pkg/vncview implements.
x11vnc -display :0 -forever -shared -nopw -rfbport 5900 -quiet >/tmp/x11vnc.log 2>&1 &
rm -f /var/run/xrdp/*.pid 2>/dev/null || true
/usr/sbin/xrdp-sesman
exec /usr/sbin/xrdp --nodaemon
ENTRY

  step "[build] images (${ARCH}, debian base)..."
  local plat="linux/${ARCH}" builder=build
  [ "$ARCH" != "$HOST_ARCH" ] && builder="buildx build --load"
  # shellcheck disable=SC2086
  "$DOCKER" $builder -q --platform "$plat" \
    -f "$OUT/Dockerfile.operator" -t "$(image_ops)" "$OUT" >/dev/null
  # shellcheck disable=SC2086
  "$DOCKER" $builder -q --platform "$plat" \
    --build-arg "RDP_USER=${RDP_USER}" --build-arg "RDP_PASS=${RDP_PASS}" \
    -f "$OUT/Dockerfile.desktop" -t "$(image_desk)" "$OUT" >/dev/null
  ok "images built: $(image_ops), $(image_desk)"
}

teardown() {
  for c in desk-operator desk-pivot desk-target; do
    "$DOCKER" rm -f "$c" >/dev/null 2>&1 || true
  done
}

peerid_from_logs() {
  "$DOCKER" logs "$1" 2>&1 | sed -n 's/.*Node started: \([0-9A-Za-z]*\).*/\1/p' | head -1 || true
}

wait_peerid() {  # $1 = container, $2 = label
  local id="" i
  for i in $(seq 1 40); do
    id="$(peerid_from_logs "$1")"; [ -n "$id" ] && break; sleep 1
  done
  [ -z "$id" ] && { "$DOCKER" logs "$1" 2>&1 | tail -10; die "$2 never announced a peer ID"; }
  echo "$id"
}

start_mesh() {
  teardown
  "$DOCKER" network create "$NET_OPS" >/dev/null 2>&1 || true
  "$DOCKER" network create "$NET_SEG" >/dev/null 2>&1 || true

  step "[mesh] operator (bootstrap + console on :${PORT})..."
  "$DOCKER" run -d --name desk-operator --network "$NET_OPS" --restart unless-stopped \
    --platform "linux/${ARCH}" -p "127.0.0.1:${PORT}:${PORT}" \
    -e "MESH_PSK=${MESH_PSK}" \
    "$(image_ops)" --discovery dht --port 4001 --identity /identity.key --relay --debug >/dev/null
  OPS_PEER="$(wait_peerid desk-operator operator)"
  ok "operator peer: ${OPS_PEER}"

  local boot="/dns4/desk-operator/tcp/4001/p2p/${OPS_PEER}"
  step "[mesh] pivot (legs in BOTH networks — the only route to the target)..."
  "$DOCKER" run -d --name desk-pivot --network "$NET_OPS" --restart unless-stopped \
    --platform "linux/${ARCH}" \
    -e "MESH_PSK=${MESH_PSK}" \
    "$(image_ops)" --discovery dht --bootstrap "$boot" --relay --debug >/dev/null
  "$DOCKER" network connect "$NET_SEG" desk-pivot
  PIVOT_PEER="$(wait_peerid desk-pivot pivot)"
  ok "pivot peer:    ${PIVOT_PEER}"

  step "[target] desktop (xrdp :3389 + x11vnc :5900, ${GEOMETRY}) — isolated segment..."
  "$DOCKER" run -d --name desk-target --network "$NET_SEG" --restart unless-stopped \
    --platform "linux/${ARCH}" -e "GEOMETRY=${GEOMETRY}" "$(image_desk)" >/dev/null

  step "[target] waiting for both services to listen..."
  local i up=0
  for i in $(seq 1 60); do
    if "$DOCKER" exec desk-pivot bash -c \
        'timeout 2 bash -c "</dev/tcp/desk-target/3389" && timeout 2 bash -c "</dev/tcp/desk-target/5900"' \
        >/dev/null 2>&1; then up=1; break; fi
    sleep 2
  done
  [ "$up" = 1 ] || { "$DOCKER" logs desk-target 2>&1 | tail -12; die "target services never came up"; }
  ok "xrdp + x11vnc listening (seen from the pivot)"
}

start_console() {
  step "[console] controller --graph inside the operator..."
  "$DOCKER" exec -d desk-operator sh -c \
    '{ for d in 3 3 4 5; do sleep "$d"; echo "sign -path /op.key"; done; sleep infinity; } | controller --graph --audit /tmp/audit.jsonl > /tmp/controller.log 2>&1'
  local gport="" i
  for i in $(seq 1 60); do
    gport="$("$DOCKER" exec desk-operator sh -c 'cat /tmp/controller.log 2>/dev/null' \
      | sed 's/\x1b\[[0-9;]*m//g' | grep -oE '127\.0\.0\.1:[0-9]+' | head -1 | cut -d: -f2 || true)"
    [ -n "$gport" ] && break; sleep 1
  done
  [ -z "$gport" ] && { "$DOCKER" exec desk-operator sh -c 'tail -8 /tmp/controller.log'; die "console reported no port"; }
  "$DOCKER" exec -d desk-operator sh -c "socat TCP-LISTEN:${PORT},fork,reuseaddr TCP:127.0.0.1:${gport}"
  ok "console bridged: host 127.0.0.1:${PORT} → operator :${gport}"
}

# repl runs controller commands in the operator and echoes the transcript.
repl() {
  "$DOCKER" exec -i desk-operator sh -c 'controller --audit "" 2>&1' || true
}

cmd_smoke() {
  local pivot; pivot="$(peerid_from_logs desk-pivot)"
  [ -z "$pivot" ] && die "pivot has no peer ID — is the demo running?"

  echo -e "\n  ${C_BOLD}1/4  the operator must NOT be able to reach the target${C_RESET}"
  if "$DOCKER" exec desk-operator bash -c 'timeout 3 bash -c "</dev/tcp/desk-target/3389"' >/dev/null 2>&1; then
    die "desk-operator reached desk-target:3389 directly — the segments are not isolated, so
      everything below would prove nothing about the mesh"
  fi
  ok "operator cannot open desk-target:3389 (no route — that is the point)"

  echo -e "\n  ${C_BOLD}2/4  and the pivot must be able to${C_RESET}"
  "$DOCKER" exec desk-pivot bash -c 'timeout 3 bash -c "</dev/tcp/desk-target/3389"' >/dev/null 2>&1 \
    || die "the pivot cannot reach the target either — the lab is broken, not the code"
  ok "pivot reaches desk-target:3389"

  # `smoke` has to be re-runnable. Forwards are keyed by local port and survive
  # on the operator's rascal, so a second run would hit "port in use" and then
  # test a STALE forward — possibly one whose exit peer no longer exists. That
  # failure looks exactly like a broken fix, which cost an hour the first time.
  step "clearing any forwards left by an earlier run"
  repl <<EOF >/dev/null
sign -path /op.key
forward stop all
exit
EOF

  echo -e "\n  ${C_BOLD}3/4  RDP through the mesh${C_RESET}"
  step "forward 127.0.0.1:13389 → desk-target:3389 via ${pivot}"
  step "the target is named, not numbered — an internal name is what an operator has"
  repl <<EOF >/dev/null
sign -path /op.key
forward start desk-target:3389 ${pivot} --port 13389
exit
EOF
  sleep 2
  local rdp_out
  rdp_out="$("$DOCKER" exec desk-operator sh -c \
    "deskprobe rdp 127.0.0.1:13389 '${RDP_USER}' '${RDP_PASS}' 2>&1" || true)"
  echo "$rdp_out" | sed 's/^/      /'
  echo "$rdp_out" | grep -q '^OK rdp:' || die "RDP did not reach pixels through the mesh"
  ok "RDP session rendered through the pivot"

  echo -e "\n  ${C_BOLD}4/4  VNC through the mesh${C_RESET}"
  step "forward 127.0.0.1:15900 → desk-target:5900 via ${pivot}"
  repl <<EOF >/dev/null
sign -path /op.key
forward start desk-target:5900 ${pivot} --port 15900
exit
EOF
  sleep 2
  local vnc_out
  vnc_out="$("$DOCKER" exec desk-operator sh -c "deskprobe vnc 127.0.0.1:15900 2>&1" || true)"
  echo "$vnc_out" | sed 's/^/      /'
  echo "$vnc_out" | grep -q '^OK vnc:' || die "VNC did not reach a framebuffer through the mesh"
  ok "VNC framebuffer pulled through the pivot"

  echo -e "\n  ${C_BOLD}forward state after both sessions${C_RESET}"
  repl <<EOF | sed -n '/forward/,$p' | grep -vE '^\s*$' | head -6 | sed 's/^/      /'
sign -path /op.key
forward status
exit
EOF

  echo -e "\n  ${C_GREEN}${C_BOLD}SMOKE OK${C_RESET} — both desktop protocols crossed a segment boundary the"
  echo -e "  operator has no route to, and both delivered real pixels.\n"
}

print_urls() {
  local pivot; pivot="$(peerid_from_logs desk-pivot)"
  echo ""
  echo -e "  ${C_BOLD}${C_CYAN}Console${C_RESET}  http://127.0.0.1:${PORT}/"
  echo ""
  echo -e "  ${C_BOLD}RDP — the viewer does the forward for you${C_RESET}"
  echo -e "    ${C_CYAN}http://127.0.0.1:${PORT}/rdpview?addr=desk-target:3389&user=${RDP_USER}&peer=${pivot}${C_RESET}"
  echo -e "    ${C_GRAY}password: ${RDP_PASS}  — the viewer opens a forward on the operator's own${C_RESET}"
  echo -e "    ${C_GRAY}rascal, dials the local port, and stops it again when the tab closes.${C_RESET}"
  echo ""
  echo -e "  ${C_BOLD}VNC — forward yourself, then bind mode${C_RESET}"
  echo -e "    ${C_GRAY}in the console's terminal:${C_RESET}  forward start desk-target:5900 ${pivot} --port 15900"
  echo -e "    ${C_CYAN}http://127.0.0.1:${PORT}/ws/vnc?mode=bind&host=127.0.0.1&port=15900${C_RESET}"
  echo -e "    ${C_GRAY}(the VNC viewer takes no peer= parameter — only the RDP one does)${C_RESET}"
  echo ""
  echo -e "  ${C_GRAY}headless proof, no browser:${C_RESET} $0 smoke"
  echo ""
}

cmd_start() {
  echo -e "\n  ${C_BOLD}RDP + VNC through the mesh${C_RESET} ${C_GRAY}(arch ${ARCH})${C_RESET}\n"
  resolve_keypair
  build_binaries
  start_mesh
  # The operator's rascal needs the signing key on disk for the controller REPL.
  "$DOCKER" exec desk-operator sh -c "printf '%s' '${PRIV}' > /op.key && chmod 600 /op.key"
  start_console
  print_urls
}

cmd_status() {
  echo ""
  "$DOCKER" ps --filter name=desk- --format '  {{.Names}}\t{{.Status}}\t{{.Networks}}' || true
  echo ""
  for c in desk-operator desk-pivot; do
    local id; id="$(peerid_from_logs "$c")"
    [ -n "$id" ] && echo -e "  ${C_CYAN}${c}${C_RESET} ${id}"
  done
  echo ""
}

cmd_stop() {
  step "removing containers + networks..."
  teardown
  "$DOCKER" network rm "$NET_OPS" "$NET_SEG" >/dev/null 2>&1 || true
  ok "stopped (images and $DEMO_DIR kept; delete them by hand if you want them gone)"
}

case "${1:-start}" in
  start)  cmd_start ;;
  smoke)  cmd_smoke ;;
  status) cmd_status ;;
  stop)   cmd_stop ;;
  urls)   print_urls ;;
  *) echo "usage: $0 {start|smoke|status|urls|stop}" >&2; exit 2 ;;
esac
