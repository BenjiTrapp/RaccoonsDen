#!/usr/bin/env bash
# ──────────────────────────────────────────────────────────────────────────
#  vnc-bof-demo.sh — end-to-end test of the in-memory VNC-server BOF on Docker
#
#  Brings up, on a shared Docker network:
#    • operator  — a rascal bootstrap node + the controller graph UI (+ socat
#                  bridge to the host). The controller is the RFB *client*.
#    • target    — a CGO-enabled (glibc) rascal that HAS the in-memory ELF BOF
#                  loader compiled in, plus a headless X session (Xvfb) with a
#                  couple of GUI apps drawing on it, so there is a real desktop
#                  for the VNC-server BOF to capture and inject input into.
#
#  You then open the graph UI, right-click the target peer → "🖥 VNC Viewer
#  (in-mem)", pick the platform, and click "Open viewer". The controller
#  reverse-listens, deploys the VNC-server BOF to the target (connect mode),
#  the target dials back over the mesh network, and its Xvfb desktop streams
#  into your browser — served entirely by the BOF in the rascal's memory (no
#  vncserver/x11vnc binary on the target, nothing written to its disk).
#
#  ── WHY THIS SCRIPT EXISTS (and why the normal demo can't do it) ───────────
#  The stock docker-live-demo.sh builds a *static* (CGO_ENABLED=0) rascal. The
#  ELF BOF loader is `//go:build linux && cgo` (pkg/bof/loader_linux.go), so a
#  static rascal has NO loader → it cannot load this (or any) ELF BOF. This
#  script builds the rascal with cgo on a glibc base specifically so the loader
#  is present. See the HONESTY / REST-GAPS block printed at the end.
#
#  Usage:
#     ./demos/vnc-bof/vnc-bof-demo.sh [start|stop|status]
#
#  Env overrides:
#     DOCKER=/opt/homebrew/bin/docker   # bypass a `docker`→`sudo docker` alias
#     ARCH=arm64|amd64                  # target/operator arch (default: host)
#     PORT=8666                         # host port published for the graph UI
#     VNC_GEOMETRY=1280x800x24          # Xvfb screen geometry on the target
#     CC="zig cc -target ..."           # force the cgo cross-compiler
#     MORPH_PUB=... MORPH_PRIV=...      # reuse a fixed signing keypair
#     MESH_PSK                          # PSK shared by every mesh container
# ──────────────────────────────────────────────────────────────────────────
set -euo pipefail

DOCKER="${DOCKER:-docker}"
NETWORK="${NETWORK:-raccoon-vnc}"
IMAGE_REPO="${IMAGE_REPO:-raccoon-vnc-demo}"
PORT="${PORT:-8666}"
VNC_GEOMETRY="${VNC_GEOMETRY:-1280x800x24}"
# One PSK for the whole mesh: rascal uses it as the libp2p pnet swarm key and
# for PSK-derived topics/rendezvous; the controller uses it for its store.
# Every rascal container MUST get the same value, or the libp2p handshake fails.
MESH_PSK="${MESH_PSK:-vnc-bof-demo-psk}"
SIGN_PKG="internal/sync-mesh/pkg/signing"

_host_arch="$(uname -m)"
case "$_host_arch" in x86_64|amd64) HOST_ARCH=amd64 ;; *) HOST_ARCH=arm64 ;; esac
case "${ARCH:-$_host_arch}" in
    x86_64|amd64)  ARCH=amd64 ;;
    aarch64|arm64) ARCH=arm64 ;;
    *) echo "unsupported ARCH '${ARCH:-$_host_arch}' (want amd64|arm64)" >&2; exit 1 ;;
esac
# Platform token the VNC Viewer card / vncbof command expects for this arch.
[ "$ARCH" = "arm64" ] && OS_TOKEN="linux-arm64" || OS_TOKEN="linux"

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
DEMO_DIR="$ROOT/bin/vnc-bof-demo"
OUT="$DEMO_DIR/$ARCH"
KEY_ENV="$DEMO_DIR/demo-key.env"
cd "$ROOT"

C_GRAY='\033[90m'; C_CYAN='\033[36m'; C_GREEN='\033[32m'; C_YELLOW='\033[33m'
C_RED='\033[31m'; C_BOLD='\033[1m'; C_RESET='\033[0m'

banner() {
    echo ""
    echo -e "  ${C_GRAY}╔══════════════════════════════════════════════╗${C_RESET}"
    echo -e "  ${C_GRAY}║  ${C_CYAN}RACCOON'S DEN${C_GRAY}  ·  ${C_YELLOW}In-memory VNC-server BOF demo${C_GRAY}  ║${C_RESET}"
    echo -e "  ${C_GRAY}╚══════════════════════════════════════════════╝${C_RESET}"
    echo ""
}

has() { command -v "$1" >/dev/null 2>&1; }

# ── Pick a cgo cross-compiler that emits linux/$ARCH code ────────────────────
# The ELF BOF loader needs cgo, so — unlike the BusyBOF fallback in
# docker-live-demo.sh — there is NO static fallback here: without a cgo
# compiler the demo cannot demonstrate anything, so we fail loudly.
resolve_cc() {
    if [ -n "${CC:-}" ]; then echo -e "  ${C_GRAY}Using CC from environment: ${CC}${C_RESET}"; return; fi
    local gnu
    [ "$ARCH" = "arm64" ] && gnu="aarch64-linux-gnu-gcc" || gnu="x86_64-linux-gnu-gcc"
    if has "$gnu"; then
        CC="$gnu"
    elif [ "$ARCH" = "amd64" ] && [ "$_host_arch" = "x86_64" ] && has gcc; then
        CC="gcc"
    elif has zig; then
        [ "$ARCH" = "arm64" ] && CC="zig cc -target aarch64-linux-gnu" \
                              || CC="zig cc -target x86_64-linux-gnu"
    else
        echo -e "  ${C_RED}✗ no cgo cross-compiler for linux/${ARCH}.${C_RESET}" >&2
        echo -e "  ${C_GRAY}    The in-memory ELF BOF loader is built only with cgo, so this demo${C_RESET}" >&2
        echo -e "  ${C_GRAY}    needs one of: ${gnu}, or 'zig' (brew install zig /${C_RESET}" >&2
        echo -e "  ${C_GRAY}    apt install gcc-aarch64-linux-gnu gcc-x86-64-linux-gnu).${C_RESET}" >&2
        exit 1
    fi
    echo -e "  ${C_GRAY}[cc] cgo cross-compiler for linux/${ARCH}: ${CC}${C_RESET}"
}

# ── Fresh operator signing keypair (baked pubkey), mirrors docker-live-demo ──
resolve_keypair() {
    if [ -n "${MORPH_PUB:-}" ] && [ -n "${MORPH_PRIV:-}" ]; then
        PUB="$MORPH_PUB"; PRIV="$MORPH_PRIV"
        echo -e "  ${C_GRAY}Using keypair from environment.${C_RESET}"; return
    fi
    echo -e "  ${C_GRAY}[keys] Generating fresh Ed25519 operator keypair...${C_RESET}"
    go build -o "$DEMO_DIR/morphkey" ./cmd/morphkey/
    local kp; kp="$("$DEMO_DIR/morphkey" gen)"
    PUB="$(echo "$kp"  | awk '/^PUB/{print $2}')"
    PRIV="$(echo "$kp" | awk '/^PRIV/{print $2}')"
    umask 077
    printf 'MORPH_PUB=%s\nMORPH_PRIV=%s\n' "$PUB" "$PRIV" > "$KEY_ENV"
    echo -e "  ${C_GREEN}✓${C_RESET} keypair saved to ${KEY_ENV} (gitignored, chmod 600)"
}

show_keypair() {
    echo ""
    echo -e "  ${C_BOLD}${C_CYAN}🔑 Operator Signing Keypair (baked into the binaries)${C_RESET}"
    echo -e "    ${C_GRAY}│${C_RESET} ${C_CYAN}Public  ${C_RESET}(baked into rascal + controller)  ${PUB}"
    echo -e "    ${C_GRAY}│${C_RESET} ${C_CYAN}Private ${C_RESET}(operator secret)                 ${PRIV}"
    echo -e "    ${C_GRAY}└ keep the private key safe — anyone holding it can sign morph variants${C_RESET}"
    echo ""
}

image_operator() { echo "${IMAGE_REPO}:operator-${ARCH}"; }
image_target()   { echo "${IMAGE_REPO}:target-${ARCH}"; }

build_binaries() {
    mkdir -p "$OUT"
    local ld="-s -w -X ${SIGN_PKG}.publicKeyB64=${PUB}"

    echo -e "  ${C_GRAY}[build] rascal (linux/${ARCH}, CGO=1 → ELF BOF loader present, glibc)...${C_RESET}"
    CGO_ENABLED=1 CC="$CC" GOOS=linux GOARCH="$ARCH" \
        go build -trimpath -ldflags "$ld" -o "$OUT/rascal" ./rascal/

    echo -e "  ${C_GRAY}[build] controller (linux/${ARCH}, static)...${C_RESET}"
    CGO_ENABLED=0 GOOS=linux GOARCH="$ARCH" \
        go build -trimpath -ldflags "$ld" -o "$OUT/controller" ./controller/
    echo -e "  ${C_GREEN}✓${C_RESET} binaries in $OUT/"

    # Operator image: mesh node + controller graph UI + socat bridge.
    cat > "$OUT/Dockerfile.operator" <<'DOCKERFILE'
FROM debian:stable-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates socat \
    && rm -rf /var/lib/apt/lists/*
COPY rascal /usr/local/bin/rascal
COPY controller /usr/local/bin/controller
RUN chmod +x /usr/local/bin/rascal /usr/local/bin/controller
ENTRYPOINT ["rascal"]
DOCKERFILE

    # Target image: cgo rascal + a headless X desktop for the BOF to serve.
    # x11-apps → xeyes/xclock/xlogo; xeyes follows the XTest-injected pointer,
    # so moving the mouse in the browser viewer visibly proves input injection.
    cat > "$OUT/Dockerfile.target" <<'DOCKERFILE'
FROM debian:stable-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates \
      xvfb x11-apps x11-xserver-utils \
      libx11-6 libxtst6 libxext6 \
    && rm -rf /var/lib/apt/lists/*
COPY rascal /usr/local/bin/rascal
COPY target-entrypoint.sh /usr/local/bin/target-entrypoint.sh
RUN chmod +x /usr/local/bin/rascal /usr/local/bin/target-entrypoint.sh
ENV DISPLAY=:0
ENTRYPOINT ["/usr/local/bin/target-entrypoint.sh"]
DOCKERFILE

    # The target's entrypoint starts Xvfb + some visible GUI apps, then execs
    # the rascal (inheriting DISPLAY) so the in-memory VNC BOF has a live X
    # session to XGetImage/XTest against. Without a reachable $DISPLAY the BOF
    # prints "X11 unavailable" and exits cleanly (a documented rest-gap).
    cat > "$OUT/target-entrypoint.sh" <<'ENTRY'
#!/bin/sh
set -e
export DISPLAY=:0
: "${VNC_GEOMETRY:=1280x800x24}"
Xvfb :0 -screen 0 "$VNC_GEOMETRY" -ac -nolisten tcp >/tmp/xvfb.log 2>&1 &
# Wait for the X socket before drawing on it.
i=0; while [ ! -e /tmp/.X11-unix/X0 ] && [ "$i" -lt 50 ]; do i=$((i+1)); sleep 0.1; done
xsetroot -solid '#20304a' 2>/dev/null || true
# Font-free X clients (no xterm/fontconfig needed) that make capture + input
# injection obvious in the viewer: eyes track the pointer, the clock ticks.
xeyes  -geometry 320x320+80+80   >/dev/null 2>&1 &
xclock -update 1 -geometry 220x220+520+80 >/dev/null 2>&1 &
xlogo  -geometry 240x200+80+460  >/dev/null 2>&1 &
exec rascal "$@"
ENTRY

    echo -e "  ${C_GRAY}[build] Building images (${ARCH}, debian/glibc base)...${C_RESET}"
    local plat="linux/${ARCH}"
    if [ "$ARCH" != "$HOST_ARCH" ]; then
        # Foreign arch build needs buildx.
        "$DOCKER" buildx build --load -q --platform "$plat" -f "$OUT/Dockerfile.operator" -t "$(image_operator)" "$OUT" >/dev/null
        "$DOCKER" buildx build --load -q --platform "$plat" -f "$OUT/Dockerfile.target"   -t "$(image_target)"   "$OUT" >/dev/null
    else
        "$DOCKER" build -q --platform "$plat" -f "$OUT/Dockerfile.operator" -t "$(image_operator)" "$OUT" >/dev/null
        "$DOCKER" build -q --platform "$plat" -f "$OUT/Dockerfile.target"   -t "$(image_target)"   "$OUT" >/dev/null
    fi
    echo -e "  ${C_GREEN}✓${C_RESET} images built: $(image_operator), $(image_target)"
}

teardown() {
    for c in operator vnc-target; do "$DOCKER" rm -f "$c" >/dev/null 2>&1 || true; done
}

peerid_from_logs() {  # $1 = container name
    # `|| true`: head -1 closes the pipe early → SIGPIPE upstream → non-zero under
    # `set -o pipefail`; the empty result just means "not announced yet".
    "$DOCKER" logs "$1" 2>&1 | sed -n 's/.*Node started: \([0-9A-Za-z]*\).*/\1/p' | head -1 || true
}

start_mesh() {
    teardown
    "$DOCKER" network create "$NETWORK" >/dev/null 2>&1 || true

    echo -e "  ${C_GRAY}[mesh] Starting operator (bootstrap, graph UI on :${PORT})...${C_RESET}"
    "$DOCKER" run -d --name operator --network "$NETWORK" --restart unless-stopped \
        --platform "linux/${ARCH}" -p "127.0.0.1:${PORT}:${PORT}" \
        -e "MESH_PSK=${MESH_PSK}" \
        "$(image_operator)" --discovery dht --port 4001 --identity /identity.key --relay --debug >/dev/null

    local peerid="" i
    for i in $(seq 1 30); do
        peerid="$(peerid_from_logs operator)"; [ -n "$peerid" ] && break; sleep 1
    done
    if [ -z "$peerid" ]; then
        echo -e "  ${C_RED}✗ operator failed to start — logs:${C_RESET}"; "$DOCKER" logs operator 2>&1 | tail -8; exit 1
    fi
    echo -e "  ${C_GREEN}✓${C_RESET} operator peer ID: ${peerid}"

    local boot="/dns4/operator/tcp/4001/p2p/${peerid}"
    echo -e "  ${C_GRAY}[mesh] Starting target (cgo rascal + Xvfb desktop, ${VNC_GEOMETRY})...${C_RESET}"
    "$DOCKER" run -d --name vnc-target --network "$NETWORK" --restart unless-stopped \
        --platform "linux/${ARCH}" -e "VNC_GEOMETRY=${VNC_GEOMETRY}" \
        -e "MESH_PSK=${MESH_PSK}" \
        "$(image_target)" --discovery dht --bootstrap "$boot" --relay --debug >/dev/null

    TARGET_PEER=""
    for i in $(seq 1 30); do
        TARGET_PEER="$(peerid_from_logs vnc-target)"; [ -n "$TARGET_PEER" ] && break; sleep 1
    done
    if [ -z "$TARGET_PEER" ]; then
        echo -e "  ${C_YELLOW}! target peer ID not seen yet — check '${DOCKER} logs vnc-target'${C_RESET}"
    else
        echo -e "  ${C_GREEN}✓${C_RESET} target peer ID:   ${TARGET_PEER}"
    fi
}

start_graph() {
    echo -e "  ${C_GRAY}[graph] Launching controller graph UI + auto sign-in + socat inside operator...${C_RESET}"
    # Write the operator private key to a file over STDIN (kept off process argv,
    # mode 600). Its public half is baked into the binaries, so signing in here
    # unlocks the OpSec-gated VNC BOF dispatch from the graph UI.
    printf '%s' "$PRIV" | "$DOCKER" exec -i operator sh -c 'umask 077; cat > /op.key'
    # The 4s pause lets the controller attach to the local rascal IPC before
    # `sign` runs; then sleep infinity holds the REPL's stdin open.
    "$DOCKER" exec -d operator sh -c \
        '{ sleep 4; echo "sign -path /op.key"; sleep infinity; } | controller --graph --audit /tmp/audit.jsonl > /tmp/controller.log 2>&1'
    local gport="" i
    for i in $(seq 1 60); do
        gport="$("$DOCKER" exec operator sh -c 'cat /tmp/controller.log 2>/dev/null' \
            | sed 's/\x1b\[[0-9;]*m//g' | grep -oE '127\.0\.0\.1:[0-9]+' | head -1 | cut -d: -f2 || true)"
        [ -n "$gport" ] && break; sleep 1
    done
    if [ -z "$gport" ]; then
        echo -e "  ${C_RED}✗ controller graph UI did not report a port${C_RESET}"
        "$DOCKER" exec operator sh -c 'cat /tmp/controller.log 2>/dev/null' | tail -8 || true; return
    fi
    "$DOCKER" exec -d operator sh -c "socat TCP-LISTEN:${PORT},fork,reuseaddr TCP:127.0.0.1:${gport}"
    echo -e "  ${C_GREEN}✓${C_RESET} graph UI bridged: host 127.0.0.1:${PORT} → operator :${gport}"
    local signed="" j
    for j in $(seq 1 15); do
        if "$DOCKER" exec operator sh -c 'cat /tmp/controller.log 2>/dev/null' | grep -q "Signed in as operator"; then
            signed="yes"; break
        fi
        sleep 1
    done
    [ -n "$signed" ] && echo -e "  ${C_GREEN}✓${C_RESET} signed in as operator — OpSec-gated VNC actions unlocked" \
                     || echo -e "  ${C_YELLOW}!${C_RESET} sign-in not confirmed — paste the private key (printed above) into the UI sign-in"
}

print_recipe() {
    echo ""
    echo -e "  ${C_BOLD}${C_CYAN}🖥  Watch the in-memory VNC-server BOF (browser viewer)${C_RESET}"
    echo -e "    ${C_GRAY}1.${C_RESET} Open  ${C_CYAN}http://127.0.0.1:${PORT}${C_RESET}"
    echo -e "    ${C_GRAY}2.${C_RESET} Right-click the ${C_CYAN}vnc-target${C_RESET} peer → ${C_CYAN}🖥 VNC Viewer (in-mem)${C_RESET}"
    echo -e "    ${C_GRAY}3.${C_RESET} Pick platform ${C_CYAN}${OS_TOKEN}${C_RESET} → ${C_CYAN}⚡ Open viewer${C_RESET}"
    echo -e "       ${C_GRAY}The controller reverse-listens, deploys the BOF (connect mode), the${C_RESET}"
    echo -e "       ${C_GRAY}target dials back, and its Xvfb desktop (xeyes/xclock/xlogo) streams in.${C_RESET}"
    echo -e "       ${C_GRAY}Move the mouse over the viewer — xeyes tracks the XTest-injected pointer.${C_RESET}"
    echo ""
    echo -e "  ${C_GRAY}CLI alternative (bind mode) from the operator REPL:${C_RESET}"
    echo -e "    ${DOCKER} exec -it operator controller"
    [ -n "${TARGET_PEER:-}" ] && echo -e "    use ${TARGET_PEER}" || echo -e "    use <target-peer-id>   ${C_GRAY}# see 'peers'${C_RESET}"
    echo -e "    vncbof ${OS_TOKEN} bind 0.0.0.0 5900   ${C_GRAY}# then attach any VNC viewer inside the net${C_RESET}"
    echo ""
    echo -e "  ${C_BOLD}${C_YELLOW}⚠  HONESTY / REST-GAPS${C_RESET}"
    echo -e "    ${C_GRAY}•${C_RESET} The target rascal is built ${C_BOLD}CGO_ENABLED=1 on glibc${C_RESET} on purpose: the ELF"
    echo -e "      BOF loader is \`linux && cgo\`. A static/alpine rascal (the stock demo) has"
    echo -e "      ${C_BOLD}no loader${C_RESET} and cannot load this BOF at all. macOS rascals have no ELF loader."
    echo -e "    ${C_GRAY}•${C_RESET} The BOF captures/injects through ${C_BOLD}X11 (XGetImage/XTest)${C_RESET}; it needs a"
    echo -e "      reachable \$DISPLAY. This demo supplies Xvfb + apps; with no X session the"
    echo -e "      BOF prints \"X11 unavailable\" and exits cleanly. Wayland-only hosts are out."
    echo -e "    ${C_GRAY}•${C_RESET} ${C_BOLD}arm64 is the reference arch${C_RESET} here. The amd64 ELF object carries a documented"
    echo -e "      abs-32 relocation rest-gap in the loader; run ARCH=arm64 for the clean path."
    echo -e "    ${C_GRAY}•${C_RESET} Reverse (connect) mode dials the controller's ${C_BOLD}outbound container IP${C_RESET}; it"
    echo -e "      works because target + operator share the ${NETWORK} network (no host port needed)."
    echo -e "    ${C_GRAY}•${C_RESET} RFB security is type ${C_BOLD}None${C_RESET} (unauthenticated) and Raw-encoded — lab only."
    echo ""
    echo -e "  ${C_GRAY}Stop with:${C_RESET} $0 stop"
    echo ""
}

do_start() {
    banner
    mkdir -p "$DEMO_DIR"
    resolve_cc
    resolve_keypair
    show_keypair
    build_binaries
    start_mesh
    start_graph
    print_recipe
}

do_stop() {
    banner
    echo -e "  ${C_GRAY}Tearing down containers + network...${C_RESET}"
    teardown
    "$DOCKER" network rm "$NETWORK" >/dev/null 2>&1 || true
    echo -e "  ${C_RED}✗${C_RESET} demo stopped"; echo ""
}

do_status() {
    banner
    "$DOCKER" ps --filter "name=operator" --filter "name=vnc-target" \
        --format "  {{.Names}}\t{{.Status}}\t{{.Ports}}" 2>/dev/null || echo "  (none running)"
    echo ""
    if [ -f "$KEY_ENV" ]; then
        # shellcheck disable=SC1090
        . "$KEY_ENV"
        echo -e "  ${C_BOLD}${C_CYAN}🔑 Signing keypair (cached: ${KEY_ENV})${C_RESET}"
        echo -e "    ${C_GRAY}│${C_RESET} ${C_CYAN}Public ${C_RESET} ${MORPH_PUB}"
        echo -e "    ${C_GRAY}│${C_RESET} ${C_CYAN}Private${C_RESET} ${MORPH_PRIV}"
        echo ""
    fi
}

case "${1:-start}" in
    start)  do_start ;;
    stop)   do_stop ;;
    status) do_status ;;
    *) echo "Usage: $0 [start|stop|status]"; exit 1 ;;
esac
