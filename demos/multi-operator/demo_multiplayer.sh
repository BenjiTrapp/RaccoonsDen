#!/usr/bin/env bash
# ──────────────────────────────────────────────────────────────────────────
#  demo_multiplayer.sh — Multi-operator Raccoon's Den live demo on Docker
#
#  Brings up TWO operators (each = rascal daemon + controller graph UI + socat,
#  signed in with its OWN Ed25519 operator key) plus N relay-only rascal peers on
#  a shared, PSK-private mesh using DHT bootstrap discovery. It is the two-operator
#  companion to docker-live-demo.sh: it exists to show the multi-operator
#  collaboration plane (pkg/opchat) — operator-to-operator chat + a live presence
#  roster — with BOTH operators authenticated, verified handles (M1), and the
#  operator-only sealed chat relayed (but unreadable) by the rascals.
#
#  On every start it generates a fresh Ed25519 keypair PER OPERATOR, bakes BOTH
#  public keys (comma-separated) into the rascal/controller binaries, and ALSO
#  bakes a KID→label registry (M1) so each operator shows a VERIFIED handle. It
#  DISPLAYS both keypairs exactly like docker-live-demo.sh's key block, so the
#  operator keys are printed the same way and the output stays visually identical.
#
#  Each operator gets its OWN graph UI (alice on $PORT_A, bob on $PORT_B) so you
#  can watch the shared chat/roster from both sides at once.
#
#  Usage:
#     ./demos/multi-operator/demo_multiplayer.sh [start|stop|status|keys]
#
#  Env overrides:
#     DOCKER=/opt/homebrew/bin/docker   # bypass a `docker`→`sudo docker` alias
#     NODES=3                           # number of relay-only rascal peers (default 3)
#     PORT_A=8666                       # host port for operator alice's graph UI
#     PORT_B=8667                       # host port for operator bob's graph UI
#     PSK=...                           # mesh pre-shared key (default: freshly generated)
#     ARCH=amd64|arm64                  # target arch (default: host arch)
#     OPA_PUB/OPA_PRIV OPB_PUB/OPB_PRIV # reuse fixed operator keypairs instead of gen
#     VNC_NODE=1                        # add ONE extra `vnc-target` node: a cgo
#                                       #   rascal (ELF BOF loader present) on a
#                                       #   glibc/debian base running a headless
#                                       #   Xvfb desktop (xeyes/xclock/xlogo), so
#                                       #   the in-memory VNC-server BOF has a real
#                                       #   X session to capture + inject into. It
#                                       #   joins the SAME PSK-private mesh with the
#                                       #   same 2 baked operator pubkeys, so EITHER
#                                       #   operator can drive it. Runs natively on
#                                       #   ARCH (arm64 = clean loader path). Needs a
#                                       #   cgo cross-compiler (aarch64-/x86_64-linux-
#                                       #   gnu-gcc or zig); if none is found the VNC
#                                       #   node is skipped with a warning and the
#                                       #   rest of the demo still comes up.
#     VNC_GEOMETRY=1280x800x24          # Xvfb screen geometry on the vnc-target.
#     SEGMENT_NODE=1                    # add an ISOLATED SECOND NETWORK segment
#                                       #   (raccoon-segment) holding its OWN VNC
#                                       #   target (`vnc-segment`) that has NO
#                                       #   direct route to the operators. A
#                                       #   dual-homed `pivot` rascal (on BOTH
#                                       #   networks, --relay) is the only bridge;
#                                       #   the segment target joins via the pivot
#                                       #   and uses --auto-relay to reserve a
#                                       #   circuit, so EITHER operator can still
#                                       #   reach it AND drive the in-mem VNC BOF
#                                       #   across the segment boundary. This is
#                                       #   the mesh-first pivot/self-healing story
#                                       #   (P1/P3) applied to a real second net.
#                                       #   Same cgo-cross-compiler requirement as
#                                       #   VNC_NODE; skipped (with a warning) if
#                                       #   no toolchain is found. Independent of
#                                       #   VNC_NODE — set either, or both.
#     SEGMENT_NETWORK=raccoon-segment   # name of the isolated segment network.
# ──────────────────────────────────────────────────────────────────────────
set -euo pipefail

DOCKER="${DOCKER:-docker}"
NODES="${NODES:-3}"
NETWORK="${NETWORK:-raccoon-multiplayer}"
IMAGE_REPO="${IMAGE_REPO:-raccoon-multiplayer}"
PORT_A="${PORT_A:-8666}"
PORT_B="${PORT_B:-8667}"
VNC_NODE="${VNC_NODE:-0}"
VNC_GEOMETRY="${VNC_GEOMETRY:-1280x800x24}"
SEGMENT_NODE="${SEGMENT_NODE:-0}"
SEGMENT_NETWORK="${SEGMENT_NETWORK:-raccoon-segment}"
# Demo engagement seeded into BOTH operator stores so the ATT&CK Coverage matrix
# + engagement/report cards are populated live on first load. Set SEED_ENGAGEMENT=""
# to launch bare (ad-hoc audit, empty matrix).
SEED_ENGAGEMENT="${SEED_ENGAGEMENT:-demo-nordbruecke}"
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
DEMO_DIR="$ROOT/bin/multiplayer-demo"
KEY_ENV="$DEMO_DIR/demo-keys.env"
SIGN_PKG="internal/sync-mesh/pkg/signing"
cd "$ROOT"

# The operators + rascals build for the host/daemon architecture so they run
# NATIVELY (a foreign arch runs the Go binaries under emulation; older qemu-user
# crashes the runtime). Override with ARCH=amd64 only if your daemon is amd64.
_host_arch="$(uname -m)"
case "${ARCH:-$_host_arch}" in
    x86_64|amd64)  ARCH=amd64 ;;
    aarch64|arm64) ARCH=arm64 ;;
    *) echo "unsupported ARCH '${ARCH:-$_host_arch}' (want amd64|arm64)" >&2; exit 1 ;;
esac
# Platform token the VNC Viewer card / vncbof command expects for this arch.
[ "$ARCH" = "arm64" ] && VNC_OS_TOKEN="linux-arm64" || VNC_OS_TOKEN="linux"

C_GRAY='\033[90m'; C_CYAN='\033[36m'; C_GREEN='\033[32m'; C_YELLOW='\033[33m'
C_RED='\033[31m'; C_BOLD='\033[1m'; C_RESET='\033[0m'

banner() {
    echo ""
    echo -e "  ${C_GRAY}╔══════════════════════════════════════════════╗${C_RESET}"
    echo -e "  ${C_GRAY}║  ${C_CYAN}RACCOON'S DEN${C_GRAY}  ·  ${C_YELLOW}Multiplayer (2 ops + ${NODES})${C_GRAY}    ║${C_RESET}"
    echo -e "  ${C_GRAY}╚══════════════════════════════════════════════╝${C_RESET}"
    echo ""
}

IMAGE() { echo "${IMAGE_REPO}:${ARCH}"; }

# ── Resolve BOTH operator keypairs + the mesh PSK: env override, cached, or gen ──
resolve_keypairs() {
    go build -o "$DEMO_DIR/morphkey" ./cmd/morphkey/
    if [ -n "${OPA_PUB:-}" ] && [ -n "${OPA_PRIV:-}" ] && [ -n "${OPB_PUB:-}" ] && [ -n "${OPB_PRIV:-}" ]; then
        echo -e "  ${C_GRAY}Using operator keypairs from environment.${C_RESET}"
    else
        echo -e "  ${C_GRAY}[keys] Generating fresh Ed25519 keypairs for alice + bob...${C_RESET}"
        local kpa kpb
        kpa="$("$DEMO_DIR/morphkey" gen)"; kpb="$("$DEMO_DIR/morphkey" gen)"
        OPA_PUB="$(echo "$kpa"  | awk '/^PUB/{print $2}')";  OPA_PRIV="$(echo "$kpa" | awk '/^PRIV/{print $2}')"
        OPB_PUB="$(echo "$kpb"  | awk '/^PUB/{print $2}')";  OPB_PRIV="$(echo "$kpb" | awk '/^PRIV/{print $2}')"
    fi
    # KIDs (OperatorID) key the M1 label registry — derived identically to signing.OperatorID.
    OPA_KID="$("$DEMO_DIR/morphkey" kid "$OPA_PUB" | awk '/^KID/{print $2}')"
    OPB_KID="$("$DEMO_DIR/morphkey" kid "$OPB_PUB" | awk '/^KID/{print $2}')"
    # A mesh PSK makes the whole channel private (and lets rotate-psk be demoed). Every
    # node shares it, so they only mesh with each other.
    PSK="${PSK:-$("$DEMO_DIR/morphkey" gen | awk '/^PUB/{print $2}' | tr -d '/+=' | cut -c1-32)}"

    umask 077
    printf 'OPA_PUB=%s\nOPA_PRIV=%s\nOPB_PUB=%s\nOPB_PRIV=%s\nPSK=%s\n' \
        "$OPA_PUB" "$OPA_PRIV" "$OPB_PUB" "$OPB_PRIV" "$PSK" > "$KEY_ENV"
    echo -e "  ${C_GREEN}✓${C_RESET} keypairs saved to ${KEY_ENV} (gitignored, chmod 600)"
}

# show_keypair <label> <pub> <priv> — identical block to docker-live-demo.sh, per operator.
show_keypair() {
    local label="$1" pub="$2" priv="$3"
    echo ""
    echo -e "  ${C_BOLD}${C_CYAN}🔑 Operator Signing Keypair — ${label}${C_RESET}"
    echo -e "    ${C_GRAY}│${C_RESET} ${C_CYAN}Public  ${C_RESET}(baked into binaries)  ${pub}"
    echo -e "    ${C_GRAY}│${C_RESET} ${C_CYAN}Private ${C_RESET}(operator secret)      ${priv}"
    echo -e "    ${C_GRAY}└ keep the private key safe — anyone holding it can sign + post as ${label}${C_RESET}"
    echo ""
}

# ── Cross-compile rascal + controller once, baking BOTH pubkeys + the label map ──
build_image() {
    local outdir="$DEMO_DIR/$ARCH"; local img; img="$(IMAGE)"
    mkdir -p "$outdir"
    echo -e "  ${C_GRAY}[build] Cross-compiling rascal + controller (linux/${ARCH}) with 2 baked pubkeys + verified labels...${C_RESET}"
    # publicKeyB64 = comma-separated operator set; operatorLabels = KID:handle map (M1).
    local ld="-s -w -X ${SIGN_PKG}.publicKeyB64=${OPA_PUB},${OPB_PUB} -X ${SIGN_PKG}.operatorLabels=${OPA_KID}:alice,${OPB_KID}:bob"
    CGO_ENABLED=0 GOOS=linux GOARCH="$ARCH" go build -trimpath -ldflags "$ld" -o "$outdir/rascal" ./rascal/
    CGO_ENABLED=0 GOOS=linux GOARCH="$ARCH" go build -trimpath -ldflags "$ld" -o "$outdir/controller" ./controller/
    # seeddemo pre-populates each operator's encrypted store (store/v1 key from MESH_PSK)
    # with the Nordbrücke dossier so the ATT&CK matrix + report cards render live.
    if [ -n "$SEED_ENGAGEMENT" ]; then
        CGO_ENABLED=0 GOOS=linux GOARCH="$ARCH" go build -trimpath -ldflags "-s -w" -o "$outdir/seeddemo" ./cmd/seeddemo/
    else
        # keep the COPY happy even when seeding is disabled (empty placeholder)
        : > "$outdir/seeddemo"
    fi
    # gowitness (SensePost, GPL-3.0) powers the Recon ▸ Screenshots pipeline. It is
    # NOT vendored (GPL) — we cross-build it from upstream into the image, best-effort
    # like zig/seeddemo. If the build fails (offline / toolchain), we drop an empty
    # placeholder: the COPY still succeeds and the pipeline fails honestly ("not on
    # PATH") instead of breaking the whole image. gowitness v3 is CGO-free.
    # `go install pkg@latest` ignores the current module and drops a CROSS binary
    # under $GOPATH/bin/<goos>_<goarch>/ (plain $GOPATH/bin only when native).
    echo -e "  ${C_GRAY}[build] Cross-building gowitness (linux/${ARCH}) for Recon ▸ Screenshots...${C_RESET}"
    local gobin; gobin="$(go env GOPATH)/bin"
    if GOOS=linux GOARCH="$ARCH" CGO_ENABLED=0 GOFLAGS=-trimpath \
         go install github.com/sensepost/gowitness@latest >/tmp/rd-gowitness-build.log 2>&1 \
       && { [ -s "$gobin/linux_${ARCH}/gowitness" ] && cp "$gobin/linux_${ARCH}/gowitness" "$outdir/gowitness" \
            || { [ -s "$gobin/gowitness" ] && cp "$gobin/gowitness" "$outdir/gowitness"; }; }; then
        echo -e "  ${C_GREEN}✓${C_RESET} gowitness built"
    else
        : > "$outdir/gowitness"
        echo -e "  ${C_YELLOW}!${C_RESET} gowitness build failed — Screenshots will be unavailable in-container ${C_GRAY}(see /tmp/rd-gowitness-build.log)${C_RESET}"
    fi
    echo -e "  ${C_GREEN}✓${C_RESET} ${ARCH} binaries ready"

    cat > "$outdir/Dockerfile" <<'DOCKERFILE'
FROM alpine:3.20
# zig is the BOF Designer's C compiler (a self-contained cross-compiler: covers
# windows/x64 COFF + linux musl/arm64 from a single binary). It ships in Alpine's
# community repo. Best-effort: if the mirror/repo is unreachable the image still
# builds and comes up — Compile-in-demo just stays unavailable (fail-honest),
# exactly as before this layer existed.
RUN apk add --no-cache ca-certificates socat && \
    (apk add --no-cache zig || echo "[demo-image] zig unavailable — BOF Designer compile will be disabled in-container")
# chromium (+ nss/freetype/harfbuzz/fonts) is the headless browser gowitness drives
# for the Recon ▸ Screenshots pipeline. Best-effort, same posture as zig: if the
# community mirror is unreachable the image still builds and Screenshots just stays
# unavailable (fail-honest). gowitness itself is COPY'd in below (cross-built on the host).
RUN apk add --no-cache chromium nss freetype harfbuzz ttf-freefont font-noto-emoji \
    || echo "[demo-image] chromium unavailable — Recon Screenshots will be disabled in-container"
COPY rascal /usr/local/bin/rascal
COPY controller /usr/local/bin/controller
COPY seeddemo /usr/local/bin/seeddemo
COPY gowitness /usr/local/bin/gowitness
RUN chmod +x /usr/local/bin/rascal /usr/local/bin/controller && \
    if [ -s /usr/local/bin/seeddemo ]; then chmod +x /usr/local/bin/seeddemo; fi && \
    if [ -s /usr/local/bin/gowitness ]; then chmod +x /usr/local/bin/gowitness; else rm -f /usr/local/bin/gowitness; fi
# Chromium refuses to run its sandbox as root (the demo containers run as root),
# so the controller points gowitness at this thin wrapper, which injects
# --no-sandbox + --disable-dev-shm-usage (small /dev/shm in containers). chromedp
# execs this path like any browser binary, so the injected flags take effect.
RUN printf '%s\n' '#!/bin/sh' \
    'for c in /usr/bin/chromium-browser /usr/bin/chromium /usr/lib/chromium/chrome; do' \
    '  [ -x "$c" ] && exec "$c" --no-sandbox --disable-dev-shm-usage --disable-gpu "$@"' \
    'done' \
    'echo "chromium not installed in this image" >&2; exit 127' \
    > /usr/local/bin/chromium-nosandbox && chmod +x /usr/local/bin/chromium-nosandbox
# Operator-side hooks read by the controller (controller/witnessapi.go). Harmless
# for the rascal (never reads them); image ENV reaches the controller started via
# `docker exec` since exec inherits the container environment.
ENV RD_WITNESS_BIN=/usr/local/bin/gowitness \
    RD_WITNESS_CHROME=/usr/local/bin/chromium-nosandbox
ENTRYPOINT ["rascal"]
DOCKERFILE
    echo -e "  ${C_GRAY}[build] Building image ${img} (linux/${ARCH}, alpine base + zig for the BOF Designer)...${C_RESET}"
    "$DOCKER" build -q --platform "linux/${ARCH}" -t "$img" "$outdir" >/dev/null
    # Report whether zig made it in — drives whether the in-container BOF Designer
    # compile (→ static Verify → Test-on-peer) actually works this run.
    if "$DOCKER" run --rm --entrypoint sh "$img" -c 'command -v zig >/dev/null 2>&1'; then
        echo -e "  ${C_GREEN}✓${C_RESET} image built ${C_GRAY}(zig present → BOF Designer Compile/Verify live in-container)${C_RESET}"
    else
        echo -e "  ${C_GREEN}✓${C_RESET} image built ${C_YELLOW}(zig NOT installed → BOF Designer Compile disabled in-container; edit/save/templates still work)${C_RESET}"
    fi
    # Recon ▸ Screenshots needs BOTH gowitness and chromium in the image.
    if "$DOCKER" run --rm --entrypoint sh "$img" -c 'command -v gowitness >/dev/null 2>&1 && { command -v chromium-browser >/dev/null 2>&1 || command -v chromium >/dev/null 2>&1; }'; then
        echo -e "  ${C_GREEN}✓${C_RESET} gowitness + chromium present ${C_GRAY}(Recon ▸ Screenshots live in-container)${C_RESET}"
    else
        echo -e "  ${C_YELLOW}!${C_RESET} gowitness/chromium missing ${C_GRAY}(Recon ▸ Screenshots fail-honest: 'gowitness not found'/no browser)${C_RESET}"
    fi
}

# ── VNC target: a cgo rascal + a headless X desktop for the in-mem VNC BOF ──
# Separate glibc/debian image (the stock alpine image is CGO_ENABLED=0 → no ELF
# loader). It bakes the SAME 2 operator pubkeys + label map and joins the SAME
# PSK mesh, so either operator can drive it.
image_vnc() { echo "${IMAGE_REPO}:vnc-${ARCH}"; }

# Pick a cgo cross-compiler that emits linux/ARCH code (mirrors vnc-bof-demo.sh).
# Sets VNC_CC on success; returns non-zero if none is available (the ELF BOF
# loader is `linux && cgo`, so there is NO static fallback that can load it).
resolve_vnc_cc() {
    [ -n "${VNC_CC:-}" ] && return 0
    local gnu
    [ "$ARCH" = "arm64" ] && gnu="aarch64-linux-gnu-gcc" || gnu="x86_64-linux-gnu-gcc"
    if command -v "$gnu" >/dev/null 2>&1; then
        VNC_CC="$gnu"
    elif [ "$ARCH" = "amd64" ] && [ "$_host_arch" = "x86_64" ] && command -v gcc >/dev/null 2>&1; then
        VNC_CC="gcc"
    elif command -v zig >/dev/null 2>&1; then
        [ "$ARCH" = "arm64" ] && VNC_CC="zig cc -target aarch64-linux-gnu" \
                              || VNC_CC="zig cc -target x86_64-linux-gnu"
    else
        return 1
    fi
    return 0
}

# Build the vnc-target image, or warn + disable VNC_NODE on any toolchain/build
# problem so the multi-operator demo still comes up.
build_vnc_target_image() {
    local outdir="$DEMO_DIR/vnc-${ARCH}"; local img; img="$(image_vnc)"
    mkdir -p "$outdir"
    if ! resolve_vnc_cc; then
        echo -e "  ${C_YELLOW}[vnc] no cgo cross-compiler for linux/${ARCH} (aarch64-/x86_64-linux-gnu-gcc or zig) — disabling the VNC node(s).${C_RESET}"
        echo -e "  ${C_GRAY}      The in-memory VNC BOF rides the cgo ELF loader; a static rascal can't load it.${C_RESET}"
        echo -e "  ${C_GRAY}      install one: apt install gcc-aarch64-linux-gnu gcc-x86-64-linux-gnu, or brew install zig.${C_RESET}"
        VNC_NODE=0; SEGMENT_NODE=0; return 0
    fi
    echo -e "  ${C_GRAY}[vnc] Cross-compiling cgo rascal (linux/${ARCH}, ELF BOF loader present, 2 baked pubkeys, CC=${VNC_CC})...${C_RESET}"
    # Same signed identity as the mesh: both operator pubkeys + the M1 label map.
    local ld="-s -w -X ${SIGN_PKG}.publicKeyB64=${OPA_PUB},${OPB_PUB} -X ${SIGN_PKG}.operatorLabels=${OPA_KID}:alice,${OPB_KID}:bob"
    if ! CGO_ENABLED=1 CC="$VNC_CC" GOOS=linux GOARCH="$ARCH" \
        go build -trimpath -ldflags "$ld" -o "$outdir/rascal" ./rascal/ 2>/dev/null; then
        echo -e "  ${C_YELLOW}[vnc] cgo rascal build failed (toolchain?) — disabling the VNC node(s).${C_RESET}"
        VNC_NODE=0; SEGMENT_NODE=0; return 0
    fi

    cat > "$outdir/Dockerfile" <<'DOCKERFILE'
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

    # Start Xvfb + a few font-free X clients, then exec the rascal (inheriting
    # DISPLAY) so the in-memory VNC BOF has a live X session to XGetImage/XTest
    # against. With no reachable $DISPLAY the BOF prints "X11 unavailable" and
    # exits cleanly (a documented rest-gap).
    cat > "$outdir/target-entrypoint.sh" <<'ENTRY'
#!/bin/sh
set -e
export DISPLAY=:0
: "${VNC_GEOMETRY:=1280x800x24}"
Xvfb :0 -screen 0 "$VNC_GEOMETRY" -ac -nolisten tcp >/tmp/xvfb.log 2>&1 &
# Wait for the X socket before drawing on it.
i=0; while [ ! -e /tmp/.X11-unix/X0 ] && [ "$i" -lt 50 ]; do i=$((i+1)); sleep 0.1; done
xsetroot -solid '#20304a' 2>/dev/null || true
xeyes  -geometry 320x320+80+80   >/dev/null 2>&1 &
xclock -update 1 -geometry 220x220+520+80 >/dev/null 2>&1 &
xlogo  -geometry 240x200+80+460  >/dev/null 2>&1 &
exec rascal "$@"
ENTRY

    echo -e "  ${C_GRAY}[vnc] Building vnc-target image ${img} (linux/${ARCH}, debian/glibc + Xvfb desktop)...${C_RESET}"
    "$DOCKER" build -q --platform "linux/${ARCH}" -t "$img" "$outdir" >/dev/null
    echo -e "  ${C_GREEN}✓${C_RESET} vnc-target image built"
}

teardown() {
    for c in op-alice op-bob vnc-target pivot vnc-segment $(seq -f "rascal-%g" 1 "$NODES"); do
        "$DOCKER" rm -f "$c" >/dev/null 2>&1 || true
    done
}

# ── Start the anchor operator (alice): rascal daemon, relay, fixed identity ──
# Echoes alice's peer ID so bob + the rascals can bootstrap to it.
start_anchor() {
    # NOTE: this function's ONLY stdout is the bare peer ID on its last line (captured
    # by `peerid="$(start_anchor)"`). Every human-facing line MUST go to stderr (>&2),
    # or it is swallowed into $peerid and corrupts the bootstrap multiaddr.
    local img; img="$(IMAGE)"
    echo -e "  ${C_GRAY}[mesh] Starting operator alice (native linux/${ARCH}, DHT bootstrap anchor, PSK-private)...${C_RESET}" >&2
    # MESH_PSK is exported (not just --psk) so BOTH the daemon and the controller
    # graph UI derive the same PSK-keyed IPC socket name AND the per-engagement
    # store key (keyderiv "store/v1"). Without it the store stays dormant and the
    # IPC socket falls back to the per-uid dbus-<uid> name.
    "$DOCKER" run -d --name op-alice --network "$NETWORK" --restart unless-stopped \
        --platform "linux/${ARCH}" \
        -e MESH_PSK="$PSK" \
        -p "127.0.0.1:${PORT_A}:${PORT_A}" \
        "$img" --discovery dht --port 4001 --identity /identity.key --relay \
        --psk "$PSK" --op-name alice --debug >/dev/null

    local peerid="" i
    for i in $(seq 1 30); do
        peerid="$("$DOCKER" logs op-alice 2>&1 | sed -n 's/.*Node started: \([0-9A-Za-z]*\).*/\1/p' | head -1)"
        [ -n "$peerid" ] && break
        sleep 1
    done
    if [ -z "$peerid" ]; then
        echo -e "  ${C_RED}✗ operator alice failed to start — logs:${C_RESET}" >&2
        "$DOCKER" logs op-alice 2>&1 | tail -8 >&2
        exit 1
    fi
    echo -e "  ${C_GREEN}✓${C_RESET} operator alice peer ID: ${peerid}" >&2
    echo "$peerid"
}

start_mesh() {
    teardown
    "$DOCKER" network create "$NETWORK" >/dev/null 2>&1 || true

    local peerid; peerid="$(start_anchor)"
    local boot="/dns4/op-alice/tcp/4001/p2p/${peerid}"
    local img; img="$(IMAGE)"

    # Second operator (bob): bootstraps to alice, signs in with his OWN key.
    echo -e "  ${C_GRAY}[mesh] Starting operator bob (native linux/${ARCH}, bootstrap → alice)...${C_RESET}"
    "$DOCKER" run -d --name op-bob --network "$NETWORK" --restart unless-stopped \
        --platform "linux/${ARCH}" \
        -e MESH_PSK="$PSK" \
        -p "127.0.0.1:${PORT_B}:${PORT_B}" \
        "$img" --discovery dht --bootstrap "$boot" --relay \
        --psk "$PSK" --op-name bob --debug >/dev/null
    echo -e "  ${C_GREEN}✓${C_RESET} operator bob up ${C_GRAY}(linux/${ARCH})${C_RESET}"

    # Relay-only rascals: on the mesh, NOT signed in — they relay the operator-chat
    # topic but hold no operator key, so they cannot read the group-sealed chat (H2).
    echo -e "  ${C_GRAY}[mesh] Starting ${NODES} relay rascal peers (native linux/${ARCH}, bootstrap → alice)...${C_RESET}"
    local i
    for i in $(seq 1 "$NODES"); do
        "$DOCKER" run -d --name "rascal-$i" --network "$NETWORK" --restart unless-stopped \
            --platform "linux/${ARCH}" \
            "$img" --discovery dht --bootstrap "$boot" --relay --psk "$PSK" --debug >/dev/null
        echo -e "  ${C_GREEN}✓${C_RESET} rascal-$i up ${C_GRAY}(linux/${ARCH})${C_RESET}"
    done

    # The VNC-test node: a cgo rascal carrying a live Xvfb desktop, on the SAME
    # PSK mesh so either operator's UI can drive the in-memory VNC-server BOF.
    VNC_TARGET_PEER=""
    if [ "$VNC_NODE" = "1" ]; then
        echo -e "  ${C_GRAY}[mesh] Starting vnc-target (cgo rascal + Xvfb desktop ${VNC_GEOMETRY}, native linux/${ARCH}, PSK-private)...${C_RESET}"
        "$DOCKER" run -d --name vnc-target --network "$NETWORK" --restart unless-stopped \
            --platform "linux/${ARCH}" -e "VNC_GEOMETRY=${VNC_GEOMETRY}" \
            "$(image_vnc)" --discovery dht --bootstrap "$boot" --relay --psk "$PSK" --debug >/dev/null
        for i in $(seq 1 30); do
            VNC_TARGET_PEER="$("$DOCKER" logs vnc-target 2>&1 | sed -n 's/.*Node started: \([0-9A-Za-z]*\).*/\1/p' | head -1 || true)"
            [ -n "$VNC_TARGET_PEER" ] && break
            sleep 1
        done
        if [ -n "$VNC_TARGET_PEER" ]; then
            echo -e "  ${C_GREEN}✓${C_RESET} vnc-target up ${C_GRAY}(linux/${ARCH}, in-mem VNC BOF ready)${C_RESET} peer ${VNC_TARGET_PEER}"
        else
            echo -e "  ${C_YELLOW}! vnc-target peer ID not seen yet — check '${DOCKER} logs vnc-target'${C_RESET}"
        fi
    fi

    # ── Isolated second network segment reachable only via a dual-homed pivot ──
    # This is the mesh-first pivot story (P1/P3): the vnc-segment target lives on
    # its OWN Docker network with NO direct route to the operators. A `pivot`
    # rascal sits on BOTH networks and offers circuit relay (--relay); the segment
    # target bootstraps to the pivot and uses --auto-relay --force-relay to reserve a
    # circuit and advertise ONLY its relayed address (the operators cannot dial its
    # segment-local IP directly, and AutoNAT — probed from inside the segment — would
    # otherwise wrongly conclude it is public and never reserve). Either operator can
    # then reach it — and drive the in-mem VNC BOF — across the boundary over the mesh.
    PIVOT_PEER=""; SEGMENT_TARGET_PEER=""
    if [ "$SEGMENT_NODE" = "1" ]; then
        echo -e "  ${C_GRAY}[seg] Creating isolated segment network ${C_CYAN}${SEGMENT_NETWORK}${C_GRAY} (no route to the operators)...${C_RESET}"
        "$DOCKER" network create "$SEGMENT_NETWORK" >/dev/null 2>&1 || true

        # Dual-homed pivot: born on the main mesh (bootstraps to alice, offers a
        # circuit relay), then also attached to the segment. It is the ONLY bridge
        # between the two networks. Fixed --port 4001 so the segment target has a
        # stable multiaddr to bootstrap against.
        echo -e "  ${C_GRAY}[seg] Starting pivot (dual-homed relay: ${NETWORK} + ${SEGMENT_NETWORK}, native linux/${ARCH})...${C_RESET}"
        # --force-relay makes the pivot assume public reachability so its circuit-v2
        # hop service starts immediately (AutoNAT cannot converge to "public" on a
        # pnet/isolated segment where too few peers dial it back — without this the
        # hop service never starts and the segment node cannot reserve a circuit).
        "$DOCKER" run -d --name pivot --network "$NETWORK" --restart unless-stopped \
            --platform "linux/${ARCH}" \
            "$img" --discovery dht --bootstrap "$boot" --relay --force-relay --port 4001 --psk "$PSK" --debug >/dev/null
        "$DOCKER" network connect "$SEGMENT_NETWORK" pivot >/dev/null 2>&1 || true
        for i in $(seq 1 30); do
            PIVOT_PEER="$("$DOCKER" logs pivot 2>&1 | sed -n 's/.*Node started: \([0-9A-Za-z]*\).*/\1/p' | head -1 || true)"
            [ -n "$PIVOT_PEER" ] && break
            sleep 1
        done
        if [ -z "$PIVOT_PEER" ]; then
            echo -e "  ${C_YELLOW}! pivot peer ID not seen — segment target cannot bootstrap; check '${DOCKER} logs pivot'${C_RESET}"
        else
            echo -e "  ${C_GREEN}✓${C_RESET} pivot up ${C_GRAY}(bridging both networks)${C_RESET} peer ${PIVOT_PEER}"
            # The segment target dials the pivot by its segment-network DNS name.
            local segboot="/dns4/pivot/tcp/4001/p2p/${PIVOT_PEER}"
            echo -e "  ${C_GRAY}[seg] Starting vnc-segment (cgo rascal + Xvfb desktop ${VNC_GEOMETRY}, segment-only, --auto-relay --force-relay via pivot)...${C_RESET}"
            "$DOCKER" run -d --name vnc-segment --network "$SEGMENT_NETWORK" --restart unless-stopped \
                --platform "linux/${ARCH}" -e "VNC_GEOMETRY=${VNC_GEOMETRY}" \
                "$(image_vnc)" --discovery dht --bootstrap "$segboot" --relay --auto-relay --force-relay --psk "$PSK" --debug >/dev/null
            for i in $(seq 1 30); do
                SEGMENT_TARGET_PEER="$("$DOCKER" logs vnc-segment 2>&1 | sed -n 's/.*Node started: \([0-9A-Za-z]*\).*/\1/p' | head -1 || true)"
                [ -n "$SEGMENT_TARGET_PEER" ] && break
                sleep 1
            done
            if [ -n "$SEGMENT_TARGET_PEER" ]; then
                echo -e "  ${C_GREEN}✓${C_RESET} vnc-segment up ${C_GRAY}(linux/${ARCH}, isolated behind pivot, in-mem VNC BOF ready)${C_RESET} peer ${SEGMENT_TARGET_PEER}"
            else
                echo -e "  ${C_YELLOW}! vnc-segment peer ID not seen yet — check '${DOCKER} logs vnc-segment'${C_RESET}"
            fi
        fi
    fi
}

# ── Launch a controller graph UI inside an operator, sign it in, bridge its port ──
# seed_engagement <container> <label> — populate the operator's encrypted store
# with the demo dossier, in-container, using the container's own MESH_PSK (so the
# store key matches what the controller will derive). No-op when SEED_ENGAGEMENT="".
seed_engagement() {
    local c="$1" label="$2"
    [ -n "$SEED_ENGAGEMENT" ] || return 0
    if "$DOCKER" exec -e MESH_PSK="$PSK" "$c" sh -c \
        'test -s /usr/local/bin/seeddemo && seeddemo -engagement "'"$SEED_ENGAGEMENT"'" >/tmp/seed.log 2>&1'; then
        echo -e "  ${C_GREEN}✓${C_RESET} ${label} store seeded with engagement ${C_CYAN}${SEED_ENGAGEMENT}${C_RESET} (ATT&CK matrix + report populated)"
    else
        echo -e "  ${C_YELLOW}!${C_RESET} ${label} engagement seed failed (matrix will be empty); check '${DOCKER} exec ${c} cat /tmp/seed.log'"
    fi
}

# start_operator_graph <container> <priv-b64> <host-port> <label>
start_operator_graph() {
    local c="$1" priv="$2" port="$3" label="$4"
    echo -e "  ${C_GRAY}[graph] Launching ${label}'s controller graph UI + sign-in inside ${c}...${C_RESET}"
    # Write the operator key to a file over STDIN (kept off the process argv, so it
    # never lands in `docker inspect`/ps), mode 600.
    printf '%s' "$priv" | "$DOCKER" exec -i "$c" sh -c 'umask 077; cat > /op.key'
    # Seed the demo engagement BEFORE the controller opens the store, so it is
    # present the moment the graph UI loads.
    seed_engagement "$c" "$label"
    # When an engagement is seeded, route the controller into it (-engagement) so the
    # matrix/report cards read the same store; otherwise fall back to ad-hoc audit.
    local engflag=""
    [ -n "$SEED_ENGAGEMENT" ] && engflag="-engagement $SEED_ENGAGEMENT"
    # Fallback REPL (stdin is a pipe, not a TTY) reads one line then blocks on `sleep
    # infinity`, holding the controller — and its graph UI — alive. The 4s pause lets
    # the controller connect to the local rascal IPC before the `sign` command runs.
    # MESH_PSK is passed explicitly (it is also on the container env from `run -e`)
    # so the controller derives the same PSK-keyed IPC socket as the daemon AND can
    # open the per-engagement encrypted store (keyderiv "store/v1").
    "$DOCKER" exec -d -e MESH_PSK="$PSK" "$c" sh -c \
        '{ sleep 4; echo "sign -path /op.key"; sleep infinity; } | controller --graph '"$engflag"' --audit /tmp/audit.jsonl > /tmp/controller.log 2>&1'

    # Same port-discovery poll as docker-live-demo.sh. The `|| true` is load-bearing
    # under `set -euo pipefail`: before the port is logged the grep matches nothing and
    # the pipeline exits non-zero, which would otherwise abort the whole script.
    local gport="" i
    for i in $(seq 1 60); do
        gport="$("$DOCKER" exec "$c" sh -c 'cat /tmp/controller.log 2>/dev/null' \
            | sed 's/\x1b\[[0-9;]*m//g' | grep -oE '127\.0\.0\.1:[0-9]+' | head -1 | cut -d: -f2 || true)"
        [ -n "$gport" ] && break
        sleep 1
    done
    if [ -z "$gport" ]; then
        echo -e "  ${C_RED}✗ ${label}'s controller graph UI did not report a port${C_RESET}"
        "$DOCKER" exec "$c" sh -c 'cat /tmp/controller.log 2>/dev/null' | tail -8 || true
        return
    fi
    "$DOCKER" exec -d "$c" sh -c \
        "socat TCP-LISTEN:${port},fork,reuseaddr TCP:127.0.0.1:${gport}"

    # Best-effort sign-in confirmation (the fallback REPL echoes "Signed in as operator").
    local signed="" j
    for j in $(seq 1 15); do
        if "$DOCKER" exec "$c" sh -c 'cat /tmp/controller.log 2>/dev/null' | grep -q "Signed in as operator"; then
            signed="yes"; break
        fi
        sleep 1
    done
    if [ -n "$signed" ]; then
        echo -e "  ${C_GREEN}✓${C_RESET} ${label} graph UI bridged (host 127.0.0.1:${port} → ${c} :${gport}) and signed in"
    else
        echo -e "  ${C_YELLOW}!${C_RESET} ${label} graph UI bridged (host 127.0.0.1:${port} → ${c} :${gport}); sign-in not yet confirmed (check '${DOCKER} exec ${c} cat /tmp/controller.log')"
    fi
}

# ── Recipe for the in-memory VNC-server BOF against the vnc-target node ──
print_vnc_recipe() {
    [ "$VNC_NODE" = "1" ] || return 0
    echo ""
    echo -e "  ${C_BOLD}${C_CYAN}🖥  In-memory VNC-server BOF (browser viewer)${C_RESET}"
    echo -e "    ${C_GRAY}From EITHER operator's UI (e.g. alice http://127.0.0.1:${PORT_A}):${C_RESET}"
    echo -e "    ${C_GRAY}1.${C_RESET} Right-click the ${C_CYAN}vnc-target${C_RESET} peer → ${C_CYAN}🖥 VNC Viewer (in-mem)${C_RESET}"
    echo -e "    ${C_GRAY}2.${C_RESET} Pick platform ${C_CYAN}${VNC_OS_TOKEN}${C_RESET} → ${C_CYAN}⚡ Open viewer${C_RESET}"
    echo -e "       ${C_GRAY}The target's Xvfb desktop (xeyes/xclock/xlogo) streams into the browser,${C_RESET}"
    echo -e "       ${C_GRAY}served from the rascal's memory — no viewer binary, nothing on disk.${C_RESET}"
    echo -e "       ${C_GRAY}Move the mouse over the viewer — xeyes tracks the XTest-injected pointer.${C_RESET}"
    [ -n "${VNC_TARGET_PEER:-}" ] && echo -e "    ${C_GRAY}CLI (bind): ${DOCKER} exec -it op-alice controller → use ${VNC_TARGET_PEER} → vncbof ${VNC_OS_TOKEN} bind 0.0.0.0 5900${C_RESET}"
    if [ "$ARCH" = "amd64" ]; then
        echo -e "  ${C_YELLOW}⚠  amd64: the ELF loader carries a documented abs-32 relocation rest-gap; arm64 is the clean path.${C_RESET}"
    fi
    echo ""
}

# ── Recipe for the VNC-server BOF against the isolated segment node (via pivot) ──
print_segment_recipe() {
    [ "$SEGMENT_NODE" = "1" ] || return 0
    echo ""
    echo -e "  ${C_BOLD}${C_CYAN}🧭 Pivot into the isolated segment (${SEGMENT_NETWORK}) → VNC the segment target${C_RESET}"
    echo -e "    ${C_GRAY}Topology: operators ─ ${NETWORK} ─ [pivot] ─ ${SEGMENT_NETWORK} ─ vnc-segment${C_RESET}"
    echo -e "    ${C_GRAY}vnc-segment has NO direct route to the operators; the pivot's circuit relay${C_RESET}"
    echo -e "    ${C_GRAY}(+ the target's --auto-relay reservation) is the only path — pure mesh (P1/P3).${C_RESET}"
    echo -e "    ${C_GRAY}From EITHER operator's UI:${C_RESET}"
    echo -e "    ${C_GRAY}1.${C_RESET} The ${C_CYAN}vnc-segment${C_RESET} peer appears in the graph even though it is off-net"
    echo -e "       ${C_GRAY}(reached via the pivot). Right-click it → ${C_CYAN}🖥 VNC Viewer (in-mem)${C_RESET}."
    echo -e "    ${C_GRAY}2.${C_RESET} Pick platform ${C_CYAN}${VNC_OS_TOKEN}${C_RESET} → ${C_CYAN}⚡ Open viewer${C_RESET} — the desktop streams back over the relayed circuit."
    [ -n "${SEGMENT_TARGET_PEER:-}" ] && echo -e "    ${C_GRAY}CLI (bind): ${DOCKER} exec -it op-alice controller → use ${SEGMENT_TARGET_PEER} → vncbof ${VNC_OS_TOKEN} bind 0.0.0.0 5900${C_RESET}"
    echo -e "  ${C_GRAY}Verify the isolation: '${DOCKER} exec vnc-segment ping -c1 op-alice' FAILS (no route),${C_RESET}"
    echo -e "  ${C_GRAY}         yet the peer is live in both operator UIs — that is the mesh doing its job.${C_RESET}"
    echo -e "  ${C_YELLOW}⚠  Honesty: a sustained VNC stream over a circuit-relay hop is subject to the relay's${C_RESET}"
    echo -e "  ${C_GRAY}         resource limits; if a hole-punched direct path is not established the frame rate${C_RESET}"
    echo -e "  ${C_GRAY}         may drop. Reachability + control are the point being demonstrated here.${C_RESET}"
    echo ""
}

do_start() {
    banner
    mkdir -p "$DEMO_DIR"
    resolve_keypairs
    show_keypair "alice" "$OPA_PUB" "$OPA_PRIV"
    show_keypair "bob"   "$OPB_PUB" "$OPB_PRIV"
    build_image
    if [ "$VNC_NODE" = "1" ] || [ "$SEGMENT_NODE" = "1" ]; then build_vnc_target_image; fi
    start_mesh
    start_operator_graph op-alice "$OPA_PRIV" "$PORT_A" "alice"
    start_operator_graph op-bob   "$OPB_PRIV" "$PORT_B" "bob"

    echo ""
    echo -e "  ${C_BOLD}${C_CYAN}💬 Two operators, one mesh${C_RESET}"
    echo -e "    ${C_GRAY}Open BOTH graph UIs and chat between them — the roster shows the OTHER${C_RESET}"
    echo -e "    ${C_GRAY}operator with a ✓ (verified handle, bound to the signing key — M1).${C_RESET}"
    echo ""
    echo -e "  ${C_CYAN}alice UI${C_RESET}   http://127.0.0.1:${PORT_A}"
    echo -e "  ${C_CYAN}bob UI  ${C_RESET}   http://127.0.0.1:${PORT_B}"
    if [ -n "$SEED_ENGAGEMENT" ]; then
        echo -e "  ${C_CYAN}Engagement${C_RESET} ${SEED_ENGAGEMENT} (seeded) — open ${C_CYAN}Engagement ▾ → 🗺️ ATT&CK Matrix${C_RESET} to see performed/planned/intel coverage"
        echo -e "  ${C_GRAY}           view switch (single-active): ${C_RESET}Focused${C_GRAY} (default, executed only) · ${C_RESET}Coverage${C_GRAY} · ${C_RESET}All framework TTPs${C_GRAY} · ${C_RESET}Live Navigator${C_GRAY} (opt-in, phone-home).${C_RESET}"
    fi
    echo -e "  ${C_CYAN}Nodes${C_RESET}      alice + bob + ${NODES}×linux/${ARCH} relay rascals (all native, PSK-private)"
    echo -e "  ${C_GRAY}           the rascals relay the operator-chat topic but cannot read it (H2 group-sealed).${C_RESET}"
    [ "$VNC_NODE" = "1" ] && echo -e "  ${C_GRAY}           + 1×vnc-target (cgo rascal + Xvfb desktop, in-mem VNC BOF)${C_RESET}"
    [ "$SEGMENT_NODE" = "1" ] && echo -e "  ${C_GRAY}           + isolated ${SEGMENT_NETWORK}: 1×pivot (dual-homed relay) + 1×vnc-segment (cgo rascal + Xvfb, VNC BOF, --auto-relay)${C_RESET}"
    print_vnc_recipe
    print_segment_recipe
    echo -e "  ${C_GRAY}Stop with:${C_RESET} $0 stop"
    echo ""
}

do_stop() {
    banner
    echo -e "  ${C_GRAY}Tearing down containers + networks...${C_RESET}"
    teardown
    "$DOCKER" network rm "$NETWORK" >/dev/null 2>&1 || true
    "$DOCKER" network rm "$SEGMENT_NETWORK" >/dev/null 2>&1 || true
    echo -e "  ${C_RED}✗${C_RESET} demo stopped"
    echo ""
}

do_status() {
    banner
    "$DOCKER" ps --filter "name=op-alice" --filter "name=op-bob" --filter "name=vnc-target" \
        --filter "name=pivot" --filter "name=vnc-segment" --filter "name=rascal-" \
        --format "  {{.Names}}\t{{.Status}}\t{{.Ports}}" 2>/dev/null || echo "  (none running)"
    echo ""
    if [ -f "$KEY_ENV" ]; then
        echo -e "  ${C_GRAY}Operator keys (cached):${C_RESET} $KEY_ENV"
    fi
    echo ""
}

# Re-print the cached operator keypairs (handy for pasting into a sign-in elsewhere).
do_keys() {
    [ -f "$KEY_ENV" ] || { echo "no cached keys at $KEY_ENV — run 'start' first" >&2; exit 1; }
    # shellcheck disable=SC1090
    . "$KEY_ENV"
    banner
    show_keypair "alice" "$OPA_PUB" "$OPA_PRIV"
    show_keypair "bob"   "$OPB_PUB" "$OPB_PRIV"
}

case "${1:-start}" in
    start)  do_start ;;
    stop)   do_stop ;;
    status) do_status ;;
    keys)   do_keys ;;
    *) echo "Usage: $0 [start|stop|status|keys]"; exit 1 ;;
esac
