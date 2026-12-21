#!/usr/bin/env bash
# ──────────────────────────────────────────────────────────────────────────
#  docker-live-demo.sh — Full Raccoon's Den live demo on Docker
#
#  Brings up an operator node (rascal + controller graph UI + socat) plus N
#  rascal peers on a shared network, using DHT bootstrap discovery (no mDNS —
#  multicast is unreliable inside Docker).
#
#  On every start it generates a fresh Ed25519 operator signing keypair, bakes
#  the PUBLIC key into the rascal/controller binaries (runtime
#  morphing), and DISPLAYS the keypair + a ready-to-paste `morph verify`
#  command so the morph demo keeps working without relying on any key baked
#  into source.
#
#  Usage:
#     ./demos/live-mesh/docker-live-demo.sh [start|stop|status|sign]
#
#  Env overrides:
#     DOCKER=/opt/homebrew/bin/docker   # bypass a `docker`→`sudo docker` alias
#     NODES=4                           # number of rascal peers (default 4)
#     AMD64_NODES=2                     # how many of NODES run linux/amd64 rather
#                                       #   than the host arch (default 2). Lets you
#                                       #   test NATIVE linux/amd64 BOFs on an ARM
#                                       #   host. On a non-amd64 host these rascals
#                                       #   run under Docker's amd64 emulation
#                                       #   (Rosetta/qemu) — a preflight verifies
#                                       #   the Go runtime survives it and, if not
#                                       #   (old qemu → "inconsistent mutex state"),
#                                       #   falls back to all-native with a warning.
#                                       #   Set 0 to disable. Ignored when the host
#                                       #   is already amd64 (then all nodes are).
#     PORT=8666                         # host port published for the graph UI
#     MORPH_PUB=... MORPH_PRIV=...      # reuse a fixed keypair instead of gen
#     BUSYBOF=1                         # build rascal WITH cgo + embed BusyBOF
#                                       #   .o objects so `busybof` works in the
#                                       #   demo. Auto-picks a cgo cross-compiler:
#                                       #   native GNU cross-gcc (aarch64-/
#                                       #   x86_64-linux-gnu-gcc), plain gcc on a
#                                       #   native amd64 host, else `zig cc` — so
#                                       #   no GNU toolchain is required (e.g. on
#                                       #   macOS with just zig). Clones the
#                                       #   external BusyBOF repo. Falls back to
#                                       #   the static build (with a warning) if
#                                       #   none of those / the objects are missing.
#                                       #   Uses a glibc (debian) base image in
#                                       #   this mode instead of static/alpine.
#     VNC_NODE=1                        # add ONE extra `vnc-target` node: a cgo
#                                       #   rascal (ELF BOF loader present) on a
#                                       #   glibc/debian base running a headless
#                                       #   Xvfb desktop (xeyes/xclock/xlogo), so
#                                       #   the in-memory VNC-server BOF has a real
#                                       #   X session to capture + inject into.
#                                       #   Analogous to demos/vnc-bof/vnc-bof-demo.sh's
#                                       #   target, but folded into this mesh. Runs
#                                       #   NATIVELY on the host arch (arm64 is the
#                                       #   clean loader path). Needs a cgo cross-
#                                       #   compiler (aarch64-/x86_64-linux-gnu-gcc
#                                       #   or zig); if none is found the VNC node
#                                       #   is skipped with a warning (the rest of
#                                       #   the demo still comes up).
#     VNC_GEOMETRY=1280x800x24          # Xvfb screen geometry on the vnc-target.
# ──────────────────────────────────────────────────────────────────────────
set -euo pipefail

DOCKER="${DOCKER:-docker}"
NODES="${NODES:-4}"
NETWORK="${NETWORK:-raccoon-mesh}"
IMAGE_REPO="${IMAGE_REPO:-raccoon-demo}"
BUSYBOF="${BUSYBOF:-0}"
VNC_NODE="${VNC_NODE:-0}"
VNC_GEOMETRY="${VNC_GEOMETRY:-1280x800x24}"
# The operator + the default rascals build for the host/daemon architecture so
# they run NATIVELY. A foreign arch runs the Go binaries under emulation; older
# qemu-user crashes the runtime with "fatal error: sync: inconsistent mutex
# state", while Docker Desktop's Rosetta backend runs it cleanly. AMD64_NODES
# (see below) opts a subset of rascals into linux/amd64 for native-amd64 BOF
# testing, guarded by a runtime preflight. Override the host arch with ARCH=amd64
# only if your daemon is amd64. Accepts amd64/arm64 (or uname's x86_64/aarch64).
_host_arch="$(uname -m)"
case "${ARCH:-$_host_arch}" in
    x86_64|amd64)  ARCH=amd64 ;;
    aarch64|arm64) ARCH=arm64 ;;
    *) echo "unsupported ARCH '${ARCH:-$_host_arch}' (want amd64|arm64)" >&2; exit 1 ;;
esac
HOST_ARCH="$ARCH"   # operator + primary rascals run natively on this arch
# Platform token the VNC Viewer card / vncbof command expects for the host arch.
[ "$HOST_ARCH" = "arm64" ] && VNC_OS_TOKEN="linux-arm64" || VNC_OS_TOKEN="linux"

# How many of NODES run linux/amd64 instead of HOST_ARCH (clamped to NODES).
# Moot when the host is already amd64 (every node is amd64 then).
AMD64_NODES="${AMD64_NODES:-2}"
case "$AMD64_NODES" in ''|*[!0-9]*) echo "AMD64_NODES must be an integer" >&2; exit 1 ;; esac
[ "$AMD64_NODES" -gt "$NODES" ] && AMD64_NODES="$NODES"
PORT="${PORT:-8666}"
# One PSK for the whole mesh: rascal uses $MESH_PSK both as the libp2p pnet
# swarm key and for PSK-derived topics/rendezvous, and the controller uses it
# for the encrypted store. Every container MUST get the same value — an
# operator with PSK and peers without cannot complete the libp2p handshake
# ("failed to negotiate security protocol: incoming message was too large").
MESH_PSK="${MESH_PSK:-demo-mesh-psk-for-store-encryption-32b}"
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
DEMO_DIR="$ROOT/bin/docker-demo"
KEY_ENV="$DEMO_DIR/demo-key.env"
SIGN_PKG="internal/sync-mesh/pkg/signing"
cd "$ROOT"

C_GRAY='\033[90m'; C_CYAN='\033[36m'; C_GREEN='\033[32m'; C_YELLOW='\033[33m'
C_RED='\033[31m'; C_BOLD='\033[1m'; C_RESET='\033[0m'

banner() {
    echo ""
    echo -e "  ${C_GRAY}╔══════════════════════════════════════════════╗${C_RESET}"
    echo -e "  ${C_GRAY}║  ${C_CYAN}RACCOON'S DEN${C_GRAY}  ·  ${C_YELLOW}Live Demo (operator + ${NODES})${C_GRAY}   ║${C_RESET}"
    echo -e "  ${C_GRAY}╚══════════════════════════════════════════════╝${C_RESET}"
    echo ""
}

# ── Resolve the signing keypair: env override, cached, or freshly generated ──
resolve_keypair() {
    if [ -n "${MORPH_PUB:-}" ] && [ -n "${MORPH_PRIV:-}" ]; then
        PUB="$MORPH_PUB"; PRIV="$MORPH_PRIV"
        echo -e "  ${C_GRAY}Using keypair from environment.${C_RESET}"
        return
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
    echo -e "  ${C_BOLD}${C_CYAN}🔑 Operator Signing Keypair (morph + web-UI login)${C_RESET}"
    echo -e "    ${C_GRAY}│${C_RESET} ${C_CYAN}Public  ${C_RESET}(baked into binaries)  ${PUB}"
    echo -e "    ${C_GRAY}│${C_RESET} ${C_CYAN}Private ${C_RESET}(operator secret)      ${PRIV}"
    echo -e "    ${C_GRAY}│ the demo auto-signs the graph UI in with this key; it is ALSO your${C_RESET}"
    echo -e "    ${C_GRAY}│ web-UI / REPL login — paste it into the UI's sign-in (or 'sign <b64>')${C_RESET}"
    echo -e "    ${C_GRAY}└ keep it safe — anyone holding it can sign morph variants and sign in${C_RESET}"
    echo ""
}

# Image tag for a given arch (each arch gets its own image so a mixed-arch mesh
# can pull the right binary per rascal).
image_for_arch() { echo "${IMAGE_REPO}:$1"; }

# ── Optionally build the BusyBOF .o objects for a cgo-enabled rascal ─────────
# Takes the target arch and sets the globals CGO / CC / BASE_IMAGE. On any problem
# it warns and reverts to the static build so the demo never hard-fails just
# because BusyBOF is missing for that arch.
prepare_busybof() {
    local arch="$1"
    CGO=0; CC=""; BASE_IMAGE="alpine"
    [ "$BUSYBOF" = "1" ] || return 0

    # Pick a cgo-capable cross compiler and the matching build-busybof backend.
    # The same CC drives both the BOF object build and the host-side cgo `go build`,
    # so it must produce linux/<arch> code: native GNU cross-gcc, else `zig cc`.
    local flag cc gnu bbflag
    if [ "$arch" = "arm64" ]; then flag="--arm64"; gnu="aarch64-linux-gnu-gcc"
    else                            flag="--x64";   gnu="x86_64-linux-gnu-gcc"; fi
    if command -v "$gnu" >/dev/null 2>&1; then
        cc="$gnu"; bbflag="--native"
    elif [ "$arch" = "amd64" ] && [ "$HOST_ARCH" = "amd64" ] && command -v gcc >/dev/null 2>&1; then
        # Native amd64 host can build linux/amd64 ELF with plain gcc.
        cc="gcc"; bbflag="--native"
    elif command -v zig >/dev/null 2>&1; then
        # zig cc is a drop-in clang cross-compiler for both the .o objects and cgo.
        if [ "$arch" = "arm64" ]; then cc="zig cc -target aarch64-linux-gnu"
        else                            cc="zig cc -target x86_64-linux-gnu"; fi
        bbflag="--zig"
    else
        echo -e "  ${C_YELLOW}[busybof/${arch}] no cgo cross-compiler (${gnu} / zig) found — skipping BusyBOF for ${arch}, falling back to the static build.${C_RESET}"
        echo -e "  ${C_GRAY}          install one: apt install gcc-x86-64-linux-gnu gcc-aarch64-linux-gnu, or brew install zig.${C_RESET}"
        return 0
    fi

    echo -e "  ${C_GRAY}[busybof/${arch}] Building BOF objects via scripts/build/build-busybof.sh ${flag} ${bbflag} (CC=${cc})...${C_RESET}"
    if ! CC_AARCH64="$cc" CC_X64="$cc" bash "$ROOT/scripts/build/build-busybof.sh" "$flag" "$bbflag" >/dev/null 2>&1; then
        echo -e "  ${C_YELLOW}[busybof/${arch}] build-busybof.sh failed (network/toolchain?) — falling back to the static build.${C_RESET}"
        return 0
    fi
    # Confirm at least one object actually landed for this arch.
    local dir; [ "$arch" = "arm64" ] && dir="arm64" || dir="x64"
    if ! ls "$ROOT/pkg/bof/busybof/bofs/$dir/"*.o >/dev/null 2>&1; then
        echo -e "  ${C_YELLOW}[busybof/${arch}] no .o objects produced for ${dir} — falling back to the static build.${C_RESET}"
        return 0
    fi

    CGO=1; CC="$cc"; BASE_IMAGE="debian"
    echo -e "  ${C_GREEN}✓${C_RESET} BusyBOF objects ready — building ${arch} rascal with cgo (CC=${cc}, glibc/debian base)"
}

# ── Cross-compile rascal + controller for one arch and build its image ──
# Per-arch binaries land under $DEMO_DIR/<arch>/ so a mixed-arch mesh keeps both.
build_image_for_arch() {
    local arch="$1"
    local outdir="$DEMO_DIR/$arch"
    local img; img="$(image_for_arch "$arch")"
    mkdir -p "$outdir"
    prepare_busybof "$arch"
    echo -e "  ${C_GRAY}[build] Cross-compiling rascal + controller (linux/${arch}) with baked pubkey...${C_RESET}"
    local ld="-s -w -X ${SIGN_PKG}.publicKeyB64=${PUB}"
    # rascal: cgo when BusyBOF is enabled (needed for the ELF loader), else static.
    # controller never needs the loader → always the static, portable build.
    if [ "$CGO" = "1" ]; then
        CGO_ENABLED=1 CC="$CC" GOOS=linux GOARCH="$arch" go build -trimpath -ldflags "$ld" -o "$outdir/rascal" ./rascal/
    else
        CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -trimpath -ldflags "$ld" -o "$outdir/rascal" ./rascal/
    fi
    CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -trimpath -ldflags "$ld" -o "$outdir/controller" ./controller/
    echo -e "  ${C_GREEN}✓${C_RESET} ${arch} binaries ready"

    # cgo rascal links glibc dynamically → needs a glibc base (debian), not musl/alpine.
    if [ "$BASE_IMAGE" = "debian" ]; then
        cat > "$outdir/Dockerfile" <<'DOCKERFILE'
FROM debian:stable-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates socat \
    && rm -rf /var/lib/apt/lists/*
COPY rascal /usr/local/bin/rascal
COPY controller /usr/local/bin/controller
RUN chmod +x /usr/local/bin/rascal /usr/local/bin/controller
ENTRYPOINT ["rascal"]
DOCKERFILE
    else
        cat > "$outdir/Dockerfile" <<'DOCKERFILE'
FROM alpine:3.20
RUN apk add --no-cache ca-certificates socat chromium
ENV CHROME_BIN=/usr/bin/chromium-browser
ENV CHROMIUM_FLAGS="--no-sandbox --headless --disable-gpu"
COPY rascal /usr/local/bin/rascal
COPY controller /usr/local/bin/controller
RUN chmod +x /usr/local/bin/rascal /usr/local/bin/controller
ENTRYPOINT ["rascal"]
DOCKERFILE
    fi
    echo -e "  ${C_GRAY}[build] Building image ${img} (linux/${arch}, ${BASE_IMAGE} base)...${C_RESET}"
    # A native build uses the classic builder (always available). A cross-arch
    # build (foreign platform with RUN steps) needs BuildKit/buildx — the classic
    # builder can't rebase COPY/RUN layers onto a foreign base. Callers only reach
    # the foreign branch after have_buildx has been confirmed.
    if [ "$arch" = "$HOST_ARCH" ]; then
        "$DOCKER" build -q --platform "linux/${arch}" -t "$img" "$outdir" >/dev/null
    else
        "$DOCKER" buildx build --load --quiet --platform "linux/${arch}" -t "$img" "$outdir" >/dev/null
    fi
    echo -e "  ${C_GREEN}✓${C_RESET} ${arch} image built"
}

# have_buildx reports whether the Docker CLI has a working buildx plugin, which
# is required to cross-build a foreign-arch image on this host.
have_buildx() { "$DOCKER" buildx version >/dev/null 2>&1; }

# ── VNC target: a cgo rascal + a headless X desktop for the in-mem VNC BOF ──
# Image tag (host arch only — the vnc-target always runs natively so its Xvfb +
# rascal don't pay the emulation tax, and arm64 is the clean ELF-loader path).
image_vnc() { echo "${IMAGE_REPO}:vnc-${HOST_ARCH}"; }

# Pick a cgo cross-compiler that emits linux/HOST_ARCH code, exactly like
# vnc-bof-demo.sh's resolve_cc / prepare_busybof. Sets VNC_CC on success; returns
# non-zero if none is available (caller then disables the VNC node — the ELF BOF
# loader is `linux && cgo`, so there is NO static fallback that can load it).
resolve_vnc_cc() {
    [ -n "${VNC_CC:-}" ] && return 0
    local gnu
    [ "$HOST_ARCH" = "arm64" ] && gnu="aarch64-linux-gnu-gcc" || gnu="x86_64-linux-gnu-gcc"
    if command -v "$gnu" >/dev/null 2>&1; then
        VNC_CC="$gnu"
    elif [ "$HOST_ARCH" = "amd64" ] && command -v gcc >/dev/null 2>&1; then
        VNC_CC="gcc"
    elif command -v zig >/dev/null 2>&1; then
        [ "$HOST_ARCH" = "arm64" ] && VNC_CC="zig cc -target aarch64-linux-gnu" \
                                   || VNC_CC="zig cc -target x86_64-linux-gnu"
    else
        return 1
    fi
    return 0
}

# Build the vnc-target image: a cgo rascal (glibc/debian) plus Xvfb + a few
# font-free X clients (xeyes/xclock/xlogo) so moving the mouse in the browser
# viewer visibly proves XTest input injection. On any toolchain/build problem it
# warns and disables VNC_NODE so the rest of the mesh still comes up.
build_vnc_target_image() {
    local outdir="$DEMO_DIR/vnc-${HOST_ARCH}"
    local img; img="$(image_vnc)"
    mkdir -p "$outdir"
    if ! resolve_vnc_cc; then
        echo -e "  ${C_YELLOW}[vnc] no cgo cross-compiler for linux/${HOST_ARCH} (aarch64-/x86_64-linux-gnu-gcc or zig) — disabling the VNC node.${C_RESET}"
        echo -e "  ${C_GRAY}      The in-memory VNC BOF rides the cgo ELF loader; a static rascal can't load it.${C_RESET}"
        echo -e "  ${C_GRAY}      install one: apt install gcc-aarch64-linux-gnu gcc-x86-64-linux-gnu, or brew install zig.${C_RESET}"
        VNC_NODE=0; return 0
    fi
    echo -e "  ${C_GRAY}[vnc] Cross-compiling cgo rascal (linux/${HOST_ARCH}, ELF BOF loader present, CC=${VNC_CC})...${C_RESET}"
    local ld="-s -w -X ${SIGN_PKG}.publicKeyB64=${PUB}"
    if ! CGO_ENABLED=1 CC="$VNC_CC" GOOS=linux GOARCH="$HOST_ARCH" \
        go build -trimpath -ldflags "$ld" -o "$outdir/rascal" ./rascal/ 2>/dev/null; then
        echo -e "  ${C_YELLOW}[vnc] cgo rascal build failed (toolchain?) — disabling the VNC node.${C_RESET}"
        VNC_NODE=0; return 0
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

    # Start Xvfb + some visible GUI apps, then exec the rascal (inheriting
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

    echo -e "  ${C_GRAY}[vnc] Building vnc-target image ${img} (linux/${HOST_ARCH}, debian/glibc + Xvfb desktop)...${C_RESET}"
    # Always native (host arch) → the classic builder suffices, no buildx needed.
    "$DOCKER" build -q --platform "linux/${HOST_ARCH}" -t "$img" "$outdir" >/dev/null
    echo -e "  ${C_GREEN}✓${C_RESET} vnc-target image built"
}

# ── Build every image the mesh needs: always HOST_ARCH; add amd64 when a subset
#    of rascals is opted into it on a non-amd64 host (else amd64==host image). ──
build_binaries() {
    build_image_for_arch "$HOST_ARCH"
    if [ "$AMD64_NODES" -gt 0 ] && [ "$HOST_ARCH" != "amd64" ]; then
        # Cross-building a linux/amd64 image on a non-amd64 host needs buildx.
        if ! have_buildx; then
            echo -e "  ${C_YELLOW}[amd64] docker buildx not available — cannot cross-build a linux/amd64 image on a ${HOST_ARCH} host.${C_RESET}"
            echo -e "  ${C_GRAY}         Install the buildx plugin (Docker Desktop bundles it; homebrew: 'brew install docker-buildx')${C_RESET}"
            echo -e "  ${C_GRAY}         to run native-amd64 rascals, or set AMD64_NODES=0. Falling back to all-${HOST_ARCH}.${C_RESET}"
            AMD64_NODES=0
        elif ! build_image_for_arch "amd64"; then
            echo -e "  ${C_YELLOW}[amd64] image build failed — falling back to all-${HOST_ARCH}.${C_RESET}"
            AMD64_NODES=0
        else
            smoke_test_amd64
        fi
    fi
    # An `&&` one-liner here is a `set -e` trap: when VNC is off it evaluates to
    # false, and as the function's LAST command that non-zero return aborts the
    # whole start (arm64 + no-buildx + VNC off = the default path). Use an `if`.
    if [ "$VNC_NODE" = "1" ]; then
        build_vnc_target_image
    fi
}

# ── Preflight: verify the Go runtime survives amd64 emulation on this host ──
# Older qemu-user emulation crashes the Go scheduler ("fatal error: sync:
# inconsistent mutex state") on startup; Docker Desktop's Rosetta runs it fine.
# We briefly start a real amd64 rascal and, if it dies with that signature, fall
# back to an all-native mesh (AMD64_NODES=0) with an actionable warning instead
# of shipping a mesh of crash-looping containers.
smoke_test_amd64() {
    [ "$HOST_ARCH" = "amd64" ] && return 0
    echo -e "  ${C_GRAY}[preflight] Verifying the Go runtime survives amd64 emulation...${C_RESET}"
    local img cid out; img="$(image_for_arch amd64)"
    cid="$("$DOCKER" run -d --platform linux/amd64 "$img" --discovery dht --debug 2>/dev/null || true)"
    if [ -z "$cid" ]; then
        echo -e "  ${C_YELLOW}[preflight] could not start an amd64 container — falling back to all-${HOST_ARCH}.${C_RESET}"
        AMD64_NODES=0; return 0
    fi
    sleep 4
    out="$("$DOCKER" logs "$cid" 2>&1 || true)"
    "$DOCKER" rm -f "$cid" >/dev/null 2>&1 || true
    if echo "$out" | grep -q "inconsistent mutex state"; then
        echo -e "  ${C_YELLOW}[preflight] amd64 emulation crashes the Go runtime (qemu too old).${C_RESET}"
        echo -e "  ${C_GRAY}          Enable Docker Desktop → Settings → General → 'Use Rosetta', or install a${C_RESET}"
        echo -e "  ${C_GRAY}          newer qemu-user-static, or set AMD64_NODES=0. Falling back to all-${HOST_ARCH}.${C_RESET}"
        AMD64_NODES=0; return 0
    fi
    echo -e "  ${C_GREEN}✓${C_RESET} amd64 emulation runs the runtime cleanly"
}

teardown() {
    for c in operator vnc-target $(seq -f "rascal-%g" 1 "$NODES"); do
        "$DOCKER" rm -f "$c" >/dev/null 2>&1 || true
    done
}

start_mesh() {
    teardown
    "$DOCKER" network create "$NETWORK" >/dev/null 2>&1 || true

    local op_img; op_img="$(image_for_arch "$HOST_ARCH")"
    echo -e "  ${C_GRAY}[mesh] Starting operator (native linux/${HOST_ARCH}, DHT bootstrap, fixed identity)...${C_RESET}"
    "$DOCKER" run -d --name operator --network "$NETWORK" --restart unless-stopped \
        --platform "linux/${HOST_ARCH}" \
        -p "127.0.0.1:${PORT}:${PORT}" \
        -e "MESH_PSK=${MESH_PSK}" \
        "$op_img" --discovery dht --port 4001 --identity /identity.key --relay --debug >/dev/null

    # Wait for the operator to announce its peer ID.
    local peerid="" i
    for i in $(seq 1 30); do
        peerid="$("$DOCKER" logs operator 2>&1 | sed -n 's/.*Node started: \([0-9A-Za-z]*\).*/\1/p' | head -1)"
        [ -n "$peerid" ] && break
        sleep 1
    done
    if [ -z "$peerid" ]; then
        echo -e "  ${C_RED}✗ operator failed to start — logs:${C_RESET}"
        "$DOCKER" logs operator 2>&1 | tail -8
        exit 1
    fi
    echo -e "  ${C_GREEN}✓${C_RESET} operator peer ID: ${peerid}"

    local boot="/dns4/operator/tcp/4001/p2p/${peerid}"
    if [ "$AMD64_NODES" -gt 0 ] && [ "$HOST_ARCH" != "amd64" ]; then
        echo -e "  ${C_GRAY}[mesh] Starting ${NODES} rascal peers (${AMD64_NODES}×linux/amd64 emulated, $((NODES-AMD64_NODES))×native linux/${HOST_ARCH})...${C_RESET}"
    else
        echo -e "  ${C_GRAY}[mesh] Starting ${NODES} rascal peers (native linux/${HOST_ARCH}, bootstrap → operator)...${C_RESET}"
    fi
    for i in $(seq 1 "$NODES"); do
        # The first AMD64_NODES rascals run linux/amd64 (for native-amd64 BOF
        # testing); the rest run the host arch natively.
        local rarch="$HOST_ARCH"
        [ "$i" -le "$AMD64_NODES" ] && rarch="amd64"
        local rimg; rimg="$(image_for_arch "$rarch")"
        "$DOCKER" run -d --name "rascal-$i" --network "$NETWORK" --restart unless-stopped \
            --platform "linux/${rarch}" \
            -e "MESH_PSK=${MESH_PSK}" \
            "$rimg" --discovery dht --bootstrap "$boot" --relay --debug >/dev/null
        if [ "$rarch" = "amd64" ] && [ "$HOST_ARCH" != "amd64" ]; then
            echo -e "  ${C_GREEN}✓${C_RESET} rascal-$i up ${C_YELLOW}(linux/amd64, emulated)${C_RESET}"
        else
            echo -e "  ${C_GREEN}✓${C_RESET} rascal-$i up ${C_GRAY}(linux/${rarch})${C_RESET}"
        fi
    done

    # The VNC-test node: a cgo rascal carrying a live Xvfb desktop, so the
    # in-memory VNC-server BOF has something real to capture + inject into.
    VNC_TARGET_PEER=""
    if [ "$VNC_NODE" = "1" ]; then
        echo -e "  ${C_GRAY}[mesh] Starting vnc-target (cgo rascal + Xvfb desktop ${VNC_GEOMETRY}, native linux/${HOST_ARCH})...${C_RESET}"
        "$DOCKER" run -d --name vnc-target --network "$NETWORK" --restart unless-stopped \
            --platform "linux/${HOST_ARCH}" -e "VNC_GEOMETRY=${VNC_GEOMETRY}" \
            -e "MESH_PSK=${MESH_PSK}" \
            "$(image_vnc)" --discovery dht --bootstrap "$boot" --relay --debug >/dev/null
        for i in $(seq 1 30); do
            VNC_TARGET_PEER="$("$DOCKER" logs vnc-target 2>&1 | sed -n 's/.*Node started: \([0-9A-Za-z]*\).*/\1/p' | head -1 || true)"
            [ -n "$VNC_TARGET_PEER" ] && break
            sleep 1
        done
        if [ -n "$VNC_TARGET_PEER" ]; then
            echo -e "  ${C_GREEN}✓${C_RESET} vnc-target up ${C_GRAY}(linux/${HOST_ARCH}, in-mem VNC BOF ready)${C_RESET} peer ${VNC_TARGET_PEER}"
        else
            echo -e "  ${C_YELLOW}! vnc-target peer ID not seen yet — check '${DOCKER} logs vnc-target'${C_RESET}"
        fi
    fi
}

start_graph() {
    echo -e "  ${C_GRAY}[graph] Launching controller graph UI + auto sign-in + socat inside operator...${C_RESET}"
    # Write the operator private key to a file over STDIN (kept off the process
    # argv, so it never lands in `docker inspect`/ps), mode 600. This is the SAME
    # key whose public half is baked into the binaries (signing.publicKeyB64), so
    # signing in here authenticates the whole controller — REPL and graph UI alike.
    printf '%s' "$PRIV" | "$DOCKER" exec -i operator sh -c 'umask 077; cat > /op.key'
    # The 4s pause lets the controller attach to the local rascal IPC before the
    # `sign` command runs; then `sleep infinity` holds the REPL's stdin open so the
    # controller (and its web server) stays alive and signed in.
    "$DOCKER" exec -d operator sh -c \
        '{ sleep 4; echo "sign -path /op.key"; sleep infinity; } | controller --graph --audit /tmp/audit.jsonl > /tmp/controller.log 2>&1'
    # The controller must first connect to the local rascal IPC before it prints
    # the graph URL; under foreign-arch emulation this can take a while, so allow
    # a generous window.
    #
    # The `|| true` is load-bearing: this runs under `set -euo pipefail`, and on
    # every poll iteration BEFORE the port is logged the grep matches nothing and
    # the pipeline exits non-zero — without the guard `set -e` would abort the
    # whole script here (socat never starts, UI never bridged).
    local gport="" i
    for i in $(seq 1 60); do
        gport="$("$DOCKER" exec operator sh -c 'cat /tmp/controller.log 2>/dev/null' \
            | sed 's/\x1b\[[0-9;]*m//g' | grep -oE '127\.0\.0\.1:[0-9]+' | head -1 | cut -d: -f2 || true)"
        [ -n "$gport" ] && break
        sleep 1
    done
    if [ -z "$gport" ]; then
        echo -e "  ${C_RED}✗ controller graph UI did not report a port${C_RESET}"
        "$DOCKER" exec operator sh -c 'cat /tmp/controller.log 2>/dev/null' | tail -8 || true
        return
    fi
    "$DOCKER" exec -d operator sh -c \
        "socat TCP-LISTEN:${PORT},fork,reuseaddr TCP:127.0.0.1:${gport}"
    echo -e "  ${C_GREEN}✓${C_RESET} graph UI bridged: host 127.0.0.1:${PORT} → operator :${gport}"
    # Best-effort sign-in confirmation (the fallback REPL echoes "Signed in as operator").
    local signed="" j
    for j in $(seq 1 15); do
        if "$DOCKER" exec operator sh -c 'cat /tmp/controller.log 2>/dev/null' | grep -q "Signed in as operator"; then
            signed="yes"; break
        fi
        sleep 1
    done
    if [ -n "$signed" ]; then
        echo -e "  ${C_GREEN}✓${C_RESET} signed in as operator — the graph UI is authenticated (OpSec-gated actions unlocked)"
    else
        echo -e "  ${C_YELLOW}!${C_RESET} sign-in not yet confirmed — check '${DOCKER} exec operator cat /tmp/controller.log', or paste the private key above into the UI's sign-in"
    fi
    # Auto-create a "demo" engagement so the encrypted store (and store-gated
    # features like Recon API keys, findings, the Login Clone engagement-write
    # path) work out of the box. wget is alpine-native; the request goes to the
    # controller's INTERNAL port inside the container (NOT the socat bridge).
    sleep 2
    "$DOCKER" exec operator sh -c \
        "wget -q -O /dev/null --post-data='{\"name\":\"demo\"}' --header='Content-Type: application/json' http://127.0.0.1:${gport}/api/engagement/new 2>/dev/null" || true
}

# ── Sign the deployed rascal binary and print a ready morph command ──
print_morph_recipe() {
    local out sig sha
    out="$("$DEMO_DIR/morphkey" sign "$DEMO_DIR/$HOST_ARCH/rascal" "$PRIV")"
    sig="$(echo "$out" | awk '/^SIG/{print $2}')"
    sha="$(echo "$out" | awk '/^SHA256/{print $2}')"
    echo ""
    echo -e "  ${C_BOLD}${C_CYAN}🔁 Try morph against a peer${C_RESET}"
    echo -e "    ${C_GRAY}The deployed /usr/local/bin/rascal is signed by the generated key.${C_RESET}"
    echo -e "    ${C_GRAY}sha256=${sha}${C_RESET}"
    echo ""
    echo -e "    ${C_GRAY}# open the interactive controller in the operator:${C_RESET}"
    echo -e "    ${DOCKER} exec -it operator controller"
    echo -e "    ${C_GRAY}# then, in the REPL (pick a peer id from 'peers'):${C_RESET}"
    echo -e "    use <peer-id>"
    echo -e "    morph verify /usr/local/bin/rascal ${sig}"
    echo ""
}

# ── Recipe for the in-memory VNC-server BOF against the vnc-target node ──
print_vnc_recipe() {
    [ "$VNC_NODE" = "1" ] || return 0
    echo ""
    echo -e "  ${C_BOLD}${C_CYAN}🖥  In-memory VNC-server BOF (browser viewer)${C_RESET}"
    echo -e "    ${C_GRAY}1.${C_RESET} Open ${C_CYAN}http://127.0.0.1:${PORT}${C_RESET}"
    echo -e "    ${C_GRAY}2.${C_RESET} Right-click the ${C_CYAN}vnc-target${C_RESET} peer → ${C_CYAN}🖥 VNC Viewer (in-mem)${C_RESET}"
    echo -e "    ${C_GRAY}3.${C_RESET} Pick platform ${C_CYAN}${VNC_OS_TOKEN}${C_RESET} → ${C_CYAN}⚡ Open viewer${C_RESET}"
    echo -e "       ${C_GRAY}The target's Xvfb desktop (xeyes/xclock/xlogo) streams into the browser,${C_RESET}"
    echo -e "       ${C_GRAY}served entirely from the rascal's memory — no viewer binary, nothing on disk.${C_RESET}"
    echo -e "       ${C_GRAY}Move the mouse over the viewer — xeyes tracks the XTest-injected pointer.${C_RESET}"
    echo ""
    echo -e "    ${C_GRAY}CLI alternative (bind mode) from the operator REPL:${C_RESET}"
    echo -e "    ${DOCKER} exec -it operator controller"
    [ -n "${VNC_TARGET_PEER:-}" ] && echo -e "    use ${VNC_TARGET_PEER}" || echo -e "    use <vnc-target-peer-id>   ${C_GRAY}# see 'peers'${C_RESET}"
    echo -e "    vncbof ${VNC_OS_TOKEN} bind 0.0.0.0 5900   ${C_GRAY}# then attach any VNC viewer inside the ${NETWORK} net${C_RESET}"
    echo ""
    if [ "$HOST_ARCH" = "amd64" ]; then
        echo -e "  ${C_YELLOW}⚠  amd64 host: the ELF loader carries a documented abs-32 relocation rest-gap;${C_RESET}"
        echo -e "  ${C_GRAY}    arm64 is the clean reference path for this BOF.${C_RESET}"
        echo ""
    fi
}

do_start() {
    banner
    mkdir -p "$DEMO_DIR"
    resolve_keypair
    show_keypair
    build_binaries
    start_mesh
    start_graph
    print_morph_recipe
    echo -e "  ${C_CYAN}Graph UI${C_RESET}   http://127.0.0.1:${PORT}"
    echo -e "  ${C_CYAN}Topology${C_RESET}   http://127.0.0.1:${PORT}/topology"
    if [ "$AMD64_NODES" -gt 0 ] && [ "$HOST_ARCH" != "amd64" ]; then
        echo -e "  ${C_CYAN}Nodes${C_RESET}      operator + ${AMD64_NODES}×linux/amd64 + $((NODES-AMD64_NODES))×linux/${HOST_ARCH} rascals"
        echo -e "  ${C_GRAY}           test native amd64 BOFs on an amd64 rascal, e.g.:  ${DOCKER} exec -it operator controller${C_RESET}"
        echo -e "  ${C_GRAY}           then in the REPL:  use <amd64-peer>  →  bof list${C_RESET}"
    else
        echo -e "  ${C_CYAN}Nodes${C_RESET}      operator + ${NODES}×linux/${HOST_ARCH} rascals (all native)"
    fi
    [ "$VNC_NODE" = "1" ] && echo -e "  ${C_GRAY}           + 1×vnc-target (cgo rascal + Xvfb desktop, in-mem VNC BOF)${C_RESET}"
    print_vnc_recipe
    echo -e "  ${C_GRAY}Stop with:${C_RESET} $0 stop"
    echo ""
}

do_stop() {
    banner
    echo -e "  ${C_GRAY}Tearing down containers + network...${C_RESET}"
    teardown
    "$DOCKER" network rm "$NETWORK" >/dev/null 2>&1 || true
    echo -e "  ${C_RED}✗${C_RESET} demo stopped"
    echo ""
}

do_status() {
    banner
    "$DOCKER" ps --filter "name=operator" --filter "name=vnc-target" --filter "name=rascal-" \
        --format "  {{.Names}}\t{{.Status}}\t{{.Ports}}" 2>/dev/null || echo "  (none running)"
    echo ""
    if [ -f "$KEY_ENV" ]; then
        echo -e "  ${C_GRAY}Signing key (cached):${C_RESET} $KEY_ENV"
    fi
    echo ""
}

# Re-sign the currently deployed binary with the cached key (handy after a rebuild).
do_sign() {
    [ -f "$KEY_ENV" ] || { echo "no cached key at $KEY_ENV — run 'start' first" >&2; exit 1; }
    # shellcheck disable=SC1090
    . "$KEY_ENV"; PUB="$MORPH_PUB"; PRIV="$MORPH_PRIV"
    go build -o "$DEMO_DIR/morphkey" ./cmd/morphkey/
    print_morph_recipe
}

case "${1:-start}" in
    start)  do_start ;;
    stop)   do_stop ;;
    status) do_status ;;
    sign)   do_sign ;;
    *) echo "Usage: $0 [start|stop|status|sign]"; exit 1 ;;
esac
