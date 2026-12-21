#!/usr/bin/env bash
# ──────────────────────────────────────────────────────────────────────────
#  smb-demo.sh — SMB Browser + `smb` command live demo on Docker
#
#  SMB is protocol-only: a LINUX Samba server is a perfectly valid target, so
#  this demo needs NO Windows. It stands up three containers on their own
#  Docker network:
#
#    • smbtarget    — a Samba server (share `share`, user demo/Passw0rd!, some
#                     seeded files incl. a fake "loot" dir). The SMB target.
#    • smb-operator — a rascal + controller graph UI (the operator). Reachable
#                     on http://127.0.0.1:<PORT>/smb  (the SMB Browser card).
#    • smb-pivot    — a second rascal on the same net (optional, PIVOT=1). Lets
#                     you drive SMB *through a peer* instead of from the operator
#                     host — the headline "peer as SMB pivot" path.
#
#  You can then browse the share TWO ways from the /smb card's node selector:
#    - 👑 Controller  → the operator dials Samba directly  (__controller__)
#    - smb-pivot peer → the rascal dials Samba, controller relays the result
#
#  A fresh Ed25519 operator signing keypair is generated per run, its public
#  half baked into the binaries, and the graph UI auto-signed in with the
#  private half (same key = your web-UI / REPL login) — exactly like the
#  live-mesh demo.
#
#  Usage:
#     ./demos/smb-browser/smb-demo.sh [start|stop|status|creds|prefill]
#         creds    — print the SMB creds (+ NT hash) and one-click prefill URLs
#         prefill  — just the auto-gathered one-click /smb prefill URLs
#
#  Env overrides:
#     DOCKER=/opt/homebrew/bin/docker   # bypass a `docker`→`sudo docker` alias
#     PORT=8666                         # host port for the graph UI / SMB card
#     PIVOT=1                           # also start a pivot rascal (set 0 to skip)
#     SMB_USER=demo  SMB_PASS=Passw0rd! # the Samba account the demo creates
#     ARCH=amd64|arm64                  # override the daemon arch (default: host)
#     MESH_PSK                          # PSK shared by every mesh container
# ──────────────────────────────────────────────────────────────────────────
set -euo pipefail

DOCKER="${DOCKER:-docker}"
NETWORK="${NETWORK:-smb-demo-net}"
IMAGE_REPO="${IMAGE_REPO:-raccoon-smbdemo}"
PORT="${PORT:-8666}"
PIVOT="${PIVOT:-1}"
SMB_USER="${SMB_USER:-demo}"
SMB_PASS="${SMB_PASS:-Passw0rd!}"
SMB_SHARE="share"
# One PSK for the whole mesh: rascal uses it as the libp2p pnet swarm key and
# for PSK-derived topics/rendezvous; the controller uses it for its store.
# Every rascal container MUST get the same value, or the libp2p handshake fails.
MESH_PSK="${MESH_PSK:-smb-demo-psk}"
SIGN_PKG="internal/sync-mesh/pkg/signing"

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
DEMO_DIR="$ROOT/bin/smb-demo"
KEY_ENV="$DEMO_DIR/demo-key.env"
cd "$ROOT"

# Shared Samba-target recipe (also used by scripts/full-live-demo.sh).
# shellcheck source=../../scripts/lib/samba-target.sh
. "$ROOT/scripts/lib/samba-target.sh"

# ── Resolve the daemon arch so the binaries run NATIVELY (no emulation tax) ──
_host_arch="$(uname -m)"
case "${ARCH:-$_host_arch}" in
    x86_64|amd64)  ARCH=amd64 ;;
    aarch64|arm64) ARCH=arm64 ;;
    *) echo "unsupported ARCH '${ARCH:-$_host_arch}' (want amd64|arm64)" >&2; exit 1 ;;
esac

C_GRAY='\033[90m'; C_CYAN='\033[36m'; C_GREEN='\033[32m'; C_YELLOW='\033[33m'
C_RED='\033[31m'; C_BOLD='\033[1m'; C_RESET='\033[0m'

banner() {
    echo ""
    echo -e "  ${C_GRAY}╔══════════════════════════════════════════════╗${C_RESET}"
    echo -e "  ${C_GRAY}║  ${C_CYAN}RACCOON'S DEN${C_GRAY}  ·  ${C_YELLOW}SMB Browser demo${C_GRAY}              ║${C_RESET}"
    echo -e "  ${C_GRAY}╚══════════════════════════════════════════════╝${C_RESET}"
    echo ""
}

image_for_arch() { echo "${IMAGE_REPO}:$1"; }
image_samba()    { echo "${IMAGE_REPO}:samba"; }

# ── Signing keypair: env override, cached, or freshly generated ──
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

# ── Build the rascal + controller image (static, native arch, baked pubkey) ──
build_operator_image() {
    local outdir="$DEMO_DIR/$ARCH"
    local img; img="$(image_for_arch "$ARCH")"
    mkdir -p "$outdir"
    echo -e "  ${C_GRAY}[build] Cross-compiling rascal + controller (linux/${ARCH}, baked pubkey)...${C_RESET}"
    local ld="-s -w -X ${SIGN_PKG}.publicKeyB64=${PUB}"
    CGO_ENABLED=0 GOOS=linux GOARCH="$ARCH" go build -trimpath -ldflags "$ld" -o "$outdir/rascal"     ./rascal/
    CGO_ENABLED=0 GOOS=linux GOARCH="$ARCH" go build -trimpath -ldflags "$ld" -o "$outdir/controller" ./controller/
    cat > "$outdir/Dockerfile" <<'DOCKERFILE'
FROM alpine:3.20
RUN apk add --no-cache ca-certificates socat
COPY rascal /usr/local/bin/rascal
COPY controller /usr/local/bin/controller
RUN chmod +x /usr/local/bin/rascal /usr/local/bin/controller
ENTRYPOINT ["rascal"]
DOCKERFILE
    echo -e "  ${C_GRAY}[build] Building image ${img} (linux/${ARCH})...${C_RESET}"
    "$DOCKER" build -q --platform "linux/${ARCH}" -t "$img" "$outdir" >/dev/null
    echo -e "  ${C_GREEN}✓${C_RESET} operator/rascal image built"
}

# ── Build the Samba target image (debian + samba, seeded share) ──
build_samba_image() {
    local outdir="$DEMO_DIR/samba"
    local img; img="$(image_samba)"
    # The share layout, smb.conf and entrypoint live in scripts/lib/samba-target.sh
    # because the full-live demo needs the SAME fileserver. Two copies of a lab
    # share drift silently, and the SMB Browser's checks assert its CONTENTS.
    samba_target_files "$outdir"

    echo -e "  ${C_GRAY}[build] Building Samba target image ${img} (linux/${ARCH})...${C_RESET}"
    "$DOCKER" build -q --platform "linux/${ARCH}" -t "$img" "$outdir" >/dev/null
    echo -e "  ${C_GREEN}✓${C_RESET} Samba target image built"
}

teardown() {
    for c in smb-operator smb-pivot smbtarget; do
        "$DOCKER" rm -f "$c" >/dev/null 2>&1 || true
    done
}

# NThash of the demo password, read straight out of Samba's passdb (pdbedit -Lw
# prints `user:uid:LMHASH:NTHASH:...`). Lets you demo pass-the-hash (secret =
# the 32-hex NT hash instead of the password). Best-effort; blank if unavailable.
NTHASH=""
resolve_nthash() {
    local line
    line="$("$DOCKER" exec smbtarget pdbedit -Lw "$SMB_USER" 2>/dev/null | head -1 || true)"
    NTHASH="$(echo "$line" | awk -F: '{print $4}')"
}

# smbtarget's IP on the demo network. The 👑 Controller path resolves the name
# fine (operator uses the OS/Docker resolver), but a PEER rascal resolves the SMB
# host over DoH (cover-DNS, by design) and cannot see Docker-internal names — so
# the pivot path must dial the IP. (A real engagement has real DNS; this is only
# a Docker-lab quirk.)
SMB_TARGET_IP=""
resolve_target_ip() {
    SMB_TARGET_IP="$("$DOCKER" inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' smbtarget 2>/dev/null || true)"
}

# The pivot rascal's peer ID — needed as the node= value in a pivot prefill URL
# (the /smb node selector lists it by peer ID). Best-effort; blank if no pivot.
PIVOT_PEER=""
resolve_pivot_peer() {
    "$DOCKER" ps --format '{{.Names}}' 2>/dev/null | grep -q '^smb-pivot$' || { PIVOT_PEER=""; return; }
    PIVOT_PEER="$("$DOCKER" logs smb-pivot 2>&1 | sed -n 's/.*Node started: \([0-9A-Za-z]*\).*/\1/p' | head -1 || true)"
}

# Percent-encode one value for a URL fragment (pure-Python, always present here).
urlenc() { python3 -c 'import sys,urllib.parse as u; print(u.quote(sys.argv[1], safe=""))' "$1"; }

# Build a one-click prefill URL. Connection details ride in the URL HASH
# (#…), which the browser NEVER sends to the server — so the throwaway lab
# secret stays out of the controller request log; the /smb page also wipes the
# hash from the address bar right after reading it. Args: <node> <host> <secret>.
# scope is set to the dialled host so write/destructive ops are in-scope.
prefill_url() {
    local node="$1" host="$2" secret="$3"
    printf 'http://127.0.0.1:%s/smb#node=%s&host=%s&user=%s&secret=%s&scope=%s&autoconnect=1' \
        "$PORT" "$(urlenc "$node")" "$(urlenc "$host")" "$(urlenc "$SMB_USER")" \
        "$(urlenc "$secret")" "$(urlenc "$host")"
}

# Build the RD_SMB_PREFILLS JSON the controller serves at /api/smb/prefills —
# this is what powers the SMB card's ⚡ Prefill button (dynamic: the button only
# shows because these entries exist; the node is applied only if it is a live
# peer). Controller path + (if a pivot is up) the pivot peer, resolved live.
build_prefills_json() {
    resolve_target_ip; resolve_pivot_peer
    local esc="${SMB_PASS//\"/\\\"}"
    local j="[{\"label\":\"👑 Controller\",\"node\":\"__controller__\",\"host\":\"smbtarget\",\"user\":\"${SMB_USER}\",\"secret\":\"${esc}\",\"scope\":\"smbtarget\",\"autoconnect\":true}"
    if [ -n "${PIVOT_PEER:-}" ] && [ -n "${SMB_TARGET_IP:-}" ]; then
        j="${j},{\"label\":\"smb-pivot (peer)\",\"node\":\"${PIVOT_PEER}\",\"host\":\"${SMB_TARGET_IP}\",\"user\":\"${SMB_USER}\",\"secret\":\"${esc}\",\"scope\":\"${SMB_TARGET_IP}\",\"autoconnect\":true}"
    fi
    printf '%s]' "$j"
}

# Print the auto-gathered prefill links (Controller + pivot paths).
print_prefill() {
    resolve_nthash; resolve_target_ip; resolve_pivot_peer
    echo -e "  ${C_BOLD}${C_CYAN}🔗 One-click prefill${C_RESET} ${C_GRAY}(auto-gathered; opens /smb with the connect bar filled + auto-connects)${C_RESET}"
    echo -e "    ${C_CYAN}👑 Controller${C_RESET}"
    echo -e "      $(prefill_url "__controller__" "smbtarget" "$SMB_PASS")"
    if [ -n "$PIVOT_PEER" ] && [ -n "$SMB_TARGET_IP" ]; then
        echo -e "    ${C_CYAN}smb-pivot${C_RESET} ${C_GRAY}(peer dials from inside the net; host = IP, DoH can't see Docker names)${C_RESET}"
        echo -e "      $(prefill_url "$PIVOT_PEER" "$SMB_TARGET_IP" "$SMB_PASS")"
    fi
    [ -n "$NTHASH" ] && \
    echo -e "    ${C_GRAY}For pass-the-hash, swap the ${C_CYAN}secret=${C_GRAY} value for the NT hash ${C_CYAN}${NTHASH}${C_GRAY}.${C_RESET}"
    echo -e "    ${C_GRAY}OpSec: creds ride the URL #fragment (never sent to the server / never logged) and are wiped from the address bar on load.${C_RESET}"
}

start_stack() {
    teardown
    "$DOCKER" network create "$NETWORK" >/dev/null 2>&1 || true

    # 1) SMB target ---------------------------------------------------------
    echo -e "  ${C_GRAY}[stack] Starting Samba target (smbtarget)...${C_RESET}"
    "$DOCKER" run -d --name smbtarget --network "$NETWORK" --restart unless-stopped \
        --platform "linux/${ARCH}" \
        -e "SMB_USER=${SMB_USER}" -e "SMB_PASS=${SMB_PASS}" \
        "$(image_samba)" >/dev/null
    # Wait until smbd answers an AUTHENTICATED share list (proves the account +
    # share are live, not just that the port is open).
    local i ok=""
    for i in $(seq 1 30); do
        if "$DOCKER" exec smbtarget sh -c \
            "smbclient -L //127.0.0.1 -U '${SMB_USER}%${SMB_PASS}' 2>/dev/null | grep -q '${SMB_SHARE}'"; then
            ok=1; break
        fi
        sleep 1
    done
    [ -n "$ok" ] && echo -e "  ${C_GREEN}✓${C_RESET} smbtarget up (share=${SMB_SHARE}, user=${SMB_USER})" \
                 || echo -e "  ${C_YELLOW}!${C_RESET} smbtarget slow to answer — check '${DOCKER} logs smbtarget'"

    # 2) Operator (rascal + controller graph UI) ----------------------------
    local op_img; op_img="$(image_for_arch "$ARCH")"
    echo -e "  ${C_GRAY}[stack] Starting operator (rascal + graph UI, DHT bootstrap)...${C_RESET}"
    "$DOCKER" run -d --name smb-operator --network "$NETWORK" --restart unless-stopped \
        --platform "linux/${ARCH}" \
        -p "127.0.0.1:${PORT}:${PORT}" \
        -e "MESH_PSK=${MESH_PSK}" \
        "$op_img" --discovery dht --port 4001 --identity /identity.key --relay --debug >/dev/null

    local peerid=""
    for i in $(seq 1 30); do
        peerid="$("$DOCKER" logs smb-operator 2>&1 | sed -n 's/.*Node started: \([0-9A-Za-z]*\).*/\1/p' | head -1)"
        [ -n "$peerid" ] && break
        sleep 1
    done
    if [ -z "$peerid" ]; then
        echo -e "  ${C_RED}✗ operator failed to start — logs:${C_RESET}"
        "$DOCKER" logs smb-operator 2>&1 | tail -8; exit 1
    fi
    echo -e "  ${C_GREEN}✓${C_RESET} operator peer ID: ${peerid}"

    # 3) Pivot rascal (optional) -------------------------------------------
    PIVOT_PEER=""
    if [ "$PIVOT" = "1" ]; then
        local boot="/dns4/smb-operator/tcp/4001/p2p/${peerid}"
        echo -e "  ${C_GRAY}[stack] Starting pivot rascal (smb-pivot → dials SMB from inside the net)...${C_RESET}"
        "$DOCKER" run -d --name smb-pivot --network "$NETWORK" --restart unless-stopped \
            --platform "linux/${ARCH}" \
            -e "MESH_PSK=${MESH_PSK}" \
            "$op_img" --discovery dht --bootstrap "$boot" --relay --debug >/dev/null
        for i in $(seq 1 30); do
            PIVOT_PEER="$("$DOCKER" logs smb-pivot 2>&1 | sed -n 's/.*Node started: \([0-9A-Za-z]*\).*/\1/p' | head -1 || true)"
            [ -n "$PIVOT_PEER" ] && break
            sleep 1
        done
        [ -n "$PIVOT_PEER" ] && echo -e "  ${C_GREEN}✓${C_RESET} smb-pivot up, peer ${PIVOT_PEER}" \
                             || echo -e "  ${C_YELLOW}!${C_RESET} smb-pivot peer ID not seen yet — check '${DOCKER} logs smb-pivot'"
    fi

    resolve_nthash
    resolve_target_ip
}

start_graph() {
    echo -e "  ${C_GRAY}[graph] Launching controller graph UI + auto sign-in + socat bridge...${C_RESET}"
    # Private key over STDIN → file (mode 600), never on argv/docker-inspect. Same
    # key whose public half is baked in, so signing in authenticates the whole UI.
    printf '%s' "$PRIV" | "$DOCKER" exec -i smb-operator sh -c 'umask 077; cat > /op.key'
    # Seed the SMB card's ⚡ Prefill button with live presets (Controller + pivot).
    # RD_SMB_PREFILLS is read by /api/smb/prefills; it never touches argv logs
    # (passed as a container env var, not on the controller command line).
    local prefills; prefills="$(build_prefills_json)"
    "$DOCKER" exec -d -e "RD_SMB_PREFILLS=${prefills}" smb-operator sh -c \
        '{ sleep 4; echo "sign -path /op.key"; sleep infinity; } | controller --graph --audit /tmp/audit.jsonl > /tmp/controller.log 2>&1'
    local gport="" i
    for i in $(seq 1 60); do
        gport="$("$DOCKER" exec smb-operator sh -c 'cat /tmp/controller.log 2>/dev/null' \
            | sed 's/\x1b\[[0-9;]*m//g' | grep -oE '127\.0\.0\.1:[0-9]+' | head -1 | cut -d: -f2 || true)"
        [ -n "$gport" ] && break
        sleep 1
    done
    if [ -z "$gport" ]; then
        echo -e "  ${C_RED}✗ controller graph UI did not report a port${C_RESET}"
        "$DOCKER" exec smb-operator sh -c 'cat /tmp/controller.log 2>/dev/null' | tail -8 || true
        return
    fi
    "$DOCKER" exec -d smb-operator sh -c \
        "socat TCP-LISTEN:${PORT},fork,reuseaddr TCP:127.0.0.1:${gport}"
    echo -e "  ${C_GREEN}✓${C_RESET} graph UI bridged: host 127.0.0.1:${PORT} → operator :${gport}"
    local signed="" j
    for j in $(seq 1 15); do
        if "$DOCKER" exec smb-operator sh -c 'cat /tmp/controller.log 2>/dev/null' | grep -q "Signed in as operator"; then
            signed="yes"; break
        fi
        sleep 1
    done
    [ -n "$signed" ] && echo -e "  ${C_GREEN}✓${C_RESET} signed in as operator — OpSec-gated actions unlocked" \
                     || echo -e "  ${C_YELLOW}!${C_RESET} sign-in not confirmed — paste the private key (below) into the UI sign-in"
}

print_recipe() {
    echo ""
    echo -e "  ${C_BOLD}${C_CYAN}🗂  Drive the SMB Browser${C_RESET}"
    echo -e "    ${C_GRAY}1.${C_RESET} Open ${C_CYAN}http://127.0.0.1:${PORT}/smb${C_RESET}  ${C_GRAY}(or Tools ▾ → 🗂 SMB Browser)${C_RESET}"
    echo -e "    ${C_GRAY}2.${C_RESET} In the LEFT (SMB) pane pick a node:"
    echo -e "         ${C_CYAN}👑 Controller${C_RESET}  → the operator dials SMB directly ${C_GRAY}(__controller__; egresses operator IP)${C_RESET}"
    [ "$PIVOT" = "1" ] && [ -n "${PIVOT_PEER:-}" ] && \
    echo -e "         ${C_CYAN}smb-pivot${C_RESET}     → the rascal dials SMB from inside the net ${C_GRAY}(the pivot path)${C_RESET}"
    echo -e "    ${C_GRAY}3.${C_RESET} Connect bar:"
    echo -e "         Host   ${C_CYAN}smbtarget${C_RESET}      ${C_GRAY}(👑 Controller); for the ${C_CYAN}smb-pivot${C_GRAY} node use the IP ${C_CYAN}${SMB_TARGET_IP:-<smbtarget-ip>}${C_GRAY}${C_RESET}"
    echo -e "                ${C_GRAY}(a peer rascal resolves names over DoH cover-DNS and can't see Docker-internal names)${C_RESET}"
    echo -e "         User   ${C_CYAN}${SMB_USER}${C_RESET}"
    echo -e "         Secret ${C_CYAN}${SMB_PASS}${C_RESET}   ${C_GRAY}(password)${C_RESET}"
    [ -n "$NTHASH" ] && \
    echo -e "                ${C_CYAN}${NTHASH}${C_RESET}  ${C_GRAY}(or this NT hash → pass-the-hash)${C_RESET}"
    echo -e "         Scope  ${C_CYAN}smbtarget${C_RESET}      ${C_GRAY}(set this to ENABLE writes: put/mkdir/rm are default-deny out of scope)${C_RESET}"
    echo -e "    ${C_GRAY}4.${C_RESET} Pick the ${C_CYAN}share${C_RESET} share → browse. Try: cat README.txt, open loot/passwords.txt,"
    echo -e "       ${C_CYAN}get${C_RESET} reports/blob.bin to the right FS pane, edit it, ${C_CYAN}put${C_RESET} it back, ${C_CYAN}mkdir${C_RESET}/${C_CYAN}rm${C_RESET}."
    echo ""
    echo -e "  ${C_GRAY}REPL alternative (stateful session):${C_RESET}"
    echo -e "    ${DOCKER} exec -it smb-operator controller"
    echo -e "    ${C_GRAY}# then, in the REPL:${C_RESET}"
    echo -e "    smb connect __controller__ smbtarget ${SMB_USER} '${SMB_PASS}' --scope smbtarget   ${C_GRAY}# 1st arg is the node: __controller__, or a <peer-id> to pivot${C_RESET}"
    echo -e "    smb shares ; smb use share ; smb ls ; smb cat README.txt ; smb get reports/blob.bin ./blob.bin"
    echo ""
    print_prefill
    echo ""
}

show_keypair() {
    echo ""
    echo -e "  ${C_BOLD}${C_CYAN}🔑 Operator Signing Keypair (web-UI / REPL login)${C_RESET}"
    echo -e "    ${C_GRAY}│${C_RESET} ${C_CYAN}Public  ${C_RESET}(baked in)        ${PUB}"
    echo -e "    ${C_GRAY}│${C_RESET} ${C_CYAN}Private ${C_RESET}(operator secret) ${PRIV}"
    echo -e "    ${C_GRAY}└ the demo auto-signs the UI with this; paste it into sign-in if needed${C_RESET}"
    echo ""
}

# Refuse to clobber another container already publishing $PORT (e.g. a running
# live-mesh / multi-operator demo on the default 8666). Actionable, not silent.
preflight_port() {
    local holder
    holder="$("$DOCKER" ps --format '{{.Names}}\t{{.Ports}}' 2>/dev/null | grep -E "[:.]${PORT}->" | awk '{print $1}' | head -1 || true)"
    if [ -n "$holder" ]; then
        echo -e "  ${C_RED}✗ host port ${PORT} is already published by container '${holder}'.${C_RESET}"
        echo -e "  ${C_GRAY}  Stop it, or pick another port:  PORT=8677 $0 start${C_RESET}"
        echo ""
        exit 1
    fi
}

do_start() {
    banner
    preflight_port
    mkdir -p "$DEMO_DIR"
    resolve_keypair
    show_keypair
    build_operator_image
    build_samba_image
    start_stack
    start_graph
    echo ""
    echo -e "  ${C_CYAN}Graph UI${C_RESET}     http://127.0.0.1:${PORT}"
    echo -e "  ${C_CYAN}SMB Browser${C_RESET}  http://127.0.0.1:${PORT}/smb"
    echo -e "  ${C_CYAN}Containers${C_RESET}   smbtarget (Samba) + smb-operator + $([ "$PIVOT" = "1" ] && echo "smb-pivot" || echo "no pivot")"
    print_recipe
    echo -e "  ${C_YELLOW}⚠  Honest scope:${C_RESET} NTLMv2 / pass-the-hash only (no Kerberos, a documented rest-gap)."
    echo -e "  ${C_GRAY}   Write ops are E2E-verified against this Samba; a hardened SMB3-signing target may differ.${C_RESET}"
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
    "$DOCKER" ps --filter "name=smbtarget" --filter "name=smb-operator" --filter "name=smb-pivot" \
        --format "  {{.Names}}\t{{.Status}}\t{{.Ports}}" 2>/dev/null || echo "  (none running)"
    echo ""
    [ -f "$KEY_ENV" ] && echo -e "  ${C_GRAY}Signing key (cached):${C_RESET} $KEY_ENV"
    echo ""
}

# Print the SMB creds (+ NT hash) of a running demo, e.g. to copy into the UI.
do_creds() {
    banner
    if ! "$DOCKER" ps --format '{{.Names}}' | grep -q '^smbtarget$'; then
        echo -e "  ${C_YELLOW}smbtarget is not running — start the demo first.${C_RESET}"; echo ""; return
    fi
    resolve_nthash
    resolve_target_ip
    resolve_pivot_peer
    echo -e "  ${C_BOLD}${C_CYAN}SMB credentials${C_RESET}"
    echo -e "  Host   ${C_CYAN}smbtarget${C_RESET}  ${C_GRAY}(👑 Controller) / ${C_CYAN}${SMB_TARGET_IP:-?}${C_GRAY} (smb-pivot peer — DoH can't see Docker names)${C_RESET}"
    echo -e "  User   ${C_CYAN}${SMB_USER}${C_RESET}"
    echo -e "  Pass   ${C_CYAN}${SMB_PASS}${C_RESET}"
    [ -n "$NTHASH" ] && echo -e "  NThash ${C_CYAN}${NTHASH}${C_RESET}  ${C_GRAY}(pass-the-hash)${C_RESET}"
    echo -e "  Scope  ${C_CYAN}smbtarget${C_RESET} / ${C_CYAN}${SMB_TARGET_IP:-?}${C_RESET}  ${C_GRAY}(set to the dialled host to enable write/destructive ops)${C_RESET}"
    [ -n "$PIVOT_PEER" ] && echo -e "  Pivot  ${C_CYAN}${PIVOT_PEER}${C_RESET}  ${C_GRAY}(smb-pivot peer ID = the node= for a pivot prefill)${C_RESET}"
    echo ""
    print_prefill
    echo ""
}

# `prefill` — just the auto-gathered one-click links (no cred table).
do_prefill() {
    banner
    if ! "$DOCKER" ps --format '{{.Names}}' | grep -q '^smbtarget$'; then
        echo -e "  ${C_YELLOW}smbtarget is not running — start the demo first.${C_RESET}"; echo ""; return
    fi
    print_prefill
    echo ""
}

case "${1:-start}" in
    start)   do_start ;;
    stop)    do_stop ;;
    status)  do_status ;;
    creds)   do_creds ;;
    prefill) do_prefill ;;
    *) echo "Usage: $0 [start|stop|status|creds|prefill]"; exit 1 ;;
esac
