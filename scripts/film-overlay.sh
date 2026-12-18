#!/usr/bin/env bash
#
# film-overlay.sh — record the overlay story as a GIF, from a live demo mesh.
#
# WHAT IT FILMS, AND WHY A FILM AT ALL. docs/img/topology-overlay.png already
# shows what a mixed mesh LOOKS like; one frame can do that. What it cannot show
# is that the picture and the fact agree — that the peer drawn as a world tree
# is the one whose `info` answers `Transport: ovl`, and the one drawn as a
# raccoon answers `tcp`. That is a sequence, so it is a film:
#
#   1. the mixed topology as the console draws it
#   2. an overlay peer selected — the ring, and the node's own details
#   3. `info` on it            -> Transport: ovl   · N sessions over the overlay
#   4. a TCP peer selected
#   5. `info` on it            -> Transport: tcp   · N sessions over IP
#
# IT LAUNCHES ITS OWN CHROME, because cmd/uifilm deliberately does not: a tool
# that silently starts a second browser profile films the wrong window. The
# profile is a temporary directory and is removed at the end.
#
# THE PEER IDS ARE DISCOVERED, NOT HARDCODED. They are fresh libp2p identities
# on every `full-live-demo.sh start`, so a baked id would film a graph with
# nothing selected and look almost right.
#
# FAIL-HONEST, like the demo it films: if the topology holds no overlay peer
# there is nothing to tell, and the script says so and stops rather than
# producing a film whose caption claims trees that are not in it.
#
# Usage:
#   scripts/film-overlay.sh [-u http://127.0.0.1:8676] [-o docs/img/overlay-film.gif]
set -u

URL="${URL:-http://127.0.0.1:8676}"
OUT="${OUT:-docs/img/overlay-film.gif}"
PORT="${CDP_PORT:-9461}"
# `info` goes out over the mesh and back. 1.2s (uifilm's default) captures the
# frame while the output pane is still empty, which reads as a command that did
# nothing.
SETTLE="${SETTLE:-5s}"
# 0.8, not uifilm's 1.5. A still wants the device-scale factor; a seven-frame
# GIF of a dark gradient does not — at 1.5 this came out 2250px wide and 3.4 MB,
# against a repository whose largest GIF is 1.1 MB at 1100px. The console's dark
# background dithers expensively in 256 colours, so pixels are the lever.
SCALE="${SCALE:-0.8}"

# FRAMES=<dir> also writes the raw PNGs. Worth having: a GIF is awkward to
# review frame by frame, and the two `info` frames are the whole point of this
# film — they have to be read, not glanced at.
FRAMES="${FRAMES:-}"

while getopts "u:o:p:f:" opt; do
    case "$opt" in
        u) URL="$OPTARG" ;;
        o) OUT="$OPTARG" ;;
        p) PORT="$OPTARG" ;;
        f) FRAMES="$OPTARG" ;;
        *) echo "usage: $0 [-u url] [-o out.gif] [-p cdp-port] [-f frames-dir]" >&2; exit 2 ;;
    esac
done

cd "$(dirname "$0")/.." || exit 1

say()  { printf '  %s\n' "$*"; }
die()  { printf '  ! %s\n' "$*" >&2; exit 1; }

# ── The console, and the two peers the film is about ──
command -v python3 >/dev/null || die "python3 is needed to read the topology JSON"

TOPO="$(curl -s -m 10 "$URL/api/topology" || true)"
[ -n "$TOPO" ] || die "no answer from $URL/api/topology — is the demo running? (scripts/full-live-demo.sh start)"
# The opchat roster, for the same reason the console fetches it: /api/topology is
# a pure libp2p peer view and cannot tell an operator from a victim rascal.
CHAT="$(curl -s -m 10 "$URL/api/chat" || true)"

read -r OVL_IDS IP_IDS <<EOF
$(printf '%s\n%s' "$TOPO" "$CHAT" | python3 -c '
import json, sys
raw = sys.stdin.read().splitlines()
try:
    nodes = json.loads(raw[0]).get("nodes", [])
except Exception:
    print(" "); raise SystemExit(0)
# OPERATORS ARE EXCLUDED, and the first version of this script got it wrong in a
# way the film then showed: it picked the first non-overlay node with an IP, and
# on alice`s console that is alice`s OWN rascal — the bridge. Its info reads
# `Transport: ovl+tcp` with sessions on both sides, which is interesting but is
# not the `tcp` the film claims to contrast. Worse, the frame then highlighted
# the operator node instead of a victim.
ops = set()
try:
    chat = json.loads(raw[1]) if len(raw) > 1 else {}
    for p in [chat.get("me")] + (chat.get("roster") or []):
        if p and p.get("op"):
            ops.add(p["op"])
except Exception:
    pass
ovl = [n["id"] for n in nodes if n.get("overlay") and n["id"] not in ops]
ip  = [n["id"] for n in nodes
       if not n.get("overlay") and n["id"] not in ops
       and (n.get("ip") or "").count(".") == 3
       and not (n.get("ip") or "").startswith("127.")]
# ALL candidates, space separated: the caller asks each one what transport it
# actually reports and takes the first that matches.
print(",".join(ovl) or "-", ",".join(ip) or "-")
')
EOF

OVL_IDS="$(printf '%s' "${OVL_IDS:-}" | tr ',' ' ')"
IP_IDS="$(printf '%s' "${IP_IDS:-}" | tr ',' ' ')"
[ "${OVL_IDS:-}" != "-" ] && [ -n "${OVL_IDS:-}" ] || die "the topology holds no overlay peer, so there is no story to film.
    Start the demo with OVL_NODES/OVL_SEG_NODES above zero, or point -u at a
    console whose own node holds the overlay links (alice's, not carol's)."
[ "${IP_IDS:-}" != "-" ] && [ -n "${IP_IDS:-}" ] || die "the topology holds no non-operator IP peer to contrast against.
    Operators are skipped on purpose: on this console the operator's own node is
    the bridge, and its info reads ovl+tcp rather than the tcp the film claims."

# ── The film VERIFIES its own caption before it records it ──
#
# The two frames that matter are `info` outputs, and the film's whole claim is
# what those two lines say. So ask first. The first version of this script did
# not, and the result was a recording whose caption promised `tcp` while the
# frame showed `ovl+tcp` on the operator's own bridge — a film that disproved
# itself, and only a human looking at frame 7 caught it.
#
# It also walks PAST a candidate that answers without the lines at all. One does
# exist in the demo: the rascal the Evasion Builder stage builds
# (`fld-a-built`) reports no Transport/Links at all, which is its own open
# question — not one this film should illustrate.
pick_with_transport() {
    local want="$1" ids="$2" id out
    for id in $ids; do
        out="$(curl -s -m 30 -X POST "$URL/api/exec" \
                 -H 'Content-Type: application/json' \
                 -d "{\"id\":\"$id\",\"command\":\"info\",\"timeout\":25}" || true)"
        case "$out" in
            *"Transport: $want"*) printf '%s' "$id"; return 0 ;;
        esac
    done
    return 1
}

say "console     $URL"
say "checking which peers actually report the transport the film claims…"
OVL_PICK="$(pick_with_transport ovl "$OVL_IDS")" \
    || die "no overlay peer answered 'Transport: ovl'. Without that line the film
    has nothing to show — its two key frames ARE those lines."
IP_PICK="$(pick_with_transport tcp "$IP_IDS")" \
    || die "no IP peer answered 'Transport: tcp'."
OVL_ID="$OVL_PICK"; IP_ID="$IP_PICK"

say "overlay peer ${OVL_ID:0:16}…  reports Transport: ovl  (drawn as the world tree)"
say "IP peer      ${IP_ID:0:16}…  reports Transport: tcp  (drawn as a raccoon)"

# ── Chrome, ours and temporary ──
CHROME=""
for c in \
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" \
    "/Applications/Chromium.app/Contents/MacOS/Chromium" \
    "$(command -v google-chrome 2>/dev/null)" \
    "$(command -v chromium 2>/dev/null)"; do
    [ -n "$c" ] && [ -x "$c" ] && { CHROME="$c"; break; }
done
[ -n "$CHROME" ] || die "no Chrome or Chromium found"

PROFILE="$(mktemp -d)"
cleanup() {
    [ -n "${CHROME_PID:-}" ] && kill "$CHROME_PID" 2>/dev/null
    rm -rf "$PROFILE"
}
trap cleanup EXIT

"$CHROME" --headless=new --remote-debugging-port="$PORT" --remote-allow-origins='*' \
    --user-data-dir="$PROFILE" about:blank >/dev/null 2>&1 &
CHROME_PID=$!
for _ in $(seq 1 40); do
    curl -s -m 1 "http://127.0.0.1:$PORT/json/version" >/dev/null 2>&1 && break
    sleep 0.25
done
curl -s -m 2 "http://127.0.0.1:$PORT/json/version" >/dev/null 2>&1 \
    || die "Chrome did not open a debug port on $PORT"

# ── The script. One -js step is one frame, in order. ──
#
# Step 1 is a no-op on purpose: it buys the first frame AFTER the graph has
# settled and auto-fitted, so the film does not open on a half-drawn layout.
say "recording…"
mkdir -p "$(dirname "$OUT")"
go run ./cmd/uifilm \
    -port "$PORT" -url "$URL/" -out "$OUT" \
    -width 1400 -height 860 -scale "$SCALE" -settle "$SETTLE" -hold 160 -last 500 \
    ${FRAMES:+-frames "$FRAMES"} \
    -js "(function(){ return 'the mixed mesh: world trees for the overlay peers, raccoon heads for the IP ones'; })()" \
    -js "selectNode('$OVL_ID', '#00ff88')" \
    -js "execCommand('use $OVL_ID')" \
    -js "execCommand('info')" \
    -js "selectNode('$IP_ID', '#00ff88')" \
    -js "execCommand('use $IP_ID')" \
    -js "execCommand('info')" \
    || die "uifilm failed"

say "wrote $OUT ($(wc -c <"$OUT" | tr -d ' ') bytes)"
say "the two info outputs are the point: ovl against tcp, for the two symbols."
