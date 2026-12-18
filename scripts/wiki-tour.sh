#!/usr/bin/env bash
# wiki-tour.sh — regenerate docs/wiki/Feature-Tour.md by RUNNING every feature.
#
# It needs three things, and it says which one is missing rather than producing a thinner
# page silently:
#
#   1. a live demo mesh      (scripts/full-live-demo.sh start) — for the 🟢 live captures
#   2. a reachable console   CONSOLE=http://127.0.0.1:<port>
#   3. a CDP browser         CDP=http://127.0.0.1:9333 — for the 📸 card screenshots
#
# Without (3) the card entries are written as "no screenshot was captured in this run", which
# is the honest outcome: the generator never claims an image that is not on disk.
#
# The page's descriptions come from controller/cmdhelp.go, and scripts/wiki-tour's test fails
# if a documented command has no tour entry — so this is a regeneration, not an authoring step.
set -uo pipefail

cd "$(dirname "$0")/.."
REPO="$PWD"
CONSOLE="${CONSOLE:-http://127.0.0.1:8727}"
CDP="${CDP:-http://127.0.0.1:9333}"
SHOTS="${SHOTS:-docs/wiki/img/tour}"
OUT="${OUT:-docs/wiki/Feature-Tour.md}"

say() { printf '\033[36m==\033[0m %s\n' "$*"; }
warn() { printf '\033[33m!!\033[0m %s\n' "$*"; }

say "console: $CONSOLE"
if ! curl -s -m 8 -o /dev/null "$CONSOLE/"; then
  warn "the console is not reachable. Start the demo first:"
  warn "  ./scripts/full-live-demo.sh start     (then pass CONSOLE=http://127.0.0.1:<port>)"
  exit 1
fi
PEERS=$(curl -s -m 10 "$CONSOLE/api/route/state" | python3 -c 'import json,sys; print(len(json.load(sys.stdin).get("peers",[])))' 2>/dev/null || echo 0)
say "live peers: $PEERS"
[ "$PEERS" = "0" ] && warn "no peers — every on-rascal capture will be recorded as not demonstrable"

# ── screenshots ──────────────────────────────────────────────────────────────
PORT="${CONSOLE##*:}"; PORT="${PORT%%/*}"
if curl -s -m 5 -o /dev/null "$CDP/json/version"; then
  if command -v node >/dev/null 2>&1; then
    say "capturing card screenshots over CDP ($CDP)"
    mkdir -p "$SHOTS"
    CARDS=$(go run ./scripts/wiki-tour -dump-cards)
    node scripts/wiki-tour/shoot.mjs "$CDP" "$PORT" "$SHOTS" "$CARDS" || warn "the shooter failed; card entries will say so"
  else
    warn "node is not installed — no screenshots. Card entries will say so."
  fi
else
  warn "no CDP browser at $CDP — no screenshots. Card entries will say so, rather than the"
  warn "page implying pictures that do not exist."
fi

# Palette-quantise the captures. The offline wiki is ONE self-contained file and the images
# are inlined into it, so 20 full-resolution PNGs put it past 12 MB. A console UI is a handful
# of flat colours; 128 of them is visually identical here and roughly a third of the size.
# Lossy, and said so in the page — but it changes the file size, not the evidence.
if [ -d "$SHOTS" ] && python3 -c 'import PIL' 2>/dev/null; then
  say "quantising captures to 128 colours (keeps the offline wiki openable)"
  python3 - "$SHOTS" <<'PYQ'
import sys, pathlib
from PIL import Image
before = after = 0
for f in sorted(pathlib.Path(sys.argv[1]).glob("*.png")):
    before += f.stat().st_size
    im = Image.open(f).convert("RGB").quantize(colors=128, dither=Image.NONE)
    im.save(f, optimize=True)
    after += f.stat().st_size
print(f"   {before//1024} KB -> {after//1024} KB")
PYQ
else
  [ -d "$SHOTS" ] && warn "Pillow not installed — captures stay full-size and the offline wiki will be large"
fi

# ── REPL runner ──────────────────────────────────────────────────────────────
# The console API only accepts a whitelist of global commands, so the local commands are
# captured from a REAL REPL: a short-lived controller inside the operator container, launched
# with the same -engagement so the engagement-scoped commands answer instead of refusing.
# Without it those entries say so, rather than the page reporting the API's limit as the
# command's behaviour.
REPL="${REPL:-}"
if [ -z "$REPL" ]; then
  OPC="${OPC:-fld-a-op}"
  DOCKER_BIN="${DOCKER:-docker}"
  ENGAGEMENT="${ENGAGEMENT:-demo-nordbruecke}"
  if "$DOCKER_BIN" ps --format '{{.Names}}' 2>/dev/null | grep -qx "$OPC"; then
    REPL="$DOCKER_BIN exec -i $OPC sh -c 'cat - <(sleep 5; echo quit) | timeout 40 controller -engagement $ENGAGEMENT 2>&1'"
    say "REPL runner: a short-lived controller in $OPC (-engagement $ENGAGEMENT)"
  else
    warn "no operator container ($OPC) — local REPL commands will be recorded as not captured"
  fi
fi

# ── the page ─────────────────────────────────────────────────────────────────
say "running the features and writing $OUT"
go run ./scripts/wiki-tour -console "$CONSOLE" -repo "$REPO" -shots "$SHOTS" -out "$OUT" \
  -repl "$REPL" || exit 1

say "rebuilding the offline wiki"
( cd docs/wiki && python3 build-wiki.py ) || exit 1

say "guarding coverage (a documented command with no tour entry fails here)"
go test -count=1 ./scripts/wiki-tour/ || exit 1
say "done"
