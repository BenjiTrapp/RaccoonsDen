#!/usr/bin/env bash
# shoot.sh — re-capture the documentation screenshots from a RUNNING console.
#
# WHY THIS EXISTS. docs/img/ held 44 PNGs and not one of them had a generator:
# cmd/uishot could take a sharp shot of any card, but which card, driven how, and
# clipped where lived only in whoever took the picture last. A screenshot without
# a recipe cannot be re-taken when the UI moves, so the pictures drifted from the
# product and nobody could tell which ones had.
#
# This is the recipe, as data. One line per image: the name, the viewport, and
# the JS that puts the console into the state worth photographing.
#
# WHAT IT NEEDS, and it names the missing one rather than shooting a blank:
#
#   1. a console       CONSOLE=http://127.0.0.1:8777   (demos/live-mesh brings one up)
#   2. a CDP browser   CDP_PORT=9444                   (Chrome --remote-debugging-port)
#   3. a signed-in session in that browser profile — pass KEY=<b64 private key>
#      once; the console keeps it in localStorage, so later runs skip it.
#
# RUN IT IN A CONTAINERISED MESH, NOT ON THE HOST. A rascal reports the OS
# hostname and has no override, so host-run peers draw the operator's own machine
# name and LAN subnet into the topology — these pictures are published. With
# demos/live-mesh the nodes are container ids on the docker bridge, which is what
# the committed shots show.
#
# SIZE. Captured at deviceScaleFactor 3 and resampled to 2x (Lanczos), because
# the images already in the tree are 3200 px wide and a 4800 px README asset is
# bandwidth with no reader. Downsampling from 3x is sharper than capturing at 2x.
#
#   CONSOLE=http://127.0.0.1:8777 KEY="$(grep ^MORPH_PRIV bin/docker-demo/demo-key.env | cut -d= -f2-)" \
#     scripts/docshots/shoot.sh                 # everything in the manifest
#   scripts/docshots/shoot.sh planner recon     # just these
set -uo pipefail

cd "$(dirname "$0")/../.."
REPO="$PWD"
CONSOLE="${CONSOLE:-http://127.0.0.1:8777}"
CDP_PORT="${CDP_PORT:-9444}"
OUT="${OUT:-docs/img}"
MANIFEST="${MANIFEST:-scripts/docshots/manifest.txt}"
SETTLE="${SETTLE:-4s}"

say()  { printf '\033[36m==\033[0m %s\n' "$*"; }
ok()   { printf '\033[32m  ✓\033[0m %s\n' "$*"; }
warn() { printf '\033[33m  !!\033[0m %s\n' "$*"; }

command -v python3 >/dev/null || { warn "python3 is required for the 3x->2x resample"; exit 1; }
python3 -c 'import PIL' 2>/dev/null || { warn "Pillow is required (pip install Pillow)"; exit 1; }

curl -s -m 8 -o /dev/null "$CONSOLE/" || {
  warn "no console at $CONSOLE — start one first:"
  warn "  NODES=4 AMD64_NODES=0 PORT=8777 ./demos/live-mesh/docker-live-demo.sh start"
  exit 1
}
curl -s -m 5 -o /dev/null "http://127.0.0.1:$CDP_PORT/json/version" || {
  warn "no CDP browser on port $CDP_PORT — start one:"
  warn "  '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome' --headless=new \\"
  warn "     --remote-debugging-port=$CDP_PORT '--remote-allow-origins=*' --user-data-dir=/tmp/rd-chrome about:blank &"
  exit 1
}

# Sign the browser profile in once. The console stores the key in localStorage,
# so every later shot loads already authenticated and skips the 10 s handshake.
if [ -n "${KEY:-}" ]; then
  say "signing the browser profile in"
  js=$(python3 -c 'import json,sys; print("document.getElementById(\"signin-key\").value="+json.dumps(sys.argv[1])+"; doSignIn()")' "$KEY")
  go run ./cmd/uishot -port "$CDP_PORT" -url "$CONSOLE/" -js "$js" -settle 9s -out /tmp/docshot-signin.png >/dev/null 2>&1 \
    && ok "signed in" || warn "sign-in step failed; cards that need auth will be empty"
fi

mkdir -p "$OUT"
want=("$@")
shot=0; skipped=0; rejected=0

# One bare console per viewport in the manifest, as the reference every card
# capture is compared against (see the check below).
say "capturing a bare console per viewport, as the reference"
for g in $(sed -e 's/#.*//' -e 's/^[^|]*|//' -e 's/|.*//' -e 's/[[:space:]]//g' "$MANIFEST" | grep -E '^[0-9]+x[0-9]+$' | sort -u); do
  go run ./cmd/uishot -port "$CDP_PORT" -url "$CONSOLE/" -width "${g%x*}" -height "${g#*x}" \
    -settle 3s -out "/tmp/docshot-bare-$g.png" >/dev/null 2>&1 && ok "reference $g"
done

while IFS='|' read -r name geom steps sel; do
  name="$(printf '%s' "${name:-}" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//')"
  geom="$(printf '%s' "${geom:-}" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//')"
  steps="$(printf '%s' "${steps:-}" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//')"
  sel="$(printf '%s' "${sel:-}" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//')"
  case "$name" in ''|'#'*) continue ;; esac
  if [ ${#want[@]} -gt 0 ]; then
    hit=0; for w in "${want[@]}"; do [ "$w" = "$name" ] && hit=1; done
    [ $hit -eq 1 ] || { skipped=$((skipped+1)); continue; }
  fi

  w="${geom%x*}"; h="${geom#*x}"
  args=(-port "$CDP_PORT" -url "$CONSOLE/" -width "$w" -height "$h" -settle "$SETTLE" -out "/tmp/docshot-$name.png")
  # Split on the literal ">>" by hand. `IFS=';;' read` would split on a single
  # ';' too, and a JS step is allowed to contain one.
  rest="$steps"
  nsteps=0
  while [ -n "${rest//[[:space:]]/}" ]; do
    if [ "$rest" != "${rest#*>>}" ]; then step="${rest%%>>*}"; rest="${rest#*>>}"
    else step="$rest"; rest=""; fi
    step="$(printf '%s' "$step" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//')"
    [ -n "$step" ] && { args+=(-js "$step"); nsteps=$((nsteps+1)); }
  done

  # Ask the page itself, after the same wait the capture uses, whether the thing
  # we came to photograph is on screen. uishot awaits a promise and prints its
  # result, so this lands in the log.
  if [ -n "$sel" ]; then
    args+=(-js "new Promise(function(r){setTimeout(function(){var e=document.querySelector($(python3 -c 'import json,sys;print(json.dumps(sys.argv[1]))' "$sel"));if(!e){r('probe=absent');return}var s=getComputedStyle(e),b=e.getBoundingClientRect();if(!(s.display!=='none'&&s.visibility!=='hidden'&&s.opacity!=='0'&&b.width>40&&b.height>20)){r('probe=hidden');return}var t=(e.innerText||'');r('probe='+(/no active engagement|no store\b|no peer selected|Planner . none|Notepad none/i.test(t)?'empty':'visible'))},3500)})")
  fi

  if ! out=$(go run ./cmd/uishot "${args[@]}" 2>&1); then
    warn "$name: uishot failed"
    continue
  fi

  # DID THE CARD ACTUALLY OPEN? Compared against a bare console at the same
  # viewport, and the reason this check exists is measured rather than defensive:
  # the engagement-data cards (Planner, Threat Profile, Attack Flow, ATT&CK
  # Matrix, Pretext Designer, Recon) call a loader that CLOSES the card again
  # when the controller has no active engagement. openPlanner() reported
  # display=flex immediately and display=none four seconds later, with the card
  # reading "Engagement Planner · none" — so a naive run wrote a picture of the
  # bare console and named it planner.png.
  #
  # The threshold is 2%: the animated topology panel alone moves ~1-1.6% of the
  # pixels between any two captures, and every card that genuinely opened in the
  # reference run moved 2.8% or more. A DOM probe was tried first and is weaker —
  # the console always has some panel open, so "a panel is visible" is always true.
  probe=$(printf '%s\n' "$out" | grep -o 'probe=[a-z]*' | tail -1)
  if [ "$probe" = "probe=empty" ]; then
    # OPEN BUT EMPTY IS WORSE THAN MISSING. loot-card rendered its whole chrome
    # and "no active engagement" in the body; committed as documentation it
    # advertises a feature with a picture of it having nothing to show, and it
    # REPLACES a committed shot that had real content. Caught by the card's own
    # empty-state wording rather than by a pixel count.
    warn "$name: $sel opened but shows its empty state (no active engagement / no store / no peer) — not written"
    rejected=$((rejected+1))
    continue
  fi
  if [ -n "$probe" ] && [ "$probe" != "probe=visible" ]; then
    warn "$name: $sel was ${probe#probe=} when the shutter opened — the card closed itself again (no active engagement?); not written"
    rejected=$((rejected+1))
    continue
  fi

  if [ -z "$sel" ] && [ "$nsteps" -gt 0 ] && [ -f "/tmp/docshot-bare-$geom.png" ]; then
    chg=$(python3 - "/tmp/docshot-$name.png" "/tmp/docshot-bare-$geom.png" <<'PY'
import sys
from PIL import Image, ImageChops
a = Image.open(sys.argv[1]).convert('L'); b = Image.open(sys.argv[2]).convert('L')
if a.size != b.size:
    print("100.0"); raise SystemExit
h = ImageChops.difference(a, b).histogram()
print("%.2f" % (100.0 * sum(h[25:]) / float(sum(h))))
PY
)
    if python3 -c "import sys; sys.exit(0 if float('$chg') < 2.0 else 1)"; then
      warn "$name: only ${chg}% of the frame differs from the bare console — the card closed itself again (no active engagement?); not written"
      rejected=$((rejected+1))
      continue
    fi
  fi

  python3 - "/tmp/docshot-$name.png" "$OUT/$name.png" <<'PY'
import sys
from PIL import Image
src, dst = sys.argv[1], sys.argv[2]
im = Image.open(src)
im = im.resize((im.size[0] * 2 // 3, im.size[1] * 2 // 3), Image.LANCZOS)
im.save(dst, optimize=True)
print(f"    {dst}  {im.size[0]}x{im.size[1]}")
PY
  ok "$name"
  shot=$((shot+1))
done < "$MANIFEST"

say "captured $shot image(s) into $OUT/  ($rejected rejected as unchanged, $skipped not named on the command line)"
[ "$rejected" -gt 0 ] && warn "a rejected entry needs a surface this console has not got — see the notes at the bottom of $MANIFEST"
exit 0
