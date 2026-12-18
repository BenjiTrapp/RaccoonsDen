#!/usr/bin/env bash
# report-engine-demo.sh — drive the LaTeX report engine end to end, and film it.
#
# WHAT IT SHOWS. The engagement's deliverable, written in the console. It seeds
# a fictional dossier (reusing the reporting-seed seeder), creates a clean-room
# LaTeX project from it, presses Sync, and captures what happened — so the claim
# "the generated half of the report comes from the engagement" is something you
# can look at rather than something this README asserts.
#
# Specifically, in one run:
#   · a report project scaffolded from the clean-room template (22 files)
#   · the client name taken from the engagement's CLIENT RECORD, not retyped
#   · prose edited and saved into the engagement's ENCRYPTED store
#   · Sync turning the findings register, the Attack Flow graph, the Threat Box,
#     the notepad (text AND its screenshots), the ATT&CK tally and the phase
#     plan into generated/*.tex
#   · notepad screenshots stored as report assets and referenced by the document
#   · ATT&CK ids written in a finding's prose becoming \cite{} + bibliography
#   · the secret mask firing on a pasted credential
#   · generated files opened READ-ONLY, with the reason and the source to change
#   · the AUTHORED chapters filled in with real prose (demos/report-engine/prose),
#     so the artifact reads like a deliverable instead of like a template
#   · the document COMPILED to PDF with no TeX installed, by the in-tree Go
#     renderer, and the artifact naming which engine produced it
#   · the PDF's own pages rendered to images by somebody else's renderer, so the
#     typesetting can be judged rather than taken on trust
#   · the project exported as a buildable .zip
#
# NOTHING IS TARGETED. There is no implant, no peer and no network egress: the
# rascal here exists only because the controller needs its local IPC socket.
# Every value in the dossier is fictional (client "Nordbrücke Finanz AG").
#
#   ./demos/report-engine/report-engine-demo.sh start    # seed, build, run, capture
#   ./demos/report-engine/report-engine-demo.sh shots    # re-capture against a running console
#   ./demos/report-engine/report-engine-demo.sh prose    # write the demo prose + branding into the project
#   ./demos/report-engine/report-engine-demo.sh pages    # compile + render the PDF's pages to PNG
#   ./demos/report-engine/report-engine-demo.sh status   # the perimeter (URL, PSK, artifacts)
#   ./demos/report-engine/report-engine-demo.sh stop     # stop processes, leave no trace
#
# Env: MESH_PSK (store key, default below) · CHROME (browser binary)
#      CDP_PORT (debug port, default 9455) · ENGAGEMENT (default demo-nordbruecke)
set -euo pipefail

cd "$(dirname "$0")/../.."
ROOT="$(pwd)"

ENGAGEMENT="${ENGAGEMENT:-demo-nordbruecke}"
: "${MESH_PSK:=demo-engagement-psk-2026}"
CDP_PORT="${CDP_PORT:-9455}"
OUT="$ROOT/bin/report-engine"          # gitignored build/artifact dir
SHOTS="$OUT/shots"
CHROME="${CHROME:-/Applications/Google Chrome.app/Contents/MacOS/Google Chrome}"
SIGN_PKG="internal/sync-mesh/pkg/signing"

C_G=$'\033[32m'; C_C=$'\033[36m'; C_Y=$'\033[33m'; C_D=$'\033[90m'; C_R=$'\033[0m'
say()  { echo -e "${C_C}▸${C_R} $*"; }
ok()   { echo -e "  ${C_G}✓${C_R} $*"; }
warn() { echo -e "  ${C_Y}!${C_R} $*"; }
dim()  { echo -e "  ${C_D}$*${C_R}"; }

# ── helpers ────────────────────────────────────────────────────────────────

port_of_controller() {
    # The graph server picks a free port and prints it; the log is the only
    # authority. Ports move between runs, so nothing here may hardcode one.
    [ -f "$OUT/controller.log" ] || return 1
    # Read only the HEAD of the log: the banner prints the port within the
    # first few kilobytes, and bounding the read means a log that has grown for
    # any reason can never hang this (it already did once — see run()).
    #
    # `set -o pipefail` + `head -1` is a trap, and it bit this script: head
    # closes the pipe the moment it has its line, grep dies of SIGPIPE, and the
    # whole pipeline reports failure even though the port WAS found — so a
    # mid-run `api` call intermittently printed "no controller" against a
    # perfectly healthy console. pipefail is disabled for this one pipeline;
    # the emptiness check below is the real test of success.
    local p
    p="$(set +o pipefail
         head -c 200000 "$OUT/controller.log" 2>/dev/null | strings 2>/dev/null \
            | grep -o "127\.0\.0\.1:[0-9]\{4,5\}" | head -1 | cut -d: -f2)"
    [ -n "$p" ] || return 1
    printf '%s' "$p"
}

api() { # api <path> [curl args…]
    local p="$1"; shift
    local port; port="$(port_of_controller)" || { echo "no controller" >&2; return 1; }
    curl -s "http://127.0.0.1:${port}$p" "$@"
}

wait_for_console() {
    local tries=40 port=""
    while [ $tries -gt 0 ]; do
        port="$(port_of_controller || true)"
        if [ -n "$port" ] && curl -s -o /dev/null "http://127.0.0.1:$port/"; then
            echo "$port"; return 0
        fi
        sleep 1; tries=$((tries-1))
    done
    return 1
}

# ── steps ──────────────────────────────────────────────────────────────────

seed() {
    say "seeding the fictional dossier into engagement '$ENGAGEMENT'"
    dim "client, plan/phases, 5 report findings, threat group + 2 actors,"
    dim "attack-flow graph, audit trail, and a 4-entry notepad with 2 screenshots"
    MESH_PSK="$MESH_PSK" go run ./cmd/seeddemo -engagement "$ENGAGEMENT" >/dev/null
    ok "store seeded (key derived from MESH_PSK)"
}

keys() {
    mkdir -p "$OUT"
    if [ -f "$OUT/demo-key.env" ]; then
        # shellcheck disable=SC1091
        . "$OUT/demo-key.env"; ok "reusing operator keypair from $OUT/demo-key.env"; return
    fi
    say "generating a fresh Ed25519 operator keypair"
    go build -o "$OUT/morphkey" ./cmd/morphkey/
    local kp; kp="$("$OUT/morphkey" gen)"
    OP_PUB="$(echo "$kp" | awk '/^PUB/{print $2}')"
    OP_PRIV="$(echo "$kp" | awk '/^PRIV/{print $2}')"
    ( umask 077; printf 'OP_PUB=%s\nOP_PRIV=%s\n' "$OP_PUB" "$OP_PRIV" > "$OUT/demo-key.env" )
    ( umask 077; printf '%s' "$OP_PRIV" > "$OUT/operator.key" )
    ok "keypair written to $OUT/demo-key.env (gitignored, chmod 600)"
}

build() {
    say "building rascal + controller with the public half baked in"
    dim "without a baked key the console is fail-closed and cannot be signed into"
    local ld="-s -w -X ${SIGN_PKG}.publicKeyB64=${OP_PUB}"
    go build -ldflags "$ld" -o "$OUT/rascal" ./rascal/
    go build -ldflags "$ld" -o "$OUT/controller" ./controller/
    go build -o "$OUT/uishot" ./cmd/uishot/
    go build -o "$OUT/uifilm" ./cmd/uifilm/
    ok "binaries in $OUT"
}

run() {
    say "starting the local rascal and the console"
    MESH_PSK="$MESH_PSK" "$OUT/rascal" > "$OUT/rascal.log" 2>&1 &
    echo $! > "$OUT/rascal.pid"
    sleep 6
    # STDIN MUST STAY OPEN AND STAY SILENT. The controller exits when stdin
    # reaches EOF (so </dev/null kills it immediately), and its REPL CONSUMES
    # whatever arrives — pointing it at /dev/zero made it spin on NUL bytes and
    # write a 72 GB log in a couple of minutes, which then hung every later
    # `status` call. A sleep that never writes gives an open pipe with no data.
    ( sleep 2147483647 | MESH_PSK="$MESH_PSK" "$OUT/controller" \
        --graph -engagement "$ENGAGEMENT" > "$OUT/controller.log" 2>&1 ) &
    pgrep -nf "$OUT/controller" > "$OUT/controller.pid" 2>/dev/null || echo $! > "$OUT/controller.pid"

    local port; port="$(wait_for_console)" || { warn "console did not come up — see $OUT/controller.log"; exit 1; }
    ok "console on http://127.0.0.1:$port"

    # Sign the session: the console gates on an operator signature, and every
    # store-backed card stays empty until it is signed.
    local signed; signed="$(api /api/exec -X POST -H 'Content-Type: application/json' \
        -d "{\"command\":\"sign-file $OUT/operator.key\",\"timeout\":10}")"
    case "$signed" in
        *signed*) ok "operator session signed" ;;
        *) warn "sign-in failed: $signed"; exit 1 ;;
    esac
}

chrome() {
    if curl -s -o /dev/null "http://127.0.0.1:$CDP_PORT/json/version"; then
        ok "reusing the Chrome already on CDP port $CDP_PORT"; return
    fi
    [ -x "$CHROME" ] || { warn "no Chrome at '$CHROME' — set \$CHROME; skipping capture"; return 1; }
    say "starting headless Chrome on CDP port $CDP_PORT"
    # --remote-allow-origins is required since Chrome 111; without it the
    # DevTools websocket upgrade is rejected and every capture fails with a
    # "bad status" that says nothing about the cause.
    rm -rf "$OUT/chrome-profile"
    "$CHROME" --headless=new --remote-debugging-port="$CDP_PORT" \
        "--remote-allow-origins=*" --user-data-dir="$OUT/chrome-profile" \
        about:blank > "$OUT/chrome.log" 2>&1 &
    echo $! > "$OUT/chrome.pid"
    sleep 4
    curl -s -o /dev/null "http://127.0.0.1:$CDP_PORT/json/version" || {
        warn "Chrome did not expose CDP — see $OUT/chrome.log"; return 1; }
    ok "CDP up"
}

# shots drives the card and captures it. Every step is a -js expression rather
# than a click: this console's panes scroll INTERNALLY, so a driver's
# page-scroll never reaches them (CLAUDE.md pitfall 166) and clicking is the
# slowest, least reproducible way to reach a given state.
shots() {
    local port; port="$(port_of_controller)" || { warn "no running console"; return 1; }
    local url="http://127.0.0.1:$port/"
    mkdir -p "$SHOTS"
    chrome || return 0

    # Start from a clean project so the capture is reproducible.
    api /api/report/delete -X POST -H 'Content-Type: application/json' -d '{}' >/dev/null || true

    say "capturing stills (scale 3 — a table in a 1x screenshot is unreadable)"
    "$OUT/uishot" -port "$CDP_PORT" -url "$url" -clip '#rw-card' \
        -js 'rwOpen()' -out "$SHOTS/01-no-project.png" | tail -1
    "$OUT/uishot" -port "$CDP_PORT" -url "$url" -clip '#rw-card' \
        -js 'rwOpen()' -js 'rwCreate()' -js 'rwShow("main.tex")' \
        -out "$SHOTS/02-scaffolded.png" | tail -1
    "$OUT/uishot" -port "$CDP_PORT" -url "$url" -clip '#rw-card' -settle 5s \
        -js 'rwOpen()' -js 'rwSync()' -out "$SHOTS/03-sync.png" | tail -1
    "$OUT/uishot" -port "$CDP_PORT" -url "$url" -clip '#rw-card' \
        -js 'rwOpen()' -js 'rwShow("generated/findings.tex")' \
        -js 'rwSideTab="outline";rwRenderSide()' -out "$SHOTS/04-findings.png" | tail -1
    "$OUT/uishot" -port "$CDP_PORT" -url "$url" -clip '#rw-card' \
        -js 'rwOpen()' -js 'rwShow("generated/notes.tex")' \
        -js 'rwSideTab="outline";rwRenderSide()' -out "$SHOTS/05-notepad.png" | tail -1
    "$OUT/uishot" -port "$CDP_PORT" -url "$url" -clip '#rw-card' \
        -js 'rwOpen()' -js 'rwShow("config.tex")' \
        -js 'rwSideTab="settings";rwRenderSide()' -out "$SHOTS/06-settings.png" | tail -1
    # The compile pane and the PDF beside the editor — the Overleaf half.
    #
    # The settle is long on purpose: Chrome's PDF viewer is a plugin that loads
    # asynchronously inside the iframe, and a 6s settle caught it mid-load and
    # captured an empty pane. The compile itself takes ~25 ms; everything after
    # that is the browser.
    "$OUT/uishot" -port "$CDP_PORT" -url "$url" -clip '#rw-card' -settle 14s \
        -js 'rwOpen()' -js 'rwCompile()' \
        -out "$SHOTS/07-compiled.png" | tail -1
    "$OUT/uishot" -port "$CDP_PORT" -url "$url" -clip '#rw-card' -settle 3s \
        -js 'rwOpen()' -js 'rwSideOn=true;rwSideTab="build";document.getElementById("rw-card").classList.add("rw-wide");rwRenderSide()' \
        -out "$SHOTS/08-build-log.png" | tail -1
    ok "stills in $SHOTS"

    say "filming the workflow (one frame per step → GIF, and MP4 if ffmpeg is here)"
    api /api/report/delete -X POST -H 'Content-Type: application/json' -d '{}' >/dev/null || true
    "$OUT/uifilm" -port "$CDP_PORT" -url "$url" -clip '#rw-card' \
        -out "$OUT/report-engine.gif" -mp4 "$OUT/report-engine.mp4" \
        -frames "$OUT/frames" \
        -js 'rwOpen()' \
        -js 'rwCreate()' \
        -js 'rwShow("main.tex")' \
        -js 'rwShow("content/30-executive-summary.tex")' \
        -js 'document.getElementById("rw-ta").value="\\section{Executive Summary}\nThe objective was reached in four days \u2014 through a service account\nwhose password was nine characters long.";document.getElementById("rw-ta").dispatchEvent(new Event("input"))' \
        -js 'rwSave()' \
        -js 'rwSync()' \
        -js 'rwShow("generated/findings.tex")' \
        -js 'rwShow("generated/notes.tex")' \
        -js 'rwSideTab="outline";rwRenderSide()' \
        -js 'rwSideTab="settings";rwRenderSide()' \
        -js 'rwCompile()' \
        -js 'rwSideTab="build";rwRenderSide()' \
        | tail -3
}

# prose writes the demo report's AUTHORED half into the project.
#
# WHY THIS STEP EXISTS. Sync generates the chapters that come from data; the
# chapters that come from judgement — the executive summary, the narrative, the
# objectives — are deliberately left as "replace this" in the template, because
# a generator cannot write them and pretending otherwise is the failure mode
# this whole engine is built to avoid. A demo whose executive summary says
# "Replace this section" demonstrates the template, not the report.
#
# So the prose lives in demos/report-engine/prose/ as plain .tex, under version
# control, and is POSTed through the same /api/report/file endpoint an operator
# types into. It is the demo's *content*, not part of the product: the shipped
# template stays neutral.
prose() {
    local port; port="$(port_of_controller)" || { warn "no running console"; return 1; }

    say "setting the engagement's report branding"
    # The branding is READ, MERGED and WRITTEN BACK: POST /api/report/settings
    # replaces the whole document, so sending only the new fields would blank
    # the client name that the engagement's own client record supplied.
    api /api/report/settings > "$OUT/branding.json"
    python3 - "$OUT/branding.json" "$OUT/branding-new.json" <<'PYB'
import json, sys
cur = json.load(open(sys.argv[1])).get("branding") or {}
cur.update({
    "title":          "Red Team Assessment",
    "subtitle":       "Core banking, SWIFT gateway and Active Directory Tier-0",
    "operation":      "Operation Harbour Light",
    "team":           "Alpha Team",
    "vendor":         "Internal Red Team",
    "author":         "alice",
    # The C2 the engagement was run from. It lands on the cover and in the
    # engagement record, because a defender reconciling this report with their
    # own telemetry needs to know which framework produced the traffic.
    "c2":             "Raccoon's Den \u00b7 mesh/HTTPS \u00b7 45s/30% jitter",
    # LITERAL PUNCTUATION IS SAFE HERE, and the distinction is worth knowing.
    # Branding values go through reportdoc.EscapeTeX on their way into
    # config.tex, which turns every character the template's T1 fonts get wrong
    # into the TeX command for it. AUTHORED PROSE in content/*.tex does not —
    # those files reach the engine as written, so they use TeX input forms
    # ("--", "``") and a test enforces it.
    "classification": "Confidential \u2013 client only",
    "footer_left":    "Confidential",
    "report_date":    "18 October 2026",
})
json.dump({"branding": cur}, open(sys.argv[2], "w"))
PYB
    api /api/report/settings -X POST -H 'Content-Type: application/json' \
        --data-binary "@$OUT/branding-new.json" >/dev/null
    ok "branding applied (config.tex rewritten)"

    say "writing the demo prose into the authored chapters"
    local n=0
    for f in "$ROOT"/demos/report-engine/prose/content/*.tex; do
        local rel="content/$(basename "$f")"
        # The body travels as JSON, built by python3 rather than by shell
        # quoting: these files contain braces, backslashes, umlauts and quotes,
        # and a hand-rolled escape of LaTeX into JSON is a bug waiting for the
        # one chapter that contains the wrong character.
        python3 - "$rel" "$f" "$OUT/prose-body.json" <<'PYP'
import json, sys
path, src, out = sys.argv[1], sys.argv[2], sys.argv[3]
json.dump({"path": path, "body": open(src, encoding="utf-8").read()}, open(out, "w"))
PYP
        local res; res="$(api /api/report/file -X POST \
            -H 'Content-Type: application/json' --data-binary "@$OUT/prose-body.json")"
        case "$res" in
            *'"ok":true'*|*'"file"'*) n=$((n+1)) ;;
            *) warn "$rel: $res" ;;
        esac
    done
    ok "$n authored chapter(s) written into the encrypted store"

    # Re-sync. Saving settings rewrites config.tex, so everything the COVER
    # reads is already current — but the C2 platform also appears in the
    # engagement record, and that is a GENERATED section. Without this the
    # record would be from before the branding was applied, which is exactly
    # the kind of quietly stale table this engine exists to prevent.
    api /api/report/sync -X POST -H 'Content-Type: application/json' -d '{}' >/dev/null
    ok "generated sections rebuilt against the new branding"
}

# pages compiles the report and renders the PDF's own pages to PNG.
#
# WHY THIS IS A SEPARATE STEP FROM shots. A screenshot of the console proves the
# card works; it does not show whether the TYPESETTING is any good, and that is
# the claim a Go-native LaTeX renderer most needs to back up. These images come
# from a renderer that is NOT this project's — poppler, or macOS CoreGraphics —
# so they double as an independent check that the PDF this console writes is one
# that other software accepts.
pages() {
    local port; port="$(port_of_controller)" || { warn "no running console"; return 1; }
    mkdir -p "$SHOTS"

    say "compiling the report (built-in renderer — no TeX installation needed)"
    api /api/report/compile -X POST -H 'Content-Type: application/json' \
        -d '{}' > "$OUT/compile.json"
    python3 - "$OUT/compile.json" <<'PYC'
import json, sys
j = json.load(open(sys.argv[1]))
if not j.get("ok"):
    print("  compile FAILED:", j.get("error") or j)
    raise SystemExit(1)
print(f"  engine {j['engine']}  ·  {j['pages']} pages  ·  {j['size']//1024} kB  ·  {j['ms']} ms")
for u in j.get("unsupported") or []:
    print(f"  ! not supported by the built-in renderer: {u}")
for w in j.get("warnings") or []:
    print(f"  ? {w}")
PYC

    api /api/report/pdf -o "$OUT/report.pdf"
    ok "PDF written to $OUT/report.pdf ($(wc -c < "$OUT/report.pdf" | tr -d ' ') bytes)"

    # Two independent renderers, in order of preference. Neither is this
    # project's own code, which is the point.
    rm -f "$SHOTS"/pdf-*.png
    if command -v pdftoppm >/dev/null 2>&1; then
        pdftoppm -png -r 110 "$OUT/report.pdf" "$SHOTS/pdf"
        ok "page images via poppler: $(ls "$SHOTS"/pdf-*.png 2>/dev/null | wc -l | tr -d ' ') page(s)"
    elif command -v qlmanage >/dev/null 2>&1; then
        qlmanage -t -s 1400 -o "$SHOTS" "$OUT/report.pdf" >/dev/null 2>&1
        mv "$SHOTS/report.pdf.png" "$SHOTS/pdf-01.png" 2>/dev/null || true
        ok "first page via macOS CoreGraphics (install poppler to get every page)"
    else
        warn "no pdftoppm and no qlmanage — the PDF is kept, its pages are not rendered"
    fi

    say "exporting the project as a .zip"
    api '/api/report/export?pdf=1' -o "$OUT/report-project.zip"
    ok "$OUT/report-project.zip ($(wc -c < "$OUT/report-project.zip" | tr -d ' ') bytes)"
    python3 - "$OUT/report-project.zip" <<'PYZ'
import sys, zipfile
z = zipfile.ZipFile(sys.argv[1])
names = z.namelist()
print(f"  {len(names)} entries; builds with: tectonic --untrusted main.tex")
for n in ("main.tex", "config.tex", "bib/mitre_ttps.bib", "README.md", "report.pdf"):
    print(f"    {'OK ' if n in names else '-- '} {n}")
PYZ
}

# facts prints what the run actually produced, read back out of the API rather
# than asserted here — a demo that claims a number it did not measure is worse
# than one that claims nothing.
facts() {
    say "what the engine produced, read back from the API"
    # The JSON goes through a FILE, not a pipe: `python3 - <<EOF` takes its
    # program from stdin, so a heredoc and a pipe cannot both be stdin — the
    # piped payload is silently discarded and json.load sees nothing.
    api /api/report/project > "$OUT/project.json"
    python3 - "$OUT/project.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
if not d.get("exists"):
    print("  (no project — run 'start' or 'shots' first)"); raise SystemExit
files, assets = d.get("files") or [], d.get("assets") or []
auth = [f for f in files if f["kind"] == "authored"]
gen  = [f for f in files if f["kind"] != "authored"]
b    = d.get("branding") or {}
print(f"  engagement      {d.get('active')}")
print(f"  client          {b.get('company')}   (from the engagement's client record)")
print(f"  assessment id   {b.get('assessment')}")
print(f"  files           {len(files)}  ({len(auth)} authored · {len(gen)} generated)")
print(f"  assets          {len(assets)}")
for a in assets:
    print(f"    · {a['path']}  {a['mime']}  {a['size']}B  from={a.get('source')}")
body = {f["path"]: f["body"] for f in files}
fin  = body.get("generated/findings.tex", "")
notes= body.get("generated/notes.tex", "")
bib  = body.get("bib/mitre_ttps.bib", "")
print(f"  findings.tex    {fin.count(chr(92)+'finding{')} \\finding calls, "
      f"{fin.count(chr(92)+'cite{')} citations")
print(f"  notes.tex       {notes.count(chr(92)+'includegraphics')} screenshot figure(s)")
print(f"  bibliography    {bib.count('@book{')} entries (narrowed to what is cited)")
masked = sum(fin.count(m) for m in ("***", "…"))
print(f"  secret mask     {masked} masked value(s) in the generated findings")
PY
    api '/api/report/pdf?meta=1' > "$OUT/build.json"
    python3 - "$OUT/build.json" <<'PYB'
import json, sys
d = json.load(open(sys.argv[1]))
b = d.get("build") or {}
if not b.get("exists"):
    print("  pdf             not compiled yet (run 'pages')"); raise SystemExit
print(f"  pdf             {b['pages']} pages · {b['size']//1024} kB · engine={b['engine']}"
      + ("   [STALE — the project changed since this build]" if d.get("stale") else ""))
PYB
}

status() {
    local port; port="$(port_of_controller || true)"
    echo ""
    echo -e "${C_G}  ── Report Engine demo · perimeter ─────────────────────────────${C_R}"
    if [ -n "$port" ] && curl -s -o /dev/null "http://127.0.0.1:$port/"; then
        echo -e "  console      ${C_C}http://127.0.0.1:$port/${C_R}   → Engagement ▾ → 📄 Report Writer"
    else
        echo -e "  console      ${C_Y}not running${C_R} (run 'start')"
    fi
    echo    "  engagement   $ENGAGEMENT"
    echo    "  MESH_PSK     $MESH_PSK   (the store key is derived from this)"
    echo    "  operator key $OUT/operator.key   (sign-in; gitignored)"
    echo    "  store        $HOME/.cache/app-build/engagements/$ENGAGEMENT/store.db"
    echo    "  stills       $SHOTS/*.png"
    echo    "  film         $OUT/report-engine.gif  ·  $OUT/report-engine.mp4"
    echo    "  pdf          $OUT/report.pdf   ·  pages: $SHOTS/pdf-*.png"
    echo    "  export       $OUT/report-project.zip"
    echo    "  logs         $OUT/{rascal,controller,chrome}.log"
    echo -e "${C_G}  ───────────────────────────────────────────────────────────────${C_R}"
    echo ""
}

stop() {
    say "stopping"
    for p in controller rascal chrome; do
        if [ -f "$OUT/$p.pid" ]; then
            kill "$(cat "$OUT/$p.pid")" 2>/dev/null || true
            rm -f "$OUT/$p.pid"
            ok "$p stopped"
        fi
    done
    # Match by path, because the console is started inside a subshell pipeline
    # and the recorded pid can be the subshell rather than the binary.
    pkill -f "$OUT/controller" 2>/dev/null || true
    pkill -f "$OUT/rascal" 2>/dev/null || true
    rm -rf "$OUT/chrome-profile"
    dim "artifacts kept in $OUT (gitignored); the seeded engagement is kept too —"
    dim "remove it with: rm -rf \"$HOME/.cache/app-build/engagements/$ENGAGEMENT\""
}

case "${1:-start}" in
    start)
        seed; keys; build; run; shots; prose; pages; facts; status ;;
    shots)
        # shellcheck disable=SC1091
        [ -f "$OUT/demo-key.env" ] && . "$OUT/demo-key.env"
        shots; prose; pages; facts; status ;;
    prose)  prose ;;
    pages)  pages ;;
    facts)  facts ;;
    status) status ;;
    stop)   stop ;;
    -h|--help|help)
        grep '^#' "$0" | sed 's/^# \{0,1\}//' ;;
    *) echo "usage: $0 [start|shots|facts|status|stop]" >&2; exit 2 ;;
esac
