#!/usr/bin/env bash
# seed-demo-data.sh — populate an engagement's encrypted store with a realistic
# demo dossier (client, plan/timeline, report findings, harvest findings, CTI
# threat group, threat-actor personas, attack-flow graph, audit trail) so the
# graph UI's Engagement / Report / Threat Profile / Attack Flow tabs have
# something to render.
#
# Unlike docker-live-demo.sh (which seeds a live mesh), this seeds the offline,
# adiantum-encrypted store DIRECTLY via cmd/seeddemo — no rascal/controller
# needed to write it. The store key is derived from $MESH_PSK, so you MUST later
# launch the controller with the SAME PSK to read it back.
#
#   ./demos/reporting-seed/seed-demo-data.sh                 # seed engagement "demo-nordbruecke"
#   ./demos/reporting-seed/seed-demo-data.sh -n my-engmt     # custom name
#   ./demos/reporting-seed/seed-demo-data.sh --view          # seed, then launch the graph UI to view it
#   ./demos/reporting-seed/seed-demo-data.sh --seed-only     # seed only, no prompt (headless / CI)
#
# With neither --view nor --seed-only on a TTY, the script ASKS whether to also
# open the graph UI. The store's PSK ("login" key to read it back) is printed.
#
# Env: MESH_PSK (default: a fixed demo PSK, printed so you can reuse it).
set -euo pipefail

cd "$(dirname "$0")/../.."

ENGAGEMENT="demo-nordbruecke"
VIEW=0
VIEW_SET=0
: "${MESH_PSK:=demo-engagement-psk-2026}"   # fixed demo default; override by exporting MESH_PSK

while [ $# -gt 0 ]; do
  case "$1" in
    -n|--engagement) ENGAGEMENT="$2"; shift 2 ;;
    --view)          VIEW=1; VIEW_SET=1; shift ;;
    --seed-only)     VIEW=0; VIEW_SET=1; shift ;;
    -h|--help)
      grep '^#' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "unknown arg: $1" >&2; exit 2 ;;
  esac
done

# No explicit choice and a TTY → ask headless (seed only) vs interactive (open UI).
if [ "$VIEW_SET" -eq 0 ] && [ -t 0 ]; then
  echo "▸ After seeding, what next?"
  echo "  1) seed only    — write the store and exit (default)"
  echo "  2) open the UI  — seed, then launch the graph UI to view the dossier"
  printf "  choice [1]: "
  read -r _ans || _ans=""
  case "$_ans" in 2|v|view) VIEW=1 ;; *) VIEW=0 ;; esac
fi

export MESH_PSK

echo "▶ seeding demo dossier into engagement '$ENGAGEMENT'"
echo "  MESH_PSK = $MESH_PSK   (the store key is derived from this — reuse it to view)"
echo

# The store package needs the default (non-'nosqlite') build; `go run` uses it.
go run ./cmd/seeddemo -engagement "$ENGAGEMENT"

if [ "$VIEW" -eq 1 ]; then
  echo
  echo "▶ launching the graph UI (Ctrl-C to stop)…"
  echo "  note: the controller needs a local rascal running for the full REPL;"
  echo "        the read-only graph tabs render the seeded store regardless."
  echo
  go build -o /tmp/seeddemo-controller ./controller/
  exec /tmp/seeddemo-controller --graph -engagement "$ENGAGEMENT"
else
  echo
  echo "next: view it with the SAME PSK —"
  echo "  MESH_PSK=$MESH_PSK go run ./controller --graph -engagement $ENGAGEMENT"
  echo "  (or re-run this script with --view)"
fi
