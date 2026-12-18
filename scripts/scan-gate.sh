#!/usr/bin/env bash
#
# scan-gate.sh — run a third-party YARA ruleset over this framework's own
# builds, and fail when the result moves.
#
# WHAT THIS GATE IS FOR. The capability module plane exists so that a build can
# leave a dependency-heavy group out of the binary and fetch it later. The claim
# behind that is partly a DETECTION claim: a narrower build carries fewer of the
# strings a scanner matches on. This script is the measurement of that claim,
# against somebody else's rules rather than our own.
#
# THREE TIERS, because a gate with one tier is either flattering or permanently
# red:
#
#   MUST_CLEAR   rules that must NOT fire on the module core. If one does, the
#                carve-out stopped working and the gate exits non-zero.
#   KNOWN_FIRES  rules that DO fire on the module core today, each with the
#                reason recorded below. The gate exits non-zero if one of them
#                STOPS firing — that is good news, and the point of failing on
#                it is that somebody must then move it to MUST_CLEAR instead of
#                leaving a stale exemption behind.
#   anything else firing is unexpected and exits non-zero.
#
# The second tier is the one that keeps this script honest. A gate that only
# listed what already passes would have recorded "the module core is clean" and
# been wrong.
#
# Usage:
#   scripts/scan-gate.sh            offline; uses the vendored rules
#   scripts/scan-gate.sh --full     fetches the pinned upstream tarball and runs
#                                   all 1057 rules (needs network)
#   scripts/scan-gate.sh --keep     keep the build/scan directory
#
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

VENDOR="detection/third-party/elastic-protections-artifacts"
PIN="a87715d87a2babd51b37ff6c55f104fe7e567911"

FULL=0
KEEP=0
for a in "$@"; do
  case "$a" in
    --full) FULL=1 ;;
    --keep) KEEP=1 ;;
    -h|--help) sed -n '2,32p' "${BASH_SOURCE[0]}"; exit 0 ;;
    *) echo "unknown argument: $a" >&2; exit 2 ;;
  esac
done

OUT="$(mktemp -d)"
cleanup() { [ "$KEEP" = 1 ] || rm -rf "$OUT"; }
trap cleanup EXIT
[ "$KEEP" = 1 ] && echo "keeping $OUT"

fail=0
note() { printf '  %s\n' "$*"; }
bad()  { printf '  ✗ %s\n' "$*"; fail=1; }
ok()   { printf '  ✓ %s\n' "$*"; }

command -v yara  >/dev/null || { echo "yara is not installed; this gate cannot run"  >&2; exit 2; }
command -v yarac >/dev/null || { echo "yarac is not installed; this gate cannot run" >&2; exit 2; }

# ── The artefacts ────────────────────────────────────────────────────────────
#
# Three builds, windows/amd64, because that is the platform the rules target and
# the platform the premise was measured on:
#
#   full    everything compiled in
#   core    the MODULE CORE: every DELIVERABLE group excluded, so each is
#           fetched at runtime instead. Note this keeps `bof`, whose manifest
#           verdict is "plane" rather than "deliverable" — the loader is part of
#           the core, not something delivered. That single fact is why two rules
#           still fire; see KNOWN_FIRES.
#   sleeper the narrowest shipping profile, which drops `bof` as well. It is
#           here as the CONTROL: if sleeper ever stops being clean, the problem
#           is not the module plane.
#
# The deliverable set is pkg/capmod/plan/manifest.go's VerdictDeliverable
# groups. It is written out rather than derived because a shell script deriving
# it from Go source would be a second, divergent copy of the manifest; the
# bidirectional manifest test in pkg/capmod/plan is what keeps the Go side
# honest, and if this list drifts the gate's own numbers move and say so.
CORE_TAGS="nocap_recon,nocap_lateral,nocap_creds,nocap_cloud,nocap_vmloot,nocap_mail"
SLEEPER_TAGS="nocap_recon,nocap_lateral,nocap_bof,nocap_media,nocap_tap,nocap_relay,nocap_creds,nocap_cloud,nocap_vmloot,nocap_mail,nocap_netintel,nocap_ioring,nocap_privesc"

build() { # $1=name $2=tags
  local f="$OUT/$1"
  if CGO_ENABLED=0 GOOS=windows GOARCH=amd64 \
       go build -tags "$2" -ldflags="-s -w" -trimpath -o "$f" ./rascal/ 2>"$OUT/build.err"; then
    printf '  built %-8s %10d bytes\n' "$1" "$(wc -c <"$f")"
  else
    bad "building $1 failed:"; sed 's/^/      /' "$OUT/build.err"
  fi
}

echo "== 1. build the artefacts (windows/amd64, -s -w -trimpath) =="
build full    ""
build core    "$CORE_TAGS"
build sleeper "$SLEEPER_TAGS"
[ "$fail" -eq 0 ] || { echo; echo "SCAN GATE FAILED (build)"; exit 1; }

# ── The ruleset ──────────────────────────────────────────────────────────────
echo
if [ "$FULL" = 1 ]; then
  echo "== 2. ruleset: the FULL pinned upstream set =="
  if ! curl -sSL --max-time 300 "https://codeload.github.com/elastic/protections-artifacts/tar.gz/$PIN" -o "$OUT/pa.tar.gz"; then
    # A gate that skips when a download fails reports success for the wrong
    # reason. --full is explicit, so its failure is a failure.
    bad "could not fetch the pinned ruleset; --full cannot be satisfied"
    echo; echo "SCAN GATE FAILED (fetch)"; exit 1
  fi
  tar xzf "$OUT/pa.tar.gz" -C "$OUT"
  RULEDIR="$OUT/protections-artifacts-$PIN/yara/rules"
  note "pin $PIN, $(ls "$RULEDIR" | wc -l | tr -d ' ') rule files"
else
  echo "== 2. ruleset: the vendored subset (offline) =="
  RULEDIR="$VENDOR/yara-rules"
  note "$VENDOR at pin $PIN, $(ls "$RULEDIR"/*.yar | wc -l | tr -d ' ') rule files"
  note "the subset is justified by a --full run; see $VENDOR/README.md"
fi

# yara takes exactly ONE rules file per invocation, so many rules need an index
# of includes. (The two-target form `yara rules.yar a b` hands the first path to
# the RULE COMPILER — detection/yara/rly_artefact.yar records that trap.)
( cd "$RULEDIR" && for f in *.yar; do echo "include \"$f\""; done ) > "$OUT/index.yar.tmp"
cp "$OUT/index.yar.tmp" "$RULEDIR/_scan_gate_index.yar"
trap 'rm -f "$RULEDIR/_scan_gate_index.yar"; cleanup' EXIT
if ! yarac "$RULEDIR/_scan_gate_index.yar" "$OUT/all.compiled" 2>"$OUT/yarac.err"; then
  bad "the ruleset does not compile:"; sed 's/^/      /' "$OUT/yarac.err"
  echo; echo "SCAN GATE FAILED (compile)"; exit 1
fi
ok "ruleset compiles"

# ── Scan ─────────────────────────────────────────────────────────────────────
echo
echo "== 3. rule x artefact =="
for a in full core sleeper; do
  yara -C "$OUT/all.compiled" "$OUT/$a" 2>"$OUT/scan.$a.err" | awk '{print $1}' | sort -u > "$OUT/hits.$a"
  # A scan error is NOT a non-zero exit from yara, so the output has to be read.
  [ -s "$OUT/scan.$a.err" ] && note "yara stderr for $a: $(tr '\n' ' ' <"$OUT/scan.$a.err")"
  n=$(wc -l <"$OUT/hits.$a" | tr -d ' ')
  printf '  %-8s %2d rule(s): %s\n' "$a" "$n" "$(tr '\n' ' ' <"$OUT/hits.$a")"
done

# ── The three tiers ──────────────────────────────────────────────────────────
#
# MUST_CLEAR: measured to fire on `full` and NOT on `core`, i.e. the carve-out
# is what removes it. Wallet-class strings come from the credential and
# VM-looting groups, all of which are deliverable.
MUST_CLEAR="Macos_Infostealer_Wallets_8e469ea0"

# KNOWN_FIRES, with the reason, because an exemption without one is just a
# lowered bar:
#
#   Windows_Hacktool_COFFLoader_81ba13b8   condition: 5 of ($a*) or 1 of ($b*)
#   Windows_Trojan_CobaltStrike_a56b820f   condition: 1 of ($a*) or 5 of ($b*)
#                                                     or 5 of ($c*)
#
# Both match on Beacon API symbol names, and both still fire on the module core
# AFTER the Go symbol table was re-keyed by hash. That is not a failure of the
# re-keying — the Go code's contribution was measured at zero — it is that the
# surviving names are inside the OBJECT FILES this tree embeds
# (pkg/bof/*/objs/*.o), in their own symbol tables and COFF import thunks. The
# loader needs those symbol tables in order to resolve them, so no change to Go
# code can remove them; storing the objects encoded at rest would, and that is a
# different technique in ten other packages.
#
# `sleeper` is clean precisely because it drops `nocap_bof` and so embeds no
# objects at all. The module core keeps `bof` (verdict "plane"), and therefore
# keeps the objects.
KNOWN_FIRES="Windows_Hacktool_COFFLoader_81ba13b8 Windows_Trojan_CobaltStrike_a56b820f"

echo
echo "== 4. verdict =="

for r in $MUST_CLEAR; do
  if grep -qxF "$r" "$OUT/hits.core"; then
    bad "$r FIRES on the module core — it is on the must-clear list, so the carve-out has stopped removing its strings"
  else
    ok "$r does not fire on the module core"
  fi
  # Vacuity counter-check: a must-clear rule that fires on NOTHING proves
  # nothing about the carve-out. This is the guard that could not have failed,
  # and the repo has shipped one of those before.
  if ! grep -qxF "$r" "$OUT/hits.full"; then
    bad "$r does not fire on the FULL build either, so the check above is vacuous: the rule, or the strings it matches, changed"
  else
    ok "$r fires on the full build, so the check above is not vacuous"
  fi
done

for r in $KNOWN_FIRES; do
  if grep -qxF "$r" "$OUT/hits.core"; then
    note "known: $r still fires on the module core (embedded object symbol tables; see the comment in this script)"
  else
    bad "$r NO LONGER fires on the module core. This is good news and it is still a failure: move it from KNOWN_FIRES to MUST_CLEAR, re-measure, and record what changed."
  fi
done

# Unexpected hits: anything on the core that is in neither list.
for r in $(cat "$OUT/hits.core"); do
  case " $MUST_CLEAR $KNOWN_FIRES " in
    *" $r "*) ;;
    *) bad "$r fires on the module core and is in neither list — a rule nobody has looked at" ;;
  esac
done

# The control.
if [ -s "$OUT/hits.sleeper" ]; then
  bad "the sleeper profile is no longer clean ($(tr '\n' ' ' <"$OUT/hits.sleeper")) — this is not a module-plane problem"
else
  ok "sleeper is clean (the control)"
fi

echo
if [ "$fail" -ne 0 ]; then echo "SCAN GATE FAILED"; exit 1; fi
echo "scan gate passed"
