#!/usr/bin/env bash
# check-profiles.sh — capability-profile tripwires (docs/BUILD_PROFILES_BLUEPRINT.md §8).
#
# Verifies the things that can only be checked on an actually-built, scoped
# binary and therefore cannot live in `go test`:
#
#   3. matrix build   — every profile compiles for windows/linux/darwin
#   4. size budget    — a profile may not exceed its documented ceiling
#   5. no-leak        — gated dependencies really left the link
#   7. API denylist   — the capability-specific Win32 API-name strings are gone
#
# Honest scope: the API check distinguishes names that are OURS (they vanish
# completely) from names that golang.org/x/sys/windows also declares (their count
# drops, but core keeps the baseline table). Only the first set is asserted to be
# absent — claiming more would be false. The same discipline applies to the
# relayalt sections (§4c, §5b, §7b): what that tag withholds is a string table,
# not a dependency, and each of those sections records the measurement that
# decided which strings and packages could honestly be asserted absent.
#
# Usage: scripts/check-profiles.sh [--keep]   (--keep leaves the binaries in $OUT)
set -uo pipefail
cd "$(dirname "$0")/.."

OUT="${TMPDIR:-/tmp}/rd-profile-check.$$"
mkdir -p "$OUT"
KEEP=0
[ "${1:-}" = "--keep" ] && KEEP=1
cleanup() { [ "$KEEP" = 1 ] || rm -rf "$OUT"; }
trap cleanup EXIT

fail=0
note() { printf '  %s\n' "$*"; }
bad()  { printf '  ✗ %s\n' "$*"; fail=1; }
ok()   { printf '  ✓ %s\n' "$*"; }

# profile → nocap tags (MUST mirror pkg/capset; the capset unit tests lock the
# table itself, this only has to stay in sync with the profile NAMES).
tags_for() {
  case "$1" in
    full)     echo "" ;;
    standard) echo "nocap_media,nocap_tap,nocap_relay,nocap_cloud,nocap_vmloot,nocap_mail,nocap_netintel,nocap_ioring,nocap_privesc" ;;
    minimal)  echo "nocap_recon,nocap_lateral,nocap_media,nocap_tap,nocap_relay,nocap_creds,nocap_cloud,nocap_vmloot,nocap_mail,nocap_netintel,nocap_ioring,nocap_privesc" ;;
    sleeper)  echo "nocap_recon,nocap_lateral,nocap_bof,nocap_media,nocap_tap,nocap_relay,nocap_creds,nocap_cloud,nocap_vmloot,nocap_mail,nocap_netintel,nocap_ioring,nocap_privesc" ;;
  esac
}
# Ceilings in MiB (windows/amd64, -s -w, no garble). These are the MEASURED sizes
# plus ~1 MB headroom, i.e. REGRESSION tripwires — not the aspirational numbers in
# the blueprint, which additionally assume the libp2p-facade removal (~7 MB) and
# garble -tiny (~3.8 MB). Both are separate, out-of-scope batches; lower these
# ceilings when they land.
budget_for() {
  case "$1" in
    full) echo 39 ;; standard) echo 38 ;; minimal) echo 35 ;; sleeper) echo 34 ;;
  esac
}

PROFILES="full standard minimal sleeper"

echo "== 3. matrix build (windows, linux, darwin) =="
for p in $PROFILES; do
  t="$(tags_for "$p")"
  for os in windows linux darwin; do
    o="$OUT/${p}-${os}"
    if [ -z "$t" ]; then
      CGO_ENABLED=0 GOOS=$os GOARCH=amd64 go build -ldflags="-s -w" -o "$o" ./rascal/ 2>"$OUT/err" || { bad "$p/$os failed:"; sed 's/^/      /' "$OUT/err"; continue; }
    else
      CGO_ENABLED=0 GOOS=$os GOARCH=amd64 go build -tags "$t" -ldflags="-s -w" -o "$o" ./rascal/ 2>"$OUT/err" || { bad "$p/$os failed:"; sed 's/^/      /' "$OUT/err"; continue; }
    fi
  done
  ok "$p builds for windows/linux/darwin"
done

echo "== 3b. scoped unit tests (gated commands answer with a stub) =="
if go test -tags "$(tags_for minimal)" ./pkg/command/ -run Scoped >"$OUT/scoped" 2>&1; then
  ok "scoped stub contract holds under the minimal tag set"
else
  bad "scoped unit tests failed:"; sed 's/^/      /' "$OUT/scoped"
fi

echo "== 4. size budget (windows/amd64) =="
for p in $PROFILES; do
  f="$OUT/${p}-windows"; [ -f "$f" ] || continue
  mb=$(( $(wc -c <"$f") / 1048576 ))
  lim=$(budget_for "$p")
  if [ "$mb" -gt "$lim" ]; then bad "$p is ${mb} MB, budget ${lim} MB"; else ok "$p ${mb} MB (budget ${lim} MB)"; fi
done

echo "== 4b. size budget: ratatoskr overlay build (windows/amd64, meshalt tag) =="
# MEASURED: full rascal without meshalt ~39 MiB, with meshalt ~40 MiB (plain go build -s -w).
# Delta is ~1 MiB; budget is full ceiling + 2 MB headroom = 41 MB.
# This is separate from the main profile loop because meshalt is an opt-in tag,
# not a capset profile. The garble delta (~1.25 MiB) is consistent with this.
ratatoskr_bin="$OUT/ratatoskr-windows"
if CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -tags meshalt -ldflags="-s -w" -o "$ratatoskr_bin" ./rascal/ 2>"$OUT/err"; then
  mb=$(( $(wc -c <"$ratatoskr_bin") / 1048576 ))
  lim=41
  if [ "$mb" -gt "$lim" ]; then bad "ratatoskr is ${mb} MB, budget ${lim} MB"; else ok "ratatoskr ${mb} MB (budget ${lim} MB)"; fi
else
  bad "ratatoskr meshalt build failed:"; sed 's/^/      /' "$OUT/err"
fi

echo "== 4c. size budget: gjallarhorn relay build (windows/amd64, relayalt tag) =="
# NOTHING RUNS THIS SECTION EXCEPT A PERSON TYPING THE COMMAND. Said here
# because this is the file someone opens when deciding whether the budget
# protects them. VERIFIED, not assumed: `grep -rn check-profiles .github/`
# matches only two COMMENTS in ci.yml (:113 and the relayalt test leg's "what
# it does not cover" note) and no `run:` line; `grep -n check-profiles
# Makefile` matches nothing; scripts/ci-local.sh does not call it. The one
# other caller in the tree is scripts/wiki-tour's "capability-profiles"
# manifest entry, which is a human-run documentation tool and appears in no
# workflow either.
#
# WHICH OF THIS FEATURE'S FOUR GATES DO HAVE A CI HOME, so the asymmetry is
# visible rather than implied: §5b (no-leak) and the SOURCE-level half of §7b
# are both mirrored into pkg/rlymesh/artefact_test.go, which carries no build
# tag and so executes in both of ci.yml's test legs. THIS SECTION AND §7b's
# BINARY-level half are mirrored nowhere: no workflow builds a rascal and
# measures its size or reads its bytes. So the honest reading of the ceiling
# below is "a tripwire for whoever runs this script", not "a tripwire on every
# push".
#
# MEASURED on ec10382, CGO_ENABLED=0 GOOS=windows GOARCH=amd64, plain go build -s -w:
#   untagged rascal  41,244,160 bytes  (39.33 MiB)
#   relayalt rascal  41,463,296 bytes  (39.54 MiB)
#   delta               219,136 bytes  ( 0.21 MiB)
#
# THE DELTA IS 0.21 MiB AND NOT A FEW MEGABYTES, and that number is the honest
# summary of what this tag buys: NOTHING in size. `go list -deps ./rascal/`
# links 76 pion packages — webrtc, turn, dtls, sctp, ice, stun — WITHOUT the
# tag, pulled in by go-libp2p's default transports, and the count is 76 with the
# tag too. So relayalt withholds a string table (see §7b below), not a
# dependency. A budget here is therefore purely a REGRESSION TRIPWIRE: it has
# no capability to reserve headroom for.
#
# CEILING 40 MB, and the arithmetic matters because the comparison is in
# truncated integer MiB like the four profile budgets above. mb=40 passes and
# mb=41 fails, so the tripwire goes off at 41*1048576 = 42,991,616 bytes —
# 1,528,320 bytes (1.46 MiB) above the measurement. That is the "measured plus
# ~1 MB headroom" this was asked for; it is stated in bytes because 39 -> 40 as
# an integer hides where the real edge is.
gjallarhorn_bin="$OUT/gjallarhorn-windows"
if CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -tags relayalt -ldflags="-s -w" -o "$gjallarhorn_bin" ./rascal/ 2>"$OUT/err"; then
  mb=$(( $(wc -c <"$gjallarhorn_bin") / 1048576 ))
  lim=40
  if [ "$mb" -gt "$lim" ]; then bad "gjallarhorn is ${mb} MB, budget ${lim} MB"; else ok "gjallarhorn ${mb} MB (budget ${lim} MB, measured $(wc -c <"$gjallarhorn_bin") bytes)"; fi
else
  bad "gjallarhorn relayalt build failed:"; sed 's/^/      /' "$OUT/err"
fi

echo "== 4d. size budget: the MODULE CORE (windows/amd64, every deliverable group excluded) =="
# The capability module plane's own build: every group whose manifest verdict is
# VerdictDeliverable is left out of the binary and fetched at runtime instead.
# `bof` is NOT excluded here — its verdict is "plane", so the loader is part of
# the core rather than something delivered.
#
# MEASURED, CGO_ENABLED=0 GOOS=windows GOARCH=amd64, -s -w -trimpath:
#   full build   41,164,800 bytes  (39.25 MiB)
#   module core  36,026,368 bytes  (34.35 MiB)
#   saving        5,138,432 bytes  ( 4.90 MiB, 12.5%)
#
# THIS CEILING IS IN BYTES AND NOT IN TRUNCATED MiB, which breaks with the four
# profile budgets above, and the reason is measured rather than stylistic. The
# cost of re-adding each deliverable group to the core, same host, same flags:
#
#   recon    +3,950,592   lateral  +1,163,776   creds   +424,960
#   cloud      +301,568   vmloot     +301,568   mail    +104,960
#
# In truncated MiB the natural ceiling would be 35 (measured 34 + 1). That fails
# only at mb>=36, i.e. 37,748,736 bytes — 1,722,368 bytes of headroom — which
# catches `recon` coming back and MISSES `lateral` (37,190,144 bytes reads as
# mb=35 and passes). A ceiling that cannot notice a whole capability group
# re-entering the binary is the kind of guard this repo has shipped before and
# then had to go back and fix.
#
# So: 36,726,368 bytes, the measurement plus 700,000. It catches `recon` and
# `lateral`. It does NOT catch any one of the four small groups on its own —
# mail is 105 KB and no ceiling that noticed it would survive ordinary growth —
# but it does catch any two of creds/cloud/vmloot together (>= 603,136). That
# asymmetry is the honest limit of a size gate: the thing that actually asserts
# which groups are compiled out is the capset guard in pkg/command, not a
# number of bytes.
core_tags="nocap_recon,nocap_lateral,nocap_creds,nocap_cloud,nocap_vmloot,nocap_mail"
core_bin="$OUT/modulecore-windows"
if CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -tags "$core_tags" -ldflags="-s -w" -trimpath -o "$core_bin" ./rascal/ 2>"$OUT/err"; then
  cb=$(wc -c <"$core_bin")
  lim=36726368
  if [ "$cb" -gt "$lim" ]; then
    bad "the module core is ${cb} bytes, ceiling ${lim} — a deliverable group is back in the binary, or something else grew by more than 700 KB"
  else
    ok "module core ${cb} bytes (ceiling ${lim}, measured 36026368)"
  fi
else
  bad "module core build failed:"; sed 's/^/      /' "$OUT/err"
fi

echo "== 4e. the Beacon API symbol table is not keyed by name again =="
# The Beacon API table used to be keyed by the symbol names, so all 21 sat in
# .rodata of every binary linking pkg/bof — the string table
# Windows_Hacktool_COFFLoader matches on. It is keyed by an FNV-1a/32 hash now,
# and the bridge functions were renamed so they no longer carry the API names
# either (go_BeaconPrintf -> go_apiPrintf, cbBeaconIsAdmin -> cbIsAdmin).
#
# WHAT IS *NOT* ASSERTED HERE, because it cannot be true: a count of zero. The
# object files this tree embeds (pkg/bof/*/objs/*.o) carry the names in their
# own symbol tables and COFF import thunks, and the loader needs those in order
# to resolve them. MEASURED on the windows build: 26 occurrences of the 21
# names, all explained by embedded objects, against 36 in the objects
# themselves. A tripwire demanding 0 would be red forever and would then be
# deleted.
#
# The invariant that IS true and IS asserted: the Go code contributes nothing,
# i.e. for every name, the binary does not contain more occurrences than the
# embedded objects explain. That is exactly what
# pkg/bof.TestGoCodeContributesNoBeaconLiterals computes, over two builds
# (windows/amd64 cgo=0 and the host with cgo=1 — the COFF loader and the cgo
# loaders have separate bridge families). It is RUN here rather than
# reimplemented in shell: a second copy of the invariant is a second thing to
# get wrong, and this repo's review rubric treats a duplicated logic block as a
# defect.
if go test ./pkg/bof/ -run TestGoCodeContributesNoBeaconLiterals -count=1 -v >"$OUT/beacon" 2>&1; then
  # `go test -run <name that matches nothing>` prints "no tests to run" and
  # EXITS 0. So the exit code alone would turn a rename of the test into a
  # silently passing gate — the same shape as the cached PASS that once hid a
  # real violation in this tree, and as the scoped test whose name stopped
  # matching the -run filter. Require the RUN line.
  if grep -q "^--- PASS: TestGoCodeContributesNoBeaconLiterals" "$OUT/beacon"; then
    ok "no Beacon API name literal comes from Go code (pkg/bof literal tripwire)"
  else
    bad "pkg/bof's literal tripwire did not run — it was probably renamed, so this gate was passing on an empty selection:"
    sed 's/^/      /' "$OUT/beacon" | head -5
  fi
else
  bad "the Beacon API name literals are back in Go code:"; sed 's/^/      /' "$OUT/beacon"
fi

echo "== 5. no-leak: gated dependencies left the link =="
# Without -tags meshalt the default rascal must not link any yggdrasil or Arceliar package.
for dep in yggdrasil-network Arceliar/; do
  n=$(CGO_ENABLED=0 GOOS=windows go list -deps ./rascal/ 2>/dev/null | grep -c "$dep")
  if [ "$n" -ne 0 ]; then bad "untagged rascal still links $dep ($n packages)"; else ok "untagged rascal does not link $dep"; fi
done
# minimal drops pkg/recon -> go-ldap, gokrb5, goxpath, masterzen/winrm
for dep in gokrb5 goxpath go-ldap masterzen/winrm go-smb2; do
  n=$(CGO_ENABLED=0 GOOS=windows go list -deps -tags "$(tags_for minimal)" ./rascal/ 2>/dev/null | grep -c "$dep")
  if [ "$n" -ne 0 ]; then bad "minimal still links $dep ($n packages)"; else ok "minimal no longer links $dep"; fi
done

# ── 5b. no-leak: the relayalt tag, and ONLY the claim that is true ──────────
#
# THE CLAIM IS NOT "the untagged rascal does not link the relay packages."
# MEASURED: `go list -deps ./rascal/` without the tag reaches pkg/rlymesh,
# pkg/rlysig AND pkg/rlysibling, by direct import (rascal and pkg/node and
# pkg/transport -> pkg/rlymesh; pkg/rlymesh -> pkg/rlysig; pkg/command ->
# pkg/rlysibling). That is how the off-switch works: the *_off.go halves are
# what let a default build compile and then refuse with ErrNotCompiled, and
# pkg/rlysibling is untagged because delivery is meant to exist in a default
# build — pkg/rlysibling/gating_test.go asserts that two-sidedly.
#
# THE CLAIM THAT IS TRUE is about the two packages with NO untagged half: every
# Go file in pkg/rlyback (the four signalling backends) and pkg/rlycreds (the
# anonymous visitor-credential fetch, which owns three of the four strings in
# §7b) carries //go:build relayalt, so untagged there is no package there at
# all. Both directions are checked — absent untagged, PRESENT tagged — because
# the first half alone would be satisfied by deleting the feature.
#
# pkg/rlymesh/artefact_test.go holds the same assertion as a test, for all three
# platforms, and it is the copy that runs in CI; this one is here because a
# human running this script should see the gate and the sentence together.
for dep in pkg/rlyback pkg/rlycreds; do
  off=$(CGO_ENABLED=0 GOOS=windows go list -deps ./rascal/ 2>/dev/null | grep -c "internal/sync-mesh/$dep\$")
  on=$(CGO_ENABLED=0 GOOS=windows go list -deps -tags relayalt ./rascal/ 2>/dev/null | grep -c "internal/sync-mesh/$dep\$")
  if [ "$off" -ne 0 ]; then bad "untagged rascal still links $dep — the tag is cosmetic"; \
  elif [ "$on" -ne 1 ]; then bad "relayalt rascal does NOT link $dep, so the check above is vacuous"; \
  else ok "$dep leaves the untagged link and is present under relayalt"; fi
done
# The narrowness, asserted rather than written down: these three are IN the
# untagged cone on purpose, and a clean two-package no-leak must not be widened
# into the false sentence above without this failing first.
for dep in pkg/rlymesh pkg/rlysig pkg/rlysibling; do
  off=$(CGO_ENABLED=0 GOOS=windows go list -deps ./rascal/ 2>/dev/null | grep -c "internal/sync-mesh/$dep\$")
  if [ "$off" -ne 1 ]; then bad "untagged rascal no longer links $dep — the no-leak sentence in this section is now wrong; re-measure before editing it"; else ok "$dep is in the untagged cone, as the narrow claim requires"; fi
done

echo "== 7. API-name denylist (strings that are OURS alone) =="
# These come only from our own NewProc sites, so they must be GONE.
assert_absent() { # $1=profile $2..=strings
  local p="$1"; shift
  local f="$OUT/${p}-windows"
  for s in "$@"; do
    if strings -a "$f" | grep -q "$s"; then bad "$p still contains the API name $s"; else ok "$p: $s absent"; fi
  done
}
# tap gone from standard and below → the ETW consumer cluster must vanish
for p in standard minimal sleeper; do
  assert_absent "$p" StartTraceW EnableTraceEx2 OpenTraceW ProcessTrace ControlTraceW
done
# bof gone from sleeper → the remote-injection pair must vanish
assert_absent sleeper CreateRemoteThread VirtualAllocEx

echo "== 7b. the four strings that ARE the relay technique (two-sided) =="
# NOTHING RUNS THIS SECTION EXCEPT A PERSON TYPING THE COMMAND — same
# verification as §4c above, repeated here because a reader arriving at the
# string gate should not have to have read the budget gate first. No workflow
# `run:` line invokes this file, there is no Makefile target, and
# scripts/ci-local.sh does not call it.
#
# THAT MATTERS MORE HERE THAN ANYWHERE ELSE IN THIS FILE, because this is the
# ONLY place in the repository that makes the binary-level string claim on a
# schedule anyone could rely on. The source-level claim — "no file compiled
# into an untagged rascal contains these strings" — is mirrored into
# pkg/rlymesh/artefact_test.go, which carries no build tag and therefore runs
# in BOTH of ci.yml's test legs, two-sided, for windows, linux and darwin. The
# step from there to "no BYTE of the image carries them" is what the loop below
# does and what that file's TestArtefactUntaggedBinaryStringTableCarries...
# does, and both run only by hand: the test is behind testing.Short() and every
# ci.yml test leg passes -short.
#
# So: a push proves the FILE claim. This section, run by a human, is one of the
# two things that prove the IMAGE claim. The direction of the gap was measured
# and is in artefact_test.go's doc — of three probes that leaked the hostname
# into an untagged file, the source scan caught three and the binary scan one,
# so the thing that runs in CI is the stronger of the two for the leak class
# that actually arises. That is the reason this arrangement is tolerable, not
# an argument that it is complete.
#
# This is the artefact claim at the only place it can be made: on linked
# binaries. MEASURED on ec10382, windows/amd64, plain go build -s -w, NO garble,
# `strings -a | grep -cF`:
#
#                               untagged   relayalt
#   relay.teams.microsoft.com          0          1
#   authz/visitor                      0          1
#   trap-exp                           0          1
#   X-Skypetoken                       0          1
#
# No garble is needed for any of it, which is the useful finding: the TURN host,
# the two credential paths and the Skype-token header are the strongest YARA
# material this technique produces, and a plain untagged build already carries
# none of them.
#
# "teams.microsoft.com" IS NOT ON THIS LIST and must not be added. MEASURED: 1
# occurrence in the UNTAGGED windows rascal, because pkg/lots and pkg/teamsc2
# are the long-shipped Teams channel and they are in the default cone. Only the
# hostname with "relay." on it discriminates. pkg/rlymesh/pair_test.go's
# relayAPIStrings does include the bare form, correctly for its own question —
# it reads source in one directory — but copying that list here would assert
# something false.
#
# THE CODENAME IS NOT ON THIS LIST EITHER, and the reason is a guard that could
# not have failed. MEASURED: "Gjallarhorn" capitalised is 0 in BOTH binaries, so
# an assertion on it stays green whatever the tag does; lowercase
# "gjallarhorn" is present in BOTH, from pkg/rlysibling's help text
# "--profile gjallarhorn-burst", so the absence claim is false in the one form
# that would have discriminated. Neither form is asserted.
#
# NOR IS PION. 76 pion packages are linked without the tag (see §4c).
for s in relay.teams.microsoft.com authz/visitor trap-exp X-Skypetoken; do
  u=$(strings -a "$OUT/full-windows" | grep -cF "$s")
  if [ "$u" -ne 0 ]; then bad "the UNTAGGED windows rascal contains $s ($u lines) — the relayalt tag is not withholding the technique's strings"; else ok "untagged: $s absent"; fi
  if [ -f "$gjallarhorn_bin" ]; then
    g=$(strings -a "$gjallarhorn_bin" | grep -cF "$s")
    if [ "$g" -eq 0 ]; then bad "the relayalt windows rascal does NOT contain $s, so the check above is vacuous: the linker dropped the literal or the technique no longer uses it"; else ok "relayalt: $s present ($g lines)"; fi
  fi
done

echo "== informational: shared x/sys/windows names (count drops, not to zero) =="
for s in OpenProcess WriteProcessMemory BitBlt GetClipboardData ImpersonateLoggedOnUser; do
  line="  $s:"
  for p in $PROFILES; do
    c=$(strings -a "$OUT/${p}-windows" | grep -c "$s")
    line="$line $p=$c"
  done
  note "$line"
done

echo
if [ "$fail" -ne 0 ]; then echo "PROFILE CHECK FAILED"; exit 1; fi
echo "profile check passed"
