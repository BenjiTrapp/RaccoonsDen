#!/usr/bin/env bash
# ci-local.sh — run the CI's own commands locally, in the Go version CI pins.
#
# WHY THIS EXISTS. Four pipeline failures in a row were invisible on this
# workstation and obvious on the runner, for two reasons that have nothing to do
# with the code being wrong:
#
#   1. THE GO VERSION. CI installs the version in go.mod (go1.27.4). A local
#      toolchain is usually newer. One test asserted that a 33-byte ZIP entry
#      appeared uncompressed — true on go1.27's compress/flate, false on
#      go1.26.6, which go.mod pinned at the time. The test was wrong; only the
#      pinned version said so. (It now reads the entry back through
#      archive/zip, so it holds on every toolchain.)
#   2. THE FLAGS AND THE PLATFORM. CI runs `-race -short`, vets with GOOS=windows
#      in the matrix, and has apache2 and yara installed. `go test ./...` on a Mac
#      silently skips the Apache check and never compiles the Windows files.
#   3. THE FORMATTER, which this script used to leave out and which is the one
#      gate that actually went red. `gofmt`'s alignment heuristic changes between
#      releases: go1.26.6 wanted a short map key in pkg/loot/loot_test.go padded
#      out to its neighbours and go1.27 wanted the padding gone, so the two
#      versions demanded OPPOSITE text and no single formatting satisfied both.
#      Three runs (a77a1bd4, 977e3f88, d11c68b6) failed on `Check gofmt` with
#      8221-8315 tests passing and ZERO failing packages, while a local
#      `gofmt -l` was clean every time — because the host toolchain was the newer
#      one. Scope was not the problem; the version was. The gate runs here now.
#
# So this script runs what CI runs, in a container built from go.mod's version.
# It is the difference between finding a one-line fault in three minutes here and
# finding it in six minutes of runner time, per attempt.
#
# Usage:
#   scripts/ci-local.sh              # everything (gofmt, test, vet both platforms, yara, apache)
#   scripts/ci-local.sh test         # just the race/short suite CI gates on
#   scripts/ci-local.sh gofmt        # CI's exact gofmt gate, in CI's Go version
#   scripts/ci-local.sh vet          # vet for linux AND windows
#   scripts/ci-local.sh yara         # compile every rule, like Security/yara-detection
#   scripts/ci-local.sh apache       # the BITB config check, with Debian's apache2
#   scripts/ci-local.sh garble       # CI's garble job: 4 obfuscated builds + smoke
#                                    # tests. NOT in `all` — minutes, and CI only
#                                    # runs it on a schedule, tag or dispatch.
#   DOCKER=podman scripts/ci-local.sh
set -uo pipefail
cd "$(dirname "$0")/.."

DOCKER="${DOCKER:-docker}"
GOVER="$(awk '/^go /{print $2; exit}' go.mod)"
IMAGE="golang:${GOVER}"
WHAT="${1:-all}"
fails=0

say()  { printf '\033[36m══\033[0m %s\n' "$*"; }
ok()   { printf '\033[32m ok\033[0m %s\n' "$*"; }
bad()  { printf '\033[31m !!\033[0m %s\n' "$*"; fails=$((fails+1)); }

# `go version` reports the toolchain SELECTED, not the one installed: once go.mod
# pins a version this host does not have, GOTOOLCHAIN fetches it and the line would
# always claim agreement — hiding the skew this script exists to surface. Measured
# on 2026-11-23: selected go1.27.4, installed go1.27.1.
say "CI pins Go $GOVER (go.mod); this host has $(GOTOOLCHAIN=local go version | awk '{print $3}' | sed 's/go//') installed"

# ── things that need no container ───────────────────────────────────────────
if [ "$WHAT" = all ] || [ "$WHAT" = vet ]; then
  say "vet — linux (the host toolchain; a version skew here is rarely the issue)"
  if go vet $(go list -e ./... | grep -v /bof | grep -v /kitgen) 2>&1 | tail -5; then
    ok "vet linux"
  else
    bad "vet linux"
  fi
  # The Windows matrix leg is where unsafe.Pointer misuse shows up: those files
  # are not even compiled on a Mac or Linux box.
  say "vet — GOOS=windows (files no other platform compiles)"
  if GOOS=windows go vet $(go list -e ./... | grep -v /bof | grep -v /kitgen) 2>&1 | tail -5; then
    ok "vet windows"
  else
    bad "vet windows"
  fi
  # EVERY SHIPPED BUILD CONFIGURATION, which neither CI nor this script used to
  # compile. `nosqlite` drops the embedded SQLite engine; four capability
  # profiles gate feature groups out; `--caps a,b,c` builds any combination.
  # Three defects were living in main behind that gap — 311 controller tests
  # that did not exist under nosqlite, 123 pkg/command tests that did not exist
  # under the `sleeper` profile, and `--caps tap` which did not compile at all.
  #
  # VET, not build: two of the three are in _test.go files, which `go build`
  # never reads. And ONE capability at a time rather than only the profiles —
  # that is not a sample of 2^13, it is complete for pairwise dependencies: if
  # X uses something from Y, the build with only Y gated keeps X and breaks.
  # The tap→bof defect is invisible to all four profiles, which gate both.
  #
  # ~90 s, most of it shared compilation.
  say "vet — every shipped configuration (nosqlite, 4 profiles, 13 capabilities)"
  if bash -c '
      set -e
      pkgs=$(go list -e ./... | grep -v /bof | grep -v /kitgen)
      go vet -tags nosqlite $pkgs
      std="nocap_media,nocap_tap,nocap_relay,nocap_cloud,nocap_vmloot,nocap_mail,nocap_netintel,nocap_ioring,nocap_privesc"
      min="nocap_recon,nocap_lateral,$std,nocap_creds"
      for t in "$std" "$min" "nocap_bof,$min"; do go vet -tags "$t" $pkgs; done
      for c in bof cloud creds ioring lateral mail media netintel privesc recon relay tap vmloot; do
        go vet -tags "nocap_$c" $pkgs
      done' 2>&1 | tail -6; then
    ok "vet all configurations"
  else
    bad "vet configurations — a tag combination does not compile"
  fi
  # THE CROSS-ARCH LEG, and it exists because its absence cost a broken commit.
  # A file named like pkg/scgen/linux_amd64.go is not "the linux/amd64 source" —
  # Go reads the trailing _amd64 as a BUILD CONSTRAINT and compiles it only on
  # that GOARCH. Three such files went in, each defining a function the package
  # referenced unconditionally, so the package built on this arm64 host and
  # FAILED on GitHub's amd64 runners. Both legs above vet with the HOST GOARCH,
  # so neither could see it.
  #
  # The arch is deliberately the opposite of whatever this host is: the tree is
  # written on arm64 and CI runs on amd64.
  CROSSARCH=amd64
  [ "$(go env GOARCH)" = "amd64" ] && CROSSARCH=arm64
  say "vet — GOARCH=$CROSSARCH (catches filenames Go reads as build constraints)"
  if GOARCH="$CROSSARCH" go vet $(go list -e ./... | grep -v /bof | grep -v /kitgen) 2>&1 | tail -5; then
    ok "vet GOARCH=$CROSSARCH"
  else
    bad "vet GOARCH=$CROSSARCH"
  fi
fi

if ! command -v "$DOCKER" >/dev/null 2>&1; then
  say "no $DOCKER — skipping the pinned-toolchain checks. They are the ones that catch"
  say "version-dependent failures, so a green run without them means less than it looks."
  exit $(( fails > 0 ? 1 : 0 ))
fi

run_in() { # run_in <extra-setup> <command>
  $DOCKER run --rm -v "$PWD:/src:ro" -w /src "$IMAGE" bash -c "$1"
}

if [ "$WHAT" = all ] || [ "$WHAT" = gofmt ]; then
  # THE GATE THAT WAS RED WHILE EVERY TEST PASSED. gofmt's alignment heuristic is
  # version-dependent, so asking the host's gofmt is a DIFFERENT question from the
  # one CI asks — see reason 3 in the header.
  #
  # THE TRACKED-FILE LIST IS BUILT ON THE HOST AND PIPED IN. That is a deliberate
  # departure from CI's own command, for a measured reason: in a git worktree
  # `.git` is a FILE reading `gitdir: <main-checkout>/.git/worktrees/<name>`, and
  # that path is OUTSIDE the bind mount, so `git ls-files` in the container
  # resolves no repository at all. Measured 2026-11-25 from worktree
  # ui-token-consistency: `fatal: not a git repository` twice, 0 files found
  # inside the container against 1959 on the host. The zero-files check below
  # fired and the gate refused to pass — which is exactly what it was built to do
  # — but a gate that can only ever refuse is not a gate, and this repo's agent
  # sessions run in worktrees, so it was blind precisely where it is needed.
  # Only `gofmt` needs CI's pinned Go version; the file list does not, and git on
  # the host answers it correctly in both layouts. `safe.directory` is gone with
  # the in-container git call that needed it.
  gofiles="$(git ls-files '*.go')"
  gocount=$(printf '%s\n' "$gofiles" | grep -c '\.go$' || true)
  if [ "$gocount" -eq 0 ]; then
    bad "gofmt — git listed zero tracked .go files on the HOST; refusing to call that clean"
  else
    say "gofmt — $gocount tracked .go files, listed on the host, checked in $IMAGE"
    if printf '%s\n' "$gofiles" | $DOCKER run --rm -i -v "$PWD:/src:ro" -w /src "$IMAGE" bash -c '
               list=$(cat)
               count=$(printf "%s\n" "$list" | grep -c "\.go$" || true)
               if [ "$count" -eq 0 ]; then
                 echo "the piped file list arrived empty — this check is blind, not clean"
                 exit 1
               fi
               # UNREADABLE IS NOT CLEAN. gofmt writes "lstat <path>: no such file
               # or directory" to STDERR and exits non-zero, while this assignment
               # captures only stdout — so a file the container cannot read left
               # $unformatted empty and the gate printed "clean". Measured
               # 2026-11-25: a throwaway worktree whose checkout was incomplete had
               # 33 of 1956 listed files missing on disk, and this gate passed.
               # That is the same "guard that checked nothing" fault that the
               # zero-files branch above exists to prevent, one layer further in.
               # (No apostrophes in this block: it lives inside a single-quoted
               # bash -c string, where one would end the string. That is how this
               # very comment broke the script once, measured 2026-11-25.)
               unformatted=$(printf "%s\n" "$list" | xargs gofmt -l 2>/tmp/gofmt.err)
               rc=$?
               if [ -s /tmp/gofmt.err ]; then
                 echo "gofmt could not read some listed files — incomplete, NOT clean:"
                 cat /tmp/gofmt.err
                 exit 1
               fi
               if [ "$rc" -ne 0 ]; then
                 echo "gofmt exited $rc with nothing on stderr — refusing to call that clean"
                 exit 1
               fi
               if [ -n "$unformatted" ]; then
                 echo "these tracked files are not gofmt-clean:"
                 echo "$unformatted"
                 exit 1
               fi
               echo "gofmt clean across $count files"'; then
      ok "gofmt clean on Go $GOVER"
    else
      bad "gofmt — reformat with Go $GOVER's toolchain, NOT the host's; they disagree"
    fi
  fi
fi

if [ "$WHAT" = all ] || [ "$WHAT" = test ]; then
  say "test — exactly CI's command, in $IMAGE: go test -count=1 -race -short ./pkg/..."
  if run_in 'go test -count=1 -race -short ./pkg/... 2>&1 | grep -vE "^ok|no test files" | tail -30; exit ${PIPESTATUS[0]}'; then
    ok "pkg suite (race, short) on Go $GOVER"
  else
    bad "pkg suite — the failure above is what CI will report"
  fi

  # THE PACKAGES THE pkg SUITE DOES NOT COVER. This script mirrors CI, and CI's
  # gate was scoped to ./pkg/... — so ./static/, ./controller/ and ./kitgen/ ran
  # in neither place. Every UI guard and the detection-corpus guards lived there
  # unexecuted, and a broken Sigma-correlation assertion sat red on main for two
  # days without anything noticing. No -race: these are parsers and string
  # assertions, 39 s together, and the concurrent code is in ./pkg/... above.
  say "test — the rest: go test -count=1 -short ./static/ ./controller/ ./kitgen/"
  if run_in 'go test -count=1 -short ./static/ ./controller/ ./kitgen/ 2>&1 | grep -vE "^ok|no test files" | tail -30; exit ${PIPESTATUS[0]}'; then
    ok "static + controller + kitgen on Go $GOVER"
  else
    bad "static/controller/kitgen — the failure above is what CI will report"
  fi

  # THE SAME SUITE WITH THE OTHER BUILD TAG, scoped to the three packages whose
  # behaviour actually changes — everything else compiles to identical code.
  # 236 run, 12 skip for a stated reason, 63 are !nosqlite by design: 311, the
  # same total the default build runs. That figure used to be zero.
  say "test — -tags nosqlite: ./controller/ ./pkg/intelfeed/ ./pkg/store/"
  if run_in 'go test -tags nosqlite -count=1 -short ./controller/ ./pkg/intelfeed/ ./pkg/store/ 2>&1 | grep -vE "^ok|no test files" | tail -30; exit ${PIPESTATUS[0]}'; then
    ok "nosqlite configuration on Go $GOVER"
  else
    bad "nosqlite — the failure above is what CI will report"
  fi
fi

if [ "$WHAT" = all ] || [ "$WHAT" = yara ]; then
  say "yara — compile every rule (Security/yara-detection)"
  if $DOCKER run --rm -v "$PWD/detection:/d:ro" ubuntu:24.04 bash -c '
      apt-get update -qq >/dev/null 2>&1 && apt-get install -y -qq yara >/dev/null 2>&1
      rc=0
      for f in /d/yara/*.yar; do
        if ! yara "$f" /dev/null >/dev/null 2>/tmp/err; then
          echo "FAILED TO COMPILE: $(basename "$f")"; head -3 /tmp/err; rc=1
        fi
      done
      exit $rc'; then
    ok "all YARA rules compile"
  else
    bad "a YARA rule does not compile"
  fi
fi

if [ "$WHAT" = all ] || [ "$WHAT" = apache ]; then
  # The runner has apache2; a Mac has httpd with DIFFERENT built-in modules, which
  # is why the generated-config check passed locally and failed in CI.
  say "apache — the BITB config check against Debian's apache2 (built-in modules differ)"
  if run_in 'apt-get update -qq >/dev/null 2>&1 && apt-get install -y -qq apache2 openssl >/dev/null 2>&1
             go test -count=1 -short -run Apache ./pkg/webweapon/ 2>&1 | tail -12'; then
    ok "generated Apache config parses on apache2"
  else
    bad "the generated Apache config does not parse on apache2"
  fi
fi

# NOT in `all`: four garble builds take minutes, and CI itself only runs this job
# on a schedule, a tag or an explicit dispatch. Ask for it by name.
if [ "$WHAT" = garble ]; then
  # CI's garble job, which this script used to list as unrunnable here — for two
  # separate reasons, both measured on 2026-11-23 and both HOST reasons rather
  # than real ones:
  #
  #   1. a garble binary built with an older Go refuses the newer one outright:
  #      "garble was built with go1.27.1 and can't be used with the newer
  #      go1.27.4". Rebuilding with the matching toolchain clears that.
  #   2. a toolchain fetched because go.mod asks for it lands in GOMODCACHE, and
  #      `go` then refuses garble's linker overlay: "overlay contains a
  #      replacement for .../src/cmd/link/internal/ld/pcln.go. Files beneath
  #      GOMODCACHE must not be replaced." Nothing clears that one.
  #
  # A container has a REAL toolchain install, so neither applies. The pin is read
  # out of ci.yml instead of copied here, so this cannot drift from the job it
  # claims to mirror.
  GARBLE_PIN="$(grep -oE 'garble@v[0-9.]+' .github/workflows/ci.yml | head -1)"
  if [ -z "$GARBLE_PIN" ]; then
    bad "garble — no 'garble@vX.Y.Z' found in .github/workflows/ci.yml, so there is nothing to mirror"
  else
    say "garble — CI's four builds + smoke tests in $IMAGE with $GARBLE_PIN (minutes, not seconds)"
    glog="$(mktemp -t ci-local-garble)"
    if run_in "go install mvdan.cc/${GARBLE_PIN} || exit 1
      export PATH=\"\$PATH:\$(go env GOPATH)/bin\"
      rc=0
      GOGARBLE=internal/sync-mesh garble -tiny -seed=random build -ldflags='-s -w' -o /tmp/controller ./controller || { echo 'BUILD FAILED: controller'; rc=1; }
      garble -tiny -seed=random build -ldflags='-s -w' -o /tmp/rascal ./rascal || { echo 'BUILD FAILED: rascal'; rc=1; }
      garble -tiny -seed=random build -ldflags='-s -w' -o /tmp/demo ./cmd/demo || { echo 'BUILD FAILED: demo'; rc=1; }
      garble -literals -tiny -seed=random build -ldflags='-s -w' -o /tmp/rascal-lit ./rascal || { echo 'BUILD FAILED: rascal -literals'; rc=1; }
      for pair in controller:-audit rascal:-bootstrap demo:-key rascal-lit:-bootstrap; do
        b=\"\${pair%%:*}\"; n=\"\${pair##*:}\"
        if [ ! -x \"/tmp/\$b\" ]; then echo \"  MISSING /tmp/\$b\"; rc=1; continue; fi
        if \"/tmp/\$b\" --help 2>&1 | grep -q -- \"\$n\"; then
          echo \"  ok \$b: starts, prints \$n (\$(wc -c < /tmp/\$b) bytes)\"
        else
          echo \"  FAIL \$b: no \$n in --help\"; rc=1
        fi
      done
      exit \$rc" 2>&1 | tee "$glog"; then
      ok "garble: 4 builds, 4 smoke tests on Go $GOVER with $GARBLE_PIN"
    elif grep -q "signal: killed" "$glog"; then
      # DO NOT blame CI for this one. `signal: killed` is the kernel's OOM killer,
      # and the -literals build is the hungry one (its output is ~133 MB where the
      # plain build is ~37 MB). Measured here: the VM had 7.7 GB with 4.9 GB already
      # held by 33 unrelated containers, so ~2.7 GB was left and that is not enough.
      # A GitHub ubuntu-latest runner has the whole machine to itself.
      bad "garble — a build was KILLED, which is memory and not code. The daemon has $($DOCKER info --format '{{.MemTotal}}' 2>/dev/null | awk '{printf "%.1f GB", $1/1073741824}') and $($DOCKER ps -q 2>/dev/null | wc -l | tr -d ' ') container(s) are running. Free some and retry before reading this as a CI failure."
    else
      bad "garble — the failure above is what the CI garble job will report"
    fi
    rm -f "$glog"
  fi
fi

echo
if [ "$fails" -eq 0 ]; then
  say "clean — but note what this does NOT run: the fuzz budgets, govulncheck, the"
  say "VirusTotal burn-gate, the macOS/Windows RUNTIME legs, and the garble job's"
  say "WINDOWS leg — its matrix is ubuntu-latest + windows-latest and only the Linux"
  say "one is reachable from here. The garble builds themselves now are:"
  say "  scripts/ci-local.sh garble"
  exit 0
fi
say "$fails check(s) failed — fix them here rather than discovering it in CI"
exit 1
