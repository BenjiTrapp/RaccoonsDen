#!/usr/bin/env bash
# scripts/gate-rust-toolchain-embed.sh — Task 2's measurement, then a verdict.
#
# A RULING SUPERSEDES THE ORIGINAL SPEC WORDING HERE: the gate cross-builds
# kitgen/testdata/rustprobe (a probe crate: a dependency on boring2 4.15 and
# nothing else — no keyderiv, no mesh, no product code), not "the Rust core",
# which does not exist yet (that is Task 3, and Task 3's own `cargo test`
# needs the toolchain this gate measures — building the core first would be
# circular). The probe is the smallest crate that exercises every expensive
# part of the toolchain: boring2 is what drags in nasm, CMake and
# bindgen/clang, so a probe without it would measure only the easy half.
#
# FIVE CRITERIA, each measured here and printed with its value. A criterion
# that cannot be evaluated at all (e.g. the build crashed before producing an
# artifact) is printed as a FAIL, never silently skipped:
#
#   1. kitgen cross-builds the probe crate for x86_64-pc-windows-gnu on this
#      darwin host.
#   2. ...with cargo, rustup, nasm, cmake, clang and mingw-w64 ABSENT from
#      PATH, using only the embedded/extracted toolchain. See the "ON CLANG"
#      note below for the one unavoidable exception.
#   3. The build actually compiles boring-sys2/boring2 (not just lists them;
#      a probe with an unused `use` could compile without ever exercising
#      BoringSSL).
#   4. A platform stamp records HOST AND TARGET (the Rust case has both where
#      the Go case — assets/toolchain.platform — had only a host).
#   5. Total kitgen binary size is at or under 250 MB (the shipped Go
#      toolchain, 61 MB, is the anchor the spec measures against).
#
# ON CLANG: criterion 2 cannot mean "no clang anywhere on this host" — Apple's
# Command Line Tools clang at /usr/bin/clang is what links EVERY native binary
# on macOS, including the host-side proc-macro and build-script binaries this
# very cargo invocation compiles; no amount of toolchain embedding removes
# that baseline without also embedding a complete alternate macOS C toolchain,
# which is not one of the five moving parts spike-rust-mesh measured. What
# this gate actually scrubs and verifies absent is the HOMEBREW-INSTALLED
# clang/llvm (and cargo/rustup/nasm/cmake/mingw-w64) that a developer would
# install deliberately to support this cross-build. Where `clang` on PATH
# resolves to is printed for visibility, but a byte-identical libclang.dylib
# makes "which one loaded" indistinguishable from the outside — so criterion 2
# instead asserts something CMake itself recorded: the compiler and assembler
# paths CMake actually configured against, read back from
# CMakeCCompiler.cmake / CMakeCXXCompiler.cmake / CMakeASM_NASMCompiler.cmake
# under the probe's own target/ directory. Those three files are what the
# BUILD used, not what a PATH lookup merely suggests it would use.
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# `|| exit 1` IS NOT DECORATION (shellcheck SC2164). Every criterion below
# measures a path relative to the repository root -- the kitgen binary, the probe
# crate's target/, the platform stamp. A cd that failed silently would leave all
# five measuring whatever directory this was started from, and they would report
# PASS or FAIL about it.
cd "$REPO_ROOT" || {
  echo "[x] cannot enter the repository root $REPO_ROOT; every criterion below measures paths relative to it" >&2
  exit 1
}

HOST_OS="$(go env GOOS)"
HOST_ARCH="$(go env GOARCH)"
RUST_TARGET="x86_64-pc-windows-gnu"
KITGEN_BIN="bin/$HOST_OS/kitgen"
LOG="$(mktemp -t gate-rust-toolchain-embed)"

PASS=0
FAIL=0
declare -a RESULTS

record() {
  local n="$1" verdict="$2" value="$3"
  RESULTS+=("$n|$verdict|$value")
  if [ "$verdict" = PASS ]; then PASS=$((PASS+1)); else FAIL=$((FAIL+1)); fi
  printf '  [%s] criterion %s: %s\n' "$verdict" "$n" "$value"
}

echo "== Rust toolchain embed gate (Task 2, rust-core-milestone-4) =="
echo "   host=$HOST_OS-$HOST_ARCH  probe-target=$RUST_TARGET"
echo "   log: $LOG"
echo

# ── Step A: build (or reuse) the embedding, then kitgen itself ────────────
# The Rust embed is OPT-IN (kitgen/embed_rust.go, `-tags rustembed`) because
# this gate's own verdict is FAIL: an unconditional //go:embed on an asset
# this archive step alone produces would turn a plain `make kitgen` into a
# build failure on any tree that has not separately assembled it. For THIS
# measurement we deliberately opt in.
echo "[*] make kitgen-rust-toolchain (assembles/caches the archive if absent)..."
if make kitgen-rust-toolchain HOST_OS="$HOST_OS" HOST_ARCH="$HOST_ARCH" >>"$LOG" 2>&1; then
  echo "[✓] kitgen-rust-toolchain ok"
else
  echo "[!] kitgen-rust-toolchain failed or the archive is still absent — continuing," \
       "criterion 1 will fail loudly below rather than being skipped (see $LOG)"
fi

echo "[*] make kitgen HOST_OS=$HOST_OS HOST_ARCH=$HOST_ARCH KITGEN_TAGS=rustembed..."
if make kitgen HOST_OS="$HOST_OS" HOST_ARCH="$HOST_ARCH" KITGEN_TAGS=rustembed >>"$LOG" 2>&1; then
  echo "[✓] kitgen built: $KITGEN_BIN"
else
  echo "[✗] kitgen failed to build — see $LOG"
fi
echo

# ── Criterion 2 setup: scrub PATH ──────────────────────────────────────────
# Homebrew (cargo/rustup/nasm/cmake/mingw-w64/llvm all live under its
# prefixes) and any cargo/rustup home are removed. /usr/bin:/bin:/usr/sbin:/sbin
# — the macOS baseline — stays; see the "ON CLANG" note at the top of this
# file for why.
SCRUBBED_PATH="$REPO_ROOT/$(dirname "$KITGEN_BIN"):/usr/bin:/bin:/usr/sbin:/sbin"

echo "[*] criterion 2 — scrubbing PATH to: $SCRUBBED_PATH"
MISSING_OK=0
FOUND_FORBIDDEN=""
for t in cargo rustup nasm cmake x86_64-w64-mingw32-gcc; do
  if p=$(PATH="$SCRUBBED_PATH" command -v "$t" 2>/dev/null); then
    FOUND_FORBIDDEN="$FOUND_FORBIDDEN $t=$p"
  else
    MISSING_OK=$((MISSING_OK+1))
  fi
done
CLANG_RESOLVED=$(PATH="$SCRUBBED_PATH" command -v clang 2>/dev/null || echo "(absent)")
echo "    cargo/rustup/nasm/cmake/mingw-w64 absent from scrubbed PATH: $MISSING_OK/5"
echo "    clang on scrubbed PATH resolves to: $CLANG_RESOLVED (expected /usr/bin/clang, the macOS baseline — not an embedded or brew-installed clang; see the ON CLANG note)"
if [ -n "$FOUND_FORBIDDEN" ]; then
  echo "    [✗] still resolvable despite scrubbing:$FOUND_FORBIDDEN"
fi

# ── Run the probe build under the scrubbed PATH, in a CLEAN environment ───
# env -i, not just a scrubbed PATH on top of the inherited shell: a host with
# CC/CXX/RUSTFLAGS set, or anything else that would leak through
# os.Environ() inside kitgen, could otherwise make this build quietly use a
# host tool while criterion 2 still read PATH as clean. kitgen's own
# rustCrossEnv() is built from scratch for the same reason (not filtered from
# os.Environ()) and points CARGO_HOME at a directory under the extracted
# toolchain root rather than the real $HOME/.cargo.
#
# QUALIFIED, not claimed as complete: cargo ALSO discovers .cargo/config.toml
# by walking up from the current working directory, which CARGO_HOME, HOME
# and env -i do nothing about — an ancestor of this repo's cwd carrying
# `[target.x86_64-pc-windows-gnu] linker = ...` would still be read. That
# file does not exist on this host, so criterion 2's PASS below is real, but
# the gate does not disable that discovery path. What DOES close the
# practical risk is that rustCrossEnv() sets
# CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER/_AR explicitly — a cargo env var
# wins over a config-file [target.*] table for the same key, verified by hand
# on this host.
#
# target/ is removed first (not just the final .exe): a previous run's
# artifacts would otherwise let criterion 3 pass on STALE evidence from a
# build that used a different toolchain or PATH.
rm -rf kitgen/testdata/rustprobe/target
PROBE_EXE="kitgen/testdata/rustprobe/target/$RUST_TARGET/release/rustprobe.exe"
BUILD_OK=0
if [ -x "$KITGEN_BIN" ]; then
  echo
  echo "[*] running: env -i PATH=<scrubbed> $KITGEN_BIN rust-probe-build"
  if env -i HOME="$HOME" PATH="$SCRUBBED_PATH" "$REPO_ROOT/$KITGEN_BIN" rust-probe-build >>"$LOG" 2>&1; then
    BUILD_OK=1
  fi
  tail -n 60 "$LOG" | sed 's/^/    | /'
fi
echo

# ── Criterion 1: cross-build succeeds, produces a real PE ─────────────────
if [ "$BUILD_OK" = 1 ] && [ -f "$PROBE_EXE" ]; then
  FILEOUT="$(file "$PROBE_EXE" 2>/dev/null || echo "?")"
  if echo "$FILEOUT" | grep -qi "PE32+ executable"; then
    record 1 PASS "cargo build exit 0; $PROBE_EXE is: $FILEOUT"
  else
    record 1 FAIL "build reported success but $PROBE_EXE is not a PE32+ executable: $FILEOUT"
  fi
else
  record 1 FAIL "could not evaluate: kitgen rust-probe-build did not produce $PROBE_EXE (see $LOG)"
fi

# ── Criterion 2 verdict: PATH scrub + what CMake actually resolved ─────────
# PATH absence is necessary but not sufficient (see the ON CLANG note and the
# env -i comment above) — so this also reads back the compiler/assembler
# paths CMake itself wrote during configure, under the probe's target/ dir,
# and confirms each one resolves inside the EXTRACTED toolchain root, not a
# host path (e.g. /opt/homebrew or /usr/local).
EXTRACTED_ROOT="$HOME/.cache/app-build/rust-toolchain"
RESOLVED_CC="" RESOLVED_CXX="" RESOLVED_NASM=""
CC_FILE=$(find kitgen/testdata/rustprobe/target -name 'CMakeCCompiler.cmake' 2>/dev/null | head -1)
CXX_FILE=$(find kitgen/testdata/rustprobe/target -name 'CMakeCXXCompiler.cmake' 2>/dev/null | head -1)
NASM_FILE=$(find kitgen/testdata/rustprobe/target -name 'CMakeASM_NASMCompiler.cmake' 2>/dev/null | head -1)
[ -n "$CC_FILE" ] && RESOLVED_CC=$(grep -oE 'CMAKE_C_COMPILER "[^"]+"' "$CC_FILE" | sed -E 's/.*"(.*)"/\1/')
[ -n "$CXX_FILE" ] && RESOLVED_CXX=$(grep -oE 'CMAKE_CXX_COMPILER "[^"]+"' "$CXX_FILE" | sed -E 's/.*"(.*)"/\1/')
[ -n "$NASM_FILE" ] && RESOLVED_NASM=$(grep -oE 'CMAKE_ASM_NASM_COMPILER "[^"]+"' "$NASM_FILE" | sed -E 's/.*"(.*)"/\1/')

RESOLVED_OK=0
RESOLVED_DETAIL=""
for pair in "CC:$RESOLVED_CC" "CXX:$RESOLVED_CXX" "NASM:$RESOLVED_NASM"; do
  name="${pair%%:*}"; path="${pair#*:}"
  if [ -z "$path" ]; then
    RESOLVED_DETAIL="$RESOLVED_DETAIL $name=unresolved"
    continue
  fi
  case "$path" in
    "$EXTRACTED_ROOT"/*) RESOLVED_OK=$((RESOLVED_OK+1)); RESOLVED_DETAIL="$RESOLVED_DETAIL $name=embedded" ;;
    *) RESOLVED_DETAIL="$RESOLVED_DETAIL $name=HOST:$path" ;;
  esac
done
echo "    CMake-recorded compilers: cc=${RESOLVED_CC:-?} cxx=${RESOLVED_CXX:-?} nasm=${RESOLVED_NASM:-?}"
echo "    all under $EXTRACTED_ROOT: $RESOLVED_OK/3 ($RESOLVED_DETAIL)"

if [ "$MISSING_OK" = 5 ] && [ "$BUILD_OK" = 1 ] && [ "$RESOLVED_OK" = 3 ]; then
  record 2 PASS "cargo/rustup/nasm/cmake/mingw-w64 absent from PATH (5/5); CMake's own recorded cc/cxx/nasm (3/3) all resolve inside the extracted toolchain, not a host path"
else
  record 2 FAIL "cargo/rustup/nasm/cmake/mingw-w64 absent: $MISSING_OK/5; forbidden tools resolvable:${FOUND_FORBIDDEN:-none}; build_ok=$BUILD_OK; CMake-recorded compilers inside extracted root: $RESOLVED_OK/3 ($RESOLVED_DETAIL)"
fi

# ── Criterion 3: boring2/boring-sys2 actually compiled, THIS run ──────────
# target/ was removed before the build above, so any artifact found here is
# necessarily from this run, not a stale one from an earlier, possibly
# differently-configured build.
#
# THE ARTEFACTS ARE REQUIRED, AND THE LOG LINE IS NOT SUFFICIENT. This read
# `log hits >= 1 || (libssl.a && rlib)`, and cargo writes "Compiling boring-sys2
# v…" when the unit STARTS, not when it finishes -- so a BoringSSL build that
# then FAILED recorded PASS, and the `||` let that one line short-circuit the
# only evidence that anything was produced. A criterion named "actually
# compiled, THIS run" cannot be satisfied by an announcement of intent.
#
# The log count stays in the message: whether the build was attempted at all is
# a different and useful fact from whether it succeeded.
BORING_LOG_HITS=$(grep -c -E "Compiling boring(-sys2)?2? v" "$LOG" 2>/dev/null || true)
BORING_C_LIBS=$(find kitgen/testdata/rustprobe/target -path '*/build/boring-sys2/*/out/build/libssl.a' 2>/dev/null | head -1)
BORING_RLIB=$(find kitgen/testdata/rustprobe/target -path '*/build/boring2/*/out/libboring2-*.rlib' 2>/dev/null | head -1)
if [ -n "$BORING_C_LIBS" ] && [ -n "$BORING_RLIB" ]; then
  record 3 PASS "boring-sys2/boring2 compiled (build-log hits=${BORING_LOG_HITS:-0}; libssl.a=${BORING_C_LIBS:-none}; libboring2 rlib=${BORING_RLIB:-none})"
else
  record 3 FAIL "no built libssl.a / libboring2 rlib under target/ (build-log hits=${BORING_LOG_HITS:-0}: a 'Compiling boring…' line means the unit STARTED, which is not what this criterion asks)"
fi

# ── Criterion 4: platform stamp carries HOST and TARGET ────────────────
STAMP_FILE="kitgen/assets/rust-toolchain.platform"
if [ -s "$STAMP_FILE" ]; then
  STAMP="$(cat "$STAMP_FILE")"
  if echo "$STAMP" | grep -qE '^host=[A-Za-z0-9_-]+ target=[A-Za-z0-9_.-]+$'; then
    record 4 PASS "stamp: \"$STAMP\""
  else
    record 4 FAIL "stamp present but missing a host= or target= field: \"$STAMP\""
  fi
else
  record 4 FAIL "could not evaluate: $STAMP_FILE is absent or empty"
fi

# ── Criterion 2b: the extracted toolchain loads nothing from outside itself ──
#
# WHAT CRITERION 2 CANNOT SEE. It scrubs PATH and checks that cargo, rustup,
# nasm, cmake and the mingw cross compiler do not resolve — which is a statement
# about EXECUTABLES FOUND BY NAME. A shared library loaded by ABSOLUTE PATH is
# not on PATH and never was, so PATH scrubbing is blind to it.
#
# MEASURED 2026-11-25 on this host, by running this criterion against
# mingw-w64's toolchain-x86_64 tree: SIXTY-FIVE load commands point outside it,
# across FIVE Homebrew libraries -- libzstd, libisl, libmpc, libmpfr and libgmp
# -- and nineteen of the binaries carrying them are under bin/, including the
# cross `ld` and `as` that every link goes through. So "built from the embedded
# toolchain only" is false on any machine without those Homebrew paths, and the
# gate reported PASS because neither check looked at a Mach-O header. The review
# named one of the five; this criterion found the rest on its first run.
#
# This criterion looks. It is advisory on a non-darwin host (otool is a macOS
# tool), and the absence is recorded rather than passed over.
TC_ROOT="${HOME}/.cache/app-build/rust-toolchain"
if ! command -v otool >/dev/null 2>&1; then
  record 2b FAIL "could not evaluate: otool is absent, so no load command was inspected"
elif [ ! -d "$TC_ROOT" ]; then
  record 2b FAIL "could not evaluate: $TC_ROOT does not exist, so nothing was extracted to inspect"
else
  OUTSIDE=""
  OUTSIDE_N=0
  while IFS= read -r bin; do
    while IFS= read -r dep; do
      case "$dep" in
      /usr/lib/* | /System/* | "@"*) ;;
      "$TC_ROOT"/*) ;;
      /*)
        OUTSIDE_N=$((OUTSIDE_N + 1))
        case "$OUTSIDE" in
        *"$dep"*) ;;
        *) OUTSIDE="$OUTSIDE $dep" ;;
        esac
        ;;
      esac
    done <<EOF
$(otool -L "$bin" 2>/dev/null | LC_ALL=C sed -n 's/^[[:space:]]*\(\/[^ ]*\).*/\1/p')
EOF
  done <<EOF
$(find "$TC_ROOT" -type f -perm -u+x 2>/dev/null)
EOF
  if [ "$OUTSIDE_N" -eq 0 ]; then
    record 2b PASS "every extracted binary loads only from $TC_ROOT, /usr/lib or /System"
  else
    record 2b FAIL "${OUTSIDE_N} load command(s) point outside the extracted toolchain:${OUTSIDE} - the tree is not self-contained, and PATH scrubbing cannot see this"
  fi
fi

# ── Criterion 5: total kitgen binary <= 250 MB ──────────────────────────
#
# COMPARED IN BYTES, IN THE UNIT THE CRITERION IS WRITTEN IN. This compared
# `BYTES / 1024 / 1024 <= 250`, which is two mistakes at once. The criterion is
# stated in MB -- at the top of this file and twice in the design spec -- and MiB
# is 4.9% larger, so the gate allowed 262,144,000 B against a 250,000,000 B
# budget. And integer division TRUNCATES, so a 250.9 MiB binary became 250 and
# passed even that looser bound. Both figures are reported now, so nobody has to
# work out which unit a number is in.
BUDGET_BYTES=250000000
if [ -f "$KITGEN_BIN" ]; then
  BYTES=$(stat -f%z "$KITGEN_BIN" 2>/dev/null || stat -c%s "$KITGEN_BIN" 2>/dev/null)
  MIB=$(( BYTES / 1024 / 1024 ))
  MB=$(( BYTES / 1000 / 1000 ))
  if [ "$BYTES" -le "$BUDGET_BYTES" ]; then
    record 5 PASS "$KITGEN_BIN = ${BYTES} B (${MB} MB / ${MIB} MiB, <= ${BUDGET_BYTES} B = 250 MB)"
  else
    record 5 FAIL "$KITGEN_BIN = ${BYTES} B (${MB} MB / ${MIB} MiB; > ${BUDGET_BYTES} B = 250 MB budget)"
  fi
else
  record 5 FAIL "could not evaluate: $KITGEN_BIN does not exist"
fi

echo
echo "== Verdict =============================================="
for r in "${RESULTS[@]}"; do
  IFS='|' read -r n v val <<<"$r"
  printf '  criterion %s: %-4s  %s\n' "$n" "$v" "$val"
done
echo
if [ "$FAIL" -eq 0 ]; then
  echo "GATE: PASS"
  exit 0
else
  FIRST_FAIL=$(printf '%s\n' "${RESULTS[@]}" | awk -F'|' '$2=="FAIL"{print; exit}')
  IFS='|' read -r n _ val <<<"$FIRST_FAIL"
  echo "GATE: FAIL (criterion $n, $val)"
  exit 1
fi
