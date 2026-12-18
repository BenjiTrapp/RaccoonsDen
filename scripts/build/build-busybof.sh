#!/usr/bin/env bash
# ─── build-busybof.sh ───────────────────────────────────────────
# Fetches BusyBOF at a PINNED commit (BUSYBOF_REF below), cross-compiles all
# BOFs for x86_64 and aarch64, and copies the .o files into
# pkg/bof/busybof/bofs/ for go:embed.
#
# The ref is pinned because the objects are GPL-3.0 object code embedded in a
# distributed rascal: see BUSYBOF_REF's own comment and
# THIRD-PARTY-NOTICES.md's `## cmprmsd/BusyBOF` section. The script REFUSES to
# build when the checkout is not at that commit.
#
# Build-on-demand: the .o objects are NOT committed to the repo
# (bofs/{x64,arm64}/ hold only .gitkeep). Run this to populate them,
# then rebuild the rascal with cgo (see scripts/build/build-rascal-cgo.sh).
#
# Three interchangeable toolchain backends (auto-detected in this order):
#   native — x86_64-linux-gnu-gcc / aarch64-linux-gnu-gcc on PATH
#   docker — debian container with the GNU cross-toolchains (default on
#            hosts without native cross-gcc, e.g. macOS)
#   zig    — `zig cc -target <triple>` as a drop-in clang cross-compiler
#
# The zig/clang path uses a clang-safe CFLAGS override: upstream's
# Makefile passes GCC-only warning flags (-Wformat-overflow=2,
# -Wconversion, -Wsign-conversion) that clang rejects under -Werror.
# The dropped flags are warning-only; generated code is unaffected.
#
# Requirements (any one backend):
#   native : gcc-x86-64-linux-gnu, gcc-aarch64-linux-gnu
#   docker : a working Docker daemon
#   zig    : zig on PATH (https://ziglang.org)
#
# Usage:
#   ./scripts/build/build-busybof.sh            # auto backend, both arches
#   ./scripts/build/build-busybof.sh --x64      # x86_64 only
#   ./scripts/build/build-busybof.sh --arm64    # aarch64 only
#   ./scripts/build/build-busybof.sh --docker   # force docker backend
#   ./scripts/build/build-busybof.sh --zig      # force zig backend
#   ./scripts/build/build-busybof.sh --native   # force native gcc backend
#   ./scripts/build/build-busybof.sh --clean    # remove cloned repo + objects
#
# Environment:
#   BUSYBOF_REF   override the pinned commit (full 40-hex SHA). Used by
#                 .github/workflows/busybof-update.yml to test a candidate.
#   CC_X64 / CC_AARCH64   override the per-backend compilers.
# ─────────────────────────────────────────────────────────────────
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# The root is FOUND, not counted. This said "$SCRIPT_DIR/.." while the script
# lives in scripts/build/, so the root came out as <repo>/scripts: it cloned
# into scripts/build/busybof-src and would have written the objects to
# scripts/pkg/bof/busybof/bofs, which no embed directive reads. The cause is
# in this repo's own docs, which still call this scripts/build-busybof.sh --
# it was moved one level down and this line was not moved with it. Walking up
# to go.mod cannot be wrong by a level again.
PROJECT_ROOT="$(cd "$SCRIPT_DIR" && while [ ! -f go.mod ] && [ "$PWD" != / ]; do cd ..; done && pwd)"
BUSYBOF_DIR="$PROJECT_ROOT/build/busybof-src"
EMBED_DIR="$PROJECT_ROOT/pkg/bof/busybof/bofs"
BUSYBOF_REPO="https://github.com/cmprmsd/BusyBOF.git"
# THE PINNED REF, and the reason it is pinned rather than tracked.
#
# BusyBOF is GPL-3.0 and its compiled objects are embedded in a DISTRIBUTED
# rascal, so GPL §6 requires that whoever conveys that object code can also
# convey the Corresponding Source for it. This line used to be absent: the
# clone below took no ref at all, so two rascals built a week apart could carry
# different object code and neither could say which sources matched it. See
# THIRD-PARTY-NOTICES.md's `## cmprmsd/BusyBOF` section.
#
# 93aab2ff is upstream HEAD as of 2026-11-20 ("Merge pull request #2 from
# InfinityCurveLabs/main", committed 2026-08-22).
#
# MUST BE A FULL 40-HEX COMMIT SHA, not a branch or tag: the check below
# compares the checked-out HEAD against this value literally, which is the
# only form that can prove the pin held. Overridable from the environment so
# .github/workflows/busybof-update.yml can build a CANDIDATE ref without
# editing this file.
BUSYBOF_REF="${BUSYBOF_REF:-93aab2ff16584926ee02759ffcc78f09c98c41c4}"
DOCKER_IMAGE="debian:bookworm-slim"

# clang-safe CFLAGS (zig backend): drops GCC-only warning flags that
# clang rejects under -Werror. Mirrors upstream Makefile otherwise.
CLANG_CFLAGS="-c -fPIC -Os -Wall -Wextra -Werror -Wno-unused-parameter \
-Wformat-security -Wshadow -Wstrict-prototypes \
-I include -fno-stack-protector -fno-asynchronous-unwind-tables -std=gnu11"

BUILD_X64=true
BUILD_ARM64=true
BACKEND=""   # "", native, docker, zig

for arg in "$@"; do
    case "$arg" in
        --x64)    BUILD_ARM64=false ;;
        --arm64)  BUILD_X64=false ;;
        --docker) BACKEND=docker ;;
        --zig)    BACKEND=zig ;;
        --native) BACKEND=native ;;
        --clean)
            echo "[*] Cleaning BusyBOF build artifacts..."
            rm -rf "$BUSYBOF_DIR"
            rm -f "$EMBED_DIR"/x64/*.o
            rm -f "$EMBED_DIR"/arm64/*.o
            echo "[+] Clean complete"
            exit 0
            ;;
        *)
            echo "Usage: $0 [--x64|--arm64|--docker|--zig|--native|--clean]"
            exit 1
            ;;
    esac
done

has() { command -v "$1" &>/dev/null; }

# ── Auto-detect backend: native > docker > zig ──────────────────
if [ -z "$BACKEND" ]; then
    if has x86_64-linux-gnu-gcc && has aarch64-linux-gnu-gcc; then
        BACKEND=native
    elif has docker; then
        BACKEND=docker
    elif has zig; then
        BACKEND=zig
    else
        echo "[!] No usable backend found. Install one of:"
        echo "    - GNU cross-gcc (gcc-x86-64-linux-gnu, gcc-aarch64-linux-gnu)"
        echo "    - Docker"
        echo "    - zig (https://ziglang.org)"
        exit 1
    fi
fi
echo "[*] Toolchain backend: $BACKEND"

# ── Fetch EXACTLY the pinned ref ────────────────────────────────
# `git clone --depth=1 <url>` cannot take a SHA, so this is an init + a
# shallow fetch of the one commit + a detached checkout of it.
# VERIFIED against github.com on 2026-11-20: `git fetch --depth=1 origin
# 93aab2ff…` transfers that single commit in 0.7 s, so no full clone is
# needed (GitHub serves uploadpack.allowAnySHA1InWant). The checkout names
# the SHA rather than FETCH_HEAD — both work, but FETCH_HEAD keeps its
# previous value when a fetch fails, so checking it out can silently land on
# the commit from the LAST run; naming the SHA cannot land anywhere else.
#
# WHAT REPLACED WHAT, because the old shape defeated the pin. This used to be
# `git pull --ff-only` when the directory already existed, which moves an
# existing checkout onto whatever upstream main is now — silently, and past
# any ref this script names. The HEAD comparison below is now the single
# decision point: the fetch and the checkout are allowed to fail, and the
# refusal is what the operator sees either way, naming both SHAs.
echo "[*] BusyBOF ref: $BUSYBOF_REF"
if [ ! -d "$BUSYBOF_DIR/.git" ]; then
    echo "[*] Initialising $BUSYBOF_DIR for $BUSYBOF_REPO..."
    mkdir -p "$BUSYBOF_DIR"
    git -C "$BUSYBOF_DIR" init -q
fi
git -C "$BUSYBOF_DIR" remote add origin "$BUSYBOF_REPO" 2>/dev/null \
    || git -C "$BUSYBOF_DIR" remote set-url origin "$BUSYBOF_REPO"

HEAD_SHA="$(git -C "$BUSYBOF_DIR" rev-parse -q --verify HEAD 2>/dev/null || echo none)"
if [ "$HEAD_SHA" != "$BUSYBOF_REF" ]; then
    echo "[*] HEAD is $HEAD_SHA; fetching the pinned commit..."
    git -C "$BUSYBOF_DIR" fetch --depth=1 origin "$BUSYBOF_REF" || true
    git -C "$BUSYBOF_DIR" checkout -q --detach "$BUSYBOF_REF" || true
    HEAD_SHA="$(git -C "$BUSYBOF_DIR" rev-parse -q --verify HEAD 2>/dev/null || echo none)"
fi

# REFUSE RATHER THAN BUILD. A build that compiles sources other than the
# pinned ones produces object code whose Corresponding Source nobody can
# identify, which is the exact failure the pin exists to prevent — so this is
# a hard stop, not a warning.
if [ "$HEAD_SHA" != "$BUSYBOF_REF" ]; then
    echo "[!] REFUSING TO BUILD: BusyBOF is not at the pinned ref." >&2
    echo "    wanted : $BUSYBOF_REF" >&2
    echo "    HEAD is: $HEAD_SHA" >&2
    echo "    The fetch or the checkout above did not reach it. Either the ref" >&2
    echo "    is not a full 40-hex commit SHA in $BUSYBOF_REPO," >&2
    echo "    or the network/checkout failed. Building anyway would embed object" >&2
    echo "    code whose Corresponding Source cannot be identified (GPL-3.0 §6)." >&2
    echo "    To start from scratch: $0 --clean" >&2
    exit 1
fi
echo "[+] BusyBOF at pinned $HEAD_SHA"

mkdir -p "$EMBED_DIR/x64" "$EMBED_DIR/arm64"

# copy_objs <suffix> <embed-subdir>  (e.g. x64.obj -> x64)
copy_objs() {
    local suffix="$1" sub="$2" count=0
    for dir in "$BUSYBOF_DIR"/build/bf-*/; do
        local tool name obj
        tool="$(basename "$dir")"; name="${tool#bf-}"
        obj="$dir/${name}.${suffix}"
        if [ -f "$obj" ]; then
            cp "$obj" "$EMBED_DIR/$sub/${name}.o"
            count=$((count + 1))
        fi
    done
    echo "[+] Copied $count BOFs to $EMBED_DIR/$sub/"
}

# ── native / zig share the local `make` driver ──────────────────
run_make_local() {
    # $1 = make target, $2 = CC var assignment (e.g. CC_X64=zig cc ...)
    local target="$1" ccassign="$2"
    cd "$BUSYBOF_DIR"
    make clean 2>/dev/null || true
    if [ "$BACKEND" = zig ]; then
        make "$target" "$ccassign" CFLAGS="$CLANG_CFLAGS" 2>&1 | tail -3
    else
        make "$target" "$ccassign" 2>&1 | tail -3
    fi
}

# Per-backend default compilers; CC_X64 / CC_AARCH64 env vars override them
# (e.g. plain `gcc` on a native amd64 host, or an explicit zig target string).
build_local() {
    local ccx cca
    if [ "$BACKEND" = zig ]; then
        ccx="${CC_X64:-zig cc -target x86_64-linux-gnu}"
        cca="${CC_AARCH64:-zig cc -target aarch64-linux-gnu}"
    else
        ccx="${CC_X64:-x86_64-linux-gnu-gcc}"
        cca="${CC_AARCH64:-aarch64-linux-gnu-gcc}"
    fi
    if [ "$BUILD_X64" = true ]; then
        echo ""; echo "[*] x86_64 via $ccx..."
        run_make_local all-x64 "CC_X64=$ccx"
        copy_objs x64.obj x64
    fi
    if [ "$BUILD_ARM64" = true ]; then
        echo ""; echo "[*] aarch64 via $cca..."
        run_make_local all-aarch64 "CC_AARCH64=$cca"
        copy_objs aarch64.obj arm64
    fi
}

# ── docker: run the GNU cross-toolchains inside a container ──────
build_docker() {
    local targets=""
    [ "$BUILD_X64" = true ]   && targets="$targets all-x64"
    [ "$BUILD_ARM64" = true ] && targets="$targets all-aarch64"
    echo ""
    echo "[*] Building in $DOCKER_IMAGE (installs cross-gcc on first run)..."
    docker run --rm -v "$BUSYBOF_DIR":/src -w /src "$DOCKER_IMAGE" bash -c '
        set -e
        export DEBIAN_FRONTEND=noninteractive
        apt-get update -qq >/dev/null
        # The libc6-dev-*-cross packages hold the headers for the TARGET arch, and
        # they are a separate package from the compiler. No apostrophes in here:
        # this whole block is inside a single-quoted bash -c string, and one
        # apostrophe ends it 40 lines early. Without these packages
        # --no-install-recommends
        # leaves a cross gcc that cannot compile a file including <stdint.h>,
        # which every tool does through bofdefs.h:
        #   /usr/lib/gcc/aarch64-linux-gnu/12/include/stdint.h:9:16:
        #       fatal error: stdint.h: No such file or directory
        apt-get install -y -qq --no-install-recommends \
            make gcc-x86-64-linux-gnu gcc-aarch64-linux-gnu \
            libc6-dev-amd64-cross libc6-dev-arm64-cross >/dev/null
        make clean 2>/dev/null || true
        make'"$targets"' \
            CC_X64=x86_64-linux-gnu-gcc \
            CC_AARCH64=aarch64-linux-gnu-gcc
    '
    [ "$BUILD_X64" = true ]   && copy_objs x64.obj x64
    [ "$BUILD_ARM64" = true ] && copy_objs aarch64.obj arm64
}

case "$BACKEND" in
    docker)      build_docker ;;
    native|zig)  build_local ;;
esac

echo ""
echo "[+] BusyBOF build complete, from pinned $BUSYBOF_REF."
echo "    The .o objects live in $EMBED_DIR/{x64,arm64}/ (not committed)."
echo ""
echo "    busybof executes only in a cgo-enabled Linux rascal"
echo "    (pkg/bof/loader_linux.go is 'linux && cgo'). Build one with:"
echo "        ./scripts/build/build-rascal-cgo.sh"
