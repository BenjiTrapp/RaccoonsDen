#!/usr/bin/env bash
# ─── build-rascal-cgo.sh ────────────────────────────────────────
# Builds a cgo-enabled Linux rascal that embeds the BusyBOF objects
# and has the ELF BOF loader compiled in (pkg/bof/loader_linux.go is
# 'linux && cgo' → bof.LoaderActive == true). Without cgo the loader
# is a stub and busybof/BOF execution is unavailable.
#
# It (1) ensures the BOF objects exist (runs build-busybof.sh if not),
# then (2) cross-builds ./rascal/ with CGO_ENABLED=1 for each arch.
#
# Toolchain per arch (auto): native GNU cross-gcc, else `zig cc`.
#   amd64 : x86_64-linux-gnu-gcc  (or plain gcc on a native amd64 host)
#   arm64 : aarch64-linux-gnu-gcc
#   either: zig cc -target <triple>
#
# Usage:
#   ./scripts/build/build-rascal-cgo.sh                 # both arches -> build/rascal-cgo/
#   ./scripts/build/build-rascal-cgo.sh --amd64         # amd64 only
#   ./scripts/build/build-rascal-cgo.sh --arm64         # arm64 only
#   OUT=/path ./scripts/build/build-rascal-cgo.sh       # custom output dir
# ─────────────────────────────────────────────────────────────────
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
EMBED_DIR="$ROOT/pkg/bof/busybof/bofs"
OUT="${OUT:-$ROOT/build/rascal-cgo}"

DO_AMD64=true
DO_ARM64=true
for arg in "$@"; do
    case "$arg" in
        --amd64) DO_ARM64=false ;;
        --arm64) DO_AMD64=false ;;
        *) echo "Usage: $0 [--amd64|--arm64]"; exit 1 ;;
    esac
done

has() { command -v "$1" &>/dev/null; }

# cc_for <arch> <busybof-dir>  →  prints "CC|bbflag" or empty if none
cc_for() {
    local arch="$1" gnu
    [ "$arch" = "arm64" ] && gnu="aarch64-linux-gnu-gcc" || gnu="x86_64-linux-gnu-gcc"
    if has "$gnu"; then
        echo "$gnu|--native"
    elif [ "$arch" = "amd64" ] && [ "$(uname -m)" = "x86_64" ] && has gcc; then
        echo "gcc|--native"
    elif has zig; then
        [ "$arch" = "arm64" ] && echo "zig cc -target aarch64-linux-gnu|--zig" \
                              || echo "zig cc -target x86_64-linux-gnu|--zig"
    else
        echo ""
    fi
}

build_arch() {
    local arch="$1" bbdir="arm64" sel cc bbflag
    [ "$arch" = "amd64" ] && bbdir="x64"

    sel="$(cc_for "$arch")"
    if [ -z "$sel" ]; then
        echo "[!] $arch: no cgo cross-compiler (install gcc-*-linux-gnu or zig) — skipping."
        return 0
    fi
    cc="${sel%|*}"; bbflag="${sel#*|}"

    # Ensure BOF objects for this arch exist; build them if not.
    if ! ls "$EMBED_DIR/$bbdir/"*.o >/dev/null 2>&1; then
        echo "[*] $arch: no BOF objects yet — building via build-busybof.sh $bbflag..."
        local bflag="--x64"; [ "$arch" = "arm64" ] && bflag="--arm64"
        CC_X64="$cc" CC_AARCH64="$cc" bash "$SCRIPT_DIR/build-busybof.sh" "$bflag" "$bbflag"
    fi

    mkdir -p "$OUT"
    echo "[*] $arch: cgo cross-build of ./rascal/ (CC=$cc)..."
    CGO_ENABLED=1 CC="$cc" GOOS=linux GOARCH="$arch" \
        go build -trimpath -o "$OUT/rascal-linux-$arch" "$ROOT/rascal/"
    echo "[+] $arch: $(file "$OUT/rascal-linux-$arch" | sed 's/^[^:]*: //')"
}

[ "$DO_AMD64" = true ] && build_arch amd64
[ "$DO_ARM64" = true ] && build_arch arm64

echo ""
echo "[+] Done. cgo rascals in $OUT/ (LoaderActive=true → busybof/BOF execution enabled)."
echo "    Verify on a Linux host: ./rascal-linux-<arch>  then use 'busybof list' / 'busybof run <tool>'."
