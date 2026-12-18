#!/usr/bin/env bash
set -e

OS="${1:-linux}"
ARCH="${2:-amd64}"

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

echo ""
echo -e "  \033[90m╔══════════════════════════════════════════════╗\033[0m"
echo -e "  \033[90m║  \033[36mRACCOON'S DEN\033[90m  ·  \033[37mBuild All\033[90m                 ║\033[0m"
echo -e "  \033[90m╚══════════════════════════════════════════════╝\033[0m"
echo ""
echo -e "  \033[90mTarget: $OS/$ARCH\033[0m"
echo ""

export CGO_ENABLED=0
export GOOS="$OS"
export GOARCH="$ARCH"

EXT=""
[ "$OS" = "windows" ] && EXT=".exe"
OUTDIR="bin/$OS"
mkdir -p "$OUTDIR"

for target in rascal:./rascal/ controller:./controller/ demo:./cmd/demo/; do
    name="${target%%:*}"
    path="${target#*:}"
    out="$OUTDIR/${name}${EXT}"
    printf "  Building %-14s" "$name..."
    go build -trimpath -ldflags="-s -w" -o "$out" "$path"
    size=$(du -h "$out" | cut -f1)
    echo -e " \033[32m✓\033[0m \033[90m($size)\033[0m"
done

echo ""
echo -e "  \033[32mAll binaries in $OUTDIR/\033[0m"
echo ""
