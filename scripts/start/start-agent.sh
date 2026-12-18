#!/usr/bin/env bash
set -e

PORT="${1:-4001}"
RELAY=""
EXTRA_ARGS=()
for arg in "$@"; do
    case "$arg" in
        --relay) RELAY="--relay" ;;
        --no-doh) EXTRA_ARGS+=("--doh" "") ;;
        --no-tls) EXTRA_ARGS+=("--tls-mimic" "") ;;
        [0-9]*) PORT="$arg" ;;
    esac
done

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

echo ""
echo -e "  \033[90m╔══════════════════════════════════════════════╗\033[0m"
echo -e "  \033[90m║  \033[36mRACCOON'S DEN\033[90m  ·  \033[33mRascal\033[90m                    ║\033[0m"
echo -e "  \033[90m╚══════════════════════════════════════════════╝\033[0m"
echo ""
echo -e "  \033[90mBuilding rascal (linux/amd64)...\033[0m"

CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w${RD_OPERATOR_PUBKEY:+ -X internal/sync-mesh/pkg/signing.publicKeyB64=$RD_OPERATOR_PUBKEY}" -o bin/rascal ./rascal/
echo -e "  \033[32m✓ Build complete\033[0m"
echo ""
echo -e "  \033[36mPort\033[0m       $PORT"
echo -e "  \033[36mRelay\033[0m      ${RELAY:-off}"
echo -e "  \033[36mTLS Mimic\033[0m  www.google.com \033[90m(default)\033[0m"
echo -e "  \033[36mDoH\033[0m        cloudflare-dns.com \033[90m(default)\033[0m"
if [ -n "$MESH_PSK" ]; then
    echo -e "  \033[36mPSK\033[0m        \033[32m● set via \$MESH_PSK\033[0m"
else
    echo -e "  \033[36mPSK\033[0m        \033[33m○ not set\033[0m \033[90m(export MESH_PSK=... to enable)\033[0m"
fi
echo ""

"$ROOT/bin/rascal" --port "$PORT" $RELAY "${EXTRA_ARGS[@]}"
