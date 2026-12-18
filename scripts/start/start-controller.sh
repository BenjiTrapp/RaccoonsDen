#!/usr/bin/env bash
set -e

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

echo ""
echo -e "  \033[90m╔══════════════════════════════════════════════╗\033[0m"
echo -e "  \033[90m║  \033[36mRACCOON'S DEN\033[90m  ·  \033[35mController\033[90m                ║\033[0m"
echo -e "  \033[90m╚══════════════════════════════════════════════╝\033[0m"
echo ""
echo -e "  \033[90mBuilding controller...\033[0m"

CGO_ENABLED=0 go build -trimpath -ldflags="-s -w${RD_OPERATOR_PUBKEY:+ -X internal/sync-mesh/pkg/signing.publicKeyB64=$RD_OPERATOR_PUBKEY}" -o bin/controller ./controller/
echo -e "  \033[32m✓ Build complete\033[0m"
echo ""

echo -e "  \033[36mAudit\033[0m  audit.jsonl \033[90m(--audit \"\" to disable)\033[0m"
echo ""

"$ROOT/bin/controller" "$@"
