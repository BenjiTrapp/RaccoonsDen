#!/bin/bash
set -e

echo "=== Raccoon's Den Build ==="
echo

# Garble obfuscation: set GARBLE=1 to enable
if [ "${GARBLE:-0}" = "1" ]; then
    if ! command -v garble &>/dev/null; then
        echo "[*] Installing garble..."
        go install mvdan.cc/garble@latest
    fi
    GO_BUILD="garble -literals -tiny -seed=random build"
    echo "[*] Garble obfuscation ENABLED"
else
    GO_BUILD="go build"
fi

# Operator signing key: bake the PUBLIC key into the binaries so signed
# commands/BOFs verify against a deployment-unique trust anchor. There is no
# default key in source (the old default was burned). Without RD_OPERATOR_PUBKEY
# the binaries run fail-closed (signature verification rejects everything).
SIGN_PKG="internal/sync-mesh/pkg/signing"
LDFLAGS="-s -w"
if [ -n "${RD_OPERATOR_PUBKEY:-}" ]; then
    LDFLAGS="$LDFLAGS -X ${SIGN_PKG}.publicKeyB64=${RD_OPERATOR_PUBKEY}"
    echo "[*] Baking operator public key (RD_OPERATOR_PUBKEY)"
else
    echo "[!] WARNING: RD_OPERATOR_PUBKEY not set — binaries ship with NO operator key" >&2
    echo "[!]          (signature verification is fail-closed). Generate one with:" >&2
    echo "[!]          go run ./cmd/morphkey gen   then export RD_OPERATOR_PUBKEY=<PUB>" >&2
fi

# ──────────────────────────────────────
# Controller
# ──────────────────────────────────────
echo "Building controller (linux/amd64)..."
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 $GO_BUILD -trimpath -ldflags="$LDFLAGS" -o bin/linux/controller ./controller
echo "  ✅ bin/linux/controller"

# ──────────────────────────────────────
# Rascal
# ──────────────────────────────────────
echo "Building rascal (linux/amd64)..."
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 $GO_BUILD -trimpath -ldflags="$LDFLAGS" -o bin/linux/rascal ./rascal
echo "  ✅ bin/linux/rascal"
