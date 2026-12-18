#!/usr/bin/env bash
# ──────────────────────────────────────────────────────────────────────────
#  smb-integration-test.sh — real SMB roundtrip test for pkg/lateral
#
#  Runs the `smbit`-tagged integration test (pkg/lateral/shares_integration_test.go)
#  which spins up a dperson/samba container, seeds a known share, and drives the
#  real go-smb2 client through EnumShares / List / Search / Cat / Get plus
#  pass-the-hash auth. The Go test manages the container lifecycle itself; this
#  wrapper just exists to document the invocation and pre-pull the image.
#
#  These are gated behind the `smbit` build tag so the default `go test ./...`
#  regression never touches Docker.
#
#  Usage:
#     ./scripts/test/smb-integration-test.sh
#
#  Env overrides:
#     DOCKER=/opt/homebrew/bin/docker   # bypass a `docker`→`sudo docker` alias
# ──────────────────────────────────────────────────────────────────────────
set -euo pipefail

DOCKER="${DOCKER:-docker}"
IMAGE="dperson/samba"

cd "$(dirname "$0")/.."

if ! command -v "$DOCKER" >/dev/null 2>&1; then
	echo "docker not found (set DOCKER=/path/to/docker). Skipping." >&2
	exit 0
fi

echo ">> ensuring $IMAGE is present"
"$DOCKER" image inspect "$IMAGE" >/dev/null 2>&1 || "$DOCKER" pull "$IMAGE"

echo ">> running SMB integration test (tag: smbit)"
go test -tags smbit ./pkg/lateral/ -run Integration_SMB -v
