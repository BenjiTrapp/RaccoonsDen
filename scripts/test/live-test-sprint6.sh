#!/usr/bin/env bash
# ──────────────────────────────────────────────────────────────────────────
#  live-test-sprint6.sh — Live container validation for Sprint 6.2 + 6.3
#
#  Runs the RD_LIVE-gated Go tests inside a Linux container — the only place
#  the real code paths can be exercised:
#
#    * pkg/netintel (6.2): AF_PACKET SOCK_RAW capture. Cannot run on macOS at
#      all; needs Linux + CAP_NET_RAW. TestLiveCapture sniffs eth0 for 6s while
#      generating ARP + DNS frames and asserts the collector parsed them.
#    * pkg/cloud (6.3): the Kubernetes in-cluster arm end-to-end via the REAL
#      default ServiceAccount path (/var/run/secrets/...), env-based API
#      discovery, and a CA-PINNED TLS handshake against a mock apiserver.
#      TestLiveK8s writes the default SA volume (hence root-in-container) and
#      refuses to clobber a real pod's token.
#
#  These tests are inert in a normal `go test ./...` (they self-skip unless
#  RD_LIVE=1), so committing them is safe.
#
#  Usage:
#     ./scripts/test/live-test-sprint6.sh
#
#  Env overrides:
#     DOCKER=/opt/homebrew/bin/docker   # bypass a `docker`→`sudo docker` alias
#     GO_IMAGE=golang:1.27              # toolchain image (match go.mod)
# ──────────────────────────────────────────────────────────────────────────
set -euo pipefail

DOCKER="${DOCKER:-docker}"
GO_IMAGE="${GO_IMAGE:-golang:1.27}"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

common_env=(
  -v "${REPO_ROOT}":/src -w /src
  -e GOFLAGS=-mod=vendor
  -e GOCACHE=/tmp/gocache
  -e HOME=/tmp
  -e RD_LIVE=1
)

echo "==> [1/3] netintel live AF_PACKET capture (Linux + CAP_NET_RAW)"
"${DOCKER}" run --rm --cap-add=NET_RAW "${common_env[@]}" "${GO_IMAGE}" \
  go test -count=1 -v -run TestLiveCapture ./pkg/netintel/

echo
echo "==> [2/3] cloud live k8s enumeration (default SA path + CA-pinned TLS)"
"${DOCKER}" run --rm "${common_env[@]}" "${GO_IMAGE}" \
  go test -count=1 -v -run TestLiveK8s ./pkg/cloud/

echo
echo "==> [3/3] full unit suite (-race) on Linux — proves sniff_linux.go compiles"
"${DOCKER}" run --rm "${common_env[@]}" "${GO_IMAGE}" \
  go test -race ./pkg/netintel/ ./pkg/cloud/

echo
echo "==> All live + unit checks passed."
