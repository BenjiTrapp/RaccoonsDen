#!/usr/bin/env bash
# privesc-lab.sh — a Linux host with the misconfigurations an operator actually
# meets, running the rascal as an UNPRIVILEGED service account, so that
# `privesc scan` and `privesc exploit` can be driven end to end over the mesh.
#
# WHY THIS EXISTS AS ITS OWN IMAGE. Two reasons, both measured:
#
#   1. The full-live demo's rascals run as ROOT. A privilege-escalation scan
#      against root is meaningless — everything it could find, it already has.
#   2. The demo's base image is Alpine with NO PACKAGE MANAGER, so `sudo`
#      cannot be added to it. The rascal is a static Go binary, so it runs on
#      Debian unchanged.
#
# Every misconfiguration here is planted deliberately and listed below, so a
# finding the engine reports can be checked against the thing that created it,
# and a finding it MISSES is a measurable gap rather than an opinion. That is
# the same contract as scripts/lib/k8s-lab.sh.
#
# | planted                | shape                                                       |
# |------------------------|-------------------------------------------------------------|
# | NOPASSWD sudo rule     | svc-backup ALL=(ALL) NOPASSWD: /usr/bin/{find,gawk,tar}     |
# | SUID interpreter       | /usr/local/bin/pyhelper, mode 4755, a copy of python3       |
# | file capability        | /usr/local/bin/logrotate-helper, cap_setuid=ep (perl copy)  |
# | writable cron drop-in  | /etc/cron.d mode 0777                                       |
# | writable $PATH entry   | /opt/bin mode 0777, placed FIRST on PATH                    |
#
# `pyhelper` and `logrotate-helper` are RENAMED on purpose: the catalogue used
# to be matched by basename, so a 4755 copy of python3 under another name was
# reported as an unremarkable "not in the GTFOBins table" finding. It is now
# identified by content hash, and this image is what proves it.
#
#   ./scripts/lib/privesc-lab.sh up     build the image + join the demo mesh
#   ./scripts/lib/privesc-lab.sh down   remove the container and the image
#   ./scripts/lib/privesc-lab.sh peer   print the peer ID to `use` in the console
#
# Requires the full-live demo to be running (it joins fld-mesh-a and bootstraps
# off fld-a-op). See docs/E2E_TESTLOG.md Test 64 for what was measured with it.
set -euo pipefail

DOCKER="${DOCKER:-docker}"
NAME="${NAME:-fld-a-pe}"
IMAGE="${IMAGE:-raccoon-fulllive:pe-arm64}"
NET="${NET:-fld-mesh-a}"
BOOTSTRAP_HOST="${BOOTSTRAP_HOST:-fld-a-op}"
ARCH="${ARCH:-arm64}"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BUILD_DIR="${BUILD_DIR:-/tmp/rd-privesc-lab}"

die() { echo "error: $*" >&2; exit 1; }
say() { echo "  $*"; }

# ── the image ────────────────────────────────────────────────────────────────
write_dockerfile() {
  mkdir -p "$BUILD_DIR"
  cat > "$BUILD_DIR/Dockerfile" <<'DOCKERFILE'
FROM debian:bookworm-slim

# PACKAGES ONE PER LINE WITH AN EXPLICIT CHECK. The first version of this image
# used a single apt-get with a list and a trailing `|| true`: one bad name
# failed the whole list as a unit, the `|| true` hid it, and the image came up
# with no sudo and therefore no /etc/sudoers.d to write into. The failure only
# surfaced three steps later as "can't create /etc/sudoers.d/backup".
RUN apt-get update -qq
RUN set -eux; for p in sudo python3 perl gawk libcap2-bin findutils tar; do \
      DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends "$p" >/dev/null; \
    done
RUN command -v sudo && command -v python3 && command -v gawk && command -v setcap

# A service account with a sudo rule somebody added for convenience — the most
# common shape there is. All three of these are full root paths.
RUN useradd -m -s /bin/bash svc-backup
RUN printf 'svc-backup ALL=(ALL) NOPASSWD: /usr/bin/find, /usr/bin/gawk, /usr/bin/tar\n' \
      > /etc/sudoers.d/backup && chmod 0440 /etc/sudoers.d/backup && \
      sudo -n -l -U svc-backup >/dev/null

# A SUID interpreter left behind by a packaging mistake, under a NAME THAT IS
# NOT python3 — which is the point: basename matching misses it entirely.
RUN cp /usr/bin/python3 /usr/local/bin/pyhelper && chmod 4755 /usr/local/bin/pyhelper

# A file capability on another one: a different mechanism, the same outcome.
# No setuid bit here — the distinction matters, because setuid ruby refuses -e
# while its cap_setuid vector works.
RUN cp /usr/bin/perl /usr/local/bin/logrotate-helper && \
      setcap cap_setuid+ep /usr/local/bin/logrotate-helper && \
      getcap /usr/local/bin/logrotate-helper

# A world-writable cron drop-in and a writable directory first on $PATH.
RUN mkdir -p /opt/bin && chmod 0777 /opt/bin /etc/cron.d

COPY rascal /usr/local/bin/rascal
RUN chmod 0755 /usr/local/bin/rascal
USER svc-backup
WORKDIR /home/svc-backup
DOCKERFILE
}

# build_rascal compiles the rascal with the demo's operator keys.
#
# THE FULL CAPABILITY PROFILE IS REQUIRED. The demo's own rascal is built with a
# reduced profile and `privesc` is not in it — the first attempt at this lab got
# `exit status 127` from the console and nothing else to go on.
build_rascal() {
  local keys="$REPO_ROOT/bin/full-live-demo/demo-keys.env"
  [ -f "$keys" ] || die "no $keys — start the full-live demo first"
  # shellcheck disable=SC1090
  . "$keys"
  local mk="$REPO_ROOT/bin/full-live-demo/morphkey"
  [ -x "$mk" ] || die "no $mk"
  local a b c sp
  a=$("$mk" kid "$OPA_PUB" | awk '/^KID/{print $2}')
  b=$("$mk" kid "$OPB_PUB" | awk '/^KID/{print $2}')
  c=$("$mk" kid "$OPC_PUB" | awk '/^KID/{print $2}')
  sp=internal/sync-mesh/pkg/signing
  say "building the rascal (full profile — privesc is not in the demo's reduced one)"
  ( cd "$REPO_ROOT" && CGO_ENABLED=0 GOOS=linux GOARCH="$ARCH" go build -trimpath \
      -ldflags "-s -w -X ${sp}.publicKeyB64=${OPA_PUB},${OPB_PUB},${OPC_PUB} \
                -X ${sp}.operatorLabels=${a}:alice,${b}:bob,${c}:carol" \
      -o "$BUILD_DIR/rascal" ./rascal/ )
}

bootstrap_addr() {
  local id
  id=$($DOCKER logs "$BOOTSTRAP_HOST" 2>&1 \
        | grep -oE 'Node started: 12D3Koo[A-Za-z0-9]+' | head -1 | cut -d' ' -f3)
  [ -n "$id" ] || die "could not read $BOOTSTRAP_HOST's peer ID from its logs"
  echo "/dns4/$BOOTSTRAP_HOST/tcp/4001/p2p/$id"
}

cmd_up() {
  $DOCKER inspect "$BOOTSTRAP_HOST" >/dev/null 2>&1 \
    || die "$BOOTSTRAP_HOST is not running — start the full-live demo first"
  build_rascal
  write_dockerfile
  say "building $IMAGE"
  $DOCKER build -q -t "$IMAGE" "$BUILD_DIR" >/dev/null
  # shellcheck disable=SC1090
  . "$REPO_ROOT/bin/full-live-demo/demo-keys.env"
  $DOCKER rm -f "$NAME" >/dev/null 2>&1 || true
  say "joining $NET as svc-backup"
  $DOCKER run -d --rm --name "$NAME" --network "$NET" \
    -e PATH="/opt/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" \
    "$IMAGE" rascal --discovery dht --bootstrap "$(bootstrap_addr)" \
    --psk "$PSK_A" >/dev/null
  sleep 16
  say "running as: $($DOCKER exec "$NAME" id -un)"
  $DOCKER exec "$NAME" sh -c 'sudo -n -l 2>&1 | tail -1'
  cmd_peer
}

cmd_peer() {
  local id
  id=$($DOCKER logs "$NAME" 2>&1 \
        | grep -oE 'Node started: 12D3Koo[A-Za-z0-9]+' | head -1 | cut -d' ' -f3)
  [ -n "$id" ] || die "no peer ID in $NAME's logs yet"
  say "peer: $id"
  say "in the console:  use ${id:0:16}"
  say "then:            privesc scan"
}

cmd_down() {
  $DOCKER rm -f "$NAME" >/dev/null 2>&1 || true
  $DOCKER rmi -f "$IMAGE" >/dev/null 2>&1 || true
  rm -rf "$BUILD_DIR"
  say "removed $NAME and $IMAGE"
}

case "${1:-}" in
  up)   cmd_up ;;
  down) cmd_down ;;
  peer) cmd_peer ;;
  *)    sed -n '2,38p' "$0" | sed 's/^# \{0,1\}//'; exit 1 ;;
esac
