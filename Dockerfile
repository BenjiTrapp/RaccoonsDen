# Runtime image for the Raccoon's Den controller (operator-side control plane).
#
# This is NOT a from-source build: GoReleaser builds the (garbled, CGO-free,
# -s -w stripped) controller binary and hands each per-arch build context to
# `docker buildx`, so we only need to drop the matching binary into a minimal
# base. The multi-arch manifest is assembled by GoReleaser's docker_manifests.
#
# Authorized security testing only. Running this exposes the operator control
# plane (web UI / file browser / mesh bootstrap) — bind it to a trusted network
# and provide secrets via the environment ($MESH_PSK, etc.), never on argv.
FROM alpine:3.20

# TLS roots for outbound HTTPS (DoH resolvers, staged-payload fetch, etc.).
RUN apk add --no-cache ca-certificates \
    && addgroup -S raccoon && adduser -S -G raccoon raccoon

# GoReleaser copies the arch-matched `controller` binary into the build context.
COPY controller /usr/local/bin/controller

USER raccoon
ENTRYPOINT ["/usr/local/bin/controller"]
