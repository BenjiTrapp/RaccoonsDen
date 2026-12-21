# Runtime image for the Raccoon's Den controller (operator-side control plane).
#
# This is NOT a from-source build: GoReleaser builds the (garbled, CGO-free,
# -s -w stripped) controller binary and hands `docker buildx` a build context
# holding one subdirectory per target platform, so we only need to drop the
# matching binary into a minimal base. buildx builds and pushes the multi-arch
# manifest in one go (see `dockers_v2` in .goreleaser.yaml).
#
# Authorized security testing only. Running this exposes the operator control
# plane (web UI / file browser / mesh bootstrap) — bind it to a trusted network
# and provide secrets via the environment ($MESH_PSK, etc.), never on argv.
FROM alpine:3.20

# TLS roots for outbound HTTPS (DoH resolvers, staged-payload fetch, etc.).
RUN apk add --no-cache ca-certificates \
    && addgroup -S raccoon && adduser -S -G raccoon raccoon

# Set by buildx per platform leg; the context is laid out as <platform>/controller.
ARG TARGETPLATFORM
COPY $TARGETPLATFORM/controller /usr/local/bin/controller

USER raccoon
ENTRYPOINT ["/usr/local/bin/controller"]
