# Build + package the egress-proxyfn as a minimal container for Cloud Run / Azure
# Container Apps. One-time operator step (see pkg/egress RestGaps): build, push to
# your own registry, then pass the image ref to the egress `deploy` command.
#
#   docker build -f cmd/egress-proxyfn/Dockerfile -t REGION-docker.pkg.dev/PROJ/repo/egress-proxyfn:latest .
#   docker push REGION-docker.pkg.dev/PROJ/repo/egress-proxyfn:latest
#
# The Go line MUST be >= go.mod's `go` directive. The official golang images set
# GOTOOLCHAIN=local, so there is NO auto-download even with a network — measured
# 2026-11-23: golang:1.23-alpine refused this module with "go.mod requires
# go >= 1.27.4 (running go 1.23.12; GOTOOLCHAIN=local)", and it had been refusing
# it at go 1.26.6 just as hard. golang:1.27-alpine is go1.27.4 and builds it.
FROM golang:1.27-alpine AS build
WORKDIR /src
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /egress-proxyfn ./cmd/egress-proxyfn

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /egress-proxyfn /egress-proxyfn
# Cloud Run injects PORT; the binary honours it (falls back to 8080).
ENTRYPOINT ["/egress-proxyfn"]
