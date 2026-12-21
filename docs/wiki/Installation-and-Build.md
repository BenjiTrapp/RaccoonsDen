# Installation and Build

Raccoon's Den builds three binaries — `kitgen`, `controller`, `rascal` — from a single Go module (`internal/sync-mesh`, Go 1.27.4, `CGO_ENABLED=0` static). This page covers building from source; implant generation is covered in [Evasion and Kit Generation](Evasion-and-Kit-Generation.md).

## Prerequisites

- Go 1.27.4 (the module pins the toolchain).
- `vendor/` is **not** in the repository (it is gitignored); `make vendor` or `make kitgen` creates it from `go.mod`/`go.sum`. Once it exists, builds are offline-capable with `GOFLAGS=-mod=vendor` — a fresh clone is not, and needs network for the first module fetch.
- Optional: `garble` for obfuscated builds; cross-gcc/mingw for compiling C BOFs.

## Makefile targets

```
make init          # install OS prerequisites (Go, Python venv, Docker, keys)
make kitgen        # build kitgen (embeds a Go toolchain + source archive)
make controller    # build the operator console
make clean
make help
```

`make init` is the cross-platform bootstrap: on Linux/macOS it runs
`scripts/init.sh`, on Windows `scripts/init.ps1`. It installs missing build tools
via the native package manager, fetches the Go version pinned in `go.mod` when
needed, populates the module cache, sets up the `detection/.venv` for the
Sigma/YARA checks, checks/installs Docker for the demos, and generates an
operator keypair + mesh PSK in the gitignored `bin/operator-key.env` (if absent).
Set `INIT_SKIP_PACKAGES=1`, `INIT_SKIP_DETECTION=1`, `INIT_SKIP_DOCKER=1`,
`INIT_SKIP_GARBLE=1`, or `INIT_SKIP_KEYS=1` to skip individual steps.

- `LDFLAGS = -s -w`, `-trimpath`, `CGO_ENABLED=0`.
- `kitgen` embeds a downloaded Go toolchain plus a source archive (`go.mod go.sum vendor/ rascal/ pkg/ cmd/stub/`), so it can build implants — including Mode-2 stubs — fully air-gapped.
- Cross-compile via `HOST_OS` / `HOST_ARCH` overrides. `build.sh` hard-targets `GOOS=linux GOARCH=amd64` for controller + rascal.

## Obfuscated builds (garble)

```
make GARBLE=1 …
GARBLE=1 ./build.sh
```

This swaps `go build` for `garble -tiny -seed=random build`; `GARBLE_LITERALS=1` adds the much slower `-literals` pass on top. `scripts/build/garble-build.sh` is the one-line wrapper goreleaser uses as its build `tool` (`exec garble -tiny -seed=random "$@"`); `.gitattributes` forces LF and the execute bit on it.

`-literals` is deliberately **not** in the release path: on the full tree it never finished inside the release job's 30-minute budget (29m17s and still building when run 50846273054 was killed), and that run attached no binaries at all. The controller additionally needs `GOGARBLE=internal/sync-mesh` — without it garble cannot resolve go-sqlite3's cross-package `//go:linkname` and the link fails outright, producing no binary. With both corrected, the same pipeline completed in 1m14s and v1.2.06 now carries its full asset set (see [Released artifacts](#released-artifacts) below).

## Released artifacts

A tag push runs [`release.yml`](https://github.com/BenjiTrapp/RaccoonsDen/blob/main/.github/workflows/release.yml), which builds `kitgen` through the two-phase Makefile pipeline and lets goreleaser handle `controller` and `demo`. Per release you get:

| Asset | Platforms | Built by |
| --- | --- | --- |
| `kitgen-<os>-<arch>` (`.exe` on windows) | linux, darwin, windows × amd64/arm64 (no windows/arm64) | `make GARBLE=1 kitgen`, attached by `softprops/action-gh-release` |
| `raccoons-den_<os>_<arch>.tar.gz` (`.zip` on windows) | same, minus windows/arm64 | goreleaser `archives` — contains `controller`, `demo`, `LICENSE`, `README.md` |
| `raccoons-den-controller_<version>_<arch>.deb` / `.rpm` | linux amd64, arm64 | goreleaser `nfpms` (pure-Go nfpm, installs to `/usr/bin`) |
| `checksums.txt` | — | SHA-256 over the goreleaser artifacts (not the `kitgen` binaries) |

Note the gap in the last row: `checksums.txt` is produced by goreleaser and therefore covers the archives and packages only. The `kitgen` binaries are attached by a separate step and are **not** listed in it.

## Container image

```
docker pull ghcr.io/benjitrapp/raccoons-den:latest
docker run --rm ghcr.io/benjitrapp/raccoons-den:latest --help
```

`ghcr.io/benjitrapp/raccoons-den:<version>` and `:latest` are multi-arch manifests covering `linux/amd64` and `linux/arm64`. The image holds the garbled, `CGO_ENABLED=0`, `-s -w` stripped **controller** on `alpine:3.20` and runs as the unprivileged `raccoon` user; `kitgen` and `rascal` are not in it.

Per-architecture tags (`:<version>-amd64`, `:latest-arm64`, …) **no longer exist**. They were intermediates of the old `dockers:` + `docker_manifests:` scheme, which had to push per-arch images before stitching a manifest from them. Since the move to goreleaser's `dockers_v2`, one `docker buildx build --push` publishes the manifest directly, so pin the plain tag.

> ⚠ Running this exposes the operator control plane (web UI, file browser, mesh bootstrap). Bind it to a trusted network and pass secrets via the environment (`$MESH_PSK`, …), never on argv.

## Signing trust anchor (fail-closed)

The operator public key is baked at build time via `-X internal/sync-mesh/pkg/signing.publicKeyB64=$RD_OPERATOR_PUBKEY`. No default key ships in source (`publicKeyB64 = ""`), so a binary built without `RD_OPERATOR_PUBKEY` runs **fail-closed**: it rejects every command, and `build.sh` warns.

> ⚠ A prior default keypair was committed to git history **with its private key** and is permanently burned. Generate a fresh key (`kitgen keygen`), bake the new public key, and sign variants with the matching private key. Never re-introduce a private key into the tree. See [OpSec and Honesty Contract](OpSec-and-Honesty-Contract.md).

## Verifying a build

```
go build ./rascal/ ./controller/ ./pkg/...
go test ./pkg/...
go vet ./pkg/...
```

CI vets against `go.mod` (Go 1.27.4). A non-constant format string passed to a `Printf`-style logger is a vet error since Go 1.24 — use `logger.Warn("…%v…", err)`, not string concatenation.

_Source: `Makefile`, `build.sh`, `scripts/build/garble-build.sh`, `pkg/signing/signing.go`, `.goreleaser.yaml`, `Dockerfile`, `.github/workflows/release.yml`._
