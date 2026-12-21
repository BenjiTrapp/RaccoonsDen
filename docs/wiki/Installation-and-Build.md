# Installation and Build

Raccoon's Den builds three binaries — `kitgen`, `controller`, `rascal` — from a single Go module (`internal/sync-mesh`, Go 1.27.4, `CGO_ENABLED=0` static). This page covers building from source; implant generation is covered in [Evasion and Kit Generation](Evasion-and-Kit-Generation.md).

## Prerequisites

- Go 1.27.4 (the module pins the toolchain).
- Dependencies are vendored (`vendor/`), so builds are offline-capable with `GOFLAGS=-mod=vendor`.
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

This swaps `go build` for `garble -tiny -seed=random build`; `GARBLE_LITERALS=1` adds the much slower `-literals` pass on top. `scripts/build/garble-build.sh` is the one-line wrapper goreleaser uses as its `gobinary` (`exec garble -tiny -seed=random "$@"`); `.gitattributes` forces LF and the execute bit on it.

`-literals` is deliberately **not** in the release path: on the full tree it never finished inside the release job's 30-minute budget (29m17s and still building when run 50846273054 was killed), which is why release v1.2.06 shipped with no binaries attached. The controller additionally needs `GOGARBLE=internal/sync-mesh` — without it garble cannot resolve go-sqlite3's cross-package `//go:linkname` and the link fails outright.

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

_Source: `Makefile`, `build.sh`, `scripts/build/garble-build.sh`, `pkg/signing/signing.go`._
