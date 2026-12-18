# Installation and Build

Raccoon's Den builds three binaries — `kitgen`, `controller`, `rascal` — from a single Go module (`internal/sync-mesh`, Go 1.27.4, `CGO_ENABLED=0` static). This page covers building from source; day-to-day implant generation goes through [Evasion and Kit Generation](Evasion-and-Kit-Generation.md).

## Prerequisites

- Go 1.27.4 (module pins the toolchain).
- The repo vendors its dependencies (`vendor/`), so builds are offline-capable with `GOFLAGS=-mod=vendor`.
- Optional: `garble` for obfuscated builds; cross-gcc/mingw for compiling C BOFs.

## Makefile

```
make kitgen        # build kitgen (embeds a Go toolchain + source archive)
make controller    # build the operator console
make clean
make help
```

- `LDFLAGS = -s -w`, `-trimpath`, `CGO_ENABLED=0`.
- `kitgen` embeds a downloaded Go toolchain plus a source archive (`go.mod go.sum vendor/ rascal/ pkg/ cmd/stub/`) so it can build implants — including Mode-2 stubs — fully air-gapped.
- Cross-compile via `HOST_OS` / `HOST_ARCH` overrides. `build.sh` hard-targets `GOOS=linux GOARCH=amd64` for controller + rascal.

## Obfuscated builds (garble)

```
make GARBLE=1 …
GARBLE=1 ./build.sh
```

Swaps `go build` for `garble -literals -tiny -seed=random build`. `scripts/build/garble-build.sh` is the one-line wrapper (`exec garble -literals -tiny -seed=random "$@"`); `.gitattributes` forces LF + the execute bit on it.

## Signing trust anchor (fail-closed)

The operator public key is baked at build time via `-X internal/sync-mesh/pkg/signing.publicKeyB64=$RD_OPERATOR_PUBKEY`. **No default key ships in source** (`publicKeyB64 = ""`), so a binary built without `RD_OPERATOR_PUBKEY` runs **fail-closed**: it rejects every command, and `build.sh` warns loudly.

> ⚠ A prior default keypair was committed to git history **with its private key** and is permanently burned. This is *why* the default is now empty and fail-closed. Generate a fresh key (`kitgen keygen`), bake the new public key, and sign variants with the matching private key. Never re-introduce a private key into the tree. See [OpSec and Honesty Contract](OpSec-and-Honesty-Contract.md).

## Verifying a build

```
go build ./rascal/ ./controller/ ./pkg/...
go test ./pkg/...
go vet ./pkg/...
```

CI vets against `go.mod` (Go 1.27.4); note that a non-constant format string passed to a `Printf`-style logger is a **vet error** since Go 1.24 — use `logger.Warn("…%v…", err)`, not string concatenation.

_Source: `Makefile`, `build.sh`, `scripts/build/garble-build.sh`, `pkg/signing/signing.go`._
