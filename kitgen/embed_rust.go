//go:build rustembed

package main

import "embed"

// assets/rust-toolchain.*: the Task-2 Rust toolchain embed gate's instrument —
// rustc, cargo, std for host+target, mingw-w64, nasm, cmake and libclang,
// bundled under one archive by `make kitgen-rust-toolchain`.
// assets/rust-toolchain.platform: HOST **and** TARGET this bundle is for — two
// fields where the Go toolchain's stamp in kitgen/embed.go has one, because a
// Rust core cross-links a specific C toolchain into the mix and a host-only
// stamp could still carry a toolchain built for the wrong cross target
// without saying so. See checkRustToolchainPlatform in kitgen/toolchain.go
// and scripts/gate-rust-toolchain-embed.sh.
//
// BEHIND A BUILD TAG, UNLIKE THE GO TOOLCHAIN ABOVE, AND DELIBERATELY SO. The
// Task-2 gate's own verdict is FAIL (criterion 5: the real archive this glob
// matches is ~480 MiB, which alone blows the 250 MiB kitgen budget before the
// Go toolchain or kitgen's own code are even added — see
// .superpowers/sdd/2026-11-17-rust-core-milestone-4/task-2-report.md).
// `//go:embed` with a pattern that matches NO file is a Go COMPILE ERROR, not
// a runtime one — so if this directive were unconditional the way the Go
// toolchain's is, `go build ./kitgen` (and `go vet`, `go test`) would fail on
// every host that has not separately run `make kitgen-rust-toolchain`,
// including a fresh clone, `make clean && make kitgen`, and CI — and
// unrecoverably on Linux, since scripts/assemble-rust-toolchain.sh refuses
// non-darwin hosts outright. The gate failed; what the plan keeps from Task 2
// is the MEASUREMENT (this code, provably compiling and extracting a real
// toolchain when asked for), not a standing build dependency on an asset
// nothing in this tree produces by default. Build with `-tags rustembed`
// (after `make kitgen-rust-toolchain`) to get the real archive; the default
// build links kitgen/embed_rust_stub.go instead, whose rustToolchainFS is
// always empty and never blocks a build.
//
//go:embed assets/rust-toolchain.*
var rustToolchainFS embed.FS
