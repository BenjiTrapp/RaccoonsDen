//go:build !rustembed

package main

import "embed"

// The default build: no Rust toolchain archive exists in this tree (see
// kitgen/embed_rust.go for why that embed is gated behind -tags rustembed
// rather than unconditional). rustToolchainFS's zero value is a valid,
// always-present embed.FS whose ReadFile returns a plain "file does not
// exist" error for any path — exactly what ensureRustToolchain and
// checkRustToolchainPlatform already treat as "no archive / no stamp to
// check", so `kitgen rust-probe-build` degrades to an honest error instead of
// a build failure, and every other kitgen command, `go vet`, and `go test`
// are entirely unaffected by whether a Rust toolchain was ever assembled.
var rustToolchainFS embed.FS
