# kitgen/testdata/rustprobe — the Rust toolchain embed gate's instrument

Not product code — this is the canary `scripts/gate-rust-toolchain-embed.sh`
cross-builds to measure the Rust toolchain, kept here (not deleted) because an
embedded toolchain that silently rots needs a re-runnable check.

It depends on **`boring2` 4.15** and nothing else: no keyderiv, no mesh, no
rascal code. `boring2` is deliberately the instrument — it is what drags in
nasm, CMake and bindgen/clang, so a probe without it would only measure the
easy half of the toolchain (see `spike-rust-mesh/README.md`, "The real cost is
the build, not the bytes").

`src/main.rs` builds and configures a `boring2::ssl::SslConnector` with the
same calls `spike-rust-mesh/rdspike/src/tlsmimic.rs` used to match Chrome
133's JA4 fingerprint — not just an unused `use`, so the linker cannot drop
BoringSSL and the gate would then measure nothing.

## Re-running the gate

```bash
bash scripts/gate-rust-toolchain-embed.sh
```

Or, once the embedded toolchain exists (`make kitgen-rust-toolchain`) and
`kitgen` is built, directly:

```bash
./bin/<os>/kitgen rust-probe-build
```

Target: `x86_64-pc-windows-gnu`, cross-built from a darwin host — the one
target `spike-rust-mesh` proved linking BoringSSL for (see
`docs/RUST_BUILD_TARGETS.md`).
