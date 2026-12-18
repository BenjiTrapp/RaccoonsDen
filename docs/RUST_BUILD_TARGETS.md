# Building a Rust core: the six targets and what each one costs

The Rust core is reachable three ways — on the operator's host, in a container,
or drawn pre-built from a published batch. This file is the host path's half:
what each of the six targets needs, and which of them has actually produced a
core.

Preflight reads the same table from `pkg/buildreq/rust.go`; if this file and
that one disagree, the code is right and this file is the bug.

## The matrix

| target | status | needs beyond `cargo` |
|---|---|---|
| `aarch64-apple-darwin` | **proven** (spike) | cmake. Native on an Apple-silicon host. |
| `x86_64-apple-darwin` | expected | cmake. Cross-built from Apple silicon with the same SDK. |
| `x86_64-pc-windows-gnu` | **proven** (spike) | mingw-w64, nasm, cmake, one bindgen variable |
| `x86_64-unknown-linux-musl` | **proven here** | `musl-cross`, cmake, one bindgen variable |
| `aarch64-unknown-linux-musl` | expected | `musl-cross` (aarch64), cmake, one bindgen variable |
| `aarch64-pc-windows-gnullvm` | **UNPROVEN** | unknown — see below |

"Proven" means a core, or the spike crate, actually compiled for that target on
a real host. "Expected" means the same pattern as a proven sibling with the same
tooling present, and nothing more than that.

## musl, not gnu, for Linux

`pkg/capmod/run_linux.go` puts a module image in an anonymous in-memory file and
executes it, and its own comment gives the reason this matters here: such an
image "must not depend on a dynamic loader or libc being present". The same
applies to a core that may be dropped or memfd-exec'd. `x86_64-unknown-linux-musl`
is also the target already installed on the build host.

## The per-target cost is one environment variable

This is the finding that makes six targets tractable. BoringSSL cross-compiles
through CMake, which finds the cross compiler on its own, and then **bindgen**
fails separately because it cannot find the target's headers:

```
fatal error: 'stddef.h' file not found
thread 'main' panicked at boring-sys2-4.15.15/build/main.rs:791:39:
Unable to generate bindings: ClangDiagnostic(...)
```

CMake had already configured and built `ssl` and `crypto` by that point — only
the binding generation was wrong. One variable fixes it:

```bash
# linux/amd64, measured: cargo check went from the error above to clean in 8.67s
BINDGEN_EXTRA_CLANG_ARGS_x86_64_unknown_linux_musl \
  ="--target=x86_64-linux-musl -I$(brew --prefix musl-cross)/libexec/x86_64-linux-musl/include"

# linux/arm64, same shape
BINDGEN_EXTRA_CLANG_ARGS_aarch64_unknown_linux_musl \
  ="--target=aarch64-linux-musl -I$(brew --prefix musl-cross)/libexec/aarch64-linux-musl/include"

# windows/amd64, from the spike
BINDGEN_EXTRA_CLANG_ARGS_x86_64_pc_windows_gnu \
  ="--target=x86_64-w64-mingw32 -I<mingw>/include"
```

So this is **one pattern with six instances**, not six problems. It is still
five moving parts where `go build` has zero, which is why paths (b) and (c)
exist at all: `kitgen` ships its own embedded Go toolchain precisely so an
operator needs none of this.

### The full windows/amd64 setup, in the order the spike hit each error

1. `rustup target add x86_64-pc-windows-gnu`
2. mingw-w64 — already a repo dependency for `loader/nim`
3. **nasm** — otherwise `No CMAKE_ASM_NASM_COMPILER could be found`
4. a 9-line CMake toolchain file, via `CMAKE_TOOLCHAIN_FILE_x86_64_pc_windows_gnu`
5. `BINDGEN_EXTRA_CLANG_ARGS_x86_64_pc_windows_gnu` — without it bindgen fails
   on `sys/types.h`

## windows/arm64, and why preflight says "unproven" rather than "install X"

No core has ever been built for it, and **no toolchain for it exists on any host
used so far**: `aarch64-w64-mingw32-gcc`, `aarch64-w64-mingw32-clang`,
`clang-cl` and llvm-mingw were all absent when the matrix was probed.
`-msvc` wants a Windows host; `-gnullvm` wants llvm-mingw, which has not been
tried.

`pkg/buildreq` therefore reports it through `Verdict.Unchecked`, not `Blocked`
and not `Missing`:

- **Blocked** would claim it can never work. Nobody knows that.
- **Missing** would name tools and imply installing them is enough. Nobody knows
  that either, and a list of installs reads as a path forward.
- **Unchecked** already exists in that package for "this preflight cannot tell",
  and it keeps `Workable` false.

It is in the matrix because all six were asked for. Build one through the
container path or take it from a published batch before expecting the host path
to offer it.

## What is not established

- **Four of the six have never produced a core.** Only `aarch64-apple-darwin`
  and `x86_64-pc-windows-gnu` (the spike) and `x86_64-unknown-linux-musl` (a
  `cargo check`, not a full release build) have been exercised at all.
- **`cargo check` is not a link.** The linux/amd64 result above proves the
  bindings generate and the crate type-checks. It does not prove BoringSSL links
  into a release binary for that target.
- **The spike is not the core.** Everything measured here was measured against
  `spike-rust-mesh/rdspike`, which has no capability-module client, no
  configuration reader and no production argv handling. A core will link more.
- **Nothing here was measured on a non-macOS host.** Every figure comes from one
  Apple-silicon build host, and the whole point of path (b) is that an operator's
  host may look nothing like it.
