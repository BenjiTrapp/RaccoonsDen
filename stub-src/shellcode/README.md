# Mode-3 PIC Shellcode Stub — loader + acquisition, unverified at runtime

> **Read this before trusting anything in this directory.** The *loader logic*
> (RC4 decode + PE32+ in-memory map) and the *acquisition bake* (the Go tool
> `cmd/stubpack`) are implemented and **host-tested** — see `./build.sh test` and
> `go test ./cmd/stubpack/`. What is still missing is the **HTTPS fetch** path
> (`fetch_https`) and the AES-GCM/argon2id crypto variant, and nothing here has
> been run on Windows. The working end-to-end path today is **Mode 2**
> (`cmd/stub`, pure Go) — see `docs/archive/STAGED_PAYLOAD_BLUEPRINT_V5.md`.

## What this is

A position-independent (PIC) C loader intended for Mode 3 of the staged-
deployment model: a tiny shellcode blob that resolves Win32 APIs from memory,
decrypts a framed PE, and executes it in-memory — for RCE-with-tiny-buffer,
macro/HTA, and process-injection scenarios where even the ~12 MB Go stub does
not fit.

## Honest status — what works and what does not

| Component | Status | Verified how |
|---|---|---|
| `peb_base` (GS:[0x60]) | implemented | **runtime** (Win11 ARM64 x64-emu) |
| `find_module` (PEB LDR walk, ror13 wide-name hash) | implemented | **runtime** — bases == GetModuleHandle |
| `find_export` (export dir, ror13, forward-guard) | implemented | **runtime** — 6 exports == GetProcAddress |
| `ror13` / `hash_mod_*` / `sc_memcpy` / `sc_memset` | implemented | runtime (exercised by the above) |
| `rc4_apply` (loaderpack decode cipher) | **implemented** | **host test** — RFC 6229 vectors |
| `payload_decode` (`u32be(len)‖ciphertext` frame) | **implemented** | **host test** — round-trip + truncation |
| `exec_payload_impl` (PE32+ map: sections, DIR64 reloc, imports, RX) | **implemented** | **host test** — synthetic PE |
| `exec_payload` (kernel32 hash-resolved wrapper + jump) | implemented | **compile-only** (not run on Windows) |
| `find_config_in` (`RD_CFG_MARKER` + complement scan on a buffer) | implemented | **host test** (config scan + acquisition round-trip) |
| `find_config` (self-relative wrapper around `find_config_in`) | implemented | compile-only |
| `stub_entry` (find_config → decode → exec) | implemented | compile-only |
| `fetch_https` (WinHTTP) | **NOT implemented — returns failure** | fail-closed |
| `aes256_gcm_open` (argon2id + AES-GCM) | **NOT implemented — returns failure** | fail-closed |
| flat `.bin` extraction | **works** (needs objcopy) | produced a 3406-byte `.bin` here |
| embedded payload delivery (baking framed PE after the config) | **implemented** (`cmd/stubpack`, Go) | cross-language round-trip: the Go writer + the C reader (`find_config_in`+`payload_decode`) recovered a real 5,122,048-byte PE byte-for-byte |
| full loader runtime (acquire→decode→exec) | **UNVERIFIED** | covered logic is host-tested |

### What changed, and why

The blueprint named three stages: `fetch_https`, `aes256_gcm_open`,
`exec_payload`. Two of the three concerns are now settled:

- **exec** — `exec_payload_impl` is the real thing (allocate RW, copy headers
  and sections, apply DIR64 base relocations, resolve imports by name, flip to
  RX, return the entry point). It is written against four function pointers, not
  the Win32 API directly, so the whole map runs on the build host against a
  hand-built PE (`hosttests/stubcheck.c`). The Windows side (`exec_payload`) just
  resolves the pointers by hash and jumps.
- **crypto** — the shipping decode path is the **loaderpack** contract
  (`uint32be(len) ‖ rc4(key, payload)`), the same wire format `loader/nim` and
  `pkg/loaderpack` already use. RC4 here is verified against RFC 6229. Aiming at
  `aes256_gcm_open` was the wrong first target: the SymCrypt-side cost is trivial
  but the KDF is not — `keyderiv.Key32` is **argon2id** (memory-hard, 32 MiB,
  t=3, p=2) + HKDF-SHA256, and a correct freestanding argon2id is ~600 lines of
  BLAKE2b + Argon2. RC4 is loaderpack's own stated posture ("obfuscation, not
  confidentiality"), so the C loader matches the family instead of inventing a
  sixth crypto path.

- **acquisition (bake)** — `cmd/stubpack` appends the config and the loaderpack
  frame to the flat `.bin`, the local counterpart of what `fetch_https` was meant
  to deliver. It reuses `pkg/loaderpack`, so the frame format cannot drift from
  the Nim loader and the Go decoder, and the 608-byte struct offsets are pinned on
  both sides (`_Static_assert` in `stub.h`, `unsafe.Offsetof` + a byte-layout test
  in `cmd/stubpack`). The acquisition gap that remains is *transport* (HTTPS), not
  the embedding.

Two position-independence hazards were removed in the process, and a third is
now a build failure rather than a surprise. The blob is extracted with
`--only-section=.text`, so **any reference into another section becomes a
dangling pointer**: (1) string literals — the API names are precomputed ror13
hashes; (2) a bare 8-byte marker constant that appears inside a `movabs` in the
very scan that looks for it — `find_config` now requires `RD_CFG_MARKER` **and**
its complement at offset 8, a pair that cannot occur in the code stream; and
(3) a compiler-emitted `.rdata` table — clang vectorized the RC4 S-box init into
one, so `build.sh` compiles with `-fno-vectorize -fno-slp-vectorize` **and** fails
the build if any `.text` relocation targets another section.

## Building and testing

```sh
./build.sh                                   # compile (zig cc) + flat .bin extraction (objcopy)
./build.sh test                              # host unit test of the pure logic — no Windows needed
PAYLOAD=/path/to/rascal.exe ./build.sh pack  # bake a PE payload into stub.bin (cmd/stubpack)
```

- **compile + flat `.bin`:** works on the dev host with zig 0.16.0 and
  `x86_64-w64-mingw32-objcopy -O binary --only-section=.text`. (An earlier note
  here claimed Stage 2 was impossible; the only problem was a missing objcopy.)
  `build.sh` also aborts if the compiled `.text` references any other section —
  the check that catches a compiler-invented `.rdata` constant table.
- **`./build.sh pack`:** shells out to `go run ./cmd/stubpack` (the repo's Go
  tool), which validates the payload is amd64 PE32+ and appends
  `[ stub_config_t ][ u32be(len)‖rc4(key,PE) ]`. It prints a JSON manifest with
  the config/frame offsets, sizes and SHA-256s. `KEY_HEX=` picks the RC4 key;
  otherwise a random 32-byte key is generated and printed (the key is in the
  artifact either way).
- **`./build.sh test`:** compiles `stub.c` with `-DRD_HOST_TEST` (which removes
  the PEB walk, the kernel32 wrapper and `stub_entry`) and runs
  `hosttests/stubcheck.c`: RC4 against **RFC 6229**, the loaderpack frame including
  the truncation refusal, the full PE map over a synthetic PE (one section, one
  DIR64 relocation, one `KERNEL32.dll!ExitProcess` import) with shim callbacks,
  the ror13 constants, and the acquisition scan + `[config][frame]` round-trip.
  `go test ./cmd/stubpack/` pins the Go side (layout offsets, byte layout, the same
  RFC 6229 vector, and the PE32+ gate).

What the tests do **not** prove: the Windows syscall layer, the PEB walk as a
blob (vs. an exe), or any end-to-end run. Those remain unverified.

## Wire format and config patching

`cmd/stubpack` appends the config (`stub_config_t`, see `stub.h`) and the framed
payload **after** the `.text` blob:

```
[ .text (flat) ][ stub_config_t (608 bytes) ][ u32be(len) ‖ rc4(key, PE) ]
```

`find_config` locates the struct by the marker **and** its complement; the frame
is at `cfg + sizeof(stub_config_t)`; `payload_len` and `rc4_key` come from the
config. `payload_decode` decrypts **in place**, so it mutates the embedded bytes
(fine — one shot). Secrets live in the artifact: the same trust model as Mode 2's
`-ldflags`-baked config — **the artifact is the secret.**

`stub_entry` returns early if `payload_len == 0`, so a bare `stub.bin` does
nothing. Only HTTPS acquisition and the runtime remain unproven.

## To finish this (for a future contributor)

Payload baking is done — `cmd/stubpack` (and `PAYLOAD=... ./build.sh pack`)
appends the config and frame, reusing `pkg/loaderpack`, with the 608-byte layout
pinned by `_Static_assert` in `stub.h` and by `cmd/stubpack`'s own layout test.
What remains:

1. **`fetch_https`.** Resolve `WINHTTP.DLL`, issue a `WINHTTP_FLAG_SECURE` GET.
   Note the fingerprint gap below. This is the other acquisition transport.
2. **`aes256_gcm_open`** *only if* the AES path is actually wanted; the cost is
   argon2id (~600 lines), not AES. Otherwise delete it and keep RC4.
3. **Wire the bake into `kitgen generate --mode shellcode`**, which today points
   here honestly, so a build produces the packed `.bin` and its manifest in one
   step instead of the operator reading this file.
4. Get the blob running via injection, then against a real Windows target.

## Honesty note: TLS fingerprint

The Go stub (Mode 2) gets a uTLS Chrome ClientHello for free via
`pkg/transport`. A WinHTTP PIC stub would use the **OS schannel** stack — a
*different*, well-known fingerprint. Do not assume Mode-3 traffic blends the same
way Mode-2 traffic does.

## Detection pairing

`detection/yara/mode3_pic_stub.yar` anchors on the config marker and the PEB
fetch shape. The layout changed (the `.bin` is now **3406 bytes**, and the marker
carries a complement), so **re-tune the rule against this build** before trusting
its offsets; it was last validated against a dev-compiled `.bin` (marker@0x8f4,
PEB@0x95f/0x973) and a real `cmd/stubpack` artifact, and code bytes are
compiler/version-dependent.
