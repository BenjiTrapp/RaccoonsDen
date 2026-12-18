# UEFI reference-payload pipeline (build-host only)

A build-host-only pipeline that produces a **signable UEFI PE** (x86_64,
subsystem `EFI application`) for staging with the [`bootstage`](../../docs/wiki/Command-Reference.md)
peer command. Like [`payloads/tlscapture`](../tlscapture) and [`loader/nim`](../../loader/nim),
**nothing here is compiled into any rascal** — the source lives on the build host,
the built `.efi` is delivered on demand through the signed armory and only then
staged onto a target's EFI System Partition (ESP).

`bootstage` is **payload-agnostic**: it moves whatever signed EFI image you give
it. This directory exists so you have a known-good, compile-verified starting
point instead of a blank file.

## What's here

| File | Role |
|------|------|
| `reference.c` | A **benign** self-contained EFI skeleton (no gnu-efi/EDK2 needed). Prints a banner via `ConOut` and returns to the boot manager — it does **not** hook services, patch the OS handoff, install a rootkit, or chainload. Safe to detonate on OVMF to prove staging worked. Replace `EfiMain`'s body with your payload. |
| `junkgen.py` | **Layer 1 — source polymorphism.** Regenerates `junk.h` from a per-build seed: randomised opcode chains, a 64-bit salt, and a banner tag. Different bytes every build. |
| `build.sh` | Orchestrates the build: seed → `junkgen.py` → `zig cc` (UEFI PE) → `binmutate` → sha256 + the armory/bootstage commands. |

The compiled `*.efi`, `junk.h` and object files are git-ignored (per-build artifacts).

## Two-layer anti-fingerprint (both reused from the evasion tooling)

1. **Source polymorphism** (`junkgen.py`): the opcode sequence, constants,
   function count and banner all vary with the seed, so no two builds share a
   static byte signature. This is the same idea as garble's `-seed=random`,
   applied to the payload source.
2. **Metadata mutation** (`binmutate`, i.e. [`pkg/mutate`](../../pkg/mutate) — the
   *same* pass `kitgen generate --mutate` runs): strips loader-irrelevant PE
   fingerprints (build timestamp, checksum, section **names**, debug/PDB
   directory). Verified non-destructive to a UEFI image — it leaves `.reloc`
   (located by data-directory RVA, not by name) and the EFI subsystem field
   untouched, so the image still loads. Runs **pre-sign**.

## Honesty contract

- **Polymorphism defeats naive byte-signatures, not Secure Boot.** On a
  Secure-Boot-enabled host the firmware loads the image *only if it is validly
  signed by a key in db*. Changing bytes changes the hash, not the trust —
  `bootstage` therefore **default-denies** on a Secure-Boot host unless you pass
  `--allow-secureboot` (an unsigned/mis-signed loader = a brick).
- **Polymorphism does not defeat behavioural detection.** Our paired rule
  [`detection/yara/uefi_bootkit_esp.yar`](../../detection/yara/uefi_bootkit_esp.yar)
  is deliberately behavioural (runtime-service-hook shape + on-ESP staging
  filenames), so it survives payload polymorphism — that is by design, not a
  contradiction.
- **Compile-verified only here.** The pipeline builds and mutates cleanly on the
  build host (zig 0.16, `-target x86_64-uefi`), and the reference image stays a
  valid subsystem-10 EFI application after mutation. It has **not** been
  detonated on real firmware in this repo — validate on OVMF/QEMU yourself before
  relying on it.
- `bootstage` writes to disk (contra P4 Ephemeral-by-Default); that trade-off is
  inherent to pre-OS-boot persistence and is stated loudly in the command output.

## Prerequisites

- [`zig`](https://ziglang.org) (0.16+) — the UEFI cross-compiler. `zig cc -target
  x86_64-uefi` sets the EFI subsystem and `EfiMain` entry automatically; no
  gnu-efi, EDK2, or Rust toolchain required.
- `python3` (stdlib only) and the Go toolchain (for `binmutate`).

## Build

```bash
cd payloads/uefi
./build.sh                       # random seed, reference.c -> reference.efi (mutated)
./build.sh --seed 0xC0FFEE       # reproducible build
./build.sh --src mybootkit.c --out mybootkit.efi
./build.sh --no-mutate           # skip the metadata pass (e.g. to diff)
```

Then follow the `armory add` / `armory push` / `bootstage deploy` commands the
script prints. Sign the image (`--sign <priv-b64>`) so the transfer-once cache
verifies it (`--require-signed-bofs` fail-closed) and so a Secure-Boot target can
load it.
