# Windows "Potato" named-pipe impersonation BOF

The **impersonation half** of a Windows Potato chain, as a Beacon Object File
that executes entirely in the rascal's memory. Nothing is written to the
target's disk and no `PrintSpoofer.exe`/`GodPotato.exe` is dropped.

A Potato is always two halves:

1. **Coercion** — make a SYSTEM service authenticate to a named pipe *you own*
   (spoolss RPC / Printer Bug, EFSRPC / PetitPotam, DCOM, …).
2. **Impersonation** — accept that connection, steal the client's token, and
   start a process with it (⇒ SYSTEM).

**This BOF implements half (2) only. It contains no coercer** — no spoolss RPC,
no DCOM, no EFSRPC. That is a deliberate, documented scope decision: the
coercion arguments/structs are the part that cannot be validated off Windows,
and shipping a coercer that "looks right" but silently does nothing is the exact
failure this repository treats as a bug. Coercion comes from an operator-supplied
primitive (an upstream PrintSpoofer / SweetPotato / GodPotato binary or BOF —
see `armory list privilege-escalation`). The impersonation half, by contrast, is
deterministic Win32 plumbing and is proven end-to-end by the BOF's `selftest`.

## How it works

The BOF owns a named pipe and runs the classic four-call sequence:

```
CreateNamedPipeW → ConnectNamedPipe (bounded wait for a client)
  → ImpersonateNamedPipeClient
  → OpenThreadToken → DuplicateTokenEx(TokenPrimary)
  → CreateProcessWithTokenW           (needs SeImpersonatePrivilege)
```

- **`selftest`** creates the pipe, connects a client *from its own process*, and
  runs the whole sequence against it — reporting the resulting token identity and
  (if `SeImpersonatePrivilege` is held) starting `cmd /c whoami /user` under it.
  This proves the primitive on the actual host with **no exploit and no privilege
  change** (the client is the same user). If step (2) ever regresses, `selftest`
  says so instead of the operator discovering it mid-engagement.
- **`impersonate`** owns a pipe and waits (bounded) for an **external** client —
  the one your coercion produces — then impersonates it and optionally starts a
  command under the stolen token, streaming the child's stdout/stderr back.

Child output is captured through an anonymous pipe; the wait for a client is
clamped to `[5, 300]` seconds so the BOF can never hold the loader's single
execution slot forever.

## Arguments

Packed by `pkg/bof/potatobof.Args` in this exact order:

| # | Name      | Type   | Meaning |
|---|-----------|--------|---------|
| 1 | `mode`    | string | `selftest` or `impersonate` |
| 2 | `pipe`    | string | pipe name for `impersonate` (bare name or full `\\.\pipe\…`); ignored by `selftest`, which generates a random name |
| 3 | `cmd`     | string | command line to start under the impersonated token; empty ⇒ report the identity only |
| 4 | `timeout` | int32  | seconds to wait for a client (`0` ⇒ 30; clamped to `[5, 300]`) |

## Build

Requires [`zig`](https://ziglang.org) as the cross-compiler (`zig cc`):

```
./build.sh
```

produces the prebuilt object and installs it into the Go package that embeds it
(the object is embedded at **compile time**, so a rebuild that does not install
it changes nothing in any rascal):

```
potato.coff.x64.o   # Windows x86-64  →  pkg/bof/potatobof/objs/
```

Windows-x64 only — named pipes, token impersonation and
`CreateProcessWithTokenW` have no portable equivalent, so there is no ELF/Mach-O
object. The flags (see `build.sh`) match the COFF loader's relocation/symbol
model: `-fno-builtin -ffreestanding` stops the compiler synthesising bare
`memcpy`/`memset` calls, and `-mno-stack-arg-probe` suppresses the `__chkstk_ms`
stack-probe helper that large stack frames would otherwise emit — neither is
resolvable by the loader (it only resolves `__imp_*`). `build.sh` prints the
undefined import list; every entry must be a `LIB$Func` the loader can resolve.

## Use it

**From the controller REPL** (Windows x64 peer):

```
use <peerID>
getsystem detect                                   # read-only: token, privileges, methods
getsystem selftest                                 # prove the primitive on THIS host
getsystem run --pipe rd_evil --cmd 'cmd /c whoami' --timeout 60
```

`getsystem run` owns `\\.\pipe\rd_evil` and waits. While it waits, fire your
**coercion out-of-band** so a SYSTEM service connects to that pipe — e.g. run
PrintSpoofer/SweetPotato/GodPotato from a second channel, or any local service
you can steer. If no client connects within `--timeout`, the BOF says so.

`getsystem detect` also prints this workflow and reports which of
`SeImpersonatePrivilege` / `SeAssignPrimaryTokenPrivilege` / `SeDebugPrivilege` /
`SeTcbPrivilege` / `SeBackupPrivilege` / `SeRestorePrivilege` the current token
holds and whether it is enabled.

## Honest scope / rest-gaps

- **No coercer is shipped.** The coercion that connects a SYSTEM client is
  external and operator-supplied. `getsystem run` waits for it; the BOF does not
  produce it.
- **Needs `SeImpersonatePrivilege`** to start a process
  (`CreateProcessWithTokenW`). This is typically held by service accounts (IIS /
  MSSQL app pools, scheduled tasks). Without it, `selftest` still reports the
  impersonated identity but the child launch fails with
  `ERROR_PRIVILEGE_NOT_HELD` — reported honestly, not swallowed.
- **Windows x64 only.** Non-Windows targets are an explicit error, never a silent
  no-op.
- **Native runtime is unverified on a real target in this repo's CI** — there is
  no Windows host in the build matrix, so the object is compile- and
  structure-verified (symbol hygiene test) and `selftest` is the on-target proof.

## Detection

Paired rule: `detection/sigma/windows_potato_impersonation.yml` — a
`process_creation` rule keyed on the **token**, not the binary (a SYSTEM process
whose parent is a non-SYSTEM user is the stolen-token signature, tool-independent
across every Potato), plus a low-signal named-pipe correlation seed.
