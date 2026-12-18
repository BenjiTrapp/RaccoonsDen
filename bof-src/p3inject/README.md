# p3inject — Process Parameter Poisoning (P³) execution

A Go/BOF adaptation of the best-practice tradecraft in
[Orange-Cyberdefense/p3-loader](https://github.com/Orange-Cyberdefense/p3-loader).

Instead of the classic `VirtualAllocEx` + `WriteProcessMemory` +
`CreateRemoteThread` remote-injection chain, P³ stages the payload inside a
freshly-created child's **process parameters** and lets the **kernel** perform
the cross-process write:

1. **`CreateProcessW`** spawns a sacrificial child (default `notepad.exe`) and
   passes the payload in the child's **environment block** (`lpEnvironment`).
   Windows copies that block verbatim into the child during process creation —
   so the cross-process write is a normal, kernel-driven part of `CreateProcess`,
   **not** an `OpenProcess`+`WriteProcessMemory` pair on a running target.
2. **`NtQueryInformationProcess` → PEB → `ProcessParameters` → `Environment`**
   (three read-only `ReadProcessMemory` walks) locate the staged bytes in the
   child. No writes.
3. **`VirtualProtectEx`** flips that region to executable and
   **`Get`/`SetThreadContext`** re-points the child's **initial** thread `RIP` at
   it — **no `CreateRemoteThread`, no `QueueUserAPC`, and (per p3-loader) no
   `CREATE_SUSPENDED` / `SuspendThread`.**

The `WriteProcessMemory`/`CreateRemoteThread`/suspended-process tells that most
injection rules key on never fire. What remains observable — a cross-process
`VirtualProtectEx`→RX followed by `SetThreadContext` on a just-spawned child — is
what the paired Sigma rule targets.

## Scope — read this first

This BOF implements the **verifiable core** of the P³ vector: kernel-written
staging via the env block, PEB-walk location, and initial-thread RIP hijack. Two
honest limits (see rest-gaps):

- Only the **environment-block** parameter vector is used. p3-loader can also
  abuse `lpCommandLine` and `STARTUPINFO` reserved fields; those are equivalent
  vectors and not reimplemented here.
- The upstream **`ShellCodeWriter`** XOR-pair encoder (which lets NUL-containing
  shellcode survive inside a NUL-terminated string parameter) is **not**
  hand-ported — this BOF instead **requires a NUL-free payload** and fails
  closed with a clear message if a NUL is present. Encoding it on-target is an
  upstream refinement left as a rest-gap rather than shipping an unverifiable
  decoder stub.

## Usage

```
bof p3inject.coff.x64.o go                            # self-verifying demo (no execution redirect)
bof p3inject.coff.x64.o go -- <shellcode>             # stage + locate + RIP-hijack
bof p3inject.coff.x64.o go -- <shellcode> <exe-path>  # choose the sacrificial target
```

(`run --bof` is a *different* path — direct native-program exec via `execbof`,
not the COFF loader; it takes an on-target program path, not a `.o` file.)

- **Default (no shellcode):** stages a marker string in the child env block,
  walks the child PEB to locate it, reads it back to prove the staging+location
  mechanism, then **terminates the child** (leave-no-trace). No `VirtualProtectEx`,
  no `SetThreadContext` — a safe demonstration of the write-free staging path.
- **Shellcode arg:** additionally `VirtualProtectEx`→RX on the staged region and
  hijacks the initial thread's `RIP`. Payload must be **NUL-free**
  (`msfvenom … -b '\x00'`); a NUL aborts with an explanatory error.
- **Target path (2nd arg):** optional ASCII path to the process to spawn;
  defaults to `C:\Windows\System32\notepad.exe`.

Args are packed by the controller's typed `-- <args>` packer (two
`BeaconDataExtract` fields: payload bytes, then target path).

## Build

```
./build.sh          # -> p3inject.coff.x64.o  (zig cc, freestanding, x64 COFF)
```

Verified on the dev host (arm64/darwin) by **compile + symbol hygiene**, NOT by
execution:

- **Symbol hygiene — clean.** Undefined externals are only
  `__imp_BeaconDataParse/Extract/Printf` and documented
  `__imp_KERNEL32$*` / `__imp_NTDLL$NtQueryInformationProcess` imports
  (`CreateProcessW`, `VirtualAlloc`, `ReadProcessMemory`, `VirtualProtectEx`,
  `Get`/`SetThreadContext`, `TerminateProcess`, `CloseHandle`, `GetLastError`).
  No `memcpy`/`memset`/`__chkstk` CRT leakage (inline `byte_copy`/`zero`).
- **OPSEC strings — clean.** `strings … | grep -i raccoon|benji|RD_` is empty;
  the demo marker is a neutral token.

## Rest-gaps (honesty contract)

- **Runtime UNVERIFIED on native x64.** Dev host is arm64/darwin; not detonated.
  The x64 PEB/`CONTEXT` offsets and the API sequence are standard, but the
  round-trip has not been observed. Same labelling posture as the rest of the
  armory — **compile + symbol hygiene only.**
- **NUL-free payload required (no on-target encoder).** The env-block value is a
  C string; a NUL truncates it. Upstream `ShellCodeWriter` XOR-encodes around
  this — not ported. Encode the payload before staging (`-b '\x00'`).
- **Environment vector only.** `lpCommandLine` / `STARTUPINFO`-reserved staging
  from p3-loader are not implemented (equivalent, additional vectors).
- **No-suspend timing is inherently racy.** Faithful to p3-loader, the child is
  **not** created suspended, so there is a small window between `CreateProcessW`
  returning and the initial thread running its real entry point in which the
  `VirtualProtectEx`+`SetThreadContext` must land. On a slow/contended host the
  thread can reach `RtlUserThreadStart` first; the technique is best-effort, not
  deterministic. A suspended variant would be deterministic but reintroduces the
  `CREATE_SUSPENDED` tell.
- **Staged RX region is private/unbacked.** As with any shellcode region, the
  RX env-block page is not backed by an image on disk — the paired rule keys on
  exactly the cross-process `VirtualProtectEx`→RX + `SetThreadContext` pair.
- **x64 only.** The PEB offsets (`+0x20`, `+0x80`) and `CONTEXT` offsets
  (`ContextFlags @0x30`, `Rip @0xF8`) are x64; no WOW64/x86 path.

## Detection

Paired rule:
[`detection/sigma/process_parameter_poisoning_windows.yml`](../../detection/sigma/process_parameter_poisoning_windows.yml).

`WriteProcessMemory`/`CreateRemoteThread`/`CREATE_SUSPENDED` rules are blind to
P³ by design — none of those primitives are used. The rule keys on the residual
tell: a process that spawns a child and then, cross-process, calls
`VirtualProtectEx`→`PAGE_EXECUTE_*` on that child followed by `SetThreadContext`
on the child's initial thread. As with the other in-memory Windows rules it
models an EDR/ETW-Ti schema and states inline that it will **not** fire against
stock Sysmon.
