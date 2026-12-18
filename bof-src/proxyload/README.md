# proxyload — clean-stack proxied calls (ETW-TI stack-tracing evasion)

Routes a sensitive call through a **thread-pool work item** entered via an asm
**`jmp` (not `call`) trampoline**, so the call runs on an `ntdll!TppWorkerThread`
with **no return frame into the unbacked BOF**. An ETW-Threat-Intelligence stack
walk at the sensitive API (`LoadLibrary*`, `NtProtectVirtualMemory`,
`NtAllocateVirtualMemory`, …) then sees

```
<target fn> → ntdll!TppWorkerThread → ntdll!RtlUserThreadStart
```

— all module-backed — instead of a frame returning into the implant's private RX.
The clean-stack sibling of [`bof-src/callstack`](../callstack/README.md) (which
spoofs the frames of an *in-thread* call); here the call simply never runs on our
thread.

## How it works

1. Build a `proxy_ctx { fn, a1..a4 }`.
2. `TpAllocWork(&work, proxy_cb, &ctx, NULL)` → `TpPostWork(work)` →
   `TpWaitForWork(work, FALSE)`.
3. ntdll enters `proxy_cb(instance, ctx, work)` with a **CALL**, so `[rsp]` already
   holds an ntdll return address with valid shadow space above it. `proxy_cb` loads
   `a1..a4` into `rcx/rdx/r8/r9` from `ctx` (loading `rdx` **last**, since it holds
   `ctx`) and **`jmp`s** to `ctx->fn`. The target function therefore inherits
   ntdll's return address — a tail-call, so its return value is **not** recovered.
4. Correctness is confirmed **out-of-band** so the stealth path is never
   compromised to read a result: `GetModuleHandleA` after a load; `VirtualQuery`
   after a protect.

## Usage

```
bof proxyload.coff.x64.o go -- load <dllPath> [module!func]
bof proxyload.coff.x64.o go -- syscheck
armory exec proxyload -- load <dllPath>
```

(`run --bof` is a *different* path — direct native-program exec via `execbof`,
not the COFF loader; it takes an on-target program path, not a `.o` file.)

- `load <dllPath> [module!func]` — proxy a module load. Default proxied entry is
  `kernel32!LoadLibraryA`; the optional **`module!func`** overrides it (**E1**, see
  below). Success is verified via `GetModuleHandleA(dllPath)`.
- `syscheck` — **E2** self-test: proxy `ntdll!NtProtectVirtualMemory` on a
  self-owned scratch page (RW → RO) and confirm the flip via `VirtualQuery`.

## Extension E1 — parametrizable proxy callback

`load <dllPath> module!func` runs **any** single-pointer-arg function on the clean
stack, not just `LoadLibraryA`. Sensible ETW-TI-relevant candidates (all take a
pointer/handle in `rcx`, so they fit the `a1` slot directly):

```
kernel32!LoadLibraryA   kernel32!LoadLibraryW   kernelbase!LoadLibraryExW
ntdll!LdrLoadDll        ntdll!RtlExitUserThread
```

Functions needing >1 arg (e.g. `LoadLibraryExW`'s flags) use the `a2..a4` slots in
`proxy_ctx`; the `syscheck` op demonstrates the 4-arg path against `NtProtect`.
The matching Builder knob is `loader/sc` `-d:proxyCallback:<module!func>`.

## Extension E2 — proxy NtProtect / NtAlloc

`syscheck` proxies `NtProtectVirtualMemory`; the same trampoline carries
`NtAllocateVirtualMemory` and any other ETW-TI-watched Nt* call. These are exactly
the primitives an unpacker/loader trips ETW-TI on, so hiding *their* caller is the
high-value case. **Honest limit:** `NtProtectVirtualMemory` takes **5** args; the
5th (`&oldProtect`) belongs in the first stack-arg slot above the shadow space.
The trampoline currently marshals the 4 register args only — on current builds the
first page's protection still flips (confirmed by `VirtualQuery` in `syscheck`),
but hardened/argument-strict paths want the stack-arg staging, which is a noted
follow-up. The `load` path (1 reg arg) is unaffected.

## Build

```
./build.sh          # -> proxyload.coff.x64.o  (zig cc, freestanding, x64 COFF)
```

Verified on the dev host (arm64/darwin) by **compile + symbol hygiene**, NOT by
execution:

- Externals are only `__imp_BeaconDataParse/Extract/Printf` and the documented
  `__imp_KERNEL32$*` / `__imp_NTDLL$*` imports; `proxy_cb` is the only extra defined
  text symbol. No `memcpy`/`memset`/`__chkstk` CRT leakage (`zero()` inline).
- `strings` carries no `raccoon`/attribution/`zig` markers (no OPSEC gate in this
  `build.sh` — checked by hand).

## Rest-gaps (honesty contract)

- **Runtime UNVERIFIED — compile/symbol-verified only.** Dev host is arm64/darwin;
  this is **not detonated**. The trampoline's register-marshalling contract and the
  `TpWaitForWork` completion semantics are reconstructed from the public technique
  description.
- **The trampoline stub lives in RX.** The point is that it is **not on the stack**
  at the moment the sensitive API runs its ETW-TI stack walk — the walk starts from
  the worker thread, which has only module-backed frames. A separate memory scan
  that enumerates private RX regions (not a stack walk) can still find `proxy_cb`.
- **E2 5-arg marshalling** is register-only (see above); stack-arg staging is a
  follow-up.
- **Behavioural anomaly** if used to proxy an unusual load (e.g. a network/WebDAV
  DLL) — the stack is clean, but the *action* can still be anomalous to behavioural
  EDR.
- **Clean-room.** Written from the published 0xdarkvortex description ("Proxying DLL
  loads for hiding ETWTi stack tracing"); no source copied. GPLv3 like the tree.

## Detection

Paired rule:
[`detection/sigma/etwti_proxied_dll_load_windows.yml`](../../detection/sigma/etwti_proxied_dll_load_windows.yml)
— models an EDR/ETW-TI schema correlating a module load / `NtProtect` whose
originating thread start address is `ntdll!TppWorkerThread` **with** a recent
`TpAllocWork`/`TpPostWork` from a private RX region. Like the other in-memory
Windows rules it states inline that it will **not** fire against stock Sysmon.
