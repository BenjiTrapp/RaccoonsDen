# hell — ADV-3 indirect syscalls (Hell's Gate + Halo's Gate)

A reusable **indirect-syscall** primitive with **zero Win32 imports**. It finds
`ntdll` by walking the PEB, resolves `Nt*` stub addresses by parsing ntdll's
export directory, extracts each syscall service number (SSN) directly from the
stub, and issues the syscall through a `syscall;ret` gadget *inside ntdll* — so
the `syscall` instruction executes from a legitimately-backed module and the
on-stack return address points into ntdll, not into the implant's unbacked RWX
region.

Nothing in the import table reveals which native calls are made — the only
external symbol in the object is `__imp_BeaconPrintf`.

## How it works

1. **PEB walk** (`get_ntdll_base`) — `GS:[0x60]` → `PEB->Ldr` →
   `InLoadOrderModuleList`, matched to `ntdll.dll` by `BaseDllName`.
2. **EAT parse** (`get_export`) — resolve `NtAllocateVirtualMemory` /
   `NtFreeVirtualMemory` addresses by name from ntdll's export directory (no
   `GetProcAddress`).
3. **Hell's Gate** (`resolve`) — a clean x64 stub begins `4C 8B D1 B8 <ssn>`
   (`mov r10,rcx; mov eax,ssn`); read the `u32` at `stub+4`.
4. **Halo's Gate** (fallback) — if the stub prologue is altered (userland hook /
   `jmp`), scan neighbouring stubs at a `0x20`-byte stride: a clean neighbour `d`
   stubs away has SSN `± d` (syscalls are numbered in memory order), so the
   target SSN is recovered without ever reading the hooked bytes.
5. **Indirect syscall** (`do_syscall`, module asm) — `mov r10,rcx; mov eax,g_ssn;
   jmp [g_gadget]`. It never touches `RSP`, so `RCX/RDX/R8/R9` and stack args 5-6
   survive exactly as the C caller placed them; the gadget's own `ret` returns to
   the caller with the NTSTATUS in `EAX`.

**Self-test** (`go`): allocate a page via indirect `NtAllocateVirtualMemory`,
write + read back a sentinel, then release it via `NtFreeVirtualMemory`, printing
each SSN, the hooked/clean state, and both NTSTATUS values.

## Usage

```
bof hell.coff.x64.o go     # resolves SSNs + round-trips an indirect alloc/free
armory exec hell           # same, once staged into the armory
```

(`run --bof` is a *different* path — direct native-program exec via `execbof`,
not the COFF loader; it takes an on-target program path, not a `.o` file.)

## Build

```
./build.sh          # -> hell.coff.x64.o  (zig cc, freestanding, x64 COFF)
```

Verified on the dev host (arm64/darwin) by **compile + symbol hygiene + disasm**,
NOT by execution:

- **Symbol hygiene — clean.** The *only* external is `__imp_BeaconPrintf`; no
  `KERNEL32$`/`NTDLL$` imports at all (the point of the technique) and no
  `memcpy`/`memset`/`__chkstk` CRT leakage. `g_ssn`/`g_gadget` land in **`.data`**.
- **Trampoline disassembly-verified.** `objdump` of `do_syscall` is exactly
  `mov r10,rcx` / `mov eax,[rip+g_ssn]` (`REL32`) / `jmp [rip+g_gadget]` (`REL32`)
  — no `RSP` manipulation, so the 6-arg `NtAllocateVirtualMemory` stack args stay
  put for the kernel.
- **Parsing constants disassembly-verified.** PEB/Ldr offsets (`0x18`/`0x10`/
  `0x30`/`0x58`/`0x60`), PE/EAT offsets (`0x3c`/`0x88`/`0x18`/`0x1c`/`0x20`/`0x24`),
  the `4C 8B D1`/`B8` clean-stub check, the `0F 05 C3` gadget scan and the `0x20`
  Halo stride are all present and correct in the emitted code.

## Rest-gaps (honesty contract)

- **Runtime UNVERIFIED on native x64.** Dev host is arm64/darwin; this has never
  been detonated. The correctness argument is static (disasm + offset/ABI audit),
  not a live syscall. Same posture as `ghosting`/`callstack`/`hwbp`.
- **Classic in-memory SSN numbering only.** Hell/Halo assume syscall stubs are
  numbered in ascending memory order and spaced `0x20` bytes apart. The more
  robust *sorted-EAT* method (FreshyCalls / SysWhispers3 — sort all `Zw*` exports
  by address and assign SSNs by index) is **not** implemented; on kernels/layouts
  where the stride assumption breaks, prefer that.
- **Weak hook heuristic.** `stub_is_clean` only checks the `4C 8B D1 B8`
  prologue. A hook that *preserves* that prologue (e.g. trampolines further in, or
  patches at the `syscall`) would be mis-read as clean; and if a hook rewrote the
  stub to `jmp`, `find_gadget` on that stub would fail — the code relies on a
  clean *neighbour* for the gadget in the hooked case.
- **Not thread-safe.** `g_ssn`/`g_gadget` are process globals set immediately
  before each `do_syscall`; concurrent callers race. The BOF execution model is
  single-threaded so this is safe here, but the primitive is not reentrant (a TLS
  slot would fix it — not wired).
- **Only two syscalls demonstrated.** The primitive is general, but only
  `NtAllocateVirtualMemory`/`NtFreeVirtualMemory` are wired as a self-test; it is
  not (yet) a full injection chain.
- **BOF body is still unbacked RWX** (loader limitation shared by the whole
  armory). Indirect syscalls hide the *syscall* origin, not the fact that the
  calling code runs from private executable memory — an orthogonal, standing tell.

## Detection

Paired rule: [`detection/sigma/indirect_syscall_stub.yml`](../../detection/sigma/indirect_syscall_stub.yml).

Because the `syscall` executes from ntdll, "syscall not from ntdll" checks are
defeated by design. The rule instead keys on the tells this variant cannot hide:
a call/return **into an ntdll `syscall;ret` gadget from a non-ntdll (unbacked/
private-RX) caller frame**, and the `NtAllocate→write→NtFree` RWX churn from a
private region. As with the other in-memory Windows rules it models an EDR
call-stack / ETW-Ti schema and states inline that it will **not** fire against
stock Sysmon.
