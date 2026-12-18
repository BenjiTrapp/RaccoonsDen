# callstack-spoof — return-address call-stack spoofing BOF (ADV-2)

Defeats the common EDR heuristic *"walk the calling thread's stack — is the
immediate caller backed by a loaded module?"*. A BOF/shellcode runs in private
RWX memory, so at a sensitive API call its return-address frame points into
**unbacked** memory — a strong tell. This BOF invokes a target function through
a Win64 trampoline that plants a **legitimately-backed** return address (a
`jmp qword ptr [rbx]` gadget found inside `kernel32.dll`) as the frame the
callee observes, then transparently regains control and returns the real result.

## What it does

1. `GetModuleHandleA("kernel32.dll")`, then parse its PE headers and scan every
   **executable** section for the byte pair `FF 23` (`jmp qword ptr [rbx]`) — the
   spoof gadget. Bounding the scan to code sections guarantees the planted return
   address is inside real, signed, module-backed memory.
2. `spoof_call(&ctx)` (module-level Win64 asm) emulates `target(a1..a4)` via a
   `jmp`, so the only return address on the stack is the gadget. When `target`
   returns, it lands on the gadget; the gadget's `jmp [rbx]` (rbx → a stack slot
   holding our restore address) hands control back to the trampoline, which
   unwinds its frame and returns the target's `RAX` to the caller. `rbx` is Win64
   non-volatile, so the callee preserves it across the call.
3. **In-band correctness proof:** it calls `GetCurrentProcessId` (0-arg) and
   `GetModuleHandleA("ntdll.dll")` (1-arg) both directly and through the spoof
   and prints `match=yes/NO`, so a lab can confirm the trampoline preserves
   semantics before routing a real sensitive call through it.

## Usage

```
args: none
```

The BOF is a **primitive demonstrator**: it reports the gadget offset and the
two self-checks. To weaponize, route an actual sensitive call
(`VirtualAlloc`, `NtProtectVirtualMemory` wrapper, …) through `spoof_call()`
with the gadget from step 1.

## Build

```bash
./build.sh    # -> callstack-spoof.coff.x64.o
```

Verified clean: externals are only the Beacon API (`__imp_BeaconPrintf`) and the
`__imp_KERNEL32$*` imports the COFF loader resolves (`GetModuleHandleA`,
`GetProcAddress`, `GetCurrentProcessId`); the only defined symbols are `go` and
`spoof_call`. No `memset`/`memcpy`/`__chkstk`/`__stack_chk` leakage (freestanding
build; structs are zeroed with a byte loop). The trampoline's emitted
instruction stream was confirmed with `objdump -d` to match the intended frame
accounting (aligned shadow space, single fake-return frame, correct unwind).

## Rest-gaps (honesty contract)

- **Runtime UNVERIFIED on native x64.** The dev host is darwin/arm64, so this
  was verified only by compile + symbol hygiene + trampoline disassembly, not by
  detonation. Treat `match=yes` from the in-band self-checks on a real host as
  the go/no-go signal (same posture as `bof-src/ghosting`).
- **Single-gadget spoof, not a full synthetic stack.** This defeats the
  "immediate caller is module-backed?" check. It is **not** SilentMoonwalk-style
  unwind-consistent stack synthesis: a walker that fully `RtlVirtualUnwind`s the
  thread can still hit the desync (the frame above the gadget does not chain to a
  clean `BaseThreadInitThunk`/`RtlUserThreadStart` root). See Detection.
- **The BOF body is still unbacked RWX.** The pkg/bof loader runs objects in
  RWX memory on a Go-managed thread. Spoofing the *caller* frame at a call site
  does not change that the BOF's own code lives in unbacked memory — that is a
  separate IOC this BOF does not address.
- **First multi-function / string-literal BOF in the tree.** It exercises
  intra-object `REL32` calls (`go`→`spoof_call`) and RIP-relative `.rdata`
  string refs. The `loader_windows.go` relocator supports both (defined-symbol
  `sectionMem[secIdx]+Value`, addend-preserving REL32); the only residual risk
  is a >2 GB cross-section distance, which the loader rejects loudly rather than
  miscomputing.
- **Up to 4 register arguments.** `spoof_call` marshals `rcx/rdx/r8/r9` only; a
  target needing >4 args or stack args needs the trampoline extended.
- **Gadget availability.** Assumes a `FF 23` byte pair exists in a code section
  of the chosen module (it does in stock `kernel32.dll`); if absent, scan
  `ntdll.dll` or another loaded module.

## Detection

- **Call-stack telemetry (EDR):** a frame at a sensitive API whose caller chain
  does not unwind to a clean thread-start root, or a return address that lands on
  a lone `jmp qword ptr [rbx]` (`FF 23`) inside a module's `.text` — a gadget
  used as a return target rather than reached by normal control flow.
- **Memory provenance:** the code that set up the call still lives in unbacked
  private RWX memory; correlate the spoofed-looking stack with an unbacked
  executing region.
- Paired rule: `detection/sigma/callstack_spoof.yml` (illustrative EDR
  call-stack schema — map to your sensor; stock Sysmon has no call-stack log).
