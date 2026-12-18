# Module T — Telemetry-Blinding BOFs

Authorized red-team tooling for the Raccoon's Den framework. These Beacon Object
Files blind common Windows security telemetry sources **inside the implant's own
process**. They are shipped as source + a build script so an operator can review
exactly what runs, and — crucially — so a blue team can build and validate the
detections below against a real artifact.

| BOF | Target | Effect | Scope |
|-----|--------|--------|-------|
| `amsi-patch` | `amsi.dll!AmsiScanBuffer` | Forces a failed HRESULT so scans are treated as "allow" | Process-local, reverted on exit |
| `etw-blind` | `ntdll.dll!EtwEventWrite(Full)` | Immediate `ret`, no ETW event emitted | Process-local, reverted on exit |

Neither BOF disables anything system-wide; they patch the mapped copy of the
function in the current process only.

## Build

Requires [`zig`](https://ziglang.org) as a hermetic clang cross-compiler (same
toolchain as `bof-src/vncserver`):

```bash
./build.sh          # -> amsi-patch.coff.x64.o, etw-blind.coff.x64.o
```

Stage the resulting object over the mesh and run it with the `bof` command (or
cache it once with `bof-preload` and re-run with `bof-run`, Module S).

## Relationship to the Go implant (Module T)

The `pkg/evasion` profile flags `telemetry.patch_amsi`, `telemetry.blind_etw`, and
`runtime.threadless_inject` do **not** perform the patch from Go — Go cannot safely
patch its own loaded DLLs. `Profile.RestGaps()` reports these as BOF-delivered, and
these are the BOFs it points to. This keeps the honesty contract: the implant never
claims a technique is active when it is actually operator-staged.

## Detection Engineering (blue-team pairing)

These techniques are **loud** to a sensor that watches the right place. Recommended
detections:

### AMSI patch
- **Memory integrity**: periodically hash the first bytes of `amsi.dll!AmsiScanBuffer`
  across processes; alert on any private/modified copy that diverges from the on-disk
  image. The `B8 57 00 07 80 C3` (`mov eax, 0x80070057; ret`) stub is a well-known IOC.
- **RWX transition**: `VirtualProtect` flipping a code page in `amsi.dll` to
  `PAGE_EXECUTE_READWRITE` is anomalous for a normal process.

```yaml
title: AMSI AmsiScanBuffer In-Memory Patch
logsource: { product: windows, category: image_load }
detection:
  selection:
    # EDR memory-scan telemetry: modified prologue in amsi.dll
    ModifiedModule|endswith: '\amsi.dll'
    ModifiedRegion|contains: 'B8570007 80C3'
  condition: selection
level: high
```

### ETW blind
- **ETW gap analysis**: a process that loads the CLR / runs .NET but emits *zero*
  Microsoft-Windows-DotNETRuntime ETW events is suspicious — the absence is the signal.
- **Prologue patch of `ntdll!EtwEventWrite`**: same memory-integrity approach; a lone
  `0xC3` at the function entry is the IOC.

```yaml
title: ETW EtwEventWrite Patched to Return
logsource: { product: windows, category: image_load }
detection:
  selection:
    ModifiedModule|endswith: '\ntdll.dll'
    ModifiedFunction: 'EtwEventWrite'
  condition: selection
level: high
```

> Sigma field names above (`ModifiedModule`/`ModifiedRegion`) are illustrative of an
> EDR memory-integrity telemetry schema; map them to your sensor's actual fields.

## Rest-gaps (not shipped here)

- **`threadless-exec`** (referenced by `runtime.threadless_inject`): threadless
  shellcode execution via an export hook is documented in the blueprint as a
  rest-gap. It is intentionally **not** shipped as a runnable BOF in this drop —
  it requires per-target export selection and careful cleanup that warrants its
  own review. See `docs/archive/STEALTH_BLUEPRINT_V2.md` Module T.
- **`unhook-ntdll`** (`telemetry.unhook_ntdll`): restoring a clean `ntdll` `.text`
  from disk. Same rationale.
