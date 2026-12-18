# Phantom DLL Hollowing (`phantom`)

Puts payload code in a **mapped image** instead of in private memory.

Every other way this framework gets code into memory ends up in `MEM_PRIVATE`,
`+RX`, backed by nothing — the reflective PE loader says so in its own
rest-gaps, and it cannot be fixed by changing permissions, because the VAD and
the section control area are immutable. Forrest Orr's measurement is the reason
this BOF exists: on a normal Windows host executable memory is almost
exclusively `MEM_IMAGE`, so `MEM_PRIVATE +RX` is a statistical outlier whatever
else is done to the pages.

This produces a `+RX` region of type `MEM_IMAGE` whose backing file resolves to
a real, signed, **unmodified** DLL on disk.

```
phantom <probe|map|txf> <payload> <exec 0|1>
```

## The three modes, and why the first one exists

| Mode | Privilege | Writes to disk | Artifacts it leaves |
|---|---|---|---|
| `probe` | none | **nothing** | none — it maps nothing and creates no section |
| `map`   | none | nothing | `NtProtect` on image memory **+ one private copy-on-write page** |
| `txf`   | write handle to the host DLL | nothing *(the transaction is never committed)* | **neither of the above** |

**Run `probe` first.** It selects the host DLL and the implant site and prints
them. Its output is the only part of this technique that can be checked against
the host *before* anything is modified.

### `map` — classic DLL hollowing

Open a DLL read-only, `NtCreateSection(SEC_IMAGE)`, `NtMapViewOfSection`, then
`NtProtect` the `.text` page to RW, write the payload, protect it back.

It needs no privilege and no writable file, and it leaves the two artifacts the
technique was eventually refined to avoid:

1. a protection change on **image** memory *after* it was mapped, and
2. one **private** page inside a shared image mapping — modifying a shared image
   page forces copy-on-write, and however few bytes are written the whole 4 KB
   page becomes private.

VMMap and Moneta both query (2) directly, and it is point-in-time rather than
event-driven, so it does not depend on a sensor having been running.

### `txf` — phantom hollowing

Open the DLL inside an **NTFS transaction**, write the payload into the *file*
image, then create the `SEC_IMAGE` section from the **transacted handle**. The
transaction is never committed, so the bytes never reach disk; the mapped view
arrives with the payload already resident at `+RX`. No `NtProtect` on image
memory, no private page.

The payload is written at `PointerToRawData + delta`, **not** at
`VirtualAddress + delta`: the file is not mapped yet, so sections sit at
`FileAlignment` offsets rather than `SectionAlignment` ones. Using the RVA here
is the classic error and it lands the payload in the wrong section entirely.

The cost is a `GENERIC_WRITE` handle to the DLL — which System32 does not grant
an unprivileged user, so the operator copies a signed DLL somewhere writable
first. The path is then less convincing to a human analyst, and still a
genuinely Microsoft-signed file to a program.

## The site selection is the part that can be wrong, so it is the part that is tested

Everything else here is NT API plumbing whose failure is loud and immediate. The
site selection fails **silently**: the section maps, the thread starts, and the
payload has been quietly corrupted. Two things corrupt it, and both are
properties of the PE rather than of the host:

* **Base relocations.** `NtMapViewOfSection` applies relocations when it maps a
  `SEC_IMAGE` section. If the payload sits where a relocation points, the loader
  patches 8 bytes in the middle of it and the only symptom is a crash at a
  plausible-looking address.
* **Data directories inside `.text`.** Windows DLLs routinely keep exports, the
  TLS directory and the load-config inside `.text`. Overwriting one makes the PE
  invalid, and `NtCreateSection` **validates** the image — so it fails with
  `0xC0000005`, an "access denied" that has nothing to do with access.

`phantom_select.h` walks the relocation directory, builds a blocked set over
`.text` at 8-byte granularity, and returns the first window that overlaps
neither a relocation target nor a data directory. It **prefers avoiding a
directory to zeroing one**: Forrest Orr's PoC wipes conflicting directories,
which works, but a wiped load-config changes how the image validates and the
failure modes are harder to read than simply not landing there.

The header is OS-independent and header-only on purpose, so the same code
compiles into the BOF and into `selftest.c`:

```
./selftest.sh      # also run by build.sh
```

### Measured — the selector

Seven synthetic cases (a `.text` saturated with relocations, `ABSOLUTE` padding
entries that must **not** block, a data directory in the only free window, a
payload larger than `.text`, a truncated `e_lfanew`, garbage input) plus real
PEs generated with `zig` at test time — a Windows system DLL is not ours to
redistribute, and a test that needs a download is a test that fails offline.

The 32-bit target is the one that matters: x86 code is full of `HIGHLOW`
relocations **inside** `.text`, while x64 keeps almost all of its relocations in
`.rdata`/`.data`.

```
real: sample-x86.dll (240128 bytes)
       64 bytes -> delta 0x0003e0  rva 0x0013e0  file 0x0007e0  (1209 reloc targets in .text)
      276 bytes -> delta 0x000eb0  rva 0x001eb0  file 0x0012b0  (1209 reloc targets in .text)
     1024 bytes -> delta 0x0010d0  rva 0x0020d0  file 0x0014d0  (1209 reloc targets in .text)
     4096 bytes -> delta 0x004f90  rva 0x005f90  file 0x005390  (1209 reloc targets in .text)
real: sample-x86_64.dll (186368 bytes)
       64 bytes -> delta 0x000000  rva 0x001000  file 0x000400  (0 reloc targets in .text)
```

For every real file and every payload size the harness **re-walks the relocation
directory independently** — a second implementation of the check — and asserts
that no target lands in the chosen window. It also asserts the window fits
inside *both* the raw and the virtual size of `.text`, because using only the
raw size lets a payload land in a part of `.text` the mapped image does not
contain.

## Rest-gaps (honesty contract)

* **DETONATED** on Windows 11 ARM64 26200 under x64 emulation (TDC, 2026-10-13).
  All three modes ran; `VirtualQuery` at the implant address reported
  **`Type=MEM_IMAGE (0x1000000) Protect=0x20`** in both `map` and `txf`, the
  host DLL's on-disk SHA-256 was **unchanged** after the transacted write, and a
  thread started at the implanted address in both modes. The BOF now proves the
  region type itself rather than asserting it.
* **VERIFIED UNDER EMULATION, NOT NATIVELY.** The NT calls are the same on a
  native x64 host; the address-space layout is not, and that difference produced
  the one hard failure found — `txf` against an **ARM64** host DLL returns
  `STATUS_CONFLICTING_ADDRESSES` (0xC0000018), because a transacted section
  cannot be relocated off its preferred base of `0x180000000`, which the
  emulation layer occupies. A native-x64 run is still untested.
* **The host DLL's machine type must match the process**, and that is now
  enforced with a compile-time constant. On the ARM64 test host **536 of 557**
  System32 DLLs were rejected for this reason — so on a mixed-architecture host
  the System32 search may find nothing and the operator must name a host DLL as
  the 4th argument.
* **No memory scanner has been pointed at the result.** `MEM_IMAGE` is proven;
  "evades Moneta/pe-sieve" is not, and the orphaned-loader-list artifact below
  is still present by design.
* **The mapping is NOT in the PEB loader lists.** An image region with no
  matching `LDR_DATA_TABLE_ENTRY` is itself an artifact — Forrest Orr says so,
  and Moneta flags exactly that. Linking the module in would fix it and is
  deliberately **not** implemented: it means writing hand-built loader
  structures at version-dependent offsets, and a wrong offset kills the host
  process. That is not something to ship unverified.
* `map` leaves the two artifacts it was designed around (see above). Only `txf`
  avoids both.
* `txf` needs a write handle to the host DLL, and **TxF is deprecated** —
  Microsoft has discouraged it for years and a future Windows may remove or
  restrict it. When `NtCreateTransaction` fails the BOF says so rather than
  falling back silently; `map` is the fallback.
* **The host DLL is the FIRST suitable one in System32, not the best one.**
  Ranking candidates means opening every PE in System32, which is the loudest
  thing this BOF could do.
* **No payload encryption at rest in the mapping.** The implanted bytes sit in
  `.text` in cleartext, so a scanner that reads the region still sees the
  shellcode. This hides **where** the code lives, not **what** it is — pair it
  with `bof-src/sleepmask`.
* **x64 only.** The selector reads PE32+ optional-header offsets. It already
  understands the PE32 variant, but it has never been built for a 32-bit host.
* The payload thread is started and **not waited on**, because holding the
  loader's single execution slot for the lifetime of a payload is pitfall 14
  (`pkg/bof/inflight.go`).

### Measured — on a real host

```
[*] scanned 557 DLL(s): 2 already mapped | 0 unopenable | 1 .text too small
[*]   ... 17 header rejected | 0 no relocation-free window | 536 wrong architecture
[+] host DLL  : C:\WINDOWS\system32\dfshim.dll
[+] .text     : rva 0x3000  raw 0x1600  vsize 0x29d08e  rawsize 0x29d200
[+] implanted 256 bytes at 0x7ff8c53d1000 — the host DLL on disk was NOT modified.
[+] VirtualQuery @ 0x7ff8c53d1000: Type=MEM_IMAGE (0x1000000) Protect=0x20
[+] phantom section mapped, payload already resident — no NtProtect, no private page
[+] the transaction is never committed: on-disk hash unchanged (A0914C1F…1469)
[+] payload thread 2616 started at 0x7ff8c53d1000
```

**Three defects the run found**, none of which a compile or a symbol dump could
see: `WIN32_FIND_DATAW` declared with `u64` timestamps forced 8-byte alignment
and pushed `cFileName` from offset 44 to 48, so **301 of 302** System32 DLLs
came back `ERROR_FILE_NOT_FOUND`; the loader's `BeaconPrintf` silently zeroes
anything past its **eighth** variadic argument; and the host DLL's machine type
was never checked. All three are now pinned — the first two by `_Static_assert`
and a comment at the declaration, the third by a compile-time constant.

### Measured against Defender — the file is the problem, not the technique

`VirTool:Win64/Bofprocinj.A` fires on **one PE containing both an in-memory COFF
loader and an embedded BOF object** — the shape of a BOF-carrying dropper.
Measured in a non-excluded directory with real-time protection, behaviour
monitoring and IOAV all on (engine 1.1.26080.3, signatures 1.459.691.0):

| artefact | contents | verdict |
|---|---|---|
| `phantom.coff.x64.o` | the BOF object **alone** | survives, incl. an explicit scan, even renamed `.exe` |
| a loader binary with **no** embedded BOF | the COFF loader alone | survives, incl. an explicit scan, still runnable |
| loader **+ embedded BOF** | both in one file | **quarantined**, reproducibly, under any name |

**The fileless path raised nothing.** With the object fetched over the network
into memory and handed straight to the loader — `NtCreateSection(SEC_IMAGE)`, a
transacted write, and a thread started in the resulting `MEM_IMAGE` region —
`Get-MpThreatDetection` recorded **no detection**, and the loader binary was
still present and runnable afterwards.

Two honest limits on that: it is **Defender, not an EDR** (no kernel telemetry,
no ETW-TI consumer, no call-stack analysis was in the path — and the paired Sigma
rules below are written for exactly that sensor), and **no memory scanner was
pointed at the result**, so `MEM_IMAGE` is proven while "evades Moneta" is not.

*Operational reading: do not bake the object into a dropper and write it to
disk. That is the one thing measured to fail. Deliver it in memory, which is
what this framework already does.*

Also worth recording as a measurement pitfall: **quarantine is asynchronous.**
Checking 1.5 s after the write showed the file present; ~25 s later it was gone.
"Still there" immediately after a write proves nothing.

## Detection

Paired rules: **`detection/sigma/phantom_dll_hollowing.yml`** (3 rules).

The honest summary: **the real answer is a memory-vs-disk comparison**, not a
Sigma rule. Reading the `.text` of every mapped image and comparing it with the
file on disk is close to conclusive, there is no way to hide from it while the
payload is resident in cleartext, and it is what Moneta and pe-sieve do. It is a
scheduled scan rather than an event, and it is written into the rule file as the
actual answer so the cheaper signals are not mistaken for sufficient.

The cheaper signals, in descending reliability:

1. **An image mapping with no loader entry** — catches every run of this
   technique today, and an EDR that enumerates mapped images and cross-checks
   the PEB lists has it for free.
2. **`map` mode only:** an `NtProtect` flipping a page of *image* memory to RW
   and back after the view was mapped (EDR schema — **will not** fire on stock
   Sysmon), and the private copy-on-write page.
3. **`txf` mode only:** the transacted prelude — `NtCreateTransaction` then
   `CreateFileTransactedW` on a `.dll`. Sysmon emits none of it, so in a
   default-configured estate the only visible part is a **Microsoft-signed DLL
   appearing in a user-writable directory**, which is the third rule and the one
   most estates can actually use.

## References

* Forrest Orr, [*Masking Malicious Memory Artifacts – Part I: Phantom DLL
  Hollowing*](https://www.forrest-orr.net/post/malicious-memory-artifacts-part-i-dll-hollowing)
  — the technique, the measurement that motivates it, and both constraints the
  selector implements.
* [forrest-orr/phantom-dll-hollower-poc](https://github.com/forrest-orr/phantom-dll-hollower-poc)
* [daem0nc0re/TangledWinExec — PhantomDllHollower](https://github.com/daem0nc0re/TangledWinExec/tree/main/PhantomDllHollower)
  (BSD-3-Clause) — the `map` / `txf` mode split follows its CLI.

**Clean-room.** The technique and its two constraints come from the write-up;
the mode split follows TangledWinExec's PoC. No code from either is reused —
both are C++/C# with a CRT, this is a freestanding COFF object.

*Authorized red-team tooling. Use only on systems you are explicitly authorized
to assess.*
