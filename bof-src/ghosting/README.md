# ghosting — process-ghosting BOF (Sprint 3.1)

Spawns a process whose backing image file is **deleted before the process is
created**. An EDR that reads the image path at creation time — or tries to open
and hash the file — finds nothing on disk.

## What it does

Canonical process ghosting (Gabriel Landau, 2021):

1. `NtCreateFile` a throwaway file with `DELETE | GENERIC_WRITE | GENERIC_READ`.
2. `NtSetInformationFile(FileDispositionInformation, DeleteFile=TRUE)` — mark it
   **delete-pending before writing**; that ordering is the defining trait of
   *ghosting* (vs. herpaderping / hollowing).
3. `NtWriteFile` the payload PE.
4. `NtCreateSection(SEC_IMAGE)` from the still-delete-pending file handle.
5. `NtClose` the file handle → the pending delete commits, the file vanishes.
6. `NtCreateProcessEx` from the surviving fileless section.
   - **Fallback:** if this returns `STATUS_NOT_SUPPORTED` (see rest-gaps), the BOF
     switches to a `NtCreateUserProcess` path — the supported modern spawn
     primitive. It cannot take a section handle (it opens an image by *path*), so
     the fallback recreates the backing file with `FILE_DELETE_ON_CLOSE` +
     `FILE_SHARE_DELETE`, lets the kernel map it, then closes the handle to delete
     it. This is a **delete-on-close ghosting variant**: the file is momentarily
     present at process-creation time, then leaves no on-disk artifact.
7. Bootstrap the process to actually run (primary `NtCreateProcessEx` path only —
   `NtCreateUserProcess` builds params/PEB/thread itself):
   - `NtQueryInformationProcess` → remote PEB base.
   - `NtReadVirtualMemory` the mapped `ImageBaseAddress`.
   - Entry RVA parsed from the local payload's PE headers
     (`e_lfanew` → `OptionalHeader.AddressOfEntryPoint`).
   - `RtlCreateProcessParametersEx` (normalized) → allocate the block in the
     remote **at the same VA** so its absolute pointers stay valid → write it →
     point `PEB->ProcessParameters` at it.
   - `NtCreateThreadEx` at `ImageBase + EntryPointRVA`.

## Usage

```
args: <str ntFilePath> <str imagePath> <blob payloadPE>
```

- `ntFilePath` — NT-namespace path for the throwaway file,
  e.g. `\??\C:\Users\Public\~df1a.tmp`.
- `imagePath` — Win32 image path placed in the ghost's process parameters
  (cover story shown to user-mode readers).
- `payloadPE` — the PE to execute, raw bytes.

## Build

```bash
./build.sh    # -> ghosting.coff.x64.o
```

Verified clean: externals are only `__imp_Beacon*` and the `__imp_NTDLL$*`
imports the COFF loader resolves (`NtCreateFile`, `NtSetInformationFile`,
`NtWriteFile`, `NtCreateSection`, `NtClose`, `NtCreateProcessEx`,
`NtQueryInformationProcess`, `NtReadVirtualMemory`, `NtWriteVirtualMemory`,
`NtAllocateVirtualMemory`, `NtCreateThreadEx`, `RtlCreateProcessParametersEx`,
`RtlInitUnicodeString`). No `memset`/`memcpy`/`__chkstk`/`__stack_chk` leakage
(freestanding build).

## Rest-gaps (honesty contract)

- **Runtime status (partial):** exercised against a live Windows 11 detonation
  chamber (build 26200, ARM64, x64 code under x64-emulation) via **two**
  harnesses — the in-tree COFF loader (`cmd/ghostrunner`) and, on 2026-09-03, a
  standalone x64 PE replaying the identical NT-call sequence with
  dynamically-resolved ntdll. The two agree on the file-side invariant but
  **disagree on `NtCreateProcessEx`** (see below); neither achieved actual
  ghosted execution under emulation.
  - **File-side CONFIRMED working:** steps 1–5 — `NtCreateFile` →
    delete-pending (`NtSetInformationFile`) → `NtWriteFile` →
    `NtCreateSection(SEC_IMAGE)` → `NtClose` — run and the throwaway backing file
    is provably gone afterward (fileless section survives). This is the core
    ghosting invariant and it works.
  - **Process-creation: two conflicting runtime observations on this host, both
    recorded here honestly.**
    - *Via the in-tree COFF loader (BOF inside `cmd/ghostrunner`):* step 6
      `NtCreateProcessEx` returned `STATUS_NOT_SUPPORTED` (`0xC00000BB`) with
      **both** `Flags=0` and `Flags=PS_INHERIT_HANDLES` (4).
    - *Via a standalone x64 PE harness* replaying the identical NT sequence with
      dynamically-resolved ntdll (2026-09-03, same VM): step 6
      `NtCreateProcessEx(section, Flags=4)` returned **`STATUS_IMAGE_MACHINE_TYPE_MISMATCH`
      (`0x4000000E`)** — a *success-with-warning* (`NT_SUCCESS`=true), i.e. the
      section-based create was **accepted**, and step 7 `NtCreateThreadEx` then
      returned `STATUS_SUCCESS` with a valid pid. So section-based creation is
      **not categorically blocked** on this host as the COFF-loader run suggested;
      the outcome depends on the calling process context (bare x64 PE vs. the
      emulated beacon host). The discrepancy is **not fully disambiguated** and
      should be settled on native-x64 hardware.
  - **But the ghosted image did NOT execute under emulation.** Even on the
    accepting (standalone-PE) path where the process + entry thread were created,
    the benign payload's sentinel was **never dropped** — the x64-on-ARM64
    emulation host does not bootstrap a hand-created, section-mapped x64 process
    (no CRT/loader init reaches the emulated entry point). **Actual ghosted
    execution therefore remains UNVERIFIED and needs a native-x64 host.** What is
    verified is only the file-side invariant (steps 1–5) and that the kernel will
    *accept* the section-based create (step 6, standalone path) and *create a
    thread* (step 7).
  - Steps 7a–7d params-rebasing details (remote PEB write, VA-stable params) ran
    without error on the standalone path but could not be validated by observed
    execution (the image never ran), so they stay **best-effort / not
    execution-confirmed**.
- **`NtCreateUserProcess` fallback: runtime-tested, and it does NOT drop in
  cleanly.** Forced on the standalone harness (2026-09-03), the by-path variant
  got `NtCreateFile`/`NtWriteFile`/`RtlCreateProcessParametersEx` = `STATUS_SUCCESS`
  but **`NtCreateUserProcess` returned `STATUS_SHARING_VIOLATION` (`0xC0000043`)**:
  because it opens the image *by path* (`PS_ATTRIBUTE_IMAGE_NAME`), the kernel's
  image open collides with our still-held writable handle (the loader's image
  open does not grant `FILE_SHARE_WRITE`). This directly contradicts the earlier
  optimistic note that "share-delete should permit it" — it does **not**, unless
  the writable handle is relinquished/downgraded before the create. This is the
  fundamental reason the section-handle route (`NtCreateProcessEx`, no re-open by
  path) is the correct primitive. The fallback needs share/access rework before it
  is trustworthy, and is in any case a **weaker technique than pure ghosting**:
  the file is on disk during creation, so a process-creation-callback EDR can
  still momentarily see/hash it.
- **Process-parameter rebasing is best-effort.** We rely on
  `NtAllocateVirtualMemory` honoring the requested base so the *normalized*
  (absolute) pointers inside the params block remain valid in the target. In a
  freshly created process that VA is almost always free, but if the kernel
  cannot place the block there the BOF **aborts rather than spawn a broken
  process** (it does not de-/re-normalize or relocate the pointers). No custom
  environment block is built (`Environment = NULL`).
- **No TEB/stack-limit fix-ups beyond what `NtCreateThreadEx` provides**, and no
  ETW/AMSI patching — pair with the Sprint 3 telemetry BOFs if the payload needs
  a quiet initial thread.
- **Non-Windows is a no-op stub** — ghosting is NT-specific.

## Detection

- Kernel image-load / process-create ETW
  (`Microsoft-Windows-Kernel-Process`) referencing a backing file that no longer
  exists, or a `FILE_DELETE_ON_CLOSE`/delete-pending file mapped as an image
  section (`SEC_IMAGE` on a delete-pending handle is a strong signal — the basis
  of Elastic's original ghosting detection).
- A running process whose image path cannot be opened/hashed on disk.
- `NtCreateProcessEx` (rare from user-mode) with a section not backed by a live
  file.
- *(fallback path)* `NtCreateUserProcess` opening an image that is immediately
  deleted (`FILE_DELETE_ON_CLOSE`) — a create-then-vanish backing file, plus a
  process whose `ImagePathName` in the PEB does not match the file that was
  actually mapped.

## Re-running the runtime test

`scripts/test/bof-detonate.py` builds the throwaway `cmd/ghostrunner` loader for
windows/amd64, stages it + this BOF (and any blob args) over HTTP, and detonates
against a Windows VM over WinRM. Creds come from the environment only:

```bash
DET_PASS=… scripts/test/bof-detonate.py bof-src/ghosting/ghosting.coff.x64.o \
    's:\??\C:\Users\Public\~df1a.tmp' \
    's:C:\Windows\System32\svchost.exe' f:/tmp/payload.exe
```

On a native-x64 host this exercises the primary `NtCreateProcessEx` path; where
that is refused it falls through to the `NtCreateUserProcess` variant (both print
their outcome via `BeaconPrintf`).
