## camouflage.nim — IAT camouflage for ML-metadata hardening (Windows-only).
##
## MOTIVATION. Static-PE ML classifiers weight the Import Address Table heavily:
## a sparse IAT dominated by memory/thread/crypto APIs (VirtualAlloc,
## CreateProcess, VirtualProtect) reads as "loader/injector". The public
## EMBER2024 write-up (msecops.de/blog/posts/ml-evasion) reports that padding the
## IAT with a plausible set of benign, GUI/registry/system-info imports collapses
## the malicious score substantially — the sample starts to look like ordinary
## application code. This module pulls a per-build-selectable subset of benign
## WinAPI functions into the loader's IAT and references them so the linker keeps
## them (dead imports get stripped, so a mere `importc` is not enough).
##
## POLYMORPHISM. The active subset is chosen by a compile-time bitmask
## (-d:camouflageMask:<int>, set per build by kitgen — a fresh random mask each
## build unless the operator pins one). Two builds therefore carry different
## benign import sets, so the IAT is not itself a stable signature.
##
## HONESTY.
##   * These calls do NOTHING operationally — they are metadata cover. The results
##     are folded into a volatile sink so the optimizer cannot elide the calls
##     (which would drop the imports again).
##   * This shifts a STATIC ML score. It does not defeat behavioural/EDR telemetry
##     and does not hide the operational imports that remain. Compile-verified via
##     mingw + import-table inspection (objdump -x); not detonation-scored here.
##   * Windows-only. On host builds camouflage is a no-op (guarded by
##     `when defined(windows)`), so the darwin/linux smoke build is unaffected.
##
## OPT-IN. Default off: installCamouflage() compiles to an empty proc and no
## extra imports/libs are linked unless built with -d:camouflage
## (kitgen --loader-iat-camouflage).
##
## Adapted in spirit from IAT-camouflage notes in NimSyscallPacker
## (S3cur3Th1sSh1t, BSD-3-Clause); the benign-import pool and mask scheme here
## are our own.

const
  camouflage {.booldefine.} = false
    ## Master switch. Off → installCamouflage() is a no-op, IAT unchanged.
  camouflageMask {.intdefine.} = 0x7FFFF
    ## Bitmask selecting which benign imports to activate (bit k ↔ pick k, 19
    ## entries across 5 DLLs). kitgen randomises this per build for polymorphism;
    ## default = all. A mask that selects at least one symbol per DLL keeps all
    ## five import libraries in the IAT.

when camouflage and defined(windows):
  # Pull in the benign import libraries only when camouflage is on, so the
  # default build's link line (and thus its IAT) is byte-for-byte unchanged.
  {.passL: "-luser32".}
  {.passL: "-ladvapi32".}
  {.passL: "-lshell32".}
  {.passL: "-lgdi32".}
  {.passL: "-lversion".}

  # --- Benign WinAPI pool. Each is a real, ordinary import that legitimate GUI /
  # settings / installer code routinely uses, deliberately spread across FIVE
  # DLLs (user32/gdi32/advapi32/shell32/version, plus a couple of kernel32) so
  # the camouflaged IAT resembles an ordinary desktop application rather than a
  # tight kernel32-only loader. importc+header lets mingw resolve the true
  # prototypes; we only ever pass harmless arguments.
  # kernel32 (already imported by the runtime; cheap histogram filler)
  proc GetTickCount(): uint32 {.importc, stdcall, header: "<windows.h>".}
  proc GetCurrentProcessId(): uint32 {.importc, stdcall, header: "<windows.h>".}
  proc GetSystemDefaultLangID(): uint16 {.importc, stdcall, header: "<windows.h>".}
  proc GetACP(): uint32 {.importc, stdcall, header: "<windows.h>".}
  # user32
  proc GetSystemMetrics(nIndex: int32): int32 {.importc, stdcall, header: "<windows.h>".}
  proc GetDoubleClickTime(): uint32 {.importc, stdcall, header: "<windows.h>".}
  proc GetDesktopWindow(): pointer {.importc, stdcall, header: "<windows.h>".}
  proc GetSysColor(nIndex: int32): uint32 {.importc, stdcall, header: "<windows.h>".}
  proc GetKeyboardType(nTypeFlag: int32): int32 {.importc, stdcall, header: "<windows.h>".}
  proc GetCaretBlinkTime(): uint32 {.importc, stdcall, header: "<windows.h>".}
  proc GetActiveWindow(): pointer {.importc, stdcall, header: "<windows.h>".}
  proc GetDialogBaseUnits(): int32 {.importc, stdcall, header: "<windows.h>".}
  # gdi32
  proc GetStockObject(i: int32): pointer {.importc, stdcall, header: "<windows.h>".}
  proc GetDeviceCaps(hdc: pointer, index: int32): int32 {.importc, stdcall, header: "<windows.h>".}
  # advapi32
  # DWORD* params are `unsigned long*` under LLP64 → use ptr culong, not uint32.
  proc GetUserNameA(buf: cstring, size: ptr culong): int32 {.importc, stdcall, header: "<windows.h>".}
  proc RegCloseKey(hKey: pointer): int32 {.importc, stdcall, header: "<windows.h>".}
  # shell32
  proc SHGetFileInfoA(pszPath: cstring, dwFileAttributes: uint32, psfi: pointer,
                      cbFileInfo: uint32, uFlags: uint32): uint {.importc, stdcall, header: "<shellapi.h>".}
  proc CommandLineToArgvW(lpCmdLine: pointer, pNumArgs: ptr int32): pointer
    {.importc, stdcall, header: "<shellapi.h>".}
  # version
  proc GetFileVersionInfoSizeA(lptstrFilename: cstring, lpdwHandle: ptr culong): uint32
    {.importc, stdcall, header: "<winver.h>".}

  # Volatile sink: the C compiler must assume writes to it are observable, so it
  # cannot prove the benign calls are dead and strip the imports.
  var camoSink {.volatile.}: uint

  template pick(bit: int, expr: untyped) =
    when (camouflageMask and (1 shl bit)) != 0:
      camoSink = camoSink xor uint(expr)

  proc installCamouflage*() =
    ## Reference the mask-selected benign imports once at startup. Side-effect
    ## free beyond the volatile sink; ordering/values are irrelevant. Args are
    ## harmless (null handles / zero indices) — several calls will simply fail
    ## and return 0/nil, which is fine: only the IMPORT matters, not the result.
    var unameLen: culong = 0
    var argc: int32 = 0
    var verHandle: culong = 0
    pick 0,  GetTickCount()
    pick 1,  GetCurrentProcessId()
    pick 2,  GetSystemDefaultLangID()
    pick 3,  GetACP()
    pick 4,  GetSystemMetrics(0'i32)
    pick 5,  GetDoubleClickTime()
    pick 6,  cast[uint](GetDesktopWindow())
    pick 7,  GetSysColor(0'i32)
    pick 8,  GetKeyboardType(0'i32)
    pick 9,  GetCaretBlinkTime()
    pick 10, cast[uint](GetActiveWindow())
    pick 11, GetDialogBaseUnits()
    pick 12, cast[uint](GetStockObject(0'i32))
    pick 13, GetDeviceCaps(nil, 0'i32)
    pick 14, GetUserNameA(nil, addr unameLen)
    pick 15, RegCloseKey(nil)
    pick 16, SHGetFileInfoA(nil, 0'u32, nil, 0'u32, 0'u32)
    pick 17, cast[uint](CommandLineToArgvW(nil, addr argc))
    pick 18, GetFileVersionInfoSizeA(nil, addr verHandle)
else:
  proc installCamouflage*() = discard
    ## No-op: camouflage off, or non-Windows host smoke build.
