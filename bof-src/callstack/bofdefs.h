/* bofdefs.h — Beacon Object File declarations for the ADV-2 call-stack-spoof BOF.
 * Shares the Raccoon's Den loader conventions; see bof-src/ppid/bofdefs.h and
 * bof-src/telemetry/bofdefs.h for the full symbol-resolution model (Win32
 * imports are resolved by the COFF loader as KERNEL32$Func).
 *
 * Windows-x64-only: the technique is a return-address-spoofing trampoline built
 * on the Win64 calling convention + PE gadget discovery, so only a COFF x64
 * object is produced.
 *
 * AUTHORIZED RED-TEAM TOOLING. Documented detection lives in README.md.
 */
#ifndef RACCOON_CALLSTACK_BOFDEFS_H
#define RACCOON_CALLSTACK_BOFDEFS_H

#ifdef _WIN32
#  define BEACON_IMPORT __declspec(dllimport)
#  define WINBOF_IMPORT __declspec(dllimport)
#else
#  define BEACON_IMPORT
#  define WINBOF_IMPORT
#endif

typedef unsigned long long u64;
typedef unsigned int       u32;
typedef unsigned short     u16;
typedef unsigned char      u8;

/* ---- Beacon API (subset) ------------------------------------------------- */
typedef struct {
    char *original;
    char *buffer;
    int   length;
    int   size;
} datap;

#define CALLBACK_OUTPUT 0x0
#define CALLBACK_ERROR  0x0d

BEACON_IMPORT void  BeaconDataParse(datap *parser, char *buffer, int size);
BEACON_IMPORT int   BeaconDataInt(datap *parser);
BEACON_IMPORT char *BeaconDataExtract(datap *parser, int *size);
BEACON_IMPORT void  BeaconPrintf(int type, const char *fmt, ...);

/* ---- Win32 (resolved as KERNEL32$Func by the COFF loader) ---------------- */
typedef void *HMODULE;
typedef void *FARPROC;
typedef unsigned long DWORD;

WINBOF_IMPORT HMODULE KERNEL32$GetModuleHandleA(const char *name);
WINBOF_IMPORT FARPROC KERNEL32$GetProcAddress(HMODULE mod, const char *name);
WINBOF_IMPORT DWORD   KERNEL32$GetCurrentProcessId(void);

/* ---- Return-address-spoofing trampoline (defined in callstack-spoof.c) ----
 * spoof_call runs `target(a1..a4)` such that, for the duration of the call, the
 * on-stack return address the callee sees points at `gadget` (a `jmp qword ptr
 * [rbx]` byte pair inside a legitimately-backed module) instead of into the
 * unbacked BOF. Implemented as module-level Win64 assembly; see the .c file for
 * the exact frame accounting. Returns the target's RAX verbatim.
 */
typedef struct {
    void *target; /* 0x00: function to invoke                            */
    void *gadget; /* 0x08: address of a `jmp qword ptr [rbx]` (FF 23)     */
    u64   a1;     /* 0x10: -> rcx                                         */
    u64   a2;     /* 0x18: -> rdx                                         */
    u64   a3;     /* 0x20: -> r8                                          */
    u64   a4;     /* 0x28: -> r9                                          */
} spoof_ctx;

u64 spoof_call(spoof_ctx *ctx);

#endif /* RACCOON_CALLSTACK_BOFDEFS_H */
