/* bofdefs.h — ETWTi stack-hiding "proxied call" BOF.
 *
 * Routes a sensitive call (LoadLibrary by default; NtProtect/NtAlloc under E2)
 * through a thread-pool work item (TpAllocWork/TpPostWork) entered via a `jmp`
 * (not `call`) trampoline, so the call runs on an ntdll!TppWorkerThread with NO
 * return frame into the unbacked BOF. An ETW-Threat-Intelligence stack walk on the
 * sensitive API then sees …->TppWorkerThread->RtlUserThreadStart (all module-
 * backed), hiding the real caller — the clean-stack sibling of bof-src/callstack.
 *
 * Win32/NT APIs are never linked — each is declared MODULE$Func and resolved by
 * the COFF loader (KERNEL32$…, NTDLL$…). Windows-x64 only; #else go()-stub so the
 * object builds cleanly off-Windows. AUTHORIZED RED-TEAM USE ONLY.
 */
#ifndef PROXYLOAD_BOFDEFS_H
#define PROXYLOAD_BOFDEFS_H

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
BEACON_IMPORT char *BeaconDataExtract(datap *parser, int *size);
BEACON_IMPORT void  BeaconPrintf(int type, const char *fmt, ...);

#ifdef _WIN32

typedef void          *PVOID;
typedef int            BOOL;
typedef long           NTSTATUS;
typedef unsigned long  DWORD;
typedef unsigned long long SIZE_T;

#define MEM_COMMIT_RESERVE      0x3000
#define PAGE_READWRITE          0x04
#define PAGE_READONLY           0x02

/* Context passed to the trampoline (fixed asm offsets — see proxyload.c). */
typedef struct {
    PVOID fn;     /* 0x00: function the worker tail-jmps to                   */
    u64   count;  /* 0x08: unused (keeps a1 at the asm-expected 0x10)         */
    u64   a1;     /* 0x10: -> rcx                                             */
    u64   a2;     /* 0x18: -> rdx                                             */
    u64   a3;     /* 0x20: -> r8                                              */
    u64   a4;     /* 0x28: -> r9                                              */
} proxy_ctx;

/* Thread-pool work-callback prototype + the module-level trampoline (proxyload.c).
 * Contract: entered by ntdll as cb(instance, ctx, work); it loads a1..a4 from ctx
 * and `jmp`s to ctx->fn, which inherits ntdll's return address (clean stack). */
typedef PVOID PTP_WORK;
typedef PVOID PTP_CALLBACK_INSTANCE;
typedef PVOID PTP_CALLBACK_ENVIRON;
typedef void (*PTP_WORK_CALLBACK)(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_WORK work);

void proxy_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_WORK work);

typedef struct _MEMORY_BASIC_INFORMATION {
    PVOID  BaseAddress;
    PVOID  AllocationBase;
    DWORD  AllocationProtect;
    DWORD  _pad0;
    SIZE_T RegionSize;
    DWORD  State;
    DWORD  Protect;
    DWORD  Type;
    DWORD  _pad1;
} MEMORY_BASIC_INFORMATION;

/* ---- imports (resolved MODULE$Func by the COFF loader) ------------------- */
WINBOF_IMPORT NTSTATUS NTDLL$TpAllocWork(PTP_WORK *work, PTP_WORK_CALLBACK cb, PVOID ctx, PTP_CALLBACK_ENVIRON env);
WINBOF_IMPORT void     NTDLL$TpPostWork(PTP_WORK work);
WINBOF_IMPORT void     NTDLL$TpWaitForWork(PTP_WORK work, BOOL cancelPending);
WINBOF_IMPORT void     NTDLL$TpReleaseWork(PTP_WORK work);

WINBOF_IMPORT PVOID  KERNEL32$GetModuleHandleA(const char *name);
WINBOF_IMPORT PVOID  KERNEL32$GetProcAddress(PVOID mod, const char *name);
WINBOF_IMPORT PVOID  KERNEL32$LoadLibraryA(const char *name);
WINBOF_IMPORT PVOID  KERNEL32$VirtualAlloc(PVOID addr, SIZE_T size, DWORD type, DWORD protect);
WINBOF_IMPORT BOOL   KERNEL32$VirtualFree(PVOID addr, SIZE_T size, DWORD freeType);
WINBOF_IMPORT SIZE_T KERNEL32$VirtualQuery(PVOID addr, MEMORY_BASIC_INFORMATION *mbi, SIZE_T len);
WINBOF_IMPORT DWORD  KERNEL32$GetLastError(void);

#define MEM_RELEASE 0x8000

#endif /* _WIN32 */
#endif /* PROXYLOAD_BOFDEFS_H */
