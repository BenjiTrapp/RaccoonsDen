/* bofdefs.h — Beacon Object File declarations for the ADV-4 HWBP AMSI/ETW BOF.
 * Shares the Raccoon's Den loader conventions; see bof-src/ppid/bofdefs.h for
 * the full symbol-resolution model (Win32 imports resolved as KERNEL32$Func).
 *
 * Windows-x64-only: the technique is hardware debug registers (DR0-DR7) + a
 * Win64 vectored exception handler manipulating the x64 CONTEXT, so only a COFF
 * x64 object is produced.
 *
 * AUTHORIZED RED-TEAM TOOLING. Documented detection lives in README.md.
 */
#ifndef RACCOON_HWBP_BOFDEFS_H
#define RACCOON_HWBP_BOFDEFS_H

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
typedef long long          s64;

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

/* ---- Win32 types --------------------------------------------------------- */
typedef void  *HANDLE;
typedef void  *HMODULE;
typedef void  *FARPROC;
typedef void  *PVOID;
typedef unsigned long DWORD;
typedef int    BOOL;
typedef unsigned long ULONG;

/* x64 CONTEXT — offsets match winnt.h exactly (total 0x4d0 = 1232 bytes). We
 * only touch fields before FltSave (ContextFlags/Dr0/Dr7/Rax/Rsp/Rip), but the
 * whole struct must be present + 16-byte aligned so Get/SetThreadContext have a
 * correctly-sized, aligned buffer. */
typedef struct { u64 Low; s64 High; } M128A;

typedef struct __attribute__((aligned(16))) {
    u64  P1Home, P2Home, P3Home, P4Home, P5Home, P6Home; /* 0x000 */
    u32  ContextFlags;                                    /* 0x030 */
    u32  MxCsr;                                           /* 0x034 */
    u16  SegCs, SegDs, SegEs, SegFs, SegGs, SegSs;        /* 0x038 */
    u32  EFlags;                                          /* 0x044 */
    u64  Dr0, Dr1, Dr2, Dr3, Dr6, Dr7;                    /* 0x048 */
    u64  Rax, Rcx, Rdx, Rbx, Rsp, Rbp, Rsi, Rdi;          /* 0x078 */
    u64  R8, R9, R10, R11, R12, R13, R14, R15;            /* 0x0b8 */
    u64  Rip;                                             /* 0x0f8 */
    u8   FltSave[512];                                    /* 0x100 */
    M128A VectorRegister[26];                             /* 0x300 */
    u64  VectorControl;                                   /* 0x4a0 */
    u64  DebugControl, LastBranchToRip, LastBranchFromRip; /* 0x4a8 */
    u64  LastExceptionToRip, LastExceptionFromRip;        /* 0x4c0 */
} CONTEXT;

/* EXCEPTION_RECORD: ExceptionCode @0x00, ExceptionAddress @0x10.
 * EXCEPTION_POINTERS: ExceptionRecord* @0x00, ContextRecord* @0x08. */
typedef struct {
    DWORD ExceptionCode;
    DWORD ExceptionFlags;
    void *ExceptionRecordNested;
    void *ExceptionAddress;
    DWORD NumberParameters;
    DWORD __unusedAlignment;
    u64   ExceptionInformation[15];
} EXCEPTION_RECORD;

typedef struct {
    EXCEPTION_RECORD *ExceptionRecord;
    CONTEXT          *ContextRecord;
} EXCEPTION_POINTERS;

/* VEH handler return codes + exception + context flag constants */
#define EXCEPTION_CONTINUE_SEARCH    0x0
#define EXCEPTION_CONTINUE_EXECUTION 0xffffffff /* (LONG)-1 */
#define STATUS_SINGLE_STEP           0x80000004u
#define CONTEXT_DEBUG_REGISTERS      0x00100010u /* CONTEXT_AMD64 | 0x10 */

typedef long (*PVEH)(EXCEPTION_POINTERS *info);

/* ---- Win32 imports (resolved as KERNEL32$Func by the COFF loader) -------- */
WINBOF_IMPORT HMODULE KERNEL32$LoadLibraryA(const char *name);
WINBOF_IMPORT HMODULE KERNEL32$GetModuleHandleA(const char *name);
WINBOF_IMPORT FARPROC KERNEL32$GetProcAddress(HMODULE mod, const char *name);
WINBOF_IMPORT HANDLE  KERNEL32$GetCurrentThread(void);
WINBOF_IMPORT BOOL    KERNEL32$GetThreadContext(HANDLE thread, CONTEXT *ctx);
WINBOF_IMPORT BOOL    KERNEL32$SetThreadContext(HANDLE thread, const CONTEXT *ctx);
WINBOF_IMPORT PVOID   KERNEL32$AddVectoredExceptionHandler(ULONG first, PVEH handler);
WINBOF_IMPORT DWORD   KERNEL32$GetLastError(void);

#endif /* RACCOON_HWBP_BOFDEFS_H */
