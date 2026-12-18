/* bofdefs.h — ADV-5 thread-pool execution BOF (the verifiable local counterpart
 * to the catalog-only remote PoolParty technique).
 *
 * Runs a payload as a Windows thread-pool WORK CALLBACK via the DOCUMENTED
 * CreateThreadpoolWork / SubmitThreadpoolWork APIs, so the code executes on an
 * ntdll-owned pool worker thread (start address ntdll!TppWorkerThread) instead of
 * on a thread whose start address is the payload — the same mechanism the remote
 * PoolParty variants weaponise, but entirely in-process and with documented APIs.
 *
 * This BOF does NOT implement the remote worker-factory injection (TP_IO/TP_ALPC/
 * TP_JOB/TP_DIRECT/TP_TIMER against another process) — that depends on
 * undocumented, version-sensitive internals and stays a reference-only catalog
 * pointer (pkg/bof/armory/catalog.go). See README.md rest-gaps.
 *
 * Windows-x64 only. AUTHORIZED RED-TEAM USE ONLY. Detection: README.md.
 */
#ifndef RACCOON_POOLEXEC_BOFDEFS_H
#define RACCOON_POOLEXEC_BOFDEFS_H

#ifdef _WIN32
#  define BEACON_IMPORT __declspec(dllimport)
#  define WINBOF_IMPORT __declspec(dllimport)
#else
#  define BEACON_IMPORT
#  define WINBOF_IMPORT
#endif

typedef unsigned long long u64;
typedef unsigned int       u32;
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

/* ---- Win32 types + imports (resolved as KERNEL32$Func by the COFF loader) - */
typedef void  *PVOID;
typedef void  *HANDLE;
typedef int    BOOL;
typedef unsigned long DWORD;

/* Opaque thread-pool handles (real definitions are internal to ntdll). */
typedef PVOID PTP_WORK;
typedef PVOID PTP_CALLBACK_INSTANCE;
typedef PVOID PTP_CALLBACK_ENVIRON;

/* Work callback prototype: void CALLBACK cb(PTP_CALLBACK_INSTANCE, PVOID, PTP_WORK) */
typedef void (*PTP_WORK_CALLBACK)(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_WORK work);

#define MEM_COMMIT_RESERVE      0x3000
#define PAGE_EXECUTE_READWRITE  0x40

WINBOF_IMPORT PTP_WORK KERNEL32$CreateThreadpoolWork(PTP_WORK_CALLBACK cb, PVOID ctx, PTP_CALLBACK_ENVIRON env);
WINBOF_IMPORT void     KERNEL32$SubmitThreadpoolWork(PTP_WORK work);
WINBOF_IMPORT void     KERNEL32$WaitForThreadpoolWorkCallbacks(PTP_WORK work, BOOL cancelPending);
WINBOF_IMPORT void     KERNEL32$CloseThreadpoolWork(PTP_WORK work);
WINBOF_IMPORT PVOID    KERNEL32$VirtualAlloc(PVOID addr, u64 size, DWORD type, DWORD protect);
WINBOF_IMPORT DWORD    KERNEL32$GetCurrentThreadId(void);
WINBOF_IMPORT DWORD    KERNEL32$GetLastError(void);

#endif /* RACCOON_POOLEXEC_BOFDEFS_H */
