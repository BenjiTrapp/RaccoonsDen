/* bofdefs.h — ADV-1 sleep-mask BOF (Ekko-style region masking).
 *
 * Masks a caller-supplied memory region during a sleep window: flip it RW,
 * RC4-encrypt it in place (ADVAPI32$SystemFunction032 — the classic Ekko cipher),
 * sleep, decrypt, flip it back RX. The mask cycle runs on a Windows timer-queue
 * WORKER thread (RtlCreateTimerQueue / CreateTimerQueueTimer) while the calling
 * thread is parked in ntdll!NtWaitForSingleObject on an event — so during the
 * sleep no thread is executing inside the masked region and the region's bytes
 * are ciphertext, not a scannable payload.
 *
 * HONEST SCOPE (see README.md): this masks ONLY the region the operator passes
 * in (the beacon/loader's own allocated payload region), or — in the default
 * self-test mode — a region this BOF allocates itself. It does NOT and cannot
 * mask the host process's other memory: for a pure-Go implant the Go runtime
 * image, goroutine stacks and heap stay RX-mapped and are untouched. The full
 * Ekko RtlCaptureContext/NtContinue ROP chain that also masks the *calling
 * thread's* stack is a documented rest-gap; this BOF implements the timer-queue
 * region-mask core, not the thread-stack ROP.
 *
 * Windows-x64 only. AUTHORIZED RED-TEAM USE ONLY. Detection: README.md +
 * detection/sigma/sleep_mask_page_flip.yml.
 */
#ifndef RACCOON_SLEEPMASK_BOFDEFS_H
#define RACCOON_SLEEPMASK_BOFDEFS_H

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
BEACON_IMPORT int   BeaconDataInt(datap *parser);
BEACON_IMPORT char *BeaconDataExtract(datap *parser, int *size);
BEACON_IMPORT void  BeaconPrintf(int type, const char *fmt, ...);

/* ---- Win32 types + imports (resolved as DLL$Func by the COFF loader) ------ */
typedef void         *PVOID;
typedef void         *HANDLE;
typedef void        **PHANDLE;
typedef int           BOOL;
typedef unsigned char BOOLEAN;
typedef unsigned long DWORD;
typedef unsigned long *PDWORD;
typedef long          NTSTATUS;

/* Timer-queue worker callback: void CALLBACK cb(PVOID param, BOOLEAN fired) */
typedef void (*WAITORTIMERCALLBACK)(PVOID param, BOOLEAN timerOrWaitFired);

#define MEM_COMMIT_RESERVE      0x3000
#define MEM_RELEASE             0x8000
#define PAGE_READWRITE          0x04
#define PAGE_EXECUTE_READ       0x20
#define PAGE_EXECUTE_READWRITE  0x40
#define WT_EXECUTEONLYONCE      0x00000008
#define WAIT_INFINITE           0xFFFFFFFF

/* SystemFunction032 in-place RC4: NTSTATUS SystemFunction032(ustring *data,
 * const ustring *key). Symmetric — the same call encrypts and decrypts. */
typedef struct {
    DWORD Length;
    DWORD MaximumLength;
    PVOID Buffer;
} USTRING;

WINBOF_IMPORT PVOID    KERNEL32$VirtualAlloc(PVOID addr, u64 size, DWORD type, DWORD protect);
WINBOF_IMPORT BOOL     KERNEL32$VirtualFree(PVOID addr, u64 size, DWORD type);
WINBOF_IMPORT BOOL     KERNEL32$VirtualProtect(PVOID addr, u64 size, DWORD newProtect, PDWORD oldProtect);
WINBOF_IMPORT HANDLE   KERNEL32$CreateTimerQueue(void);
WINBOF_IMPORT BOOL     KERNEL32$CreateTimerQueueTimer(PHANDLE timer, HANDLE queue, WAITORTIMERCALLBACK cb, PVOID param, DWORD due, DWORD period, DWORD flags);
WINBOF_IMPORT BOOL     KERNEL32$DeleteTimerQueueEx(HANDLE queue, HANDLE completionEvent);
WINBOF_IMPORT HANDLE   KERNEL32$CreateEventA(PVOID attrs, BOOL manualReset, BOOL initialState, const char *name);
WINBOF_IMPORT BOOL     KERNEL32$SetEvent(HANDLE ev);
WINBOF_IMPORT DWORD    KERNEL32$WaitForSingleObject(HANDLE h, DWORD ms);
WINBOF_IMPORT BOOL     KERNEL32$CloseHandle(HANDLE h);
WINBOF_IMPORT void     KERNEL32$Sleep(DWORD ms);
WINBOF_IMPORT DWORD    KERNEL32$GetTickCount(void);
WINBOF_IMPORT DWORD    KERNEL32$GetCurrentThreadId(void);
WINBOF_IMPORT DWORD    KERNEL32$GetLastError(void);
WINBOF_IMPORT NTSTATUS ADVAPI32$SystemFunction032(USTRING *data, USTRING *key);

#endif /* RACCOON_SLEEPMASK_BOFDEFS_H */
