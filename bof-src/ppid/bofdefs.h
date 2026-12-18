/* bofdefs.h — Beacon Object File declarations for the Sprint 3 PPID-spoofing BOF.
 * Shares the Raccoon's Den loader conventions; see bof-src/telemetry/bofdefs.h
 * and bof-src/vncserver/bofdefs.h for the full symbol-resolution model (Win32
 * imports are resolved by the COFF loader as KERNEL32$Func).
 *
 * Windows-only: spoofing a process's parent uses the Win32 process-creation
 * attribute list, so only a COFF x64 object is produced.
 *
 * AUTHORIZED RED-TEAM TOOLING. Documented detection lives in README.md.
 */
#ifndef RACCOON_PPID_BOFDEFS_H
#define RACCOON_PPID_BOFDEFS_H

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
typedef void *HANDLE;
typedef void *LPVOID;
typedef void *PVOID;
typedef unsigned long DWORD;
typedef DWORD        *LPDWORD;
typedef int           BOOL;
typedef unsigned short WORD;
typedef unsigned long long SIZE_T;
typedef unsigned long long ULONG_PTR;

typedef struct {
    DWORD  cb;
    char  *lpReserved;
    char  *lpDesktop;
    char  *lpTitle;
    DWORD  dwX;
    DWORD  dwY;
    DWORD  dwXSize;
    DWORD  dwYSize;
    DWORD  dwXCountChars;
    DWORD  dwYCountChars;
    DWORD  dwFillAttribute;
    DWORD  dwFlags;
    WORD   wShowWindow;
    WORD   cbReserved2;
    u8    *lpReserved2;
    HANDLE hStdInput;
    HANDLE hStdOutput;
    HANDLE hStdError;
} STARTUPINFOA;

typedef struct {
    STARTUPINFOA StartupInfo;
    void        *lpAttributeList; /* LPPROC_THREAD_ATTRIBUTE_LIST */
} STARTUPINFOEXA;

typedef struct {
    HANDLE hProcess;
    HANDLE hThread;
    DWORD  dwProcessId;
    DWORD  dwThreadId;
} PROCESS_INFORMATION;

/* CreateProcess flags / attributes */
#define EXTENDED_STARTUPINFO_PRESENT      0x00080000
#define CREATE_NO_WINDOW                  0x08000000
#define PROC_THREAD_ATTRIBUTE_PARENT_PROCESS 0x00020000
/* OpenProcess: PROCESS_CREATE_PROCESS is required to reparent onto a target */
#define PROCESS_CREATE_PROCESS 0x0080
/* Heap */
#define HEAP_ZERO_MEMORY 0x00000008

WINBOF_IMPORT HANDLE KERNEL32$OpenProcess(DWORD access, BOOL inherit, DWORD pid);
WINBOF_IMPORT BOOL   KERNEL32$InitializeProcThreadAttributeList(void *list, DWORD count, DWORD flags, SIZE_T *size);
WINBOF_IMPORT BOOL   KERNEL32$UpdateProcThreadAttribute(void *list, DWORD flags, ULONG_PTR attr, void *value, SIZE_T size, void *prev, SIZE_T *ret);
WINBOF_IMPORT void   KERNEL32$DeleteProcThreadAttributeList(void *list);
WINBOF_IMPORT BOOL   KERNEL32$CreateProcessA(const char *app, char *cmd, void *pa, void *ta, BOOL inherit, DWORD flags, void *env, const char *dir, STARTUPINFOEXA *si, PROCESS_INFORMATION *pi);
WINBOF_IMPORT BOOL   KERNEL32$CloseHandle(HANDLE h);
WINBOF_IMPORT DWORD  KERNEL32$GetLastError(void);
WINBOF_IMPORT HANDLE KERNEL32$GetProcessHeap(void);
WINBOF_IMPORT LPVOID KERNEL32$HeapAlloc(HANDLE heap, DWORD flags, SIZE_T bytes);
WINBOF_IMPORT BOOL   KERNEL32$HeapFree(HANDLE heap, DWORD flags, LPVOID mem);

#endif /* RACCOON_PPID_BOFDEFS_H */
