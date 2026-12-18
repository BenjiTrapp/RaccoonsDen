/* bofdefs.h — Beacon Object File declarations for the Sprint 3 DLL-sideload
 * stager BOF. Shares the Raccoon's Den loader conventions (Win32 imports
 * resolved by the COFF loader as KERNEL32$Func; see bof-src/telemetry/bofdefs.h).
 *
 * Windows-only COFF: stages a signed host EXE next to a malicious DLL and
 * launches the host so the DLL search order sideloads the payload.
 *
 * AUTHORIZED RED-TEAM TOOLING. Documented detection lives in README.md.
 */
#ifndef RACCOON_SIDELOAD_BOFDEFS_H
#define RACCOON_SIDELOAD_BOFDEFS_H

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

/* ---- Win32 (resolved as KERNEL32$Func by the COFF loader) ---------------- */
typedef void *HANDLE;
typedef void *LPVOID;
typedef unsigned long DWORD;
typedef int           BOOL;
typedef unsigned short WORD;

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
    HANDLE hProcess;
    HANDLE hThread;
    DWORD  dwProcessId;
    DWORD  dwThreadId;
} PROCESS_INFORMATION;

#define CREATE_NO_WINDOW 0x08000000

WINBOF_IMPORT BOOL  KERNEL32$CreateDirectoryA(const char *path, void *sa);
WINBOF_IMPORT BOOL  KERNEL32$CopyFileA(const char *src, const char *dst, BOOL failIfExists);
WINBOF_IMPORT BOOL  KERNEL32$CreateProcessA(const char *app, char *cmd, void *pa, void *ta, BOOL inherit, DWORD flags, void *env, const char *dir, STARTUPINFOA *si, PROCESS_INFORMATION *pi);
WINBOF_IMPORT BOOL  KERNEL32$CloseHandle(HANDLE h);
WINBOF_IMPORT DWORD KERNEL32$GetLastError(void);

#define ERROR_ALREADY_EXISTS 183

#endif /* RACCOON_SIDELOAD_BOFDEFS_H */
