/* beacon.h — shared Beacon-API + Win32 declarations for BOF Designer templates.
 *
 * This header is dropped into the compile workspace next to your source.c, so a
 * designer BOF only needs:  #include "beacon.h"
 *
 * It declares the Cobalt-Strike Beacon API subset and the common Win32 imports as
 * MODULE$Func dynamic-function-resolution symbols (KERNEL32$…, ADVAPI32$…) that
 * the COFF loader resolves at runtime. Freestanding: no CRT, no windows.h.
 * x64 Windows target. Extend as your BOF needs more imports.
 */
#ifndef DESIGNER_BEACON_H
#define DESIGNER_BEACON_H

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
BEACON_IMPORT int   BeaconDataInt(datap *parser);
BEACON_IMPORT short BeaconDataShort(datap *parser);
BEACON_IMPORT int   BeaconDataLength(datap *parser);
BEACON_IMPORT void  BeaconOutput(int type, const char *data, int len);
BEACON_IMPORT void  BeaconPrintf(int type, const char *fmt, ...);

/* ---- Win32 / NT types ---------------------------------------------------- */
typedef void  *PVOID;
typedef void  *HANDLE;
typedef int    BOOL;
typedef long   NTSTATUS;
typedef unsigned long  DWORD;
typedef unsigned short WCHAR;

/* Memory / thread flags. */
#define MEM_COMMIT_RESERVE     0x3000
#define PAGE_READWRITE         0x04
#define PAGE_EXECUTE_READ      0x20
#define PAGE_EXECUTE_READWRITE 0x40
#define INFINITE               0xFFFFFFFF

/* Registry (ADVAPI32). */
#define HKEY_CURRENT_USER  ((PVOID)0x80000001)
#define HKEY_LOCAL_MACHINE ((PVOID)0x80000002)
#define KEY_READ           0x20019

/* Toolhelp32 (process enumeration). */
#define TH32CS_SNAPPROCESS 0x00000002
typedef struct {
    DWORD  dwSize;
    DWORD  cntUsage;
    DWORD  th32ProcessID;
    u64    th32DefaultHeapID;
    DWORD  th32ModuleID;
    DWORD  cntThreads;
    DWORD  th32ParentProcessID;
    long   pcPriClassBase;
    DWORD  dwFlags;
    char   szExeFile[260];
} PROCESSENTRY32;

/* ---- Common imports (extend as needed) ----------------------------------- */
WINBOF_IMPORT PVOID  KERNEL32$VirtualAlloc(PVOID addr, u64 size, DWORD type, DWORD protect);
WINBOF_IMPORT BOOL   KERNEL32$VirtualProtect(PVOID addr, u64 size, DWORD np, DWORD *old);
WINBOF_IMPORT HANDLE KERNEL32$CreateThread(PVOID sa, u64 stack, PVOID start, PVOID param, DWORD flags, DWORD *tid);
WINBOF_IMPORT DWORD  KERNEL32$WaitForSingleObject(HANDLE h, DWORD ms);
WINBOF_IMPORT BOOL   KERNEL32$CloseHandle(HANDLE h);
WINBOF_IMPORT DWORD  KERNEL32$GetLastError(void);
WINBOF_IMPORT HANDLE KERNEL32$CreateToolhelp32Snapshot(DWORD flags, DWORD pid);
WINBOF_IMPORT BOOL   KERNEL32$Process32First(HANDLE snap, PROCESSENTRY32 *pe);
WINBOF_IMPORT BOOL   KERNEL32$Process32Next(HANDLE snap, PROCESSENTRY32 *pe);

WINBOF_IMPORT long   ADVAPI32$RegOpenKeyExA(PVOID root, const char *sub, DWORD opt, DWORD sam, PVOID *out);
WINBOF_IMPORT long   ADVAPI32$RegQueryValueExA(PVOID key, const char *name, DWORD *res, DWORD *type, u8 *data, DWORD *len);
WINBOF_IMPORT long   ADVAPI32$RegCloseKey(PVOID key);

#endif /* DESIGNER_BEACON_H */
