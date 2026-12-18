/* bofdefs.h — Beacon Object File declarations for the Phantom DLL Hollowing BOF.
 *
 * Windows-only COFF. Imports are resolved by the Raccoon's Den COFF loader as
 * KERNEL32$Func / NTDLL$Func (see bof-src/telemetry/bofdefs.h for the loader
 * convention).
 *
 * AUTHORIZED RED-TEAM TOOLING. Rest-gaps + paired detection in README.md.
 */
#ifndef RACCOON_PHANTOM_BOFDEFS_H
#define RACCOON_PHANTOM_BOFDEFS_H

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
/* ⚠ AT MOST EIGHT VARIADIC ARGUMENTS. The loader's callback is
 * cbBeaconPrintf(typ, fmt, a1..a8) (pkg/bof/loader_windows.go) and
 * simpleFormat() returns 0 for anything beyond that — SILENTLY. A ninth
 * argument prints as 0 with no warning, which is how a diagnostic line here
 * came to report "0 wrong architecture (need machine 0x0)" while the check it
 * described was working correctly. Split the line instead. */
BEACON_IMPORT void  BeaconPrintf(int type, const char *fmt, ...);

/* ---- Win32 / NT types ---------------------------------------------------- */
typedef void      *HANDLE;
typedef void      *PVOID;
typedef int        NTSTATUS;
typedef unsigned long      ULONG;
typedef unsigned long long ULONG_PTR;
typedef unsigned long long SIZE_T;
typedef unsigned short     USHORT;
typedef unsigned short     WCHAR;
typedef int                BOOL;
typedef unsigned char      BOOLEAN;
typedef long long          LARGE_INTEGER;
typedef unsigned long      DWORD;
typedef unsigned long      ACCESS_MASK;

#define NT_SUCCESS(s) ((NTSTATUS)(s) >= 0)
#define NtCurrentProcess() ((HANDLE)(ULONG_PTR)-1)
#define INVALID_HANDLE_VALUE ((HANDLE)(ULONG_PTR)-1)

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    WCHAR *Buffer;
} UNICODE_STRING;

typedef struct {
    ULONG           Length;
    HANDLE          RootDirectory;
    UNICODE_STRING *ObjectName;
    ULONG           Attributes;
    PVOID           SecurityDescriptor;
    PVOID           SecurityQualityOfService;
} OBJECT_ATTRIBUTES;

/* FILETIME is two DWORDs, and it MATTERS that it is declared that way.
 *
 * THE BUG THIS COMMENT EXISTS FOR. The first version declared the three
 * timestamps as `u64`. That is the right SIZE — which is what the comment below
 * used to check for — but the wrong ALIGNMENT: an 8-byte member forces the
 * compiler to insert 4 bytes of padding after dwFileAttributes, which pushes
 * cFileName from its real offset 44 to 48. Every name was then read two wide
 * characters into the real string, so CreateFileW was handed paths that do not
 * exist. Measured on a real host: 301 of 302 System32 DLLs "could not be
 * opened", all with ERROR_FILE_NOT_FOUND (2), and the one that worked was a
 * coincidence.
 *
 * Nothing about that is visible in a COFF symbol dump or a compile. It needed a
 * run, and it needed the skip counters to be split by CAUSE — a single
 * "too small/unreadable" bucket hid it completely. */
typedef struct {
    DWORD dwLowDateTime;
    DWORD dwHighDateTime;
} FILETIME;

/* WIN32_FIND_DATAW — the whole structure has to match the real LAYOUT, not just
 * the real size, or FindNextFileW's output is read at the wrong offsets. */
typedef struct {
    DWORD    dwFileAttributes;
    FILETIME ftCreationTime;
    FILETIME ftLastAccessTime;
    FILETIME ftLastWriteTime;
    DWORD    nFileSizeHigh;
    DWORD    nFileSizeLow;
    DWORD    dwReserved0;
    DWORD    dwReserved1;
    WCHAR    cFileName[260];
    WCHAR    cAlternateFileName[14];
} WIN32_FIND_DATAW;

/* MEMORY_BASIC_INFORMATION — the structure that carries the one property this
 * whole technique exists to produce. Layout is x64; see the layout asserts at
 * the bottom of this header for why that is checked rather than trusted. */
typedef struct {
    PVOID     BaseAddress;
    PVOID     AllocationBase;
    DWORD     AllocationProtect;
    DWORD     __alignment1;
    SIZE_T    RegionSize;
    DWORD     State;
    DWORD     Protect;
    DWORD     Type;
    DWORD     __alignment2;
} MEMORY_BASIC_INFORMATION;

#define MEM_IMAGE   0x1000000
#define MEM_MAPPED  0x0040000
#define MEM_PRIVATE 0x0020000

/* ---- Constants ----------------------------------------------------------- */
#define GENERIC_READ   0x80000000UL
#define GENERIC_WRITE  0x40000000UL

#define FILE_SHARE_READ   0x1
#define FILE_SHARE_WRITE  0x2
#define FILE_SHARE_DELETE 0x4

#define OPEN_EXISTING          3
#define FILE_ATTRIBUTE_NORMAL  0x80
#define FILE_BEGIN             0

#define SEC_IMAGE          0x01000000UL
#define PAGE_READONLY      0x02
#define PAGE_READWRITE     0x04
#define PAGE_EXECUTE_READ  0x20
#define SECTION_ALL_ACCESS 0x000F001FUL
#define ViewShare 1

#define TRANSACTION_ALL_ACCESS 0x0073FFFFUL

#define MEM_COMMIT  0x1000
#define MEM_RESERVE 0x2000

/* ---- Imports the COFF loader resolves ------------------------------------ */
WINBOF_IMPORT HANDLE  __stdcall KERNEL32$CreateFileW(WCHAR *, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
WINBOF_IMPORT HANDLE  __stdcall KERNEL32$CreateFileTransactedW(WCHAR *, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE, HANDLE, PVOID, PVOID);
WINBOF_IMPORT BOOL    __stdcall KERNEL32$ReadFile(HANDLE, PVOID, DWORD, DWORD *, PVOID);
WINBOF_IMPORT BOOL    __stdcall KERNEL32$WriteFile(HANDLE, PVOID, DWORD, DWORD *, PVOID);
WINBOF_IMPORT DWORD   __stdcall KERNEL32$SetFilePointer(HANDLE, long, long *, DWORD);
WINBOF_IMPORT DWORD   __stdcall KERNEL32$GetFileSize(HANDLE, DWORD *);
WINBOF_IMPORT BOOL    __stdcall KERNEL32$CloseHandle(HANDLE);
WINBOF_IMPORT HANDLE  __stdcall KERNEL32$FindFirstFileW(WCHAR *, WIN32_FIND_DATAW *);
WINBOF_IMPORT BOOL    __stdcall KERNEL32$FindNextFileW(HANDLE, WIN32_FIND_DATAW *);
WINBOF_IMPORT BOOL    __stdcall KERNEL32$FindClose(HANDLE);
WINBOF_IMPORT u32     __stdcall KERNEL32$GetSystemDirectoryW(WCHAR *, u32);
WINBOF_IMPORT HANDLE  __stdcall KERNEL32$GetModuleHandleW(WCHAR *);
WINBOF_IMPORT BOOL    __stdcall KERNEL32$VirtualProtect(PVOID, SIZE_T, DWORD, DWORD *);
WINBOF_IMPORT SIZE_T  __stdcall KERNEL32$VirtualQuery(PVOID, PVOID, SIZE_T);
WINBOF_IMPORT HANDLE  __stdcall KERNEL32$CreateThread(PVOID, SIZE_T, PVOID, PVOID, DWORD, DWORD *);
WINBOF_IMPORT HANDLE  __stdcall KERNEL32$GetProcessHeap(void);
WINBOF_IMPORT PVOID   __stdcall KERNEL32$HeapAlloc(HANDLE, DWORD, SIZE_T);
WINBOF_IMPORT BOOL    __stdcall KERNEL32$HeapFree(HANDLE, DWORD, PVOID);
WINBOF_IMPORT DWORD   __stdcall KERNEL32$GetLastError(void);

WINBOF_IMPORT NTSTATUS __stdcall NTDLL$NtCreateSection(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES *, LARGE_INTEGER *, ULONG, ULONG, HANDLE);
WINBOF_IMPORT NTSTATUS __stdcall NTDLL$NtMapViewOfSection(HANDLE, HANDLE, PVOID *, ULONG_PTR, SIZE_T, LARGE_INTEGER *, SIZE_T *, ULONG, ULONG, ULONG);
WINBOF_IMPORT NTSTATUS __stdcall NTDLL$NtUnmapViewOfSection(HANDLE, PVOID);
WINBOF_IMPORT NTSTATUS __stdcall NTDLL$NtCreateTransaction(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES *, PVOID, HANDLE, ULONG, ULONG, ULONG, LARGE_INTEGER *, UNICODE_STRING *);
WINBOF_IMPORT NTSTATUS __stdcall NTDLL$NtClose(HANDLE);

/* ---- layout asserts ------------------------------------------------------
 * These are compile-time and they are load-bearing. The struct-layout bug they
 * pin produced 301 silent ERROR_FILE_NOT_FOUND failures on a real host and is
 * invisible to a symbol dump, a compile and every synthetic test — so it is
 * pinned where it cannot come back rather than in a comment asking the next
 * person to be careful. */
#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(FILETIME) == 8,
    "FILETIME must be two DWORDs (8 bytes, 4-byte aligned) — a u64 forces 8-byte "
    "alignment and silently shifts every later member");
_Static_assert(__builtin_offsetof(WIN32_FIND_DATAW, ftCreationTime) == 4,
    "WIN32_FIND_DATAW.ftCreationTime must be at offset 4");
_Static_assert(__builtin_offsetof(WIN32_FIND_DATAW, nFileSizeHigh) == 28,
    "WIN32_FIND_DATAW.nFileSizeHigh must be at offset 28");
_Static_assert(sizeof(MEMORY_BASIC_INFORMATION) == 48,
    "MEMORY_BASIC_INFORMATION must be 48 bytes on x64 — a wrong size makes "
    "VirtualQuery report the wrong fields and the MEM_IMAGE self-proof meaningless");
_Static_assert(__builtin_offsetof(MEMORY_BASIC_INFORMATION, Type) == 40,
    "MEMORY_BASIC_INFORMATION.Type must be at offset 40");
_Static_assert(__builtin_offsetof(WIN32_FIND_DATAW, cFileName) == 44,
    "WIN32_FIND_DATAW.cFileName must be at offset 44 — if it is not, every file "
    "name FindNextFileW returns is read at the wrong offset and every path is wrong");
#endif

#endif /* RACCOON_PHANTOM_BOFDEFS_H */
