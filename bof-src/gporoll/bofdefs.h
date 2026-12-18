/* bofdefs.h — Beacon Object File declarations for the GPO/policy-rollout BOF.
 *
 * Shares the loader conventions used across bof-src/ (see bof-src/ppid/bofdefs.h
 * and bof-src/sleepmask/bofdefs.h): Win32 imports are resolved by the COFF loader
 * as MODULE$Func externals; the object is freestanding (no libc).
 *
 * Windows-only: applies Group-Policy administrative-template settings by writing
 * their backing registry values under HKLM, so only a COFF x64 object is built.
 *
 * AUTHORIZED RED-TEAM TOOLING. Documented detection lives in README.md.
 */
#ifndef GPO_ROLL_BOFDEFS_H
#define GPO_ROLL_BOFDEFS_H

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

/* ---- Win32 (resolved as MODULE$Func by the COFF loader) ------------------ */
typedef void          *HANDLE;
typedef HANDLE         HKEY;
typedef unsigned long  DWORD;
typedef DWORD         *LPDWORD;
typedef int            LONG;      /* Win32 LONG is a 32-bit signed int */
typedef DWORD          REGSAM;
typedef unsigned long long ULONG_PTR;

/* Predefined root keys. HKLM backs machine-policy (administrative-template)
 * settings under \SOFTWARE\Policies; HKCU backs the per-user policy hive. */
#define HKEY_CURRENT_USER  ((HKEY)(ULONG_PTR)0x80000001)
#define HKEY_LOCAL_MACHINE ((HKEY)(ULONG_PTR)0x80000002)

/* Access rights. KEY_WOW64_64KEY forces the 64-bit view so a WOW64 host still
 * targets the real policy hive (the loader runs x64, but be explicit). */
#define KEY_QUERY_VALUE        0x0001
#define KEY_SET_VALUE          0x0002
#define KEY_CREATE_SUB_KEY     0x0004
#define KEY_WOW64_64KEY        0x0100
#define KEY_WRITE              (KEY_SET_VALUE | KEY_CREATE_SUB_KEY)

/* Value types / options / status. */
#define REG_SZ                   1
#define REG_EXPAND_SZ            2
#define REG_DWORD                4
#define REG_OPTION_NON_VOLATILE  0
#define ERROR_SUCCESS            0
#define ERROR_FILE_NOT_FOUND     2
#define ERROR_ACCESS_DENIED      5
#define ERROR_MORE_DATA          234

WINBOF_IMPORT LONG ADVAPI32$RegCreateKeyExA(HKEY hKey, const char *subKey, DWORD reserved,
        char *cls, DWORD options, REGSAM sam, void *sa, HKEY *result, DWORD *disposition);
WINBOF_IMPORT LONG ADVAPI32$RegOpenKeyExA(HKEY hKey, const char *subKey, DWORD options,
        REGSAM sam, HKEY *result);
WINBOF_IMPORT LONG ADVAPI32$RegSetValueExA(HKEY hKey, const char *name, DWORD reserved,
        DWORD type, const u8 *data, DWORD cb);
WINBOF_IMPORT LONG ADVAPI32$RegQueryValueExA(HKEY hKey, const char *name, DWORD *reserved,
        DWORD *type, u8 *data, DWORD *cb);
WINBOF_IMPORT LONG ADVAPI32$RegDeleteValueA(HKEY hKey, const char *name);
WINBOF_IMPORT LONG ADVAPI32$RegCloseKey(HKEY hKey);

#endif /* GPO_ROLL_BOFDEFS_H */
