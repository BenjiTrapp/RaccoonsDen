/* bofdefs.h — Beacon Object File declarations for the Module T telemetry-blinding
 * BOFs (amsi-patch, etw-blind). Shares the Raccoon's Den loader conventions; see
 * bof-src/vncserver/bofdefs.h for the full symbol-resolution model.
 *
 * These BOFs are Windows-only in-process patchers: they must run inside the
 * target process to be effective, which is exactly why they are delivered as
 * COFF BOFs staged over the mesh rather than compiled into the Go implant.
 *
 * AUTHORIZED RED-TEAM TOOLING. Each technique here has a documented, high-fidelity
 * detection (see README.md → "Detection Engineering"). The point of shipping the
 * offensive BOF alongside the Sigma rule is to let the blue team validate the
 * detection against a real artifact.
 */
#ifndef RACCOON_TELEMETRY_BOFDEFS_H
#define RACCOON_TELEMETRY_BOFDEFS_H

#ifdef _WIN32
#  define BEACON_IMPORT __declspec(dllimport)
#  define WINBOF_IMPORT __declspec(dllimport)
#else
#  define BEACON_IMPORT
#  define WINBOF_IMPORT
#endif

typedef unsigned long long u64;
typedef unsigned int       u32;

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
typedef void *HMODULE;
typedef void *FARPROC;
typedef unsigned long DWORD;
typedef int BOOL;

WINBOF_IMPORT HMODULE KERNEL32$GetModuleHandleA(const char *name);
WINBOF_IMPORT HMODULE KERNEL32$LoadLibraryA(const char *name);
WINBOF_IMPORT FARPROC KERNEL32$GetProcAddress(HMODULE mod, const char *name);
WINBOF_IMPORT BOOL    KERNEL32$VirtualProtect(void *addr, u64 size, DWORD newProt, DWORD *oldProt);

#define PAGE_EXECUTE_READWRITE 0x40

static void t_memcpy(void *dst, const void *src, u64 n) {
    unsigned char *d = (unsigned char *)dst;
    const unsigned char *s = (const unsigned char *)src;
    while (n--) *d++ = *s++;
}

#endif /* RACCOON_TELEMETRY_BOFDEFS_H */
