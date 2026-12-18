/* bofdefs.h — Beacon Object File declarations for the Sprint 3 argv-scrubbing BOF.
 * Shares the Raccoon's Den loader conventions (Win32 imports resolved by the
 * COFF loader as KERNEL32$Func; see bof-src/telemetry/bofdefs.h).
 *
 * Windows-only COFF: this BOF rewrites the current process's PEB command line.
 * The Linux /proc/self/cmdline variant is a documented rest-gap (README.md) —
 * it would ship as an ELF BOF and needs the host's argv location, which the
 * loader does not currently pass.
 *
 * AUTHORIZED RED-TEAM TOOLING. Documented detection lives in README.md.
 */
#ifndef RACCOON_ARGVSCRUB_BOFDEFS_H
#define RACCOON_ARGVSCRUB_BOFDEFS_H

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

/* ---- Win32 / NT structures ----------------------------------------------- */
typedef void *PVOID;
typedef unsigned short USHORT;
typedef unsigned short WCHAR;

/* UNICODE_STRING (x64: 2 + 2 + 4 pad + 8) */
typedef struct {
    USHORT Length;        /* bytes, excluding terminator */
    USHORT MaximumLength; /* bytes of the backing buffer */
    WCHAR *Buffer;
} UNICODE_STRING;

/* Offsets within the x64 PEB / RTL_USER_PROCESS_PARAMETERS. */
#define PEB_PROCESS_PARAMETERS_OFF 0x20
#define RTLUPP_IMAGEPATHNAME_OFF   0x60
#define RTLUPP_COMMANDLINE_OFF     0x70

#endif /* RACCOON_ARGVSCRUB_BOFDEFS_H */
