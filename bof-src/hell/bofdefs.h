/* bofdefs.h — declarations for the ADV-3 indirect-syscall BOF (Hell's/Halo's Gate).
 *
 * NOTE: this BOF makes ZERO Win32 API imports. Module base is found by walking
 * the PEB, exports are resolved by parsing ntdll's EAT, and the actual work is
 * done through an indirect syscall. The only externals are the Beacon API. That
 * is the whole point of the technique — nothing in the import table reveals which
 * native calls are made.
 *
 * Windows-x64 only (Win64 syscall ABI + PE parsing). AUTHORIZED RED-TEAM USE ONLY.
 * Documented detection lives in README.md.
 */
#ifndef RACCOON_HELL_BOFDEFS_H
#define RACCOON_HELL_BOFDEFS_H

#ifdef _WIN32
#  define BEACON_IMPORT __declspec(dllimport)
#else
#  define BEACON_IMPORT
#endif

typedef unsigned long long u64;
typedef unsigned int       u32;
typedef unsigned short     u16;
typedef unsigned char      u8;
typedef long long          s64;
typedef int                s32;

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
BEACON_IMPORT void  BeaconPrintf(int type, const char *fmt, ...);

/* ---- NT syscall primitives ----------------------------------------------- */
/* MEM_* / PAGE_* used by the NtAllocate/NtFree self-test. */
#define MEM_COMMIT     0x00001000ULL
#define MEM_RESERVE    0x00002000ULL
#define MEM_RELEASE    0x00008000ULL
#define PAGE_READWRITE 0x00000004ULL
#define NT_CURRENT_PROCESS ((u64)-1)

/* The naked indirect-syscall trampoline (defined in hell.c module asm). It reads
 * the service number from g_ssn and jumps to the ntdll `syscall;ret` gadget in
 * g_gadget, leaving RCX/RDX/R8/R9 + stack args as the caller set them. Declared
 * with the maximum arity we use (6); extra args are ignored by shorter syscalls.
 * Returns the NTSTATUS the kernel leaves in EAX. */
extern long do_syscall(u64 a1, u64 a2, u64 a3, u64 a4, u64 a5, u64 a6);

/* Per-call inputs to do_syscall. Non-static so the module asm can bind them by
 * name; initialised non-zero so they land in .data (relocated) not .bss. */
extern u32 g_ssn;
extern u64 g_gadget;

#endif /* RACCOON_HELL_BOFDEFS_H */
