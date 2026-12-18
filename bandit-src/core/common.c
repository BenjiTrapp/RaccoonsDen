/*
 * common.c — freestanding memory/string helpers and the ror13 hashers.
 *
 * memcpy/memset/memcmp are defined under their real names as well as the b_*
 * names: clang emits calls to the libc symbols for struct assignment and array
 * initialisation even under -ffreestanding -fno-builtin, and with no CRT in the
 * link those calls have to resolve to something.
 *
 * ror13 and ror13_mod are carried over unchanged from stub-src/shellcode/stub.c,
 * where the resolver they feed was runtime-verified against GetModuleHandle and
 * GetProcAddress on Windows 11 (see stub-src/shellcode/README.md).
 */
#include "bandit.h"

void *b_memcpy(void *d, const void *s, u64 n) {
    u8 *dd = (u8 *)d;
    const u8 *ss = (const u8 *)s;
    u64 i;
    for (i = 0; i < n; i++) dd[i] = ss[i];
    return d;
}

void *b_memset(void *d, int c, u64 n) {
    u8 *dd = (u8 *)d;
    u64 i;
    for (i = 0; i < n; i++) dd[i] = (u8)c;
    return d;
}

int b_memcmp(const void *a, const void *b, u64 n) {
    const u8 *x = (const u8 *)a;
    const u8 *y = (const u8 *)b;
    u64 i;
    for (i = 0; i < n; i++) {
        if (x[i] != y[i]) return (int)x[i] - (int)y[i];
    }
    return 0;
}

u64 b_strlen(const char *s) {
    u64 n = 0;
    while (s[n]) n++;
    return n;
}

/* Compiler-emitted aliases.
 *
 * These exist for the freestanding link only, and they are a trap worth naming:
 * at -O1 and above clang RECOGNISES b_memcpy's byte loop as memcpy and replaces
 * it with a call to memcpy — which is this alias — which calls b_memcpy. The
 * host harness hung forever on the first RFC 8439 vector because of exactly
 * that. The blob build is safe because it passes -fno-builtin, but the harness
 * links against a real libc and must not define these at all. */
#ifndef BANDIT_HOSTTEST
void *memcpy(void *d, const void *s, u64 n) { return b_memcpy(d, s, n); }
void *memset(void *d, int c, u64 n) { return b_memset(d, c, n); }
int memcmp(const void *a, const void *b, u64 n) { return b_memcmp(a, b, n); }
#endif

static u8 upcase(u8 c) { return (c >= 'a' && c <= 'z') ? (u8)(c - 0x20) : c; }

u32 ror13(const char *s) {
    u32 h = 0;
    while (*s) {
        h = (h >> 13) | (h << 19);
        h += (u8)*s++;
    }
    return h;
}

u32 ror13_mod(const char *s) {
    u32 h = 0;
    while (*s) {
        h = (h >> 13) | (h << 19);
        h += upcase((u8)*s++);
    }
    return h;
}
