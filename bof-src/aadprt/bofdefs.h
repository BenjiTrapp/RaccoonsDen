/* bofdefs.h — portable Beacon Object File (BOF) declarations for the
 * Raccoon's Den in-memory loader (pkg/bof).
 *
 * Two symbol-resolution models are supported by the loader:
 *
 *   Windows (COFF): external symbols must be __declspec(dllimport) so the
 *   compiler emits an __imp_<name> reference. The loader resolves:
 *     - __imp_Beacon*            -> its internal Beacon API callbacks
 *     - __imp_<LIB>$<Func>       -> LoadLibraryA("<LIB>") + GetProcAddress("Func")
 *   So Win32 APIs are declared with a  LIB$Func  identifier (e.g. WS2_32$socket).
 *
 *   Linux (ELF): undefined globals are resolved against the Beacon API table
 *   first, then dlsym(RTLD_DEFAULT, name) — i.e. libc and anything already
 *   loaded in the rascal. Plain externs are therefore enough; libraries that
 *   are NOT loaded (X11) must be dlopen()'d by the BOF at runtime.
 *
 * Keep everything in a single translation unit: the loader maps ONE object
 * file and only resolves undefined externals (Beacon API / DLL$Func / libc).
 */
#ifndef RACCOON_BOFDEFS_H
#define RACCOON_BOFDEFS_H

#ifdef _WIN32
#  define BEACON_IMPORT __declspec(dllimport)
#  define WINBOF_IMPORT __declspec(dllimport)
#else
#  define BEACON_IMPORT
#  define WINBOF_IMPORT
#endif

/* ---- Beacon API (subset used by this BOF) ------------------------------- */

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
BEACON_IMPORT int   BeaconDataLength(datap *parser);
BEACON_IMPORT char *BeaconDataExtract(datap *parser, int *size);
BEACON_IMPORT void  BeaconPrintf(int type, const char *fmt, ...);
BEACON_IMPORT void  BeaconOutput(int type, const char *data, int len);

/* ---- freestanding helpers (no CRT dependency) --------------------------- */

static void b_memset(void *dst, int c, unsigned long n) {
    unsigned char *d = (unsigned char *)dst;
    while (n--) *d++ = (unsigned char)c;
}
static void b_memcpy(void *dst, const void *src, unsigned long n) {
    unsigned char *d = (unsigned char *)dst;
    const unsigned char *s = (const unsigned char *)src;
    while (n--) *d++ = *s++;
}
static unsigned long b_strlen(const char *s) {
    const char *p = s;
    while (*p) p++;
    return (unsigned long)(p - s);
}
/* Ports are passed as decimal strings (packed via Extract, avoiding the
 * loader's length-prefixed-vs-bare Int() ambiguity). */
static int b_atoi(const char *s) {
    int v = 0;
    if (!s) return 0;
    while (*s >= '0' && *s <= '9') { v = v * 10 + (*s - '0'); s++; }
    return v;
}

/* Big-endian (network order) readers/writers for the RFB wire protocol. */
static unsigned short rd_be16(const unsigned char *p) {
    return (unsigned short)((p[0] << 8) | p[1]);
}
static unsigned int rd_be32(const unsigned char *p) {
    return ((unsigned int)p[0] << 24) | ((unsigned int)p[1] << 16) |
           ((unsigned int)p[2] << 8) | (unsigned int)p[3];
}
static void wr_be16(unsigned char *p, unsigned short v) {
    p[0] = (unsigned char)(v >> 8);
    p[1] = (unsigned char)(v & 0xff);
}
static void wr_be32(unsigned char *p, unsigned int v) {
    p[0] = (unsigned char)(v >> 24);
    p[1] = (unsigned char)(v >> 16);
    p[2] = (unsigned char)(v >> 8);
    p[3] = (unsigned char)(v & 0xff);
}

#endif /* RACCOON_BOFDEFS_H */
