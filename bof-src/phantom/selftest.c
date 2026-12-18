/* selftest.c — exercises phantom_select.h natively, against REAL PE files.
 *
 * WHY THIS EXISTS. A BOF that compiles is not a BOF that works, and the site
 * selector is the one piece here whose failure is silent: a payload written
 * where a relocation points is corrupted by the loader, and the only symptom is
 * a crash at a plausible address. Nothing about that is visible in a COFF
 * symbol dump, so the selector is compiled for the HOST and run.
 *
 * It takes PE files on argv — build.sh/selftest.sh generate a real Windows DLL
 * with zig so the suite needs no Microsoft binary (one is not ours to
 * redistribute, and a test that needs a download is a test that fails offline).
 * It also runs three synthetic cases that no real DLL conveniently contains:
 * a .text full of relocations, a data directory sitting in the middle of the
 * only free window, and a payload larger than .text.
 *
 *   cc -O2 -o selftest selftest.c && ./selftest sample.dll [...]
 *
 * Exit 0 = every assertion held.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "phantom_select.h"

static int failures = 0;

#define CHECK(cond, msg, ...)                                            \
    do {                                                                 \
        if (!(cond)) {                                                   \
            printf("    [FAIL] " msg "\n", ##__VA_ARGS__);               \
            failures++;                                                  \
        }                                                                \
    } while (0)

/* ------------------------------------------------------------------------- */
/* A PE built by hand, so every relocation and directory is known.           */
/* Mirrors the approach in pkg/pegraph/pe_test.go: a real DLL has no          */
/* convenient corner cases, a synthetic one has exactly the ones we want.    */
/* ------------------------------------------------------------------------- */

#define FIX_LFANEW   0x40
#define FIX_OPTOFF   (FIX_LFANEW + 24)
#define FIX_OPTSIZE  0xF0
#define FIX_SECOFF   (FIX_OPTOFF + FIX_OPTSIZE)
#define FIX_HDRSIZE  0x400
#define FIX_TEXTRAW  0x400
#define FIX_TEXTRVA  0x1000
#define FIX_TEXTSIZE 0x1000
#define FIX_RELRAW   (FIX_TEXTRAW + FIX_TEXTSIZE)
#define FIX_RELRVA   0x3000
#define FIX_RELSIZE  0x200
#define FIX_TOTAL    (FIX_RELRAW + FIX_RELSIZE)

static void wr16(ps_u8 *p, ps_u16 v) { p[0] = (ps_u8)(v & 0xFF); p[1] = (ps_u8)(v >> 8); }
static void wr32(ps_u8 *p, ps_u32 v) {
    p[0] = (ps_u8)(v & 0xFF); p[1] = (ps_u8)((v >> 8) & 0xFF);
    p[2] = (ps_u8)((v >> 16) & 0xFF); p[3] = (ps_u8)((v >> 24) & 0xFF);
}

/* build_fixture produces a PE32+ DLL with:
 *   .text at RVA 0x1000, 0x1000 bytes, raw at 0x400
 *   .reloc at RVA 0x3000 carrying `nrelocs` DIR64 entries starting at
 *   .text + reloc_from, spaced `stride` bytes apart
 *   optionally one data directory (index `dir_index`) at .text + dir_at
 */
static ps_u8 *build_fixture(ps_u32 nrelocs, ps_u32 reloc_from, ps_u32 stride,
                            int dir_index, ps_u32 dir_at, ps_u32 dir_size,
                            ps_u32 *out_len)
{
    ps_u8 *b = (ps_u8 *)calloc(1, FIX_TOTAL);
    if (!b) { printf("oom\n"); exit(2); }

    wr16(b, 0x5A4D);
    wr32(b + 0x3C, FIX_LFANEW);
    wr32(b + FIX_LFANEW, 0x00004550);
    wr16(b + FIX_LFANEW + 4, 0x8664);          /* machine amd64            */
    wr16(b + FIX_LFANEW + 6, 2);               /* 2 sections               */
    wr16(b + FIX_LFANEW + 20, FIX_OPTSIZE);    /* SizeOfOptionalHeader     */
    wr16(b + FIX_LFANEW + 22, 0x2000);         /* IMAGE_FILE_DLL           */

    wr16(b + FIX_OPTOFF, 0x20B);               /* PE32+                    */
    wr32(b + FIX_OPTOFF + 56, 0x4000);         /* SizeOfImage              */
    wr32(b + FIX_OPTOFF + 60, FIX_HDRSIZE);    /* SizeOfHeaders            */
    wr32(b + FIX_OPTOFF + 108, 16);            /* NumberOfRvaAndSizes      */
    /* DataDirectory[5] = base relocations */
    wr32(b + FIX_OPTOFF + 112 + 5 * 8, FIX_RELRVA);
    wr32(b + FIX_OPTOFF + 112 + 5 * 8 + 4, FIX_RELSIZE);
    if (dir_index >= 0) {
        wr32(b + FIX_OPTOFF + 112 + dir_index * 8, FIX_TEXTRVA + dir_at);
        wr32(b + FIX_OPTOFF + 112 + dir_index * 8 + 4, dir_size);
    }

    /* .text */
    memcpy(b + FIX_SECOFF, ".text\0\0\0", 8);
    wr32(b + FIX_SECOFF + 8, FIX_TEXTSIZE);
    wr32(b + FIX_SECOFF + 12, FIX_TEXTRVA);
    wr32(b + FIX_SECOFF + 16, FIX_TEXTSIZE);
    wr32(b + FIX_SECOFF + 20, FIX_TEXTRAW);
    /* .reloc */
    memcpy(b + FIX_SECOFF + 40, ".reloc\0\0", 8);
    wr32(b + FIX_SECOFF + 40 + 8, FIX_RELSIZE);
    wr32(b + FIX_SECOFF + 40 + 12, FIX_RELRVA);
    wr32(b + FIX_SECOFF + 40 + 16, FIX_RELSIZE);
    wr32(b + FIX_SECOFF + 40 + 20, FIX_RELRAW);

    /* One relocation block covering .text. */
    if (nrelocs) {
        ps_u32 blk_size = 8 + nrelocs * 2;
        if (blk_size > FIX_RELSIZE) { printf("fixture: reloc block overflow\n"); exit(2); }
        wr32(b + FIX_RELRAW, FIX_TEXTRVA);
        wr32(b + FIX_RELRAW + 4, blk_size);
        for (ps_u32 i = 0; i < nrelocs; i++) {
            ps_u32 off = reloc_from + i * stride;
            if (off > 0x0FFF) break;
            wr16(b + FIX_RELRAW + 8 + i * 2, (ps_u16)((10u << 12) | off)); /* DIR64 */
        }
    }
    *out_len = FIX_TOTAL;
    return b;
}

static void test_clean_pe(void)
{
    printf("  synthetic: no relocations in .text\n");
    ps_u32 len; ps_u8 *b = build_fixture(0, 0, 0, -1, 0, 0, &len);
    ps_site s; int rc = ps_select(b, len, 256, 16, &s);
    CHECK(rc == PS_OK, "expected PS_OK, got %d (%s)", rc, ps_strerror(rc));
    CHECK(s.is_pe32plus == 1, "PE32+ not detected");
    CHECK(s.machine == 0x8664, "machine = 0x%x", s.machine);
    CHECK(s.text_rva == FIX_TEXTRVA, "text_rva = 0x%x", s.text_rva);
    CHECK(s.reloc_targets == 0, "reloc_targets = %u, want 0", s.reloc_targets);
    /* With nothing blocked the first aligned window wins. */
    CHECK(s.delta == 0, "delta = 0x%x, want 0", s.delta);
    CHECK(s.rva == FIX_TEXTRVA, "rva = 0x%x", s.rva);
    CHECK(s.file_off == FIX_TEXTRAW, "file_off = 0x%x", s.file_off);
    free(b);
}

/* THE test: a relocation must push the site past it. This is the assertion that
 * would have caught a selector that ignores the relocation directory — which is
 * the single most likely way to get this wrong, because the payload still
 * "works" in a debugger with relocations disabled. */
static void test_relocations_push_the_site(void)
{
    printf("  synthetic: relocations at the start of .text must be avoided\n");
    /* 64 DIR64 relocations, 8 bytes apart, starting at .text+0: they poison
     * .text[0 .. 0x208). A 256-byte payload must land at or after that. */
    ps_u32 len; ps_u8 *b = build_fixture(64, 0, 8, -1, 0, 0, &len);
    ps_site s; int rc = ps_select(b, len, 256, 16, &s);
    CHECK(rc == PS_OK, "expected PS_OK, got %d (%s)", rc, ps_strerror(rc));
    CHECK(s.reloc_targets == 64, "reloc_targets = %u, want 64", s.reloc_targets);
    CHECK(s.delta >= 0x200, "delta = 0x%x — the site is INSIDE the relocated "
          "range, so the loader would patch the payload", s.delta);
    CHECK(s.delta % 16 == 0, "delta = 0x%x is not 16-aligned", s.delta);
    CHECK(s.file_off == FIX_TEXTRAW + s.delta, "file_off/delta disagree");
    CHECK(s.rva == FIX_TEXTRVA + s.delta, "rva/delta disagree");
    free(b);
}

static void test_absolute_padding_entries_are_ignored(void)
{
    printf("  synthetic: IMAGE_REL_BASED_ABSOLUTE padding must not block\n");
    /* Type 0 entries are padding and relocate nothing. A selector that treats
     * them as targets rejects perfectly good windows — and real DLLs are full
     * of them, so this one matters in practice. */
    ps_u32 len; ps_u8 *b = build_fixture(0, 0, 0, -1, 0, 0, &len);
    ps_u32 blk_size = 8 + 64 * 2;
    wr32(b + FIX_RELRAW, FIX_TEXTRVA);
    wr32(b + FIX_RELRAW + 4, blk_size);
    for (ps_u32 i = 0; i < 64; i++)
        wr16(b + FIX_RELRAW + 8 + i * 2, (ps_u16)((0u << 12) | (i * 8))); /* ABSOLUTE */
    ps_site s; int rc = ps_select(b, len, 256, 16, &s);
    CHECK(rc == PS_OK, "expected PS_OK, got %d (%s)", rc, ps_strerror(rc));
    CHECK(s.reloc_targets == 0, "reloc_targets = %u — padding entries were "
          "counted as relocation targets", s.reloc_targets);
    CHECK(s.delta == 0, "delta = 0x%x, want 0", s.delta);
    free(b);
}

/* A data directory inside .text must be stepped over, not written through.
 * Overwriting one invalidates the image and NtCreateSection then fails with
 * 0xC0000005 — an "access denied" that has nothing to do with access. */
static void test_data_directory_in_text_is_avoided(void)
{
    printf("  synthetic: a data directory inside .text must be stepped over\n");
    /* Put directory 0 (exports) at .text+0x00, 0x300 bytes long. A 256-byte
     * payload must therefore land at or after 0x300. */
    ps_u32 len; ps_u8 *b = build_fixture(0, 0, 0, 0, 0x000, 0x300, &len);
    ps_site s; int rc = ps_select(b, len, 256, 16, &s);
    CHECK(rc == PS_OK, "expected PS_OK, got %d (%s)", rc, ps_strerror(rc));
    CHECK(s.delta >= 0x300, "delta = 0x%x overlaps the export directory at "
          "[0x0,0x300)", s.delta);
    CHECK(s.wipe_count == 0, "a clean window was found, so nothing should need "
          "wiping, but wipe_count = %u", s.wipe_count);
    free(b);
}

static void test_payload_larger_than_text(void)
{
    printf("  synthetic: a payload larger than .text must be refused\n");
    ps_u32 len; ps_u8 *b = build_fixture(0, 0, 0, -1, 0, 0, &len);
    ps_site s; int rc = ps_select(b, len, FIX_TEXTSIZE + 1, 16, &s);
    CHECK(rc == PS_ERR_TOO_SMALL, "expected PS_ERR_TOO_SMALL, got %d (%s)",
          rc, ps_strerror(rc));
    free(b);
}

static void test_no_gap_reports_the_wipe_list(void)
{
    printf("  synthetic: when nothing is clean, the wipe list is reported\n");
    /* Relocations every 8 bytes from the start of .text. The .reloc section in
     * the fixture holds 252 entries, which poisons .text[0, 0x7F0) and leaves
     * ~0x810 bytes clean at the end — so the payload has to be bigger than
     * THAT remainder, not bigger than .text, or the selector legitimately
     * finds the tail and this test asserts the wrong thing. */
    ps_u32 len; ps_u8 *b = build_fixture(0, 0, 0, -1, 0, 0, &len);
    ps_u32 n = (FIX_RELSIZE - 8) / 2;
    wr32(b + FIX_RELRAW, FIX_TEXTRVA);
    wr32(b + FIX_RELRAW + 4, 8 + n * 2);
    for (ps_u32 i = 0; i < n; i++)
        wr16(b + FIX_RELRAW + 8 + i * 2, (ps_u16)((10u << 12) | (i * 8)));
    ps_site s;
    /* Sanity: the clean tail IS found when the payload fits in it. */
    int rc = ps_select(b, len, 0x400, 16, &s);
    CHECK(rc == PS_OK, "the clean tail was not found: %d (%s)", rc, ps_strerror(rc));
    CHECK(s.delta >= 0x7E0, "delta = 0x%x is inside the relocated range", s.delta);
    /* And refused when it does not. */
    rc = ps_select(b, len, 0x900, 16, &s);
    CHECK(rc == PS_ERR_NO_GAP, "expected PS_ERR_NO_GAP, got %d (%s)", rc, ps_strerror(rc));
    CHECK(s.wipe_count == 0, "no relocation-free window exists at all, so there "
          "is nothing a wipe could rescue, but wipe_count = %u", s.wipe_count);
    free(b);
}

static void test_garbage_is_refused(void)
{
    printf("  synthetic: non-PE input must be refused, not misread\n");
    ps_u8 junk[512];
    for (int i = 0; i < 512; i++) junk[i] = (ps_u8)(i * 7);
    ps_site s;
    int rc = ps_select(junk, sizeof junk, 64, 16, &s);
    CHECK(rc == PS_ERR_NOT_PE, "garbage gave %d (%s)", rc, ps_strerror(rc));
    rc = ps_select((const ps_u8 *)"MZ", 2, 64, 16, &s);
    CHECK(rc == PS_ERR_SHORT, "2-byte input gave %d (%s)", rc, ps_strerror(rc));
    /* An MZ with e_lfanew pointing off the end must be TRUNCATED, not a crash. */
    ps_u8 trunc[0x40];
    memset(trunc, 0, sizeof trunc);
    wr16(trunc, 0x5A4D);
    wr32(trunc + 0x3C, 0xFFFF0000u);
    rc = ps_select(trunc, sizeof trunc, 64, 16, &s);
    CHECK(rc == PS_ERR_TRUNCATED, "bogus e_lfanew gave %d (%s)", rc, ps_strerror(rc));
}

/* ------------------------------------------------------------------------- */
/* Real PE files from argv.                                                   */
/* ------------------------------------------------------------------------- */

static void test_real_pe(const char *path)
{
    FILE *f = fopen(path, "rb");
    if (!f) { printf("  real: %s — cannot open, SKIPPED\n", path); return; }
    fseek(f, 0, SEEK_END);
    long n = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (n <= 0) { fclose(f); printf("  real: %s — empty, SKIPPED\n", path); return; }
    ps_u8 *b = (ps_u8 *)malloc((size_t)n);
    if (!b || fread(b, 1, (size_t)n, f) != (size_t)n) {
        fclose(f); free(b);
        printf("  real: %s — short read, SKIPPED\n", path);
        return;
    }
    fclose(f);

    printf("  real: %s (%ld bytes)\n", path, n);
    /* Several payload sizes, because the interesting failure is size-dependent:
     * a small payload fits in the first gap, a large one has to walk. */
    ps_u32 sizes[] = {64, 276, 1024, 4096};
    for (unsigned i = 0; i < sizeof sizes / sizeof sizes[0]; i++) {
        ps_site s;
        int rc = ps_select(b, (ps_u32)n, sizes[i], 16, &s);
        if (rc != PS_OK) {
            printf("      %5u bytes -> %s\n", sizes[i], ps_strerror(rc));
            /* Refusing is a legitimate answer for a small .text; only a WRONG
             * answer is a failure. */
            CHECK(rc == PS_ERR_TOO_SMALL || rc == PS_ERR_NO_GAP,
                  "unexpected error %d (%s) on a real PE", rc, ps_strerror(rc));
            continue;
        }
        printf("      %5u bytes -> delta 0x%06x  rva 0x%06x  file 0x%06x  "
               "(%u reloc targets in .text)\n",
               sizes[i], s.delta, s.rva, s.file_off, s.reloc_targets);

        /* INVARIANTS that must hold for every real binary. */
        CHECK(s.delta + sizes[i] <= s.text_rawsize,
              "the window runs past the raw .text");
        CHECK(s.delta + sizes[i] <= s.text_vsize,
              "the window runs past the mapped .text, so part of the payload "
              "would not exist once the image is mapped");
        CHECK(s.file_off == s.text_raw + s.delta, "file_off is not text_raw+delta");
        CHECK(s.rva == s.text_rva + s.delta, "rva is not text_rva+delta");
        CHECK((ps_u64)s.file_off + sizes[i] <= (ps_u64)n,
              "the file write would run past the end of the file");
        CHECK(s.wipe_count == 0, "a PS_OK site should never need a wipe");

        /* And the real assertion: re-walk the relocation directory
         * INDEPENDENTLY of the selector and prove no target lands in the
         * chosen window. This is a second implementation of the check, on
         * purpose — if both agree, the window is clean. */
        ps_u32 e_lfanew = ps_rd32(b + 0x3C);
        ps_u32 opt_off  = e_lfanew + 24;
        ps_u32 opt_size = ps_rd16(b + e_lfanew + 20);
        ps_u32 nsec     = ps_rd16(b + e_lfanew + 6);
        ps_u32 dir_off  = s.is_pe32plus ? opt_off + 112 : opt_off + 96;
        ps_u32 rel_rva  = ps_rd32(b + dir_off + 5 * 8);
        ps_u32 rel_size = ps_rd32(b + dir_off + 5 * 8 + 4);
        ps_u32 sec_off  = opt_off + opt_size;
        ps_u32 hits = 0;
        if (rel_rva && rel_size) {
            ps_u32 rel_off = 0;
            for (ps_u32 k = 0; k < nsec; k++) {
                const ps_u8 *sh = b + sec_off + k * 40;
                ps_u32 va = ps_rd32(sh + 12), rs = ps_rd32(sh + 16), pr = ps_rd32(sh + 20);
                if (rel_rva >= va && rel_rva < va + rs) { rel_off = pr + (rel_rva - va); break; }
            }
            if (rel_off) {
                ps_u32 walked = 0;
                while (walked + 8 <= rel_size && (ps_u64)rel_off + walked + 8 <= (ps_u64)n) {
                    const ps_u8 *blk = b + rel_off + walked;
                    ps_u32 brva = ps_rd32(blk), bsz = ps_rd32(blk + 4);
                    if (bsz < 8 || walked + bsz > rel_size) break;
                    for (ps_u32 j = 0; j < (bsz - 8) / 2; j++) {
                        ps_u16 ent = ps_rd16(blk + 8 + j * 2);
                        if ((ent >> 12) == 0) continue;
                        ps_u32 t = brva + (ent & 0x0FFF);
                        /* 8 bytes of blast radius per DIR64 target. */
                        if (t + 8 > s.rva && t < s.rva + sizes[i]) hits++;
                    }
                    walked += bsz;
                }
            }
        }
        CHECK(hits == 0, "%u relocation target(s) land inside the chosen window "
              "[0x%x,0x%x) — the loader would corrupt the payload",
              hits, s.rva, s.rva + sizes[i]);
    }
    free(b);
}

int main(int argc, char **argv)
{
    printf("phantom_select.h self-test\n");
    test_clean_pe();
    test_relocations_push_the_site();
    test_absolute_padding_entries_are_ignored();
    test_data_directory_in_text_is_avoided();
    test_payload_larger_than_text();
    test_no_gap_reports_the_wipe_list();
    test_garbage_is_refused();

    if (argc < 2)
        printf("  (no real PE given — run selftest.sh to generate one with zig)\n");
    for (int i = 1; i < argc; i++) test_real_pe(argv[i]);

    if (failures) {
        printf("\n%d assertion(s) FAILED\n", failures);
        return 1;
    }
    printf("\nall assertions held\n");
    return 0;
}
