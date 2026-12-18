/* rfb_probe.c — drive rfb.h on the HOST, so the encoder can be measured and
 * decoded without a target.
 *
 * WHY THIS EXISTS. The VNC BOF's only end-to-end test needs cgo, Linux and a
 * live X display, so on a developer machine it always skips — honestly, but it
 * means the wire format itself was never checked anywhere. An encoder is exactly
 * the kind of code that fails SILENTLY: a wrong subrectangle offset does not
 * crash, it puts the wrong pixels on the operator's screen and looks like a
 * rendering quirk.
 *
 * rfb_ops is a vtable, so the protocol core can be driven with a synthetic
 * framebuffer, a canned client message stream and a counting "socket". This
 * program writes two things:
 *
 *   - the exact bytes the server would send, to <out>.rfb
 *   - every frame it captured, as raw BGRA, to <out>.frameN
 *
 * The decoder lives in Go (pkg/bof/vncbof). That split is deliberate: if the
 * same author writes an encoder and its decoder in the same language in the same
 * file, a shared misreading of the spec cancels out and the test passes. Here
 * the Go side decodes the stream and compares it against the frames this
 * program captured, so a disagreement is a real disagreement.
 *
 * NOT part of the BOF. build.sh names its translation units explicitly; this
 * file is never compiled into the shipped object.
 */
#include "bofdefs.h"
#include "rfb.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    unsigned char *fb;
    int w, h;
    int frame;              /* advanced by each capture */
    unsigned char *in;      /* canned client messages */
    int inlen, inpos;
    FILE *out;
    long sent;
    const char *prefix;
} probe;

/* ---- the synthetic desktop ---------------------------------------------
 *
 * Shaped like a desktop rather than like a test pattern, because the whole
 * point is a believable byte count:
 *
 *   - a flat background over most of the screen (what Hextile is for);
 *   - a flat window with a one-pixel border (background + a few subrects);
 *   - a two-colour "text" block (Hextile's mono subrect case);
 *   - a noisy block (where Hextile must fall back to Raw rather than inflate);
 *   - a small square that MOVES between frames, so a delta is small.
 */
static void put(probe *p, int x, int y, unsigned char b, unsigned char g, unsigned char r) {
    unsigned char *q;
    if (x < 0 || y < 0 || x >= p->w || y >= p->h) return;
    q = p->fb + ((long)y * p->w + x) * 4;
    q[0] = b; q[1] = g; q[2] = r; q[3] = 0;
}

/* The window's position per frame. Frame 1 drags it down-right and frame 2
   drags it back, so a CopyRect's shift is negative in one update and positive in
   the next — which is the whole point, because the emission ORDER depends on
   that sign (the memmove rule) and only one of the two orders is wrong. */
static void window_offset(int frame, int *ox, int *oy) {
    switch (frame) {
    case 2:  *ox = 24; *oy = 16; break;   /* dragged down-right */
    case 3:  *ox = 0;  *oy = 0;  break;   /* and back: the other sign */
    default: *ox = 0;  *oy = 0;  break;
    }
}

static void render(probe *p, int frame) {
    int x, y, offx, offy;
    unsigned int seed;
    window_offset(frame, &offx, &offy);
    for (y = 0; y < p->h; y++)
        for (x = 0; x < p->w; x++)
            put(p, x, y, 0x3c, 0x2b, 0x20);              /* flat background */

    for (y = 60 + offy; y < 300 + offy && y < p->h; y++)   /* a window */
        for (x = 80 + offx; x < 520 + offx && x < p->w; x++)
            put(p, x, y, 0xf0, 0xf0, 0xf0);
    for (x = 80 + offx; x < 520 + offx && x < p->w; x++) {
        put(p, x, 60 + offy, 0x60, 0x40, 0x30);
        put(p, x, 299 + offy, 0x60, 0x40, 0x30);
    }

    /* Two-colour "text" INSIDE the window, so it travels with it: a drag that
       only moved the frame and not the contents would be copyable for the wrong
       reason. */
    for (y = 100 + offy; y < 200 + offy && y < p->h; y++)
        for (x = 100 + offx; x < 480 + offx && x < p->w; x++)
            if ((((x - offx) / 3) + ((y - offy) / 9)) % 4 == 0)
                put(p, x, y, 0x20, 0x20, 0x20);

    /* A photograph INSIDE the window, so it travels when the window is dragged.
       This is the case CopyRect exists for and the only one where it pays: an
       empty window is already almost free under Hextile, because a flat tile
       costs one or two bytes. Incompressible content is what makes moving it
       cheaper than describing it. */
    seed = 0x12345678u;
    for (y = 210 + offy; y < 290 + offy && y < p->h; y++)
        for (x = 100 + offx; x < 340 + offx && x < p->w; x++) {
            seed = seed * 1103515245u + 12345u;
            put(p, x, y, (unsigned char)(seed >> 16),
                (unsigned char)(seed >> 8), (unsigned char)(seed >> 24));
        }

    /* A DITHERED block: random, but out of a four-colour palette.
     *
     * This exists to reach a case the noise block cannot. Full noise needs more
     * than 255 subrectangles per tile, so the encoder bails to Raw on the wire
     * format's own limit and the cost comparison is never consulted. Four
     * colours fragment into roughly 190 subrectangles — expressible, and MORE
     * expensive than Raw (break-even is about 169 at 32bpp). That is the only
     * shape of content that exercises "decompose, then decide Raw is cheaper",
     * and without it a falsification removing that guard changed nothing
     * measurable. */
    seed = 0x9e3779b9u;
    for (y = 440; y < 540 && y < p->h; y++)
        for (x = 320; x < 560 && x < p->w; x++) {
            static const unsigned char pal[4][3] = {
                {0x10, 0x10, 0x10}, {0xe0, 0xe0, 0xe0},
                {0x40, 0x80, 0xc0}, {0xc0, 0x80, 0x40}
            };
            const unsigned char *c;
            seed = seed * 1103515245u + 12345u;
            c = pal[(seed >> 19) & 3];
            put(p, x, y, c[0], c[1], c[2]);
        }

    /* A TWO-COLOUR dither. At 32bpp a mono tile can never lose to Raw (255
     * subrectangles at two bytes each is 520 against 1025), so the cost
     * comparison in that branch is unreachable there. At 8bpp it is 513 against
     * 257 and Raw wins. Without this block a falsification removing that
     * comparison changed nothing measurable. */
    seed = 0x5bf03635u;
    for (y = 200; y < 290 && y < p->h; y++)
        for (x = 560; x < 780 && x < p->w; x++) {
            seed = seed * 1103515245u + 12345u;
            if ((seed >> 20) & 1) put(p, x, y, 0x30, 0x30, 0x30);
            else                  put(p, x, y, 0xd0, 0xd0, 0xd0);
        }

    /* A 1-PIXEL CHECKERBOARD. Win32 draws disabled controls and scrollbar
     * troughs exactly like this, so it is desktop content and not a construct.
     *
     * It is also the ONLY shape that can make the mono subrectangle form lose to
     * Raw, and the margin is three bytes. Two colours in a 16x16 tile cannot
     * produce more than 128 subrectangles — every run needs a background pixel
     * beside it — so the form costs at most 4 + 128*2 = 260 against Raw's 257 at
     * 8bpp. Without this block the cost comparison in that branch is unreachable
     * and a falsification removing it proves nothing. */
    /* ALIGNED TO THE 16-PIXEL TILE GRID, which took a second attempt: a block
       that straddles a tile boundary leaves every tile holding black, white AND
       the background — three colours, so the encoder takes the coloured-
       subrectangle branch and the mono branch is still never exercised. */
    for (y = 304; y < 320 && y < p->h; y++)
        for (x = 624; x < 688 && x < p->w; x++) {
            if ((x + y) & 1) put(p, x, y, 0xff, 0xff, 0xff);
            else             put(p, x, y, 0x00, 0x00, 0x00);
        }

    /* The moving square sits ON a tile boundary and moves by exactly one tile.
       That is deliberate: an off-by-one at the LEFT EDGE of a rectangle is a
       whole class of encoder bug, and it is invisible unless the first column of
       a changed run is itself a column that changed. With the square at
       576 -> 640, the merged run starts at 576, whose first column holds the
       square in one frame and the background in the next. Measured: a one-pixel
       shift of the source window went undetected until this moved here. */
    for (y = 0; y < 12; y++)
        for (x = 0; x < 12; x++)
            put(p, 576 + frame * 64 + x, 450 + y, 0x00, 0x00, 0xff);
}

/* ---- the vtable --------------------------------------------------------- */

static int pr_get_size(void *ctx, int *w, int *h) {
    probe *p = (probe *)ctx;
    *w = p->w; *h = p->h;
    return 0;
}

static int pr_capture(void *ctx, unsigned char *bgra, int w, int h) {
    probe *p = (probe *)ctx;
    char path[512];
    FILE *f;
    render(p, p->frame);
    memcpy(bgra, p->fb, (size_t)w * h * 4);
    snprintf(path, sizeof path, "%s.frame%d", p->prefix, p->frame);
    f = fopen(path, "wb");
    if (!f) return -1;
    fwrite(bgra, 1, (size_t)w * h * 4, f);
    fclose(f);
    p->frame++;
    return 0;
}

static void pr_key(void *ctx, int down, unsigned int keysym) { (void)ctx; (void)down; (void)keysym; }
static void pr_pointer(void *ctx, int m, int x, int y) { (void)ctx; (void)m; (void)x; (void)y; }

static int pr_recv(void *ctx, void *buf, int len) {
    probe *p = (probe *)ctx;
    int n = p->inlen - p->inpos;
    if (n <= 0) return 0;                 /* end of script = client closed */
    if (n > len) n = len;
    memcpy(buf, p->in + p->inpos, (size_t)n);
    p->inpos += n;
    return n;
}

static int pr_send(void *ctx, const void *buf, int len) {
    probe *p = (probe *)ctx;
    if (fwrite(buf, 1, (size_t)len, p->out) != (size_t)len) return -1;
    p->sent += len;
    return len;
}

static void *pr_alloc(void *ctx, unsigned long sz) { (void)ctx; return malloc(sz); }
static void pr_free(void *ctx, void *q) { (void)ctx; free(q); }

/* ---- the canned client ------------------------------------------------- */

static void add(unsigned char **p, const void *src, int n) {
    memcpy(*p, src, (size_t)n);
    *p += n;
}

int main(int argc, char **argv) {
    probe p;
    rfb_ops o;
    unsigned char script[512], *s = script;
    int hextile = 0, frames = 2, bpp = 32, copyrect = 0, rc;
    /* The client's pixel format, reported on stdout so the decoding test uses
       exactly what was negotiated instead of a second copy of these numbers. */
    int rmax = 255, gmax = 255, bmax = 255, rsh = 16, gsh = 8, bsh = 0;
    /* The scene is laid out for 800x600; a bigger screen keeps the same windows
       and gains flat background, which is what a real desktop does too. */
    int W = 800, H = 600;
    char path[512];
    const char *prefix = "probe";

    if (argc > 1) prefix = argv[1];
    if (argc > 2) hextile = atoi(argv[2]);
    if (argc > 3) frames = atoi(argv[3]);
    if (argc > 4) bpp = atoi(argv[4]);
    if (argc > 6) { W = atoi(argv[5]); H = atoi(argv[6]); }
    if (argc > 7) copyrect = atoi(argv[7]);

    memset(&p, 0, sizeof p);
    p.w = W; p.h = H;
    p.prefix = prefix;
    p.fb = (unsigned char *)malloc((size_t)p.w * p.h * 4);
    if (!p.fb) return 2;

    add(&s, "RFB 003.008\n", 12);        /* ProtocolVersion */
    { unsigned char one = 1; add(&s, &one, 1); }   /* security type None */
    { unsigned char one = 1; add(&s, &one, 1); }   /* ClientInit shared */

    /* SetPixelFormat, when the caller asked for a reduced depth. Real viewers do
       this ("low colour" modes), the server has always accepted it, and nothing
       ever checked that the pixels came out right afterwards. */
    if (bpp == 8)       { rmax = 7;  gmax = 7;  bmax = 3;  rsh = 5;  gsh = 2; bsh = 0; }
    else if (bpp == 16) { rmax = 31; gmax = 63; bmax = 31; rsh = 11; gsh = 5; bsh = 0; }
    if (bpp != 32) {
        unsigned char m[4 + 16];
        b_memset(m, 0, sizeof m);
        m[0] = RFB_SET_PIXEL_FORMAT;
        m[4 + 0] = (unsigned char)bpp;
        m[4 + 1] = (unsigned char)(bpp == 8 ? 8 : 16);   /* depth */
        m[4 + 2] = 0;                                     /* little endian */
        m[4 + 3] = 1;                                     /* true colour */
        wr_be16(m + 4 + 4, (unsigned short)rmax);
        wr_be16(m + 4 + 6, (unsigned short)gmax);
        wr_be16(m + 4 + 8, (unsigned short)bmax);
        m[4 + 10] = (unsigned char)rsh;
        m[4 + 11] = (unsigned char)gsh;
        m[4 + 12] = (unsigned char)bsh;
        add(&s, m, 4 + 16);
    }

    /* SetEncodings. The order is the client's preference order, which is why
       Hextile goes first when it is offered at all. */
    {
        unsigned char m[4 + 12];
        int n = 0;
        m[0] = RFB_SET_ENCODINGS; m[1] = 0;
        if (copyrect) { wr_be32(m + 4 + 4 * n, 1); n++; }
        if (hextile)  { wr_be32(m + 4 + 4 * n, 5); n++; }
        wr_be32(m + 4 + 4 * n, 0); n++;        /* Raw, always last */
        wr_be16(m + 2, (unsigned short)n);
        add(&s, m, 4 + 4 * n);
    }

    /* First request non-incremental (a full frame), the rest incremental. */
    {
        int i;
        for (i = 0; i < frames; i++) {
            unsigned char m[10];
            m[0] = RFB_FB_UPDATE_REQUEST;
            m[1] = (unsigned char)(i == 0 ? 0 : 1);
            wr_be16(m + 2, 0); wr_be16(m + 4, 0);
            wr_be16(m + 6, (unsigned short)p.w);
            wr_be16(m + 8, (unsigned short)p.h);
            add(&s, m, 10);
        }
    }
    p.in = script;
    p.inlen = (int)(s - script);

    snprintf(path, sizeof path, "%s.rfb", prefix);
    p.out = fopen(path, "wb");
    if (!p.out) { free(p.fb); return 2; }

    o.ctx = &p;
    o.get_size = pr_get_size;
    o.capture  = pr_capture;
    o.key      = pr_key;
    o.pointer  = pr_pointer;
    o.net_recv = pr_recv;
    o.net_send = pr_send;
    o.alloc    = pr_alloc;
    o.freem    = pr_free;
    o.logf     = 0;

    rc = rfb_serve(&o);
    fclose(p.out);
    free(p.fb);

    /* stdout is the machine-readable result; the Go test parses it. */
    printf("{\"frames\":%d,\"sent\":%ld,\"width\":%d,\"height\":%d,"
           "\"hextile\":%d,\"bpp\":%d,\"copyrect\":%d,"
           "\"rmax\":%d,\"gmax\":%d,\"bmax\":%d,"
           "\"rshift\":%d,\"gshift\":%d,\"bshift\":%d}\n",
           rc, p.sent, p.w, p.h, hextile, bpp, copyrect, rmax, gmax, bmax, rsh, gsh, bsh);
    return rc < 0 ? 1 : 0;
}
