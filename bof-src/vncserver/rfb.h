/* rfb.h — minimal but correct RFB 3.8 (VNC) server core.
 *
 * Protocol-agnostic: all OS-specific work (screen capture, input injection,
 * sockets, memory) is provided by the caller through an rfb_ops vtable. The
 * whole file is #included into a single platform translation unit so it
 * compiles to one BOF object with no cross-object linking.
 *
 * Encodings: CopyRect (1) and Hextile (5) when the client offers them, Raw (0)
 * otherwise — Raw is universally supported and is the floor nobody can refuse.
 * Measured with the host harness (rfb_probe.c, decoded independently by
 * pkg/bof/vncbof/rfb_wire_test.go): a desktop-shaped 1280x800 frame costs
 * 4,128,849 bytes as Raw and 180,708 as Hextile, 22.8x less; a sequence that
 * drags a window containing a photograph costs a further 24% less again with
 * CopyRect, which moves a region in sixteen bytes. Per tile the
 * encoder compares the forms it could use and falls back to the raw pixels
 * whenever they are cheaper, because Hextile INFLATES on fragmented content and
 * an encoding that is sometimes worse with no guard is a coin toss rather than
 * an improvement.
 *
 * Pixel data is converted from the capture backend's native BGRA into whatever
 * PIXEL_FORMAT the client negotiated via SetPixelFormat (generic bpp/shift/max
 * packing), so colour is correct against TigerVNC, RealVNC, noVNC, Remmina, etc.
 */
#ifndef RACCOON_RFB_H
#define RACCOON_RFB_H

#include "bofdefs.h"

/* RFB client->server message types */
#define RFB_SET_PIXEL_FORMAT       0
#define RFB_SET_ENCODINGS          2
#define RFB_FB_UPDATE_REQUEST      3
#define RFB_KEY_EVENT              4
#define RFB_POINTER_EVENT          5
#define RFB_CLIENT_CUT_TEXT        6

typedef struct {
    unsigned char bpp;        /* bits per pixel: 8/16/32 */
    unsigned char depth;
    unsigned char big_endian;
    unsigned char true_colour;
    unsigned short red_max, green_max, blue_max;
    unsigned char red_shift, green_shift, blue_shift;
} rfb_pixfmt;

/* Platform vtable. All net_* return >0 on progress, <=0 on error/closed. */
typedef struct rfb_ops {
    void *ctx;
    int  (*get_size)(void *ctx, int *w, int *h);
    /* capture fills a w*h*4 buffer as BGRA (byte order B,G,R,A). */
    int  (*capture)(void *ctx, unsigned char *bgra, int w, int h);
    void (*key)(void *ctx, int down, unsigned int keysym);
    void (*pointer)(void *ctx, int button_mask, int x, int y);
    int  (*net_recv)(void *ctx, void *buf, int len);
    int  (*net_send)(void *ctx, const void *buf, int len);
    void *(*alloc)(void *ctx, unsigned long sz);
    void (*freem)(void *ctx, void *p);
    void (*logf)(void *ctx, const char *msg); /* optional, may be 0 */
} rfb_ops;

static int rfb_recv_all(rfb_ops *o, void *buf, int len) {
    unsigned char *p = (unsigned char *)buf;
    int got = 0;
    while (got < len) {
        int n = o->net_recv(o->ctx, p + got, len - got);
        if (n <= 0) return -1;
        got += n;
    }
    return got;
}

static int rfb_send_all(rfb_ops *o, const void *buf, int len) {
    const unsigned char *p = (const unsigned char *)buf;
    int sent = 0;
    while (sent < len) {
        int n = o->net_send(o->ctx, p + sent, len - sent);
        if (n <= 0) return -1;
        sent += n;
    }
    return sent;
}

/* Pack one RGB triple into the client's negotiated pixel format.
 *
 * Split into "compute the value" and "write the value" because Hextile needs to
 * COMPARE pixels in the client's format — two source colours can collapse to one
 * at 8bpp, and comparing the source instead would emit subrectangles the client
 * cannot tell apart. One definition of the rules, used by both encodings; two
 * copies would drift and the drift would be invisible. */
static unsigned int rfb_pixel_value(const rfb_pixfmt *f,
                                    unsigned int r, unsigned int g, unsigned int b) {
    unsigned int val = 0;
    if (f->red_max)   val |= ((r * f->red_max)   / 255u) << f->red_shift;
    if (f->green_max) val |= ((g * f->green_max) / 255u) << f->green_shift;
    if (f->blue_max)  val |= ((b * f->blue_max)  / 255u) << f->blue_shift;
    return val;
}

static void rfb_write_value(unsigned char *dst, const rfb_pixfmt *f, unsigned int val) {
    int nbytes = f->bpp / 8, i;
    if (nbytes < 1) nbytes = 1;
    if (f->big_endian) {
        for (i = 0; i < nbytes; i++)
            dst[i] = (unsigned char)((val >> (8 * (nbytes - 1 - i))) & 0xff);
    } else {
        for (i = 0; i < nbytes; i++)
            dst[i] = (unsigned char)((val >> (8 * i)) & 0xff);
    }
}

static void rfb_pack_pixel(unsigned char *dst, const rfb_pixfmt *f,
                           unsigned int r, unsigned int g, unsigned int b) {
    rfb_write_value(dst, f, rfb_pixel_value(f, r, g, b));
}

/* Read a 16-byte PIXEL_FORMAT off the wire into f. */
static void rfb_read_pixfmt(const unsigned char *p, rfb_pixfmt *f) {
    f->bpp         = p[0];
    f->depth       = p[1];
    f->big_endian  = p[2];
    f->true_colour = p[3];
    f->red_max     = rd_be16(p + 4);
    f->green_max   = rd_be16(p + 6);
    f->blue_max    = rd_be16(p + 8);
    f->red_shift   = p[10];
    f->green_shift = p[11];
    f->blue_shift  = p[12];
    /* p[13..15] padding */
}

/* Write our advertised server PIXEL_FORMAT (32bpp true-colour BGRX, LE). */
static void rfb_write_server_pixfmt(unsigned char *p) {
    b_memset(p, 0, 16);
    p[0] = 32;   /* bits-per-pixel   */
    p[1] = 24;   /* depth            */
    p[2] = 0;    /* big-endian-flag  */
    p[3] = 1;    /* true-colour-flag */
    wr_be16(p + 4, 255);  /* red-max   */
    wr_be16(p + 6, 255);  /* green-max */
    wr_be16(p + 8, 255);  /* blue-max  */
    p[10] = 16;  /* red-shift   */
    p[11] = 8;   /* green-shift */
    p[12] = 0;   /* blue-shift  */
}

/* Perform the RFB 3.8 handshake on an already-connected stream socket.
 * Returns 0 on success. shared-flag from ClientInit is discarded. */
static int rfb_handshake(rfb_ops *o) {
    unsigned char buf[32];
    /* 1. ProtocolVersion */
    if (rfb_send_all(o, "RFB 003.008\n", 12) < 0) return -1;
    if (rfb_recv_all(o, buf, 12) < 0) return -2;    /* client version */
    /* 2. Security: offer only "None" (type 1) */
    buf[0] = 1;   /* number-of-security-types */
    buf[1] = 1;   /* None */
    if (rfb_send_all(o, buf, 2) < 0) return -3;
    if (rfb_recv_all(o, buf, 1) < 0) return -4;     /* client-chosen type */
    /* 3. SecurityResult = OK (0) */
    wr_be32(buf, 0);
    if (rfb_send_all(o, buf, 4) < 0) return -5;
    /* 4. ClientInit (shared flag) */
    if (rfb_recv_all(o, buf, 1) < 0) return -6;
    return 0;
}

/* Send ServerInit with the current framebuffer geometry. */
static int rfb_server_init(rfb_ops *o, int w, int h) {
    unsigned char msg[24 + 8];
    const char *name = "desktop";
    int nlen = 7;
    wr_be16(msg + 0, (unsigned short)w);
    wr_be16(msg + 2, (unsigned short)h);
    rfb_write_server_pixfmt(msg + 4);
    wr_be32(msg + 20, (unsigned int)nlen);
    b_memcpy(msg + 24, name, nlen);
    return rfb_send_all(o, msg, 24 + nlen);
}

/* Tile size for change detection. 64x64 keeps the per-rectangle header cost
 * (12 bytes) negligible against the payload (16 KB at 32bpp) while still being
 * fine enough that a moving mouse cursor or a ticking clock does not drag the
 * whole screen with it. */
#define RFB_TILE 64

/* b_memcmp: the BOF links no libc beyond what bofdefs.h declares. */
static int b_memcmp(const void *a, const void *b, unsigned long n) {
    const unsigned char *x = (const unsigned char *)a;
    const unsigned char *y = (const unsigned char *)b;
    unsigned long i;
    for (i = 0; i < n; i++) if (x[i] != y[i]) return 1;
    return 0;
}

/* rfb_tile_changed compares one tile of the new capture against the previous
 * frame, row by row, stopping at the first difference. */
static int rfb_tile_changed(const unsigned char *now, const unsigned char *prev,
                            int w, int tx, int ty, int tw, int th) {
    int row;
    for (row = 0; row < th; row++) {
        unsigned long off = ((unsigned long)(ty + row) * (unsigned long)w
                             + (unsigned long)tx) * 4;
        if (b_memcmp(now + off, prev + off, (unsigned long)tw * 4)) return 1;
    }
    return 0;
}

/* Send one Raw rectangle's pixels, packed row by row into `out`. */
static int rfb_send_rect_pixels(rfb_ops *o, const rfb_pixfmt *cf,
                                const unsigned char *bgra, unsigned char *out,
                                int w, int rx, int ry, int rw, int rh) {
    int bpp = cf->bpp ? cf->bpp : 32;
    int nbytes = bpp / 8, x, y;
    for (y = 0; y < rh; y++) {
        const unsigned char *srow = bgra + ((unsigned long)(ry + y) * (unsigned long)w
                                            + (unsigned long)rx) * 4;
        for (x = 0; x < rw; x++) {
            const unsigned char *s = srow + x * 4;   /* B,G,R,A */
            rfb_pack_pixel(out + x * nbytes, cf, s[2], s[1], s[0]);
        }
        if (rfb_send_all(o, out, rw * nbytes) < 0) return -1;
    }
    return 0;
}

/* ---- Hextile (encoding 5) -----------------------------------------------
 *
 * WHY. Raw costs width*height*bpp/8 for every pixel it sends, whatever is on
 * screen: measured against the 800x600 host harness, 1.92 MB for one frame, and
 * 4 MB at the demo target's 1280x800. A desktop is mostly flat — one background
 * colour over most of a tile — and Hextile is the encoding that says so in a few
 * bytes without needing a compressor. Tight and ZRLE would compress better and
 * both require zlib; this BOF links no libc at all, so they are not available to
 * it. Hextile needs nothing.
 *
 * Each 16x16 tile gets a subencoding mask byte, then only what that mask
 * announces: a background colour, a foreground colour, and a list of
 * subrectangles. A flat tile is TWO bytes (mask + colour), or ONE when the
 * colour is unchanged from the previous tile.
 *
 * The encoder picks per tile and never gambles: it decomposes the tile, works
 * out what each form would cost, and falls back to Raw whenever Raw is smaller.
 * That matters because Hextile can INFLATE — a photograph becomes a subrectangle
 * per pixel — and an encoding that is sometimes worse than Raw with no guard is
 * not an improvement, it is a coin toss. */
#define RFB_ENC_RAW     0
#define RFB_ENC_HEXTILE 5

#define HEX_RAW       1
#define HEX_BG        2
#define HEX_FG        4
#define HEX_SUBRECTS  8
#define HEX_COLOURED  16

/* A tile is 16x16 = 256 pixels; the subrectangle count on the wire is ONE byte,
 * so 255 is the hard ceiling and a tile needing more must go out as Raw. */
#define HEX_TILE      16
#define HEX_MAXPX     (HEX_TILE * HEX_TILE)
#define HEX_MAXSUB    255

/* Scratch, heap-allocated ONCE by rfb_serve and threaded through.
 *
 * Deliberately not on the stack: these arrays are about 5 KB, past the page
 * where the compiler inserts a probe call, and the object would then carry an
 * undefined ___chkstk_ms. The loader resolves Beacon API names and LIB$Func
 * imports and nothing else, so that is an object that fails to load ON THE
 * TARGET. Measured the same way the input BOF's limit was: by reading the
 * symbol table. */
typedef struct {
    unsigned int  px[HEX_MAXPX];        /* tile pixels, in the CLIENT's format */
    unsigned char covered[HEX_MAXPX];
    unsigned int  subc[HEX_MAXSUB];     /* subrectangle colour */
    unsigned char subxy[HEX_MAXSUB];
    unsigned char subwh[HEX_MAXSUB];
    unsigned char out[8 + HEX_MAXSUB * 6 + HEX_MAXPX * 4];
    /* Background/foreground persist across tiles per the spec, so the encoder
       has to remember what it last SENT — not what it last chose. A Raw tile
       announces neither and must not disturb them. */
    unsigned int  bg, fg;
    int           have_bg, have_fg;
} rfb_hex;

/* Read one tile out of the capture, converted to the client's pixel format, and
 * report how many distinct colours it holds (capped: the caller only needs to
 * know "one", "two" or "more") plus the most common one. */
static void rfb_hex_read_tile(rfb_hex *hx, const rfb_pixfmt *cf,
                              const unsigned char *bgra, int w,
                              int ox, int oy, int tw, int th,
                              int *distinct, unsigned int *mode) {
    /* A small histogram. 8 slots is enough to classify: past that the tile is
       "many colours" and the cost comparison against Raw decides, so counting
       further would buy nothing. */
    unsigned int col[8];
    int cnt[8], ncol = 0, x, y, i, best;

    for (y = 0; y < th; y++) {
        const unsigned char *srow = bgra + ((unsigned long)(oy + y) * (unsigned long)w
                                            + (unsigned long)ox) * 4;
        for (x = 0; x < tw; x++) {
            const unsigned char *s = srow + x * 4;      /* B,G,R,A */
            unsigned int v = rfb_pixel_value(cf, s[2], s[1], s[0]);
            hx->px[y * HEX_TILE + x] = v;
            if (ncol <= 8) {
                for (i = 0; i < ncol; i++)
                    if (col[i] == v) { cnt[i]++; break; }
                if (i == ncol) {
                    if (ncol < 8) { col[ncol] = v; cnt[ncol] = 1; ncol++; }
                    else ncol = 9;   /* overflow marker: "more than 8" */
                }
            }
        }
    }
    if (ncol > 8) {
        *distinct = 9;
        *mode = hx->px[0];
        return;
    }
    best = 0;
    for (i = 1; i < ncol; i++) if (cnt[i] > cnt[best]) best = i;
    *distinct = ncol;
    *mode = col[best];
}

/* Decompose the tile into subrectangles of non-background colour. Returns the
 * count, or -1 when it would exceed what the wire can express (255). */
static int rfb_hex_subrects(rfb_hex *hx, unsigned int bg, int tw, int th) {
    int x, y, n = 0;
    b_memset(hx->covered, 0, HEX_MAXPX);
    for (y = 0; y < th; y++) {
        for (x = 0; x < tw; ) {
            unsigned int c = hx->px[y * HEX_TILE + x];
            int sw = 1, sh = 1, yy, xx;
            if (hx->covered[y * HEX_TILE + x] || c == bg) { x++; continue; }
            /* Widest run of this colour in this row. */
            while (x + sw < tw
                   && !hx->covered[y * HEX_TILE + x + sw]
                   && hx->px[y * HEX_TILE + x + sw] == c) sw++;
            /* Then as far down as every row matches across that width. */
            for (yy = y + 1; yy < th; yy++) {
                int ok = 1;
                for (xx = 0; xx < sw; xx++) {
                    if (hx->covered[yy * HEX_TILE + x + xx]
                        || hx->px[yy * HEX_TILE + x + xx] != c) { ok = 0; break; }
                }
                if (!ok) break;
                sh++;
            }
            if (n >= HEX_MAXSUB) return -1;
            for (yy = 0; yy < sh; yy++)
                for (xx = 0; xx < sw; xx++)
                    hx->covered[(y + yy) * HEX_TILE + x + xx] = 1;
            hx->subc[n]  = c;
            hx->subxy[n] = (unsigned char)((x << 4) | y);
            hx->subwh[n] = (unsigned char)(((sw - 1) << 4) | (sh - 1));
            n++;
            x += sw;
        }
    }
    return n;
}

/* Encode and send ONE Hextile rectangle covering (rx,ry,rw,rh). */
static int rfb_send_hextile(rfb_ops *o, const rfb_pixfmt *cf, rfb_hex *hx,
                            const unsigned char *bgra, int w,
                            int rx, int ry, int rw, int rh) {
    int nbytes = (cf->bpp ? cf->bpp : 32) / 8;
    int ty, tx;
    if (nbytes < 1) nbytes = 1;

    /* Background and foreground are per-RECTANGLE state on the wire: the first
       tile of a rectangle has no previous tile to inherit from, so it must spell
       its background out. */
    hx->have_bg = 0;
    hx->have_fg = 0;

    for (ty = 0; ty < rh; ty += HEX_TILE) {
        int th = (ty + HEX_TILE > rh) ? rh - ty : HEX_TILE;
        for (tx = 0; tx < rw; tx += HEX_TILE) {
            int tw = (tx + HEX_TILE > rw) ? rw - tx : HEX_TILE;
            int distinct, nsub, len = 0, rawcost, i, x, y;
            unsigned int mode, fg = 0;
            unsigned char *p = hx->out;

            rfb_hex_read_tile(hx, cf, bgra, w, rx + tx, ry + ty, tw, th,
                              &distinct, &mode);
            rawcost = 1 + tw * th * nbytes;

            if (distinct == 1) {
                /* One colour. Two bytes, or one when it is already the
                   background in force. */
                if (hx->have_bg && hx->bg == mode) {
                    p[len++] = 0;
                } else {
                    p[len++] = HEX_BG;
                    rfb_write_value(p + len, cf, mode);
                    len += nbytes;
                    hx->bg = mode; hx->have_bg = 1;
                }
                if (rfb_send_all(o, p, len) < 0) return -1;
                continue;
            }

            nsub = rfb_hex_subrects(hx, mode, tw, th);
            if (distinct == 2 && nsub > 0) {
                /* Every subrectangle is the one non-background colour, so the
                   colour travels once as the foreground and each subrectangle
                   costs two bytes. */
                int cost;
                fg = hx->subc[0];
                cost = 1 + 1 + nsub * 2
                       + ((hx->have_bg && hx->bg == mode) ? 0 : nbytes)
                       + ((hx->have_fg && hx->fg == fg)   ? 0 : nbytes);
                if (cost < rawcost) {
                    unsigned char mask = HEX_SUBRECTS;
                    int maskpos;
                    maskpos = len++;            /* filled in once known */
                    if (!hx->have_bg || hx->bg != mode) {
                        mask |= HEX_BG;
                        rfb_write_value(p + len, cf, mode); len += nbytes;
                        hx->bg = mode; hx->have_bg = 1;
                    }
                    if (!hx->have_fg || hx->fg != fg) {
                        mask |= HEX_FG;
                        rfb_write_value(p + len, cf, fg); len += nbytes;
                        hx->fg = fg; hx->have_fg = 1;
                    }
                    p[maskpos] = mask;
                    p[len++] = (unsigned char)nsub;
                    for (i = 0; i < nsub; i++) {
                        p[len++] = hx->subxy[i];
                        p[len++] = hx->subwh[i];
                    }
                    if (rfb_send_all(o, p, len) < 0) return -1;
                    continue;
                }
            } else if (nsub > 0) {
                /* Many colours: each subrectangle carries its own. */
                int cost = 1 + 1 + nsub * (nbytes + 2)
                           + ((hx->have_bg && hx->bg == mode) ? 0 : nbytes);
                if (cost < rawcost) {
                    unsigned char mask = HEX_SUBRECTS | HEX_COLOURED;
                    int maskpos = len++;
                    if (!hx->have_bg || hx->bg != mode) {
                        mask |= HEX_BG;
                        rfb_write_value(p + len, cf, mode); len += nbytes;
                        hx->bg = mode; hx->have_bg = 1;
                    }
                    p[maskpos] = mask;
                    p[len++] = (unsigned char)nsub;
                    for (i = 0; i < nsub; i++) {
                        rfb_write_value(p + len, cf, hx->subc[i]); len += nbytes;
                        p[len++] = hx->subxy[i];
                        p[len++] = hx->subwh[i];
                    }
                    if (rfb_send_all(o, p, len) < 0) return -1;
                    continue;
                }
            }

            /* Raw tile. Reached when the decomposition would be bigger than the
               pixels, or when it needs more than 255 subrectangles. The mask
               announces nothing else, so the background and foreground in force
               are left exactly as they were. */
            p[len++] = HEX_RAW;
            for (y = 0; y < th; y++)
                for (x = 0; x < tw; x++) {
                    rfb_write_value(p + len, cf, hx->px[y * HEX_TILE + x]);
                    len += nbytes;
                }
            if (rfb_send_all(o, p, len) < 0) return -1;
        }
    }
    return 0;
}

/* ---- CopyRect (encoding 1) ----------------------------------------------
 *
 * WHY. A dragged window or a scrolled document changes a large part of the
 * screen while creating almost no new content: the pixels were already in the
 * client's framebuffer, one position away. CopyRect says "take that region and
 * move it" in SIXTEEN BYTES, whatever the region's size. Hextile still has to
 * describe every tile.
 *
 * TWO WAYS TO GET THIS SILENTLY WRONG, and both are handled below rather than
 * hoped about:
 *
 *  1. THE SOURCE IS THE CLIENT'S FRAMEBUFFER, NOT OURS. It holds the PREVIOUS
 *     frame — except where an earlier rectangle in this same update has already
 *     overwritten it. So every CopyRect goes out BEFORE any Hextile/Raw
 *     rectangle, and the sources are read from `prev`.
 *  2. COPYRECTS CAN EAT EACH OTHER. With one shift for the whole frame, a
 *     CopyRect whose destination was another's source must come second — the
 *     memmove direction rule. Destinations are therefore emitted bottom-to-top
 *     when the source is above, and right-to-left when the source is to the
 *     left.
 *
 * Nothing is emitted on a guess: a tile is only copied after its pixels are
 * compared in full against the previous frame. A wrong CopyRect does not fail,
 * it paints the operator a window full of the wrong content. */
#define RFB_ENC_COPYRECT 1

/* How far a shift is looked for, in pixels, on each axis.
 *
 * 64 covers scrolling (three text lines is about 48 pixels) and a slow drag
 * between two captures. Bounded because the search is quadratic in this number
 * and it runs on the target, per frame. */
#define RFB_CR_SEARCH 64
#define RFB_CR_PROBE  16     /* probe block edge, in pixels */
#define RFB_CR_MAXTX  128    /* 8192/64, the widest screen rfb_serve allows */

/* A TRIPWIRE, NOT DECORATION. The emission order below only has to care about
 * the vertical direction, and that is a consequence of this inequality: two
 * CopyRect runs in the same row are separated by at least one tile that was not
 * copyable, so a later run's source — at most RFB_CR_SEARCH pixels to the
 * side — cannot reach back into an earlier run's destination. (The narrow last
 * tile column cannot sit BETWEEN two runs; nothing follows it.) Raise
 * RFB_CR_SEARCH past a tile and that argument collapses silently, so it fails
 * to compile instead. */
typedef char rfb_cr_search_fits_in_a_tile[(RFB_CR_SEARCH <= RFB_TILE) ? 1 : -1];

typedef struct {
    unsigned char *tile;             /* tilesX*tilesY, 1 = copyable this frame */
    int sdx, sdy;                    /* source = destination + (sdx,sdy) */
    int have;                        /* a shift was found for this frame */
    int runStart[RFB_CR_MAXTX];
    int runLen[RFB_CR_MAXTX];
} rfb_copy;

/* A probe block is useless if it is flat: a flat block matches the background
 * everywhere and the search would spend its whole budget confirming nothing. */
static int rfb_cr_block_interesting(const unsigned char *now, int w, int x, int y) {
    const unsigned char *first = now + ((unsigned long)y * w + x) * 4;
    int i, j;
    for (j = 0; j < RFB_CR_PROBE; j++) {
        const unsigned char *row = now + ((unsigned long)(y + j) * w + x) * 4;
        for (i = 0; i < RFB_CR_PROBE; i++)
            if (b_memcmp(row + i * 4, first, 3)) return 1;
    }
    return 0;
}

/* Does the RFB_CR_PROBE-square block at (nx,ny) in `now` equal the one at
 * (px,py) in `prev`? */
static int rfb_cr_block_equal(const unsigned char *now, const unsigned char *prev,
                              int w, int nx, int ny, int px, int py) {
    int j;
    for (j = 0; j < RFB_CR_PROBE; j++) {
        unsigned long no = ((unsigned long)(ny + j) * w + nx) * 4;
        unsigned long po = ((unsigned long)(py + j) * w + px) * 4;
        if (b_memcmp(now + no, prev + po, RFB_CR_PROBE * 4)) return 0;
    }
    return 1;
}

/* Is the whole tile at (tx,ty) in `now` equal to the region (sdx,sdy) away in
 * `prev`? Full comparison: this is what stands between a shift that was guessed
 * from one 16x16 block and a window drawn full of the wrong pixels. */
static int rfb_cr_tile_copyable(const unsigned char *now, const unsigned char *prev,
                                int w, int h, int px, int py, int tw, int th,
                                int sdx, int sdy) {
    int row;
    if (px + sdx < 0 || py + sdy < 0) return 0;
    if (px + sdx + tw > w || py + sdy + th > h) return 0;
    for (row = 0; row < th; row++) {
        unsigned long no = ((unsigned long)(py + row) * w + px) * 4;
        unsigned long po = ((unsigned long)(py + sdy + row) * w + px + sdx) * 4;
        if (b_memcmp(now + no, prev + po, (unsigned long)tw * 4)) return 0;
    }
    return 1;
}

/* Look for ONE translation that explains as much of the change as possible.
 *
 * Probes up to four changed tiles — the first changed tile alone is often the
 * mouse cursor, which moves on its own and would propose a shift that explains
 * nothing else. Each probe's candidate is scored by how many changed tiles it
 * explains on a CHEAP test (the tile's first row), and the winner is then
 * verified tile by tile in full by the caller. */
static void rfb_cr_find_shift(rfb_copy *cr, const unsigned char *now,
                              const unsigned char *prev, int w, int h,
                              int tilesX, int tilesY) {
    int probes = 0, ty, tx, bestScore = 0;
    cr->have = 0;
    cr->sdx = cr->sdy = 0;

    for (ty = 0; ty < tilesY && probes < 4; ty++) {
        int th = (ty == tilesY - 1) ? h - ty * RFB_TILE : RFB_TILE;
        for (tx = 0; tx < tilesX && probes < 4; tx++) {
            int tw = (tx == tilesX - 1) ? w - tx * RFB_TILE : RFB_TILE;
            int px = tx * RFB_TILE, py = ty * RFB_TILE;
            int dy, dx, tried = 0;
            if (tw < RFB_CR_PROBE || th < RFB_CR_PROBE) continue;
            if (!rfb_tile_changed(now, prev, w, px, py, tw, th)) continue;
            if (!rfb_cr_block_interesting(now, w, px, py)) continue;
            probes++;

            /* Nearest shifts first: a small movement is the likely one, and the
               first full match at the smallest distance is taken. */
            for (dy = -RFB_CR_SEARCH; dy <= RFB_CR_SEARCH; dy++) {
                for (dx = -RFB_CR_SEARCH; dx <= RFB_CR_SEARCH; dx++) {
                    int score, sy, sx;
                    if (dx == 0 && dy == 0) continue;
                    if (px + dx < 0 || py + dy < 0) continue;
                    if (px + dx + RFB_CR_PROBE > w || py + dy + RFB_CR_PROBE > h) continue;
                    if (!rfb_cr_block_equal(now, prev, w, px, py, px + dx, py + dy))
                        continue;
                    /* Bounded on purpose: a repeating pattern makes the block
                       test succeed at many offsets, and scoring each one is the
                       expensive part. */
                    if (++tried > 24) { dy = RFB_CR_SEARCH + 1; break; }

                    score = 0;
                    for (sy = 0; sy < tilesY; sy++) {
                        int sth = (sy == tilesY - 1) ? h - sy * RFB_TILE : RFB_TILE;
                        for (sx = 0; sx < tilesX; sx++) {
                            int stw = (sx == tilesX - 1) ? w - sx * RFB_TILE : RFB_TILE;
                            int qx = sx * RFB_TILE, qy = sy * RFB_TILE;
                            unsigned long no, po;
                            if (!rfb_tile_changed(now, prev, w, qx, qy, stw, sth)) continue;
                            if (qx + dx < 0 || qy + dy < 0) continue;
                            if (qx + dx + stw > w || qy + dy + sth > h) continue;
                            no = ((unsigned long)qy * w + qx) * 4;
                            po = ((unsigned long)(qy + dy) * w + qx + dx) * 4;
                            /* First row only: the full check happens once the
                               winner is known. */
                            if (!b_memcmp(now + no, prev + po, (unsigned long)stw * 4))
                                score++;
                        }
                    }
                    if (score > bestScore) {
                        bestScore = score;
                        cr->sdx = dx; cr->sdy = dy; cr->have = 1;
                    }
                }
            }
        }
    }
    /* One tile's worth of movement is not worth a rectangle: the header costs
       16 bytes and Hextile would likely spend less on a single tile. */
    if (bestScore < 2) { cr->have = 0; cr->sdx = cr->sdy = 0; }
}

/* Send only what changed since `prev`, as one rectangle per run of
 * horizontally adjacent changed tiles.
 *
 * WHY THIS EXISTS. The loop below used to answer every FramebufferUpdateRequest
 * with ONE full-screen rectangle and to ignore the request's `incremental`
 * flag — the comment above the old rfb_send_frame said so plainly. Measured
 * against the demo target (1280x800), that is 4 MB of uncompressed Raw pixels
 * per frame whatever is on screen: a clock second-hand cost the same as a video.
 * The viewer's own "skip unchanged frames" guard could never fire, because every
 * update carried the whole screen.
 *
 * A zero-rectangle update is legal RFB and is exactly what "nothing changed"
 * should look like, so an idle desktop now costs 16 bytes per poll instead of
 * 4 MB.
 *
 * `hx` is non-null when the client offered Hextile AND the scratch could be
 * allocated; otherwise every rectangle goes out as Raw, which every viewer
 * supports. `cr` is non-null when the client offered CopyRect and its tile map
 * could be allocated.
 *
 * Returns 0, or -1 on a write error. `force` sends everything regardless, which
 * is what the first frame and a non-incremental request need. */
static int rfb_send_delta(rfb_ops *o, const rfb_pixfmt *cf,
                          const unsigned char *bgra, unsigned char *prev,
                          unsigned char *out, int w, int h, int force,
                          rfb_hex *hx, rfb_copy *cr) {
    unsigned char hdr[16];
    int tilesX = (w + RFB_TILE - 1) / RFB_TILE;
    int tilesY = (h + RFB_TILE - 1) / RFB_TILE;
    int ty, tx, nrects = 0;

    if (force) {
        hdr[0] = 0; hdr[1] = 0;
        wr_be16(hdr + 2, 1);
        wr_be16(hdr + 4, 0);
        wr_be16(hdr + 6, 0);
        wr_be16(hdr + 8, (unsigned short)w);
        wr_be16(hdr + 10, (unsigned short)h);
        wr_be32(hdr + 12, hx ? RFB_ENC_HEXTILE : RFB_ENC_RAW);
        if (rfb_send_all(o, hdr, 16) < 0) return -1;
        if (hx) {
            if (rfb_send_hextile(o, cf, hx, bgra, w, 0, 0, w, h) < 0) return -1;
        } else {
            if (rfb_send_rect_pixels(o, cf, bgra, out, w, 0, 0, w, h) < 0) return -1;
        }
        b_memcpy(prev, bgra, (unsigned long)w * h * 4);
        return 0;
    }

    /* Which tiles can be MOVED instead of described. Verified in full here, so
       nothing downstream relies on the shift having been guessed correctly. */
    if (cr) {
        rfb_cr_find_shift(cr, bgra, prev, w, h, tilesX, tilesY);
        for (ty = 0; ty < tilesY; ty++) {
            int th = (ty == tilesY - 1) ? h - ty * RFB_TILE : RFB_TILE;
            for (tx = 0; tx < tilesX; tx++) {
                int tw = (tx == tilesX - 1) ? w - tx * RFB_TILE : RFB_TILE;
                int px = tx * RFB_TILE, py = ty * RFB_TILE;
                cr->tile[ty * tilesX + tx] = 0;
                if (!cr->have) continue;
                if (!rfb_tile_changed(bgra, prev, w, px, py, tw, th)) continue;
                if (rfb_cr_tile_copyable(bgra, prev, w, h, px, py, tw, th,
                                         cr->sdx, cr->sdy))
                    cr->tile[ty * tilesX + tx] = 1;
            }
        }
    }

    /* First pass: count the rectangles, because number-of-rectangles precedes
     * them on the wire and this protocol has no way to revise it. */
    for (ty = 0; ty < tilesY; ty++) {
        int th = (ty == tilesY - 1) ? h - ty * RFB_TILE : RFB_TILE;
        for (tx = 0; tx < tilesX; ) {
            int tw = (tx == tilesX - 1) ? w - tx * RFB_TILE : RFB_TILE;
            int copyable;
            if (!rfb_tile_changed(bgra, prev, w, tx * RFB_TILE, ty * RFB_TILE, tw, th)) {
                tx++;
                continue;
            }
            /* Copyable and describable tiles cannot share a rectangle: they are
               different encodings. A run therefore breaks when the kind
               changes, which is also why this pass has to ask. */
            copyable = cr && cr->tile[ty * tilesX + tx];
            while (tx < tilesX) {
                int ntw = (tx == tilesX - 1) ? w - tx * RFB_TILE : RFB_TILE;
                if (!rfb_tile_changed(bgra, prev, w, tx * RFB_TILE, ty * RFB_TILE, ntw, th)) break;
                if ((cr && cr->tile[ty * tilesX + tx] ? 1 : 0) != (copyable ? 1 : 0)) break;
                tx++;
            }
            nrects++;
        }
    }

    hdr[0] = 0; hdr[1] = 0;
    wr_be16(hdr + 2, (unsigned short)nrects);
    if (rfb_send_all(o, hdr, 4) < 0) return -1;
    if (nrects == 0) return 0;              /* legal, and the whole point */

    /* SECOND PASS, PART ONE: the CopyRects, and they go FIRST.
     *
     * Their source is the client's framebuffer, which still holds the previous
     * frame only until a Hextile rectangle in this same update overwrites part
     * of it. Sending them first is what makes "source = prev" true.
     *
     * The destination order follows the shift's sign — the memmove rule. With a
     * single shift for the whole frame, a destination that is also another
     * rectangle's source has to be written after that source is read: when the
     * source lies above (sdy < 0) the rows are emitted bottom-up, and when it
     * lies to the left (sdx < 0) the runs in a row are emitted right-to-left.
     * Overlap WITHIN one rectangle is the viewer's business and every viewer
     * handles it, because that is what scrolling is. */
    if (cr && cr->have) {
        /* Rows, however, DO need the direction: they are adjacent, so there is
           no separating tile to make the overlap impossible. Falsified — not
           reversing them puts 2063 wrong pixels on the screen. */
        int y0 = (cr->sdy < 0) ? tilesY - 1 : 0;
        int y1 = (cr->sdy < 0) ? -1 : tilesY;
        int ystep = (cr->sdy < 0) ? -1 : 1;
        for (ty = y0; ty != y1; ty += ystep) {
            int th = (ty == tilesY - 1) ? h - ty * RFB_TILE : RFB_TILE;
            int nruns = 0, i;
            for (tx = 0; tx < tilesX; ) {
                int startX, runTiles = 0;
                if (!cr->tile[ty * tilesX + tx]) { tx++; continue; }
                startX = tx * RFB_TILE;
                while (tx < tilesX && cr->tile[ty * tilesX + tx]) {
                    runTiles += (tx == tilesX - 1) ? w - tx * RFB_TILE : RFB_TILE;
                    tx++;
                }
                if (nruns < RFB_CR_MAXTX) {
                    cr->runStart[nruns] = startX;
                    cr->runLen[nruns] = runTiles;
                    nruns++;
                }
            }
            /* Runs inside a row go out left to right regardless of the shift's
               horizontal sign, and that is PROVEN rather than hoped: see the
               compile-time check on RFB_CR_SEARCH above. An earlier version
               reversed them when sdx < 0, which no test could distinguish from
               this one — because the case it guarded against cannot arise. */
            for (i = 0; i < nruns; i++) {
                int sx = cr->runStart[i], sw = cr->runLen[i];
                wr_be16(hdr + 0, (unsigned short)sx);
                wr_be16(hdr + 2, (unsigned short)(ty * RFB_TILE));
                wr_be16(hdr + 4, (unsigned short)sw);
                wr_be16(hdr + 6, (unsigned short)th);
                wr_be32(hdr + 8, RFB_ENC_COPYRECT);
                wr_be16(hdr + 12, (unsigned short)(sx + cr->sdx));
                wr_be16(hdr + 14, (unsigned short)(ty * RFB_TILE + cr->sdy));
                if (rfb_send_all(o, hdr, 16) < 0) return -1;
            }
        }
    }

    /* SECOND PASS, PART TWO: everything that has to be described. */
    for (ty = 0; ty < tilesY; ty++) {
        int th = (ty == tilesY - 1) ? h - ty * RFB_TILE : RFB_TILE;
        for (tx = 0; tx < tilesX; ) {
            int startX, runTiles = 0, rw;
            int tw = (tx == tilesX - 1) ? w - tx * RFB_TILE : RFB_TILE;
            if (!rfb_tile_changed(bgra, prev, w, tx * RFB_TILE, ty * RFB_TILE, tw, th)
                || (cr && cr->tile[ty * tilesX + tx])) {
                tx++;
                continue;
            }
            startX = tx * RFB_TILE;
            while (tx < tilesX) {
                int ntw = (tx == tilesX - 1) ? w - tx * RFB_TILE : RFB_TILE;
                if (!rfb_tile_changed(bgra, prev, w, tx * RFB_TILE, ty * RFB_TILE, ntw, th)) break;
                if (cr && cr->tile[ty * tilesX + tx]) break;
                runTiles += ntw;
                tx++;
            }
            rw = runTiles;
            wr_be16(hdr + 0, (unsigned short)startX);
            wr_be16(hdr + 2, (unsigned short)(ty * RFB_TILE));
            wr_be16(hdr + 4, (unsigned short)rw);
            wr_be16(hdr + 6, (unsigned short)th);
            wr_be32(hdr + 8, hx ? RFB_ENC_HEXTILE : RFB_ENC_RAW);
            if (rfb_send_all(o, hdr, 12) < 0) return -1;
            if (hx) {
                if (rfb_send_hextile(o, cf, hx, bgra, w, startX, ty * RFB_TILE, rw, th) < 0)
                    return -1;
            } else if (rfb_send_rect_pixels(o, cf, bgra, out, w, startX, ty * RFB_TILE, rw, th) < 0) {
                return -1;
            }
        }
    }
    b_memcpy(prev, bgra, (unsigned long)w * h * 4);
    return 0;
}

/* Send a full-screen FramebufferUpdate (single Raw rectangle). Retained for the
 * forced path; rfb_send_delta calls into the same packing. */
static int rfb_send_frame(rfb_ops *o, const rfb_pixfmt *cf,
                          unsigned char *bgra, unsigned char *out,
                          int w, int h) {
    unsigned char hdr[16];
    int bpp = cf->bpp ? cf->bpp : 32;
    int nbytes = bpp / 8, x, y;
    unsigned long rowbytes = (unsigned long)w * nbytes;

    /* FramebufferUpdate header */
    hdr[0] = 0;                 /* message-type */
    hdr[1] = 0;                 /* padding */
    wr_be16(hdr + 2, 1);        /* number-of-rectangles */
    wr_be16(hdr + 4, 0);        /* x */
    wr_be16(hdr + 6, 0);        /* y */
    wr_be16(hdr + 8, (unsigned short)w);
    wr_be16(hdr + 10, (unsigned short)h);
    wr_be32(hdr + 12, 0);       /* encoding-type = Raw */
    if (rfb_send_all(o, hdr, 16) < 0) return -1;

    /* Pack + send row by row to bound the output buffer to one row. */
    for (y = 0; y < h; y++) {
        unsigned char *srow = bgra + (unsigned long)y * w * 4;
        unsigned char *drow = out;
        for (x = 0; x < w; x++) {
            unsigned char *s = srow + x * 4;   /* B,G,R,A */
            rfb_pack_pixel(drow + x * nbytes, cf, s[2], s[1], s[0]);
        }
        if (rfb_send_all(o, out, (int)rowbytes) < 0) return -1;
    }
    return 0;
}

/* Main serve loop. Runs until the client disconnects or an error occurs,
 * then returns the number of frames served (>=0) or a negative error. */
static int rfb_serve(rfb_ops *o) {
    rfb_pixfmt cf;
    unsigned char b[32];
    int w = 0, h = 0;
    unsigned char *bgra = 0, *outrow = 0, *prev = 0;
    rfb_hex *hx = 0;
    rfb_copy *cr = 0;
    int cli_hextile = 0, cli_copyrect = 0;
    int frames = 0, rc = 0, haveprev = 0;

    if (o->get_size(o->ctx, &w, &h) != 0 || w <= 0 || h <= 0) return -100;
    if (w > 8192) w = 8192;
    if (h > 8192) h = 8192;

    /* Default client format = our advertised format until SetPixelFormat. */
    cf.bpp = 32; cf.depth = 24; cf.big_endian = 0; cf.true_colour = 1;
    cf.red_max = cf.green_max = cf.blue_max = 255;
    cf.red_shift = 16; cf.green_shift = 8; cf.blue_shift = 0;

    if (rfb_handshake(o) != 0) return -101;
    if (rfb_server_init(o, w, h) < 0) return -102;

    bgra   = (unsigned char *)o->alloc(o->ctx, (unsigned long)w * h * 4);
    outrow = (unsigned char *)o->alloc(o->ctx, (unsigned long)w * 4 + 16);
    /* prev holds the last frame sent, so only the tiles that moved go on the
     * wire. It doubles this BOF's buffer footprint (4 MB at 1280x800); the
     * trade is one allocation against 4 MB per frame forever. If it cannot be
     * had, the loop falls back to full frames rather than failing. */
    prev   = (unsigned char *)o->alloc(o->ctx, (unsigned long)w * h * 4);
    if (!bgra || !outrow) { rc = -103; goto done; }

    for (;;) {
        int t;
        if (rfb_recv_all(o, b, 1) < 0) break;   /* client closed */
        t = b[0];
        if (t == RFB_SET_PIXEL_FORMAT) {
            if (rfb_recv_all(o, b, 3 + 16) < 0) break;   /* 3 pad + format */
            rfb_read_pixfmt(b + 3, &cf);
            if (cf.bpp != 8 && cf.bpp != 16 && cf.bpp != 32) cf.bpp = 32;
        } else if (t == RFB_SET_ENCODINGS) {
            unsigned short n; int i;
            if (rfb_recv_all(o, b, 3) < 0) break;   /* 1 pad + u16 count */
            n = rd_be16(b + 1);
            /* The list used to be read and thrown away, so the server could not
               have used anything but Raw even if the client preferred otherwise.
               Hextile is taken whenever it is offered: this server implements
               Raw and Hextile only, so there is no better choice to pass over.
               A client that does not list it keeps getting Raw. */
            for (i = 0; i < (int)n; i++) {
                if (rfb_recv_all(o, b, 4) < 0) { rc = -1; break; }
                if (rd_be32(b) == RFB_ENC_HEXTILE) cli_hextile = 1;
                if (rd_be32(b) == RFB_ENC_COPYRECT) cli_copyrect = 1;
            }
            if (rc < 0) break;
            if (cli_hextile && !hx) {
                /* One allocation for the whole session. If it cannot be had the
                   server keeps speaking Raw rather than failing — a viewer that
                   works is worth more than one that is efficient. */
                hx = (rfb_hex *)o->alloc(o->ctx, (unsigned long)sizeof(rfb_hex));
                if (hx) {
                    b_memset(hx, 0, sizeof(rfb_hex));
                } else if (o->logf) {
                    o->logf(o->ctx, "hextile scratch unavailable; staying on Raw");
                }
            }
            if (cli_copyrect && !cr) {
                /* One tile flag per 64x64 tile, allocated once. Without it the
                   server simply describes everything, which is what it did
                   before CopyRect existed. */
                cr = (rfb_copy *)o->alloc(o->ctx, (unsigned long)sizeof(rfb_copy));
                if (cr) {
                    int ntiles = ((w + RFB_TILE - 1) / RFB_TILE)
                               * ((h + RFB_TILE - 1) / RFB_TILE);
                    b_memset(cr, 0, sizeof(rfb_copy));
                    cr->tile = (unsigned char *)o->alloc(o->ctx, (unsigned long)ntiles);
                    if (cr->tile) {
                        b_memset(cr->tile, 0, (unsigned long)ntiles);
                    } else {
                        o->freem(o->ctx, cr);
                        cr = 0;
                    }
                }
                if (!cr && o->logf)
                    o->logf(o->ctx, "copyrect map unavailable; describing every tile");
            }
        } else if (t == RFB_FB_UPDATE_REQUEST) {
            int force;
            if (rfb_recv_all(o, b, 9) < 0) break;   /* incr + x/y/w/h */
            if (o->capture(o->ctx, bgra, w, h) != 0) { rc = -104; break; }
            /* b[0] is the incremental flag, and it used to be dropped on the
             * floor. 0 means the client wants everything; so does the first
             * frame, and so does a run with no prev buffer. */
            force = (b[0] == 0) || !haveprev || !prev;
            if (prev) {
                if (rfb_send_delta(o, &cf, bgra, prev, outrow, w, h, force, hx, cr) < 0) break;
                haveprev = 1;
            } else {
                if (rfb_send_frame(o, &cf, bgra, outrow, w, h) < 0) break;
            }
            frames++;
        } else if (t == RFB_KEY_EVENT) {
            if (rfb_recv_all(o, b, 7) < 0) break;   /* down + 2 pad + keysym */
            o->key(o->ctx, b[0], rd_be32(b + 3));
        } else if (t == RFB_POINTER_EVENT) {
            if (rfb_recv_all(o, b, 5) < 0) break;   /* mask + x + y */
            o->pointer(o->ctx, b[0], rd_be16(b + 1), rd_be16(b + 3));
        } else if (t == RFB_CLIENT_CUT_TEXT) {
            unsigned int len; unsigned int got = 0;
            if (rfb_recv_all(o, b, 7) < 0) break;   /* 3 pad + u32 len */
            len = rd_be32(b + 3);
            while (got < len) {                     /* drain + discard */
                int chunk = (int)((len - got) > 32 ? 32 : (len - got));
                if (rfb_recv_all(o, b, chunk) < 0) { rc = -1; break; }
                got += chunk;
            }
            if (rc < 0) break;
        } else {
            break; /* unknown message: bail cleanly */
        }
    }

done:
    if (cr) {
        if (cr->tile) o->freem(o->ctx, cr->tile);
        o->freem(o->ctx, cr);
    }
    if (hx)     o->freem(o->ctx, hx);
    if (bgra)   o->freem(o->ctx, bgra);
    if (outrow) o->freem(o->ctx, outrow);
    if (prev)   o->freem(o->ctx, prev);
    return rc < 0 ? rc : frames;
}

#endif /* RACCOON_RFB_H */
