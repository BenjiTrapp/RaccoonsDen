/*
 * Minimal growable byte buffer and little-endian frame encoder.
 *
 * Used on the hot path, so every helper is allocation-light: buffers are
 * reused across frames and only grow.
 */

#ifndef TLSI_FRAME_H
#define TLSI_FRAME_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>

#include "protocol.h"

typedef struct {
    uint8_t *data;
    size_t   len;
    size_t   cap;
    int      oom; /* sticky: a growth failed, contents are unusable */
} tlsi_buf;

static inline void tlsi_buf_init(tlsi_buf *b) {
    b->data = NULL;
    b->len = 0;
    b->cap = 0;
    b->oom = 0;
}

static inline void tlsi_buf_free(tlsi_buf *b) {
    free(b->data);
    tlsi_buf_init(b);
}

static inline void tlsi_buf_reset(tlsi_buf *b) {
    b->len = 0;
    b->oom = 0;
}

static inline int tlsi_buf_reserve(tlsi_buf *b, size_t extra) {
    if (b->oom)
        return -1;
    if (b->len + extra <= b->cap)
        return 0;
    size_t want = b->cap ? b->cap : 512;
    while (want < b->len + extra) {
        /* Guard against overflow on absurd requests. */
        if (want > (SIZE_MAX / 2)) {
            b->oom = 1;
            return -1;
        }
        want *= 2;
    }
    uint8_t *next = (uint8_t *)realloc(b->data, want);
    if (!next) {
        b->oom = 1;
        return -1;
    }
    b->data = next;
    b->cap = want;
    return 0;
}

static inline void tlsi_put(tlsi_buf *b, const void *src, size_t n) {
    if (tlsi_buf_reserve(b, n) != 0)
        return;
    memcpy(b->data + b->len, src, n);
    b->len += n;
}

static inline void tlsi_u8(tlsi_buf *b, uint8_t v) {
    tlsi_put(b, &v, 1);
}

static inline void tlsi_u16(tlsi_buf *b, uint16_t v) {
    uint8_t t[2] = {(uint8_t)(v & 0xff), (uint8_t)(v >> 8)};
    tlsi_put(b, t, 2);
}

static inline void tlsi_u32(tlsi_buf *b, uint32_t v) {
    uint8_t t[4] = {(uint8_t)(v), (uint8_t)(v >> 8), (uint8_t)(v >> 16), (uint8_t)(v >> 24)};
    tlsi_put(b, t, 4);
}

static inline void tlsi_u64(tlsi_buf *b, uint64_t v) {
    uint8_t t[8];
    for (int i = 0; i < 8; i++)
        t[i] = (uint8_t)(v >> (8 * i));
    tlsi_put(b, t, 8);
}

/* Length-prefixed string. NULL is encoded as empty. Longer than 65535 is
 * clipped, which only affects cosmetic metadata fields. */
static inline void tlsi_str(tlsi_buf *b, const char *s) {
    size_t n = s ? strlen(s) : 0;
    if (n > 0xffff)
        n = 0xffff;
    tlsi_u16(b, (uint16_t)n);
    if (n)
        tlsi_put(b, s, n);
}

/*
 * Frame framing. Callers do:
 *
 *   tlsi_buf_reset(&b);
 *   tlsi_frame_begin(&b, TLSI_FRAME_DATA, 0);
 *   ... append payload ...
 *   tlsi_frame_end(&b);
 *
 * The length field is backpatched by tlsi_frame_end.
 */
static inline void tlsi_frame_begin(tlsi_buf *b, uint8_t type, uint16_t flags) {
    tlsi_u8(b, TLSI_MAGIC0);
    tlsi_u8(b, TLSI_MAGIC1);
    tlsi_u8(b, TLSI_MAGIC2);
    tlsi_u8(b, TLSI_MAGIC3);
    tlsi_u8(b, TLSI_PROTO_VERSION);
    tlsi_u8(b, type);
    tlsi_u16(b, flags);
    tlsi_u32(b, 0); /* length placeholder at offset 8 */
}

static inline void tlsi_frame_end(tlsi_buf *b) {
    if (b->oom || b->len < TLSI_HEADER_LEN)
        return;
    uint32_t n = (uint32_t)(b->len - TLSI_HEADER_LEN);
    b->data[8] = (uint8_t)(n);
    b->data[9] = (uint8_t)(n >> 8);
    b->data[10] = (uint8_t)(n >> 16);
    b->data[11] = (uint8_t)(n >> 24);
}

static inline void tlsi_frame_set_flags(tlsi_buf *b, uint16_t flags) {
    if (b->oom || b->len < TLSI_HEADER_LEN)
        return;
    b->data[6] = (uint8_t)(flags & 0xff);
    b->data[7] = (uint8_t)(flags >> 8);
}

#endif /* TLSI_FRAME_H */
