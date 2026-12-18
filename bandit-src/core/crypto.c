/*
 * crypto.c — ChaCha20-Poly1305 (RFC 8439) and SHA-256, hand-written and
 * freestanding. No tables of pointers, no OS crypto provider.
 *
 * Why hand-written rather than CNG/BCrypt: BCrypt would be ~1.5 KB smaller and
 * would pick up AES-NI, but it costs a bcrypt.dll import and puts every
 * operation through a provider that is instrumented. Bandit pays the size.
 *
 * ChaCha20 over AES-GCM for the same reason it is the cheaper half of the
 * choice: no S-box and no GF(2^128) multiply table, so the code is smaller AND
 * constant-time by construction on a target with no AES-NI.
 *
 * Verification: pkg/bandit/kat_test.go drives these three primitives through
 * bandit-src/hosttest and compares them against Go's golang.org/x/crypto
 * chacha20poly1305 and crypto/sha256, including the RFC 8439 2.8.2 vector.
 */
#include "bandit.h"

/* ------------------------------------------------------------------ */
/* little-endian helpers                                              */
/* ------------------------------------------------------------------ */

static u32 ld32(const u8 *p) {
    return (u32)p[0] | ((u32)p[1] << 8) | ((u32)p[2] << 16) | ((u32)p[3] << 24);
}
static void st32(u8 *p, u32 v) {
    p[0] = (u8)v; p[1] = (u8)(v >> 8); p[2] = (u8)(v >> 16); p[3] = (u8)(v >> 24);
}
static void st64(u8 *p, u64 v) {
    st32(p, (u32)v); st32(p + 4, (u32)(v >> 32));
}
static u32 rotl32(u32 v, int n) { return (v << n) | (v >> (32 - n)); }

/* ------------------------------------------------------------------ */
/* ChaCha20                                                            */
/* ------------------------------------------------------------------ */

#define QR(a, b, c, d)                                   \
    a += b; d ^= a; d = rotl32(d, 16);                   \
    c += d; b ^= c; b = rotl32(b, 12);                   \
    a += b; d ^= a; d = rotl32(d, 8);                    \
    c += d; b ^= c; b = rotl32(b, 7)

/* chacha_block writes the 64-byte keystream block for (key, counter, nonce). */
static void chacha_block(const u8 key[32], u32 counter, const u8 nonce[12], u8 out[64]) {
    u32 s[16], x[16];
    int i;

    /* "expand 32-byte k" as four constants — no string literal, no .rdata. */
    s[0] = 0x61707865u; s[1] = 0x3320646eu; s[2] = 0x79622d32u; s[3] = 0x6b206574u;
    for (i = 0; i < 8; i++) s[4 + i] = ld32(key + 4 * i);
    s[12] = counter;
    for (i = 0; i < 3; i++) s[13 + i] = ld32(nonce + 4 * i);

    for (i = 0; i < 16; i++) x[i] = s[i];
    for (i = 0; i < 10; i++) {
        QR(x[0], x[4], x[8],  x[12]);
        QR(x[1], x[5], x[9],  x[13]);
        QR(x[2], x[6], x[10], x[14]);
        QR(x[3], x[7], x[11], x[15]);
        QR(x[0], x[5], x[10], x[15]);
        QR(x[1], x[6], x[11], x[12]);
        QR(x[2], x[7], x[8],  x[13]);
        QR(x[3], x[4], x[9],  x[14]);
    }
    for (i = 0; i < 16; i++) st32(out + 4 * i, x[i] + s[i]);
}

static void chacha20_xor(const u8 key[32], u32 counter, const u8 nonce[12],
                         const u8 *in, u64 n, u8 *out) {
    u8 ks[64];
    u64 i = 0;
    while (i < n) {
        u64 take = n - i;
        u64 j;
        if (take > 64) take = 64;
        chacha_block(key, counter, nonce, ks);
        counter++;
        for (j = 0; j < take; j++) out[i + j] = (u8)(in[i + j] ^ ks[j]);
        i += take;
    }
    b_memset(ks, 0, sizeof(ks));
}

/* ------------------------------------------------------------------ */
/* Poly1305 (donna-32 shape: 5 limbs of 26 bits)                       */
/* ------------------------------------------------------------------ */

typedef struct {
    u32 r[5];
    u32 h[5];
    u32 pad[4];
    u8  buf[16];
    u64 leftover;
} poly_t;

static void poly_init(poly_t *st, const u8 key[32]) {
    st->r[0] = (ld32(key + 0)) & 0x3ffffffu;
    st->r[1] = (ld32(key + 3) >> 2) & 0x3ffff03u;
    st->r[2] = (ld32(key + 6) >> 4) & 0x3ffc0ffu;
    st->r[3] = (ld32(key + 9) >> 6) & 0x3f03fffu;
    st->r[4] = (ld32(key + 12) >> 8) & 0x00fffffu;
    st->h[0] = st->h[1] = st->h[2] = st->h[3] = st->h[4] = 0;
    st->pad[0] = ld32(key + 16);
    st->pad[1] = ld32(key + 20);
    st->pad[2] = ld32(key + 24);
    st->pad[3] = ld32(key + 28);
    st->leftover = 0;
}

static void poly_blocks(poly_t *st, const u8 *m, u64 n, int final) {
    const u32 hibit = final ? 0 : (1u << 24);
    u32 r0 = st->r[0], r1 = st->r[1], r2 = st->r[2], r3 = st->r[3], r4 = st->r[4];
    u32 s1 = r1 * 5, s2 = r2 * 5, s3 = r3 * 5, s4 = r4 * 5;
    u32 h0 = st->h[0], h1 = st->h[1], h2 = st->h[2], h3 = st->h[3], h4 = st->h[4];

    while (n >= 16) {
        u64 d0, d1, d2, d3, d4;
        u32 c;

        h0 += (ld32(m + 0)) & 0x3ffffffu;
        h1 += (ld32(m + 3) >> 2) & 0x3ffffffu;
        h2 += (ld32(m + 6) >> 4) & 0x3ffffffu;
        h3 += (ld32(m + 9) >> 6) & 0x3ffffffu;
        h4 += (ld32(m + 12) >> 8) | hibit;

        d0 = (u64)h0 * r0 + (u64)h1 * s4 + (u64)h2 * s3 + (u64)h3 * s2 + (u64)h4 * s1;
        d1 = (u64)h0 * r1 + (u64)h1 * r0 + (u64)h2 * s4 + (u64)h3 * s3 + (u64)h4 * s2;
        d2 = (u64)h0 * r2 + (u64)h1 * r1 + (u64)h2 * r0 + (u64)h3 * s4 + (u64)h4 * s3;
        d3 = (u64)h0 * r3 + (u64)h1 * r2 + (u64)h2 * r1 + (u64)h3 * r0 + (u64)h4 * s4;
        d4 = (u64)h0 * r4 + (u64)h1 * r3 + (u64)h2 * r2 + (u64)h3 * r1 + (u64)h4 * r0;

        c  = (u32)(d0 >> 26); h0 = (u32)d0 & 0x3ffffffu;
        d1 += c; c = (u32)(d1 >> 26); h1 = (u32)d1 & 0x3ffffffu;
        d2 += c; c = (u32)(d2 >> 26); h2 = (u32)d2 & 0x3ffffffu;
        d3 += c; c = (u32)(d3 >> 26); h3 = (u32)d3 & 0x3ffffffu;
        d4 += c; c = (u32)(d4 >> 26); h4 = (u32)d4 & 0x3ffffffu;
        h0 += c * 5; c = h0 >> 26; h0 &= 0x3ffffffu;
        h1 += c;

        m += 16;
        n -= 16;
    }
    st->h[0] = h0; st->h[1] = h1; st->h[2] = h2; st->h[3] = h3; st->h[4] = h4;
}

static void poly_update(poly_t *st, const u8 *m, u64 n) {
    if (st->leftover) {
        u64 want = 16 - st->leftover;
        if (want > n) want = n;
        b_memcpy(st->buf + st->leftover, m, want);
        st->leftover += want;
        m += want;
        n -= want;
        if (st->leftover < 16) return;
        poly_blocks(st, st->buf, 16, 0);
        st->leftover = 0;
    }
    if (n >= 16) {
        u64 want = n & ~((u64)15);
        poly_blocks(st, m, want, 0);
        m += want;
        n -= want;
    }
    if (n) {
        b_memcpy(st->buf + st->leftover, m, n);
        st->leftover += n;
    }
}

static void poly_finish(poly_t *st, u8 mac[16]) {
    u32 h0, h1, h2, h3, h4, c, g0, g1, g2, g3, g4, mask;
    u64 f;

    if (st->leftover) {
        u64 i = st->leftover;
        st->buf[i++] = 1;
        for (; i < 16; i++) st->buf[i] = 0;
        poly_blocks(st, st->buf, 16, 1);
    }

    h0 = st->h[0]; h1 = st->h[1]; h2 = st->h[2]; h3 = st->h[3]; h4 = st->h[4];

    c = h1 >> 26; h1 &= 0x3ffffffu;
    h2 += c; c = h2 >> 26; h2 &= 0x3ffffffu;
    h3 += c; c = h3 >> 26; h3 &= 0x3ffffffu;
    h4 += c; c = h4 >> 26; h4 &= 0x3ffffffu;
    h0 += c * 5; c = h0 >> 26; h0 &= 0x3ffffffu;
    h1 += c;

    g0 = h0 + 5; c = g0 >> 26; g0 &= 0x3ffffffu;
    g1 = h1 + c; c = g1 >> 26; g1 &= 0x3ffffffu;
    g2 = h2 + c; c = g2 >> 26; g2 &= 0x3ffffffu;
    g3 = h3 + c; c = g3 >> 26; g3 &= 0x3ffffffu;
    g4 = h4 + c - (1u << 26);

    mask = (g4 >> 31) - 1;          /* 0xffffffff if g >= 2^130-5 */
    g0 &= mask; g1 &= mask; g2 &= mask; g3 &= mask; g4 &= mask;
    mask = ~mask;
    h0 = (h0 & mask) | g0;
    h1 = (h1 & mask) | g1;
    h2 = (h2 & mask) | g2;
    h3 = (h3 & mask) | g3;
    h4 = (h4 & mask) | g4;

    h0 = (h0 | (h1 << 26)) & 0xffffffffu;
    h1 = ((h1 >> 6) | (h2 << 20)) & 0xffffffffu;
    h2 = ((h2 >> 12) | (h3 << 14)) & 0xffffffffu;
    h3 = ((h3 >> 18) | (h4 << 8)) & 0xffffffffu;

    f = (u64)h0 + st->pad[0]; h0 = (u32)f;
    f = (u64)h1 + st->pad[1] + (f >> 32); h1 = (u32)f;
    f = (u64)h2 + st->pad[2] + (f >> 32); h2 = (u32)f;
    f = (u64)h3 + st->pad[3] + (f >> 32); h3 = (u32)f;

    st32(mac + 0, h0); st32(mac + 4, h1); st32(mac + 8, h2); st32(mac + 12, h3);
    b_memset(st, 0, sizeof(*st));
}

/* ------------------------------------------------------------------ */
/* AEAD_CHACHA20_POLY1305 (RFC 8439 §2.8)                              */
/* ------------------------------------------------------------------ */

static void aead_tag(const u8 key[32], const u8 nonce[12],
                     const u8 *aad, u64 aad_n, const u8 *ct, u64 ct_n, u8 tag[16]) {
    u8 pk[64], zero[16], len[16];
    poly_t st;

    chacha_block(key, 0, nonce, pk);
    poly_init(&st, pk);
    b_memset(zero, 0, sizeof(zero));

    poly_update(&st, aad, aad_n);
    if (aad_n & 15) poly_update(&st, zero, 16 - (aad_n & 15));
    poly_update(&st, ct, ct_n);
    if (ct_n & 15) poly_update(&st, zero, 16 - (ct_n & 15));
    st64(len + 0, aad_n);
    st64(len + 8, ct_n);
    poly_update(&st, len, 16);
    poly_finish(&st, tag);

    b_memset(pk, 0, sizeof(pk));
}

int aead_seal(const u8 key[32], const u8 nonce[12], const u8 *aad, u64 aad_n,
              const u8 *pt, u64 pt_n, u8 *out) {
    chacha20_xor(key, 1, nonce, pt, pt_n, out);
    aead_tag(key, nonce, aad, aad_n, out, pt_n, out + pt_n);
    return 0;
}

int aead_open(const u8 key[32], const u8 nonce[12], const u8 *aad, u64 aad_n,
              const u8 *ct, u64 ct_n, u8 *out) {
    u8 tag[16];
    u64 n;
    u8 diff = 0;
    u64 i;

    if (ct_n < BW_TAG) return -1;
    n = ct_n - BW_TAG;
    aead_tag(key, nonce, aad, aad_n, ct, n, tag);
    /* constant-time compare — a timing oracle on the tag is a forgery oracle */
    for (i = 0; i < BW_TAG; i++) diff |= (u8)(tag[i] ^ ct[n + i]);
    if (diff) return -1;
    chacha20_xor(key, 1, nonce, ct, n, out);
    return 0;
}

/* ------------------------------------------------------------------ */
/* SHA-256                                                             */
/* ------------------------------------------------------------------ */

static u32 be32(const u8 *p) {
    return ((u32)p[0] << 24) | ((u32)p[1] << 16) | ((u32)p[2] << 8) | (u32)p[3];
}
static void stbe32(u8 *p, u32 v) {
    p[0] = (u8)(v >> 24); p[1] = (u8)(v >> 16); p[2] = (u8)(v >> 8); p[3] = (u8)v;
}
static u32 rotr32(u32 v, int n) { return (v >> n) | (v << (32 - n)); }

static const u32 SHA_K[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u,
    0x923f82a4u, 0xab1c5ed5u, 0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
    0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u, 0xe49b69c1u, 0xefbe4786u,
    0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u,
    0x06ca6351u, 0x14292967u, 0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
    0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u, 0xa2bfe8a1u, 0xa81a664bu,
    0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au,
    0x5b9cca4fu, 0x682e6ff3u, 0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
    0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u,
};

typedef struct {
    u32 h[8];
    u8  buf[64];
    u64 len;
    u64 fill;
} sha_t;

static void sha_compress(sha_t *s, const u8 *p) {
    u32 w[64], a, b, c, d, e, f, g, h, t1, t2;
    int i;
    for (i = 0; i < 16; i++) w[i] = be32(p + 4 * i);
    for (i = 16; i < 64; i++) {
        u32 s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        u32 s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    a = s->h[0]; b = s->h[1]; c = s->h[2]; d = s->h[3];
    e = s->h[4]; f = s->h[5]; g = s->h[6]; h = s->h[7];
    for (i = 0; i < 64; i++) {
        u32 S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        u32 ch = (e & f) ^ ((~e) & g);
        u32 S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        u32 mj = (a & b) ^ (a & c) ^ (b & c);
        t1 = h + S1 + ch + SHA_K[i] + w[i];
        t2 = S0 + mj;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    s->h[0] += a; s->h[1] += b; s->h[2] += c; s->h[3] += d;
    s->h[4] += e; s->h[5] += f; s->h[6] += g; s->h[7] += h;
    b_memset(w, 0, sizeof(w));
}

static void sha_init(sha_t *s) {
    s->h[0] = 0x6a09e667u; s->h[1] = 0xbb67ae85u; s->h[2] = 0x3c6ef372u;
    s->h[3] = 0xa54ff53au; s->h[4] = 0x510e527fu; s->h[5] = 0x9b05688cu;
    s->h[6] = 0x1f83d9abu; s->h[7] = 0x5be0cd19u;
    s->len = 0;
    s->fill = 0;
}

static void sha_update(sha_t *s, const u8 *p, u64 n) {
    s->len += n;
    while (n) {
        u64 take = 64 - s->fill;
        if (take > n) take = n;
        b_memcpy(s->buf + s->fill, p, take);
        s->fill += take;
        p += take;
        n -= take;
        if (s->fill == 64) {
            sha_compress(s, s->buf);
            s->fill = 0;
        }
    }
}

static void sha_final(sha_t *s, u8 out[32]) {
    u64 bits = s->len * 8;
    int i;
    s->buf[s->fill++] = 0x80;
    if (s->fill > 56) {
        while (s->fill < 64) s->buf[s->fill++] = 0;
        sha_compress(s, s->buf);
        s->fill = 0;
    }
    while (s->fill < 56) s->buf[s->fill++] = 0;
    stbe32(s->buf + 56, (u32)(bits >> 32));
    stbe32(s->buf + 60, (u32)bits);
    sha_compress(s, s->buf);
    for (i = 0; i < 8; i++) stbe32(out + 4 * i, s->h[i]);
    b_memset(s, 0, sizeof(*s));
}

void sha256(const u8 *in, u64 n, u8 out[32]) {
    sha_t s;
    sha_init(&s);
    sha_update(&s, in, n);
    sha_final(&s, out);
}

void sha256_2(const u8 *a, u64 an, const u8 *b, u64 bn, u8 out[32]) {
    sha_t s;
    sha_init(&s);
    sha_update(&s, a, an);
    sha_update(&s, b, bn);
    sha_final(&s, out);
}
