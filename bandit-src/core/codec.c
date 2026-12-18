/*
 * codec.c — base64 and a minimal JSON string-field reader.
 *
 * Both exist because the HTTP transport speaks the same JSON+base64 shape as
 * pkg/polling: `{"id":"…","data":"…"}` up, `{"tasks":[{"id":"…","data":"…"}]}`
 * down. That shape passes corporate proxies and content-inspecting WAFs, and it
 * is already what the repo's own tested server emits.
 *
 * json_str is a SCANNER, not a parser: it finds "<key>" and returns the next
 * double-quoted string value. It handles \" and \\ escapes and nothing else —
 * it is deliberately not a JSON implementation, because the only documents it
 * ever reads are the two the handler produces.
 */
#include "bandit.h"

static const u8 B64A[64] = {
    'A','B','C','D','E','F','G','H','I','J','K','L','M','N','O','P',
    'Q','R','S','T','U','V','W','X','Y','Z','a','b','c','d','e','f',
    'g','h','i','j','k','l','m','n','o','p','q','r','s','t','u','v',
    'w','x','y','z','0','1','2','3','4','5','6','7','8','9','+','/',
};

u64 b64_encode(const u8 *in, u64 n, u8 *out) {
    u64 i = 0, o = 0;
    while (i + 3 <= n) {
        u32 v = ((u32)in[i] << 16) | ((u32)in[i + 1] << 8) | (u32)in[i + 2];
        out[o++] = B64A[(v >> 18) & 63];
        out[o++] = B64A[(v >> 12) & 63];
        out[o++] = B64A[(v >> 6) & 63];
        out[o++] = B64A[v & 63];
        i += 3;
    }
    if (n - i == 1) {
        u32 v = (u32)in[i] << 16;
        out[o++] = B64A[(v >> 18) & 63];
        out[o++] = B64A[(v >> 12) & 63];
        out[o++] = '=';
        out[o++] = '=';
    } else if (n - i == 2) {
        u32 v = ((u32)in[i] << 16) | ((u32)in[i + 1] << 8);
        out[o++] = B64A[(v >> 18) & 63];
        out[o++] = B64A[(v >> 12) & 63];
        out[o++] = B64A[(v >> 6) & 63];
        out[o++] = '=';
    }
    return o;
}

static int b64v(u8 c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

i64 b64_decode(const u8 *in, u64 n, u8 *out) {
    u32 acc = 0;
    int bits = 0;
    u64 o = 0, i;
    for (i = 0; i < n; i++) {
        int v;
        if (in[i] == '=') break;
        v = b64v(in[i]);
        if (v < 0) {
            /* tolerate whitespace, reject anything else */
            if (in[i] == '\n' || in[i] == '\r' || in[i] == ' ' || in[i] == '\t') continue;
            return -1;
        }
        acc = (acc << 6) | (u32)v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out[o++] = (u8)((acc >> bits) & 0xFF);
        }
    }
    return (i64)o;
}

i64 json_str(const u8 *doc, u64 n, const char *key, u8 *out, u64 cap) {
    u64 klen = b_strlen(key);
    u64 i;
    if (klen + 2 > n) return -1;
    for (i = 0; i + klen + 2 <= n; i++) {
        u64 j;
        if (doc[i] != '"') continue;
        if (b_memcmp(doc + i + 1, key, klen) != 0) continue;
        if (doc[i + 1 + klen] != '"') continue;
        j = i + 2 + klen;
        while (j < n && (doc[j] == ' ' || doc[j] == ':')) j++;
        if (j >= n || doc[j] != '"') continue;
        j++;
        {
            u64 o = 0;
            while (j < n && doc[j] != '"') {
                u8 c = doc[j];
                if (c == '\\' && j + 1 < n) {
                    j++;
                    c = doc[j];
                }
                if (o < cap) out[o] = c;
                o++;
                j++;
            }
            if (o > cap) return -1;
            return (i64)o;
        }
    }
    return -1;
}
