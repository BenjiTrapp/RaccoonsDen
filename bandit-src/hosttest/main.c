/*
 * hosttest/main.c — host-only harness for the primitives in core/.
 *
 * This exists for one reason: hand-written ChaCha20-Poly1305 and SHA-256 are
 * exactly the kind of code that compiles, runs, produces plausible-looking
 * bytes and is WRONG. pkg/bandit/kat_test.go builds this harness and compares
 * every primitive against golang.org/x/crypto/chacha20poly1305 and
 * crypto/sha256, including the RFC 8439 §2.8.2 vector.
 *
 * It links the SAME .c files the blob does — not a copy — so a divergence
 * between what is tested and what ships is not possible. It is host-only and
 * uses libc for I/O; nothing here is ever part of a target artifact.
 */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#include "../core/bandit.h"

static int unhex(const char *s, u8 *out, u64 cap, u64 *n) {
    u64 len = strlen(s), i;
    if (len % 2) return -1;
    if (len / 2 > cap) return -1;
    for (i = 0; i < len; i += 2) {
        int hi, lo;
        char a = s[i], b = s[i + 1];
        hi = (a >= '0' && a <= '9') ? a - '0' : (a >= 'a' && a <= 'f') ? a - 'a' + 10 :
             (a >= 'A' && a <= 'F') ? a - 'A' + 10 : -1;
        lo = (b >= '0' && b <= '9') ? b - '0' : (b >= 'a' && b <= 'f') ? b - 'a' + 10 :
             (b >= 'A' && b <= 'F') ? b - 'A' + 10 : -1;
        if (hi < 0 || lo < 0) return -1;
        out[i / 2] = (u8)((hi << 4) | lo);
    }
    *n = len / 2;
    return 0;
}

static void puthex(const u8 *p, u64 n) {
    u64 i;
    for (i = 0; i < n; i++) printf("%02x", p[i]);
    printf("\n");
}

#define BUF (1 << 20)

int main(int argc, char **argv) {
    static u8 a[BUF], b[BUF], c[BUF], d[BUF], o[BUF + 64];
    u64 an = 0, bn = 0, cn = 0, dn = 0;

    if (argc < 2) {
        fprintf(stderr, "usage: %s <op> [args…]\n", argv[0]);
        return 2;
    }

    if (strcmp(argv[1], "sha256") == 0 && argc == 3) {
        if (unhex(argv[2], a, BUF, &an)) return 2;
        sha256(a, an, o);
        puthex(o, 32);
        return 0;
    }

    if (strcmp(argv[1], "sha256_2") == 0 && argc == 4) {
        if (unhex(argv[2], a, BUF, &an)) return 2;
        if (unhex(argv[3], b, BUF, &bn)) return 2;
        sha256_2(a, an, b, bn, o);
        puthex(o, 32);
        return 0;
    }

    /* seal <key> <nonce> <aad> <plaintext> -> ciphertext||tag */
    if (strcmp(argv[1], "seal") == 0 && argc == 6) {
        if (unhex(argv[2], a, BUF, &an) || an != 32) return 2;
        if (unhex(argv[3], b, BUF, &bn) || bn != 12) return 2;
        if (unhex(argv[4], c, BUF, &cn)) return 2;
        if (unhex(argv[5], d, BUF, &dn)) return 2;
        if (aead_seal(a, b, c, cn, d, dn, o) != 0) { printf("FAIL\n"); return 1; }
        puthex(o, dn + 16);
        return 0;
    }

    /* open <key> <nonce> <aad> <ciphertext||tag> -> plaintext | FAIL */
    if (strcmp(argv[1], "open") == 0 && argc == 6) {
        if (unhex(argv[2], a, BUF, &an) || an != 32) return 2;
        if (unhex(argv[3], b, BUF, &bn) || bn != 12) return 2;
        if (unhex(argv[4], c, BUF, &cn)) return 2;
        if (unhex(argv[5], d, BUF, &dn)) return 2;
        if (aead_open(a, b, c, cn, d, dn, o) != 0) { printf("FAIL\n"); return 1; }
        puthex(o, dn - 16);
        return 0;
    }

    if (strcmp(argv[1], "b64enc") == 0 && argc == 3) {
        u64 n;
        if (unhex(argv[2], a, BUF, &an)) return 2;
        n = b64_encode(a, an, o);
        o[n] = 0;
        printf("%s\n", (char *)o);
        return 0;
    }

    if (strcmp(argv[1], "b64dec") == 0 && argc == 3) {
        i64 n = b64_decode((const u8 *)argv[2], strlen(argv[2]), o);
        if (n < 0) { printf("FAIL\n"); return 1; }
        puthex(o, (u64)n);
        return 0;
    }

    /* json <document> <key> -> value | FAIL */
    if (strcmp(argv[1], "json") == 0 && argc == 4) {
        i64 n = json_str((const u8 *)argv[2], strlen(argv[2]), argv[3], o, BUF);
        if (n < 0) { printf("FAIL\n"); return 1; }
        o[n] = 0;
        printf("%s\n", (char *)o);
        return 0;
    }

    if (strcmp(argv[1], "ror13") == 0 && argc == 3) {
        printf("%08x\n", ror13(argv[2]));
        return 0;
    }
    if (strcmp(argv[1], "ror13mod") == 0 && argc == 3) {
        printf("%08x\n", ror13_mod(argv[2]));
        return 0;
    }

    if (strcmp(argv[1], "cfgsize") == 0) {
        printf("%llu\n", (unsigned long long)sizeof(bandit_cfg_t));
        return 0;
    }

    /* cfgoffsets prints the byte offset of every field, so pkg/bandit's
     * encoder is checked against the C struct layout rather than against a
     * comment that says what the layout ought to be. */
    if (strcmp(argv[1], "cfgoffsets") == 0) {
#define OFF(f) printf("%s %llu\n", #f, (unsigned long long)__builtin_offsetof(bandit_cfg_t, f))
        OFF(abi); OFF(transport); OFF(flags); OFF(gate_flags);
        OFF(sleep_ms); OFF(jitter_pct); OFF(max_blank);
        OFF(gate_min_ram_mb); OFF(gate_min_cpus);
        OFF(chain_head); OFF(reg_key); OFF(agent_id);
        OFF(port); OFF(host_len); OFF(path_len); OFF(pipe_len);
        OFF(gate_host_len); OFF(gate_user_len);
        OFF(host); OFF(path); OFF(pipe); OFF(gate_host); OFF(gate_user);
#undef OFF
        return 0;
    }

    fprintf(stderr, "unknown op %s\n", argv[1]);
    return 2;
}
