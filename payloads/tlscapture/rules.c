/* Tamper rule storage and application. See rules.h. */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <pthread.h>
#include <regex.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>

#include "agent.h"
#include "rules.h"

#define MAX_RULES 64

typedef struct {
    uint32_t id;
    uint8_t  dir;
    uint8_t  action;
    uint32_t limit;
    uint32_t applied;
    uint32_t delay_ms;
    int      has_target;
    regex_t  target;
    regex_t  pattern;
    char    *replace;
    size_t   replace_len;
} rule;

static struct {
    rule rules[MAX_RULES];
    int count;
    pthread_rwlock_t lock;
    int ready;
} r;

void tlsi_rules_init(void) {
    if (r.ready)
        return;
    pthread_rwlock_init(&r.lock, NULL);
    r.count = 0;
    r.ready = 1;
}

static void rules_clear_locked(void) {
    for (int i = 0; i < r.count; i++) {
        if (r.rules[i].has_target)
            regfree(&r.rules[i].target);
        regfree(&r.rules[i].pattern);
        free(r.rules[i].replace);
    }
    r.count = 0;
}

int tlsi_rules_count(void) {
    if (!r.ready)
        return 0;
    pthread_rwlock_rdlock(&r.lock);
    int n = r.count;
    pthread_rwlock_unlock(&r.lock);
    return n;
}

/* ------------------------------------------------------------- wire decode */

typedef struct {
    const uint8_t *p;
    size_t left;
    int bad;
} rd;

static uint8_t rd_u8(rd *d) {
    if (d->left < 1) { d->bad = 1; return 0; }
    uint8_t v = d->p[0];
    d->p += 1; d->left -= 1;
    return v;
}

static uint16_t rd_u16(rd *d) {
    if (d->left < 2) { d->bad = 1; return 0; }
    uint16_t v = (uint16_t)d->p[0] | ((uint16_t)d->p[1] << 8);
    d->p += 2; d->left -= 2;
    return v;
}

static uint32_t rd_u32(rd *d) {
    if (d->left < 4) { d->bad = 1; return 0; }
    uint32_t v = (uint32_t)d->p[0] | ((uint32_t)d->p[1] << 8) |
                 ((uint32_t)d->p[2] << 16) | ((uint32_t)d->p[3] << 24);
    d->p += 4; d->left -= 4;
    return v;
}

/* Returns a freshly allocated NUL-terminated copy, or NULL on a zero length. */
static char *rd_str(rd *d, size_t *out_len) {
    uint16_t n = rd_u16(d);
    if (d->bad || d->left < n) { d->bad = 1; return NULL; }
    char *s = NULL;
    if (n > 0) {
        s = (char *)malloc((size_t)n + 1);
        if (!s) { d->bad = 1; return NULL; }
        memcpy(s, d->p, n);
        s[n] = '\0';
    }
    d->p += n; d->left -= n;
    if (out_len)
        *out_len = n;
    return s;
}

void tlsi_rules_load(const uint8_t *payload, size_t len) {
    if (!r.ready)
        return;

    rd d = {payload, len, 0};
    uint16_t count = rd_u16(&d);
    rd_u16(&d); /* padding */
    if (d.bad)
        return;

    rule staged[MAX_RULES];
    int staged_n = 0;
    memset(staged, 0, sizeof(staged));

    for (uint16_t i = 0; i < count && !d.bad; i++) {
        rule cur;
        memset(&cur, 0, sizeof(cur));
        cur.id = rd_u32(&d);
        cur.dir = rd_u8(&d);
        cur.action = rd_u8(&d);
        rd_u16(&d); /* padding */
        cur.limit = rd_u32(&d);
        cur.delay_ms = rd_u32(&d);

        size_t tlen = 0, plen = 0, rlen = 0;
        char *target = rd_str(&d, &tlen);
        char *pattern = rd_str(&d, &plen);
        char *replace = rd_str(&d, &rlen);
        if (d.bad) {
            free(target); free(pattern); free(replace);
            break;
        }

        int ok = 1;
        if (target && target[0]) {
            if (regcomp(&cur.target, target, REG_EXTENDED) != 0) {
                tlsi_log("rule %u has a bad target regex, skipped", cur.id);
                ok = 0;
            } else {
                cur.has_target = 1;
            }
        }
        /* A DROP or DELAY rule with no pattern applies to every buffer in its
         * direction, which is a legitimate configuration. */
        if (ok) {
            const char *pat = (pattern && pattern[0]) ? pattern : "";
            if (pat[0]) {
                if (regcomp(&cur.pattern, pat, REG_EXTENDED) != 0) {
                    tlsi_log("rule %u has a bad pattern, skipped", cur.id);
                    if (cur.has_target)
                        regfree(&cur.target);
                    ok = 0;
                }
            } else if (cur.action == TLSI_RULE_MODIFY) {
                /* Replacing on an empty pattern would rewrite everything. */
                tlsi_log("rule %u is modify with no pattern, skipped", cur.id);
                if (cur.has_target)
                    regfree(&cur.target);
                ok = 0;
            } else {
                /* Match-anything sentinel so the apply path stays uniform. */
                if (regcomp(&cur.pattern, "", REG_EXTENDED) != 0) {
                    if (cur.has_target)
                        regfree(&cur.target);
                    ok = 0;
                }
            }
        }

        if (ok && staged_n < MAX_RULES) {
            cur.replace = replace;
            cur.replace_len = rlen;
            replace = NULL;
            staged[staged_n++] = cur;
        } else if (ok) {
            /* Over the cap. */
            if (cur.has_target)
                regfree(&cur.target);
            regfree(&cur.pattern);
        }

        free(target);
        free(pattern);
        free(replace);
    }

    pthread_rwlock_wrlock(&r.lock);
    rules_clear_locked();
    memcpy(r.rules, staged, sizeof(rule) * (size_t)staged_n);
    r.count = staged_n;
    pthread_rwlock_unlock(&r.lock);

    tlsi_log("installed %d tamper rule(s)", staged_n);
}

/* -------------------------------------------------------------- applying */

/*
 * TLS plaintext is binary and routinely contains NUL bytes, so the usual
 * regexec(3) on a C string would stop early. REG_STARTEND lets us pass an
 * explicit byte range instead. It is a BSD extension that glibc, musl and
 * Apple libc all provide; without it we fall back to matching up to the first
 * NUL, which is still correct for textual protocols.
 */
static int match_at(const regex_t *re, const uint8_t *buf, size_t len, size_t from,
                    regmatch_t *m, size_t nmatch) {
#ifdef REG_STARTEND
    m[0].rm_so = (regoff_t)from;
    m[0].rm_eo = (regoff_t)len;
    return regexec(re, (const char *)buf, nmatch, m, REG_STARTEND);
#else
    int rc = regexec(re, (const char *)buf + from, nmatch, m, 0);
    if (rc == 0) {
        for (size_t i = 0; i < nmatch; i++) {
            if (m[i].rm_so >= 0) {
                m[i].rm_so += (regoff_t)from;
                m[i].rm_eo += (regoff_t)from;
            }
        }
    }
    return rc;
#endif
}

/* Expand \1..\9 backreferences and \\ escapes from the replacement template. */
static void expand_replacement(tlsi_buf *out, const char *tmpl, size_t tmpl_len,
                               const uint8_t *src, const regmatch_t *m) {
    for (size_t i = 0; i < tmpl_len; i++) {
        if (tmpl[i] == '\\' && i + 1 < tmpl_len) {
            char nc = tmpl[i + 1];
            if (nc >= '1' && nc <= '9') {
                int gi = nc - '0';
                if (m[gi].rm_so >= 0 && m[gi].rm_eo >= m[gi].rm_so)
                    tlsi_put(out, src + m[gi].rm_so,
                             (size_t)(m[gi].rm_eo - m[gi].rm_so));
                i++;
                continue;
            }
            if (nc == '\\') {
                tlsi_u8(out, '\\');
                i++;
                continue;
            }
        }
        tlsi_u8(out, (uint8_t)tmpl[i]);
    }
}

/*
 * Rewrite Content-Length in an HTTP header block so a body-altering rule does
 * not desynchronise the stream. Returns 1 if the buffer was rebuilt into
 * `fixed`. Only touches buffers that actually start with an HTTP message and
 * contain a complete header block.
 */
static int fix_content_length(const uint8_t *buf, size_t len, tlsi_buf *fixed) {
    if (len < 16)
        return 0;

    int looks_http = memcmp(buf, "HTTP/1.", 7) == 0;
    if (!looks_http) {
        static const char *verbs[] = {"GET ", "POST ", "PUT ", "HEAD ", "DELETE ",
                                      "OPTIONS ", "PATCH ", "TRACE ", "CONNECT ",
                                      NULL};
        for (int i = 0; verbs[i]; i++) {
            size_t vl = strlen(verbs[i]);
            if (len > vl && memcmp(buf, verbs[i], vl) == 0) {
                looks_http = 1;
                break;
            }
        }
    }
    if (!looks_http)
        return 0;

    /* Locate the end of the header block. */
    size_t hdr_end = 0;
    for (size_t i = 0; i + 3 < len; i++) {
        if (buf[i] == '\r' && buf[i + 1] == '\n' && buf[i + 2] == '\r' &&
            buf[i + 3] == '\n') {
            hdr_end = i + 4;
            break;
        }
    }
    if (hdr_end == 0)
        return 0; /* headers are split across writes; leave it alone */

    /* Find a Content-Length header, case-insensitively, at a line start. */
    size_t cl_start = 0, cl_end = 0;
    for (size_t i = 0; i < hdr_end; i++) {
        int at_line_start = (i == 0) || (i >= 2 && buf[i - 2] == '\r' && buf[i - 1] == '\n');
        if (!at_line_start)
            continue;
        if (hdr_end - i < 15)
            break;
        if (strncasecmp((const char *)buf + i, "Content-Length:", 15) != 0)
            continue;
        cl_start = i;
        size_t j = i;
        while (j + 1 < hdr_end && !(buf[j] == '\r' && buf[j + 1] == '\n'))
            j++;
        cl_end = j; /* points at the CR */
        break;
    }
    if (cl_end == 0)
        return 0; /* chunked, or no body declared */

    size_t body_len = len - hdr_end;
    char repl[64];
    int rn = snprintf(repl, sizeof(repl), "Content-Length: %zu", body_len);
    if (rn <= 0)
        return 0;

    tlsi_buf_reset(fixed);
    tlsi_put(fixed, buf, cl_start);
    tlsi_put(fixed, repl, (size_t)rn);
    tlsi_put(fixed, buf + cl_end, len - cl_end);
    return fixed->oom ? 0 : 1;
}

int tlsi_tamper_apply(uint8_t dir, const char *host_port, const uint8_t *in,
                      size_t in_len, tlsi_buf *out, uint32_t *fired,
                      size_t *fired_count) {
    if (fired_count)
        *fired_count = 0;
    if (!r.ready || in_len == 0)
        return TLSI_TAMPER_UNCHANGED;

    pthread_rwlock_rdlock(&r.lock);
    if (r.count == 0) {
        pthread_rwlock_unlock(&r.lock);
        return TLSI_TAMPER_UNCHANGED;
    }

    int result = TLSI_TAMPER_UNCHANGED;
    unsigned delay_ms = 0;
    size_t nfired = 0;
    const uint8_t *cur = in;
    size_t cur_len = in_len;
    tlsi_buf work;
    tlsi_buf_init(&work);

    /* Record that a rule applied, for the viewer's per-rule hit counter. */
#define NOTE_FIRED(id)                                                         \
    do {                                                                       \
        if (fired && nfired < TLSI_MAX_REPORTED_RULES)                         \
            fired[nfired++] = (id);                                            \
        else if (!fired)                                                       \
            nfired++;                                                          \
    } while (0)

    for (int i = 0; i < r.count; i++) {
        rule *ru = &r.rules[i];
        if (ru->dir != dir)
            continue;
        if (ru->limit && ru->applied >= ru->limit)
            continue;
        if (ru->has_target) {
            if (!host_port || host_port[0] == '\0')
                continue;
            if (regexec(&ru->target, host_port, 0, NULL, 0) != 0)
                continue;
        }

        regmatch_t m[10];
        if (match_at(&ru->pattern, cur, cur_len, 0, m, 10) != 0)
            continue;

        if (ru->action == TLSI_RULE_DROP) {
            /* applied is only advisory; a torn read under concurrency costs us
             * at most one extra application of a rate-limited rule. */
            ru->applied++;
            NOTE_FIRED(ru->id);
            result = TLSI_TAMPER_DROP;
            break;
        }

        if (ru->action == TLSI_RULE_DELAY) {
            ru->applied++;
            NOTE_FIRED(ru->id);
            if (ru->delay_ms > delay_ms)
                delay_ms = ru->delay_ms;
            continue;
        }

        if (ru->action == TLSI_RULE_HOLD) {
            /* Stop rule processing and hand the current bytes (post any earlier
             * MODIFY) to the caller's hold path. The operator edits them live,
             * so a hold rule carries no replacement of its own. */
            ru->applied++;
            NOTE_FIRED(ru->id);
            result = TLSI_TAMPER_HOLD;
            break;
        }

        /* MODIFY: replace every non-overlapping match. */
        tlsi_buf next;
        tlsi_buf_init(&next);
        size_t pos = 0;
        int replaced = 0;
        while (pos <= cur_len) {
            regmatch_t mm[10];
            if (match_at(&ru->pattern, cur, cur_len, pos, mm, 10) != 0)
                break;
            if (mm[0].rm_so < 0)
                break;
            tlsi_put(&next, cur + pos, (size_t)mm[0].rm_so - pos);
            expand_replacement(&next, ru->replace ? ru->replace : "",
                               ru->replace_len, cur, mm);
            replaced++;
            size_t advance = (size_t)mm[0].rm_eo;
            if (mm[0].rm_eo == mm[0].rm_so) {
                /* Zero-width match: emit one byte and move on, otherwise we
                 * would spin here forever. */
                if (advance < cur_len)
                    tlsi_u8(&next, cur[advance]);
                advance++;
            }
            pos = advance;
            if (ru->limit && ru->applied + (uint32_t)replaced >= ru->limit)
                break;
        }
        if (replaced == 0 || next.oom) {
            tlsi_buf_free(&next);
            continue;
        }
        if (pos < cur_len)
            tlsi_put(&next, cur + pos, cur_len - pos);

        ru->applied += (uint32_t)replaced;
        NOTE_FIRED(ru->id);
        tlsi_buf_free(&work);
        work = next;
        cur = work.data;
        cur_len = work.len;
        result = TLSI_TAMPER_REPLACED;
    }
    pthread_rwlock_unlock(&r.lock);

#undef NOTE_FIRED

    if (fired_count)
        *fired_count = nfired > TLSI_MAX_REPORTED_RULES ? TLSI_MAX_REPORTED_RULES
                                                        : nfired;

    if (delay_ms > 0) {
        struct timespec ts = {delay_ms / 1000, (long)(delay_ms % 1000) * 1000000L};
        nanosleep(&ts, NULL);
    }

    /* Both REPLACED and HOLD deliver bytes through `out`: the caller uses them
     * directly on REPLACED, or hands them to the hold path on HOLD (where the
     * operator may edit them further). The fill is identical. */
    if (result == TLSI_TAMPER_REPLACED || result == TLSI_TAMPER_HOLD) {
        tlsi_buf_reset(out);
        tlsi_buf fixed;
        tlsi_buf_init(&fixed);
        if (cur_len != in_len && fix_content_length(cur, cur_len, &fixed)) {
            tlsi_put(out, fixed.data, fixed.len);
        } else {
            tlsi_put(out, cur, cur_len);
        }
        tlsi_buf_free(&fixed);
        tlsi_buf_free(&work);
        if (out->oom)
            return TLSI_TAMPER_UNCHANGED; /* fail open: forward the original */
        return result;
    }

    tlsi_buf_free(&work);
    return result;
}
