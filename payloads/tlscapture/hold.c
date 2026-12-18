/* Interactive hold: cross-thread wait/notify for held segments. See hold.h. */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <errno.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "agent.h"
#include "hold.h"
#include "protocol.h"

enum slot_state {
    SLOT_FREE = 0,
    SLOT_WAITING,  /* a thread is parked on this slot */
    SLOT_RESOLVED, /* the operator's decision has landed */
};

typedef struct {
    int      state;
    uint32_t hold_id;
    uint8_t  decision;   /* enum tlsi_held_decision */
    uint8_t *data;       /* replacement bytes, owned; only for REPLACE */
    size_t   data_len;
} hold_slot;

static struct {
    pthread_mutex_t lock;
    pthread_cond_t  cond; /* one cond for all slots; waiters re-check their own */
    hold_slot       slots[TLSI_HOLD_SLOTS];
    uint32_t        next_id;
    uint32_t        default_timeout_ms;
    int             ready;
} h;

void tlsi_hold_init(void) {
    if (h.ready)
        return;
    pthread_mutex_init(&h.lock, NULL);
    pthread_cond_init(&h.cond, NULL);
    memset(h.slots, 0, sizeof(h.slots));
    h.next_id = 1;

    h.default_timeout_ms = TLSI_HOLD_DEFAULT_TIMEOUT_MS;
    const char *env = getenv("IPCR_HOLD_MS");
    if (env && env[0]) {
        char *end = NULL;
        unsigned long v = strtoul(env, &end, 10);
        if (end && *end == '\0' && v > 0 && v <= 600000ul)
            h.default_timeout_ms = (uint32_t)v;
    }
    h.ready = 1;
}

int tlsi_hold_resolve(uint64_t conn_id, uint32_t tid, uint8_t dir, uint8_t engine,
                      uint64_t seq, const uint8_t *in, size_t in_len,
                      tlsi_buf *out, uint32_t timeout_ms) {
    /* Fail open if we are not armed, or the transport is not up: a HELD frame
     * nobody can answer would block the caller for the whole timeout for no
     * reason. */
    if (!h.ready || !tlsi_agent_ready())
        return TLSI_TAMPER_UNCHANGED;

    if (timeout_ms == 0)
        timeout_ms = h.default_timeout_ms;

    /* Claim a slot. */
    pthread_mutex_lock(&h.lock);
    int idx = -1;
    for (int i = 0; i < TLSI_HOLD_SLOTS; i++) {
        if (h.slots[i].state == SLOT_FREE) {
            idx = i;
            break;
        }
    }
    if (idx < 0) {
        pthread_mutex_unlock(&h.lock);
        tlsi_log("hold table full, forwarding this segment unheld");
        return TLSI_TAMPER_UNCHANGED; /* fail open */
    }
    uint32_t id = h.next_id++;
    if (h.next_id == 0)
        h.next_id = 1; /* 0 is never a valid hold id */
    hold_slot *s = &h.slots[idx];
    s->state = SLOT_WAITING;
    s->hold_id = id;
    s->decision = TLSI_HELD_FORWARD;
    s->data = NULL;
    s->data_len = 0;
    pthread_mutex_unlock(&h.lock);

    /* Announce the block. Done outside the lock so the I/O thread's notify path
     * never contends with us, and because queue_push copies the bytes: `in`
     * (which may alias `out`) is not read again after this returns. */
    tlsi_send_held(id, conn_id, tid, dir, engine, seq, in, in_len, timeout_ms);

    /* Absolute deadline for pthread_cond_timedwait (CLOCK_REALTIME, the default
     * condvar clock on both glibc and Apple libc). */
    struct timespec deadline;
    clock_gettime(CLOCK_REALTIME, &deadline);
    deadline.tv_sec += timeout_ms / 1000;
    deadline.tv_nsec += (long)(timeout_ms % 1000) * 1000000L;
    if (deadline.tv_nsec >= 1000000000L) {
        deadline.tv_sec += 1;
        deadline.tv_nsec -= 1000000000L;
    }

    pthread_mutex_lock(&h.lock);
    while (s->state == SLOT_WAITING) {
        int rc = pthread_cond_timedwait(&h.cond, &h.lock, &deadline);
        if (rc == ETIMEDOUT)
            break; /* fail open below */
        /* A spurious wakeup or a notify for another slot: the loop re-checks
         * this slot's own state, so neither is mistaken for our resolution. */
    }

    int verdict = TLSI_TAMPER_UNCHANGED;
    if (s->state == SLOT_RESOLVED) {
        switch (s->decision) {
        case TLSI_HELD_DROP:
            verdict = TLSI_TAMPER_DROP;
            break;
        case TLSI_HELD_REPLACE:
            tlsi_buf_reset(out);
            if (s->data && s->data_len)
                tlsi_put(out, s->data, s->data_len);
            verdict = out->oom ? TLSI_TAMPER_UNCHANGED /* fail open */
                               : TLSI_TAMPER_REPLACED;
            break;
        case TLSI_HELD_FORWARD:
        default:
            verdict = TLSI_TAMPER_UNCHANGED;
            break;
        }
    }

    /* Release the slot regardless of outcome. */
    free(s->data);
    s->data = NULL;
    s->data_len = 0;
    s->hold_id = 0;
    s->state = SLOT_FREE;
    pthread_mutex_unlock(&h.lock);

    return verdict;
}

void tlsi_hold_notify(uint32_t hold_id, uint8_t decision,
                      const uint8_t *data, size_t data_len) {
    if (!h.ready || hold_id == 0)
        return;

    pthread_mutex_lock(&h.lock);
    for (int i = 0; i < TLSI_HOLD_SLOTS; i++) {
        hold_slot *s = &h.slots[i];
        if (s->state != SLOT_WAITING || s->hold_id != hold_id)
            continue;

        s->decision = decision;
        free(s->data);
        s->data = NULL;
        s->data_len = 0;
        if (decision == TLSI_HELD_REPLACE && data && data_len > 0) {
            s->data = (uint8_t *)malloc(data_len);
            if (s->data) {
                memcpy(s->data, data, data_len);
                s->data_len = data_len;
            } else {
                /* Cannot stage the replacement: downgrade to forward so the
                 * waiter still fails open rather than blocking. */
                s->decision = TLSI_HELD_FORWARD;
            }
        }
        s->state = SLOT_RESOLVED;
        /* Broadcast, not signal: one cond covers every slot, so each parked
         * thread must wake and re-check whether the resolution was its own. */
        pthread_cond_broadcast(&h.cond);
        break;
    }
    pthread_mutex_unlock(&h.lock);
}
