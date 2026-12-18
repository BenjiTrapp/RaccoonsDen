/*
 * Agent runtime: transport to the viewer, rule storage, tamper application.
 *
 * Design constraints that shape this file:
 *
 *  - The hooked application must never block on us and must never crash
 *    because of us. Every failure path is fail-open: captures are dropped,
 *    the application's data keeps flowing untouched.
 *  - Capture frames are handed to a bounded queue drained by one dedicated
 *    I/O thread. A process pushing 100+ MB through TLS will overflow the
 *    queue; we drop and count rather than stall the caller.
 *  - That I/O thread is the sole owner of the socket, so reconnects cannot
 *    race with inbound rule updates.
 */

#ifndef TLSI_AGENT_H
#define TLSI_AGENT_H

#include <stddef.h>
#include <stdint.h>

#include "frame.h"

/* Result of running the rule set over one plaintext buffer. */
enum tlsi_tamper_result {
    TLSI_TAMPER_UNCHANGED = 0,
    TLSI_TAMPER_REPLACED  = 1, /* caller must use the `out` buffer */
    TLSI_TAMPER_DROP      = 2, /* caller must pretend the data never existed */
    TLSI_TAMPER_HOLD      = 3, /* a HOLD rule matched: caller must run the hold path,
                                * which resolves to one of the three verdicts above */
};

void tlsi_agent_init(void);
int  tlsi_agent_ready(void);

/*
 * Give the I/O thread a bounded chance to drain before the process exits.
 *
 * Short-lived clients such as curl exit immediately after the transfer, so
 * without this the last captures are still sitting in the queue when the
 * process goes away. Bounded because a stuck viewer must never delay the
 * application's exit.
 */
void tlsi_agent_drain(unsigned max_ms);

uint64_t tlsi_now_ns(void);
uint64_t tlsi_conn_id_next(void);
uint32_t tlsi_thread_id(void);

/* True while this thread is already inside a hook. Prevents our own socket
 * writes, DNS lookups or logging from re-entering the capture path, which is
 * what turns a capture tool into an infinite self-feeding loop. */
int  tlsi_reentry_enter(void);
void tlsi_reentry_leave(void);

/* The viewer's own connection must never be captured, even if the hooked
 * process happens to speak TLS to the same address. */
int tlsi_is_own_fd(int fd);
int tlsi_is_viewer_peer(const char *host_port);

void tlsi_send_hello(const char *engines);
void tlsi_send_conn_open(uint64_t conn_id, uint8_t engine, const char *local,
                         const char *remote, const char *sni, const char *alpn);

/*
 * Emit one plaintext segment. When `orig` is non-NULL the frame is marked
 * modified and carries both versions so the viewer can diff them; pass NULL
 * and 0 for untampered data. `rule_ids` names the rules that fired, so the
 * viewer can attribute the change to them.
 */
void tlsi_send_data(uint64_t conn_id, uint32_t tid, uint8_t dir, uint8_t engine,
                    uint64_t seq, const uint8_t *orig, size_t orig_len,
                    const uint8_t *data, size_t data_len,
                    const uint32_t *rule_ids, size_t rule_count);
void tlsi_send_conn_close(uint64_t conn_id, uint64_t bytes_out, uint64_t bytes_in);

/*
 * Emit a HELD frame: the agent is blocking on this segment, waiting for a
 * RESOLVE. `data`/`data_len` are the bytes the target is about to forward, so
 * the operator can inspect and edit them. Called from the hooked thread (via
 * tlsi_hold_resolve), not the I/O thread.
 */
void tlsi_send_held(uint32_t hold_id, uint64_t conn_id, uint32_t tid, uint8_t dir,
                    uint8_t engine, uint64_t seq, const uint8_t *data,
                    size_t data_len, uint32_t timeout_ms);

/*
 * Apply the current rule set. `out` is a scratch buffer owned by the caller
 * and is only written when the return value is TLSI_TAMPER_REPLACED.
 * `host_port` may be NULL.
 *
 * `fired` receives the ids of the rules that applied and must have room for
 * TLSI_MAX_REPORTED_RULES entries; `fired_count` receives how many were
 * written. Both may be NULL.
 */
int tlsi_tamper_apply(uint8_t dir, const char *host_port, const uint8_t *in,
                      size_t in_len, tlsi_buf *out, uint32_t *fired,
                      size_t *fired_count);

void tlsi_log(const char *fmt, ...);
int  tlsi_debug_enabled(void);

#endif /* TLSI_AGENT_H */
