/*
 * Interactive hold: block a hooked thread on one plaintext segment until the
 * operator decides Forward / Replace / Drop, or a bounded timeout elapses.
 *
 * This is the on-target half of the Burp/Hetty-style intercept loop. A HOLD
 * rule in the tamper engine returns TLSI_TAMPER_HOLD; the capture path then
 * calls tlsi_hold_resolve, which emits a HELD frame and waits on a condition
 * variable for the matching RESOLVE frame the I/O thread delivers via
 * tlsi_hold_notify.
 *
 * Design rule, non-negotiable: this must NEVER hang the hooked process. Every
 * error path (no free slot, transport down, allocation failure, timeout) is
 * fail-open — the caller is told to forward the bytes it already has. A held
 * segment is therefore a best-effort invitation, not a guarantee.
 */

#ifndef TLSI_HOLD_H
#define TLSI_HOLD_H

#include <stddef.h>
#include <stdint.h>

#include "frame.h"

/* How many segments may be blocked at once. Each slot is one hooked thread
 * parked in tlsi_hold_resolve; 32 is far more concurrency than an operator can
 * meaningfully triage, and the table is fixed so a flood cannot allocate. */
#define TLSI_HOLD_SLOTS 32

/* Default wait before a held segment fails open, in milliseconds. Overridable
 * at load time via IPCR_HOLD_MS. Passing 0 to tlsi_hold_resolve selects it. */
#define TLSI_HOLD_DEFAULT_TIMEOUT_MS 30000u

void tlsi_hold_init(void);

/*
 * Block the calling (hooked) thread on one segment. Emits a HELD frame carrying
 * `in`/`in_len` (the bytes the target is about to forward, already run through
 * any earlier MODIFY), then waits up to timeout_ms (0 = configured default) for
 * a RESOLVE.
 *
 * Returns a normal tamper verdict so the two call sites need only one extra
 * branch each:
 *   TLSI_TAMPER_UNCHANGED - forward the current bytes (also every fail-open case)
 *   TLSI_TAMPER_REPLACED  - `out` holds the operator's replacement bytes
 *   TLSI_TAMPER_DROP      - suppress the segment
 *
 * `out` may alias the buffer `in` points into (the caller passes its tamper
 * scratch buffer for both): the HELD frame is fully serialised before `out` is
 * touched, so a REPLACE can safely overwrite it.
 */
int tlsi_hold_resolve(uint64_t conn_id, uint32_t tid, uint8_t dir, uint8_t engine,
                      uint64_t seq, const uint8_t *in, size_t in_len,
                      tlsi_buf *out, uint32_t timeout_ms);

/*
 * Deliver the operator's decision for a held segment. Called from the I/O
 * thread when a RESOLVE frame arrives. A no-op if hold_id names no waiting slot
 * (the segment already timed out and failed open). `data` is only consumed for
 * TLSI_HELD_REPLACE.
 */
void tlsi_hold_notify(uint32_t hold_id, uint8_t decision,
                      const uint8_t *data, size_t data_len);

#endif /* TLSI_HOLD_H */
