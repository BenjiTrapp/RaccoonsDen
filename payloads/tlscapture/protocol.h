/*
 * preload capture wire protocol, version 1.
 *
 * Shared contract between the LD_PRELOAD capture library (agent) and the
 * tls-viewer binary (server). All integers are little-endian.
 *
 * Every frame is:
 *
 *   magic    u8[4]  "TLS1"
 *   version  u8     PROTO_VERSION
 *   type     u8     FRAME_*
 *   flags    u16    FLAG_*
 *   length   u32    payload byte count (excludes this 12-byte header)
 *   payload  u8[length]
 *
 * Strings inside payloads are length-prefixed: u16 length + raw bytes,
 * never NUL-terminated.
 */

#ifndef TLSI_PROTOCOL_H
#define TLSI_PROTOCOL_H

#include <stdint.h>

#define TLSI_MAGIC0 'T'
#define TLSI_MAGIC1 'L'
#define TLSI_MAGIC2 'S'
#define TLSI_MAGIC3 '1'

#define TLSI_PROTO_VERSION 1
#define TLSI_HEADER_LEN 12

/* Largest payload we will emit or accept. Guards against a desynced stream
 * turning into a multi-gigabyte allocation on either side. */
#define TLSI_MAX_PAYLOAD (8u * 1024u * 1024u)

/* Frame types. agent->server unless noted. */
enum tlsi_frame_type {
    TLSI_FRAME_HELLO      = 1, /* agent announces itself, once per connection */
    TLSI_FRAME_CONN_OPEN  = 2, /* a TLS connection became known */
    TLSI_FRAME_DATA       = 3, /* decrypted plaintext in one direction */
    TLSI_FRAME_CONN_CLOSE = 4, /* TLS connection torn down */
    TLSI_FRAME_STATS      = 5, /* periodic counters, incl. dropped frames */
    TLSI_FRAME_RULES      = 6, /* server->agent: replace full rule set */
    TLSI_FRAME_PING       = 7, /* either direction, keepalive */
    TLSI_FRAME_HELD       = 8, /* agent->server: a segment is BLOCKING, awaiting a decision */
    TLSI_FRAME_RESOLVE    = 9, /* server->agent: the operator's Forward/Replace/Drop decision */
};

/* Frame flags. */
#define TLSI_FLAG_MODIFIED 0x0001 /* payload was rewritten by a tamper rule */
#define TLSI_FLAG_TRUNCATED 0x0002 /* payload clipped to TLSI_MAX_PAYLOAD */

/* Direction of a DATA frame, from the hooked process's point of view. */
enum tlsi_direction {
    TLSI_DIR_OUT = 0, /* process wrote plaintext into TLS (SSL_write) */
    TLSI_DIR_IN  = 1, /* process read plaintext out of TLS (SSL_read) */
};

/*
 * Which TLS implementation produced the bytes. Lets the viewer label sessions
 * and helps when a process links more than one stack, which is common: curl can
 * be built against any of these, and a single process may pull in two through
 * different dependencies.
 */
enum tlsi_engine {
    TLSI_ENGINE_UNKNOWN = 0,
    TLSI_ENGINE_OPENSSL = 1,
    TLSI_ENGINE_GNUTLS  = 2,
    TLSI_ENGINE_NSS     = 3,
    TLSI_ENGINE_MBEDTLS = 4,
    TLSI_ENGINE_WOLFSSL = 5,
};

/*
 * TLSI_FRAME_HELLO payload:
 *   pid        u32
 *   agent_ver  u32
 *   caps       u32   TLSI_CAP_*
 *   boot_ns    u64   agent start time, unix nanoseconds
 *   process    str   argv[0] basename, or best effort
 *   hostname   str
 *   engines    str   comma separated list of hooked stacks, e.g. "openssl"
 *   token      str   shared secret from IPCR_KEY, empty if unset
 *
 * The token exists because loopback TCP has no access control: on a machine with
 * more than one account, any of them could otherwise connect to the agent port
 * and inject captures, or connect to the UI and read decrypted traffic. The
 * viewer compares it in constant time and closes the connection on a mismatch.
 */
#define TLSI_CAP_TAMPER 0x00000001 /* agent can apply modify/drop rules */
#define TLSI_CAP_DELAY  0x00000002 /* agent honours delay rules */
#define TLSI_CAP_HOLD   0x00000004 /* agent can block a segment and wait for a RESOLVE */

/*
 * TLSI_FRAME_CONN_OPEN payload:
 *   conn_id    u64   agent-unique, stable for the connection's lifetime
 *   pid        u32
 *   engine     u8
 *   _pad       u8[3]
 *   ts_ns      u64
 *   local      str   "ip:port", may be empty
 *   remote     str   "ip:port", may be empty
 *   sni        str   server name from the handshake, may be empty
 *   alpn       str   negotiated protocol, may be empty
 */

/*
 * TLSI_FRAME_DATA payload:
 *   conn_id    u64
 *   pid        u32
 *   tid        u32
 *   dir        u8    enum tlsi_direction
 *   engine     u8
 *   _pad       u8[2]
 *   ts_ns      u64
 *   seq        u64   per-connection monotonic counter, per direction
 *   orig_len   u32   bytes of pre-tamper plaintext that follow, 0 if untouched
 *   data_len   u32   bytes of delivered plaintext that follow
 *   rule_count u8    number of rule ids that follow
 *   _pad       u8[3]
 *   rule_ids   u32[rule_count]   ids of the rules that fired, in order
 *   payload    u8[orig_len] original, then u8[data_len] delivered
 *
 * The original segment is only present when TLSI_FLAG_MODIFIED is set, which
 * keeps the common untampered case from paying for a second copy of every
 * byte. The viewer needs both to show a before and after diff.
 *
 * rule_ids lets the viewer attribute the change, so the hit counter beside each
 * rule reflects what actually fired rather than guessing by re-matching.
 */

/* Most segments are touched by one rule, if any. This bounds the per-frame
 * overhead; further matches still apply, they are just not all attributed. */
#define TLSI_MAX_REPORTED_RULES 8

/*
 * TLSI_FRAME_CONN_CLOSE payload:
 *   conn_id    u64
 *   ts_ns      u64
 *   bytes_out  u64
 *   bytes_in   u64
 */

/*
 * TLSI_FRAME_STATS payload:
 *   ts_ns        u64
 *   frames_sent  u64
 *   frames_drop  u64   dropped because the ring buffer was full
 *   bytes_sent   u64
 *   conns_open   u32
 *   _pad         u32
 */

/*
 * TLSI_FRAME_RULES payload (server->agent), replaces the entire rule set:
 *   count      u16
 *   _pad       u16
 *   repeated count times:
 *     id         u32
 *     dir        u8   enum tlsi_direction
 *     action     u8   enum tlsi_rule_action
 *     _pad       u16
 *     limit      u32  max applications, 0 means unlimited
 *     delay_ms   u32  only meaningful for TLSI_RULE_DELAY
 *     target     str  POSIX ERE matched against "host:port", empty matches all
 *     pattern    str  POSIX ERE matched against the plaintext
 *     replace    str  replacement text, supports \1..\9 backreferences
 *
 * The viewer translates common PCRE shorthands (\d \w \s and their negations)
 * into POSIX character classes before sending, because the agent uses
 * regcomp(3) and would otherwise reject them.
 */
enum tlsi_rule_action {
    TLSI_RULE_MODIFY = 0,
    TLSI_RULE_DROP   = 1,
    TLSI_RULE_DELAY  = 2,
    /*
     * TLSI_RULE_HOLD blocks a matching segment on the target, emits a HELD frame,
     * and waits (bounded) for a RESOLVE carrying the operator's decision. Like
     * MODIFY, a hold rule may still pre-transform the bytes into the tamper
     * output first; the operator then edits that. An empty pattern is legal for a
     * hold rule (unlike MODIFY): it is the "intercept everything" toggle.
     */
    TLSI_RULE_HOLD   = 3,
};

/*
 * TLSI_FRAME_HELD payload (agent->server). Emitted when a HOLD rule fires; the
 * hooked thread is blocked in pthread_cond_timedwait until a RESOLVE arrives or
 * the hold times out (fail-open: on timeout the current bytes are forwarded).
 *
 *   hold_id    u32   agent-unique id for this block, echoed in the RESOLVE
 *   conn_id    u64   ties back to a known CONN_OPEN (remote/SNI), not re-sent
 *   pid        u32
 *   tid        u32
 *   dir        u8    enum tlsi_direction
 *   engine     u8
 *   _pad       u16
 *   ts_ns      u64
 *   seq        u64   per-connection monotonic counter, per direction
 *   timeout_ms u32   how long the agent will wait before forwarding unmodified
 *   data_len   u32   bytes of plaintext that follow
 *   data       u8[data_len]   the plaintext the agent is about to forward
 *                             (already run through the HOLD rule's transform)
 */

/*
 * TLSI_FRAME_RESOLVE payload (server->agent), the operator's decision for one
 * held segment:
 *   hold_id    u32   the id from the HELD frame
 *   decision   u8    enum tlsi_held_decision
 *   _pad       u8
 *   _pad       u16
 *   data_len   u32   replacement byte count, only meaningful for REPLACE
 *   data       u8[data_len]   replacement plaintext
 *
 * A RESOLVE that names an unknown or already-timed-out hold_id is ignored: the
 * agent has already failed open and moved on.
 */
enum tlsi_held_decision {
    TLSI_HELD_FORWARD = 0, /* forward the bytes the agent already has */
    TLSI_HELD_REPLACE = 1, /* forward the replacement bytes in this RESOLVE */
    TLSI_HELD_DROP    = 2, /* suppress the segment entirely */
};

#endif /* TLSI_PROTOCOL_H */
