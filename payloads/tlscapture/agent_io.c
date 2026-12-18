/* Agent transport: bounded capture queue drained by a single I/O thread. */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#include "agent.h"
#include "hold.h"
#include "rules.h"

#define DEFAULT_ADDR "127.0.0.1:9339"
#define QUEUE_MAX_BYTES (16u * 1024u * 1024u)
#define RECONNECT_MIN_MS 200
#define RECONNECT_MAX_MS 5000
#define STATS_INTERVAL_NS (5ull * 1000000000ull)
/* A connection that dies within this window counts as a failure for backoff
 * purposes, not as a working transport that happened to end. */
#define SHORT_SESSION_NS (2ull * 1000000000ull)

typedef struct msg {
    struct msg *next;
    size_t len;
    uint8_t data[];
} msg;

static struct {
    int started;
    int fd;          /* owned by the I/O thread only */
    int wake_r;
    int wake_w;
    int debug;
    char addr[256];
    char token[256];

    pthread_t thread;
    pthread_mutex_t lock;

    msg *head;
    msg *tail;
    size_t queue_bytes;

    uint64_t frames_sent;
    uint64_t frames_dropped;
    uint64_t bytes_sent;
    uint64_t conn_seq;

    uint32_t pid;
    char process[128];
    char hostname[128];
} g;

static __thread int tl_in_hook;

int tlsi_reentry_enter(void) {
    if (tl_in_hook)
        return 0;
    tl_in_hook = 1;
    return 1;
}

void tlsi_reentry_leave(void) {
    tl_in_hook = 0;
}

int tlsi_debug_enabled(void) {
    return g.debug;
}

void tlsi_log(const char *fmt, ...) {
    if (!g.debug)
        return;
    char line[1024];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(line, sizeof(line) - 2, fmt, ap);
    va_end(ap);
    if (n < 0)
        return;
    if ((size_t)n > sizeof(line) - 2)
        n = (int)(sizeof(line) - 2);
    line[n] = '\n';
    /* write(2) directly: stdio in a preloaded library can deadlock if the
     * host application is mid-flush on the same stream. */
    ssize_t ignored = write(2, line, (size_t)n + 1);
    (void)ignored;
}

uint64_t tlsi_now_ns(void) {
    struct timespec ts;
#ifdef CLOCK_REALTIME
    clock_gettime(CLOCK_REALTIME, &ts);
#else
    ts.tv_sec = time(NULL);
    ts.tv_nsec = 0;
#endif
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

uint32_t tlsi_thread_id(void) {
    /* Stable per-thread identifier for display. Casting the pthread_t through
     * a pointer-sized integer is portable enough for a label. */
    return (uint32_t)(uintptr_t)pthread_self();
}

uint64_t tlsi_conn_id_next(void) {
    uint64_t v;
    pthread_mutex_lock(&g.lock);
    v = ++g.conn_seq;
    pthread_mutex_unlock(&g.lock);
    /* Mix in the pid so ids stay unique when the viewer aggregates several
     * processes into one workspace. */
    return ((uint64_t)g.pid << 40) ^ v;
}

int tlsi_agent_ready(void) {
    return g.started;
}

int tlsi_is_own_fd(int fd) {
    return fd >= 0 && (fd == g.fd || fd == g.wake_r || fd == g.wake_w);
}

/*
 * Refuse to capture our own control channel.
 *
 * The primary guard is tlsi_is_own_fd, which recognises the transport socket by
 * descriptor. This is the second line, for the case where a hooked process opens
 * a TLS connection to the viewer's own address.
 *
 * It compares host and port. An earlier version compared only the host, which
 * sounds harmless and is not: the viewer lives on loopback, so every loopback
 * TLS connection matched and was silently dropped. Any client talking to a local
 * server became invisible, which is a large part of what this tool is for.
 */
int tlsi_is_viewer_peer(const char *host_port) {
    if (!host_port || !host_port[0] || !g.addr[0])
        return 0;
    /* A unix-socket transport has no peer address to collide with. */
    if (strncmp(g.addr, "unix:", 5) == 0)
        return 0;
    return strcmp(host_port, g.addr) == 0;
}

/* ---------------------------------------------------------------- queueing */

static void queue_push(const uint8_t *data, size_t len) {
    if (!g.started || len == 0)
        return;

    msg *m = (msg *)malloc(sizeof(msg) + len);
    if (!m) {
        pthread_mutex_lock(&g.lock);
        g.frames_dropped++;
        pthread_mutex_unlock(&g.lock);
        return;
    }
    m->next = NULL;
    m->len = len;
    memcpy(m->data, data, len);

    pthread_mutex_lock(&g.lock);
    if (g.queue_bytes + len > QUEUE_MAX_BYTES) {
        /* Backpressure would mean stalling the hooked application, so we shed
         * load instead and tell the viewer how much it missed. */
        g.frames_dropped++;
        pthread_mutex_unlock(&g.lock);
        free(m);
        return;
    }
    if (g.tail)
        g.tail->next = m;
    else
        g.head = m;
    g.tail = m;
    g.queue_bytes += len;
    pthread_mutex_unlock(&g.lock);

    /* Nudge the I/O thread out of poll(). One byte is enough; a full pipe
     * means a wakeup is already pending. */
    uint8_t tick = 1;
    ssize_t ignored = write(g.wake_w, &tick, 1);
    (void)ignored;
}

static msg *queue_pop(void) {
    pthread_mutex_lock(&g.lock);
    msg *m = g.head;
    if (m) {
        g.head = m->next;
        if (!g.head)
            g.tail = NULL;
        g.queue_bytes -= m->len;
    }
    pthread_mutex_unlock(&g.lock);
    return m;
}

static int queue_empty(void) {
    pthread_mutex_lock(&g.lock);
    int empty = g.head == NULL;
    pthread_mutex_unlock(&g.lock);
    return empty;
}

static void queue_clear(void) {
    pthread_mutex_lock(&g.lock);
    msg *m = g.head;
    g.head = g.tail = NULL;
    g.queue_bytes = 0;
    pthread_mutex_unlock(&g.lock);
    while (m) {
        msg *next = m->next;
        free(m);
        m = next;
    }
}

/* ------------------------------------------------------------- connecting */

static int connect_unix(const char *path) {
    struct sockaddr_un sa;
    memset(&sa, 0, sizeof(sa));
    /* sun_path is short and not NUL-guaranteed by the kernel; reject rather
     * than silently connect to a truncated path. */
    size_t plen = strlen(path);
    if (plen == 0 || plen >= sizeof(sa.sun_path)) {
        tlsi_log("unix socket path too long (%zu bytes)", plen);
        return -1;
    }
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0)
        return -1;
    sa.sun_family = AF_UNIX;
    memcpy(sa.sun_path, path, plen);
    if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static int connect_tcp(const char *host, const char *port) {
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    /* AI_NUMERICHOST would be safer against hooking our own resolver, but the
     * viewer address is allowed to be a hostname, so we accept the lookup and
     * rely on the reentry guard instead. */
    if (getaddrinfo(host, port, &hints, &res) != 0 || !res)
        return -1;

    int fd = -1;
    for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
        fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd < 0)
            continue;
        if (connect(fd, ai->ai_addr, ai->ai_addrlen) == 0)
            break;
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);

    if (fd >= 0) {
        int one = 1;
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    }
    return fd;
}

static int transport_connect(void) {
    if (strncmp(g.addr, "unix:", 5) == 0)
        return connect_unix(g.addr + 5);

    char host[256];
    snprintf(host, sizeof(host), "%s", g.addr);
    char *colon = strrchr(host, ':');
    if (!colon) {
        tlsi_log("malformed IPCR_SOCK address '%s'", g.addr);
        return -1;
    }
    *colon = '\0';
    return connect_tcp(host, colon + 1);
}

/* --------------------------------------------------------- inbound frames */

/* Consume whole frames out of `acc`, returning the number of bytes eaten. */
static size_t handle_inbound(const uint8_t *acc, size_t len) {
    size_t off = 0;
    while (len - off >= TLSI_HEADER_LEN) {
        const uint8_t *h = acc + off;
        if (h[0] != TLSI_MAGIC0 || h[1] != TLSI_MAGIC1 || h[2] != TLSI_MAGIC2 ||
            h[3] != TLSI_MAGIC3) {
            tlsi_log("desynced inbound stream, dropping");
            return len; /* discard everything and resynchronise on reconnect */
        }
        uint32_t plen = (uint32_t)h[8] | ((uint32_t)h[9] << 8) |
                        ((uint32_t)h[10] << 16) | ((uint32_t)h[11] << 24);
        if (plen > TLSI_MAX_PAYLOAD) {
            tlsi_log("oversized inbound frame (%u), dropping", plen);
            return len;
        }
        if (len - off < TLSI_HEADER_LEN + (size_t)plen)
            break; /* wait for the rest */

        uint8_t type = h[5];
        const uint8_t *payload = h + TLSI_HEADER_LEN;
        if (type == TLSI_FRAME_RULES) {
            tlsi_rules_load(payload, plen);
        } else if (type == TLSI_FRAME_RESOLVE) {
            /* RESOLVE payload: hold_id u32, decision u8, pad u8, pad u16,
             * data_len u32, data[data_len]. */
            if (plen >= 12) {
                uint32_t hold_id = (uint32_t)payload[0] | ((uint32_t)payload[1] << 8) |
                                   ((uint32_t)payload[2] << 16) | ((uint32_t)payload[3] << 24);
                uint8_t decision = payload[4];
                uint32_t data_len = (uint32_t)payload[8] | ((uint32_t)payload[9] << 8) |
                                    ((uint32_t)payload[10] << 16) | ((uint32_t)payload[11] << 24);
                if ((size_t)data_len <= (size_t)plen - 12)
                    tlsi_hold_notify(hold_id, decision,
                                     data_len ? payload + 12 : NULL, data_len);
            }
        } else if (type == TLSI_FRAME_PING) {
            /* Nothing to do: poll() returning readable already proved the
             * viewer is alive. */
        }

        off += TLSI_HEADER_LEN + plen;
    }
    return off;
}

/* ---------------------------------------------------------- the I/O thread */

static void send_stats(void) {
    tlsi_buf b;
    tlsi_buf_init(&b);
    tlsi_frame_begin(&b, TLSI_FRAME_STATS, 0);
    pthread_mutex_lock(&g.lock);
    uint64_t sent = g.frames_sent, dropped = g.frames_dropped, bytes = g.bytes_sent;
    pthread_mutex_unlock(&g.lock);
    tlsi_u64(&b, tlsi_now_ns());
    tlsi_u64(&b, sent);
    tlsi_u64(&b, dropped);
    tlsi_u64(&b, bytes);
    tlsi_u32(&b, 0);
    tlsi_u32(&b, 0);
    tlsi_frame_end(&b);
    if (!b.oom)
        queue_push(b.data, b.len);
    tlsi_buf_free(&b);
}

static void *io_thread(void *unused) {
    (void)unused;

    /* Our own socket traffic must not be captured. The reentry flag is
     * per-thread, so setting it once here covers every syscall we make. */
    tl_in_hook = 1;

    unsigned backoff_ms = RECONNECT_MIN_MS;
    uint8_t *acc = NULL;
    size_t acc_len = 0, acc_cap = 0;
    msg *pending = NULL;
    size_t pending_off = 0;
    uint64_t last_stats = tlsi_now_ns();
    uint64_t connected_at = 0;

    for (;;) {
        if (g.fd < 0) {
            int fd = transport_connect();
            if (fd < 0) {
                struct timespec ts = {backoff_ms / 1000,
                                      (long)(backoff_ms % 1000) * 1000000L};
                nanosleep(&ts, NULL);
                backoff_ms = backoff_ms * 2 > RECONNECT_MAX_MS ? RECONNECT_MAX_MS
                                                               : backoff_ms * 2;
                /* Shed whatever piled up while we were unreachable so a long
                 * outage does not hand the viewer stale history on reconnect. */
                queue_clear();
                continue;
            }
            g.fd = fd;
            acc_len = 0;
            connected_at = tlsi_now_ns();
            tlsi_log("connected to %s", g.addr);
            tlsi_send_hello(tlsi_engines_hooked());
        }

        struct pollfd pfds[2];
        pfds[0].fd = g.fd;
        pfds[0].events = POLLIN;
        if (pending || !queue_empty())
            pfds[0].events |= POLLOUT;
        pfds[0].revents = 0;
        pfds[1].fd = g.wake_r;
        pfds[1].events = POLLIN;
        pfds[1].revents = 0;

        int n = poll(pfds, 2, 1000);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            goto drop_connection;
        }

        if (pfds[1].revents & POLLIN) {
            uint8_t sink[256];
            while (read(g.wake_r, sink, sizeof(sink)) > 0)
                ;
        }

        if (pfds[0].revents & (POLLERR | POLLHUP | POLLNVAL))
            goto drop_connection;

        if (pfds[0].revents & POLLIN) {
            if (acc_cap - acc_len < 4096) {
                size_t want = acc_cap ? acc_cap * 2 : 8192;
                uint8_t *next = (uint8_t *)realloc(acc, want);
                if (!next)
                    goto drop_connection;
                acc = next;
                acc_cap = want;
            }
            ssize_t r = read(g.fd, acc + acc_len, acc_cap - acc_len);
            if (r == 0)
                goto drop_connection;
            if (r < 0) {
                if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)
                    goto drop_connection;
            } else {
                acc_len += (size_t)r;
                size_t eaten = handle_inbound(acc, acc_len);
                if (eaten > 0) {
                    memmove(acc, acc + eaten, acc_len - eaten);
                    acc_len -= eaten;
                }
            }
        }

        if (pfds[0].revents & POLLOUT) {
            if (!pending) {
                pending = queue_pop();
                pending_off = 0;
            }
            while (pending) {
                ssize_t w = write(g.fd, pending->data + pending_off,
                                  pending->len - pending_off);
                if (w < 0) {
                    if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)
                        break;
                    goto drop_connection;
                }
                pending_off += (size_t)w;
                if (pending_off < pending->len)
                    break;
                pthread_mutex_lock(&g.lock);
                g.frames_sent++;
                g.bytes_sent += pending->len;
                pthread_mutex_unlock(&g.lock);
                free(pending);
                pending = queue_pop();
                pending_off = 0;
            }
        }

        uint64_t now = tlsi_now_ns();
        if (now - last_stats >= STATS_INTERVAL_NS) {
            last_stats = now;
            send_stats();
        }
        continue;

    drop_connection:
        tlsi_log("transport lost (%s)", strerror(errno));
        if (g.fd >= 0)
            close(g.fd);
        g.fd = -1;
        free(pending);
        pending = NULL;
        pending_off = 0;
        acc_len = 0;

        /*
         * Frames queued for the connection that just died must not be replayed
         * on the next one. The viewer would see CONN_OPEN and DATA arriving
         * ahead of the new HELLO, which is both out of order and, before the
         * viewer grew an authentication gate, a way past it.
         */
        queue_clear();

        /*
         * Back off when a connection dies soon after being established. The
         * backoff used to reset on every successful connect, so a viewer that
         * accepts the TCP connection and then closes it, which is exactly what
         * it does when the token is wrong, produced a reconnect storm: dozens
         * of attempts per second, burning CPU and flooding the viewer's log.
         */
        if (tlsi_now_ns() - connected_at < SHORT_SESSION_NS) {
            backoff_ms = backoff_ms * 2 > RECONNECT_MAX_MS ? RECONNECT_MAX_MS
                                                           : backoff_ms * 2;
            struct timespec ts = {backoff_ms / 1000,
                                  (long)(backoff_ms % 1000) * 1000000L};
            nanosleep(&ts, NULL);
        } else {
            backoff_ms = RECONNECT_MIN_MS;
        }
    }
    return NULL;
}

/* ------------------------------------------------------- outbound emitters */

void tlsi_send_hello(const char *engines) {
    tlsi_buf b;
    tlsi_buf_init(&b);
    tlsi_frame_begin(&b, TLSI_FRAME_HELLO, 0);
    tlsi_u32(&b, g.pid);
    tlsi_u32(&b, 1);
    tlsi_u32(&b, TLSI_CAP_TAMPER | TLSI_CAP_DELAY | TLSI_CAP_HOLD);
    tlsi_u64(&b, tlsi_now_ns());
    tlsi_str(&b, g.process);
    tlsi_str(&b, g.hostname);
    tlsi_str(&b, engines ? engines : "");
    tlsi_str(&b, g.token);
    tlsi_frame_end(&b);
    if (!b.oom)
        queue_push(b.data, b.len);
    tlsi_buf_free(&b);
}

void tlsi_send_conn_open(uint64_t conn_id, uint8_t engine, const char *local,
                         const char *remote, const char *sni, const char *alpn) {
    tlsi_buf b;
    tlsi_buf_init(&b);
    tlsi_frame_begin(&b, TLSI_FRAME_CONN_OPEN, 0);
    tlsi_u64(&b, conn_id);
    tlsi_u32(&b, g.pid);
    tlsi_u8(&b, engine);
    tlsi_u8(&b, 0);
    tlsi_u8(&b, 0);
    tlsi_u8(&b, 0);
    tlsi_u64(&b, tlsi_now_ns());
    tlsi_str(&b, local);
    tlsi_str(&b, remote);
    tlsi_str(&b, sni);
    tlsi_str(&b, alpn);
    tlsi_frame_end(&b);
    if (!b.oom)
        queue_push(b.data, b.len);
    tlsi_buf_free(&b);
}

void tlsi_send_data(uint64_t conn_id, uint32_t tid, uint8_t dir, uint8_t engine,
                    uint64_t seq, const uint8_t *orig, size_t orig_len,
                    const uint8_t *data, size_t data_len,
                    const uint32_t *rule_ids, size_t rule_count) {
    uint16_t flags = 0;
    if (orig && orig_len > 0)
        flags |= TLSI_FLAG_MODIFIED;
    else
        orig_len = 0;

    if (data_len > TLSI_MAX_PAYLOAD) {
        data_len = TLSI_MAX_PAYLOAD;
        flags |= TLSI_FLAG_TRUNCATED;
    }
    if (orig_len > TLSI_MAX_PAYLOAD) {
        orig_len = TLSI_MAX_PAYLOAD;
        flags |= TLSI_FLAG_TRUNCATED;
    }
    if (!rule_ids || rule_count > TLSI_MAX_REPORTED_RULES)
        rule_count = rule_ids ? TLSI_MAX_REPORTED_RULES : 0;

    tlsi_buf b;
    tlsi_buf_init(&b);
    tlsi_frame_begin(&b, TLSI_FRAME_DATA, flags);
    tlsi_u64(&b, conn_id);
    tlsi_u32(&b, g.pid);
    tlsi_u32(&b, tid);
    tlsi_u8(&b, dir);
    tlsi_u8(&b, engine);
    tlsi_u16(&b, 0);
    tlsi_u64(&b, tlsi_now_ns());
    tlsi_u64(&b, seq);
    tlsi_u32(&b, (uint32_t)orig_len);
    tlsi_u32(&b, (uint32_t)data_len);
    tlsi_u8(&b, (uint8_t)rule_count);
    tlsi_u8(&b, 0);
    tlsi_u16(&b, 0);
    for (size_t i = 0; i < rule_count; i++)
        tlsi_u32(&b, rule_ids[i]);
    if (orig_len)
        tlsi_put(&b, orig, orig_len);
    if (data_len)
        tlsi_put(&b, data, data_len);
    tlsi_frame_end(&b);
    if (!b.oom)
        queue_push(b.data, b.len);
    tlsi_buf_free(&b);
}

void tlsi_send_conn_close(uint64_t conn_id, uint64_t bytes_out, uint64_t bytes_in) {
    tlsi_buf b;
    tlsi_buf_init(&b);
    tlsi_frame_begin(&b, TLSI_FRAME_CONN_CLOSE, 0);
    tlsi_u64(&b, conn_id);
    tlsi_u64(&b, tlsi_now_ns());
    tlsi_u64(&b, bytes_out);
    tlsi_u64(&b, bytes_in);
    tlsi_frame_end(&b);
    if (!b.oom)
        queue_push(b.data, b.len);
    tlsi_buf_free(&b);
}

void tlsi_send_held(uint32_t hold_id, uint64_t conn_id, uint32_t tid, uint8_t dir,
                    uint8_t engine, uint64_t seq, const uint8_t *data,
                    size_t data_len, uint32_t timeout_ms) {
    uint16_t flags = 0;
    if (data_len > TLSI_MAX_PAYLOAD) {
        data_len = TLSI_MAX_PAYLOAD;
        flags |= TLSI_FLAG_TRUNCATED;
    }
    tlsi_buf b;
    tlsi_buf_init(&b);
    tlsi_frame_begin(&b, TLSI_FRAME_HELD, flags);
    tlsi_u32(&b, hold_id);
    tlsi_u64(&b, conn_id);
    tlsi_u32(&b, g.pid);
    tlsi_u32(&b, tid);
    tlsi_u8(&b, dir);
    tlsi_u8(&b, engine);
    tlsi_u16(&b, 0);
    tlsi_u64(&b, tlsi_now_ns());
    tlsi_u64(&b, seq);
    tlsi_u32(&b, timeout_ms);
    tlsi_u32(&b, (uint32_t)data_len);
    if (data_len)
        tlsi_put(&b, data, data_len);
    tlsi_frame_end(&b);
    if (!b.oom)
        queue_push(b.data, b.len);
    tlsi_buf_free(&b);
}

/* --------------------------------------------------------------- lifecycle */

static void discover_process_name(void) {
    snprintf(g.process, sizeof(g.process), "unknown");
#if defined(__linux__)
    int fd = open("/proc/self/comm", O_RDONLY);
    if (fd >= 0) {
        char tmp[128];
        ssize_t r = read(fd, tmp, sizeof(tmp) - 1);
        close(fd);
        if (r > 0) {
            tmp[r] = '\0';
            char *nl = strchr(tmp, '\n');
            if (nl)
                *nl = '\0';
            if (tmp[0])
                snprintf(g.process, sizeof(g.process), "%s", tmp);
        }
    }
#elif defined(__APPLE__)
    extern int proc_name(int pid, void *buf, unsigned int size) __attribute__((weak));
    if (proc_name) {
        char tmp[128] = {0};
        if (proc_name((int)g.pid, tmp, sizeof(tmp) - 1) > 0 && tmp[0])
            snprintf(g.process, sizeof(g.process), "%s", tmp);
    }
#endif
}

void tlsi_agent_init(void) {
    if (g.started)
        return;

    const char *disabled = getenv("IPCR_OFF");
    if (disabled && disabled[0] == '1')
        return;

    g.debug = 0;
    const char *dbg = getenv("IPCR_DBG");
    if (dbg && dbg[0] == '1')
        g.debug = 1;

    const char *addr = getenv("IPCR_SOCK");
    snprintf(g.addr, sizeof(g.addr), "%s", (addr && addr[0]) ? addr : DEFAULT_ADDR);

    /* Shared secret for the viewer. Absent is legal and simply means the viewer
     * had better be running without authentication. */
    const char *tok = getenv("IPCR_KEY");
    snprintf(g.token, sizeof(g.token), "%s", tok ? tok : "");

    g.fd = -1;
    g.pid = (uint32_t)getpid();
    if (gethostname(g.hostname, sizeof(g.hostname)) != 0)
        snprintf(g.hostname, sizeof(g.hostname), "unknown");
    g.hostname[sizeof(g.hostname) - 1] = '\0';
    discover_process_name();

    int wake[2];
    if (pipe(wake) != 0)
        return;
    fcntl(wake[0], F_SETFL, O_NONBLOCK);
    fcntl(wake[1], F_SETFL, O_NONBLOCK);
    fcntl(wake[0], F_SETFD, FD_CLOEXEC);
    fcntl(wake[1], F_SETFD, FD_CLOEXEC);
    g.wake_r = wake[0];
    g.wake_w = wake[1];

    pthread_mutex_init(&g.lock, NULL);
    tlsi_rules_init();
    tlsi_hold_init();

    g.started = 1;
    if (pthread_create(&g.thread, NULL, io_thread, NULL) != 0) {
        g.started = 0;
        close(g.wake_r);
        close(g.wake_w);
        return;
    }
    pthread_detach(g.thread);

    tlsi_log("agent armed, pid=%u process=%s viewer=%s", g.pid,
             g.process, g.addr);
}

void tlsi_agent_drain(unsigned max_ms) {
    if (!g.started)
        return;

    /* Nudge the I/O thread so it does not sit in poll() while we wait. */
    uint8_t tick = 1;
    ssize_t ignored = write(g.wake_w, &tick, 1);
    (void)ignored;

    /* Poll rather than condvar: the I/O thread has no notion of a drain
     * request, and adding one would put more logic on the hot path for a
     * benefit only the exit path sees. */
    const unsigned step_ms = 5;
    for (unsigned waited = 0; waited < max_ms; waited += step_ms) {
        pthread_mutex_lock(&g.lock);
        int empty = g.head == NULL;
        pthread_mutex_unlock(&g.lock);
        if (empty)
            break;
        struct timespec ts = {0, (long)step_ms * 1000000L};
        nanosleep(&ts, NULL);
    }

    pthread_mutex_lock(&g.lock);
    size_t left = g.queue_bytes;
    uint64_t dropped = g.frames_dropped;
    pthread_mutex_unlock(&g.lock);

    if (left > 0)
        tlsi_log("exiting with %zu bytes still queued", left);
    if (dropped > 0)
        tlsi_log("%llu frame(s) were dropped this run",
                 (unsigned long long)dropped);
}
