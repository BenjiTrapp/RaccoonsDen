/*
 * TLS plaintext capture hooks.
 *
 * Scope: this library is loaded into processes the operator starts themselves
 * via LD_PRELOAD. It does not inject into, attach to, or otherwise touch
 * processes it was not loaded into.
 *
 * OpenSSL and GnuTLS types are declared opaquely on purpose. The library has
 * to build with nothing but libc and libdl, and load against whatever TLS
 * version the target happens to link.
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <dlfcn.h>
#include <limits.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>

#include "agent.h"
#include "hold.h"
#include "rules.h"

/* --------------------------------------------------- real symbol resolution */

typedef int (*fn_ssl_rw)(void *ssl, void *buf, int num);
typedef int (*fn_ssl_rw_const)(void *ssl, const void *buf, int num);
typedef int (*fn_ssl_rw_ex)(void *ssl, void *buf, size_t num, size_t *written);
typedef int (*fn_ssl_rw_ex_const)(void *ssl, const void *buf, size_t num, size_t *written);
typedef int (*fn_ssl_int)(void *ssl);
typedef void (*fn_ssl_void)(void *ssl);
typedef const char *(*fn_ssl_servername)(const void *ssl, int type);
typedef void (*fn_ssl_alpn)(const void *ssl, const unsigned char **data, unsigned int *len);

typedef long (*fn_gnutls_rw)(void *session, void *data, size_t len);
typedef long (*fn_gnutls_rw_const)(void *session, const void *data, size_t len);
typedef int (*fn_gnutls_int)(void *session);
typedef const char *(*fn_gnutls_str)(void *session);

/* NSS layers TLS over NSPR file descriptors, so plaintext appears at PR_Read
 * and PR_Write. Those also carry plain sockets, which is why the hooks gate on
 * SSL_GetChannelInfo below. */
typedef int (*fn_pr_rw)(void *fd, void *buf, int amount);
typedef int (*fn_pr_rw_const)(void *fd, const void *buf, int amount);
/* PR_Send and PR_Recv carry the same payload as PR_Write and PR_Read, plus
 * flags and a timeout. NSS clients use both pairs depending on the code path,
 * so hooking only one leaves half the traffic invisible. */
typedef int (*fn_pr_send)(void *fd, const void *buf, int amount, int flags,
                          unsigned int timeout);
typedef int (*fn_pr_recv)(void *fd, void *buf, int amount, int flags,
                          unsigned int timeout);
typedef int (*fn_pr_native)(void *fd);
typedef int (*fn_pr_int_close)(void *fd);
typedef int (*fn_ssl_chaninfo)(void *fd, void *info, unsigned int len);
/* SSL_ImportFD is what turns a plain NSPR descriptor into an SSL one. Watching
 * it is more reliable than asking NSS afterwards whether a descriptor is
 * secure. */
typedef void *(*fn_ssl_importfd)(void *model, void *fd);

typedef int (*fn_mbedtls_read)(void *ssl, unsigned char *buf, size_t len);
typedef int (*fn_mbedtls_write)(void *ssl, const unsigned char *buf, size_t len);
typedef int (*fn_mbedtls_int)(void *ssl);
typedef void (*fn_mbedtls_void)(void *ssl);

typedef int (*fn_wolf_rw)(void *ssl, void *data, int sz);
typedef int (*fn_wolf_rw_const)(void *ssl, const void *data, int sz);
typedef int (*fn_wolf_int)(void *ssl);
typedef void (*fn_wolf_void)(void *ssl);

static struct {
    fn_ssl_rw          SSL_read;
    fn_ssl_rw          SSL_peek;
    fn_ssl_rw_const    SSL_write;
    fn_ssl_rw_ex       SSL_read_ex;
    fn_ssl_rw_ex_const SSL_write_ex;
    fn_ssl_int         SSL_shutdown;
    fn_ssl_void        SSL_free;
    fn_ssl_int         SSL_get_fd;
    fn_ssl_servername  SSL_get_servername;
    fn_ssl_alpn        SSL_get0_alpn_selected;

    fn_gnutls_rw       gnutls_record_recv;
    fn_gnutls_rw_const gnutls_record_send;
    fn_gnutls_int      gnutls_bye;
    fn_gnutls_int      gnutls_transport_get_int;

    fn_pr_rw        PR_Read;
    fn_pr_rw_const  PR_Write;
    fn_pr_int_close PR_Close;
    fn_pr_send      PR_Send;
    fn_pr_recv      PR_Recv;
    fn_pr_native    PR_FileDesc2NativeHandle;
    fn_ssl_chaninfo SSL_GetChannelInfo;
    fn_ssl_importfd SSL_ImportFD;

    fn_mbedtls_read  mbedtls_ssl_read;
    fn_mbedtls_write mbedtls_ssl_write;
    fn_mbedtls_int   mbedtls_ssl_close_notify;
    fn_mbedtls_void  mbedtls_ssl_free;

    fn_wolf_rw       wolfSSL_read;
    fn_wolf_rw_const wolfSSL_write;
    fn_wolf_int      wolfSSL_shutdown;
    fn_wolf_void     wolfSSL_free;
    fn_wolf_int      wolfSSL_get_fd;

    int resolved;
    char engines[96];
} real;

static pthread_once_t resolve_once = PTHREAD_ONCE_INIT;

#if defined(__APPLE__)
/*
 * Declared up here because resolve_all() takes their addresses directly. The
 * bodies live in libssl, which the Mach-O build links against precisely so the
 * interpose table at the bottom of this file has real addresses to point at.
 */
extern int SSL_write(void *ssl, const void *buf, int num);
extern int SSL_read(void *ssl, void *buf, int num);
extern int SSL_write_ex(void *ssl, const void *buf, size_t num, size_t *written);
extern int SSL_read_ex(void *ssl, void *buf, size_t num, size_t *readbytes);
extern int SSL_peek(void *ssl, void *buf, int num);
extern int SSL_shutdown(void *ssl);
extern void SSL_free(void *ssl);
#endif

static void *resolve(const char *name) {
    void *sym = dlsym(RTLD_NEXT, name);
    if (!sym) {
        /* Lazily loaded or dlopen'd TLS library: try the global scope. */
        sym = dlsym(RTLD_DEFAULT, name);
    }
    return sym;
}

static void resolve_all(void);

/* Forward declarations of the hook bodies, needed by the self-reference check
 * and by the platform glue at the bottom of this file. */
int  tlsi_SSL_write(void *ssl, const void *buf, int num);
int  tlsi_SSL_read(void *ssl, void *buf, int num);
int  tlsi_SSL_write_ex(void *ssl, const void *buf, size_t num, size_t *written);
int  tlsi_SSL_read_ex(void *ssl, void *buf, size_t num, size_t *readbytes);
int  tlsi_SSL_peek(void *ssl, void *buf, int num);
int  tlsi_SSL_shutdown(void *ssl);
void tlsi_SSL_free(void *ssl);
long tlsi_gnutls_record_send(void *session, const void *data, size_t len);
long tlsi_gnutls_record_recv(void *session, void *data, size_t len);
int  tlsi_gnutls_bye(void *session);
int  tlsi_PR_Read(void *fd, void *buf, int amount);
int  tlsi_PR_Write(void *fd, const void *buf, int amount);
int  tlsi_PR_Close(void *fd);
int  tlsi_PR_Send(void *fd, const void *buf, int amount, int flags, unsigned int t);
int  tlsi_PR_Recv(void *fd, void *buf, int amount, int flags, unsigned int t);
void *tlsi_SSL_ImportFD(void *model, void *fd);
int  tlsi_mbedtls_ssl_read(void *ssl, unsigned char *buf, size_t len);
int  tlsi_mbedtls_ssl_write(void *ssl, const unsigned char *buf, size_t len);
int  tlsi_mbedtls_ssl_close_notify(void *ssl);
void tlsi_mbedtls_ssl_free(void *ssl);
int  tlsi_wolfSSL_read(void *ssl, void *data, int sz);
int  tlsi_wolfSSL_write(void *ssl, const void *data, int sz);
int  tlsi_wolfSSL_shutdown(void *ssl);
void tlsi_wolfSSL_free(void *ssl);

/*
 * Null out any pointer that resolved back to our own replacement. On a platform
 * where the dynamic loader rewrites even our dlsym lookups, calling through
 * such a pointer recurses until the stack is gone; failing the capture is the
 * lesser evil.
 */
static void drop_self_reference(void) {
#define CHECK(field, mine)                                                     \
    if ((void *)real.field == (void *)&mine) {                                 \
        tlsi_log("" #field " resolved to our own hook, disabling it"); \
        real.field = NULL;                                                     \
    }
    CHECK(SSL_read, tlsi_SSL_read)
    CHECK(SSL_peek, tlsi_SSL_peek)
    CHECK(SSL_write, tlsi_SSL_write)
    CHECK(SSL_read_ex, tlsi_SSL_read_ex)
    CHECK(SSL_write_ex, tlsi_SSL_write_ex)
    CHECK(SSL_shutdown, tlsi_SSL_shutdown)
    CHECK(SSL_free, tlsi_SSL_free)
    CHECK(gnutls_record_recv, tlsi_gnutls_record_recv)
    CHECK(gnutls_record_send, tlsi_gnutls_record_send)
    CHECK(gnutls_bye, tlsi_gnutls_bye)
    CHECK(PR_Read, tlsi_PR_Read)
    CHECK(PR_Write, tlsi_PR_Write)
    CHECK(PR_Close, tlsi_PR_Close)
    CHECK(PR_Send, tlsi_PR_Send)
    CHECK(PR_Recv, tlsi_PR_Recv)
    CHECK(SSL_ImportFD, tlsi_SSL_ImportFD)
    CHECK(mbedtls_ssl_read, tlsi_mbedtls_ssl_read)
    CHECK(mbedtls_ssl_write, tlsi_mbedtls_ssl_write)
    CHECK(mbedtls_ssl_close_notify, tlsi_mbedtls_ssl_close_notify)
    CHECK(mbedtls_ssl_free, tlsi_mbedtls_ssl_free)
    CHECK(wolfSSL_read, tlsi_wolfSSL_read)
    CHECK(wolfSSL_write, tlsi_wolfSSL_write)
    CHECK(wolfSSL_shutdown, tlsi_wolfSSL_shutdown)
    CHECK(wolfSSL_free, tlsi_wolfSSL_free)
#undef CHECK
}

/* append_engine builds the comma separated engine list for the HELLO frame. */
static void append_engine(int present, const char *name) {
    if (!present)
        return;
    size_t n = strlen(real.engines);
    snprintf(real.engines + n, sizeof(real.engines) - n, "%s%s", n ? "," : "", name);
}

static void resolve_all(void) {
#if defined(__APPLE__)
    /*
     * Under dyld interposition, dlsym(RTLD_NEXT, "SSL_write") hands back our
     * own replacement, and calling through it recurses until the stack dies.
     * Interposition deliberately does not rewrite calls made from the library
     * that declares the interpose table, so the way to reach the original is to
     * name it directly.
     */
    real.SSL_read     = (fn_ssl_rw)SSL_read;
    real.SSL_peek     = (fn_ssl_rw)SSL_peek;
    real.SSL_write    = (fn_ssl_rw_const)SSL_write;
    real.SSL_read_ex  = (fn_ssl_rw_ex)SSL_read_ex;
    real.SSL_write_ex = (fn_ssl_rw_ex_const)SSL_write_ex;
    real.SSL_shutdown = (fn_ssl_int)SSL_shutdown;
    real.SSL_free     = (fn_ssl_void)SSL_free;
    real.SSL_get_fd   = (fn_ssl_int)resolve("SSL_get_fd");
    real.SSL_get_servername = (fn_ssl_servername)resolve("SSL_get_servername");
    real.SSL_get0_alpn_selected = (fn_ssl_alpn)resolve("SSL_get0_alpn_selected");
#else
    real.SSL_read     = (fn_ssl_rw)resolve("SSL_read");
    real.SSL_peek     = (fn_ssl_rw)resolve("SSL_peek");
    real.SSL_write    = (fn_ssl_rw_const)resolve("SSL_write");
    real.SSL_read_ex  = (fn_ssl_rw_ex)resolve("SSL_read_ex");
    real.SSL_write_ex = (fn_ssl_rw_ex_const)resolve("SSL_write_ex");
    real.SSL_shutdown = (fn_ssl_int)resolve("SSL_shutdown");
    real.SSL_free     = (fn_ssl_void)resolve("SSL_free");
    real.SSL_get_fd   = (fn_ssl_int)resolve("SSL_get_fd");
    real.SSL_get_servername = (fn_ssl_servername)resolve("SSL_get_servername");
    real.SSL_get0_alpn_selected = (fn_ssl_alpn)resolve("SSL_get0_alpn_selected");
#endif

    real.gnutls_record_recv = (fn_gnutls_rw)resolve("gnutls_record_recv");
    real.gnutls_record_send = (fn_gnutls_rw_const)resolve("gnutls_record_send");
    real.gnutls_bye         = (fn_gnutls_int)resolve("gnutls_bye");
    real.gnutls_transport_get_int = (fn_gnutls_int)resolve("gnutls_transport_get_int");

    real.PR_Read  = (fn_pr_rw)resolve("PR_Read");
    real.PR_Write = (fn_pr_rw_const)resolve("PR_Write");
    real.PR_Close = (fn_pr_int_close)resolve("PR_Close");
    real.PR_Send  = (fn_pr_send)resolve("PR_Send");
    real.PR_Recv  = (fn_pr_recv)resolve("PR_Recv");
    real.PR_FileDesc2NativeHandle = (fn_pr_native)resolve("PR_FileDesc2NativeHandle");
    real.SSL_GetChannelInfo = (fn_ssl_chaninfo)resolve("SSL_GetChannelInfo");
    real.SSL_ImportFD = (fn_ssl_importfd)resolve("SSL_ImportFD");

    real.mbedtls_ssl_read  = (fn_mbedtls_read)resolve("mbedtls_ssl_read");
    real.mbedtls_ssl_write = (fn_mbedtls_write)resolve("mbedtls_ssl_write");
    real.mbedtls_ssl_close_notify = (fn_mbedtls_int)resolve("mbedtls_ssl_close_notify");
    real.mbedtls_ssl_free  = (fn_mbedtls_void)resolve("mbedtls_ssl_free");

    real.wolfSSL_read     = (fn_wolf_rw)resolve("wolfSSL_read");
    real.wolfSSL_write    = (fn_wolf_rw_const)resolve("wolfSSL_write");
    real.wolfSSL_shutdown = (fn_wolf_int)resolve("wolfSSL_shutdown");
    real.wolfSSL_free     = (fn_wolf_void)resolve("wolfSSL_free");
    real.wolfSSL_get_fd   = (fn_wolf_int)resolve("wolfSSL_get_fd");

    /*
     * Guard against ever resolving back to ourselves. If that happens the hook
     * would call itself forever, and a hung application is a far worse failure
     * than a missing capture, so drop the pointer instead.
     */
    drop_self_reference();

    real.engines[0] = '\0';
    append_engine(real.SSL_read || real.SSL_write, "openssl");
    append_engine(real.gnutls_record_recv || real.gnutls_record_send, "gnutls");
    /* NSS only counts with the channel-info gate available: PR_Read also
     * carries plain sockets, and without the gate we would label cleartext as
     * decrypted TLS. */
    append_engine((real.PR_Read || real.PR_Write || real.PR_Recv || real.PR_Send)
                      && (real.SSL_ImportFD || real.SSL_GetChannelInfo), "nss");
    append_engine(real.mbedtls_ssl_read || real.mbedtls_ssl_write, "mbedtls");
    append_engine(real.wolfSSL_read || real.wolfSSL_write, "wolfssl");
    real.resolved = 1;

    tlsi_log("hooked engines: %s",
             real.engines[0] ? real.engines : "none");
}

static void ensure_resolved(void) {
    pthread_once(&resolve_once, resolve_all);
}

const char *tlsi_engines_hooked(void) {
    return real.engines;
}

/* ------------------------------------------------------ connection tracking */

#define CONN_BUCKETS 256

typedef struct conn {
    struct conn *next;
    void    *handle;   /* SSL* or gnutls_session_t, used as the identity */
    uint64_t id;
    uint8_t  engine;
    int      announced;
    int      skip;     /* this is our own control channel, never capture it */
    char     host_port[80];
    uint64_t seq_out;
    uint64_t seq_in;
    uint64_t bytes_out;
    uint64_t bytes_in;

    /* Plaintext that a growing inbound rewrite could not fit into the
     * caller's buffer. Drained before the next real read. Without this, a
     * replacement longer than the original silently truncates the stream. */
    uint8_t *pending;
    size_t   pending_len;
    size_t   pending_off;
} conn;

static conn *conn_buckets[CONN_BUCKETS];
static pthread_mutex_t conn_lock = PTHREAD_MUTEX_INITIALIZER;

static size_t conn_hash(void *handle) {
    uintptr_t v = (uintptr_t)handle;
    v ^= v >> 16;
    v *= 0x2545F4914F6CDD1Dull;
    v ^= v >> 21;
    return (size_t)(v % CONN_BUCKETS);
}

/* Fill "ip:port" for the peer behind `fd`. Empty string when unavailable. */
static void describe_peer(int fd, char *out, size_t out_len) {
    out[0] = '\0';
    if (fd < 0)
        return;
    struct sockaddr_storage sa;
    socklen_t sl = sizeof(sa);
    if (getpeername(fd, (struct sockaddr *)&sa, &sl) != 0)
        return;
    char host[64] = {0};
    unsigned port = 0;
    if (sa.ss_family == AF_INET) {
        struct sockaddr_in *v4 = (struct sockaddr_in *)&sa;
        inet_ntop(AF_INET, &v4->sin_addr, host, sizeof(host));
        port = ntohs(v4->sin_port);
    } else if (sa.ss_family == AF_INET6) {
        struct sockaddr_in6 *v6 = (struct sockaddr_in6 *)&sa;
        inet_ntop(AF_INET6, &v6->sin6_addr, host, sizeof(host));
        port = ntohs(v6->sin6_port);
    } else {
        return;
    }
    snprintf(out, out_len, "%s:%u", host, port);
}

static void describe_local(int fd, char *out, size_t out_len) {
    out[0] = '\0';
    if (fd < 0)
        return;
    struct sockaddr_storage sa;
    socklen_t sl = sizeof(sa);
    if (getsockname(fd, (struct sockaddr *)&sa, &sl) != 0)
        return;
    char host[64] = {0};
    unsigned port = 0;
    if (sa.ss_family == AF_INET) {
        struct sockaddr_in *v4 = (struct sockaddr_in *)&sa;
        inet_ntop(AF_INET, &v4->sin_addr, host, sizeof(host));
        port = ntohs(v4->sin_port);
    } else if (sa.ss_family == AF_INET6) {
        struct sockaddr_in6 *v6 = (struct sockaddr_in6 *)&sa;
        inet_ntop(AF_INET6, &v6->sin6_addr, host, sizeof(host));
        port = ntohs(v6->sin6_port);
    } else {
        return;
    }
    snprintf(out, out_len, "%s:%u", host, port);
}

static conn *conn_get(void *handle, uint8_t engine) {
    size_t b = conn_hash(handle);

    pthread_mutex_lock(&conn_lock);
    for (conn *c = conn_buckets[b]; c; c = c->next) {
        if (c->handle == handle) {
            pthread_mutex_unlock(&conn_lock);
            return c;
        }
    }
    conn *c = (conn *)calloc(1, sizeof(conn));
    if (!c) {
        pthread_mutex_unlock(&conn_lock);
        return NULL;
    }
    c->handle = handle;
    c->engine = engine;
    c->id = tlsi_conn_id_next();
    c->next = conn_buckets[b];
    conn_buckets[b] = c;
    pthread_mutex_unlock(&conn_lock);

    /* Metadata lookups happen outside the table lock: they call into the TLS
     * library and the kernel, and we do not want those under our own mutex. */
    int fd = -1;
    switch (engine) {
    case TLSI_ENGINE_OPENSSL:
        if (real.SSL_get_fd)
            fd = real.SSL_get_fd(handle);
        break;
    case TLSI_ENGINE_GNUTLS:
        if (real.gnutls_transport_get_int)
            fd = real.gnutls_transport_get_int(handle);
        break;
    case TLSI_ENGINE_NSS:
        if (real.PR_FileDesc2NativeHandle)
            fd = real.PR_FileDesc2NativeHandle(handle);
        break;
    case TLSI_ENGINE_WOLFSSL:
        if (real.wolfSSL_get_fd)
            fd = real.wolfSSL_get_fd(handle);
        break;
    default:
        /* mbedTLS keeps its transport behind an opaque BIO pointer with no
         * public accessor, so the peer address stays unknown. The capture
         * itself is unaffected; only the host column is empty. */
        break;
    }

    char local[80] = {0};
    describe_peer(fd, c->host_port, sizeof(c->host_port));
    describe_local(fd, local, sizeof(local));

    if (tlsi_is_own_fd(fd) || tlsi_is_viewer_peer(c->host_port)) {
        c->skip = 1;
        c->announced = 1;
        tlsi_log("ignoring our own control channel (%s)",
                 c->host_port);
        return c;
    }

    const char *sni = "";
    if (engine == TLSI_ENGINE_OPENSSL && real.SSL_get_servername) {
        /* 0 == TLSEXT_NAMETYPE_host_name */
        const char *s = real.SSL_get_servername(handle, 0);
        if (s)
            sni = s;
    }

    char alpn[64] = {0};
    if (engine == TLSI_ENGINE_OPENSSL && real.SSL_get0_alpn_selected) {
        const unsigned char *ad = NULL;
        unsigned int al = 0;
        real.SSL_get0_alpn_selected(handle, &ad, &al);
        if (ad && al > 0 && al < sizeof(alpn)) {
            memcpy(alpn, ad, al);
            alpn[al] = '\0';
        }
    }

    c->announced = 1;
    tlsi_send_conn_open(c->id, engine, local, c->host_port, sni, alpn);
    return c;
}

static void conn_drop(void *handle) {
    size_t b = conn_hash(handle);
    conn *found = NULL;

    pthread_mutex_lock(&conn_lock);
    conn **pp = &conn_buckets[b];
    while (*pp) {
        if ((*pp)->handle == handle) {
            found = *pp;
            *pp = found->next;
            break;
        }
        pp = &(*pp)->next;
    }
    pthread_mutex_unlock(&conn_lock);

    if (!found)
        return;
    if (!found->skip)
        tlsi_send_conn_close(found->id, found->bytes_out, found->bytes_in);
    free(found->pending);
    free(found);
}

/*
 * Dispatch to the right library's read and write. Keeping this in one place
 * matters: a missing case here would route, say, mbedTLS plaintext into
 * SSL_write and corrupt the connection rather than merely fail to capture it.
 */
static int engine_write(uint8_t engine, void *handle, const void *buf, size_t len) {
    switch (engine) {
    case TLSI_ENGINE_GNUTLS:
        return real.gnutls_record_send ? (int)real.gnutls_record_send(handle, buf, len) : -1;
    case TLSI_ENGINE_NSS:
        if (real.PR_Write)
            return real.PR_Write(handle, buf, (int)len);
        return real.PR_Send ? real.PR_Send(handle, buf, (int)len, 0, 0xffffffff) : -1;
    case TLSI_ENGINE_MBEDTLS:
        return real.mbedtls_ssl_write
                   ? real.mbedtls_ssl_write(handle, (const unsigned char *)buf, len)
                   : -1;
    case TLSI_ENGINE_WOLFSSL:
        return real.wolfSSL_write ? real.wolfSSL_write(handle, buf, (int)len) : -1;
    default:
        return real.SSL_write ? real.SSL_write(handle, buf, (int)len) : -1;
    }
}

static int engine_read(uint8_t engine, void *handle, void *buf, size_t len) {
    switch (engine) {
    case TLSI_ENGINE_GNUTLS:
        return real.gnutls_record_recv ? (int)real.gnutls_record_recv(handle, buf, len) : -1;
    case TLSI_ENGINE_NSS:
        if (real.PR_Read)
            return real.PR_Read(handle, buf, (int)len);
        return real.PR_Recv ? real.PR_Recv(handle, buf, (int)len, 0, 0xffffffff) : -1;
    case TLSI_ENGINE_MBEDTLS:
        return real.mbedtls_ssl_read
                   ? real.mbedtls_ssl_read(handle, (unsigned char *)buf, len)
                   : -1;
    case TLSI_ENGINE_WOLFSSL:
        return real.wolfSSL_read ? real.wolfSSL_read(handle, buf, (int)len) : -1;
    default:
        return real.SSL_read ? real.SSL_read(handle, buf, (int)len) : -1;
    }
}

/*
 * TLSI_FALLTHROUGH tells a hook that the capture path declined and the caller
 * should invoke the real function itself.
 *
 * This used to be -1, which is a value GnuTLS and others genuinely return as an
 * error code. The hook then treated a real error as "not handled" and called the
 * library a second time, reading the same record twice.
 */
#define TLSI_FALLTHROUGH INT_MIN

/* ------------------------------------------------------------ capture paths */

/* Serve bytes left over from an inbound rewrite that outgrew the caller's
 * buffer. Returns the number of bytes copied, 0 when nothing is pending. */
static int drain_pending(conn *c, void *buf, int num) {
    if (!c->pending || c->pending_off >= c->pending_len)
        return 0;
    size_t avail = c->pending_len - c->pending_off;
    size_t take = (size_t)num < avail ? (size_t)num : avail;
    memcpy(buf, c->pending + c->pending_off, take);
    c->pending_off += take;
    if (c->pending_off >= c->pending_len) {
        free(c->pending);
        c->pending = NULL;
        c->pending_len = c->pending_off = 0;
    }
    return (int)take;
}

static void stash_pending(conn *c, const uint8_t *data, size_t len) {
    free(c->pending);
    c->pending = (uint8_t *)malloc(len);
    if (!c->pending) {
        c->pending_len = c->pending_off = 0;
        return;
    }
    memcpy(c->pending, data, len);
    c->pending_len = len;
    c->pending_off = 0;
}

/*
 * Outbound: run rules, write whatever the rules produced, then report.
 * The caller must always be told that all of its original bytes were
 * accepted, otherwise a rewrite that changes length looks like a short write
 * and the application will retry and corrupt its own stream.
 */
static int capture_write(void *handle, uint8_t engine, const void *buf, size_t num,
                         size_t *written_out) {
    conn *c = conn_get(handle, engine);
    if (!c || c->skip)
        return TLSI_FALLTHROUGH;

    tlsi_buf out;
    tlsi_buf_init(&out);
    uint32_t fired[TLSI_MAX_REPORTED_RULES];
    size_t nfired = 0;
    int verdict = tlsi_tamper_apply(TLSI_DIR_OUT, c->host_port,
                                   (const uint8_t *)buf, num, &out,
                                   fired, &nfired);

    /* A HOLD rule blocks here until the operator decides, then collapses to a
     * normal verdict. tlsi_tamper_apply left the bytes-to-show in `out`; on a
     * REPLACE the operator's edit overwrites `out`. Fail-open: on timeout or any
     * error this returns UNCHANGED and the original bytes go out below. */
    if (verdict == TLSI_TAMPER_HOLD)
        verdict = tlsi_hold_resolve(c->id, tlsi_thread_id(), TLSI_DIR_OUT, engine,
                                    c->seq_out, out.data, out.len, &out, 0);

    int ret;
    if (verdict == TLSI_TAMPER_DROP) {
        /* Nothing reaches the wire. Report the original so the operator can
         * see what was suppressed, with an empty delivered segment. */
        tlsi_send_data(c->id, tlsi_thread_id(), TLSI_DIR_OUT, engine, c->seq_out++,
                       (const uint8_t *)buf, num, NULL, 0, fired, nfired);
        c->bytes_out += num;
        if (written_out)
            *written_out = num;
        ret = 1; /* success, but nothing hit the wire */
    } else if (verdict == TLSI_TAMPER_REPLACED) {
        int w;
        if (written_out) {
            size_t actually = 0;
            w = real.SSL_write_ex(handle, out.data, out.len, &actually);
            *written_out = num;
        } else {
            w = engine_write(engine, handle, out.data, out.len);
        }
        if (w > 0) {
            tlsi_send_data(c->id, tlsi_thread_id(), TLSI_DIR_OUT, engine,
                           c->seq_out++, (const uint8_t *)buf, num,
                           out.data, out.len, fired, nfired);
            c->bytes_out += out.len;
            ret = written_out ? w : (int)num;
        } else {
            ret = w;
        }
    } else {
        int w;
        if (written_out) {
            w = real.SSL_write_ex(handle, buf, num, written_out);
            if (w > 0 && *written_out > 0) {
                tlsi_send_data(c->id, tlsi_thread_id(), TLSI_DIR_OUT, engine,
                               c->seq_out++, NULL, 0,
                               (const uint8_t *)buf, *written_out, NULL, 0);
                c->bytes_out += *written_out;
            }
            ret = w;
        } else {
            w = engine_write(engine, handle, buf, num);
            if (w > 0) {
                tlsi_send_data(c->id, tlsi_thread_id(), TLSI_DIR_OUT, engine,
                               c->seq_out++, NULL, 0,
                               (const uint8_t *)buf, (size_t)w, NULL, 0);
                c->bytes_out += (size_t)w;
            }
            ret = w;
        }
    }

    tlsi_buf_free(&out);
    return ret;
}

/*
 * Inbound: read, run rules, hand the result to the caller.
 *
 * A DROP on this direction cannot be expressed by returning 0, because that
 * means end of stream. We read again instead, so the application never
 * observes the dropped record and never sees a spurious EOF.
 */
#define INBOUND_DROP_RETRIES 8

static int capture_read(void *handle, uint8_t engine, void *buf, size_t num,
                        size_t *readbytes_out) {
    conn *c = conn_get(handle, engine);
    if (!c || c->skip)
        return TLSI_FALLTHROUGH;

    int drained = drain_pending(c, buf, (int)num);
    if (drained > 0) {
        if (readbytes_out)
            *readbytes_out = (size_t)drained;
        return readbytes_out ? 1 : drained;
    }

    for (int attempt = 0; attempt < INBOUND_DROP_RETRIES; attempt++) {
        int n;
        size_t got = 0;
        if (readbytes_out) {
            n = real.SSL_read_ex(handle, buf, num, &got);
            if (n <= 0)
                return n;
        } else {
            n = engine_read(engine, handle, buf, num);
            if (n <= 0)
                return n;
            got = (size_t)n;
        }

        tlsi_buf out;
        tlsi_buf_init(&out);
        uint32_t fired[TLSI_MAX_REPORTED_RULES];
        size_t nfired = 0;
        int verdict = tlsi_tamper_apply(TLSI_DIR_IN, c->host_port,
                                       (const uint8_t *)buf, got, &out,
                                       fired, &nfired);

        /* HOLD blocks for the operator's decision, then resolves to a normal
         * verdict. `out` carries the bytes to show; a REPLACE overwrites it.
         * Fail-open to UNCHANGED (forward `buf`) on timeout or error. */
        if (verdict == TLSI_TAMPER_HOLD)
            verdict = tlsi_hold_resolve(c->id, tlsi_thread_id(), TLSI_DIR_IN, engine,
                                        c->seq_in, out.data, out.len, &out, 0);

        if (verdict == TLSI_TAMPER_DROP) {
            tlsi_send_data(c->id, tlsi_thread_id(), TLSI_DIR_IN, engine,
                           c->seq_in++, (const uint8_t *)buf, got, NULL, 0,
                           fired, nfired);
            c->bytes_in += got;
            tlsi_buf_free(&out);
            continue; /* swallow it and read the next record */
        }

        if (verdict == TLSI_TAMPER_REPLACED) {
            /* Report before touching buf: it still holds the original bytes,
             * and the memcpy below is about to overwrite them. */
            tlsi_send_data(c->id, tlsi_thread_id(), TLSI_DIR_IN, engine,
                           c->seq_in++, (const uint8_t *)buf, got,
                           out.data, out.len, fired, nfired);

            size_t give = out.len < num ? out.len : num;
            memcpy(buf, out.data, give);
            if (out.len > num) {
                /* Rewrite grew past the caller's buffer. Keep the tail for the
                 * next read rather than silently truncating the stream. */
                stash_pending(c, out.data + num, out.len - num);
            }
            c->bytes_in += out.len;
            tlsi_buf_free(&out);
            if (readbytes_out) {
                *readbytes_out = give;
                return 1;
            }
            return (int)give;
        }

        tlsi_send_data(c->id, tlsi_thread_id(), TLSI_DIR_IN, engine, c->seq_in++,
                       NULL, 0, (const uint8_t *)buf, got, NULL, 0);
        c->bytes_in += got;
        tlsi_buf_free(&out);
        if (readbytes_out) {
            *readbytes_out = got;
            return 1;
        }
        return (int)got;
    }

    /* Every attempt was dropped. Report a retryable empty read instead of
     * looping forever or faking EOF. */
    if (readbytes_out)
        *readbytes_out = 0;
    return readbytes_out ? 1 : 0;
}

/* ------------------------------------------------------- exported interposers */

/*
 * Every hook follows the same shape:
 *
 *   1. resolve the real symbol, bail out to it if we cannot
 *   2. refuse to run if the agent is off or we are already inside a hook
 *   3. do the capture, always leaving the reentry guard on the way out
 *
 * Step 2 is what keeps the library from feeding on its own traffic. The
 * per-thread guard means our transport writes, resolver calls and logging
 * cannot re-enter the capture path.
 */

int tlsi_SSL_write(void *ssl, const void *buf, int num) {
    ensure_resolved();
    if (!real.SSL_write) {
        tlsi_log("SSL_write unresolved");
        return -1;
    }
    if (!tlsi_agent_ready() || !tlsi_reentry_enter())
        return real.SSL_write(ssl, buf, num);
    if (num <= 0) {
        tlsi_reentry_leave();
        return real.SSL_write(ssl, buf, num);
    }

    int ret = capture_write(ssl, TLSI_ENGINE_OPENSSL, buf, (size_t)num, NULL);
    tlsi_reentry_leave();
    if (ret == TLSI_FALLTHROUGH)
        return real.SSL_write(ssl, buf, num);
    return ret;
}

int tlsi_SSL_read(void *ssl, void *buf, int num) {
    ensure_resolved();
    if (!real.SSL_read) {
        tlsi_log("SSL_read unresolved");
        return -1;
    }
    if (!tlsi_agent_ready() || !tlsi_reentry_enter())
        return real.SSL_read(ssl, buf, num);
    if (num <= 0) {
        tlsi_reentry_leave();
        return real.SSL_read(ssl, buf, num);
    }

    int ret = capture_read(ssl, TLSI_ENGINE_OPENSSL, buf, (size_t)num, NULL);
    tlsi_reentry_leave();
    if (ret == TLSI_FALLTHROUGH)
        return real.SSL_read(ssl, buf, num);
    return ret;
}

int tlsi_SSL_write_ex(void *ssl, const void *buf, size_t num, size_t *written) {
    ensure_resolved();
    if (!real.SSL_write_ex)
        return 0;
    if (!tlsi_agent_ready() || !tlsi_reentry_enter())
        return real.SSL_write_ex(ssl, buf, num, written);

    size_t local = 0;
    int ret = capture_write(ssl, TLSI_ENGINE_OPENSSL, buf, num,
                            written ? written : &local);
    tlsi_reentry_leave();
    if (ret == TLSI_FALLTHROUGH)
        return real.SSL_write_ex(ssl, buf, num, written);
    return ret;
}

int tlsi_SSL_read_ex(void *ssl, void *buf, size_t num, size_t *readbytes) {
    ensure_resolved();
    if (!real.SSL_read_ex)
        return 0;
    if (!tlsi_agent_ready() || !tlsi_reentry_enter())
        return real.SSL_read_ex(ssl, buf, num, readbytes);

    size_t local = 0;
    int ret = capture_read(ssl, TLSI_ENGINE_OPENSSL, buf, num,
                           readbytes ? readbytes : &local);
    tlsi_reentry_leave();
    if (ret == TLSI_FALLTHROUGH)
        return real.SSL_read_ex(ssl, buf, num, readbytes);
    return ret;
}

/*
 * SSL_peek is deliberately a pass-through. Peeked bytes are delivered again by
 * the following SSL_read, so capturing here would duplicate every record, and
 * rewriting here would be undone by that same second delivery.
 */
int tlsi_SSL_peek(void *ssl, void *buf, int num) {
    ensure_resolved();
    if (!real.SSL_peek)
        return -1;
    return real.SSL_peek(ssl, buf, num);
}

int tlsi_SSL_shutdown(void *ssl) {
    ensure_resolved();
    if (!real.SSL_shutdown)
        return -1;
    if (tlsi_agent_ready() && tlsi_reentry_enter()) {
        conn_drop(ssl);
        tlsi_reentry_leave();
    }
    return real.SSL_shutdown(ssl);
}

void tlsi_SSL_free(void *ssl) {
    ensure_resolved();
    if (tlsi_agent_ready() && tlsi_reentry_enter()) {
        conn_drop(ssl);
        tlsi_reentry_leave();
    }
    if (real.SSL_free)
        real.SSL_free(ssl);
}

/* ------------------------------------------------------------------ GnuTLS */

long tlsi_gnutls_record_send(void *session, const void *data, size_t len) {
    ensure_resolved();
    if (!real.gnutls_record_send)
        return -1;
    if (!tlsi_agent_ready() || !tlsi_reentry_enter())
        return real.gnutls_record_send(session, data, len);
    if (len == 0) {
        tlsi_reentry_leave();
        return real.gnutls_record_send(session, data, len);
    }

    int ret = capture_write(session, TLSI_ENGINE_GNUTLS, data, len, NULL);
    tlsi_reentry_leave();
    if (ret == TLSI_FALLTHROUGH)
        return real.gnutls_record_send(session, data, len);
    return ret;
}

long tlsi_gnutls_record_recv(void *session, void *data, size_t len) {
    ensure_resolved();
    if (!real.gnutls_record_recv)
        return -1;
    if (!tlsi_agent_ready() || !tlsi_reentry_enter())
        return real.gnutls_record_recv(session, data, len);
    if (len == 0) {
        tlsi_reentry_leave();
        return real.gnutls_record_recv(session, data, len);
    }

    int ret = capture_read(session, TLSI_ENGINE_GNUTLS, data, len, NULL);
    tlsi_reentry_leave();
    if (ret == TLSI_FALLTHROUGH)
        return real.gnutls_record_recv(session, data, len);
    return ret;
}

int tlsi_gnutls_bye(void *session) {
    ensure_resolved();
    if (!real.gnutls_bye)
        return -1;
    if (tlsi_agent_ready() && tlsi_reentry_enter()) {
        conn_drop(session);
        tlsi_reentry_leave();
    }
    return real.gnutls_bye(session);
}

/* ------------------------------------------------------------------ NSS */

/*
 * NSS runs TLS as a layer over NSPR file descriptors, so plaintext appears at
 * PR_Read and PR_Write. Those same calls also carry plain sockets, pipes and
 * files, so every hook asks SSL_GetChannelInfo first: it succeeds only on a
 * descriptor that has the SSL layer imported and a completed handshake. Without
 * that gate the viewer would present ordinary cleartext as decrypted TLS, which
 * is worse than missing it.
 */
/*
 * NSS descriptors that have had the SSL layer imported.
 *
 * The first attempt asked SSL_GetChannelInfo whether a descriptor was secure,
 * which failed for every descriptor a real client actually uses: NSS answers for
 * the SSL layer object, while the descriptor the application passes to PR_Recv
 * is not the one ssl_FindSocket knows. Watching SSL_ImportFD instead records
 * exactly the descriptors NSS itself considers secure, at the moment it makes
 * them so.
 */
#define NSS_FD_SLOTS 64
static void *nss_fds[NSS_FD_SLOTS];
static pthread_mutex_t nss_fd_lock = PTHREAD_MUTEX_INITIALIZER;

static void nss_remember(void *fd) {
    if (!fd)
        return;
    pthread_mutex_lock(&nss_fd_lock);
    int free_slot = -1;
    for (int i = 0; i < NSS_FD_SLOTS; i++) {
        if (nss_fds[i] == fd) {
            pthread_mutex_unlock(&nss_fd_lock);
            return;
        }
        if (!nss_fds[i] && free_slot < 0)
            free_slot = i;
    }
    if (free_slot >= 0)
        nss_fds[free_slot] = fd;
    pthread_mutex_unlock(&nss_fd_lock);
    if (free_slot < 0)
        tlsi_log("NSS descriptor table full, some sockets will be missed");
}

static void nss_forget(void *fd) {
    pthread_mutex_lock(&nss_fd_lock);
    for (int i = 0; i < NSS_FD_SLOTS; i++) {
        if (nss_fds[i] == fd) {
            nss_fds[i] = NULL;
            break;
        }
    }
    pthread_mutex_unlock(&nss_fd_lock);
}

static int nss_is_tls_named(void *fd, const char *who) {
    pthread_mutex_lock(&nss_fd_lock);
    int known = 0;
    for (int i = 0; i < NSS_FD_SLOTS; i++) {
        if (nss_fds[i] == fd) {
            known = 1;
            break;
        }
    }
    pthread_mutex_unlock(&nss_fd_lock);

    if (!known && tlsi_debug_enabled())
        tlsi_log("NSS skipping %s on unimported fd=%p", who, fd);
    return known;
}

/*
 * SSL_ImportFD(model, fd) returns the descriptor the application will use for
 * secure I/O. Remembering the return value, not the argument, is the point: the
 * argument is the plain TCP descriptor.
 */
void *tlsi_SSL_ImportFD(void *model, void *fd) {
    ensure_resolved();
    if (!real.SSL_ImportFD)
        return NULL;
    void *ssl_fd = real.SSL_ImportFD(model, fd);
    if (ssl_fd) {
        nss_remember(ssl_fd);
        tlsi_log("NSS imported fd=%p as secure %p", fd, ssl_fd);
    }
    return ssl_fd;
}

int tlsi_PR_Write(void *fd, const void *buf, int amount) {
    ensure_resolved();
    if (!real.PR_Write)
        return -1;
    if (amount <= 0 || !tlsi_agent_ready() || !tlsi_reentry_enter())
        return real.PR_Write(fd, buf, amount);
    if (!nss_is_tls_named(fd, "PR_Write")) {
        tlsi_reentry_leave();
        return real.PR_Write(fd, buf, amount);
    }

    int ret = capture_write(fd, TLSI_ENGINE_NSS, buf, (size_t)amount, NULL);
    tlsi_reentry_leave();
    if (ret == TLSI_FALLTHROUGH)
        return real.PR_Write(fd, buf, amount);
    return ret;
}

int tlsi_PR_Read(void *fd, void *buf, int amount) {
    ensure_resolved();
    if (!real.PR_Read)
        return -1;
    if (amount <= 0 || !tlsi_agent_ready() || !tlsi_reentry_enter())
        return real.PR_Read(fd, buf, amount);
    if (!nss_is_tls_named(fd, "PR_Read")) {
        tlsi_reentry_leave();
        return real.PR_Read(fd, buf, amount);
    }

    int ret = capture_read(fd, TLSI_ENGINE_NSS, buf, (size_t)amount, NULL);
    tlsi_reentry_leave();
    if (ret == TLSI_FALLTHROUGH)
        return real.PR_Read(fd, buf, amount);
    return ret;
}

int tlsi_PR_Send(void *fd, const void *buf, int amount, int flags, unsigned int t) {
    ensure_resolved();
    if (!real.PR_Send)
        return -1;
    if (amount <= 0 || !tlsi_agent_ready() || !tlsi_reentry_enter())
        return real.PR_Send(fd, buf, amount, flags, t);
    if (!nss_is_tls_named(fd, "PR_Send")) {
        tlsi_reentry_leave();
        return real.PR_Send(fd, buf, amount, flags, t);
    }

    int ret = capture_write(fd, TLSI_ENGINE_NSS, buf, (size_t)amount, NULL);
    tlsi_reentry_leave();
    if (ret == TLSI_FALLTHROUGH)
        return real.PR_Send(fd, buf, amount, flags, t);
    return ret;
}

int tlsi_PR_Recv(void *fd, void *buf, int amount, int flags, unsigned int t) {
    ensure_resolved();
    if (!real.PR_Recv)
        return -1;
    if (amount <= 0 || !tlsi_agent_ready() || !tlsi_reentry_enter())
        return real.PR_Recv(fd, buf, amount, flags, t);
    if (!nss_is_tls_named(fd, "PR_Recv")) {
        tlsi_reentry_leave();
        return real.PR_Recv(fd, buf, amount, flags, t);
    }

    int ret = capture_read(fd, TLSI_ENGINE_NSS, buf, (size_t)amount, NULL);
    tlsi_reentry_leave();
    if (ret == TLSI_FALLTHROUGH)
        return real.PR_Recv(fd, buf, amount, flags, t);
    return ret;
}

int tlsi_PR_Close(void *fd) {
    ensure_resolved();
    if (!real.PR_Close)
        return -1;
    if (tlsi_agent_ready() && tlsi_reentry_enter()) {
        conn_drop(fd);
        nss_forget(fd);
        tlsi_reentry_leave();
    }
    return real.PR_Close(fd);
}

/* -------------------------------------------------------------- mbedTLS */

int tlsi_mbedtls_ssl_write(void *ssl, const unsigned char *buf, size_t len) {
    ensure_resolved();
    if (!real.mbedtls_ssl_write)
        return -1;
    if (len == 0 || !tlsi_agent_ready() || !tlsi_reentry_enter())
        return real.mbedtls_ssl_write(ssl, buf, len);

    int ret = capture_write(ssl, TLSI_ENGINE_MBEDTLS, buf, len, NULL);
    tlsi_reentry_leave();
    if (ret == TLSI_FALLTHROUGH)
        return real.mbedtls_ssl_write(ssl, buf, len);
    return ret;
}

int tlsi_mbedtls_ssl_read(void *ssl, unsigned char *buf, size_t len) {
    ensure_resolved();
    if (!real.mbedtls_ssl_read)
        return -1;
    if (len == 0 || !tlsi_agent_ready() || !tlsi_reentry_enter())
        return real.mbedtls_ssl_read(ssl, buf, len);

    int ret = capture_read(ssl, TLSI_ENGINE_MBEDTLS, buf, len, NULL);
    tlsi_reentry_leave();
    if (ret == TLSI_FALLTHROUGH)
        return real.mbedtls_ssl_read(ssl, buf, len);
    return ret;
}

int tlsi_mbedtls_ssl_close_notify(void *ssl) {
    ensure_resolved();
    if (!real.mbedtls_ssl_close_notify)
        return -1;
    if (tlsi_agent_ready() && tlsi_reentry_enter()) {
        conn_drop(ssl);
        tlsi_reentry_leave();
    }
    return real.mbedtls_ssl_close_notify(ssl);
}

void tlsi_mbedtls_ssl_free(void *ssl) {
    ensure_resolved();
    if (tlsi_agent_ready() && tlsi_reentry_enter()) {
        conn_drop(ssl);
        tlsi_reentry_leave();
    }
    if (real.mbedtls_ssl_free)
        real.mbedtls_ssl_free(ssl);
}

/* -------------------------------------------------------------- wolfSSL */

/*
 * wolfSSL built with the OpenSSL compatibility layer also exports SSL_read and
 * SSL_write, which the OpenSSL hooks already catch. These cover the native API.
 */
int tlsi_wolfSSL_write(void *ssl, const void *data, int sz) {
    ensure_resolved();
    if (!real.wolfSSL_write)
        return -1;
    if (sz <= 0 || !tlsi_agent_ready() || !tlsi_reentry_enter())
        return real.wolfSSL_write(ssl, data, sz);

    int ret = capture_write(ssl, TLSI_ENGINE_WOLFSSL, data, (size_t)sz, NULL);
    tlsi_reentry_leave();
    if (ret == TLSI_FALLTHROUGH)
        return real.wolfSSL_write(ssl, data, sz);
    return ret;
}

int tlsi_wolfSSL_read(void *ssl, void *data, int sz) {
    ensure_resolved();
    if (!real.wolfSSL_read)
        return -1;
    if (sz <= 0 || !tlsi_agent_ready() || !tlsi_reentry_enter())
        return real.wolfSSL_read(ssl, data, sz);

    int ret = capture_read(ssl, TLSI_ENGINE_WOLFSSL, data, (size_t)sz, NULL);
    tlsi_reentry_leave();
    if (ret == TLSI_FALLTHROUGH)
        return real.wolfSSL_read(ssl, data, sz);
    return ret;
}

int tlsi_wolfSSL_shutdown(void *ssl) {
    ensure_resolved();
    if (!real.wolfSSL_shutdown)
        return -1;
    if (tlsi_agent_ready() && tlsi_reentry_enter()) {
        conn_drop(ssl);
        tlsi_reentry_leave();
    }
    return real.wolfSSL_shutdown(ssl);
}

void tlsi_wolfSSL_free(void *ssl) {
    ensure_resolved();
    if (tlsi_agent_ready() && tlsi_reentry_enter()) {
        conn_drop(ssl);
        tlsi_reentry_leave();
    }
    if (real.wolfSSL_free)
        real.wolfSSL_free(ssl);
}

/* ------------------------------------------------------------- publication */

/*
 * The hook bodies above are named tlsi_*. How they come to stand in for the
 * real symbols differs per platform, and the difference is not cosmetic.
 *
 * ELF: exporting a symbol of the same name is enough. A preloaded object comes
 * first in the global lookup scope, so every unresolved SSL_write in the process
 * binds to ours. An alias gives us that name without a second function body.
 *
 * Mach-O: dyld uses a two-level namespace, so the client's call to SSL_write
 * carries a recorded hint naming libssl.3.dylib and shadowing does nothing.
 * DYLD_FORCE_FLAT_NAMESPACE is documented to drop those hints but is
 * increasingly restricted, and on a current macOS the library loads while the
 * hooks never fire, which looks exactly like a broken hook. The supported route
 * is an interpose table: pairs of replacement and replacee in __DATA,__interpose
 * that dyld rewrites at load time.
 */

#if defined(__ELF__)

extern int SSL_write(void *ssl, const void *buf, int num)
    __attribute__((alias("tlsi_SSL_write")));
extern int SSL_read(void *ssl, void *buf, int num)
    __attribute__((alias("tlsi_SSL_read")));
extern int SSL_write_ex(void *ssl, const void *buf, size_t num, size_t *written)
    __attribute__((alias("tlsi_SSL_write_ex")));
extern int SSL_read_ex(void *ssl, void *buf, size_t num, size_t *readbytes)
    __attribute__((alias("tlsi_SSL_read_ex")));
extern int SSL_peek(void *ssl, void *buf, int num)
    __attribute__((alias("tlsi_SSL_peek")));
extern int SSL_shutdown(void *ssl)
    __attribute__((alias("tlsi_SSL_shutdown")));
extern void SSL_free(void *ssl)
    __attribute__((alias("tlsi_SSL_free")));

/*
 * GnuTLS versions its exports, so a client binds gnutls_record_recv@GNUTLS_3_4.
 * A plain unversioned alias does not satisfy that reference: the loader skips it
 * and binds libgnutls instead, so the hook silently never runs. These directives
 * publish our definitions under the matching version, and @@ marks them the
 * default so unversioned references bind here too. See preload/versions.map,
 * which declares the version node itself.
 */
__asm__(".symver tlsi_gnutls_record_recv,gnutls_record_recv@@GNUTLS_3_4");
__asm__(".symver tlsi_gnutls_record_send,gnutls_record_send@@GNUTLS_3_4");
__asm__(".symver tlsi_gnutls_bye,gnutls_bye@@GNUTLS_3_4");

/* NSPR and mbedTLS export unversioned symbols, so plain aliases suffice. */
extern int PR_Read(void *fd, void *buf, int amount)
    __attribute__((alias("tlsi_PR_Read")));
extern int PR_Write(void *fd, const void *buf, int amount)
    __attribute__((alias("tlsi_PR_Write")));
extern int PR_Close(void *fd)
    __attribute__((alias("tlsi_PR_Close")));
extern int PR_Send(void *fd, const void *buf, int amount, int flags, unsigned int t)
    __attribute__((alias("tlsi_PR_Send")));
extern int PR_Recv(void *fd, void *buf, int amount, int flags, unsigned int t)
    __attribute__((alias("tlsi_PR_Recv")));
extern void *SSL_ImportFD(void *model, void *fd)
    __attribute__((alias("tlsi_SSL_ImportFD")));
extern int mbedtls_ssl_read(void *ssl, unsigned char *buf, size_t len)
    __attribute__((alias("tlsi_mbedtls_ssl_read")));
extern int mbedtls_ssl_write(void *ssl, const unsigned char *buf, size_t len)
    __attribute__((alias("tlsi_mbedtls_ssl_write")));
extern int mbedtls_ssl_close_notify(void *ssl)
    __attribute__((alias("tlsi_mbedtls_ssl_close_notify")));
extern void mbedtls_ssl_free(void *ssl)
    __attribute__((alias("tlsi_mbedtls_ssl_free")));
extern int wolfSSL_read(void *ssl, void *data, int sz)
    __attribute__((alias("tlsi_wolfSSL_read")));
extern int wolfSSL_write(void *ssl, const void *data, int sz)
    __attribute__((alias("tlsi_wolfSSL_write")));
extern int wolfSSL_shutdown(void *ssl)
    __attribute__((alias("tlsi_wolfSSL_shutdown")));
extern void wolfSSL_free(void *ssl)
    __attribute__((alias("tlsi_wolfSSL_free")));

#elif defined(__APPLE__)

/* The extern declarations these entries reference are at the top of the file,
 * where resolve_all() also needs them. */

#define TLSI_INTERPOSE(replacement, replacee)                                  \
    __attribute__((used, section("__DATA,__interpose"))) static struct {        \
        const void *r;                                                         \
        const void *o;                                                         \
    } _tlsi_interpose_##replacee = {(const void *)&replacement,                \
                                    (const void *)&replacee};

TLSI_INTERPOSE(tlsi_SSL_write, SSL_write)
TLSI_INTERPOSE(tlsi_SSL_read, SSL_read)
TLSI_INTERPOSE(tlsi_SSL_write_ex, SSL_write_ex)
TLSI_INTERPOSE(tlsi_SSL_read_ex, SSL_read_ex)
TLSI_INTERPOSE(tlsi_SSL_peek, SSL_peek)
TLSI_INTERPOSE(tlsi_SSL_shutdown, SSL_shutdown)
TLSI_INTERPOSE(tlsi_SSL_free, SSL_free)

/*
 * GnuTLS, NSS, mbedTLS and wolfSSL are not interposed on macOS. Referencing
 * their symbols would require linking each library, so the dylib would fail to
 * load on the common case of a machine that has only OpenSSL. Local testing on
 * macOS is about verifying the hook mechanism, and OpenSSL covers that; the ELF
 * build carries all five.
 */

#endif

/* ------------------------------------------------------------- construction */

__attribute__((constructor)) static void tlsi_ctor(void) {
    tlsi_agent_init();
    ensure_resolved();
}

/*
 * Flush on the way out. A one-shot client is finished and gone milliseconds
 * after its last read, so without this the tail of the capture is lost
 * whenever the machine is busy enough that the I/O thread has not caught up.
 * The bound keeps a slow or wedged viewer from holding up the application.
 */
__attribute__((destructor)) static void tlsi_dtor(void) {
    tlsi_agent_drain(300);
}
