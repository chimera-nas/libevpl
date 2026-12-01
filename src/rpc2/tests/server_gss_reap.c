// SPDX-FileCopyrightText: 2026 Chimera-NAS Project Contributors
//
// SPDX-License-Identifier: LGPL-2.1-only

#include "core/os.h"
#include "tests/test_socket.h"

/*
 * RPCSEC_GSS context table bounds: expiry, idle reaping, the table cap and the
 * counters that report them.
 *
 * The server runs on this thread with the deterministic stub provider.  The
 * client is a raw TCP socket carrying hand-built RPCSEC_GSS calls, so a test
 * sees exactly what a peer sees: the outcome of each call.  Tests never read
 * the context table; they look at the wire and at evpl_rpc2_gss_get_stats().
 *
 * The same client also drives the tests of a request that outlives its
 * connection or is discarded: what the server does with the GSS state of a
 * reply it can no longer send.
 *
 * Waits are condition waits on the monotonic clock, pumping the event loop,
 * not iteration counts.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <time.h>

#ifdef _WIN32
#include "tests/test_options.h"
#else  /* ifdef _WIN32 */
#include <getopt.h>
#include <netinet/tcp.h>
#endif /* ifdef _WIN32 */

#include "evpl/evpl.h"
#include "evpl/evpl_config.h"
#include "evpl/evpl_rpc2.h"
#include "evpl/evpl_rpc2_gss.h"

#include "core/test_log.h"
#include "test_common.h"
#include "test_mbt.h"

#include "gss_stub.h"
#include "server_gss_reap_xdr.h"

#define HELLO_PROG_NUMBER    42
#define HELLO_VERS_NUMBER    1

#define RPCSEC_GSS_FLAVOR    6
#define RPCSEC_GSS_VERS_1    1
#define RPCSEC_GSS_DATA      0
#define RPCSEC_GSS_INIT      1
#define RPCSEC_GSS_CONT_INIT 2
#define RPCSEC_GSS_DESTROY   3
#define GSS_SVC_NONE         1
#define GSS_SVC_INTEGRITY    2
#define GSS_SVC_PRIVACY      3

#define MIC_MAX              64
#define REPLY_TIMEOUT_MS     5000
#define REAP_POLL_MS         10     /* longest an idle loop pass may block */

/* Outcomes of one exchange. */
#define OUT_SUCCESS          0
#define OUT_CTXPROBLEM       1  /* denied with RPCSEC_GSS_CTXPROBLEM */
#define OUT_OTHER_DENIED     2
#define OUT_CLOSED           3
#define OUT_STALLED          4
#define OUT_MALFORMED        5

#define AUTH_STAT_CTXPROBLEM 14

static enum evpl_protocol_id      proto = EVPL_STREAM_SOCKET_TCP;
static int                        port  = 8230;

static struct evpl               *g_evpl;
static struct evpl_rpc2_thread   *g_thread;
static test_socket_t              g_fd  = TEST_INVALID_SOCKET;
static uint32_t                   g_xid = 0x52454150;
static struct HELLO_V1           *g_prog;
static struct evpl_rpc2_encoding *g_held;       /* the GREET the server holds */
static int                        g_ended;      /* requests whose end hook ran */
static int                        g_srv_gone;   /* server connections closed */
static char                       g_acceptor[256]; /* the held GREET's acceptor */

#define GREET_HOLD_ID 9

struct wirebuf {
    uint8_t  data[4096];
    uint32_t len;
};

static void
put32(
    struct wirebuf *b,
    uint32_t        v)
{
    evpl_test_abort_if(b->len + 4 > sizeof(b->data), "wire buffer overflow");
    b->data[b->len++] = (uint8_t) (v >> 24);
    b->data[b->len++] = (uint8_t) (v >> 16);
    b->data[b->len++] = (uint8_t) (v >> 8);
    b->data[b->len++] = (uint8_t) v;
} /* put32 */

static void
put_bytes(
    struct wirebuf *b,
    const void     *src,
    uint32_t        n)
{
    uint32_t pad = (4 - (n & 3)) & 3;

    evpl_test_abort_if(b->len + n + pad > sizeof(b->data), "wire buffer overflow");
    memcpy((char *) b->data + b->len, src, n);
    b->len += n;
    memset((char *) b->data + b->len, 0, pad);
    b->len += pad;
} /* put_bytes */

static uint32_t
get32(const uint8_t *p)
{
    return ((uint32_t) p[0] << 24) | ((uint32_t) p[1] << 16) |
           ((uint32_t) p[2] << 8) | (uint32_t) p[3];
} /* get32 */

static uint64_t
now_ms(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t) ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
} /* now_ms */

/* Let `ms` milliseconds pass for the context table: the clock that expiry and
 * idle times are measured against moves forward at once (a test hook), and the
 * event loop is pumped for a short real time so the server handles what is
 * queued.  Each pass blocks for at most REAP_POLL_MS (thread config wait_ms),
 * so this neither hangs on an idle loop nor spins.  Real waiting remains only
 * where a real timer must fire. */
static void
reap_sleep_ms(unsigned int ms)
{
    /* Time passes for the context table at once; the loop below only gives
     * the server a moment to handle what is queued (a close, a replay). */
    uint64_t deadline = now_ms() + (ms < 50 ? ms : 50);

    evpl_rpc2_gss_test_advance_clock((uint64_t) ms * 1000000ull);
    while (now_ms() < deadline) {
        test_mbt_continue(g_evpl);
    }
} /* reap_sleep_ms */

/* ------------------------------------------------------------------ *
* Raw connection
* ------------------------------------------------------------------ */

static test_socket_t
reap_connect(void)
{
    struct sockaddr_in in;
    test_socket_t      fd;
    int                flag = 1;

    memset(&in, 0, sizeof(in));
    in.sin_family      = AF_INET;
    in.sin_port        = htons(port);
    in.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    fd = socket(AF_INET, SOCK_STREAM, 0);
    evpl_test_abort_if(fd == TEST_INVALID_SOCKET, "socket failed");
    evpl_test_abort_if(test_socket_nonblocking(fd) < 0, "nonblocking failed");

    if (test_socket_connect(fd, (struct sockaddr *) &in, sizeof(in)) < 0) {
        evpl_test_abort_if(errno != EINPROGRESS, "connect failed: %d", errno);
    }

    test_socket_option(fd, IPPROTO_TCP, TCP_NODELAY, &flag, sizeof(flag));
    return fd;
} /* reap_connect */

static int
send_all(
    test_socket_t fd,
    const void   *buf,
    size_t        len)
{
    const uint8_t *p        = buf;
    uint64_t       deadline = now_ms() + REPLY_TIMEOUT_MS;
    ssize_t        n;

    while (len) {
        n = test_socket_send(fd, p, len, MSG_NOSIGNAL);
        if (n > 0) {
            p   += n;
            len -= n;
            continue;
        }
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK ||
                      errno == ENOTCONN)) {
            test_mbt_continue(g_evpl);
            if (now_ms() > deadline) {
                return -1;
            }
            continue;
        }
        return -1;
    }
    return 0;
} /* send_all */

static int
recv_all(
    test_socket_t fd,
    uint8_t      *buf,
    uint32_t      want)
{
    uint64_t deadline = now_ms() + REPLY_TIMEOUT_MS;
    uint32_t off      = 0;
    ssize_t  n;

    while (off < want) {
        n = test_socket_recv(fd, buf + off, want - off, 0);
        if (n == 0) {
            return OUT_CLOSED;
        }
        if (n < 0) {
            if (errno != EAGAIN && errno != EWOULDBLOCK && errno != ENOTCONN) {
                return OUT_CLOSED;
            }
            test_mbt_continue(g_evpl);
            if (now_ms() > deadline) {
                return OUT_STALLED;
            }
            continue;
        }
        off += n;
    }
    return 0;
} /* recv_all */

/* Send one call without waiting for the reply. */
static int
reap_send_call(
    test_socket_t   fd,
    struct wirebuf *msg)
{
    uint8_t  hdr[4];
    uint32_t m = 0x80000000u | msg->len;

    hdr[0] = (uint8_t) (m >> 24);
    hdr[1] = (uint8_t) (m >> 16);
    hdr[2] = (uint8_t) (m >> 8);
    hdr[3] = (uint8_t) m;

    if (send_all(fd, hdr, 4) || send_all(fd, msg->data, msg->len)) {
        return -1;
    }
    return 0;
} /* reap_send_call */

/*
 * Read one reply and classify it.  `results` receives the accepted reply's
 * results body when given.
 */
static int
reap_recv_reply(
    test_socket_t fd,
    uint8_t      *results,
    uint32_t     *results_len)
{
    uint8_t  buf[4096];
    uint32_t mark, want, pos, verf_len;
    int      rc;

    rc = recv_all(fd, buf, 4);
    if (rc) {
        return rc;
    }
    mark = get32(buf);
    want = mark & 0x7fffffff;
    if (want > sizeof(buf) || want < 12) {
        return OUT_MALFORMED;
    }
    rc = recv_all(fd, buf, want);
    if (rc) {
        return rc;
    }

    if (get32(buf + 4) != 1) {
        return OUT_MALFORMED;
    }

    if (get32(buf + 8) == 1) {                 /* MSG_DENIED */
        if (want < 20 || get32(buf + 12) != 1) {
            return OUT_OTHER_DENIED;
        }
        return get32(buf + 16) == AUTH_STAT_CTXPROBLEM ? OUT_CTXPROBLEM :
               OUT_OTHER_DENIED;
    }

    if (want < 20) {
        return OUT_MALFORMED;
    }
    verf_len = get32(buf + 16);
    pos      = 20 + ((verf_len + 3) & ~3u);
    if (pos + 4 > want) {
        return OUT_MALFORMED;
    }
    if (get32(buf + pos) != 0) {
        return OUT_OTHER_DENIED;
    }
    pos += 4;

    if (results && results_len) {
        uint32_t avail = want - pos;

        if (avail > *results_len) {
            avail = *results_len;
        }
        memcpy(results, buf + pos, avail);
        *results_len = avail;
    }
    return OUT_SUCCESS;
} /* reap_recv_reply */

/* Send one call and classify the reply. */
static int
reap_exchange(
    test_socket_t   fd,
    struct wirebuf *msg,
    uint8_t        *results,
    uint32_t       *results_len)
{
    if (reap_send_call(fd, msg)) {
        return OUT_MALFORMED;
    }
    return reap_recv_reply(fd, results, results_len);
} /* reap_exchange */

static void
reap_expect_destroys(
    const char *what,
    uint64_t    before,
    uint64_t    expected)
{
    uint64_t after = gss_stub_destroy_count();

    evpl_test_abort_if(after != before + expected,
                       "%s: provider destroy called %llu time(s), expected %llu",
                       what, (unsigned long long) (after - before),
                       (unsigned long long) expected);
} /* reap_expect_destroys */

/* ------------------------------------------------------------------ *
* RPCSEC_GSS message builders
* ------------------------------------------------------------------ */

static uint32_t
put_gss_cred(
    struct wirebuf *b,
    uint32_t        gss_proc,
    uint32_t        seq,
    uint32_t        service,
    const uint32_t *handle)
{
    uint32_t body_len = 4 * 4 + 4 + (handle ? 4 : 0);

    put32(b, RPCSEC_GSS_FLAVOR);
    put32(b, body_len);
    put32(b, RPCSEC_GSS_VERS_1);
    put32(b, gss_proc);
    put32(b, seq);
    put32(b, service);
    if (handle) {
        put32(b, 4);
        put32(b, *handle);
    } else {
        put32(b, 0);
    }
    return body_len;
} /* put_gss_cred */

#define TOKEN_GOOD 0
#define TOKEN_BAD  1    /* a length that runs past the message */

/* INIT (handle NULL) or CONTINUE_INIT on the program's NULL procedure. */
static void
build_init_call(
    struct wirebuf *msg,
    uint32_t        gss_proc,
    const uint32_t *handle,
    int             token_mode)
{
    msg->len = 0;
    put32(msg, g_xid++);
    put32(msg, 0);                      /* CALL */
    put32(msg, 2);
    put32(msg, HELLO_PROG_NUMBER);
    put32(msg, HELLO_VERS_NUMBER);
    put32(msg, 0);                      /* NULL procedure */
    put_gss_cred(msg, gss_proc, 0, GSS_SVC_NONE, handle);
    put32(msg, 0);                      /* verf AUTH_NONE */
    put32(msg, 0);

    if (token_mode == TOKEN_BAD) {
        put32(msg, 0x10000);
        put_bytes(msg, "INIT", 4);
    } else {
        put32(msg, 4);
        put_bytes(msg, "INIT", 4);
    }
} /* build_init_call */

/* An authenticated call (DATA or DESTROY) on the NULL procedure with a valid
 * header MIC. */
static void
build_gss_call(
    struct wirebuf *msg,
    uint32_t        gss_proc,
    uint32_t        handle,
    uint32_t        seq)
{
    uint8_t  mic[GSS_STUB_MIC_LEN];
    uint32_t cred_len;

    msg->len = 0;
    put32(msg, g_xid++);
    put32(msg, 0);                      /* CALL */
    put32(msg, 2);
    put32(msg, HELLO_PROG_NUMBER);
    put32(msg, HELLO_VERS_NUMBER);
    put32(msg, 0);                      /* NULL procedure */
    cred_len = put_gss_cred(msg, gss_proc, seq, GSS_SVC_NONE, &handle);

    /* The signed range is the header through the credential. */
    gss_stub_mic(msg->data, 24 + 8 + ((cred_len + 3) & ~3u), mic);
    put32(msg, RPCSEC_GSS_FLAVOR);
    put32(msg, GSS_STUB_MIC_LEN);
    put_bytes(msg, mic, GSS_STUB_MIC_LEN);
} /* build_gss_call */

/* A krb5i GREET call (procedure 1) carrying `id`, as rpc_gss_integ_data:
 * databody = seq || Hello{id, "hi"}, then the databody's MIC. */
static void
build_integ_greet(
    struct wirebuf *msg,
    uint32_t        handle,
    uint32_t        seq,
    uint32_t        id)
{
    uint8_t  mic[GSS_STUB_MIC_LEN], databody[16];
    uint32_t cred_len;

    msg->len = 0;
    put32(msg, g_xid++);
    put32(msg, 0);                      /* CALL */
    put32(msg, 2);
    put32(msg, HELLO_PROG_NUMBER);
    put32(msg, HELLO_VERS_NUMBER);
    put32(msg, 1);                      /* GREET */
    cred_len = put_gss_cred(msg, RPCSEC_GSS_DATA, seq, GSS_SVC_INTEGRITY,
                            &handle);

    gss_stub_mic(msg->data, 24 + 8 + ((cred_len + 3) & ~3u), mic);
    put32(msg, RPCSEC_GSS_FLAVOR);
    put32(msg, GSS_STUB_MIC_LEN);
    put_bytes(msg, mic, GSS_STUB_MIC_LEN);

    {
        struct wirebuf db = { .len = 0 };

        put32(&db, seq);
        put32(&db, id);
        put32(&db, 2);
        put_bytes(&db, "hi", 2);
        evpl_test_abort_if(db.len != sizeof(databody), "databody size");
        memcpy(databody, db.data, db.len);
    }
    gss_stub_mic(databody, sizeof(databody), mic);
    put32(msg, sizeof(databody));
    put_bytes(msg, databody, sizeof(databody));
    put32(msg, GSS_STUB_MIC_LEN);
    put_bytes(msg, mic, GSS_STUB_MIC_LEN);
} /* build_integ_greet */

/* A krb5p GREET call carrying `id`, as rpc_gss_priv_data: the databody
 * (seq || Hello{id, "hi"}) sealed into one token. */
static void
build_priv_greet(
    struct wirebuf *msg,
    uint32_t        handle,
    uint32_t        seq,
    uint32_t        id)
{
    uint8_t  mic[GSS_STUB_MIC_LEN], plain[16];
    uint8_t  token[sizeof(plain) + GSS_STUB_SEAL_OVERHEAD];
    uint32_t cred_len;
    size_t   token_len;

    msg->len = 0;
    put32(msg, g_xid++);
    put32(msg, 0);                      /* CALL */
    put32(msg, 2);
    put32(msg, HELLO_PROG_NUMBER);
    put32(msg, HELLO_VERS_NUMBER);
    put32(msg, 1);                      /* GREET */
    cred_len = put_gss_cred(msg, RPCSEC_GSS_DATA, seq, GSS_SVC_PRIVACY,
                            &handle);

    gss_stub_mic(msg->data, 24 + 8 + ((cred_len + 3) & ~3u), mic);
    put32(msg, RPCSEC_GSS_FLAVOR);
    put32(msg, GSS_STUB_MIC_LEN);
    put_bytes(msg, mic, GSS_STUB_MIC_LEN);

    {
        struct wirebuf db = { .len = 0 };

        put32(&db, seq);
        put32(&db, id);
        put32(&db, 2);
        put_bytes(&db, "hi", 2);
        evpl_test_abort_if(db.len != sizeof(plain), "databody size");
        memcpy(plain, db.data, db.len);
    }
    token_len = gss_stub_seal(plain, sizeof(plain), token, sizeof(token));
    evpl_test_abort_if(token_len == 0, "seal failed");
    put32(msg, (uint32_t) token_len);
    put_bytes(msg, token, (uint32_t) token_len);
} /* build_priv_greet */

/*
 * One INIT or CONTINUE_INIT exchange.  leg 0 is INIT; leg 1 is CONTINUE_INIT
 * against *in_handle.  On success the server's handle goes to *out_handle.
 */
static int
reap_init_leg(
    test_socket_t fd,
    int           leg,
    uint32_t     *in_handle,
    int           token_mode,
    uint32_t     *out_handle)
{
    struct wirebuf msg;
    uint8_t        results[512];
    uint32_t       results_len = sizeof(results);
    int            outcome;

    build_init_call(&msg, leg == 0 ? RPCSEC_GSS_INIT : RPCSEC_GSS_CONT_INIT,
                    leg == 0 ? NULL : in_handle, token_mode);
    outcome = reap_exchange(fd, &msg, results, &results_len);
    if (outcome != OUT_SUCCESS) {
        return outcome;
    }

    /* rpc_gss_init_res: handle<>, major, minor, seq_window, token<> */
    if (results_len < 12 || get32(results) != 4) {
        return OUT_MALFORMED;
    }
    if (out_handle) {
        *out_handle = get32(results + 4);
    }
    return OUT_SUCCESS;
} /* reap_init_leg */

/* Establish a context in one INIT (the stub completes at once). */
static void
reap_establish(uint32_t *handle)
{
    int outcome = reap_init_leg(g_fd, 0, NULL, TOKEN_GOOD, handle);

    evpl_test_abort_if(outcome != OUT_SUCCESS, "INIT failed: outcome %d",
                       outcome);
} /* reap_establish */

/* Outcome of one DATA call under `handle`. */
static int
reap_data_call(
    uint32_t handle,
    uint32_t seq)
{
    struct wirebuf msg;

    build_gss_call(&msg, RPCSEC_GSS_DATA, handle, seq);
    return reap_exchange(g_fd, &msg, NULL, NULL);
} /* reap_data_call */

/* Retire `handle` with a verified RPCSEC_GSS_DESTROY. */
static void
reap_destroy(
    uint32_t handle,
    uint32_t seq)
{
    struct wirebuf msg;
    int            outcome;

    build_gss_call(&msg, RPCSEC_GSS_DESTROY, handle, seq);
    outcome = reap_exchange(g_fd, &msg, NULL, NULL);
    evpl_test_abort_if(outcome != OUT_SUCCESS, "DESTROY failed: outcome %d",
                       outcome);
} /* reap_destroy */

static void
reap_limits(
    uint32_t idle_s,
    uint32_t max_contexts,
    uint32_t evict_min_idle_s)
{
    struct evpl_rpc2_gss_limits limits = {
        .idle_s           = idle_s,
        .max_contexts     = max_contexts,
        .evict_min_idle_s = evict_min_idle_s,
    };

    evpl_rpc2_gss_set_limits(&limits);
} /* reap_limits */

/*
 * Empty the table: every context idles out under a 1 s timeout, and each INIT
 * sweeps a bounded number, so INIT-and-DESTROY until nothing is left.  Leaves
 * default limits and an indefinite stub lifetime.
 */
static void
reap_purge(void)
{
    struct evpl_rpc2_gss_stats st = { 0 };
    uint32_t                   h;
    int                        i;

    reap_limits(1, 0, 0);
    gss_stub_set_lifetime(EVPL_RPC2_GSS_INDEFINITE);
    reap_sleep_ms(1100);
    for (i = 0; i < 1000; i++) {
        reap_establish(&h);
        reap_destroy(h, 1);
        evpl_rpc2_gss_get_stats(&st);
        if (st.live == 0) {
            break;
        }
    }
    evpl_test_abort_if(st.live != 0, "purge left %llu contexts",
                       (unsigned long long) st.live);
    reap_limits(0, 0, 0);
} /* reap_purge */

/* ------------------------------------------------------------------ *
* Tests
* ------------------------------------------------------------------ */

static void
test_stats_live_counts_established_context(void)
{
    struct evpl_rpc2_gss_stats before, after;
    uint32_t                   handle;

    evpl_rpc2_gss_get_stats(&before);
    reap_establish(&handle);                       /* INIT, stub completes at once */
    evpl_rpc2_gss_get_stats(&after);
    evpl_test_abort_if(after.live != before.live + 1,
                       "live %llu -> %llu, expected +1",
                       (unsigned long long) before.live,
                       (unsigned long long) after.live);
} /* test_stats_live_counts_established_context */

static void
test_failed_continue_init_leaves_table_unchanged(void)
{
    struct evpl_rpc2_gss_stats s0, s1;
    uint32_t                   handle;
    int                        outcome;

    gss_stub_set_behaviour(GSS_STUB_ACCEPT_CONTINUE, GSS_STUB_VERIFY_HONEST,
                           GSS_STUB_MIC_HONEST);
    evpl_rpc2_gss_get_stats(&s0);
    outcome = reap_init_leg(g_fd, 0, NULL, TOKEN_GOOD, &handle);
    evpl_test_abort_if(outcome != OUT_SUCCESS, "INIT failed: outcome %d",
                       outcome);

    /* CONTINUE_INIT whose token length runs past the message. */
    outcome = reap_init_leg(g_fd, 1, &handle, TOKEN_BAD, NULL);
    gss_stub_set_behaviour(GSS_STUB_ACCEPT_COMPLETE, GSS_STUB_VERIFY_HONEST,
                           GSS_STUB_MIC_HONEST);
    evpl_test_abort_if(outcome != OUT_CTXPROBLEM,
                       "failed CONTINUE_INIT must answer CTXPROBLEM, got %d",
                       outcome);
    evpl_rpc2_gss_get_stats(&s1);
    evpl_test_abort_if(s1.live != s0.live,
                       "half-built context leaked: %llu -> %llu",
                       (unsigned long long) s0.live,
                       (unsigned long long) s1.live);
} /* test_failed_continue_init_leaves_table_unchanged */

/* A fresh limits/lifetime baseline for each reaping test. */
static void
reap_reset(
    uint32_t idle_s,
    uint32_t lifetime_s)
{
    /* The table cap stays at its default: these tests leave contexts behind,
     * and a small cap would make later tests depend on run order. */
    reap_limits(idle_s, 0, 0);
    gss_stub_set_lifetime(lifetime_s);
} /* reap_reset */

static void
test_expired_context_is_reaped_and_new_init_works(void)
{
    struct evpl_rpc2_gss_stats s0, s1;
    uint32_t                   h1, h2;

    reap_reset(3600, 1);                           /* lifetime about a second */
    evpl_rpc2_gss_get_stats(&s0);
    reap_establish(&h1);
    reap_sleep_ms(1300);
    /* h2 must not expire in a later test's window, which would add a reap. */
    gss_stub_set_lifetime(EVPL_RPC2_GSS_INDEFINITE);
    reap_establish(&h2);                           /* INIT sweeps first */
    evpl_rpc2_gss_get_stats(&s1);
    evpl_test_abort_if(s1.reaped_expired != s0.reaped_expired + 1,
                       "expired reap not counted: %llu -> %llu",
                       (unsigned long long) s0.reaped_expired,
                       (unsigned long long) s1.reaped_expired);
    evpl_test_abort_if(reap_data_call(h1, 1) != OUT_CTXPROBLEM,
                       "expired handle still usable");
    evpl_test_abort_if(reap_data_call(h2, 1) != OUT_SUCCESS,
                       "new context must work");
    gss_stub_set_lifetime(EVPL_RPC2_GSS_INDEFINITE);
} /* test_expired_context_is_reaped_and_new_init_works */

/* No INIT arrives to sweep: the expired context is refused on contact. */
static void
test_expired_context_is_refused_on_contact(void)
{
    struct evpl_rpc2_gss_stats s0, s1;
    uint32_t                   handle;

    reap_reset(3600, 1);
    evpl_rpc2_gss_get_stats(&s0);
    reap_establish(&handle);
    evpl_test_abort_if(reap_data_call(handle, 1) != OUT_SUCCESS,
                       "fresh context must work");
    reap_sleep_ms(1300);
    evpl_test_abort_if(reap_data_call(handle, 2) != OUT_CTXPROBLEM,
                       "expired context must answer CTXPROBLEM");
    evpl_rpc2_gss_get_stats(&s1);
    evpl_test_abort_if(s1.reaped_expired != s0.reaped_expired + 1,
                       "contact reap not counted");
    evpl_test_abort_if(s1.live != s0.live,
                       "contact reap left the context in the table");
    gss_stub_set_lifetime(EVPL_RPC2_GSS_INDEFINITE);
} /* test_expired_context_is_refused_on_contact */

static void
test_idle_context_is_reaped(void)
{
    struct evpl_rpc2_gss_stats s0, s1;
    uint32_t                   h1, h2;

    reap_reset(1, EVPL_RPC2_GSS_INDEFINITE);
    evpl_rpc2_gss_get_stats(&s0);
    reap_establish(&h1);
    reap_sleep_ms(1300);
    reap_establish(&h2);                           /* INIT sweeps first */
    evpl_rpc2_gss_get_stats(&s1);
    evpl_test_abort_if(s1.reaped_idle < s0.reaped_idle + 1,
                       "idle reap not counted: %llu -> %llu",
                       (unsigned long long) s0.reaped_idle,
                       (unsigned long long) s1.reaped_idle);
    evpl_test_abort_if(s1.reaped_expired != s0.reaped_expired,
                       "an idle reap was counted as an expiry");
    evpl_test_abort_if(reap_data_call(h1, 1) != OUT_CTXPROBLEM,
                       "idle handle still usable");
    evpl_test_abort_if(reap_data_call(h2, 1) != OUT_SUCCESS,
                       "new context must work");
    reap_limits(0, 0, 0);
} /* test_idle_context_is_reaped */

static void
test_active_context_is_not_reaped(void)
{
    uint32_t handle, other, seq = 1;
    int      i;

    /* The idle timeout is 3 s and the context is touched every 300 ms, so a
     * stall of up to 2.7 s on a loaded runner still leaves it active; the loop
     * runs past the timeout so that the INIT sweep at the end would reap an
     * unused context. */
    reap_reset(3, EVPL_RPC2_GSS_INDEFINITE);
    reap_establish(&handle);
    for (i = 0; i < 12; i++) {                     /* about 3.6 s of use */
        reap_sleep_ms(300);
        evpl_test_abort_if(reap_data_call(handle, seq++) != OUT_SUCCESS,
                           "active context refused at step %d", i);
        if (i == 11) {
            /* An INIT sweeps, well past the idle timeout of an unused one.
             * Other tests' leftovers may be reaped here; only this context's
             * fate is asserted, by the calls that follow. */
            reap_establish(&other);
        }
    }
    evpl_test_abort_if(reap_data_call(handle, seq++) != OUT_SUCCESS,
                       "active context must survive");
    reap_limits(0, 0, 0);
} /* test_active_context_is_not_reaped */

static void
test_indefinite_lifetime_has_no_expiry(void)
{
    uint32_t h1, h2;

    reap_reset(3600, EVPL_RPC2_GSS_INDEFINITE);
    reap_establish(&h1);
    reap_sleep_ms(1300);
    reap_establish(&h2);                           /* INIT sweep */
    evpl_test_abort_if(reap_data_call(h1, 1) != OUT_SUCCESS,
                       "an indefinite context must not expire");
} /* test_indefinite_lifetime_has_no_expiry */

/* A provider that cannot report a lifetime gets contexts that never expire:
* one without the callback, and one whose callback fails.  The lifetime the
* stub would otherwise report is 1 s, so expiry would be seen within 2 s. */
static void
test_no_lifetime_from_provider_means_no_expiry(void)
{
    uint32_t h1, h2, h3, h4;

    reap_reset(3600, 1);
    evpl_rpc2_set_gss_provider(g_thread, gss_stub_provider_without_lifetime(),
                               NULL);
    reap_establish(&h1);
    evpl_rpc2_set_gss_provider(g_thread, gss_stub_provider(), NULL);

    gss_stub_set_context_time_fails(1);
    reap_establish(&h2);
    gss_stub_set_context_time_fails(0);
    reap_establish(&h3);                           /* the control: 1 s */

    reap_sleep_ms(1300);
    reap_establish(&h4);                           /* the INIT sweep */
    evpl_test_abort_if(reap_data_call(h1, 1) != OUT_SUCCESS,
                       "a context from a provider with no context_time expired");
    evpl_test_abort_if(reap_data_call(h2, 1) != OUT_SUCCESS,
                       "a context whose context_time failed expired");
    evpl_test_abort_if(reap_data_call(h3, 1) != OUT_CTXPROBLEM,
                       "a context with a 1 s lifetime did not expire");
    reap_destroy(h1, 2);
    reap_destroy(h2, 2);
    reap_destroy(h4, 1);
} /* test_no_lifetime_from_provider_means_no_expiry */

/* A provider that cannot name the acceptor of a completed context has it
 * refused, as a failed accept would be: the INIT answers CTXPROBLEM, the
 * half-built context is destroyed once and leaves the table, and the next
 * INIT works. */
static void
test_acceptor_name_failure_refuses_context(void)
{
    struct evpl_rpc2_gss_stats s0, s1;
    uint64_t                   d0;
    uint32_t                   handle = 0;
    int                        outcome;

    reap_reset(3600, EVPL_RPC2_GSS_INDEFINITE);
    evpl_rpc2_gss_get_stats(&s0);
    d0 = gss_stub_destroy_count();

    gss_stub_set_acceptor_name_fails(1);
    outcome = reap_init_leg(g_fd, 0, NULL, TOKEN_GOOD, &handle);
    gss_stub_set_acceptor_name_fails(0);
    evpl_test_abort_if(outcome != OUT_CTXPROBLEM,
                       "INIT whose acceptor cannot be named must answer "
                       "CTXPROBLEM, got %d", outcome);

    evpl_rpc2_gss_get_stats(&s1);
    evpl_test_abort_if(s1.live != s0.live,
                       "refused context leaked: %llu -> %llu",
                       (unsigned long long) s0.live,
                       (unsigned long long) s1.live);
    evpl_test_abort_if(gss_stub_destroy_count() != d0 + 1,
                       "refused context destroyed %llu times, expected 1",
                       (unsigned long long) (gss_stub_destroy_count() - d0));

    reap_establish(&handle);
    evpl_test_abort_if(reap_data_call(handle, 1) != OUT_SUCCESS,
                       "a context made after the refusal must work");
    reap_destroy(handle, 2);
} /* test_acceptor_name_failure_refuses_context */

/*
 * A handshake that asked for another leg and was abandoned has no expiry but
 * is subject to the idle test; the sweep reclaims it and the provider's
 * destroy runs exactly once on the partial context.
 */
static void
test_abandoned_continue_needed_is_reaped_with_one_destroy(void)
{
    struct evpl_rpc2_gss_stats s0, s1;
    uint64_t                   d0;
    uint32_t                   h, h2;

    reap_purge();
    reap_reset(1, EVPL_RPC2_GSS_INDEFINITE);

    gss_stub_set_behaviour(GSS_STUB_ACCEPT_CONTINUE, GSS_STUB_VERIFY_HONEST,
                           GSS_STUB_MIC_HONEST);
    evpl_test_abort_if(reap_init_leg(g_fd, 0, NULL, TOKEN_GOOD, &h) !=
                       OUT_SUCCESS, "the first leg failed");
    gss_stub_set_behaviour(GSS_STUB_ACCEPT_COMPLETE, GSS_STUB_VERIFY_HONEST,
                           GSS_STUB_MIC_HONEST);

    evpl_rpc2_gss_get_stats(&s0);
    d0 = gss_stub_destroy_count();
    reap_sleep_ms(1300);
    reap_establish(&h2);                           /* the INIT sweep */
    evpl_rpc2_gss_get_stats(&s1);

    evpl_test_abort_if(s1.reaped_idle != s0.reaped_idle + 1,
                       "the abandoned handshake was not reaped as idle: "
                       "%llu -> %llu", (unsigned long long) s0.reaped_idle,
                       (unsigned long long) s1.reaped_idle);
    reap_expect_destroys("an abandoned continue-needed context", d0, 1);

    evpl_test_abort_if(reap_init_leg(g_fd, 1, &h, TOKEN_GOOD, NULL) !=
                       OUT_CTXPROBLEM,
                       "CONTINUE_INIT on the reaped handshake must answer "
                       "CTXPROBLEM");
    reap_expect_destroys("CONTINUE_INIT on a reaped handshake", d0, 1);
    reap_destroy(h2, 1);
    reap_limits(0, 0, 0);
} /* test_abandoned_continue_needed_is_reaped_with_one_destroy */

/*
 * Last-used moves only for a request whose header MIC verified and that is not
 * a replay.  Replayed and badly signed calls arrive on a context that would
 * otherwise idle out; the context must still be reaped.
 */
static void
test_replay_and_bad_mic_do_not_keep_a_context_alive(void)
{
    struct wirebuf msg;
    uint32_t       h, h2;
    int            i;

    reap_purge();
    reap_reset(1, EVPL_RPC2_GSS_INDEFINITE);
    reap_establish(&h);
    evpl_test_abort_if(reap_data_call(h, 1) != OUT_SUCCESS, "first call");

    for (i = 0; i < 5; i++) {
        reap_sleep_ms(300);

        /* A call whose MIC does not verify: answered, and not counted.  The
         * exchange completes before the mode is restored, so the server does
         * not see any other call while verification is rejecting. */
        gss_stub_set_behaviour(GSS_STUB_ACCEPT_COMPLETE, GSS_STUB_VERIFY_REJECT,
                               GSS_STUB_MIC_HONEST);
        build_gss_call(&msg, RPCSEC_GSS_DATA, h, 100 + i);
        (void) reap_exchange(g_fd, &msg, NULL, NULL);
        gss_stub_set_behaviour(GSS_STUB_ACCEPT_COMPLETE, GSS_STUB_VERIFY_HONEST,
                               GSS_STUB_MIC_HONEST);

        /* A replay of seq 1: dropped without a reply.  It is sent last, and
         * the server handles it during the next sleep. */
        build_gss_call(&msg, RPCSEC_GSS_DATA, h, 1);
        evpl_test_abort_if(reap_send_call(g_fd, &msg), "replay send failed");
    }

    reap_establish(&h2);                           /* the INIT sweep */
    evpl_test_abort_if(reap_data_call(h, 2) != OUT_CTXPROBLEM,
                       "replayed or badly signed calls kept the context alive");
    reap_destroy(h2, 1);
    reap_limits(0, 0, 0);
} /* test_replay_and_bad_mic_do_not_keep_a_context_alive */

static void
test_limits_defaults_and_get(void)
{
    struct evpl_rpc2_gss_limits l;

    evpl_rpc2_gss_set_limits(NULL);
    evpl_rpc2_gss_get_limits(&l);
    evpl_test_abort_if(l.idle_s != 3600 || l.max_contexts != 65536 ||
                       l.evict_min_idle_s != 60,
                       "set_limits(NULL) must restore the defaults: %u %u %u",
                       l.idle_s, l.max_contexts, l.evict_min_idle_s);

    reap_limits(5, 0, 0);
    evpl_rpc2_gss_get_limits(&l);
    evpl_test_abort_if(l.idle_s != 5 || l.max_contexts != 65536 ||
                       l.evict_min_idle_s != 60,
                       "a zero field must select its default: %u %u %u",
                       l.idle_s, l.max_contexts, l.evict_min_idle_s);

    reap_limits(EVPL_RPC2_GSS_INDEFINITE, EVPL_RPC2_GSS_INDEFINITE, 0);
    evpl_rpc2_gss_get_limits(&l);
    evpl_test_abort_if(l.idle_s != EVPL_RPC2_GSS_INDEFINITE ||
                       l.max_contexts != EVPL_RPC2_GSS_INDEFINITE,
                       "INDEFINITE must be kept");
    reap_limits(0, 0, 0);
} /* test_limits_defaults_and_get */

/* INDEFINITE idle_s turns idle reaping off. */
static void
test_indefinite_idle_disables_idle_reaping(void)
{
    uint32_t h1, h2;

    reap_reset(EVPL_RPC2_GSS_INDEFINITE, EVPL_RPC2_GSS_INDEFINITE);
    reap_establish(&h1);
    reap_sleep_ms(1500);
    reap_establish(&h2);                           /* the INIT sweep */
    evpl_test_abort_if(reap_data_call(h1, 1) != OUT_SUCCESS,
                       "idle reaping ran with idle_s set to INDEFINITE");
    reap_destroy(h1, 2);
    reap_destroy(h2, 1);
    reap_limits(0, 0, 0);
} /* test_indefinite_idle_disables_idle_reaping */

static void
test_connection_close_does_not_reap(void)
{
    uint32_t      handle;
    test_socket_t first = g_fd;

    reap_reset(3600, EVPL_RPC2_GSS_INDEFINITE);
    reap_establish(&handle);

    g_fd = reap_connect();                         /* fd B */
    test_socket_close(first);                      /* fd A, which made it */
    reap_sleep_ms(200);                            /* let the server see the close */
    evpl_test_abort_if(reap_data_call(handle, 1) != OUT_SUCCESS,
                       "context must outlive its establishing connection");
} /* test_connection_close_does_not_reap */

/*
 * The cap tests need a table holding only their own contexts: a small cap with
 * leftovers from other tests would evict one of those instead.  They run first
 * and destroy everything they create, and check the precondition.
 */
static void
reap_require_empty_table(void)
{
    struct evpl_rpc2_gss_stats st;

    evpl_rpc2_gss_get_stats(&st);
    evpl_test_abort_if(st.live != 0,
                       "cap tests must run first: %llu contexts already live",
                       (unsigned long long) st.live);
} /* reap_require_empty_table */

static void
test_cap_evicts_longest_idle(void)
{
    struct evpl_rpc2_gss_stats s0, s1;
    uint32_t                   h[5];
    uint32_t                   seq = 1;
    int                        i, j;

    reap_require_empty_table();
    reap_reset(3600, EVPL_RPC2_GSS_INDEFINITE);
    reap_limits(3600, 4, 1);                       /* cap 4, evict floor 1 s */

    for (i = 0; i < 4; i++) {
        reap_establish(&h[i]);
    }
    /* h[0] sits idle past the floor while the other three stay busy. */
    for (i = 0; i < 3; i++) {
        reap_sleep_ms(400);
        for (j = 1; j < 4; j++) {
            evpl_test_abort_if(reap_data_call(h[j], seq) != OUT_SUCCESS,
                               "busy context %d refused", j);
        }
        seq++;
    }
    reap_sleep_ms(100);

    evpl_rpc2_gss_get_stats(&s0);
    reap_establish(&h[4]);                         /* at the cap: evicts h[0] */
    evpl_rpc2_gss_get_stats(&s1);

    evpl_test_abort_if(s1.evicted != s0.evicted + 1,
                       "eviction not counted: %llu -> %llu",
                       (unsigned long long) s0.evicted,
                       (unsigned long long) s1.evicted);
    evpl_test_abort_if(s1.refused != s0.refused, "INIT was refused");
    evpl_test_abort_if(s1.live != 4, "live %llu, expected 4 at the cap",
                       (unsigned long long) s1.live);
    evpl_test_abort_if(reap_data_call(h[0], seq) != OUT_CTXPROBLEM,
                       "the longest-idle context must be the one evicted");
    for (i = 1; i < 5; i++) {
        evpl_test_abort_if(reap_data_call(h[i], seq) != OUT_SUCCESS,
                           "context %d must survive the eviction", i);
        reap_destroy(h[i], seq + 1);
    }
    reap_limits(0, 0, 0);
    evpl_rpc2_gss_get_stats(&s1);
    evpl_test_abort_if(s1.live != 0, "cleanup left %llu contexts",
                       (unsigned long long) s1.live);
} /* test_cap_evicts_longest_idle */

static void
test_cap_with_no_idle_context_refuses_init(void)
{
    struct evpl_rpc2_gss_stats s0, s1;
    uint32_t                   h[4], extra;
    int                        i, outcome;

    reap_require_empty_table();
    reap_reset(3600, EVPL_RPC2_GSS_INDEFINITE);
    reap_limits(3600, 4, 3600);                    /* nothing is idle that long */

    for (i = 0; i < 4; i++) {
        reap_establish(&h[i]);
    }
    evpl_rpc2_gss_get_stats(&s0);
    outcome = reap_init_leg(g_fd, 0, NULL, TOKEN_GOOD, &extra);
    evpl_rpc2_gss_get_stats(&s1);

    evpl_test_abort_if(outcome != OUT_CTXPROBLEM,
                       "INIT at the cap must answer CTXPROBLEM, got %d",
                       outcome);
    evpl_test_abort_if(s1.refused != s0.refused + 1,
                       "refusal not counted: %llu -> %llu",
                       (unsigned long long) s0.refused,
                       (unsigned long long) s1.refused);
    evpl_test_abort_if(s1.evicted != s0.evicted, "an active context was evicted");
    evpl_test_abort_if(s1.live != 4, "live %llu, expected 4",
                       (unsigned long long) s1.live);
    for (i = 0; i < 4; i++) {
        evpl_test_abort_if(reap_data_call(h[i], 1) != OUT_SUCCESS,
                           "existing context %d must keep working", i);
        reap_destroy(h[i], 2);
    }
    reap_limits(0, 0, 0);
    evpl_rpc2_gss_get_stats(&s1);
    evpl_test_abort_if(s1.live != 0, "cleanup left %llu contexts",
                       (unsigned long long) s1.live);
} /* test_cap_with_no_idle_context_refuses_init */

/*
 * At the cap with the longest-idle context past the eviction floor, an INIT
 * whose token does not authenticate must evict nothing: eviction waits for a
 * successful accept.  token_mode and accept_mode select how the INIT fails.
 */
static void
reap_failed_init_at_cap_evicts_nothing(
    int token_mode,
    int accept_mode)
{
    struct evpl_rpc2_gss_stats s0, s1;
    uint32_t                   h[4], extra;
    int                        i, outcome;

    reap_require_empty_table();
    reap_reset(3600, EVPL_RPC2_GSS_INDEFINITE);
    reap_limits(3600, 4, 1);                       /* cap 4, evict floor 1 s */

    for (i = 0; i < 4; i++) {
        reap_establish(&h[i]);
    }
    reap_sleep_ms(1300);                           /* every context is past the floor */

    gss_stub_set_behaviour(accept_mode, GSS_STUB_VERIFY_HONEST,
                           GSS_STUB_MIC_HONEST);
    evpl_rpc2_gss_get_stats(&s0);
    outcome = reap_init_leg(g_fd, 0, NULL, token_mode, &extra);
    evpl_rpc2_gss_get_stats(&s1);
    gss_stub_set_behaviour(GSS_STUB_ACCEPT_COMPLETE, GSS_STUB_VERIFY_HONEST,
                           GSS_STUB_MIC_HONEST);

    evpl_test_abort_if(outcome != OUT_CTXPROBLEM,
                       "failing INIT must answer CTXPROBLEM, got %d", outcome);
    evpl_test_abort_if(s1.refused != s0.refused,
                       "failing INIT was refused at admission: %llu -> %llu",
                       (unsigned long long) s0.refused,
                       (unsigned long long) s1.refused);
    evpl_test_abort_if(s1.evicted != s0.evicted,
                       "failing INIT evicted a context: %llu -> %llu",
                       (unsigned long long) s0.evicted,
                       (unsigned long long) s1.evicted);
    evpl_test_abort_if(s1.live != 4, "live %llu, expected 4",
                       (unsigned long long) s1.live);
    for (i = 0; i < 4; i++) {
        evpl_test_abort_if(reap_data_call(h[i], 1) != OUT_SUCCESS,
                           "existing context %d must keep working", i);
        reap_destroy(h[i], 2);
    }
    reap_limits(0, 0, 0);
    evpl_rpc2_gss_get_stats(&s1);
    evpl_test_abort_if(s1.live != 0, "cleanup left %llu contexts",
                       (unsigned long long) s1.live);
} /* reap_failed_init_at_cap_evicts_nothing */

static void
test_bad_token_init_at_cap_evicts_nothing(void)
{
    reap_failed_init_at_cap_evicts_nothing(TOKEN_BAD, GSS_STUB_ACCEPT_COMPLETE);
} /* test_bad_token_init_at_cap_evicts_nothing */

static void
test_failed_accept_init_at_cap_evicts_nothing(void)
{
    reap_failed_init_at_cap_evicts_nothing(TOKEN_GOOD, GSS_STUB_ACCEPT_FAIL);
} /* test_failed_accept_init_at_cap_evicts_nothing */

/*
 * A first leg that asks for another (continue-needed) has been accepted by the
 * provider, so it evicts at the cap just as a completing INIT does; the
 * CONTINUE_INIT that finishes it evicts nothing more.
 */
static void
test_continue_needed_init_at_cap_evicts_once(void)
{
    struct evpl_rpc2_gss_stats s0, s1;
    uint32_t                   h[4], extra;
    int                        i, outcome;

    reap_require_empty_table();
    reap_reset(3600, EVPL_RPC2_GSS_INDEFINITE);
    reap_limits(3600, 4, 1);                       /* cap 4, evict floor 1 s */

    for (i = 0; i < 4; i++) {
        reap_establish(&h[i]);
    }
    reap_sleep_ms(1300);                           /* every context is past the floor */

    gss_stub_set_behaviour(GSS_STUB_ACCEPT_CONTINUE, GSS_STUB_VERIFY_HONEST,
                           GSS_STUB_MIC_HONEST);
    evpl_rpc2_gss_get_stats(&s0);
    outcome = reap_init_leg(g_fd, 0, NULL, TOKEN_GOOD, &extra);
    evpl_rpc2_gss_get_stats(&s1);
    evpl_test_abort_if(outcome != OUT_SUCCESS,
                       "continue-needed INIT failed: outcome %d", outcome);
    evpl_test_abort_if(s1.evicted != s0.evicted + 1,
                       "continue-needed INIT must evict: %llu -> %llu",
                       (unsigned long long) s0.evicted,
                       (unsigned long long) s1.evicted);
    /* The half-built context holds a slot, so the table stays at the cap. */
    evpl_test_abort_if(s1.live != 4, "live %llu, expected 4 at the cap",
                       (unsigned long long) s1.live);

    gss_stub_set_behaviour(GSS_STUB_ACCEPT_COMPLETE, GSS_STUB_VERIFY_HONEST,
                           GSS_STUB_MIC_HONEST);
    s0      = s1;
    outcome = reap_init_leg(g_fd, 1, &extra, TOKEN_GOOD, NULL);
    evpl_rpc2_gss_get_stats(&s1);
    evpl_test_abort_if(outcome != OUT_SUCCESS,
                       "CONTINUE_INIT failed: outcome %d", outcome);
    evpl_test_abort_if(s1.evicted != s0.evicted,
                       "CONTINUE_INIT evicted a context: %llu -> %llu",
                       (unsigned long long) s0.evicted,
                       (unsigned long long) s1.evicted);
    evpl_test_abort_if(s1.live != 4, "live %llu, expected 4",
                       (unsigned long long) s1.live);

    evpl_test_abort_if(reap_data_call(h[0], 1) != OUT_CTXPROBLEM,
                       "the longest-idle context must be the one evicted");
    for (i = 1; i < 4; i++) {
        reap_destroy(h[i], 1);
    }
    reap_destroy(extra, 1);
    reap_limits(0, 0, 0);
    evpl_rpc2_gss_get_stats(&s1);
    evpl_test_abort_if(s1.live != 0, "cleanup left %llu contexts",
                       (unsigned long long) s1.live);
} /* test_continue_needed_init_at_cap_evicts_once */

/* Cap 1: one idle context is replaced; a fresh one blocks the INIT. */
static void
test_cap_of_one(void)
{
    struct evpl_rpc2_gss_stats s0, s1;
    uint32_t                   h0, h1, extra;
    int                        outcome;

    reap_require_empty_table();
    reap_reset(3600, EVPL_RPC2_GSS_INDEFINITE);
    reap_limits(3600, 1, 1);                       /* cap 1, evict floor 1 s */

    reap_establish(&h0);
    reap_sleep_ms(1300);                           /* h0 is past the floor */
    evpl_rpc2_gss_get_stats(&s0);
    reap_establish(&h1);
    evpl_rpc2_gss_get_stats(&s1);
    evpl_test_abort_if(s1.evicted != s0.evicted + 1,
                       "idle context not evicted: %llu -> %llu",
                       (unsigned long long) s0.evicted,
                       (unsigned long long) s1.evicted);
    evpl_test_abort_if(s1.refused != s0.refused, "INIT was refused");
    evpl_test_abort_if(s1.live != 1, "live %llu, expected 1",
                       (unsigned long long) s1.live);
    evpl_test_abort_if(reap_data_call(h0, 1) != OUT_CTXPROBLEM,
                       "the idle context must be the one evicted");

    /* h1 was created moments ago, well under the 1 s floor. */
    evpl_rpc2_gss_get_stats(&s0);
    outcome = reap_init_leg(g_fd, 0, NULL, TOKEN_GOOD, &extra);
    evpl_rpc2_gss_get_stats(&s1);
    evpl_test_abort_if(outcome != OUT_CTXPROBLEM,
                       "INIT over a fresh context must answer CTXPROBLEM, "
                       "got %d", outcome);
    evpl_test_abort_if(s1.refused != s0.refused + 1,
                       "refusal not counted: %llu -> %llu",
                       (unsigned long long) s0.refused,
                       (unsigned long long) s1.refused);
    evpl_test_abort_if(s1.evicted != s0.evicted, "a fresh context was evicted");
    evpl_test_abort_if(s1.live != 1, "live %llu, expected 1",
                       (unsigned long long) s1.live);

    evpl_test_abort_if(reap_data_call(h1, 1) != OUT_SUCCESS,
                       "the fresh context must keep working");
    reap_destroy(h1, 2);
    reap_limits(0, 0, 0);
    evpl_rpc2_gss_get_stats(&s1);
    evpl_test_abort_if(s1.live != 0, "cleanup left %llu contexts",
                       (unsigned long long) s1.live);
} /* test_cap_of_one */

/*
 * CONTINUE_INIT names a handle the peer chooses, so a failing one must not be
 * able to tear down an established context that belongs to someone else.
 */
static void
reap_continue_init_spares_established(
    int token_mode,
    int accept_mode)
{
    struct evpl_rpc2_gss_stats s0, s1;
    uint32_t                   handle;
    int                        outcome;

    reap_establish(&handle);
    gss_stub_set_behaviour(accept_mode, GSS_STUB_VERIFY_HONEST,
                           GSS_STUB_MIC_HONEST);
    evpl_rpc2_gss_get_stats(&s0);
    outcome = reap_init_leg(g_fd, 1, &handle, token_mode, NULL);
    evpl_rpc2_gss_get_stats(&s1);
    gss_stub_set_behaviour(GSS_STUB_ACCEPT_COMPLETE, GSS_STUB_VERIFY_HONEST,
                           GSS_STUB_MIC_HONEST);

    evpl_test_abort_if(outcome != OUT_CTXPROBLEM,
                       "CONTINUE_INIT on an established context must answer "
                       "CTXPROBLEM, got %d", outcome);
    evpl_test_abort_if(s1.live != s0.live,
                       "CONTINUE_INIT changed the table: %llu -> %llu",
                       (unsigned long long) s0.live,
                       (unsigned long long) s1.live);
    evpl_test_abort_if(reap_data_call(handle, 1) != OUT_SUCCESS,
                       "established context was torn down by CONTINUE_INIT");
    reap_destroy(handle, 2);
} /* reap_continue_init_spares_established */

static void
test_continue_init_bad_token_spares_established_context(void)
{
    reap_continue_init_spares_established(TOKEN_BAD, GSS_STUB_ACCEPT_COMPLETE);
} /* test_continue_init_bad_token_spares_established_context */

static void
test_continue_init_failed_accept_spares_established_context(void)
{
    reap_continue_init_spares_established(TOKEN_GOOD, GSS_STUB_ACCEPT_FAIL);
} /* test_continue_init_failed_accept_spares_established_context */

/*
 * A krb5i call is held by the server while its context is reaped; the reply
 * then looks the context up by handle, finds nothing, and must fail the wrap
 * without touching freed memory.  Under ASan this is the substance of the test.
 */
static void
test_reap_while_reply_pending_fails_cleanly(void)
{
    struct evpl_rpc2_gss_stats s0, s1;
    struct wirebuf             msg;
    struct Hello               reply;
    uint32_t                   h1, h2;
    int                        rc;

    /* Start from an empty table so the sweep's reach (16 per INIT) cannot
     * leave the context under test unreached. */
    reap_purge();
    reap_reset(1, EVPL_RPC2_GSS_INDEFINITE);
    reap_establish(&h1);

    build_integ_greet(&msg, h1, 1, GREET_HOLD_ID);
    evpl_test_abort_if(reap_send_call(g_fd, &msg), "send of the GREET failed");
    {
        uint64_t deadline = now_ms() + REPLY_TIMEOUT_MS;

        while (!g_held) {
            test_mbt_continue(g_evpl);
            evpl_test_abort_if(now_ms() > deadline,
                               "the server never took the call");
        }
    }

    /* The call is in flight.  Let its context idle out and sweep it. */
    evpl_rpc2_gss_get_stats(&s0);
    reap_sleep_ms(1300);
    reap_establish(&h2);                           /* INIT sweeps first */
    evpl_rpc2_gss_get_stats(&s1);
    /* Leftovers from earlier tests idle out too, so "at least one". */
    evpl_test_abort_if(s1.reaped_idle < s0.reaped_idle + 1,
                       "the in-flight call's context was not reaped");

    /* Release the reply: it names a context that no longer exists. */
    reply.id = GREET_HOLD_ID;
    xdr_set_str_static(&reply, greeting, "late", 4);
    rc     = g_prog->send_reply_GREET(g_evpl, NULL, &reply, g_held);
    g_held = NULL;
    evpl_test_abort_if(rc, "send_reply_GREET failed: %d", rc);

    evpl_rpc2_gss_get_stats(&s1);
    evpl_test_abort_if(s1.replies_dropped != s0.replies_dropped + 1,
                       "the dropped reply was not counted: %llu -> %llu",
                       (unsigned long long) s0.replies_dropped,
                       (unsigned long long) s1.replies_dropped);

    /* The wrap failed, so the reply is dropped: it must not go out unwrapped
     * (that would be the results in the clear under krb5i/krb5p).  Nothing is
     * sent for it, so the next reply on the wire is the answer to the call
     * below; a stray unwrapped reply would be read in its place. */
    evpl_test_abort_if(reap_data_call(h1, 2) != OUT_CTXPROBLEM,
                       "a retry on the reaped handle must answer CTXPROBLEM");
    evpl_test_abort_if(reap_data_call(h2, 1) != OUT_SUCCESS,
                       "a new context must work");
    reap_destroy(h2, 2);
    reap_limits(0, 0, 0);
} /* test_reap_while_reply_pending_fails_cleanly */

#define RENEWALS      300
#define RENEWAL_BATCH 40          /* INITs between pauses */
#define RENEWAL_CAP   64
#define LONG_LIVED    16          /* as many as one INIT's sweep examines */

static void
test_table_bounded_across_renewals(void)
{
    struct evpl_rpc2_gss_stats s0, s1;
    uint64_t                   established = 0, destroyed = 0;
    uint32_t                   h, hl[LONG_LIVED];
    uint32_t                   long_seq[LONG_LIVED];
    int                        i, j;

    /* LONG_LIVED contexts that never expire sit at the head of the age list,
     * touched every batch.  An INIT's sweep examines 16 contexts, so a sweep
     * that restarted at the head on every pass (no rolling cursor) would see
     * only these, reap nothing, and never reach the renewals behind them: the
     * table would fill to the cap.  The idle timeout is 10 s, far above the
     * gap between touches (a batch of INITs plus the 1.05 s pause), so a slow
     * or loaded host cannot idle them out; the renewed contexts leave by
     * expiry, which does not depend on the idle timeout. */
    reap_purge();
    reap_limits(10, RENEWAL_CAP, 1);
    gss_stub_set_lifetime(EVPL_RPC2_GSS_INDEFINITE);
    for (j = 0; j < LONG_LIVED; j++) {
        reap_establish(&hl[j]);
        long_seq[j] = 1;
    }
    gss_stub_set_lifetime(1);
    evpl_rpc2_gss_get_stats(&s0);

    for (i = 0; i < RENEWALS; i++) {
        reap_establish(&h);
        established++;
        evpl_rpc2_gss_get_stats(&s1);
        evpl_test_abort_if(s1.live > RENEWAL_CAP,
                           "live %llu exceeds the cap at renewal %d",
                           (unsigned long long) s1.live, i);
        if (i % 10 == 9) {
            struct wirebuf dm;
            int            outcome;

            build_gss_call(&dm, RPCSEC_GSS_DESTROY, h, 1);
            outcome = reap_exchange(g_fd, &dm, NULL, NULL);
            if (outcome == OUT_SUCCESS) {
                destroyed++;
            } else {
                /* Expired between INIT and DESTROY: the server reaped it on
                 * contact and counted it in reaped_expired already. */
                evpl_test_abort_if(outcome != OUT_CTXPROBLEM,
                                   "DESTROY failed: outcome %d", outcome);
            }
        }
        if (i % RENEWAL_BATCH == RENEWAL_BATCH - 1) {
            for (j = 0; j < LONG_LIVED; j++) {
                evpl_test_abort_if(
                    reap_data_call(hl[j], long_seq[j]++) != OUT_SUCCESS,
                    "long-lived context %d was lost", j);
            }
            reap_sleep_ms(1050);
        }
    }

    evpl_rpc2_gss_get_stats(&s1);
    evpl_test_abort_if(s1.refused != s0.refused, "an INIT was refused");

    /* The table is bounded by reaping, not by the cap: nothing is evicted. */
    evpl_test_abort_if(s1.evicted != s0.evicted,
                       "eviction was needed: %llu",
                       (unsigned long long) (s1.evicted - s0.evicted));
    /* Every context but the long-lived ones is either live at the end (at most
     * RENEWAL_CAP, which includes the long-lived ones), destroyed by the test,
     * or reaped.  So reaped >= RENEWALS - destroyed - RENEWAL_CAP. */
    evpl_test_abort_if(
        (s1.reaped_expired - s0.reaped_expired) +
        (s1.reaped_idle - s0.reaped_idle) <
        (uint64_t) RENEWALS - destroyed - RENEWAL_CAP,
        "too few contexts reaped: expired +%llu idle +%llu destroyed %llu",
        (unsigned long long) (s1.reaped_expired - s0.reaped_expired),
        (unsigned long long) (s1.reaped_idle - s0.reaped_idle),
        (unsigned long long) destroyed);
    evpl_test_abort_if(
        s0.live + established !=
        s1.live + (s1.reaped_expired - s0.reaped_expired) +
        (s1.reaped_idle - s0.reaped_idle) + (s1.evicted - s0.evicted) +
        destroyed,
        "accounting broken: live %llu->%llu established %llu destroyed %llu "
        "expired +%llu idle +%llu evicted +%llu",
        (unsigned long long) s0.live, (unsigned long long) s1.live,
        (unsigned long long) established, (unsigned long long) destroyed,
        (unsigned long long) (s1.reaped_expired - s0.reaped_expired),
        (unsigned long long) (s1.reaped_idle - s0.reaped_idle),
        (unsigned long long) (s1.evicted - s0.evicted));

    for (j = 0; j < LONG_LIVED; j++) {
        reap_destroy(hl[j], long_seq[j]);
    }
    reap_purge();
} /* test_table_bounded_across_renewals */

static void
reap_expect_counters(
    const char                       *what,
    const struct evpl_rpc2_gss_stats *s0,
    uint64_t                          expired,
    uint64_t                          idle,
    uint64_t                          evicted,
    uint64_t                          refused)
{
    struct evpl_rpc2_gss_stats s1;

    evpl_rpc2_gss_get_stats(&s1);
    evpl_test_abort_if(s1.reaped_expired - s0->reaped_expired != expired ||
                       s1.reaped_idle - s0->reaped_idle != idle ||
                       s1.evicted - s0->evicted != evicted ||
                       s1.refused - s0->refused != refused,
                       "%s: counter deltas expired %llu idle %llu evicted %llu "
                       "refused %llu, expected %llu %llu %llu %llu", what,
                       (unsigned long long) (s1.reaped_expired - s0->reaped_expired),
                       (unsigned long long) (s1.reaped_idle - s0->reaped_idle),
                       (unsigned long long) (s1.evicted - s0->evicted),
                       (unsigned long long) (s1.refused - s0->refused),
                       (unsigned long long) expired, (unsigned long long) idle,
                       (unsigned long long) evicted,
                       (unsigned long long) refused);
} /* reap_expect_counters */

static void
test_counters_move_as_each_case_expects(void)
{
    struct evpl_rpc2_gss_stats s0;
    uint32_t                   h1, h2, h3, h4, extra;
    int                        outcome;

    reap_purge();                                  /* the table is now empty */

    /* expired +1 */
    reap_reset(3600, 1);
    evpl_rpc2_gss_get_stats(&s0);
    reap_establish(&h1);
    gss_stub_set_lifetime(EVPL_RPC2_GSS_INDEFINITE);
    reap_sleep_ms(1100);
    reap_establish(&h2);
    reap_expect_counters("expired", &s0, 1, 0, 0, 0);

    /* idle +1: h2 is unused for longer than the 1 s timeout */
    reap_limits(1, 0, 0);
    evpl_rpc2_gss_get_stats(&s0);
    reap_sleep_ms(1100);
    reap_establish(&h3);
    reap_expect_counters("idle", &s0, 0, 1, 0, 0);

    /* evicted +1: cap 2, both contexts idle past the 1 s floor, h3 the older */
    reap_limits(3600, 2, 1);
    reap_establish(&h4);
    reap_sleep_ms(1100);
    evpl_rpc2_gss_get_stats(&s0);
    reap_establish(&h1);                           /* evicts h3 */
    reap_expect_counters("evicted", &s0, 0, 0, 1, 0);
    evpl_test_abort_if(reap_data_call(h3, 1) != OUT_CTXPROBLEM,
                       "the evicted context must be gone");

    /* refused +1: cap 2, nothing idle for an hour */
    reap_limits(3600, 2, 3600);
    evpl_rpc2_gss_get_stats(&s0);
    outcome = reap_init_leg(g_fd, 0, NULL, TOKEN_GOOD, &extra);
    evpl_test_abort_if(outcome != OUT_CTXPROBLEM, "refusal outcome %d",
                       outcome);
    reap_expect_counters("refused", &s0, 0, 0, 0, 1);

    reap_destroy(h4, 1);
    reap_destroy(h1, 1);
    reap_limits(0, 0, 0);
} /* test_counters_move_as_each_case_expects */

/* Pump the loop until the table is empty or `ms` have passed. */
static void
reap_wait_live_zero(unsigned int ms)
{
    struct evpl_rpc2_gss_stats st;
    uint64_t                   deadline = now_ms() + ms;

    for (;;) {
        evpl_rpc2_gss_get_stats(&st);
        if (st.live == 0 || now_ms() >= deadline) {
            return;
        }
        test_mbt_continue(g_evpl);
    }
} /* reap_wait_live_zero */

/*
 * No INIT arrives to sweep and no call arrives on the context: only the
 * per-thread timer can reclaim it.  The period is shortened through the test
 * environment variable, on a second rpc2 thread created just for this test so
 * that the other tests run against the default 60 s period.  (A run longer
 * than 60 s lets the default timer fire too; it reaps by the same rules as the
 * INIT sweep, so it cannot change an outcome.)
 */
static void
test_timer_sweep_reaps_without_init(void)
{
    struct evpl_rpc2_gss_stats s0, s1;
    struct evpl_rpc2_thread   *t2;
    struct evpl_rpc2_program  *programs[1] = { &g_prog->rpc2 };
    uint32_t                   h;

    reap_reset(1, EVPL_RPC2_GSS_INDEFINITE);

    setenv("EVPL_RPC2_GSS_SWEEP_PERIOD_MS", "200", 1);
    t2 = evpl_rpc2_thread_init(g_evpl, programs, 1, NULL, NULL);
    unsetenv("EVPL_RPC2_GSS_SWEEP_PERIOD_MS");
    evpl_rpc2_set_gss_provider(t2, gss_stub_provider(), NULL);

    /* Let the timer clear what earlier tests left behind. */
    reap_sleep_ms(1100);
    reap_wait_live_zero(10000);
    evpl_rpc2_gss_get_stats(&s0);
    evpl_test_abort_if(s0.live != 0,
                       "timer did not clear the leftover table: live %llu",
                       (unsigned long long) s0.live);

    reap_establish(&h);
    evpl_rpc2_gss_get_stats(&s1);
    evpl_test_abort_if(s1.live != 1, "established context not counted");
    reap_sleep_ms(1100);                           /* idle, in context time */
    reap_wait_live_zero(10000);
    evpl_rpc2_gss_get_stats(&s1);
    evpl_test_abort_if(s1.live != 0,
                       "idle context survived with no INIT: live %llu",
                       (unsigned long long) s1.live);
    evpl_test_abort_if(s1.reaped_idle != s0.reaped_idle + 1,
                       "timer reap not counted: %llu -> %llu",
                       (unsigned long long) s0.reaped_idle,
                       (unsigned long long) s1.reaped_idle);

    /* Destroying the thread must take its timer with it; a stale timer would
     * fire into freed memory on the next pass. */
    evpl_rpc2_thread_destroy(t2, 5000);
    reap_sleep_ms(500);
    reap_limits(0, 0, 0);
} /* test_timer_sweep_reaps_without_init */

/* ------------------------------------------------------------------ *
* Provider destroy at reap
*
* Whatever route removes a context from the table, the provider's destroy()
* must run for it exactly once: not zero (the mechanism's state leaks) and not
* twice (a double free).  The stub counts its destroy calls.  Each test starts
* from an empty table, so the only contexts that can be reaped are its own.
* ------------------------------------------------------------------ */


/* A DESTROY whose outcome the caller wants rather than demands. */
static int
reap_destroy_outcome(
    uint32_t handle,
    uint32_t seq)
{
    struct wirebuf msg;

    build_gss_call(&msg, RPCSEC_GSS_DESTROY, handle, seq);
    return reap_exchange(g_fd, &msg, NULL, NULL);
} /* reap_destroy_outcome */

static void
test_destroy_once_when_expired_on_contact(void)
{
    uint64_t d0;
    uint32_t h;

    reap_purge();
    reap_reset(3600, 1);
    reap_establish(&h);
    gss_stub_set_lifetime(EVPL_RPC2_GSS_INDEFINITE);
    d0 = gss_stub_destroy_count();
    reap_sleep_ms(1300);
    evpl_test_abort_if(reap_data_call(h, 1) != OUT_CTXPROBLEM,
                       "expired handle still usable");
    reap_expect_destroys("expiry reap on contact", d0, 1);
    evpl_test_abort_if(reap_data_call(h, 2) != OUT_CTXPROBLEM,
                       "reaped handle came back");
    reap_expect_destroys("second call on a reaped handle", d0, 1);
} /* test_destroy_once_when_expired_on_contact */

static void
test_destroy_once_when_expired_by_init_sweep(void)
{
    uint64_t d0;
    uint32_t h1, h2;

    reap_purge();
    reap_reset(3600, 1);
    reap_establish(&h1);
    gss_stub_set_lifetime(EVPL_RPC2_GSS_INDEFINITE);
    d0 = gss_stub_destroy_count();
    reap_sleep_ms(1300);
    reap_establish(&h2);                           /* the INIT sweep reaps h1 */
    reap_expect_destroys("expiry reap by the INIT sweep", d0, 1);
    reap_destroy(h2, 1);
    reap_expect_destroys("expiry reap plus DESTROY", d0, 2);
} /* test_destroy_once_when_expired_by_init_sweep */

static void
test_destroy_once_when_idle_by_init_sweep(void)
{
    uint64_t d0;
    uint32_t h1, h2;

    reap_purge();
    reap_reset(1, EVPL_RPC2_GSS_INDEFINITE);
    reap_establish(&h1);
    d0 = gss_stub_destroy_count();
    reap_sleep_ms(1300);
    reap_establish(&h2);                           /* the INIT sweep reaps h1 */
    reap_expect_destroys("idle reap by the INIT sweep", d0, 1);
    evpl_test_abort_if(reap_data_call(h1, 1) != OUT_CTXPROBLEM,
                       "idle-reaped handle still usable");
    reap_destroy(h2, 1);
    reap_expect_destroys("idle reap plus DESTROY", d0, 2);
    reap_limits(0, 0, 0);
} /* test_destroy_once_when_idle_by_init_sweep */

static void
test_destroy_once_when_reaped_by_timer(void)
{
    struct evpl_rpc2_gss_stats s;
    struct evpl_rpc2_thread   *t2;
    struct evpl_rpc2_program  *programs[1] = { &g_prog->rpc2 };
    uint64_t                   d0;
    uint32_t                   h;

    reap_purge();
    reap_reset(1, EVPL_RPC2_GSS_INDEFINITE);

    setenv("EVPL_RPC2_GSS_SWEEP_PERIOD_MS", "200", 1);
    t2 = evpl_rpc2_thread_init(g_evpl, programs, 1, NULL, NULL);
    unsetenv("EVPL_RPC2_GSS_SWEEP_PERIOD_MS");
    evpl_rpc2_set_gss_provider(t2, gss_stub_provider(), NULL);

    d0 = gss_stub_destroy_count();
    reap_establish(&h);
    reap_sleep_ms(1100);                           /* idle, in context time */
    reap_wait_live_zero(10000);
    evpl_rpc2_gss_get_stats(&s);
    evpl_test_abort_if(s.live != 0, "timer did not reap: live %llu",
                       (unsigned long long) s.live);
    reap_expect_destroys("timer sweep", d0, 1);

    /* More timer firings must not destroy anything again. */
    reap_sleep_ms(600);
    reap_expect_destroys("later timer firings", d0, 1);

    evpl_rpc2_thread_destroy(t2, 5000);
    reap_limits(0, 0, 0);
} /* test_destroy_once_when_reaped_by_timer */

static void
test_destroy_once_when_evicted_at_cap(void)
{
    struct evpl_rpc2_gss_stats s0, s1;
    uint64_t                   d0;
    uint32_t                   h0, h1, h2;

    reap_purge();
    reap_limits(3600, 2, 1);                       /* cap 2, evict floor 1 s */
    reap_establish(&h0);
    reap_sleep_ms(1200);
    reap_establish(&h1);
    evpl_rpc2_gss_get_stats(&s0);
    d0 = gss_stub_destroy_count();
    reap_establish(&h2);                           /* at the cap: evicts h0 */
    evpl_rpc2_gss_get_stats(&s1);
    evpl_test_abort_if(s1.evicted != s0.evicted + 1, "eviction not counted");
    reap_expect_destroys("eviction at the cap", d0, 1);
    evpl_test_abort_if(reap_data_call(h0, 1) != OUT_CTXPROBLEM,
                       "evicted handle still usable");
    reap_expect_destroys("call on the evicted handle", d0, 1);
    reap_destroy(h1, 1);
    reap_destroy(h2, 1);
    reap_expect_destroys("eviction plus two DESTROYs", d0, 3);
    reap_limits(0, 0, 0);
} /* test_destroy_once_when_evicted_at_cap */

static void
test_destroy_once_on_explicit_destroy(void)
{
    uint64_t d0;
    uint32_t h;

    reap_purge();
    reap_establish(&h);
    d0 = gss_stub_destroy_count();
    reap_destroy(h, 1);
    reap_expect_destroys("DESTROY", d0, 1);
    evpl_test_abort_if(reap_destroy_outcome(h, 2) != OUT_CTXPROBLEM,
                       "a second DESTROY of the same handle must be refused");
    reap_expect_destroys("second DESTROY", d0, 1);
} /* test_destroy_once_on_explicit_destroy */

/*
 * A failed INIT.  Where the provider has already been handed the half-built
 * context (it allocated state in accept()), the server must destroy it through
 * the provider once.  Where it never was (a token the server cannot decode),
 * there is nothing to destroy and the provider must not hear of it.
 */
static void
test_destroy_once_for_failed_init(void)
{
    struct evpl_rpc2_gss_stats s0, s1;
    uint64_t                   d0;
    uint32_t                   h;
    int                        modes[2] = { GSS_STUB_ACCEPT_FAIL,
                                            GSS_STUB_ACCEPT_FAIL_TOK };
    int                        i, outcome;

    reap_purge();

    for (i = 0; i < 2; i++) {
        gss_stub_set_behaviour(modes[i], GSS_STUB_VERIFY_HONEST,
                               GSS_STUB_MIC_HONEST);
        evpl_rpc2_gss_get_stats(&s0);
        d0      = gss_stub_destroy_count();
        outcome = reap_init_leg(g_fd, 0, NULL, TOKEN_GOOD, &h);
        gss_stub_set_behaviour(GSS_STUB_ACCEPT_COMPLETE, GSS_STUB_VERIFY_HONEST,
                               GSS_STUB_MIC_HONEST);
        evpl_test_abort_if(outcome != OUT_CTXPROBLEM,
                           "failed INIT must answer CTXPROBLEM, got %d", outcome);
        evpl_rpc2_gss_get_stats(&s1);
        evpl_test_abort_if(s1.live != s0.live, "failed INIT left a context");
        reap_expect_destroys("failed INIT, accept failure", d0, 1);
    }

    /* A token that cannot be decoded: the provider never saw the context. */
    d0      = gss_stub_destroy_count();
    outcome = reap_init_leg(g_fd, 0, NULL, TOKEN_BAD, &h);
    evpl_test_abort_if(outcome != OUT_CTXPROBLEM, "bad-token INIT outcome %d",
                       outcome);
    reap_expect_destroys("failed INIT, undecodable token", d0, 0);

    /* A handshake that fails on its second leg: the provider holds state from
     * the first leg, and the failed leg destroys it. */
    gss_stub_set_behaviour(GSS_STUB_ACCEPT_CONTINUE, GSS_STUB_VERIFY_HONEST,
                           GSS_STUB_MIC_HONEST);
    outcome = reap_init_leg(g_fd, 0, NULL, TOKEN_GOOD, &h);
    evpl_test_abort_if(outcome != OUT_SUCCESS, "first leg outcome %d", outcome);
    d0      = gss_stub_destroy_count();
    outcome = reap_init_leg(g_fd, 1, &h, TOKEN_BAD, NULL);
    gss_stub_set_behaviour(GSS_STUB_ACCEPT_COMPLETE, GSS_STUB_VERIFY_HONEST,
                           GSS_STUB_MIC_HONEST);
    evpl_test_abort_if(outcome != OUT_CTXPROBLEM, "bad second leg outcome %d",
                       outcome);
    reap_expect_destroys("failed CONTINUE_INIT", d0, 1);

    /* The same, where the second leg decodes but the mechanism rejects it. */
    gss_stub_set_behaviour(GSS_STUB_ACCEPT_CONTINUE, GSS_STUB_VERIFY_HONEST,
                           GSS_STUB_MIC_HONEST);
    evpl_rpc2_gss_get_stats(&s0);
    outcome = reap_init_leg(g_fd, 0, NULL, TOKEN_GOOD, &h);
    evpl_test_abort_if(outcome != OUT_SUCCESS, "first leg outcome %d", outcome);
    d0 = gss_stub_destroy_count();
    gss_stub_set_behaviour(GSS_STUB_ACCEPT_FAIL, GSS_STUB_VERIFY_HONEST,
                           GSS_STUB_MIC_HONEST);
    outcome = reap_init_leg(g_fd, 1, &h, TOKEN_GOOD, NULL);
    gss_stub_set_behaviour(GSS_STUB_ACCEPT_COMPLETE, GSS_STUB_VERIFY_HONEST,
                           GSS_STUB_MIC_HONEST);
    evpl_test_abort_if(outcome != OUT_CTXPROBLEM,
                       "rejected second leg outcome %d", outcome);
    evpl_rpc2_gss_get_stats(&s1);
    evpl_test_abort_if(s1.live != s0.live,
                       "rejected CONTINUE_INIT left a context");
    reap_expect_destroys("rejected CONTINUE_INIT", d0, 1);
} /* test_destroy_once_for_failed_init */

/*
 * Over a churn that uses every route, the provider's destroy calls equal the
 * server's own account: expired + idle + evicted + explicit DESTROYs.  Idle
 * 2 s, lifetime 2 s, cap 4 and a 1 s eviction floor make all of the first
 * three happen; the test counts the DESTROYs it sent that were accepted.
 */
static void
test_destroy_count_matches_counters_over_churn(void)
{
    struct evpl_rpc2_gss_stats s0, s1;
    uint64_t                   d0, d1, explicit_destroys = 0, established = 0;
    uint32_t                   h;
    int                        i, outcome;

    reap_purge();
    reap_limits(2, 4, 1);
    gss_stub_set_lifetime(2);
    evpl_rpc2_gss_get_stats(&s0);
    d0 = gss_stub_destroy_count();

    for (i = 0; i < 40; i++) {
        outcome = reap_init_leg(g_fd, 0, NULL, TOKEN_GOOD, &h);
        evpl_test_abort_if(outcome != OUT_SUCCESS && outcome != OUT_CTXPROBLEM,
                           "INIT outcome %d", outcome);
        if (outcome == OUT_SUCCESS) {
            established++;
            if (i % 5 == 0) {
                outcome = reap_destroy_outcome(h, 1);
                evpl_test_abort_if(outcome != OUT_SUCCESS &&
                                   outcome != OUT_CTXPROBLEM,
                                   "DESTROY outcome %d", outcome);
                if (outcome == OUT_SUCCESS) {
                    explicit_destroys++;
                }
            }
        }
        if (i % 4 == 3) {
            reap_sleep_ms(1100);
        }
        if (i == 19) {
            reap_sleep_ms(2300);            /* idle and lifetime both lapse */
        }
    }

    evpl_rpc2_gss_get_stats(&s1);
    d1 = gss_stub_destroy_count();

    evpl_test_abort_if(s1.evicted == s0.evicted,
                       "the churn never evicted; the identity is untested");
    evpl_test_abort_if(s1.reaped_expired + s1.reaped_idle ==
                       s0.reaped_expired + s0.reaped_idle,
                       "the churn never reaped; the identity is untested");
    evpl_test_abort_if(d1 - d0 != (s1.reaped_expired - s0.reaped_expired) +
                       (s1.reaped_idle - s0.reaped_idle) +
                       (s1.evicted - s0.evicted) + explicit_destroys,
                       "destroy calls %llu != expired %llu + idle %llu + "
                       "evicted %llu + explicit %llu",
                       (unsigned long long) (d1 - d0),
                       (unsigned long long) (s1.reaped_expired - s0.reaped_expired),
                       (unsigned long long) (s1.reaped_idle - s0.reaped_idle),
                       (unsigned long long) (s1.evicted - s0.evicted),
                       (unsigned long long) explicit_destroys);
    evpl_test_abort_if(s1.live != s0.live + established - (d1 - d0),
                       "live %llu does not match established - destroyed",
                       (unsigned long long) s1.live);
    reap_limits(0, 0, 0);
    gss_stub_set_lifetime(EVPL_RPC2_GSS_INDEFINITE);
} /* test_destroy_count_matches_counters_over_churn */

/* ------------------------------------------------------------------ *
* A request that cannot be answered: its connection is gone, or the
* application discards it.  The reply is never sealed or signed, the request
* ends exactly once, and the context is untouched.
* ------------------------------------------------------------------ */

typedef void (*greet_builder)(
    struct wirebuf *msg,
    uint32_t        handle,
    uint32_t        seq,
    uint32_t        id);

/* Send a GREET under `handle` and wait until the server is holding it. */
static void
reap_hold_greet(
    greet_builder build,
    uint32_t      handle,
    uint32_t      seq)
{
    struct wirebuf msg;
    uint64_t       deadline = now_ms() + REPLY_TIMEOUT_MS;

    build(&msg, handle, seq, GREET_HOLD_ID);
    evpl_test_abort_if(reap_send_call(g_fd, &msg), "send of the GREET failed");
    while (!g_held) {
        test_mbt_continue(g_evpl);
        evpl_test_abort_if(now_ms() > deadline, "the server never took the call");
    }
} /* reap_hold_greet */

/* Answer the held GREET. */
static void
reap_release_held(void)
{
    struct Hello reply;
    int          rc;

    reply.id = GREET_HOLD_ID;
    xdr_set_str_static(&reply, greeting, "late", 4);
    rc     = g_prog->send_reply_GREET(g_evpl, NULL, &reply, g_held);
    g_held = NULL;
    evpl_test_abort_if(rc, "send_reply_GREET failed: %d", rc);
} /* reap_release_held */

/* Close the client's connection, wait for the server to see it go, and
 * connect again. */
static void
reap_peer_leaves(void)
{
    int      before   = g_srv_gone;
    uint64_t deadline = now_ms() + REPLY_TIMEOUT_MS;

    test_socket_close(g_fd);
    g_fd = TEST_INVALID_SOCKET;
    while (g_srv_gone == before) {
        test_mbt_continue(g_evpl);
        evpl_test_abort_if(now_ms() > deadline,
                           "the server never saw the connection close");
    }
    g_fd = reap_connect();
} /* reap_peer_leaves */

/* The acceptor the server reports for a call under `handle`: a GREET is held,
 * its credential read, and the reply delivered. */
static void
reap_expect_acceptor(
    const char *what,
    uint32_t    handle,
    uint32_t    seq,
    const char *want)
{
    uint8_t  results[512];
    uint32_t results_len = sizeof(results);

    snprintf(g_acceptor, sizeof(g_acceptor), "(not called)");
    reap_hold_greet(build_integ_greet, handle, seq);
    evpl_test_abort_if(strcmp(g_acceptor, want),
                       "%s: acceptor '%s', expected '%s'", what, g_acceptor,
                       want);
    reap_release_held();
    evpl_test_abort_if(reap_recv_reply(g_fd, results, &results_len) !=
                       OUT_SUCCESS, "%s: the reply was not delivered", what);
} /* reap_expect_acceptor */

/* A provider without acceptor_name gets contexts whose acceptor is empty, and
 * they work; the stub's own callback, as the control, names its acceptor. */
static void
test_no_acceptor_name_from_provider_means_empty_acceptor(void)
{
    uint32_t h1, h2;

    reap_reset(3600, EVPL_RPC2_GSS_INDEFINITE);
    evpl_rpc2_set_gss_provider(g_thread,
                               gss_stub_provider_without_acceptor_name(), NULL);
    reap_establish(&h1);
    evpl_rpc2_set_gss_provider(g_thread, gss_stub_provider(), NULL);
    reap_establish(&h2);

    reap_expect_acceptor("provider without acceptor_name", h1, 1, "");
    reap_expect_acceptor("provider with acceptor_name", h2, 1,
                         "stub-acceptor@LIBEVPL.TEST");
    reap_destroy(h1, 2);
    reap_destroy(h2, 2);
} /* test_no_acceptor_name_from_provider_means_empty_acceptor */

/* acceptor_name is called once per context, on the leg that completes the
 * handshake: not on a leg that asks for another, nor on later calls. */
static void
test_acceptor_name_called_once_on_completing_leg(void)
{
    uint64_t c0;
    uint32_t h;

    reap_reset(3600, EVPL_RPC2_GSS_INDEFINITE);
    c0 = gss_stub_acceptor_name_count();

    gss_stub_set_behaviour(GSS_STUB_ACCEPT_CONTINUE, GSS_STUB_VERIFY_HONEST,
                           GSS_STUB_MIC_HONEST);
    evpl_test_abort_if(reap_init_leg(g_fd, 0, NULL, TOKEN_GOOD, &h) !=
                       OUT_SUCCESS, "the first leg failed");
    evpl_test_abort_if(gss_stub_acceptor_name_count() != c0,
                       "acceptor_name called on a leg that asked for another");
    evpl_test_abort_if(reap_init_leg(g_fd, 1, &h, TOKEN_GOOD, NULL) !=
                       OUT_SUCCESS, "the completing leg failed");
    gss_stub_set_behaviour(GSS_STUB_ACCEPT_COMPLETE, GSS_STUB_VERIFY_HONEST,
                           GSS_STUB_MIC_HONEST);
    evpl_test_abort_if(gss_stub_acceptor_name_count() != c0 + 1,
                       "acceptor_name called %llu times by the handshake, "
                       "expected 1",
                       (unsigned long long) (gss_stub_acceptor_name_count() -
                                             c0));

    reap_expect_acceptor("two-leg handshake", h, 1,
                         "stub-acceptor@LIBEVPL.TEST");
    evpl_test_abort_if(gss_stub_acceptor_name_count() != c0 + 1,
                       "acceptor_name called again by a DATA call");
    reap_destroy(h, 2);
} /* test_acceptor_name_called_once_on_completing_leg */

struct detach_mark {
    int                        ended;
    uint64_t                   mics, wraps;
    struct evpl_rpc2_gss_stats stats;
};

static void
detach_mark_take(struct detach_mark *m)
{
    m->ended = g_ended;
    m->mics  = gss_stub_mic_count();
    m->wraps = gss_stub_wrap_count();
    evpl_rpc2_gss_get_stats(&m->stats);
} /* detach_mark_take */

/* The request ended once, and the provider signed and sealed nothing for it. */
static void
detach_expect_unanswered(
    const char               *what,
    const struct detach_mark *m)
{
    struct evpl_rpc2_gss_stats st;

    evpl_test_abort_if(g_ended != m->ended + 1,
                       "%s: the request ended %d time(s), expected 1", what,
                       g_ended - m->ended);
    evpl_test_abort_if(gss_stub_mic_count() != m->mics,
                       "%s: a reply was signed for a request nobody can answer",
                       what);
    evpl_test_abort_if(gss_stub_wrap_count() != m->wraps,
                       "%s: a reply was sealed for a request nobody can answer",
                       what);
    evpl_rpc2_gss_get_stats(&st);
    evpl_test_abort_if(st.replies_dropped != m->stats.replies_dropped,
                       "%s: the reply was counted as a failed wrap", what);
} /* detach_expect_unanswered */

static void
reap_detach_setup(uint32_t *handle)
{
    reap_limits(0, 0, 0);
    gss_stub_set_lifetime(EVPL_RPC2_GSS_INDEFINITE);
    reap_establish(handle);
} /* reap_detach_setup */

/* The reply to a call that is still attached is sealed or signed once. */
static void
detach_attached_reply_is_wrapped_once(
    greet_builder build,
    int           privacy)
{
    struct detach_mark m;
    uint8_t            results[512];
    uint32_t           results_len = sizeof(results);
    uint32_t           h;

    reap_detach_setup(&h);
    reap_hold_greet(build, h, 1);
    detach_mark_take(&m);
    reap_release_held();
    evpl_test_abort_if(reap_recv_reply(g_fd, results, &results_len) != OUT_SUCCESS,
                       "the reply to an attached call was not delivered");
    evpl_test_abort_if(g_ended != m.ended + 1, "the request ended %d time(s)",
                       g_ended - m.ended);
    evpl_test_abort_if(gss_stub_wrap_count() != m.wraps + (privacy ? 1 : 0),
                       "wrap count %llu -> %llu",
                       (unsigned long long) m.wraps,
                       (unsigned long long) gss_stub_wrap_count());
    evpl_test_abort_if(gss_stub_mic_count() != m.mics + (privacy ? 0 : 1),
                       "mic count %llu -> %llu",
                       (unsigned long long) m.mics,
                       (unsigned long long) gss_stub_mic_count());
    reap_destroy(h, 2);
} /* detach_attached_reply_is_wrapped_once */

/* The peer disconnects while the call runs.  The reply is dropped before it is
 * wrapped, and the context, which belongs to the table and not to the
 * connection, still serves the client's next connection. */
static void
detach_reply_after_disconnect_is_dropped(greet_builder build)
{
    struct detach_mark m;
    uint32_t           h;

    reap_detach_setup(&h);
    reap_hold_greet(build, h, 1);
    detach_mark_take(&m);
    reap_peer_leaves();
    reap_release_held();
    detach_expect_unanswered("reply after disconnect", &m);

    evpl_test_abort_if(reap_data_call(h, 2) != OUT_SUCCESS,
                       "the context must outlive the connection that held "
                       "the request");
    reap_destroy(h, 3);
} /* detach_reply_after_disconnect_is_dropped */

/* The application discards the request instead of answering it. */
static void
detach_discarded_request_sends_nothing(greet_builder build)
{
    struct detach_mark m;
    uint32_t           h;

    reap_detach_setup(&h);
    reap_hold_greet(build, h, 1);
    detach_mark_take(&m);
    evpl_rpc2_discard_request(g_evpl, g_held);
    g_held = NULL;
    detach_expect_unanswered("discarded request", &m);

    /* Nothing was sent for it: a stray reply would be read as the answer to
     * the next call, which must be CTXPROBLEM. */
    evpl_test_abort_if(reap_data_call(h ^ 0x5a5a5a5au, 2) != OUT_CTXPROBLEM,
                       "a reply went out for a discarded request");
    evpl_test_abort_if(reap_data_call(h, 2) != OUT_SUCCESS,
                       "the context must survive a discarded request");
    reap_destroy(h, 3);
} /* detach_discarded_request_sends_nothing */

static void
test_attached_reply_is_signed_once_integrity(void)
{
    detach_attached_reply_is_wrapped_once(build_integ_greet, 0);
} /* test_attached_reply_is_signed_once_integrity */

static void
test_attached_reply_is_sealed_once_privacy(void)
{
    detach_attached_reply_is_wrapped_once(build_priv_greet, 1);
} /* test_attached_reply_is_sealed_once_privacy */

static void
test_reply_after_disconnect_is_dropped_integrity(void)
{
    detach_reply_after_disconnect_is_dropped(build_integ_greet);
} /* test_reply_after_disconnect_is_dropped_integrity */

static void
test_reply_after_disconnect_is_dropped_privacy(void)
{
    detach_reply_after_disconnect_is_dropped(build_priv_greet);
} /* test_reply_after_disconnect_is_dropped_privacy */

static void
test_discarded_request_sends_nothing_integrity(void)
{
    detach_discarded_request_sends_nothing(build_integ_greet);
} /* test_discarded_request_sends_nothing_integrity */

static void
test_discarded_request_sends_nothing_privacy(void)
{
    detach_discarded_request_sends_nothing(build_priv_greet);
} /* test_discarded_request_sends_nothing_privacy */

/* Disconnected and reaped: the connection check comes before any lookup of the
 * context, so a reply to a call whose context has since been reaped is dropped
 * as a detached reply, not as a failed wrap. */
static void
test_reply_after_disconnect_and_reap_is_dropped(void)
{
    struct evpl_rpc2_gss_stats s0, s1;
    struct detach_mark         m;
    uint32_t                   h1, h2;

    reap_purge();
    reap_reset(1, EVPL_RPC2_GSS_INDEFINITE);
    reap_establish(&h1);
    reap_hold_greet(build_integ_greet, h1, 1);
    reap_peer_leaves();

    evpl_rpc2_gss_get_stats(&s0);
    reap_sleep_ms(1300);
    reap_establish(&h2);                           /* INIT sweeps first */
    evpl_rpc2_gss_get_stats(&s1);
    evpl_test_abort_if(s1.reaped_idle < s0.reaped_idle + 1,
                       "the held call's context was not reaped");

    detach_mark_take(&m);
    reap_release_held();
    detach_expect_unanswered("reply after disconnect and reap", &m);

    evpl_test_abort_if(reap_data_call(h2, 1) != OUT_SUCCESS,
                       "a new context must work");
    reap_destroy(h2, 2);
    reap_limits(0, 0, 0);
} /* test_reply_after_disconnect_and_reap_is_dropped */

struct reap_test {
    const char *name;
    void        (*fn)(
        void);
};

static const struct reap_test reap_tests[] = {
    /* The cap tests first: they need an empty table (see above). */
    { "cap_evicts_longest_idle",
      test_cap_evicts_longest_idle },
    { "cap_with_no_idle_context_refuses_init",
      test_cap_with_no_idle_context_refuses_init },
    { "bad_token_init_at_cap_evicts_nothing",
      test_bad_token_init_at_cap_evicts_nothing },
    { "failed_accept_init_at_cap_evicts_nothing",
      test_failed_accept_init_at_cap_evicts_nothing },
    { "continue_needed_init_at_cap_evicts_once",
      test_continue_needed_init_at_cap_evicts_once },
    { "cap_of_one",
      test_cap_of_one },
    { "stats_live_counts_established_context",
      test_stats_live_counts_established_context },
    { "failed_continue_init_leaves_table_unchanged",
      test_failed_continue_init_leaves_table_unchanged },
    { "continue_init_bad_token_spares_established_context",
      test_continue_init_bad_token_spares_established_context },
    { "continue_init_failed_accept_spares_established_context",
      test_continue_init_failed_accept_spares_established_context },
    { "expired_context_is_reaped_and_new_init_works",
      test_expired_context_is_reaped_and_new_init_works },
    { "expired_context_is_refused_on_contact",
      test_expired_context_is_refused_on_contact },
    { "idle_context_is_reaped",
      test_idle_context_is_reaped },
    { "active_context_is_not_reaped",
      test_active_context_is_not_reaped },
    { "indefinite_lifetime_has_no_expiry",
      test_indefinite_lifetime_has_no_expiry },
    { "no_lifetime_from_provider_means_no_expiry",
      test_no_lifetime_from_provider_means_no_expiry },
    { "acceptor_name_failure_refuses_context",
      test_acceptor_name_failure_refuses_context },
    { "no_acceptor_name_from_provider_means_empty_acceptor",
      test_no_acceptor_name_from_provider_means_empty_acceptor },
    { "acceptor_name_called_once_on_completing_leg",
      test_acceptor_name_called_once_on_completing_leg },
    { "abandoned_continue_needed_is_reaped_with_one_destroy",
      test_abandoned_continue_needed_is_reaped_with_one_destroy },
    { "replay_and_bad_mic_do_not_keep_a_context_alive",
      test_replay_and_bad_mic_do_not_keep_a_context_alive },
    { "limits_defaults_and_get",                               test_limits_defaults_and_get },
    { "indefinite_idle_disables_idle_reaping",
      test_indefinite_idle_disables_idle_reaping },
    { "connection_close_does_not_reap",
      test_connection_close_does_not_reap },
    { "reap_while_reply_pending_fails_cleanly",
      test_reap_while_reply_pending_fails_cleanly },
    { "table_bounded_across_renewals",
      test_table_bounded_across_renewals },
    { "counters_move_as_each_case_expects",
      test_counters_move_as_each_case_expects },
    { "timer_sweep_reaps_without_init",
      test_timer_sweep_reaps_without_init },
    { "destroy_once_when_expired_on_contact",
      test_destroy_once_when_expired_on_contact },
    { "destroy_once_when_expired_by_init_sweep",
      test_destroy_once_when_expired_by_init_sweep },
    { "destroy_once_when_idle_by_init_sweep",
      test_destroy_once_when_idle_by_init_sweep },
    { "destroy_once_when_reaped_by_timer",
      test_destroy_once_when_reaped_by_timer },
    { "destroy_once_when_evicted_at_cap",
      test_destroy_once_when_evicted_at_cap },
    { "destroy_once_on_explicit_destroy",
      test_destroy_once_on_explicit_destroy },
    { "destroy_once_for_failed_init",
      test_destroy_once_for_failed_init },
    { "destroy_count_matches_counters_over_churn",
      test_destroy_count_matches_counters_over_churn },
    { "attached_reply_is_signed_once_integrity",
      test_attached_reply_is_signed_once_integrity },
    { "attached_reply_is_sealed_once_privacy",
      test_attached_reply_is_sealed_once_privacy },
    { "reply_after_disconnect_is_dropped_integrity",
      test_reply_after_disconnect_is_dropped_integrity },
    { "reply_after_disconnect_is_dropped_privacy",
      test_reply_after_disconnect_is_dropped_privacy },
    { "reply_after_disconnect_and_reap_is_dropped",
      test_reply_after_disconnect_and_reap_is_dropped },
    { "discarded_request_sends_nothing_integrity",
      test_discarded_request_sends_nothing_integrity },
    { "discarded_request_sends_nothing_privacy",
      test_discarded_request_sends_nothing_privacy },
};

static void
reap_request_end(void *private_data)
{
    (void) private_data;
    g_ended++;
} /* reap_request_end */

static void
reap_notify(
    struct evpl_rpc2_thread *thread,
    struct evpl_rpc2_conn   *conn,
    struct evpl_rpc2_notify *notify,
    void                    *private_data)
{
    if (notify->notify_type == EVPL_RPC2_NOTIFY_DISCONNECTED &&
        conn->server_binding) {
        g_srv_gone++;
    }
} /* reap_notify */

/* The server side.  Only the tests that hold a call send a GREET, and the
 * server holds it, as server_late_reply.c does, until the test releases the
 * reply or discards the request. */
static void
server_recv_greet(
    struct evpl               *evpl,
    struct evpl_rpc2_conn     *conn,
    struct evpl_rpc2_cred     *cred,
    struct Hello              *call,
    struct evpl_rpc2_encoding *encoding,
    void                      *private_data)
{
    evpl_test_abort_if(call->id != GREET_HOLD_ID, "unexpected GREET call");
    snprintf(g_acceptor, sizeof(g_acceptor), "%s",
             cred && cred->gss.acceptor ? cred->gss.acceptor : "(none)");
    encoding->request_end_cb      = reap_request_end;
    encoding->request_end_private = NULL;
    g_held                        = encoding;
} /* server_recv_greet */

static void
usage(const char *prog_name)
{
    fprintf(stderr, "Usage: %s [-r protocol] [-p port]\n", prog_name);
    exit(1);
} /* usage */

int
main(
    int   argc,
    char *argv[])
{
    struct evpl_endpoint     *endpoint;
    struct evpl_rpc2_server  *server;
    struct HELLO_V1           prog;
    struct evpl_rpc2_program *programs[1];
    int                       opt, rc;
    size_t                    i;

    test_evpl_config();

    while ((opt = getopt(argc, argv, "r:p:")) != -1) {
        switch (opt) {
            case 'r':
                rc = evpl_protocol_lookup(&proto, optarg);
                if (rc) {
                    fprintf(stderr, "Invalid protocol '%s'\n", optarg);
                    return 1;
                }
                break;
            case 'p':
                port = atoi(optarg);
                break;
            default:
                usage(argv[0]);
        } /* switch */
    }

    {
        struct evpl_thread_config *tcfg = evpl_thread_config_init();

        evpl_thread_config_set_name(tcfg, "srvgssreap");
        /* The loop blocks without bound when idle (nothing else wakes it), so
         * a timed wait must bound each pass; see reap_sleep_ms(). */
        evpl_thread_config_set_wait_ms(tcfg, REAP_POLL_MS);
        g_evpl = evpl_create(tcfg);
    }

    HELLO_V1_init(&prog);
    prog.recv_call_GREET = server_recv_greet;
    programs[0]          = &prog.rpc2;
    g_prog               = &prog;

    server   = evpl_rpc2_server_init(programs, 1);
    endpoint = evpl_endpoint_create(test_address(proto, "127.0.0.1", argv[0]), port);
    evpl_rpc2_server_start(server, proto, endpoint);

    g_thread = evpl_rpc2_thread_init(g_evpl, programs, 1, reap_notify, NULL);
    evpl_rpc2_server_attach(g_thread, server, NULL);
    evpl_rpc2_set_gss_provider(g_thread, gss_stub_provider(), NULL);

    g_fd = reap_connect();

    for (i = 0; i < sizeof(reap_tests) / sizeof(reap_tests[0]); i++) {
        printf("%s\n", reap_tests[i].name);
        reap_tests[i].fn();
    }

    test_socket_close(g_fd);

    evpl_rpc2_server_stop(server);
    evpl_rpc2_server_detach(g_thread, server);
    evpl_rpc2_thread_destroy(g_thread, 5000);
    evpl_rpc2_server_destroy(server);
    evpl_destroy(g_evpl);

    printf("Test PASSED\n");
    return 0;
} /* main */
