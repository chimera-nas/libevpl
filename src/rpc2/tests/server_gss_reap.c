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

static enum evpl_protocol_id    proto = EVPL_STREAM_SOCKET_TCP;
static int                      port  = 8230;

static struct evpl             *g_evpl;
static struct evpl_rpc2_thread *g_thread;
static test_socket_t            g_fd  = TEST_INVALID_SOCKET;
static uint32_t                 g_xid = 0x52454150;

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

/* Pump the event loop for `ms` milliseconds of wall time.  Each pass blocks
 * for at most REAP_POLL_MS (thread config wait_ms), so this neither hangs on
 * an idle loop nor spins. */
static void
reap_sleep_ms(unsigned int ms)
{
    uint64_t deadline = now_ms() + ms;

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

/*
 * Send one call and classify the reply.  `results` receives the accepted
 * reply's results body when given.
 */
static int
reap_exchange(
    test_socket_t   fd,
    struct wirebuf *msg,
    uint8_t        *results,
    uint32_t       *results_len)
{
    uint8_t  hdr[4], buf[4096];
    uint32_t m = 0x80000000u | msg->len;
    uint32_t mark, want, pos, verf_len;
    int      rc;

    hdr[0] = (uint8_t) (m >> 24);
    hdr[1] = (uint8_t) (m >> 16);
    hdr[2] = (uint8_t) (m >> 8);
    hdr[3] = (uint8_t) m;

    if (send_all(fd, hdr, 4) || send_all(fd, msg->data, msg->len)) {
        return OUT_MALFORMED;
    }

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
} /* reap_exchange */

/* ------------------------------------------------------------------ *
* RPCSEC_GSS message builders
* ------------------------------------------------------------------ */

static uint32_t
put_gss_cred(
    struct wirebuf *b,
    uint32_t        gss_proc,
    uint32_t        seq,
    const uint32_t *handle)
{
    uint32_t body_len = 4 * 4 + 4 + (handle ? 4 : 0);

    put32(b, RPCSEC_GSS_FLAVOR);
    put32(b, body_len);
    put32(b, RPCSEC_GSS_VERS_1);
    put32(b, gss_proc);
    put32(b, seq);
    put32(b, GSS_SVC_NONE);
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
    put_gss_cred(msg, gss_proc, 0, handle);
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
    cred_len = put_gss_cred(msg, gss_proc, seq, &handle);

    /* The signed range is the header through the credential. */
    gss_stub_mic(msg->data, 24 + 8 + ((cred_len + 3) & ~3u), mic);
    put32(msg, RPCSEC_GSS_FLAVOR);
    put32(msg, GSS_STUB_MIC_LEN);
    put_bytes(msg, mic, GSS_STUB_MIC_LEN);
} /* build_gss_call */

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

    reap_reset(1, EVPL_RPC2_GSS_INDEFINITE);
    reap_establish(&handle);
    for (i = 0; i < 7; i++) {                      /* about 2 s of use */
        reap_sleep_ms(300);
        evpl_test_abort_if(reap_data_call(handle, seq++) != OUT_SUCCESS,
                           "active context refused at step %d", i);
        if (i == 5) {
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
    { "stats_live_counts_established_context",
      test_stats_live_counts_established_context },
    { "failed_continue_init_leaves_table_unchanged",
      test_failed_continue_init_leaves_table_unchanged },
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
    { "connection_close_does_not_reap",
      test_connection_close_does_not_reap },
};

/* The server side: the handler is never reached, the tests only use the
 * context-establishment and DATA header paths. */
static void
server_recv_greet(
    struct evpl               *evpl,
    struct evpl_rpc2_conn     *conn,
    struct evpl_rpc2_cred     *cred,
    struct Hello              *call,
    struct evpl_rpc2_encoding *encoding,
    void                      *private_data)
{
    evpl_test_abort_if(1, "unexpected GREET call");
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

    server   = evpl_rpc2_server_init(programs, 1);
    endpoint = evpl_endpoint_create(test_address(proto, "127.0.0.1", argv[0]), port);
    evpl_rpc2_server_start(server, proto, endpoint);

    g_thread = evpl_rpc2_thread_init(g_evpl, programs, 1, NULL, NULL);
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
