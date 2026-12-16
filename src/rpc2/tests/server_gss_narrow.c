// SPDX-FileCopyrightText: 2026 Chimera-NAS Project Contributors
//
// SPDX-License-Identifier: LGPL-2.1-only

#include "core/os.h"
#include "tests/test_socket.h"

/*
 * RPCSEC_GSS crypto runs outside the context table lock.
 *
 * The table lock used to be held across every provider get_mic / verify_mic /
 * wrap / unwrap call, so the crypto of every request on every rpc2 thread ran
 * one at a time.  It is now held only for the table; a request takes a
 * reference on its context and does its crypto under that context's own lock.
 * What that has to keep true, and what this test holds the stub provider open
 * to check, from the outside, over raw TCP:
 *
 *   1. different contexts overlap: calls on several contexts are inside the
 *      provider at the same moment, on more than one thread;
 *   2. one context never overlaps with itself, even when two connections
 *      present the same handle;
 *   3. a context reaped while a call is inside the provider is not destroyed
 *      under it: destroy() waits for the call, the call's own reply is
 *      CTXPROBLEM, and destroy() runs exactly once afterwards;
 *   4. a DESTROY that arrives while a call on the same context is inside the
 *      provider waits for it, and both complete;
 *   5. (2) and (3) again for integrity and privacy calls, with the call held at
 *      each later step: the body verify or unseal, and the reply's get_mic or
 *      wrap.  Those steps take their own reference and their own hold of the
 *      context's lock, so each has to be held on its own to be seen;
 *   6. a DESTROY whose context is reaped after its window check is answered
 *      as a call on a context that is gone, and the context is counted once.
 *
 * Under the old single lock (1) and the reap in (3) cannot happen while a call
 * is parked, and this test fails.  The stub's gate parks a chosen provider call
 * of a chosen request step while it is closed.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <time.h>
#include <pthread.h>
#include <stdatomic.h>
#include <poll.h>
#include <unistd.h>

#include <getopt.h>
#include <netinet/tcp.h>

#include "evpl/evpl.h"
#include "evpl/evpl_config.h"
#include "evpl/evpl_rpc2.h"
#include "evpl/evpl_rpc2_gss.h"

#include "core/test_log.h"
#include "test_common.h"

#include "gss_stub.h"
#include "server_gss_narrow_xdr.h"

#define HELLO_PROG_NUMBER    42
#define HELLO_VERS_NUMBER    1

#define RPCSEC_GSS_FLAVOR    6
#define RPCSEC_GSS_VERS_1    1
#define RPCSEC_GSS_DATA      0
#define RPCSEC_GSS_INIT      1
#define RPCSEC_GSS_DESTROY   3
#define GSS_SVC_NONE         1
#define GSS_SVC_INTEGRITY    2
#define GSS_SVC_PRIVACY      3
#define AUTH_STAT_CTXPROBLEM 14

#define SERVER_THREADS       4
#define IO_TIMEOUT_MS        10000
#define PARK_WAIT_MS         3000
#define STALL_TIMEOUT_MS     2000    /* a reply that is not coming */
#define SWEEP_PERIOD_MS      "100"

#define OUT_SUCCESS          0
#define OUT_CTXPROBLEM       1
#define OUT_OTHER_DENIED     2
#define OUT_CLOSED           3
#define OUT_STALLED          4
#define OUT_MALFORMED        5

static enum evpl_protocol_id proto = EVPL_STREAM_SOCKET_TCP;
static int                   port  = 8232;

static uint64_t
now_ms(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t) ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
} /* now_ms */

static void
pause_ms(unsigned int ms)
{
    struct timespec ts = { .tv_sec  = ms / 1000,
                           .tv_nsec = (long) (ms % 1000) * 1000000L };

    nanosleep(&ts, NULL);
} /* pause_ms */

struct server_ctx {
    struct HELLO_V1           prog;
    struct evpl_rpc2_program *programs[1];
    struct evpl_rpc2_server  *server;
};

struct server_thread_state {
    struct server_ctx       *sc;
    struct evpl_rpc2_thread *thread;
};

static void
server_recv_greet(
    struct evpl               *evpl,
    struct evpl_rpc2_conn     *conn,
    struct evpl_rpc2_cred     *cred,
    struct Hello              *call,
    struct evpl_rpc2_encoding *encoding,
    void                      *private_data)
{
    struct server_thread_state *ts = private_data;
    struct Hello                reply;

    reply.id = call->id;
    xdr_set_str_static(&reply, greeting, "hi", 2);
    evpl_test_abort_if(ts->sc->prog.send_reply_GREET(evpl, NULL, &reply,
                                                     encoding),
                       "send_reply_GREET failed");
} /* server_recv_greet */

static void *
server_thread_init(
    struct evpl *evpl,
    void        *private_data)
{
    struct server_thread_state *ts = calloc(1, sizeof(*ts));

    ts->sc     = private_data;
    ts->thread = evpl_rpc2_thread_init(evpl, ts->sc->programs, 1, NULL, NULL);
    evpl_rpc2_server_attach(ts->thread, ts->sc->server, ts);
    evpl_rpc2_set_gss_provider(ts->thread, gss_stub_provider(), NULL);
    return ts;
} /* server_thread_init */

static void
server_thread_shutdown(
    struct evpl *evpl,
    void        *private_data)
{
    struct server_thread_state *ts = private_data;

    evpl_rpc2_server_detach(ts->thread, ts->sc->server);
    evpl_rpc2_thread_destroy(ts->thread, 5000);
    free(ts);
} /* server_thread_shutdown */

/* ------------------------------------------------------------------ *
* Raw wire helpers (copied from server_gss_reap.c, blocking variant)
* ------------------------------------------------------------------ */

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

static void
put_call_header(
    struct wirebuf *msg,
    uint32_t        xid,
    uint32_t        proc)
{
    msg->len = 0;
    put32(msg, xid);
    put32(msg, 0);                      /* CALL */
    put32(msg, 2);
    put32(msg, HELLO_PROG_NUMBER);
    put32(msg, HELLO_VERS_NUMBER);
    put32(msg, proc);
} /* put_call_header */

#define TOKEN_GOOD 0
#define TOKEN_BAD  1    /* a length that runs past the message */

static void
build_init_call(
    struct wirebuf *msg,
    uint32_t        xid,
    int             token_mode)
{
    put_call_header(msg, xid, 0);
    put_gss_cred(msg, RPCSEC_GSS_INIT, 0, GSS_SVC_NONE, NULL);
    put32(msg, 0);                      /* verf AUTH_NONE */
    put32(msg, 0);
    put32(msg, token_mode == TOKEN_BAD ? 0x10000 : 4);
    put_bytes(msg, "INIT", 4);
} /* build_init_call */

static void
build_gss_call(
    struct wirebuf *msg,
    uint32_t        xid,
    uint32_t        gss_proc,
    uint32_t        handle,
    uint32_t        seq)
{
    uint8_t  mic[GSS_STUB_MIC_LEN];
    uint32_t cred_len;

    put_call_header(msg, xid, 0);
    cred_len = put_gss_cred(msg, gss_proc, seq, GSS_SVC_NONE, &handle);
    gss_stub_mic(msg->data, 24 + 8 + ((cred_len + 3) & ~3u), mic);
    put32(msg, RPCSEC_GSS_FLAVOR);
    put32(msg, GSS_STUB_MIC_LEN);
    put_bytes(msg, mic, GSS_STUB_MIC_LEN);
} /* build_gss_call */

static void
build_integ_greet(
    struct wirebuf *msg,
    uint32_t        xid,
    uint32_t        handle,
    uint32_t        seq)
{
    uint8_t        mic[GSS_STUB_MIC_LEN];
    struct wirebuf db = { .len = 0 };
    uint32_t       cred_len;

    put_call_header(msg, xid, 1);
    cred_len = put_gss_cred(msg, RPCSEC_GSS_DATA, seq, GSS_SVC_INTEGRITY,
                            &handle);
    gss_stub_mic(msg->data, 24 + 8 + ((cred_len + 3) & ~3u), mic);
    put32(msg, RPCSEC_GSS_FLAVOR);
    put32(msg, GSS_STUB_MIC_LEN);
    put_bytes(msg, mic, GSS_STUB_MIC_LEN);

    put32(&db, seq);
    put32(&db, 7);
    put32(&db, 2);
    put_bytes(&db, "hi", 2);
    gss_stub_mic(db.data, db.len, mic);
    put32(msg, db.len);
    put_bytes(msg, db.data, db.len);
    put32(msg, GSS_STUB_MIC_LEN);
    put_bytes(msg, mic, GSS_STUB_MIC_LEN);
} /* build_integ_greet */

/* krb5p: the same call, its arguments sealed together with the seq. */
static void
build_priv_greet(
    struct wirebuf *msg,
    uint32_t        xid,
    uint32_t        handle,
    uint32_t        seq)
{
    uint8_t        mic[GSS_STUB_MIC_LEN], tok[256];
    struct wirebuf pl = { .len = 0 };
    uint32_t       cred_len;
    size_t         tok_len;

    put_call_header(msg, xid, 1);
    cred_len = put_gss_cred(msg, RPCSEC_GSS_DATA, seq, GSS_SVC_PRIVACY,
                            &handle);
    gss_stub_mic(msg->data, 24 + 8 + ((cred_len + 3) & ~3u), mic);
    put32(msg, RPCSEC_GSS_FLAVOR);
    put32(msg, GSS_STUB_MIC_LEN);
    put_bytes(msg, mic, GSS_STUB_MIC_LEN);

    put32(&pl, seq);
    put32(&pl, 7);
    put32(&pl, 2);
    put_bytes(&pl, "hi", 2);
    tok_len = gss_stub_seal(pl.data, pl.len, tok, sizeof(tok));
    evpl_test_abort_if(!tok_len, "seal failed");
    put32(msg, (uint32_t) tok_len);
    put_bytes(msg, tok, (uint32_t) tok_len);
} /* build_priv_greet */

static int
send_all(
    int            fd,
    const uint8_t *p,
    size_t         len)
{
    while (len) {
        ssize_t n = send(fd, p, len, MSG_NOSIGNAL);

        if (n <= 0) {
            if (n < 0 && errno == EINTR) {
                continue;
            }
            return -1;
        }
        p   += n;
        len -= n;
    }
    return 0;
} /* send_all */

static int
recv_all(
    int      fd,
    uint8_t *buf,
    uint32_t want,
    uint32_t timeout_ms)
{
    uint64_t deadline = now_ms() + timeout_ms;
    uint32_t off      = 0;

    while (off < want) {
        struct pollfd pfd  = { .fd = fd, .events = POLLIN };
        int64_t       left = (int64_t) (deadline - now_ms());
        ssize_t       n;

        if (left <= 0) {
            return OUT_STALLED;
        }
        if (poll(&pfd, 1, (int) left) <= 0) {
            continue;
        }
        n = recv(fd, buf + off, want - off, 0);
        if (n == 0 || (n < 0 && errno != EINTR)) {
            return OUT_CLOSED;
        }
        if (n > 0) {
            off += n;
        }
    }
    return 0;
} /* recv_all */

/* Send one call and classify the reply.  `results`, when given, receives the
 * accepted reply's results (first 4 bytes are enough for an INIT handle). */
static int
exchange(
    int             fd,
    struct wirebuf *msg,
    uint32_t        timeout_ms,
    uint32_t       *out_handle)
{
    uint8_t  hdr[4], buf[4096];
    uint32_t m = 0x80000000u | msg->len, want, pos, verf_len;
    uint32_t xid = get32(msg->data);
    int      rc;

    hdr[0] = (uint8_t) (m >> 24);
    hdr[1] = (uint8_t) (m >> 16);
    hdr[2] = (uint8_t) (m >> 8);
    hdr[3] = (uint8_t) m;
    if (send_all(fd, hdr, 4) || send_all(fd, msg->data, msg->len)) {
        return OUT_CLOSED;
    }

    /* Take the reply to this call.  A reply that is only slow (ASan, a loaded
     * runner) can arrive after its call was given up on; it belongs to an
     * earlier xid and is skipped, not read as the answer to this one. */
    for (;;) {
        rc = recv_all(fd, hdr, 4, timeout_ms);
        if (rc) {
            return rc;
        }
        want = get32(hdr) & 0x7fffffff;
        if (want > sizeof(buf) || want < 12) {
            return OUT_MALFORMED;
        }
        rc = recv_all(fd, buf, want, timeout_ms);
        if (rc) {
            return rc;
        }
        if (get32(buf) == xid) {
            break;
        }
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
    if (out_handle) {
        /* rpc_gss_init_res: handle<>, ... */
        if (want < pos + 8 || get32(buf + pos) != 4) {
            return OUT_MALFORMED;
        }
        *out_handle = get32(buf + pos + 4);
    }
    return OUT_SUCCESS;
} /* exchange */

static int
client_connect(void)
{
    struct sockaddr_in in;
    int                fd, flag = 1;

    memset(&in, 0, sizeof(in));
    in.sin_family      = AF_INET;
    in.sin_port        = htons(port);
    in.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    fd = socket(AF_INET, SOCK_STREAM, 0);
    evpl_test_abort_if(fd < 0, "socket failed");
    evpl_test_abort_if(connect(fd, (struct sockaddr *) &in, sizeof(in)) < 0,
                       "connect failed: %d", errno);
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &flag, sizeof(flag));
    return fd;
} /* client_connect */


/* ------------------------------------------------------------------ *
* Client jobs
* ------------------------------------------------------------------ */

#define KIND_NONE  0    /* service none */
#define KIND_INTEG 1    /* krb5i GREET */
#define KIND_PRIV  2    /* krb5p GREET */

struct job {
    pthread_t tid;
    int       fd;
    uint32_t  handle, seq, xid, gss_proc;
    int       kind;
    uint32_t  timeout_ms;
    int       outcome;
    int       done;
};

static void *
job_thread(void *arg)
{
    struct job    *j = arg;
    struct wirebuf msg;

    if (j->kind == KIND_INTEG) {
        build_integ_greet(&msg, j->xid, j->handle, j->seq);
    } else if (j->kind == KIND_PRIV) {
        build_priv_greet(&msg, j->xid, j->handle, j->seq);
    } else {
        build_gss_call(&msg, j->xid, j->gss_proc, j->handle, j->seq);
    }
    j->outcome = exchange(j->fd, &msg, j->timeout_ms, NULL);
    j->done    = 1;
    return NULL;
} /* job_thread */

static void
job_start(
    struct job *j,
    int         fd,
    uint32_t    handle,
    uint32_t    seq,
    uint32_t    gss_proc)
{
    static _Atomic uint32_t xids = 0x4000;

    memset(j, 0, sizeof(*j));
    j->fd         = fd;
    j->handle     = handle;
    j->seq        = seq;
    j->gss_proc   = gss_proc;
    j->kind       = KIND_NONE;
    j->timeout_ms = IO_TIMEOUT_MS;
    j->xid        = atomic_fetch_add(&xids, 1);
    evpl_test_abort_if(pthread_create(&j->tid, NULL, job_thread, j),
                       "pthread_create failed");
} /* job_start */

/* As job_start, for a krb5i or krb5p GREET call with its own reply timeout. */
static void
job_start_kind(
    struct job *j,
    int         fd,
    uint32_t    handle,
    uint32_t    seq,
    int         kind,
    uint32_t    timeout_ms)
{
    static _Atomic uint32_t xids = 0x6000;

    memset(j, 0, sizeof(*j));
    j->fd         = fd;
    j->handle     = handle;
    j->seq        = seq;
    j->gss_proc   = RPCSEC_GSS_DATA;
    j->kind       = kind;
    j->timeout_ms = timeout_ms;
    j->xid        = atomic_fetch_add(&xids, 1);
    evpl_test_abort_if(pthread_create(&j->tid, NULL, job_thread, j),
                       "pthread_create failed");
} /* job_start_kind */

static int
job_finish(struct job *j)
{
    pthread_join(j->tid, NULL);
    return j->outcome;
} /* job_finish */

static uint32_t
establish(int fd)
{
    static uint32_t xid = 0x100;
    struct wirebuf  msg;
    uint32_t        handle = 0;
    int             outcome;

    build_init_call(&msg, xid++, TOKEN_GOOD);
    outcome = exchange(fd, &msg, IO_TIMEOUT_MS, &handle);
    evpl_test_abort_if(outcome != OUT_SUCCESS, "INIT failed: outcome %d",
                       outcome);
    return handle;
} /* establish */

/* Wait until at least `want` calls are parked in the provider; returns the
 * most that were parked at once within the window. */
static int
wait_parked(
    int      want,
    uint32_t window_ms)
{
    uint64_t end  = now_ms() + window_ms;
    int      peak = 0;

    while (now_ms() < end) {
        int n = gss_stub_crypto_waiting();

        if (n > peak) {
            peak = n;
        }
        if (peak >= want) {
            break;
        }
        pause_ms(2);
    }
    return peak;
} /* wait_parked */

/* ------------------------------------------------------------------ *
* Tests
* ------------------------------------------------------------------ */

#define NCTX 16

/* 1. Calls on different contexts are inside the provider together. */
static void
test_contexts_overlap(void)
{
    int        fd[NCTX];
    uint32_t   handle[NCTX];
    struct job jobs[NCTX];
    int        i, peak;

    for (i = 0; i < NCTX; i++) {
        fd[i]     = client_connect();
        handle[i] = establish(fd[i]);
    }

    gss_stub_crypto_gate(1);
    for (i = 0; i < NCTX; i++) {
        job_start(&jobs[i], fd[i], handle[i], 1, RPCSEC_GSS_DATA);
    }

    peak = wait_parked(2, PARK_WAIT_MS);
    evpl_test_info("contexts_overlap: %d calls parked at once, on %d threads",
                   peak, gss_stub_crypto_waiting_threads());
    evpl_test_abort_if(peak < 2,
                       "calls on different contexts never overlapped inside "
                       "the provider (peak %d): the crypto is serialized", peak);
    evpl_test_abort_if(gss_stub_crypto_waiting_threads() < 2,
                       "overlapping calls were on one thread");

    gss_stub_crypto_gate(0);
    for (i = 0; i < NCTX; i++) {
        int outcome = job_finish(&jobs[i]);

        evpl_test_abort_if(outcome != OUT_SUCCESS,
                           "call %d: outcome %d", i, outcome);
        close(fd[i]);
    }
    evpl_test_abort_if(gss_stub_same_context_overlaps() != 0,
                       "a context was used from two calls at once");
} /* test_contexts_overlap */

/* 2. One context is never used from two calls at once, even when two
 * connections present the same handle. */
static void
test_one_context_is_serialized(void)
{
    int        fd_a   = client_connect(), fd_b = client_connect();
    uint32_t   handle = establish(fd_a);
    struct job j1, j2;
    int        peak;

    gss_stub_crypto_gate(1);
    job_start(&j1, fd_a, handle, 1, RPCSEC_GSS_DATA);
    peak = wait_parked(1, PARK_WAIT_MS);
    evpl_test_abort_if(peak != 1, "first call did not reach the provider");

    job_start(&j2, fd_b, handle, 2, RPCSEC_GSS_DATA);
    pause_ms(500);
    evpl_test_abort_if(gss_stub_crypto_waiting() != 1,
                       "a second call entered the provider on a context that "
                       "already has a call inside it");

    gss_stub_crypto_gate(0);
    evpl_test_abort_if(job_finish(&j1) != OUT_SUCCESS, "first call failed");
    evpl_test_abort_if(job_finish(&j2) != OUT_SUCCESS, "second call failed");
    evpl_test_abort_if(gss_stub_same_context_overlaps() != 0,
                       "a context was used from two calls at once");
    close(fd_a);
    close(fd_b);
} /* test_one_context_is_serialized */

/* 3. A context reaped while a call is inside the provider is not destroyed
 * under it. */
static void
test_reap_waits_for_the_call(void)
{
    struct evpl_rpc2_gss_stats before, after;
    int                        fd = client_connect();
    uint32_t                   handle;
    struct job                 j;
    uint64_t                   destroys, end;

    gss_stub_set_lifetime(2);
    handle = establish(fd);
    gss_stub_set_lifetime(EVPL_RPC2_GSS_INDEFINITE);

    evpl_rpc2_gss_get_stats(&before);
    destroys = gss_stub_destroy_count();

    gss_stub_crypto_gate(1);
    job_start(&j, fd, handle, 1, RPCSEC_GSS_DATA);
    evpl_test_abort_if(wait_parked(1, PARK_WAIT_MS) != 1,
                       "the call did not reach the provider");

    /* The context's lifetime lapses while the call is inside the provider; a
     * timer sweep on another thread reaps it. */
    evpl_rpc2_gss_test_advance_clock(5ull * 1000000000ull);

    end = now_ms() + PARK_WAIT_MS;
    do {
        pause_ms(20);
        evpl_rpc2_gss_get_stats(&after);
    } while (after.reaped_expired == before.reaped_expired && now_ms() < end);

    evpl_test_abort_if(after.reaped_expired == before.reaped_expired,
                       "the expired context was not reaped while a call was "
                       "inside the provider");
    evpl_test_abort_if(gss_stub_destroy_count() != destroys,
                       "the context was destroyed with a call inside it");
    evpl_test_abort_if(gss_stub_destroyed_while_busy() != 0,
                       "destroy() ran on a context a call was inside");

    gss_stub_crypto_gate(0);
    evpl_test_abort_if(job_finish(&j) != OUT_CTXPROBLEM,
                       "a call on a context reaped under it should be "
                       "answered CTXPROBLEM");

    end = now_ms() + PARK_WAIT_MS;
    while (gss_stub_destroy_count() == destroys && now_ms() < end) {
        pause_ms(5);
    }
    pause_ms(100);
    evpl_test_abort_if(gss_stub_destroy_count() != destroys + 1,
                       "destroy() ran %llu times for the reaped context",
                       (unsigned long long) (gss_stub_destroy_count() - destroys));
    evpl_test_abort_if(gss_stub_destroyed_while_busy() != 0,
                       "destroy() ran on a context a call was inside");
    close(fd);
} /* test_reap_waits_for_the_call */

/* 4. A DESTROY that arrives while another call is inside the provider on the
 * same context waits for it. */
static void
test_destroy_waits_for_the_call(void)
{
    int        fd_a     = client_connect(), fd_b = client_connect();
    uint32_t   handle = establish(fd_a);
    uint64_t   destroys = gss_stub_destroy_count(), end;
    struct job j1, j2;
    int        o1;

    gss_stub_crypto_gate(1);
    job_start(&j1, fd_a, handle, 1, RPCSEC_GSS_DATA);
    evpl_test_abort_if(wait_parked(1, PARK_WAIT_MS) != 1,
                       "the call did not reach the provider");

    job_start(&j2, fd_b, handle, 2, RPCSEC_GSS_DESTROY);
    pause_ms(500);
    evpl_test_abort_if(gss_stub_destroy_count() != destroys,
                       "the context was destroyed with a call inside it");

    gss_stub_crypto_gate(0);
    o1 = job_finish(&j1);
    /* The call and the DESTROY race once the gate opens, so the call is
     * answered either way; what is fixed is that the DESTROY succeeds. */
    evpl_test_abort_if(o1 != OUT_SUCCESS && o1 != OUT_CTXPROBLEM,
                       "the call: outcome %d", o1);
    evpl_test_abort_if(job_finish(&j2) != OUT_SUCCESS, "the DESTROY failed");

    end = now_ms() + PARK_WAIT_MS;
    while (gss_stub_destroy_count() == destroys && now_ms() < end) {
        pause_ms(5);
    }
    pause_ms(100);
    evpl_test_abort_if(gss_stub_destroy_count() != destroys + 1,
                       "destroy() ran %llu times for the context",
                       (unsigned long long) (gss_stub_destroy_count() - destroys));
    evpl_test_abort_if(gss_stub_destroyed_while_busy() != 0,
                       "destroy() ran on a context a call was inside");
    evpl_test_abort_if(gss_stub_same_context_overlaps() != 0,
                       "a context was used from two calls at once");
    close(fd_a);
    close(fd_b);
} /* test_destroy_waits_for_the_call */

/* ------------------------------------------------------------------ *
* 5. The later steps of an integrity or privacy call
* ------------------------------------------------------------------ */

/*
 * A krb5i or krb5p call makes provider calls in this order: verify_mic on the
 * call header, get_mic for the reply verifier, then verify_mic on the body
 * (krb5i) or unwrap (krb5p) -- those two last under one hold of the context's
 * lock -- and, once the handler has run, get_mic (krb5i) or wrap (krb5p) on
 * the reply, under another hold with its own reference.  Each case holds a
 * call at one of those steps.
 */
struct step {
    const char *name;
    int         kind;
    unsigned    ops;     /* provider calls the gate parks */
    int         nth;     /* from which one, counted from when it closes */
    int         reply;   /* the step is on the reply */
};

static struct step
step_get(int i)
{
    struct step st = { 0 };

    switch (i) {
        case 0:
            st.name = "krb5i body verify";
            st.kind = KIND_INTEG;
            st.ops  = GSS_STUB_OP_VERIFY_MIC;
            st.nth  = 2;
            break;
        case 1:
            st.name = "krb5p body unwrap";
            st.kind = KIND_PRIV;
            st.ops  = GSS_STUB_OP_UNWRAP;
            st.nth  = 1;
            break;
        case 2:
            st.name  = "krb5i reply get_mic";
            st.kind  = KIND_INTEG;
            st.ops   = GSS_STUB_OP_GET_MIC;
            st.nth   = 2;
            st.reply = 1;
            break;
        default:
            st.name  = "krb5p reply wrap";
            st.kind  = KIND_PRIV;
            st.ops   = GSS_STUB_OP_WRAP;
            st.nth   = 1;
            st.reply = 1;
            break;
    } /* switch */
    return st;
} /* step_get */

#define NSTEPS 4

/* A call held at the step, and a second call on the same context from another
 * connection, which must wait for the first: only one call at a time is inside
 * the provider on a context, whichever step it is at. */
static void
test_step_is_serialized(const struct step *st)
{
    int        fd_a   = client_connect(), fd_b = client_connect();
    uint32_t   handle = establish(fd_a);
    struct job j1, j2;

    evpl_test_info("step_is_serialized: %s", st->name);

    gss_stub_crypto_gate_at(st->ops, st->nth);
    job_start_kind(&j1, fd_a, handle, 1, st->kind, IO_TIMEOUT_MS);
    evpl_test_abort_if(wait_parked(1, PARK_WAIT_MS) != 1,
                       "%s: the call did not reach the step", st->name);

    job_start_kind(&j2, fd_b, handle, 2, st->kind, IO_TIMEOUT_MS);
    pause_ms(500);
    evpl_test_abort_if(gss_stub_crypto_waiting() != 1 ||
                       gss_stub_same_context_overlaps() != 0,
                       "%s: a second call entered the provider on a context "
                       "that already has a call inside it", st->name);

    gss_stub_crypto_gate_at(0, 0);
    evpl_test_abort_if(job_finish(&j1) != OUT_SUCCESS, "%s: first call failed",
                       st->name);
    evpl_test_abort_if(job_finish(&j2) != OUT_SUCCESS, "%s: second call failed",
                       st->name);
    evpl_test_abort_if(gss_stub_same_context_overlaps() != 0,
                       "%s: a context was used from two calls at once",
                       st->name);
    close(fd_a);
    close(fd_b);
} /* test_step_is_serialized */

/* A context reaped while a call is held at the step is not destroyed under
 * it.  What the call then gets depends on the step: held in the body, the
 * reference the request took protects it, and the reply, which looks the
 * context up again, finds it gone and is dropped; held in the reply, the reply
 * took its own reference and is sent. */
static void
test_step_reap(const struct step *st)
{
    struct evpl_rpc2_gss_stats before, after;
    int                        fd = client_connect();
    uint32_t                   handle;
    struct job                 j;
    uint64_t                   destroys, end;
    int                        expect = st->reply ? OUT_SUCCESS : OUT_STALLED;

    evpl_test_info("step_reap: %s", st->name);

    gss_stub_set_lifetime(2);
    handle = establish(fd);
    gss_stub_set_lifetime(EVPL_RPC2_GSS_INDEFINITE);

    evpl_rpc2_gss_get_stats(&before);
    destroys = gss_stub_destroy_count();

    gss_stub_crypto_gate_at(st->ops, st->nth);
    job_start_kind(&j, fd, handle, 1, st->kind,
                   st->reply ? IO_TIMEOUT_MS : STALL_TIMEOUT_MS);
    evpl_test_abort_if(wait_parked(1, PARK_WAIT_MS) != 1,
                       "%s: the call did not reach the step", st->name);

    evpl_rpc2_gss_test_advance_clock(5ull * 1000000000ull);
    end = now_ms() + PARK_WAIT_MS;
    do {
        pause_ms(20);
        evpl_rpc2_gss_get_stats(&after);
    } while (after.reaped_expired == before.reaped_expired && now_ms() < end);

    evpl_test_abort_if(after.reaped_expired == before.reaped_expired,
                       "%s: the expired context was not reaped", st->name);
    evpl_test_abort_if(gss_stub_destroy_count() != destroys,
                       "%s: the context was destroyed with a call inside it",
                       st->name);
    evpl_test_abort_if(gss_stub_destroyed_while_busy() != 0,
                       "%s: destroy() ran on a context a call was inside",
                       st->name);

    gss_stub_crypto_gate_at(0, 0);
    evpl_test_abort_if(job_finish(&j) != expect,
                       "%s: the call's outcome was not the expected %d",
                       st->name, expect);

    end = now_ms() + PARK_WAIT_MS;
    while (gss_stub_destroy_count() == destroys && now_ms() < end) {
        pause_ms(5);
    }
    pause_ms(100);
    evpl_test_abort_if(gss_stub_destroy_count() != destroys + 1,
                       "%s: destroy() ran %llu times for the reaped context",
                       st->name,
                       (unsigned long long) (gss_stub_destroy_count() - destroys));
    evpl_test_abort_if(gss_stub_destroyed_while_busy() != 0,
                       "%s: destroy() ran on a context a call was inside",
                       st->name);
    close(fd);
} /* test_step_reap */


/* A DESTROY held after its window check, with the context reaped meanwhile,
 * did not retire the context: it is answered as a call on a context that is
 * gone, and the context is counted once, as reaped. */
static void
test_destroy_races_reap(void)
{
    struct evpl_rpc2_gss_stats before, after;
    int                        fd = client_connect();
    uint32_t                   handle;
    struct job                 j;
    uint64_t                   destroys, end;

    gss_stub_set_lifetime(2);
    handle = establish(fd);
    gss_stub_set_lifetime(EVPL_RPC2_GSS_INDEFINITE);

    evpl_rpc2_gss_get_stats(&before);
    destroys = gss_stub_destroy_count();

    /* A DESTROY makes the header verify_mic and then the reply verifier's
     * get_mic; hold it at the second, past the window check. */
    gss_stub_crypto_gate_at(GSS_STUB_OP_GET_MIC, 1);
    job_start(&j, fd, handle, 1, RPCSEC_GSS_DESTROY);
    evpl_test_abort_if(wait_parked(1, PARK_WAIT_MS) != 1,
                       "the DESTROY did not reach the provider");

    evpl_rpc2_gss_test_advance_clock(5ull * 1000000000ull);
    end = now_ms() + PARK_WAIT_MS;
    do {
        pause_ms(20);
        evpl_rpc2_gss_get_stats(&after);
    } while (after.reaped_expired == before.reaped_expired && now_ms() < end);
    evpl_test_abort_if(after.reaped_expired == before.reaped_expired,
                       "the expired context was not reaped");

    gss_stub_crypto_gate_at(0, 0);
    evpl_test_abort_if(job_finish(&j) != OUT_CTXPROBLEM,
                       "a DESTROY that lost the context to a reap must be "
                       "answered CTXPROBLEM, not acknowledged");

    end = now_ms() + PARK_WAIT_MS;
    while (gss_stub_destroy_count() == destroys && now_ms() < end) {
        pause_ms(5);
    }
    pause_ms(100);
    evpl_rpc2_gss_get_stats(&after);
    evpl_test_abort_if(gss_stub_destroy_count() != destroys + 1,
                       "destroy() ran %llu times for the context",
                       (unsigned long long) (gss_stub_destroy_count() - destroys));
    evpl_test_abort_if(after.reaped_expired != before.reaped_expired + 1,
                       "the context was counted as reaped %llu times",
                       (unsigned long long) (after.reaped_expired -
                                             before.reaped_expired));
    close(fd);
} /* test_destroy_races_reap */

/* ------------------------------------------------------------------ *
* Main
* ------------------------------------------------------------------ */

static void
usage(const char *prog_name)
{
    fprintf(stderr, "Usage: %s [-r protocol] [-p port] [-t 1..13]\n", prog_name);
    exit(1);
} /* usage */

int
main(
    int   argc,
    char *argv[])
{
    struct server_ctx     sc = { 0 };
    struct evpl_thread   *threads[SERVER_THREADS];
    struct evpl_endpoint *endpoint;
    int                   opt, i, only = 0;

    test_evpl_config();

    while ((opt = getopt(argc, argv, "r:p:t:")) != -1) {
        switch (opt) {
            case 'r':
                if (evpl_protocol_lookup(&proto, optarg)) {
                    fprintf(stderr, "Invalid protocol '%s'\n", optarg);
                    return 1;
                }
                break;
            case 'p':
                port = atoi(optarg);
                break;
            case 't':
                only = atoi(optarg);   /* run one test, to tell them apart */
                break;
            default:
                usage(argv[0]);
        } /* switch */
    }

    if (proto != EVPL_STREAM_SOCKET_TCP) {
        evpl_test_info("server_gss_narrow drives raw TCP; skipping");
        return 0;
    }

    setenv("EVPL_RPC2_GSS_SWEEP_PERIOD_MS", SWEEP_PERIOD_MS, 1);

    HELLO_V1_init(&sc.prog);
    sc.prog.recv_call_GREET = server_recv_greet;
    sc.programs[0]          = &sc.prog.rpc2;

    sc.server = evpl_rpc2_server_init(sc.programs, 1);
    endpoint  = evpl_endpoint_create(test_address(proto, "127.0.0.1", argv[0]),
                                     port);
    evpl_rpc2_server_start(sc.server, proto, endpoint);

    for (i = 0; i < SERVER_THREADS; i++) {
        threads[i] = evpl_thread_create(NULL, server_thread_init,
                                        server_thread_shutdown, &sc);
    }

    if (!only || only == 1) {
        test_contexts_overlap();
    }
    if (!only || only == 2) {
        test_one_context_is_serialized();
    }
    if (!only || only == 3) {
        test_reap_waits_for_the_call();
    }
    if (!only || only == 4) {
        test_destroy_waits_for_the_call();
    }
    if (!only || only == 13) {
        test_destroy_races_reap();
    }
    /* 5..8: serialized at each step; 9..12: reap at each step */
    for (i = 0; i < NSTEPS; i++) {
        struct step st = step_get(i);

        if (!only || only == 5 + i) {
            test_step_is_serialized(&st);
        }
        if (!only || only == 9 + i) {
            test_step_reap(&st);
        }
    }

    for (i = 0; i < SERVER_THREADS; i++) {
        evpl_thread_destroy(threads[i]);
    }
    evpl_rpc2_server_stop(sc.server);
    evpl_rpc2_server_destroy(sc.server);

    printf("Test PASSED\n");
    return 0;
} /* main */
