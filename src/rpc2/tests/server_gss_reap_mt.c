// SPDX-FileCopyrightText: 2026 Chimera-NAS Project Contributors
//
// SPDX-License-Identifier: LGPL-2.1-only

#include "core/os.h"
#include "tests/test_socket.h"

/*
 * RPCSEC_GSS context table under several server threads.
 *
 * The context table, its lists and its counters are process-global and shared
 * by every rpc2 thread; the reaping work runs on whichever thread happens to
 * be the sweeper.  This test runs three server threads (each its own event loop
 * and rpc2 thread, each with the stub provider) and a set of client threads on
 * raw TCP connections that establish, use and destroy contexts at once, with
 * limits small enough that every reaping route fires: lifetime 3 s, idle 2 s,
 * cap 8, eviction floor 1 s, and a 100 ms timer sweep on each server thread.
 * So timer sweeps, INIT sweeps and eviction on different threads, DESTROY, and
 * replies in flight to contexts being reaped all overlap.
 *
 * The test asserts, from the outside:
 *   - nothing crashes (the sanitizers watch for the rest);
 *   - every call ends as success, CTXPROBLEM (reaped, refused at the cap), or,
 *     for a reply dropped because its context was reaped in flight, nothing
 *     followed by CTXPROBLEM on the same handle;
 *   - the counters never go down and live never exceeds the cap;
 *   - once the clients stop, the table drains to zero by timers alone;
 *   - the provider's destroy() ran exactly once per context:
 *     destroys == expired + idle + evicted + accepted DESTROYs == contexts
 *     established.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <time.h>
#include <pthread.h>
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
#include "server_gss_reap_mt_xdr.h"

#define HELLO_PROG_NUMBER    42
#define HELLO_VERS_NUMBER    1

#define RPCSEC_GSS_FLAVOR    6
#define RPCSEC_GSS_VERS_1    1
#define RPCSEC_GSS_DATA      0
#define RPCSEC_GSS_INIT      1
#define RPCSEC_GSS_DESTROY   3
#define GSS_SVC_NONE         1
#define GSS_SVC_INTEGRITY    2
#define AUTH_STAT_CTXPROBLEM 14

#define SERVER_THREADS       3
#define CLIENT_THREADS       6
#define MAX_HANDLES          4          /* per client; 24 live contexts > cap */
#define CHURN_MS             3000
#define CAP                  8
#define IDLE_S               2          /* above the floor, or eviction never fires */
#define EVICT_S              1
#define LIFETIME_S           3
#define SWEEP_PERIOD_MS      "100"
#define IO_TIMEOUT_MS        10000
#define GREET_TIMEOUT_MS     2000       /* a dropped reply never comes */

#define OUT_SUCCESS          0
#define OUT_CTXPROBLEM       1
#define OUT_OTHER_DENIED     2
#define OUT_CLOSED           3
#define OUT_STALLED          4
#define OUT_MALFORMED        5

static enum evpl_protocol_id proto = EVPL_STREAM_SOCKET_TCP;
static int                   port  = 8231;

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

/* ------------------------------------------------------------------ *
* Server side
* ------------------------------------------------------------------ */

struct server_ctx {
    struct evpl_rpc2_server  *server;
    struct evpl_rpc2_program *programs[1];
    struct HELLO_V1           prog;
};

struct server_thread_state {
    struct server_ctx       *sc;
    struct evpl_rpc2_thread *thread;
};

/* Answer a GREET at once.  Under krb5i the reply is wrapped with the context
 * looked up afresh, which another thread may have reaped meanwhile. */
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
    int                         rc;

    reply.id = call->id;
    xdr_set_str_static(&reply, greeting, "hi", 2);
    rc = ts->sc->prog.send_reply_GREET(evpl, NULL, &reply, encoding);
    evpl_test_abort_if(rc, "send_reply_GREET failed: %d", rc);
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
* Client threads
* ------------------------------------------------------------------ */

struct worker {
    pthread_t tid;
    int       id;
    uint32_t  rng;
    uint32_t  xid;
    uint64_t  end_ms;
    /* results, read by main after the join */
    uint64_t  init_ok, init_refused, init_bad_token;
    uint64_t  data_ok, data_ctxproblem;
    uint64_t  greet_ok, greet_ctxproblem, greet_dropped;
    uint64_t  destroy_ok, destroy_ctxproblem;
    char      failure[160];
};

static uint32_t
rnd(struct worker *w)
{
    w->rng ^= w->rng << 13;
    w->rng ^= w->rng >> 17;
    w->rng ^= w->rng << 5;
    return w->rng;
} /* rnd */

static void
fail(
    struct worker *w,
    const char    *what,
    int            outcome)
{
    if (!w->failure[0]) {
        snprintf(w->failure, sizeof(w->failure), "%s: outcome %d", what, outcome);
    }
} /* fail */

static void *
client_thread(void *arg)
{
    struct worker *w = arg;
    struct wirebuf msg;
    uint32_t       handle[MAX_HANDLES], seq[MAX_HANDLES];
    int            n = 0, fd = client_connect(), k, outcome;
    uint32_t       h;

    /* The sleepers go first, so that they get into a table the busy threads
     * would otherwise keep full. */
    if (w->id % 3 != 0) {
        pause_ms(300);
    }

    while (now_ms() < w->end_ms && !w->failure[0]) {
        uint32_t r = rnd(w) % 10000;

        k = n ? (int) (rnd(w) % n) : 0;

        if (w->id % 3 == 0 && n >= 2) {
            /* A sleeper: holds two contexts untouched past the eviction floor (and sometimes the idle timeout),
             * so other threads' INITs find them evictable and the sweeps find
             * them reapable, then probes them.  Whatever happened to them,
             * the answer is success or CTXPROBLEM. */
            /* Time passes for the table at once (a test hook); the pause
             * only lets the other threads run meanwhile. */
            evpl_rpc2_gss_test_advance_clock(
                (uint64_t) ((rnd(w) & 1) ? 1300 : 2300) * 1000000ull);
            pause_ms(20);
            for (k = n - 1; k >= 0; k--) {
                build_gss_call(&msg, w->xid++, RPCSEC_GSS_DATA, handle[k],
                               seq[k]++);
                outcome = exchange(fd, &msg, IO_TIMEOUT_MS, NULL);
                if (outcome == OUT_SUCCESS) {
                    w->data_ok++;
                } else if (outcome == OUT_CTXPROBLEM) {
                    w->data_ctxproblem++;
                } else {
                    fail(w, "sleeper DATA", outcome);
                }
                if (outcome != OUT_SUCCESS || (rnd(w) & 1)) {
                    handle[k] = handle[--n];
                    seq[k]    = seq[n];
                }
            }
            continue;
        }

        if (r < 2000 || n == 0) {
            if (n == MAX_HANDLES) {
                continue;
            }
            if (w->id % 3 == 0 && n) {
                pause_ms(1);
            }
            msg.len = 0;
            build_init_call(&msg, w->xid++, TOKEN_GOOD);
            outcome = exchange(fd, &msg, IO_TIMEOUT_MS, &h);
            if (outcome == OUT_SUCCESS) {
                handle[n] = h;
                seq[n++]  = 1;
                w->init_ok++;
            } else if (outcome == OUT_CTXPROBLEM) {
                w->init_refused++;
            } else {
                fail(w, "INIT", outcome);
            }
        } else if (r < 7000) {
            build_gss_call(&msg, w->xid++, RPCSEC_GSS_DATA, handle[k], seq[k]++);
            outcome = exchange(fd, &msg, IO_TIMEOUT_MS, NULL);
            if (outcome == OUT_SUCCESS) {
                w->data_ok++;
            } else if (outcome == OUT_CTXPROBLEM) {
                w->data_ctxproblem++;
                handle[k] = handle[--n];
                seq[k]    = seq[n];
            } else {
                fail(w, "DATA", outcome);
            }
        } else if (r < 7800) {
            build_integ_greet(&msg, w->xid++, handle[k], seq[k]++);
            outcome = exchange(fd, &msg, GREET_TIMEOUT_MS, NULL);
            if (outcome == OUT_SUCCESS) {
                w->greet_ok++;
            } else if (outcome == OUT_CTXPROBLEM) {
                w->greet_ctxproblem++;
                handle[k] = handle[--n];
                seq[k]    = seq[n];
            } else if (outcome == OUT_STALLED) {
                /* The reply was dropped because the context was reaped
                 * between the call and its reply: the handle must now be
                 * refused.  The server answers a GREET inside the dispatch
                 * callback, so the window for this is microseconds and a run
                 * may never take this branch; the single-thread test is what
                 * covers the drop route.  A merely slow reply is told apart
                 * from a dropped one by its xid, in exchange(). */
                build_gss_call(&msg, w->xid++, RPCSEC_GSS_DATA, handle[k],
                               seq[k]++);
                outcome = exchange(fd, &msg, IO_TIMEOUT_MS, NULL);
                if (outcome == OUT_SUCCESS) {
                    /* The context is alive, so the GREET reply was merely
                     * slow, not dropped.  It will be skipped by xid. */
                    w->greet_ok++;
                } else if (outcome == OUT_CTXPROBLEM) {
                    w->greet_dropped++;
                    handle[k] = handle[--n];
                    seq[k]    = seq[n];
                } else {
                    fail(w, "probe after a missing GREET reply", outcome);
                }
            } else {
                fail(w, "GREET", outcome);
            }
        } else if (r < 7820) {
            build_gss_call(&msg, w->xid++, RPCSEC_GSS_DESTROY, handle[k],
                           seq[k]++);
            outcome = exchange(fd, &msg, IO_TIMEOUT_MS, NULL);
            if (outcome == OUT_SUCCESS) {
                w->destroy_ok++;
            } else if (outcome == OUT_CTXPROBLEM) {
                w->destroy_ctxproblem++;
            } else {
                fail(w, "DESTROY", outcome);
            }
            handle[k] = handle[--n];
            seq[k]    = seq[n];
        } else if (r < 8220) {
            /* An INIT whose token cannot be decoded: always CTXPROBLEM,
             * whether it is refused at the cap or fails in the handler. */
            build_init_call(&msg, w->xid++, TOKEN_BAD);
            outcome = exchange(fd, &msg, IO_TIMEOUT_MS, NULL);
            if (outcome != OUT_CTXPROBLEM) {
                fail(w, "bad-token INIT", outcome);
            }
            w->init_bad_token++;
        } else {
            pause_ms(1);
        }
    }

    close(fd);
    return NULL;
} /* client_thread */

/* ------------------------------------------------------------------ *
* Main
* ------------------------------------------------------------------ */

static void
usage(const char *prog_name)
{
    fprintf(stderr, "Usage: %s [-r protocol] [-p port]\n", prog_name);
    exit(1);
} /* usage */

#define LLU(x) ((unsigned long long) (x))

int
main(
    int   argc,
    char *argv[])
{
    struct server_ctx           sc = { 0 };
    struct evpl_thread         *threads[SERVER_THREADS];
    struct worker               workers[CLIENT_THREADS];
    struct evpl_endpoint       *endpoint;
    struct evpl_rpc2_gss_limits limits = {
        .idle_s = IDLE_S, .max_contexts = CAP, .evict_min_idle_s = EVICT_S
    };
    struct evpl_rpc2_gss_stats  prev, st;
    uint64_t                    prev_destroys, destroys, end_ms, deadline;
    uint64_t                    established = 0, explicit_destroys = 0;
    uint64_t                    observations = 0;
    int                         opt, rc, i;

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

    if (proto != EVPL_STREAM_SOCKET_TCP) {
        evpl_test_info("server_gss_reap_mt drives raw TCP; skipping");
        return 0;
    }

    /* Before any rpc2 thread exists: each reads the period once at creation.
     * The stub lifetime and limits are likewise set before any thread runs. */
    setenv("EVPL_RPC2_GSS_SWEEP_PERIOD_MS", SWEEP_PERIOD_MS, 1);
    gss_stub_set_lifetime(LIFETIME_S);
    evpl_rpc2_gss_set_limits(&limits);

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

    end_ms = now_ms() + CHURN_MS;
    for (i = 0; i < CLIENT_THREADS; i++) {
        memset(&workers[i], 0, sizeof(workers[i]));
        workers[i].id     = i;
        workers[i].rng    = 0x9e3779b9u * (uint32_t) (i + 1);
        workers[i].xid    = 0x10000000u * (uint32_t) (i + 1);
        workers[i].end_ms = end_ms;
        rc                = pthread_create(&workers[i].tid, NULL, client_thread, &workers[i]);
        evpl_test_abort_if(rc, "pthread_create failed");
    }

    /* Observe while the churn runs, and keep re-applying the limits so that
     * set_limits and get_stats contend with the reapers. */
    memset(&prev, 0, sizeof(prev));
    prev_destroys = 0;
    while (now_ms() < end_ms + 200) {
        evpl_rpc2_gss_set_limits(&limits);
        evpl_rpc2_gss_get_stats(&st);
        destroys = gss_stub_destroy_count();
        observations++;

        evpl_test_abort_if(st.live > CAP, "live %llu exceeds the cap %d",
                           LLU(st.live), CAP);
        evpl_test_abort_if(st.reaped_expired < prev.reaped_expired ||
                           st.reaped_idle < prev.reaped_idle ||
                           st.evicted < prev.evicted ||
                           st.refused < prev.refused ||
                           destroys < prev_destroys,
                           "a counter went backwards");
        prev          = st;
        prev_destroys = destroys;
        pause_ms(2);
    }

    for (i = 0; i < CLIENT_THREADS; i++) {
        pthread_join(workers[i].tid, NULL);
        evpl_test_abort_if(workers[i].failure[0], "client %d: %s", i,
                           workers[i].failure);
        established       += workers[i].init_ok;
        explicit_destroys += workers[i].destroy_ok;
        printf("client %d: init ok %llu refused %llu badtok %llu, data ok %llu "
               "ctxproblem %llu, greet ok %llu ctxproblem %llu dropped %llu, "
               "destroy ok %llu ctxproblem %llu\n", i,
               LLU(workers[i].init_ok), LLU(workers[i].init_refused),
               LLU(workers[i].init_bad_token), LLU(workers[i].data_ok),
               LLU(workers[i].data_ctxproblem), LLU(workers[i].greet_ok),
               LLU(workers[i].greet_ctxproblem), LLU(workers[i].greet_dropped),
               LLU(workers[i].destroy_ok), LLU(workers[i].destroy_ctxproblem));
    }

    evpl_rpc2_gss_get_stats(&st);
    evpl_test_abort_if(st.live > CAP, "live %llu exceeds the cap at quiescence",
                       LLU(st.live));

    /* Nothing arrives and nothing is called: the timers alone drain it, once
     * every context is past its lifetime and idle timeout. */
    evpl_rpc2_gss_test_advance_clock(
        (uint64_t) (IDLE_S + LIFETIME_S + 1) * 1000000000ull);
    deadline = now_ms() + 60000;
    for (;;) {
        evpl_rpc2_gss_get_stats(&st);
        if (st.live == 0 || now_ms() > deadline) {
            break;
        }
        pause_ms(20);
    }
    evpl_test_abort_if(st.live != 0,
                       "the table did not drain by timers: live %llu",
                       LLU(st.live));

    destroys = gss_stub_destroy_count();
    printf("stats: established %llu expired %llu idle %llu evicted %llu "
           "refused %llu destroys %llu explicit %llu observations %llu\n",
           LLU(established), LLU(st.reaped_expired), LLU(st.reaped_idle),
           LLU(st.evicted), LLU(st.refused), LLU(destroys),
           LLU(explicit_destroys), LLU(observations));

    evpl_test_abort_if(established < 30, "too little churn: %llu contexts",
                       LLU(established));
    evpl_test_abort_if(st.reaped_expired + st.reaped_idle + st.evicted == 0,
                       "no context was ever reaped");
    evpl_test_abort_if(destroys != st.reaped_expired + st.reaped_idle +
                       st.evicted + explicit_destroys,
                       "provider destroys %llu != expired + idle + evicted + "
                       "DESTROY", LLU(destroys));
    evpl_test_abort_if(destroys != established,
                       "provider destroys %llu != contexts established %llu",
                       LLU(destroys), LLU(established));

    for (i = 0; i < SERVER_THREADS; i++) {
        evpl_thread_destroy(threads[i]);
    }
    evpl_rpc2_server_stop(sc.server);
    evpl_rpc2_server_destroy(sc.server);

    printf("Test PASSED\n");
    return 0;
} /* main */
