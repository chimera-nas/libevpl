// SPDX-FileCopyrightText: 2026 Ben Jarvis
//
// SPDX-License-Identifier: LGPL-2.1-only

/*
 * An rpc2 server listening inside named network namespaces, with a label on
 * each listen.
 *
 * One server is attached to two rpc2 threads and listens three ways: on an
 * ordinary endpoint with evpl_rpc2_server_start, and on one address and port
 * inside each of two namespaces, A with label "t7" and B with label "t9".  A
 * client thread connects into each namespace with
 * evpl_rpc2_client_connect_ns.  The test checks that:
 *
 *  - every accepted connection reports the label and listen id of the listen
 *    that accepted it, the ordinary listen's connections "" and 0, and the
 *    connections of one listen are spread over both server threads;
 *  - the NULL procedure completes over a namespaced connection in both
 *    directions, client to server and server back to client;
 *  - evpl_rpc2_thread_close_listen closes only that listen's connections on
 *    that thread, returns how many, refuses id 0, and closes a connection of
 *    that listen that reaches the thread afterwards before the application
 *    sees it;
 *  - evpl_rpc2_server_unlisten closes the listening socket (0, then ENOENT),
 *    after which the address refuses connections, and leaves the other
 *    namespace's listen and connections alone;
 *  - evpl_rpc2_client_connect_ns returns NULL, leaking nothing, for a missing
 *    or refused namespace and for a protocol that cannot connect in one;
 *  - a labelled listen without a namespace over DATAGRAM_TCP_RDMA, a
 *    transport layered on a TCP socket, labels its connections too;
 *  - after evpl_rpc2_server_stop, listen and unlisten return ECANCELED.
 *
 * The two server threads and the client thread are separate evpl contexts
 * that this test's single thread runs in turn, so every wait is a bounded poll
 * and the order of events is deterministic.  The listener has its own thread,
 * as in any rpc2 server.
 *
 * Isolation is that of src/core/tests/netns_listen.c (tests/test_netns.h).
 * Needs root and the ip tool; skipped (exit 77) without them.
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE 1
#endif /* ifndef _GNU_SOURCE */
#include "test_netns.h"

#include <stdint.h>
#include <time.h>

#include "evpl/evpl.h"
#include "evpl/evpl_rpc2.h"

#include "test_common.h"

#include "rpc2_netns_xdr.h"

#define CHECK(c) do { if (!(c)) { \
                          fprintf(stderr, "%s:%d: failed: %s\n", __FILE__, __LINE__, #c); \
                          exit(1); } \
} while (0)

#define PORT_NS    18060
#define PORT_PLAIN 18061
#define PORT_RDMA  18062
#define PORT_HOLD  18063
#define PORT_QUEUE 18064
#define MAX_RECS   32

/* One end of one connection. */
struct rec {
    struct evpl               *evpl;
    struct evpl_rpc2_conn     *conn;
    int                        side; /* server thread 0 or 1; -1 for the client */
    char                       label[EVPL_LABEL_MAX];
    uint64_t                   listen_id;
    struct sockaddr_storage    peer; /* the peer's address, read at accept */
    int                        peer_len;
    int                        connected;
    int                        disconnected;
    int                        calls; /* PING calls this end received */
    int                        replies; /* replies to PING calls this end made */
    int                        lost; /* PING calls this end made that ended without a reply */
    int                        hold; /* keep the next PING call instead of answering it */
    struct evpl_rpc2_encoding *held; /* the call kept, NULL when none */
};

struct side {
    int          index;
    struct evpl *evpl;
};

static struct NETNS_V1 prog;
static struct rec      srv[MAX_RECS], cli[MAX_RECS];
static int             nsrv, ncli;
static struct evpl    *evpl_s[2], *evpl_c;

static uint64_t
now_ms(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t) ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
} /* now_ms */

static void
pump(void)
{
    evpl_continue(evpl_s[0]);
    evpl_continue(evpl_s[1]);
    evpl_continue(evpl_c);
} /* pump */

/* Run every loop until c holds, for at most five seconds. */
#define WAIT(c) do { \
            uint64_t _deadline = now_ms() + 5000; \
            while (!(c) && now_ms() < _deadline) { \
                pump(); \
            } \
            CHECK(c); \
} while (0)

static void
server_notify(
    struct evpl_rpc2_thread *thread,
    struct evpl_rpc2_conn   *conn,
    struct evpl_rpc2_notify *notify,
    void                    *private_data)
{
    struct side *side = private_data;
    struct rec  *r;

    (void) thread;

    switch (notify->notify_type) {
        case EVPL_RPC2_NOTIFY_ACCEPTED:
            CHECK(nsrv < MAX_RECS);
            r            = &srv[nsrv++];
            r->evpl      = side->evpl;
            r->conn      = conn;
            r->side      = side->index;
            r->listen_id = evpl_rpc2_conn_get_listen_id(conn);
            snprintf(r->label, sizeof(r->label), "%s", evpl_rpc2_conn_get_label(conn));
            evpl_rpc2_conn_get_peer(conn, &r->peer, &r->peer_len);
            if (conn->protocol == EVPL_STREAM_SOCKET_TCP) {
                CHECK(r->peer_len > 0 &&
                      (r->peer.ss_family == AF_INET || r->peer.ss_family == AF_INET6));
            }
            evpl_rpc2_conn_set_private_data(conn, r);
            break;
        case EVPL_RPC2_NOTIFY_DISCONNECTED:
            r = evpl_rpc2_conn_get_private_data(conn);
            CHECK(r);
            CHECK(strcmp(evpl_rpc2_conn_get_label(conn), r->label) == 0);
            CHECK(evpl_rpc2_conn_get_listen_id(conn) == r->listen_id);
            {
                struct sockaddr_storage ss;
                int                     len;

                /* Copied at accept: still readable while it closes. */
                evpl_rpc2_conn_get_peer(conn, &ss, &len);
                CHECK(len == r->peer_len && memcmp(&ss, &r->peer, len) == 0);
            }
            r->disconnected = 1;
            break;
    } /* switch */
} /* server_notify */

static void
client_notify(
    struct evpl_rpc2_thread *thread,
    struct evpl_rpc2_conn   *conn,
    struct evpl_rpc2_notify *notify,
    void                    *private_data)
{
    struct rec *r = evpl_rpc2_conn_get_private_data(conn);

    (void) thread; (void) private_data;

    CHECK(r);
    switch (notify->notify_type) {
        case EVPL_RPC2_NOTIFY_CONNECTED:
            r->connected = 1;
            break;
        case EVPL_RPC2_NOTIFY_DISCONNECTED:
            r->disconnected = 1;
            break;
    } /* switch */
} /* client_notify */

/* PING arrives, at the server from a client or at a client from the server. */
static void
recv_ping(
    struct evpl               *evpl,
    struct evpl_rpc2_conn     *conn,
    struct evpl_rpc2_cred     *cred,
    struct evpl_rpc2_encoding *encoding,
    void                      *private_data)
{
    struct rec *r = evpl_rpc2_conn_get_private_data(conn);

    (void) cred; (void) private_data;

    CHECK(r);
    CHECK(strcmp(evpl_rpc2_conn_get_label(conn), r->label) == 0);
    CHECK(evpl_rpc2_conn_get_listen_id(conn) == r->listen_id);
    r->calls++;
    if (r->hold) {
        r->hold = 0;
        r->held = encoding;
        return;
    }
    CHECK(prog.send_reply_PING(evpl, NULL, encoding) == 0);
} /* recv_ping */

static void
ping_reply(
    struct evpl                 *evpl,
    const struct evpl_rpc2_verf *verf,
    int                          status,
    void                        *private_data)
{
    struct rec *r = private_data;

    (void) evpl; (void) verf;

    CHECK(status == 0);
    r->replies++;
} /* ping_reply */

/* The end of a PING call whose connection is closed before any reply. */
static void
ping_lost(
    struct evpl                 *evpl,
    const struct evpl_rpc2_verf *verf,
    int                          status,
    void                        *private_data)
{
    struct rec *r = private_data;

    (void) evpl; (void) verf;

    CHECK(status == EVPL_RPC2_REPLY_CONN_LOST);
    r->lost++;
} /* ping_lost */

/*
 * Bytes waiting in the receive queue of the established TCP socket in this
 * network namespace whose local port is `port`, read from /proc/net/tcp;
 * -1 when there is no such socket.
 */
static long
tcp_rx_queued(int port)
{
    FILE         *f = fopen("/proc/net/tcp", "r");
    char          line[512];
    unsigned int  lport, st;
    unsigned long txq, rxq;
    long          found = -1;

    CHECK(f);
    while (fgets(line, sizeof(line), f)) {
        if (sscanf(line, " %*d: %*x:%x %*x:%*x %x %lx:%lx", &lport, &st, &txq, &rxq) == 4 &&
            (int) lport == port && st == 1 /* TCP_ESTABLISHED */) {
            found = (long) rxq;
        }
    }
    fclose(f);
    return found;
} /* tcp_rx_queued */

/* PING from end `from`, answered by end `to`. */
static void
ping(
    struct rec *from,
    struct rec *to)
{
    int replies = from->replies, calls = to->calls;

    prog.send_call_PING(&prog.rpc2, from->evpl, from->conn, NULL, 0, 0, NULL, 0, 0,
                        ping_reply, from);
    WAIT(from->replies == replies + 1 && to->calls == calls + 1);
} /* ping */

/* A round trip each way between a client end and its server end. */
static void
ping_both(
    struct rec *c,
    struct rec *s)
{
    ping(c, s);
    ping(s, c);
} /* ping_both */

static struct rec *
client_connect(
    struct evpl_rpc2_thread   *tc,
    enum evpl_protocol_id      protocol,
    struct evpl_endpoint      *ep,
    const char                *netns,
    struct evpl_rpc2_program **programs)
{
    struct rec *r;

    CHECK(ncli < MAX_RECS);
    r       = &cli[ncli++];
    r->evpl = evpl_c;
    r->side = -1;
    r->conn = evpl_rpc2_client_connect_ns(tc, protocol, ep, netns, programs, 1, NULL);
    CHECK(r->conn);
    evpl_rpc2_conn_set_private_data(r->conn, r);
    /* A connection this end opened carries no label. */
    CHECK(evpl_rpc2_conn_get_label(r->conn)[0] == '\0');
    {
        struct sockaddr_storage ss;
        int                     len = 1;

        /* A connection this side opened has no accepted peer. */
        evpl_rpc2_conn_get_peer(r->conn, &ss, &len);
        CHECK(len == 0);
    }
    CHECK(evpl_rpc2_conn_get_listen_id(r->conn) == 0);
    return r;
} /* client_connect */

/* Connect, wait until the server has accepted, and return the server end. */
static struct rec *
connect_accepted(
    struct evpl_rpc2_thread   *tc,
    enum evpl_protocol_id      protocol,
    struct evpl_endpoint      *ep,
    const char                *netns,
    struct evpl_rpc2_program **programs,
    struct rec               **client_end)
{
    int n = nsrv;

    *client_end = client_connect(tc, protocol, ep, netns, programs);
    WAIT(nsrv == n + 1 && (*client_end)->connected);
    return &srv[n];
} /* connect_accepted */

int
main(void)
{
    struct evpl_rpc2_server  *server;
    struct evpl_rpc2_thread  *ts[2], *tc;
    struct evpl_rpc2_program *programs[1];
    struct evpl_endpoint     *ep_ns, *ep_plain, *ep_rdma;
    struct side               sides[2];
    struct rec               *ca1, *ca2, *cb, *cp, *cr, *late;
    struct rec               *sa1, *sa2, *sb, *sp, *sr;
    char                      ns_a[64], ns_b[64];
    uint64_t                  id_a = 0, id_b = 0, id_r = 0, id_x = 0;
    int                       rc, n, s;

    rc = test_netns_isolate();
    if (rc) {
        return rc;
    }

    snprintf(ns_a, sizeof(ns_a), "evplrns-a-%d", getpid());
    snprintf(ns_b, sizeof(ns_b), "evplrns-b-%d", getpid());
    if (test_netns_add(ns_a) != 0 || test_netns_add(ns_b) != 0) {
        fprintf(stderr, "ip netns add failed\n");
        return 1;
    }

    test_evpl_config();

    for (int i = 0; i < 3; i++) {
        /* evpl_continue must return when idle so that one thread can run
         * all three loops in turn. */
        struct evpl_thread_config *config = evpl_thread_config_init();

        evpl_thread_config_set_wait_ms(config, 1);
        if (i < 2) {
            evpl_s[i] = evpl_create(config);
        } else {
            evpl_c = evpl_create(config);
        }
    }

    NETNS_V1_init(&prog);
    prog.recv_call_PING = recv_ping;
    programs[0]         = &prog.rpc2;

    server = evpl_rpc2_server_init(programs, 1);
    for (int i = 0; i < 2; i++) {
        sides[i].index = i;
        sides[i].evpl  = evpl_s[i];
        ts[i]          = evpl_rpc2_thread_init(evpl_s[i], programs, 1, server_notify, &sides[i]);
        evpl_rpc2_server_attach(ts[i], server, &sides[i]);
    }
    tc = evpl_rpc2_thread_init(evpl_c, programs, 1, client_notify, NULL);

    ep_ns    = evpl_endpoint_create("127.0.0.1", PORT_NS);
    ep_plain = evpl_endpoint_create("127.0.0.1", PORT_PLAIN);
    ep_rdma  = evpl_endpoint_create("127.0.0.1", PORT_RDMA);

    /* The ordinary listen, as every existing server makes it. */
    CHECK(evpl_rpc2_server_start(server, EVPL_STREAM_SOCKET_TCP, ep_plain) == 0);

    /* Refusals pass through from evpl_listen_ns and leave the id alone. */
    CHECK(evpl_rpc2_server_listen(server, EVPL_STREAM_SOCKET_TCP, ep_ns, "..", "x", &id_x) == EINVAL);
    CHECK(evpl_rpc2_server_listen(server, EVPL_STREAM_SOCKET_TCP, ep_ns, "evplrns-missing", "x",
                                  &id_x) == ENOENT);
    CHECK(evpl_rpc2_server_listen(server, EVPL_DATAGRAM_SOCKET_UDP, ep_ns, ns_a, "x", &id_x) == ENOTSUP);
    CHECK(evpl_rpc2_server_listen(server, EVPL_STREAM_SOCKET_TCP, ep_ns, ns_a, "x", NULL) == EINVAL);
    CHECK(id_x == 0);

    /* The same address and port in A and in B, with different labels. */
    CHECK(evpl_rpc2_server_listen(server, EVPL_STREAM_SOCKET_TCP, ep_ns, ns_a, "t7", &id_a) == 0);
    CHECK(evpl_rpc2_server_listen(server, EVPL_STREAM_SOCKET_TCP, ep_ns, ns_b, "t9", &id_b) == 0);
    CHECK(id_a != 0 && id_b != 0 && id_a != id_b);
    CHECK(test_netns_connect(NULL, PORT_NS) == -ECONNREFUSED);

    /* Two connections into A land on different server threads. */
    sa1 = connect_accepted(tc, EVPL_STREAM_SOCKET_TCP, ep_ns, ns_a, programs, &ca1);
    sa2 = connect_accepted(tc, EVPL_STREAM_SOCKET_TCP, ep_ns, ns_a, programs, &ca2);
    sb  = connect_accepted(tc, EVPL_STREAM_SOCKET_TCP, ep_ns, ns_b, programs, &cb);
    sp  = connect_accepted(tc, EVPL_STREAM_SOCKET_TCP, ep_plain, NULL, programs, &cp);

    CHECK(strcmp(sa1->label, "t7") == 0 && sa1->listen_id == id_a);
    CHECK(strcmp(sa2->label, "t7") == 0 && sa2->listen_id == id_a);
    CHECK(sa1->side != sa2->side);
    CHECK(strcmp(sb->label, "t9") == 0 && sb->listen_id == id_b);
    CHECK(sp->label[0] == '\0' && sp->listen_id == 0);

    /* The NULL procedure, both ways, over each connection. */
    ping_both(ca1, sa1);
    ping_both(ca2, sa2);
    ping_both(cb, sb);
    ping_both(cp, sp);

    /* Listen id 0 closes nothing, not even the ordinary listen's connection,
     * and a client thread has no accepted connection to close. */
    CHECK(evpl_rpc2_thread_close_listen(ts[0], 0) == 0);
    CHECK(evpl_rpc2_thread_close_listen(ts[1], 0) == 0);
    CHECK(evpl_rpc2_thread_close_listen(tc, id_a) == 0);

    /* Close A's connections: one on each server thread. */
    CHECK(evpl_rpc2_thread_close_listen(ts[0], id_a) == 1);
    CHECK(evpl_rpc2_thread_close_listen(ts[1], id_a) == 1);
    WAIT(ca1->disconnected && ca2->disconnected && sa1->disconnected && sa2->disconnected);
    CHECK(evpl_rpc2_thread_close_listen(ts[0], id_a) == 0);
    CHECK(evpl_rpc2_thread_close_listen(ts[1], id_a) == 0);

    /* B's connection and the ordinary one are still open and still work. */
    CHECK(!cb->disconnected && !sb->disconnected && !cp->disconnected && !sp->disconnected);
    ping_both(cb, sb);
    ping_both(cp, sp);

    /* A still listens.  Its connections that reach a thread that closed the
     * listen are closed there, without an ACCEPTED notification; one per
     * server thread. */
    for (int i = 0; i < 2; i++) {
        n    = nsrv;
        late = client_connect(tc, EVPL_STREAM_SOCKET_TCP, ep_ns, ns_a, programs);
        WAIT(late->disconnected);
        CHECK(nsrv == n);
    }

    /* Unlisten A: the address refuses connections, B's listen still takes
     * them, and B's connection stays. */
    CHECK(evpl_rpc2_server_unlisten(server, id_a) == 0);
    CHECK(evpl_rpc2_server_unlisten(server, id_a) == ENOENT);
    CHECK(evpl_rpc2_server_unlisten(server, 0) == ENOENT);
    CHECK(test_netns_connect(ns_a, PORT_NS) == -ECONNREFUSED);
    n = nsrv;
    s = test_netns_connect(ns_b, PORT_NS);
    CHECK(s >= 0);
    WAIT(nsrv == n + 1);
    CHECK(strcmp(srv[n].label, "t9") == 0 && srv[n].listen_id == id_b);
    close(s);
    WAIT(srv[n].disconnected);
    ping_both(cb, sb);

    /* A client connection into a namespace fails cleanly, allocating nothing
     * that outlives the call (ASan checks the leak). */
    CHECK(evpl_rpc2_client_connect_ns(tc, EVPL_STREAM_SOCKET_TCP, ep_ns, "evplrns-missing",
                                      programs, 1, NULL) == NULL);
    CHECK(evpl_rpc2_client_connect_ns(tc, EVPL_STREAM_SOCKET_TCP, ep_ns, "..",
                                      programs, 1, NULL) == NULL);
    CHECK(evpl_rpc2_client_connect_ns(tc, EVPL_DATAGRAM_TCP_RDMA, ep_ns, ns_b,
                                      programs, 1, NULL) == NULL);

    /* A labelled listen in the caller's own namespace over a transport
     * layered on TCP: its connections carry the label and id too. */
    CHECK(evpl_rpc2_server_listen(server, EVPL_DATAGRAM_TCP_RDMA, ep_rdma, NULL, "t-rdma", &id_r) == 0);
    CHECK(id_r != 0 && id_r != id_a && id_r != id_b);
    sr = connect_accepted(tc, EVPL_DATAGRAM_TCP_RDMA, ep_rdma, NULL, programs, &cr);
    CHECK(strcmp(sr->label, "t-rdma") == 0 && sr->listen_id == id_r);
    ping_both(cr, sr);
    CHECK(evpl_rpc2_thread_close_listen(ts[sr->side], id_r) == 1);
    CHECK(evpl_rpc2_thread_close_listen(ts[1 - sr->side], id_r) == 0);
    WAIT(cr->disconnected && sr->disconnected);
    /* A late connection is refused on a layered transport as well. */
    for (int i = 0; i < 2; i++) {
        n    = nsrv;
        late = client_connect(tc, EVPL_DATAGRAM_TCP_RDMA, ep_rdma, NULL, programs);
        WAIT(late->disconnected);
        CHECK(nsrv == n);
    }
    CHECK(evpl_rpc2_server_unlisten(server, id_r) == 0);

    /* A request still running when its listen is closed: its connection
     * becomes CLOSING, its bind is released, and the label and listen id
     * stay readable on the connection until the request ends.  Its reply is
     * then dropped. */
    {
        struct evpl_endpoint *ep_hold = evpl_endpoint_create("127.0.0.1", PORT_HOLD);
        struct rec           *ch, *sh;
        uint64_t              id_h = 0;

        CHECK(evpl_rpc2_server_listen(server, EVPL_STREAM_SOCKET_TCP, ep_hold, NULL, "t-hold",
                                      &id_h) == 0);
        sh       = connect_accepted(tc, EVPL_STREAM_SOCKET_TCP, ep_hold, NULL, programs, &ch);
        sh->hold = 1;
        prog.send_call_PING(&prog.rpc2, ch->evpl, ch->conn, NULL, 0, 0, NULL, 0, 0, ping_lost, ch);
        WAIT(sh->held);
        CHECK(evpl_rpc2_thread_close_listen(ts[sh->side], id_h) == 1);
        WAIT(sh->disconnected && ch->disconnected && ch->lost == 1);
        /* sh->conn is CLOSING now: the held request keeps it. */
        CHECK(sh->conn->state == EVPL_RPC2_CONN_CLOSING);
        CHECK(strcmp(evpl_rpc2_conn_get_label(sh->conn), "t-hold") == 0);
        CHECK(evpl_rpc2_conn_get_listen_id(sh->conn) == id_h);
        CHECK(prog.send_reply_PING(sh->evpl, NULL, sh->held) == 0);
        sh->held = NULL;
        CHECK(evpl_rpc2_server_unlisten(server, id_h) == 0);
        evpl_endpoint_close(ep_hold);
    }

    /* A call already in the socket of a connection, not yet read by its
     * server thread, when the listen is closed on that thread: it is never
     * dispatched.  Only the client loop runs until the kernel holds the
     * call in the server socket's receive queue. */
    {
        struct evpl_endpoint *ep_queue = evpl_endpoint_create("127.0.0.1", PORT_QUEUE);
        struct rec           *cq, *sq;
        uint64_t              id_q = 0, deadline;
        unsigned int          again;

        CHECK(evpl_rpc2_server_listen(server, EVPL_STREAM_SOCKET_TCP, ep_queue, NULL, "t-queue",
                                      &id_q) == 0);
        sq = connect_accepted(tc, EVPL_STREAM_SOCKET_TCP, ep_queue, NULL, programs, &cq);
        CHECK(tcp_rx_queued(PORT_QUEUE) == 0);
        prog.send_call_PING(&prog.rpc2, cq->evpl, cq->conn, NULL, 0, 0, NULL, 0, 0, ping_lost, cq);
        deadline = now_ms() + 5000;
        while (tcp_rx_queued(PORT_QUEUE) <= 0 && now_ms() < deadline) {
            evpl_continue(evpl_c);
        }
        CHECK(tcp_rx_queued(PORT_QUEUE) > 0);
        CHECK(sq->calls == 0);
        CHECK(evpl_rpc2_thread_close_listen(ts[sq->side], id_q) == 1);
        /* Already closing: neither closed nor counted again. */
        again = evpl_rpc2_thread_close_listen(ts[sq->side], id_q);
        WAIT(sq->disconnected && cq->disconnected && cq->lost == 1);
        CHECK(sq->calls == 0);
        CHECK(again == 0);
        CHECK(evpl_rpc2_server_unlisten(server, id_q) == 0);
        evpl_endpoint_close(ep_queue);
    }

    /* Close B's connection the same way; the ordinary one stays. */
    CHECK(evpl_rpc2_thread_close_listen(ts[0], id_b) + evpl_rpc2_thread_close_listen(ts[1], id_b) == 1);
    WAIT(cb->disconnected && sb->disconnected);
    CHECK(!cp->disconnected && !sp->disconnected);
    ping_both(cp, sp);

    /* Once the server is stopped it has no listener to listen on. */
    evpl_rpc2_server_stop(server);
    CHECK(evpl_rpc2_server_unlisten(server, id_b) == ECANCELED);
    CHECK(evpl_rpc2_server_listen(server, EVPL_STREAM_SOCKET_TCP, ep_ns, ns_a, "t7", &id_x) == ECANCELED);

    evpl_rpc2_client_disconnect(tc, cp->conn);
    WAIT(cp->disconnected && sp->disconnected);

    for (int i = 0; i < 2; i++) {
        evpl_rpc2_server_detach(ts[i], server);
        evpl_rpc2_thread_destroy(ts[i], 5000);
    }
    evpl_rpc2_thread_destroy(tc, 5000);
    evpl_rpc2_server_destroy(server);
    evpl_endpoint_close(ep_ns);
    evpl_endpoint_close(ep_plain);
    evpl_endpoint_close(ep_rdma);
    evpl_destroy(evpl_s[0]);
    evpl_destroy(evpl_s[1]);
    evpl_destroy(evpl_c);

    fprintf(stderr, "rpc2_netns: ok\n");
    return 0;
} /* main */
