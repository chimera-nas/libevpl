// SPDX-FileCopyrightText: 2026 Ben Jarvis
//
// SPDX-License-Identifier: LGPL-2.1-only

/*
 * A call still reading its RDMA chunk when evpl_rpc2_thread_close_listen
 * closes its connection is freed, not dispatched, when the read ends.
 *
 * The server listens with a label through evpl_rpc2_server_listen.  The
 * client sends, in one flush, a WRITE whose data travels in a read chunk and
 * then an inline REDUCE.  The server receives both in one pass: the WRITE
 * starts its chunk read, and the REDUCE handler closes the listen on the
 * thread before the read has completed.  Over DATAGRAM_INPROC the read then
 * completes with status 0 from the flush that evpl_rdma_read armed, after the
 * close.  The WRITE must never reach its handler, close_listen must count the
 * one connection, the connection must report DISCONNECTED and be freed, and
 * both client calls end without a reply.
 *
 * Also checks that a labelled listen without a namespace over INPROC labels
 * its connections.  Needs no namespace and no privilege.
 */

#include "core/os.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#ifdef _WIN32
#include "tests/test_options.h"
#else  /* ifdef _WIN32 */
#include <getopt.h>
#endif /* ifdef _WIN32 */

#include "evpl/evpl.h"
#include "evpl/evpl_rpc2.h"

#include "core/test_log.h"
#include "test_common.h"

#include "rdma_ddp_xdr.h"

#define CHECK(c) do { if (!(c)) { \
                          fprintf(stderr, "%s:%d: failed: %s\n", __FILE__, __LINE__, #c); \
                          exit(1); } \
} while (0)

#define WRITE_SIZE 4096

static enum evpl_protocol_id proto = EVPL_DATAGRAM_INPROC;
static int                   port  = 0;

struct state {
    struct RDMA_DDP_V1      *prog;
    struct evpl_rpc2_thread *thread;
    struct evpl_rpc2_conn   *server_conn;
    uint64_t                 listen_id;
    char                     label[EVPL_LABEL_MAX];
    struct sockaddr_storage  peer;         /* read at accept */
    int                      peer_len;
    int                      accepted;
    int                      server_disconnected;
    int                      client_disconnected;
    int                      writes;       /* WRITE calls dispatched */
    int                      reduces;      /* REDUCE calls dispatched */
    unsigned int             closed;       /* close_listen's result */
    int                      write_ended, reduce_ended;
    int                      write_status, reduce_status;
};

static struct state st;

static uint64_t
now_ms(void)
{
    struct timespec ts;

    evpl_clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t) ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
} /* now_ms */

#define WAIT(evpl, c) do { \
            uint64_t _deadline = now_ms() + 5000; \
            while (!(c) && now_ms() < _deadline) { \
                evpl_continue(evpl); \
            } \
            CHECK(c); \
} while (0)

static void
notify(
    struct evpl_rpc2_thread *thread,
    struct evpl_rpc2_conn   *conn,
    struct evpl_rpc2_notify *notify,
    void                    *private_data)
{
    (void) thread; (void) private_data;

    switch (notify->notify_type) {
        case EVPL_RPC2_NOTIFY_ACCEPTED:
            st.accepted++;
            st.server_conn = conn;
            snprintf(st.label, sizeof(st.label), "%s", evpl_rpc2_conn_get_label(conn));
            CHECK(evpl_rpc2_conn_get_listen_id(conn) == st.listen_id);
            evpl_rpc2_conn_get_peer(conn, &st.peer, &st.peer_len);
            CHECK(st.peer_len <= (int) sizeof(st.peer));
            if (proto == EVPL_STREAM_SOCKET_TCP) {
                CHECK(st.peer_len == (int) sizeof(struct sockaddr_in) &&
                      st.peer.ss_family == AF_INET);
            }
            break;
        case EVPL_RPC2_NOTIFY_DISCONNECTED: {
            struct sockaddr_storage ss;
            int                     len;

            evpl_rpc2_conn_get_peer(conn, &ss, &len);
            if (conn == st.server_conn) {
                /* The address copied at accept stays readable while the
                 * connection closes. */
                CHECK(len == st.peer_len &&
                      memcmp(&ss, &st.peer, len) == 0);
                st.server_disconnected = 1;
            } else {
                CHECK(len == 0);  /* this side opened it */
                st.client_disconnected = 1;
            }
            break;
        }
    } /* switch */
} /* notify */

static void
server_recv_write(
    struct evpl               *evpl,
    struct evpl_rpc2_conn     *conn,
    struct evpl_rpc2_cred     *cred,
    struct WriteRequest       *call,
    struct evpl_rpc2_encoding *encoding,
    void                      *private_data)
{
    struct WriteResponse reply = { .count = call->count, .committed = 1 };

    (void) conn; (void) cred; (void) private_data;

    st.writes++;
    evpl_rpc2_encoding_take_read_chunk(encoding, NULL, NULL);
    for (int i = 0; i < call->data.niov; i++) {
        evpl_iovec_release(evpl, &call->data.iov[i]);
    }
    CHECK(st.prog->send_reply_WRITE(evpl, NULL, &reply, encoding) == 0);
} /* server_recv_write */

static void
server_recv_reduce(
    struct evpl               *evpl,
    struct evpl_rpc2_conn     *conn,
    struct evpl_rpc2_cred     *cred,
    struct ReduceRequest      *call,
    struct evpl_rpc2_encoding *encoding,
    void                      *private_data)
{
    struct ReduceResponse reply;

    (void) conn; (void) cred; (void) call; (void) private_data;

    st.reduces++;
    /* The WRITE ahead of this call is still reading its chunk. */
    CHECK(st.writes == 0);
    st.closed = evpl_rpc2_thread_close_listen(st.thread, st.listen_id);

    reply.data.data = NULL;
    reply.data.len  = 0;
    CHECK(st.prog->send_reply_REDUCE(evpl, NULL, &reply, encoding) == 0);
} /* server_recv_reduce */

static void
client_write_done(
    struct evpl                 *evpl,
    const struct evpl_rpc2_verf *verf,
    struct WriteResponse        *reply,
    int                          status,
    void                        *private_data)
{
    (void) evpl; (void) verf; (void) reply; (void) private_data;
    st.write_ended  = 1;
    st.write_status = status;
} /* client_write_done */

static void
client_reduce_done(
    struct evpl                 *evpl,
    const struct evpl_rpc2_verf *verf,
    struct ReduceResponse       *reply,
    int                          status,
    void                        *private_data)
{
    (void) evpl; (void) verf; (void) reply; (void) private_data;
    st.reduce_ended  = 1;
    st.reduce_status = status;
} /* client_reduce_done */

int
main(
    int   argc,
    char *argv[])
{
    struct evpl               *evpl;
    struct evpl_thread_config *config;
    struct evpl_rpc2_server   *server;
    struct evpl_rpc2_conn     *conn;
    struct evpl_endpoint      *endpoint;
    struct RDMA_DDP_V1         prog;
    struct evpl_rpc2_program  *programs[1];
    struct WriteRequest        write_req;
    struct ReduceRequest       reduce_req;
    struct evpl_iovec          write_iov;
    int                        opt;

    test_evpl_config();

    while ((opt = getopt(argc, argv, "r:p:")) != -1) {
        switch (opt) {
            case 'r':
                CHECK(evpl_protocol_lookup(&proto, optarg) == 0);
                break;
            case 'p':
                port = atoi(optarg);
                break;
            default:
                fprintf(stderr, "Usage: %s [-r protocol] [-p port]\n", argv[0]);
                return 1;
        } /* switch */
    }

    config = evpl_thread_config_init();
    evpl_thread_config_set_wait_ms(config, 1);
    evpl = evpl_create(config);

    RDMA_DDP_V1_init(&prog);
    prog.recv_call_WRITE  = server_recv_write;
    prog.recv_call_REDUCE = server_recv_reduce;
    programs[0]           = &prog.rpc2;
    st.prog               = &prog;

    server    = evpl_rpc2_server_init(programs, 1);
    st.thread = evpl_rpc2_thread_init(evpl, programs, 1, notify, NULL);
    evpl_rpc2_server_attach(st.thread, server, NULL);

    endpoint = evpl_endpoint_create(test_address(proto, "127.0.0.1", argv[0]), port);
    CHECK(evpl_rpc2_server_listen(server, proto, endpoint, NULL, "t-read", &st.listen_id) == 0);
    CHECK(st.listen_id != 0);

    conn = evpl_rpc2_client_connect(st.thread, proto, endpoint, NULL, 0, NULL);
    CHECK(conn);
    WAIT(evpl, st.accepted == 1);
    CHECK(strcmp(st.label, "t-read") == 0);
    CHECK(st.server_conn->rdma);

    /* Both calls go out in one flush: nothing runs the loop between them. */
    write_req.offset = 0;
    write_req.count  = WRITE_SIZE;
    evpl_iovec_alloc(evpl, WRITE_SIZE, 1, 1, 0, &write_iov);
    memset(write_iov.data, 0x5a, WRITE_SIZE);
    write_iov.length = WRITE_SIZE;
    /* The call takes the reference. */
    xdr_set_ref(&write_req, data, &write_iov, 1, WRITE_SIZE);
    prog.send_call_WRITE(&prog.rpc2, evpl, conn, NULL, &write_req, 1, 0, NULL, 0, 0,
                         client_write_done, NULL);

    reduce_req.response_size = 0;
    prog.send_call_REDUCE(&prog.rpc2, evpl, conn, NULL, &reduce_req, 0, 0, NULL, 0, 0,
                          client_reduce_done, NULL);

    WAIT(evpl, st.server_disconnected && st.client_disconnected &&
         st.write_ended && st.reduce_ended);

    CHECK(st.reduces == 1);
    CHECK(st.closed == 1);
    /* The chunked call was never dispatched. */
    CHECK(st.writes == 0);
    CHECK(st.write_status == EVPL_RPC2_REPLY_CONN_LOST);
    CHECK(st.reduce_status == EVPL_RPC2_REPLY_CONN_LOST);
    /* The connection is gone, not left CLOSING. */
    CHECK(evpl_rpc2_server_connection_count(st.thread, server) == 0);

    CHECK(evpl_rpc2_server_unlisten(server, st.listen_id) == 0);
    evpl_rpc2_server_stop(server);
    evpl_rpc2_server_detach(st.thread, server);
    evpl_rpc2_thread_destroy(st.thread, 5000);
    evpl_rpc2_server_destroy(server);
    evpl_endpoint_close(endpoint);
    evpl_destroy(evpl);

    fprintf(stderr, "rpc2_close_listen_read: ok\n");
    return 0;
} /* main */
