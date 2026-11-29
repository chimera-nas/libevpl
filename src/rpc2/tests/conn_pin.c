// SPDX-FileCopyrightText: 2026 Ben Jarvis
//
// SPDX-License-Identifier: LGPL-2.1-only

/*
 * A caller that holds a reference on a server connection keeps it after the
 * transport disconnects.  Two orders are checked under AddressSanitizer:
 *
 *   late     the reference is released after the disconnect has been fully
 *            handled: the connection must still be readable until then, and
 *            report itself closed.
 *   inside   the reference is released from inside the disconnect notification:
 *            the connection must not be freed under the handler, and must be
 *            freed exactly once when the handler ends.
 *
 * In both, the connection reports itself closed from within the notification,
 * which is how a caller knows to drop a send.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include "tests/test_options.h"
#else  /* ifdef _WIN32 */
#include <getopt.h>
#endif /* ifdef _WIN32 */

#include "evpl/evpl.h"
#include "evpl/evpl_rpc2.h"

#include "core/test_log.h"
#include "test_common.h"

#include "conn_pin_xdr.h"

static enum evpl_protocol_id proto = EVPL_STREAM_SOCKET_TCP;
static int                   port  = 8000;

struct test_state {
    struct HELLO_V1       *prog;
    struct evpl           *evpl;
    struct evpl_rpc2_conn *held;       /* the connection the server pinned */
    int                    inside;     /* release from inside the notification */
    int                    notified;   /* disconnect notifications seen */
    int                    closed_in_notify;
};

struct call_ctx {
    uint32_t id;
    int      done;
    int      status;
};

static struct call_ctx dropped_call;

static void
client_recv_reply_greet(
    struct evpl                 *evpl,
    const struct evpl_rpc2_verf *verf,
    struct Hello                *reply,
    int                          status,
    void                        *callback_private_data);

static void
server_recv_greet(
    struct evpl               *evpl,
    struct evpl_rpc2_conn     *conn,
    struct evpl_rpc2_cred     *cred,
    struct Hello              *call,
    struct evpl_rpc2_encoding *encoding,
    void                      *private_data)
{
    struct test_state *state = private_data;
    struct Hello       reply;
    int                rc;

    /* Pin the connection, then answer: the request ends, the pin remains. */
    evpl_rpc2_conn_ref(conn);
    state->held = conn;

    reply.id = call->id;
    xdr_set_str_static(&reply, greeting, "ack", 3);
    rc = state->prog->send_reply_GREET(evpl, NULL, &reply, encoding);
    evpl_test_abort_if(rc, "send_reply_GREET failed");
} /* server_recv_greet */

static void
notify(
    struct evpl_rpc2_thread *thread,
    struct evpl_rpc2_conn   *conn,
    struct evpl_rpc2_notify *notify,
    void                    *private_data)
{
    struct test_state *state = private_data;

    if (notify->notify_type == EVPL_RPC2_NOTIFY_DISCONNECTED &&
        conn->server_binding) {
        state->notified++;
        state->closed_in_notify = evpl_rpc2_conn_is_closed(conn);
        {
            /* A send attempted from inside the disconnect notification is
             * dropped and the bind is not written. */
            struct Hello req;
            uint64_t     tx_before = conn->tx_msgs;

            memset(&dropped_call, 0, sizeof(dropped_call));
            req.id = 77;
            xdr_set_str_static(&req, greeting, "late", 4);
            state->prog->send_call_GREET(&state->prog->rpc2, state->evpl, conn, NULL,
                                         &req, 0, 0, NULL, 0, 0,
                                         client_recv_reply_greet, &dropped_call);
            evpl_test_abort_if(!dropped_call.done,
                               "the dropped call was not completed");
            evpl_test_abort_if(dropped_call.status != EVPL_RPC2_REPLY_CONN_LOST,
                               "the dropped call completed with status %d",
                               dropped_call.status);
            evpl_test_abort_if(conn->tx_msgs != tx_before,
                               "a call on a closed connection wrote to the bind");
        }
        if (state->inside) {
            struct evpl_rpc2_conn *held = state->held;

            state->held = NULL;
            evpl_rpc2_conn_release(state->evpl, held);
            /* The handler is still running: the connection is still ours to read. */
            evpl_test_abort_if(!evpl_rpc2_conn_is_closed(conn),
                               "connection not closed after release in notify");
        }
    }
} /* notify */

static void
client_recv_reply_greet(
    struct evpl                 *evpl,
    const struct evpl_rpc2_verf *verf,
    struct Hello                *reply,
    int                          status,
    void                        *callback_private_data)
{
    struct call_ctx *ctx = callback_private_data;

    ctx->done   = 1;
    ctx->status = status;
} /* client_recv_reply_greet */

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
    struct evpl              *evpl;
    struct evpl_rpc2_server  *server;
    struct evpl_rpc2_conn    *conn;
    struct evpl_rpc2_thread  *thread;
    struct evpl_endpoint     *endpoint;
    struct HELLO_V1           prog;
    struct evpl_rpc2_program *programs[1];
    struct test_state         state;
    struct call_ctx           call;
    struct Hello              request;
    int                       opt, rc, pass;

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

    for (pass = 0; pass < 2; pass++) {
        memset(&state, 0, sizeof(state));
        state.inside = pass;
        evpl         = evpl_create(NULL);
        state.evpl   = evpl;

        HELLO_V1_init(&prog);
        prog.recv_call_GREET = server_recv_greet;
        programs[0]          = &prog.rpc2;
        state.prog           = &prog;

        server   = evpl_rpc2_server_init(programs, 1);
        endpoint = evpl_endpoint_create(test_address(proto, "127.0.0.1", argv[0]), port + pass);
        evpl_rpc2_server_start(server, proto, endpoint);

        thread = evpl_rpc2_thread_init(evpl, programs, 1, notify, &state);
        evpl_rpc2_server_attach(thread, server, &state);

        conn = evpl_rpc2_client_connect(thread, proto, endpoint, NULL, 0, NULL);
        evpl_test_abort_if(!conn, "Failed to create RPC2 client");

        memset(&call, 0, sizeof(call));
        call.id    = 1;
        request.id = 1;
        xdr_set_str_static(&request, greeting, "hi", 2);
        prog.send_call_GREET(&prog.rpc2, evpl, conn, NULL, &request, 0, 0, NULL, 0, 0,
                             client_recv_reply_greet, &call);
        while (!call.done || !state.held) {
            evpl_continue(evpl);
        }

        /* The client goes away; the request that carried the pin has long ended. */
        evpl_rpc2_client_disconnect(thread, conn);
        while (state.notified < 1) {
            evpl_continue(evpl);
        }
        evpl_test_abort_if(!state.closed_in_notify,
                           "the connection did not report closed inside the notification");

        if (!state.inside) {
            /* Handler finished; the pin keeps the connection readable. */
            evpl_test_abort_if(!evpl_rpc2_conn_is_closed(state.held),
                               "pinned connection not closed after disconnect");
            evpl_rpc2_conn_release(evpl, state.held);
            state.held = NULL;
        }

        evpl_rpc2_server_stop(server);
        evpl_rpc2_server_detach(thread, server);
        evpl_rpc2_thread_destroy(thread);
        evpl_rpc2_server_destroy(server);
        evpl_destroy(evpl);


    }

    printf("Test PASSED\n");
    return 0;
} /* main */
