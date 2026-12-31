// SPDX-FileCopyrightText: 2026 Chimera-NAS Project Contributors
//
// SPDX-License-Identifier: LGPL-2.1-only

/*
 * evpl_rpc2_server_set_placement(): its return values, and that the policy
 * reaches the server's listener.
 *
 * The server threads are rpc2 threads on loops of their own, all pumped by the
 * main thread, which makes it their owner.
 */

#include "core/os.h"
#include <errno.h>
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

#include "hello_world_xdr.h"

#define SERVER_THREADS 4
#define CONNS          8
#define WAIT_MS        5000

static enum evpl_protocol_id proto = EVPL_STREAM_SOCKET_TCP;
static int                   port  = 8000;

struct test {
    struct HELLO_V1          prog;
    struct evpl_rpc2_server *server;
    struct evpl_endpoint    *endpoint;
    struct evpl             *server_evpl[SERVER_THREADS];
    struct evpl_rpc2_thread *server_thread[SERVER_THREADS];
    struct evpl             *client_evpl;
    struct evpl_rpc2_thread *client_thread;
    int                      replies;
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
    struct test *test = private_data;
    struct Hello reply;
    int          rc;

    reply.id = call->id;
    xdr_set_str_static(&reply, greeting, "ack", 3);

    rc = test->prog.send_reply_GREET(evpl, NULL, &reply, encoding);
    evpl_test_abort_if(rc, "send_reply_GREET failed");
} /* server_recv_greet */

static void
client_recv_reply_greet(
    struct evpl                 *evpl,
    const struct evpl_rpc2_verf *verf,
    struct Hello                *reply,
    int                          status,
    void                        *private_data)
{
    struct test *test = private_data;

    evpl_test_abort_if(status != 0, "call failed with status %d", status);
    test->replies++;
} /* client_recv_reply_greet */

static struct evpl *
loop(void)
{
    struct evpl_thread_config *config = evpl_thread_config_init();

    evpl_thread_config_set_wait_ms(config, 0);
    evpl_thread_config_set_poll_mode(config, 0);
    return evpl_create(config);
} /* loop */

static void
pump(struct test *test)
{
    evpl_continue(test->client_evpl);
    for (int i = 0; i < SERVER_THREADS; i++) {
        evpl_continue(test->server_evpl[i]);
    }
    evpl_sleep_us(1000);
} /* pump */

static unsigned int
server_count(
    struct test *test,
    int          i)
{
    return evpl_rpc2_server_connection_count(test->server_thread[i],
                                             test->server);
} /* server_count */

/* Connect and make one call.  Returns the server thread that accepted. */
static int
connect_one(
    struct test            *test,
    struct evpl_rpc2_conn **conn)
{
    struct Hello request;
    unsigned int before[SERVER_THREADS];
    int          want     = test->replies + 1;
    int          accepted = -1;

    for (int i = 0; i < SERVER_THREADS; i++) {
        before[i] = server_count(test, i);
    }

    *conn = evpl_rpc2_client_connect(test->client_thread, proto, test->endpoint,
                                     NULL, 0, NULL);
    evpl_test_abort_if(!*conn, "connect failed");

    request.id = want;
    xdr_set_str_static(&request, greeting, "hi", 2);
    test->prog.send_call_GREET(&test->prog.rpc2, test->client_evpl, *conn, NULL,
                               &request, 0, 0, NULL, 0, 0,
                               client_recv_reply_greet, test);

    for (int i = 0; i < WAIT_MS && test->replies < want; i++) {
        pump(test);
    }
    evpl_test_abort_if(test->replies != want, "no reply");

    for (int i = 0; i < SERVER_THREADS; i++) {
        if (server_count(test, i) != before[i]) {
            evpl_test_abort_if(accepted >= 0 || server_count(test, i) != before[i] + 1,
                               "server connection counts changed unexpectedly");
            accepted = i;
        }
    }
    evpl_test_abort_if(accepted < 0, "no server thread counted the connection");

    return accepted;
} /* connect_one */

int
main(
    int   argc,
    char *argv[])
{
    struct test               test = { 0 };
    struct evpl_rpc2_program *programs[1];
    struct evpl_rpc2_conn    *conn[CONNS];
    int                       thread_of[CONNS];
    int                       opt, rc;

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
                fprintf(stderr, "Usage: %s [-r protocol] [-p port]\n", argv[0]);
                return 1;
        } /* switch */
    }

    HELLO_V1_init(&test.prog);
    test.prog.recv_call_GREET = server_recv_greet;
    programs[0]               = &test.prog.rpc2;

    test.server   = evpl_rpc2_server_init(programs, 1);
    test.endpoint = evpl_endpoint_create(test_address(proto, "127.0.0.1", argv[0]), port);

    evpl_test_abort_if(evpl_rpc2_server_set_placement(test.server, "bogus") != EINVAL,
                       "unknown policy accepted");
    evpl_test_abort_if(evpl_rpc2_server_set_placement(test.server, NULL) != EINVAL,
                       "NULL policy accepted");
    evpl_test_abort_if(evpl_rpc2_server_set_placement(test.server, "client_balanced") != 0,
                       "client_balanced refused");

    for (int i = 0; i < SERVER_THREADS; i++) {
        test.server_evpl[i]   = loop();
        test.server_thread[i] = evpl_rpc2_thread_init(test.server_evpl[i],
                                                      programs, 1, NULL, NULL);
        evpl_rpc2_server_attach(test.server_thread[i], test.server, &test);
    }

    evpl_test_abort_if(evpl_rpc2_server_set_placement(test.server, "round_robin") != EBUSY,
                       "policy changed after attach");

    rc = evpl_rpc2_server_start(test.server, proto, test.endpoint);
    evpl_test_abort_if(rc, "server start failed");

    test.client_evpl   = loop();
    test.client_thread = evpl_rpc2_thread_init(test.client_evpl, programs, 1,
                                               NULL, NULL);

    for (int i = 0; i < CONNS; i++) {
        thread_of[i] = connect_one(&test, &conn[i]);
    }
    for (int i = 0; i < SERVER_THREADS; i++) {
        evpl_test_abort_if(server_count(&test, i) != CONNS / SERVER_THREADS,
                           "thread %d has %u connections", i, server_count(&test, i));
    }

    /*
     * A reconnect goes back to the thread that lost the connection.  Newest
     * first, so that plain rotation would pick a different one.
     */
    for (int i = CONNS - 1; i >= 0; i--) {
        unsigned int before = server_count(&test, thread_of[i]);
        int          thread;

        evpl_rpc2_client_disconnect(test.client_thread, conn[i]);
        for (int j = 0; j < WAIT_MS && server_count(&test, thread_of[i]) == before; j++) {
            pump(&test);
        }
        evpl_test_abort_if(server_count(&test, thread_of[i]) != before - 1,
                           "server did not see the disconnect");

        thread = connect_one(&test, &conn[i]);
        evpl_test_abort_if(thread != thread_of[i],
                           "reconnect went to thread %d, expected %d",
                           thread, thread_of[i]);
    }

    evpl_rpc2_server_stop(test.server);

    evpl_test_abort_if(evpl_rpc2_server_set_placement(test.server, "client_balanced") != EINVAL,
                       "policy set on a stopped server");

    for (int i = 0; i < CONNS; i++) {
        evpl_rpc2_client_disconnect(test.client_thread, conn[i]);
    }
    for (int i = 0; i < SERVER_THREADS; i++) {
        evpl_rpc2_server_detach(test.server_thread[i], test.server);
        evpl_rpc2_thread_destroy(test.server_thread[i], 5000);
        evpl_destroy(test.server_evpl[i]);
    }
    evpl_rpc2_thread_destroy(test.client_thread, 5000);
    evpl_destroy(test.client_evpl);
    evpl_rpc2_server_destroy(test.server);
    evpl_endpoint_close(test.endpoint);

    printf("Test PASSED\n");
    return 0;
} /* main */
