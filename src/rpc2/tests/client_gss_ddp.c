// SPDX-FileCopyrightText: 2026 Ben Jarvis
//
// SPDX-License-Identifier: LGPL-2.1-only

#include "core/os.h"
/*
 * A refused call that carries a read chunk.
 *
 * rpc2 does not carry RPCSEC_GSS integrity or privacy over RPC-over-RDMA, so a
 * call that names such a context on an RDMA connection is refused before it is
 * sent and completed with EVPL_RPC2_REPLY_NOT_SENT (client_gss -o covers the
 * refusal itself).  This is the same refusal for a call whose arguments were
 * reduced: a zero-copy opaque that left the message as a read chunk.
 *
 * The buffer behind a read chunk is the caller's own, handed over with the
 * call.  A call that is sent takes it and marks the caller's descriptor as
 * spent, which is how the caller knows not to release it again.  A refused
 * call has to leave the caller in exactly that position, or the one buffer is
 * released twice -- or never.  So the same WRITE is made twice over the RDMA
 * connection, once without a credential, which is sent, and once under an
 * integrity or privacy context made on a second, stream connection, which is
 * refused; and the caller's descriptor has to end up the same both times.
 * That the buffer was released exactly once is the allocator's to check, at
 * teardown.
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
#include "evpl/evpl_rpc2_gss.h"

#include "core/test_log.h"
#include "test_common.h"

#include "krb5_local.h"
#include "rdma_ddp_xdr.h"

#define WRITE_SIZE 4096

static enum evpl_protocol_id proto       = EVPL_DATAGRAM_TCP_RDMA;
static enum evpl_protocol_id other_proto = EVPL_STREAM_SOCKET_TCP;
static int                   port        = 8000;

struct test_state {
    struct RDMA_DDP_V1          *prog;
    struct evpl_rpc2_gss_client *gss;
    int                          gss_done;
    int                          server_writes;
    int                          done;
    int                          status;
};

static void
server_recv_write(
    struct evpl               *evpl,
    struct evpl_rpc2_conn     *conn,
    struct evpl_rpc2_cred     *cred,
    struct WriteRequest       *call,
    struct evpl_rpc2_encoding *encoding,
    void                      *private_data)
{
    struct test_state   *state = private_data;
    struct WriteResponse reply;
    int                  i;

    state->server_writes++;

    /* The data arrived by read chunk; it is this side's to release. */
    evpl_rpc2_encoding_take_read_chunk(encoding, NULL, NULL);

    for (i = 0; i < call->data.niov; i++) {
        evpl_iovec_release(evpl, &call->data.iov[i]);
    }

    reply.count     = call->count;
    reply.committed = 1;

    evpl_test_abort_if(state->prog->send_reply_WRITE(evpl, NULL, &reply,
                                                     encoding),
                       "server: failed to send reply");
} /* server_recv_write */

static void
client_recv_write(
    struct evpl                 *evpl,
    const struct evpl_rpc2_verf *verf,
    struct WriteResponse        *reply,
    int                          status,
    void                        *private_data)
{
    struct test_state *state = private_data;

    state->done   = 1;
    state->status = status;
} /* client_recv_write */

static void
gss_ready(
    struct evpl_rpc2_gss_client *client,
    int                          status,
    void                        *private_data)
{
    struct test_state *state = private_data;

    state->gss      = status ? NULL : client;
    state->gss_done = 1;
} /* gss_ready */

/*
 * One WRITE of WRITE_SIZE bytes over `conn`, its data offered as a read chunk.
 * Returns with the call made, not completed; *spent says whether the stub left
 * the caller's descriptor marked as taken.
 */
static void
send_write(
    struct evpl                 *evpl,
    struct test_state           *state,
    struct evpl_rpc2_conn       *conn,
    const struct evpl_rpc2_cred *cred,
    int                         *spent)
{
    struct WriteRequest request;
    xdr_iovec           data;

    evpl_iovec_alloc(evpl, WRITE_SIZE, 1, 1, 0, &data);
    memset(xdr_iovec_data(&data), 0x5a, WRITE_SIZE);
    xdr_iovec_set_len(&data, WRITE_SIZE);

    request.offset = 0;
    request.count  = WRITE_SIZE;
    xdr_set_ref(&request, data, &data, 1, WRITE_SIZE);

    state->done   = 0;
    state->status = 0;

    state->prog->send_call_WRITE(&state->prog->rpc2, evpl, conn, cred,
                                 &request, 1, 0, NULL, 0, 0,
                                 client_recv_write, state);

    *spent = xdr_iovec_data(&data) == NULL;
} /* send_write */

static void
usage(const char *p)
{
    fprintf(stderr, "usage: %s [-r proto] [-p port] [-s integrity|privacy] "
            "[-o proto]\n", p);
    exit(1);
} /* usage */

int
main(
    int    argc,
    char **argv)
{
    struct evpl              *evpl;
    struct evpl_rpc2_thread  *thread;
    struct evpl_rpc2_server  *server, *other_server;
    struct evpl_endpoint     *endpoint, *other_endpoint;
    struct evpl_rpc2_conn    *conn, *other_conn;
    struct RDMA_DDP_V1        prog;
    struct evpl_rpc2_program *programs[1];
    struct test_state         state = { 0 };
    struct evpl_rpc2_cred     cred;
    struct krb5_local        *kl;
    const char               *why     = NULL;
    uint32_t                  service = EVPL_RPC2_GSS_SVC_INTEGRITY;
    int                       opt, inproc, failed = 0;
    int                       sent_spent, refused_spent;

    test_evpl_config();

    while ((opt = getopt(argc, argv, "r:p:s:o:")) != -1) {
        switch (opt) {
            case 'r':
                if (evpl_protocol_lookup(&proto, optarg)) {
                    fprintf(stderr, "unknown protocol '%s'\n", optarg);
                    return 1;
                }
                break;
            case 'p':
                port = atoi(optarg);
                break;
            case 's':
                if (!strcmp(optarg, "integrity")) {
                    service = EVPL_RPC2_GSS_SVC_INTEGRITY;
                } else if (!strcmp(optarg, "privacy")) {
                    service = EVPL_RPC2_GSS_SVC_PRIVACY;
                } else {
                    usage(argv[0]);
                }
                break;
            case 'o':
                if (evpl_protocol_lookup(&other_proto, optarg)) {
                    fprintf(stderr, "unknown protocol '%s'\n", optarg);
                    return 1;
                }
                break;
            default:
                usage(argv[0]);
        } /* switch */
    }

    kl = krb5_local_create(&why);
    if (!kl) {
        evpl_test_info("skipping: %s", why ? why : "krb5 unavailable");
        return 77;
    }

    evpl = evpl_create(NULL);

    RDMA_DDP_V1_init(&prog);
    prog.recv_call_WRITE = server_recv_write;
    programs[0]          = &prog.rpc2;
    state.prog           = &prog;

    /* The same program on two addresses, served by the one thread: the RDMA
     * connection the calls are made on, and a stream connection for the
     * context, which the RDMA one would refuse to establish. */
    inproc = evpl_protocol_is_inproc(other_proto);

    server   = evpl_rpc2_server_init(programs, 1);
    endpoint = evpl_endpoint_create(test_address(proto, "127.0.0.1", argv[0]),
                                    port);

    evpl_test_abort_if(evpl_rpc2_server_start(server, proto, endpoint),
                       "the server could not listen");

    other_server   = evpl_rpc2_server_init(programs, 1);
    other_endpoint = evpl_endpoint_create(
        test_address(other_proto,
                     inproc ? "inproc://client-gss-ddp-other" : "127.0.0.1",
                     argv[0]),
        inproc ? 0 : port + 1);

    evpl_test_abort_if(evpl_rpc2_server_start(other_server, other_proto,
                                              other_endpoint),
                       "the second server could not listen");

    thread = evpl_rpc2_thread_init(evpl, programs, 1, NULL, NULL);

    evpl_rpc2_set_gss_provider(thread, krb5_local_provider(),
                               krb5_local_arg(kl));

    evpl_rpc2_server_attach(thread, server, &state);
    evpl_rpc2_server_attach(thread, other_server, &state);

    conn = evpl_rpc2_client_connect(thread, proto, endpoint, NULL, 0, NULL);
    evpl_test_abort_if(!conn, "client connect failed");

    other_conn = evpl_rpc2_client_connect(thread, other_proto, other_endpoint,
                                          NULL, 0, NULL);
    evpl_test_abort_if(!other_conn, "second client connect failed");

    evpl_rpc2_gss_client_create(evpl, &prog.rpc2, other_conn,
                                krb5_local_initiator_provider(),
                                krb5_local_initiator_arg(kl),
                                service, "hello@localhost",
                                gss_ready, &state);

    while (!state.gss_done) {
        evpl_continue(evpl);
    }

    evpl_test_abort_if(!state.gss,
                       "context on the second connection was not established");

    /* The reference: a WRITE that is sent.  Its data must have gone by read
     * chunk, or this run is not testing what it says it is. */
    send_write(evpl, &state, conn, NULL, &sent_spent);

    while (!state.done) {
        evpl_continue(evpl);
    }

    if (state.status || state.server_writes != 1) {
        evpl_test_error("the WRITE without a credential did not complete: "
                        "status %d, %d seen by the server", state.status,
                        state.server_writes);
        failed = 1;
    }

    if (!sent_spent) {
        evpl_test_error("the WRITE that was sent left the caller's buffer "
                        "descriptor live: its data did not go by read chunk");
        failed = 1;
    }

    /* The case under test: the same WRITE, refused. */
    memset(&cred, 0, sizeof(cred));
    cred.flavor      = EVPL_RPC2_AUTH_RPCSEC_GSS;
    cred.gss.service = service;
    cred.gss.client  = state.gss;

    send_write(evpl, &state, conn, &cred, &refused_spent);

    if (!state.done || state.status != EVPL_RPC2_REPLY_NOT_SENT) {
        evpl_test_error("the service %u WRITE over RDMA was not refused "
                        "before the stub returned: completed %d, status %d",
                        service, state.done, state.status);
        failed = 1;
    }

    if (!refused_spent) {
        evpl_test_error("the refused WRITE left the caller's buffer "
                        "descriptor live, where a sent one marks it spent");
        failed = 1;
    }

    evpl_rpc2_gss_client_destroy(evpl, state.gss);

    evpl_rpc2_server_stop(server);
    evpl_rpc2_server_stop(other_server);
    evpl_rpc2_client_disconnect(thread, conn);
    evpl_rpc2_client_disconnect(thread, other_conn);
    evpl_rpc2_server_detach(thread, server);
    evpl_rpc2_server_detach(thread, other_server);
    evpl_rpc2_thread_destroy(thread, 5000);
    evpl_rpc2_server_destroy(server);
    evpl_rpc2_server_destroy(other_server);
    krb5_local_destroy(kl);
    evpl_destroy(evpl);

    if (failed) {
        return 1;
    }

    evpl_test_info("refused WRITE with a read chunk (service %u) OK", service);
    return 0;
} /* main */
