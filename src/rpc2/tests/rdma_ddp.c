// SPDX-FileCopyrightText: 2025 Ben Jarvis
//
// SPDX-License-Identifier: LGPL-2.1-only

#include "core/os.h"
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

#include "rdma_ddp_xdr.h"

/* Default protocol and port */
static enum evpl_protocol_id proto = EVPL_STREAM_SOCKET_TCP;
static int                   port  = 8002;

/* Test data sizes */
#define READ_SIZE         4096
#define WRITE_SIZE        4096
#define REDUCE_SIZE       8192 /* Large enough to trigger reply chunk */

/*
 * A reply chunk has to hold the whole RPC reply message -- the RPC header and
 * the other result fields as well as the payload -- so advertising exactly the
 * payload size leaves it a few dozen bytes short and the responder declines it
 * and answers inline instead.  The headroom is what makes these two calls
 * actually travel in a reply chunk.
 */
#define REPLY_CHUNK_SLACK 512

/* Test data buffer */
static char test_data[REDUCE_SIZE];

/* Test state */
struct test_state {
    struct RDMA_DDP_V1 *prog;
    int                 read_done;
    int                 write_done;
    int                 reduce_done;
    int                 test_complete;
    int                 test_passed;
};

/* read_into test: a caller-armed write-chunk destination buffer and a flag the
 * reply callback sets once it has verified the data landed directly in it. */
static struct evpl_iovec read_into_dest;
static int               read_into_done;

/* Initialize test data with pattern */
static void
init_test_data(void)
{
    int i;

    for (i = 0; i < REDUCE_SIZE; i++) {
        test_data[i] = (char) (i & 0xFF);
    }
} /* init_test_data */

/* Verify test data pattern */
static int
verify_data(
    const char *data,
    int         offset,
    int         length)
{
    int i;

    for (i = 0; i < length; i++) {
        if (data[i] != (char) ((offset + i) & 0xFF)) {
            evpl_test_error("Data mismatch at offset %d: expected %02x, got %02x",
                            offset + i, (offset + i) & 0xFF, (unsigned char) data[i]);
            return -1;
        }
    }
    return 0;
} /* verify_data */

/* Server-side: Handle READ request */
void
server_recv_read(
    struct evpl               *evpl,
    struct evpl_rpc2_conn     *conn,
    struct evpl_rpc2_cred     *cred,
    struct ReadRequest        *call,
    struct evpl_rpc2_encoding *encoding,
    void                      *private_data)
{
    struct test_state  *state = private_data;
    struct RDMA_DDP_V1 *prog  = state->prog;
    struct ReadResponse reply;
    xdr_iovec           iov;
    int                 rc;

    evpl_test_info("Server received READ request: offset=%llu, count=%u",
                   (unsigned long long) call->offset, call->count);

    /* Validate request */
    evpl_test_abort_if(call->offset != 0, "offset mismatch");
    evpl_test_abort_if(call->count != READ_SIZE, "count mismatch");

    /* Allocate iovec for response data */
    evpl_iovec_alloc(evpl, READ_SIZE, 1, 1, 0, &iov);
    memcpy(iov.data, test_data, READ_SIZE);
    iov.length = READ_SIZE;

    /* Prepare reply with test data */
    reply.count = READ_SIZE;
    reply.eof   = 1;
    xdr_set_ref(&reply, data, &iov, 1, READ_SIZE);

    /* Send reply */
    rc = prog->send_reply_READ(evpl, NULL, &reply, encoding);

    if (unlikely(rc)) {
        evpl_test_error("Failed to send READ reply: %d", rc);
        exit(1);
    }

    evpl_test_info("Server sent READ reply: count=%u", reply.count);
} /* server_recv_read */

/* Server-side: Handle WRITE request */
void
server_recv_write(
    struct evpl               *evpl,
    struct evpl_rpc2_conn     *conn,
    struct evpl_rpc2_cred     *cred,
    struct WriteRequest       *call,
    struct evpl_rpc2_encoding *encoding,
    void                      *private_data)
{
    struct test_state   *state = private_data;
    struct RDMA_DDP_V1  *prog  = state->prog;
    struct WriteResponse reply;
    int                  rc, i;

    evpl_test_info("Server received WRITE request: offset=%llu, count=%u, data_len=%u",
                   (unsigned long long) call->offset, call->count,
                   call->data.length);

    /* Validate request */
    evpl_test_abort_if(call->offset != 0, "offset mismatch");
    evpl_test_abort_if(call->count != WRITE_SIZE, "count mismatch");
    evpl_test_abort_if(call->data.length != WRITE_SIZE, "data length mismatch");
    evpl_test_abort_if(call->data.niov != 1, "niov mismatch");

    /* Verify the data */
    rc = verify_data(xdr_iovec_data(&call->data.iov[0]), 0, WRITE_SIZE);
    evpl_test_abort_if(rc != 0, "data verification failed");

    /*
     * Take ownership of data iovecs and release them.
     * In RDMA mode, this transfers ownership from read_chunk.
     * In TCP mode, the iovecs were already cloned for us.
     */
    evpl_rpc2_encoding_take_read_chunk(encoding, NULL, NULL);
    for (i = 0; i < call->data.niov; i++) {
        evpl_iovec_release(evpl, &call->data.iov[i]);
    }

    /* Prepare reply */
    reply.count     = WRITE_SIZE;
    reply.committed = 1;

    /* Send reply */
    rc = prog->send_reply_WRITE(evpl, NULL, &reply, encoding);

    if (unlikely(rc)) {
        evpl_test_error("Failed to send WRITE reply: %d", rc);
        exit(1);
    }

    evpl_test_info("Server sent WRITE reply: count=%u", reply.count);
} /* server_recv_write */

/* Server-side: Handle REDUCE request */
void
server_recv_reduce(
    struct evpl               *evpl,
    struct evpl_rpc2_conn     *conn,
    struct evpl_rpc2_cred     *cred,
    struct ReduceRequest      *call,
    struct evpl_rpc2_encoding *encoding,
    void                      *private_data)
{
    struct test_state    *state = private_data;
    struct RDMA_DDP_V1   *prog  = state->prog;
    struct ReduceResponse reply;
    int                   rc;

    evpl_test_info("Server received REDUCE request: response_size=%u",
                   call->response_size);

    /* Validate request */
    evpl_test_abort_if(call->response_size != REDUCE_SIZE, "response_size mismatch");

    /* Prepare large reply to trigger reply chunk - use regular opaque */
    reply.data.data = test_data;
    reply.data.len  = REDUCE_SIZE;

    /* Send reply */
    rc = prog->send_reply_REDUCE(evpl, NULL, &reply, encoding);

    if (unlikely(rc)) {
        evpl_test_error("Failed to send REDUCE reply: %d", rc);
        exit(1);
    }

    evpl_test_info("Server sent REDUCE reply: data_len=%u", REDUCE_SIZE);
} /* server_recv_reduce */

/* Client-side: Handle READ reply */
void
client_recv_reply_read(
    struct evpl                 *evpl,
    const struct evpl_rpc2_verf *verf,
    struct ReadResponse         *reply,
    int                          status,
    void                        *callback_private_data)
{
    struct test_state *state = callback_private_data;
    int                rc, i;

    evpl_test_info("Client received READ reply: status=%d, count=%u, eof=%d, data_len=%u",
                   status, reply->count, reply->eof, reply->data.length);

    /* Validate reply */
    evpl_test_abort_if(status != 0, "status mismatch");
    evpl_test_abort_if(reply->count != READ_SIZE, "count mismatch");
    evpl_test_abort_if(reply->eof != 1, "eof mismatch");
    evpl_test_abort_if(reply->data.length != READ_SIZE, "data length mismatch");
    evpl_test_abort_if(reply->data.niov != 1, "niov mismatch");

    /* Verify the data */
    rc = verify_data(xdr_iovec_data(&reply->data.iov[0]), 0, READ_SIZE);
    evpl_test_abort_if(rc != 0, "data verification failed");

    /* Release the iovecs */
    for (i = 0; i < reply->data.niov; i++) {
        evpl_iovec_release(evpl, &reply->data.iov[i]);
    }

    state->read_done = 1;
    evpl_test_info("READ test PASSED!");

    /* Check if all tests complete */
    if (state->read_done && state->write_done && state->reduce_done) {
        state->test_complete = 1;
        state->test_passed   = 1;
    }
} /* client_recv_reply_read */

/* Client-side: Handle WRITE reply */
void
client_recv_reply_write(
    struct evpl                 *evpl,
    const struct evpl_rpc2_verf *verf,
    struct WriteResponse        *reply,
    int                          status,
    void                        *callback_private_data)
{
    struct test_state *state = callback_private_data;

    evpl_test_info("Client received WRITE reply: status=%d, count=%u, committed=%d",
                   status, reply->count, reply->committed);

    /* Validate reply */
    evpl_test_abort_if(status != 0, "status mismatch");
    evpl_test_abort_if(reply->count != WRITE_SIZE, "count mismatch");
    evpl_test_abort_if(reply->committed != 1, "committed mismatch");

    state->write_done = 1;
    evpl_test_info("WRITE test PASSED!");

    /* Check if all tests complete */
    if (state->read_done && state->write_done && state->reduce_done) {
        state->test_complete = 1;
        state->test_passed   = 1;
    }
} /* client_recv_reply_write */

/* Client-side: Handle REDUCE reply */
void
client_recv_reply_reduce(
    struct evpl                 *evpl,
    const struct evpl_rpc2_verf *verf,
    struct ReduceResponse       *reply,
    int                          status,
    void                        *callback_private_data)
{
    struct test_state *state = callback_private_data;
    int                rc;

    evpl_test_info("Client received REDUCE reply: status=%d, data_len=%u",
                   status, reply->data.len);

    /* Validate reply */
    evpl_test_abort_if(status != 0, "status mismatch");
    evpl_test_abort_if(reply->data.len != REDUCE_SIZE, "data length mismatch");

    /* Verify the data - regular opaque uses .data and .len */
    rc = verify_data(reply->data.data, 0, REDUCE_SIZE);
    evpl_test_abort_if(rc != 0, "data verification failed");

    /* No iovec release needed - regular opaque is managed by RPC2 */

    state->reduce_done = 1;
    evpl_test_info("REDUCE test PASSED!");

    /* Check if all tests complete */
    if (state->read_done && state->write_done && state->reduce_done) {
        state->test_complete = 1;
        state->test_passed   = 1;
    }
} /* client_recv_reply_reduce */

/* Client-side: Handle READ reply for the read_into (armed write-chunk) test.
 * The data must have been RDMA-written straight into our armed destination
 * buffer -- so reply->data.iov[0] must reference that exact buffer (zero copy),
 * not an internally allocated one. */
void
client_recv_reply_read_into(
    struct evpl                 *evpl,
    const struct evpl_rpc2_verf *verf,
    struct ReadResponse         *reply,
    int                          status,
    void                        *callback_private_data)
{
    evpl_test_info("Client received READ_INTO reply: status=%d, count=%u, niov=%d",
                   status, reply->count, reply->data.niov);

    evpl_test_abort_if(status != 0, "read_into status mismatch");
    evpl_test_abort_if(reply->count != READ_SIZE, "read_into count mismatch");
    evpl_test_abort_if(reply->data.niov != 1, "read_into niov mismatch");

    /* Zero-copy: the reply data references our armed buffer, not a fresh one. */
    evpl_test_abort_if(xdr_iovec_data(&reply->data.iov[0]) != read_into_dest.data,
                       "read_into did not land in the caller's buffer");

    /* And the bytes actually arrived there. */
    evpl_test_abort_if(verify_data(read_into_dest.data, 0, READ_SIZE) != 0,
                       "read_into data verification failed");

    read_into_done = 1;
    evpl_test_info("READ_INTO test PASSED!");
} /* client_recv_reply_read_into */

static void
usage(const char *prog_name)
{
    fprintf(stderr, "Usage: %s [-r protocol] [-p port]\n", prog_name);
    fprintf(stderr, "  -r protocol  Protocol to use (default: STREAM_SOCKET_TCP)\n");
    fprintf(stderr, "  -p port      Port to use (default: 8002)\n");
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
    struct RDMA_DDP_V1        prog;
    struct ReadRequest        read_req;
    struct WriteRequest       write_req;
    struct ReduceRequest      reduce_req;
    struct evpl_rpc2_program *programs[1];
    struct test_state         state = { 0 };
    xdr_iovec                 write_req_iov;
    int                       opt, rc;

    /* Initialize evpl first, before any evpl functions are called */
    test_evpl_config();

    /* Parse command line arguments */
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

    /* Initialize test data */
    init_test_data();

    evpl = evpl_create(NULL);

    /* Initialize server program */
    RDMA_DDP_V1_init(&prog);
    prog.recv_call_READ   = server_recv_read;
    prog.recv_call_WRITE  = server_recv_write;
    prog.recv_call_REDUCE = server_recv_reduce;
    programs[0]           = &prog.rpc2;
    state.prog            = &prog;

    /* Create RPC2 server */
    server = evpl_rpc2_server_init(programs, 1);

    /* Create endpoint */
    endpoint = evpl_endpoint_create(test_address(proto, "127.0.0.1", argv[0]), port);

    /* Start listening */
    evpl_rpc2_server_start(server, proto, endpoint);

    evpl_test_info("Server listening on port %d with protocol %d", port, proto);

    thread = evpl_rpc2_thread_init(evpl, programs, 1, NULL, NULL);

    /* Attach server to this thread */
    evpl_rpc2_server_attach(thread, server, &state);

    /* Connect to server */
    conn = evpl_rpc2_client_connect(thread, proto, endpoint, NULL, 0, NULL);

    if (!conn) {
        evpl_test_error("Failed to create RPC2 client");
        evpl_destroy(evpl);
        return -1;
    }

    evpl_test_info("Client connected to server");

    /* Test 1: READ operation - uses reply chunk for DDP */
    evpl_test_info("Client sending READ request");
    read_req.offset = 0;
    read_req.count  = READ_SIZE;
    /* Enable DDP: ddp=1, no write chunk, reply chunk of READ_SIZE */
    prog.send_call_READ(&prog.rpc2, evpl, conn, NULL, &read_req, 1, 0, NULL, 0,
                        READ_SIZE + REPLY_CHUNK_SLACK,
                        client_recv_reply_read, &state);

    /* Test 2: WRITE operation - uses write chunk for DDP */
    evpl_test_info("Client sending WRITE request");
    write_req.offset = 0;
    write_req.count  = WRITE_SIZE;
    /* Allocate iovec for write data */
    evpl_iovec_alloc(evpl, WRITE_SIZE, 1, 1, 0, &write_req_iov);
    memcpy(write_req_iov.data, test_data, WRITE_SIZE);
    write_req_iov.length = WRITE_SIZE;
    xdr_set_ref(&write_req, data, &write_req_iov, 1, WRITE_SIZE);
    /* Enable DDP: ddp=1, no write chunk (write_chunk is for READ), no reply chunk */
    prog.send_call_WRITE(&prog.rpc2, evpl, conn, NULL, &write_req, 1, 0, NULL, 0, 0,
                         client_recv_reply_write, &state);

    /* Test 3: REDUCE operation - large reply to trigger reply chunk */
    evpl_test_info("Client sending REDUCE request");
    reduce_req.response_size = REDUCE_SIZE;
    /* Enable DDP: ddp=1, no write chunk, reply chunk of REDUCE_SIZE */
    prog.send_call_REDUCE(&prog.rpc2, evpl, conn, NULL, &reduce_req, 1, 0, NULL, 0,
                          REDUCE_SIZE + REPLY_CHUNK_SLACK,
                          client_recv_reply_reduce, &state);

    /* Wait for all replies */
    while (!state.test_complete) {
        evpl_continue(evpl);
    }

    /* Test 4 (RDMA only): READ_INTO -- pass a caller-owned buffer as the RDMA
     * write-chunk destination so the server RDMA-writes the reply data straight
     * into it (zero copy).  Over TCP there is no write chunk (data arrives
     * inline), so this path only applies to RDMA. */
    if (conn->rdma) {
        struct ReadRequest read_into_req;

        evpl_iovec_alloc(evpl, READ_SIZE, 1, 1, 0, &read_into_dest);
        memset(read_into_dest.data, 0, READ_SIZE);

        read_into_req.offset = 0;
        read_into_req.count  = READ_SIZE;

        /* ddp=0, max_rdma_write_chunk=READ_SIZE, write_chunk_iov=our buffer */
        prog.send_call_READ(&prog.rpc2, evpl, conn, NULL, &read_into_req, 0, READ_SIZE,
                            &read_into_dest, 1, 0,
                            client_recv_reply_read_into, &state);

        while (!read_into_done) {
            evpl_continue(evpl);
        }

        evpl_iovec_release(evpl, &read_into_dest);

        /* Regression guard: issue a normal READ right after the write-chunk
        * exchange.  The server's write-chunk reply involves a mid-receive ack
        * (OP_WRITE_REPLY) on each side; if that ack is mis-framed against the
        * following request the stream desyncs.  This must still succeed. */
        state.read_done = 0;
        read_req.offset = 0;
        read_req.count  = READ_SIZE;
        prog.send_call_READ(&prog.rpc2, evpl, conn, NULL, &read_req, 1, 0, NULL, 0,
                            READ_SIZE + REPLY_CHUNK_SLACK,
                            client_recv_reply_read, &state);
        while (!state.read_done) {
            evpl_continue(evpl);
        }
    }

    /* Cleanup */
    evpl_rpc2_server_stop(server);
    evpl_rpc2_client_disconnect(thread, conn);
    evpl_rpc2_server_detach(thread, server);
    evpl_rpc2_thread_destroy(thread, 5000);
    evpl_rpc2_server_destroy(server);
    /* Both TCP and RDMA modes now move iovecs (transferring ownership),
     * so caller does NOT need to release write_req_iov.
     */
    evpl_destroy(evpl);

    if (state.test_passed) {
        printf("Test PASSED\n");
        return 0;
    } else {
        printf("Test FAILED\n");
        return 1;
    }
} /* main */
