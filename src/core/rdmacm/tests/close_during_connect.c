// SPDX-FileCopyrightText: 2026 Ben Jarvis
//
// SPDX-License-Identifier: LGPL-2.1-only

#include "core/os.h"
/*
 * The application closes an RDMA CM client bind after the server has accepted
 * the connection but before the client has handled the ESTABLISHED event.
 * That is the branch of evpl_rdmacm_event_callback that sees ESTABLISHED on a
 * bind that is already closing: it must not report CONNECTED, and it takes the
 * connection down so that the peer is not left half-open.
 *
 * The test arranges the order itself.  It pumps only the client until its
 * connect request is out, then only the server until the server reports
 * CONNECTED, so the client's ESTABLISHED is waiting on its CM channel.  It
 * queues RDMA operations on the client bind, which is not connected yet, and
 * closes it, then pumps both.  Both ends must report DISCONNECTED, the client
 * must never have reported CONNECTED, and every queued operation must complete
 * once, with ECONNRESET, before the client's DISCONNECTED.
 *
 * Whether the connect request was out in time depends on timing, as does the
 * client handling ESTABLISHED early; either makes an attempt prove nothing,
 * so main retries up to MAX_ATTEMPTS times until an attempt exercised the
 * branch.  This test needs a working RDMA CM device (soft-RoCE is enough) and
 * runs in the RDMA lane.  It reads the address from EVPL_TEST_RDMA_IP.
 *
 * Optional argument: the port to use (default 8029).
 */

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "evpl/evpl.h"
#include "core/test_log.h"

#define REGION_SIZE  (64 * 1024)
#define NUM_READS    4
#define NUM_WRITES   4
#define NUM_OPS      (NUM_READS + NUM_WRITES)
#define MAX_ATTEMPTS 20

struct operation {
    int called;
    int status;
    int after_disconnect;
};

static struct evpl      *client, *server;
static struct evpl_bind *client_bind, *server_bind;
static struct operation  operations[NUM_OPS];
static int               server_connected, client_connected;
static int               server_disconnected, client_disconnected;

static void
completed(
    int   status,
    void *arg)
{
    struct operation *operation = arg;

    evpl_test_abort_if(operation->called++, "operation %d completed twice",
                       (int) (operation - operations));
    operation->status           = status;
    operation->after_disconnect = client_disconnected;
} /* completed */

static void
notify(
    struct evpl        *evpl,
    struct evpl_bind   *bind,
    struct evpl_notify *event,
    void               *arg)
{
    (void) bind;
    (void) arg;

    if (event->notify_type == EVPL_NOTIFY_CONNECTED) {
        if (evpl == client) {
            client_connected++;
        } else {
            server_connected++;
        }
    } else if (event->notify_type == EVPL_NOTIFY_DISCONNECTED) {
        if (evpl == client) {
            client_disconnected = 1;
            client_bind         = NULL;
        } else {
            server_disconnected = 1;
            server_bind         = NULL;
        }
    }
} /* notify */

static void
accepted(
    struct evpl             *evpl,
    struct evpl_bind        *bind,
    evpl_notify_callback_t  *callback,
    evpl_segment_callback_t *segment,
    void                   **private_data,
    void                    *arg)
{
    (void) evpl;
    (void) arg;

    server_bind   = bind;
    *callback     = notify;
    *segment      = NULL;
    *private_data = NULL;
} /* accepted */

static struct evpl *
loop(void)
{
    struct evpl_thread_config *config = evpl_thread_config_init();

    evpl_thread_config_set_wait_ms(config, 0);
    return evpl_create(config);
} /* loop */

/* Returns 1 if the close landed on a connection the server had accepted and
 * the client had not yet established, 0 if the timing missed. */
static int
run(
    const char *address,
    int         port)
{
    struct evpl_listener         *listener;
    struct evpl_listener_binding *binding;
    struct evpl_endpoint         *endpoint;
    struct evpl_iovec             local, remote, iov, spare;
    uint32_t                      key   = 0;
    uint64_t                      raddr = 0;
    int                           i, n, exercised;

    server_connected    = client_connected = 0;
    server_disconnected = client_disconnected = 0;
    memset(operations, 0, sizeof(operations));

    client   = loop();
    server   = loop();
    listener = evpl_listener_create();
    endpoint = evpl_endpoint_create(address, port);
    binding  = evpl_listener_attach(server, listener, accepted, NULL);
    evpl_test_abort_if(evpl_listen(listener, EVPL_DATAGRAM_RDMACM_RC, endpoint),
                       "listen failed");

    evpl_test_abort_if(evpl_iovec_alloc(client, REGION_SIZE, 1, 1, 0, &local) != 1 ||
                       evpl_iovec_alloc(server, REGION_SIZE, 1, 1, 0, &remote) != 1,
                       "allocation failed");
    /* The allocator keeps a reference on its current buffer, which local
     * fills.  A further allocation makes it retire that buffer, so only the
     * test's own reference remains on local's. */
    evpl_test_abort_if(evpl_iovec_alloc(client, 1, 1, 1, 0, &spare) != 1,
                       "allocation failed");
    evpl_iovec_release(client, &spare);
    evpl_test_abort_if(evpl_iovec_get_ref(&local)->refcnt != 1,
                       "local buffer has %u references before the run",
                       evpl_iovec_get_ref(&local)->refcnt);

    client_bind = evpl_connect(client, EVPL_DATAGRAM_RDMACM_RC, NULL, endpoint,
                               notify, NULL, NULL);
    evpl_test_abort_if(!client_bind, "connect failed");

    /* Only the client: it resolves the address and route and sends its
     * connect request.  Nothing here can establish the connection, because
     * the server is not pumped. */
    for (n = 0; n < 200; n++) {
        evpl_continue(client);
        evpl_sleep_us(1000);
    }

    /* Only the server: it accepts the request, which queues the client's
     * ESTABLISHED.  On soft-RoCE the server does not report CONNECTED until
     * the client has run, so this waits for the accept (server_bind) instead;
     * the client is not pumped, so its ESTABLISHED stays waiting. */
    for (n = 0; n < 2000 && !server_bind; n++) {
        evpl_continue(server);
        evpl_sleep_us(1000);
    }

    evpl_test_info("before the close: server_connected=%d client_connected=%d",
                   (int) server_connected, (int) client_connected);

    /* The branch under test is reached only if the client's ESTABLISHED is
     * still waiting when the close is queued.  A mutant that removes the
     * branch makes the client report CONNECTED for the closed bind, which the
     * checks below catch. */
    for (n = 0; n < 20; n++) {
        evpl_continue(server);
        evpl_sleep_us(1000);
    }
    exercised = server_bind && !client_connected;

    if (exercised) {
        evpl_rdma_get_address(server, server_bind, &remote, &key, &raddr);

        for (i = 0; i < NUM_OPS; i++) {
            evpl_iovec_clone(&iov, &local);
            if (i < NUM_READS) {
                evpl_rdma_read(client, client_bind, key, raddr, &iov, 1,
                               completed, &operations[i]);
            } else {
                evpl_rdma_write(client, client_bind, key, raddr, &iov, 1, 0,
                                completed, &operations[i]);
            }
            evpl_iovec_release(client, &iov);
        }
    }

    /* The flag is set at once; the client has not seen ESTABLISHED yet. */
    evpl_close(client, client_bind);

    for (n = 0; n < 10000 && !(client_disconnected && (server_disconnected || !exercised)); n++) {
        evpl_continue(client);
        evpl_continue(server);
        evpl_sleep_us(1000);
    }
    evpl_test_abort_if(!client_disconnected, "the client never reported DISCONNECTED");
    evpl_test_abort_if(exercised && !server_disconnected,
                       "the server was left connected: the peer is half-open");

    for (n = 0; n < 32; n++) {
        evpl_continue(client);
        evpl_continue(server);
    }

    if (exercised) {
        /* Only if ESTABLISHED was still waiting when the close was queued is
         * this the branch under test; the client was never connected. */
        evpl_test_abort_if(client_connected,
                           "the client reported CONNECTED for a bind it had closed");

        for (i = 0; i < NUM_OPS; i++) {
            evpl_test_abort_if(operations[i].called != 1,
                               "operation %d completed %d times, expected once",
                               i, operations[i].called);
            evpl_test_abort_if(operations[i].after_disconnect,
                               "operation %d completed after DISCONNECTED", i);
            evpl_test_abort_if(operations[i].status != ECONNRESET,
                               "operation %d completed with %d, expected ECONNRESET",
                               i, operations[i].status);
        }

        evpl_test_abort_if(evpl_iovec_get_ref(&local)->refcnt != 1,
                           "the library kept references to the operations' buffers");
    }

    evpl_listener_detach(server, binding);
    evpl_listener_destroy(listener);
    evpl_endpoint_close(endpoint);
    evpl_iovec_release(client, &local);
    evpl_iovec_release(server, &remote);
    evpl_destroy(client);
    evpl_destroy(server);
    client = server = NULL;

    return exercised;
} /* run */

int
main(
    int   argc,
    char *argv[])
{
    struct evpl_global_config *config  = evpl_global_config_init();
    const char                *address = getenv("EVPL_TEST_RDMA_IP");
    int                        port    = argc > 1 ? atoi(argv[1]) : 8029;
    int                        attempt;

    evpl_test_abort_if(!address, "RDMA test address is required");
    evpl_global_config_set_buffer_size(config, REGION_SIZE);
    /* Registration pins the whole slab; keep it within the Soft-RoCE guest. */
    evpl_global_config_set_slab_size(config, 64 * 1024 * 1024);
    evpl_global_config_set_rdmacm_srq_size(config, 256);
    evpl_init(config);

    for (attempt = 1; attempt <= MAX_ATTEMPTS; attempt++) {
        if (run(address, port)) {
            break;
        }
    }
    evpl_test_abort_if(attempt > MAX_ATTEMPTS,
                       "the close never landed between the server's accept and "
                       "the client's ESTABLISHED in %d attempts", MAX_ATTEMPTS);
    evpl_test_info("closed during connect: exercised on attempt %d", attempt);

    printf("Test PASSED\n");
    return 0;
} /* main */
