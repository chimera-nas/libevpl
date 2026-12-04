// SPDX-FileCopyrightText: 2026 Ben Jarvis
//
// SPDX-License-Identifier: LGPL-2.1-only

#include "core/os.h"
/*
 * A connection that disconnects with server requests still held is CLOSING,
 * not freed: the requests keep pointing at it until the last one ends.
 *
 * Phase 1, a forechannel (listener-side) connection.  Four requests are held;
 * the connection is closed; a second client then connects and holds a request of
 * its own; the four are ended late, out of order, two by reply and two by
 * discard, and the last to end is a reply.  The dead connection is closed from
 * its server side, so that its server bind is the one the next accepted
 * connection receives (the test checks it).  Asserted:
 *
 *   1. Each request ends exactly once (the request-end hook), and not before
 *      the test ends it, so the disconnect itself ends nothing.
 *   2. A reply on the CLOSING connection is dropped.  Its bind now belongs to
 *      the second client's connection, so a leaked reply would reach that
 *      client, whose own held request has the same xid as the first held
 *      request of the dead connection.
 *   3. Run under AddressSanitizer: the CLOSING connection is still allocated
 *      while any request is outstanding (ending the last one reads it), and is
 *      freed after the last (LeakSanitizer).
 *
 * Phase 2, a backchannel.  The listener's connection calls the client over the
 * same socket; the client connection carries a server program, so the calls
 * arrive there as server requests.  The client connection is then
 * disconnected with two held, and they end late.  A client connection that
 * carries a server program must follow the same lifecycle.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include "tests/test_options.h"
#else  /* ifdef _WIN32 */
#include <getopt.h>
#endif /* ifdef _WIN32 */

#include "server_conn_closing_xdr.h"
#include "lifecycle_harness.h"

static enum evpl_protocol_id proto = EVPL_STREAM_SOCKET_TCP;
static int                   port  = 8000;

#define N_FORE 4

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
    struct lc_fixture      f;
    struct lc_state        state = { 0 };
    struct lc_call         calls[LC_MAX_HELD], on_new;
    struct evpl_rpc2_conn *conn, *fresh, *server_conn, *server_dead;
    struct evpl_rpc2_conn *server_fresh;
    struct evpl_bind      *dead_bind;
    /* The first call on the dead connection (slot 0) is answered by a reply
     * and shares its xid with the second client's call; the last to end is a
     * reply too. */
    int                    order[N_FORE]   = { 2, 3, 0, 1 };
    int                    discard[N_FORE] = { 1, 1, 0, 0 };
    int                    opt, rc, i;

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

    lc_setup(&f, &state, proto, port, argv[0]);

    /* ---- Phase 1: a forechannel connection ---- */

    conn      = lc_connect_pair(&f, &state, proto, 0, &server_dead);
    dead_bind = server_dead->bind;

    for (i = 0; i < N_FORE; i++) {
        lc_send_greet(f.evpl, &f.fore, conn, 10 + i, &calls[i]);
    }
    lc_wait_until(&f, &state.nheld, N_FORE, 5000, "the four held calls");

    /* Close from the server side: its bind is released first, the client's
     * last, so the next connection's server end gets the dead server bind. */
    evpl_rpc2_client_disconnect(f.thread, server_dead);
    lc_wait_until(&f, &state.server_disconnects, 1, 5000,
                  "the server side disconnect");
    lc_wait_until(&f, &state.client_disconnects, 1, 5000,
                  "the client side disconnect");
    for (i = 0; i < N_FORE; i++) {
        lc_wait_until(&f, &calls[i].done, 1, 5000, "a client call to complete");
    }

    for (i = 0; i < N_FORE; i++) {
        evpl_test_abort_if(calls[i].status == 0,
                           "client call %d got a reply to a call nobody answered",
                           i);
        evpl_test_abort_if(state.held[i].ends != 0,
                           "the disconnect ended held request %d", i);
        evpl_test_abort_if(state.held[i].back,
                           "held request %d is marked as a backchannel request",
                           i);
    }

    /* A second client connects and holds a request.  Its first call has the
     * same xid as the dead connection's first call. */
    fresh = lc_connect_pair(&f, &state, proto, 0, &server_fresh);

    /* The test only means something if the dead connection's server bind was
     * recycled as the server end of this one. */
    evpl_test_abort_if(server_fresh->bind != dead_bind,
                       "the dead connection's server bind was not reused by "
                       "the second connection (%p vs %p)",
                       (void *) dead_bind, (void *) server_fresh->bind);

    /* Closing a CLOSING connection does nothing: its bind is the second
     * connection's now, and closing it would drop that connection. */
    evpl_rpc2_client_disconnect(f.thread, server_dead);

    lc_send_greet(f.evpl, &f.fore, fresh, 500, &on_new);
    lc_wait_until(&f, &state.nheld, N_FORE + 1, 5000,
                  "the second client's held call");

    /* End the dead connection's requests late, out of order. */
    for (i = 0; i < N_FORE; i++) {
        int slot = order[i];

        lc_release(f.evpl, &state, slot, discard[i]);
        evpl_test_abort_if(state.held[slot].ends != 1,
                           "request %d ended %d times after its release, "
                           "expected once", slot, state.held[slot].ends);
    }

    /* Let any stray reply reach the second client. */
    lc_settle(&f, 10);
    evpl_test_abort_if(on_new.done,
                       "a late reply from the dead connection leaked through "
                       "its recycled bind to the second client (status %d, "
                       "id %u)", on_new.status, on_new.reply_id);

    /* The second client is served normally. */
    lc_release(f.evpl, &state, N_FORE, 0);
    lc_wait_until(&f, &on_new.done, 1, 5000, "the second client's reply");
    evpl_test_abort_if(on_new.status != 0 || on_new.reply_id != 500,
                       "the second client got status %d id %u, expected 0 "
                       "and 500", on_new.status, on_new.reply_id);

    evpl_rpc2_client_disconnect(f.thread, fresh);
    lc_wait_until(&f, &state.server_disconnects, 2, 5000,
                  "the second connection's server side disconnect");
    lc_wait_until(&f, &state.client_disconnects, 2, 5000,
                  "the second connection's client side disconnect");

    /* ---- Phase 2: a client connection that carries a server program ---- */

    lc_reset(&state);

    conn = lc_connect_pair(&f, &state, proto, 1, &server_conn);

    /* The listener's side of the connection calls the client. */
    lc_send_greet(f.evpl, &f.fore, server_conn, 20, &calls[0]);
    lc_send_greet(f.evpl, &f.fore, server_conn, 21, &calls[1]);
    lc_wait_until(&f, &state.nheld, 2, 5000, "backchannel calls to be held");
    evpl_test_abort_if(!state.held[0].back || !state.held[1].back,
                       "the calls did not arrive as server requests on the "
                       "client connection");

    evpl_rpc2_client_disconnect(f.thread, conn);
    lc_wait_until(&f, &calls[0].done, 1, 5000, "backchannel call 0");
    lc_wait_until(&f, &calls[1].done, 1, 5000, "backchannel call 1");
    lc_wait_until(&f, &state.client_disconnects, 1, 5000,
                  "the client side disconnect");
    evpl_test_abort_if(state.held[0].ends != 0 || state.held[1].ends != 0,
                       "the disconnect ended a held backchannel request");

    lc_release(f.evpl, &state, 1, 1);
    evpl_test_abort_if(state.held[1].ends != 1 || state.held[0].ends != 0,
                       "backchannel ends after the first release: %d %d",
                       state.held[0].ends, state.held[1].ends);
    lc_release(f.evpl, &state, 0, 0);
    evpl_test_abort_if(state.held[0].ends != 1 || state.held[1].ends != 1,
                       "backchannel ends after the second release: %d %d",
                       state.held[0].ends, state.held[1].ends);

    evpl_rpc2_server_stop(f.server);
    evpl_rpc2_server_detach(f.thread, f.server);
    evpl_rpc2_thread_destroy(f.thread, 5000);
    evpl_rpc2_server_destroy(f.server);
    evpl_destroy(f.evpl);

    printf("Test PASSED\n");
    return 0;
} /* main */
