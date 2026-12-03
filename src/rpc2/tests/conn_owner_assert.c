// SPDX-FileCopyrightText: 2026 Ben Jarvis
//
// SPDX-License-Identifier: LGPL-2.1-only

#include "core/os.h"
/*
 * The rpc2 APIs that act on a connection or a request abort, in every build,
 * when they are called from a thread other than the connection's owner, and
 * the message names the API.  Each mode calls one API from a second thread;
 * ctest passes the test when the abort message appears
 * (PASS_REGULAR_EXPRESSION) and fails it on "FAIL:" or "no abort"
 * (FAIL_REGULAR_EXPRESSION), which means the call was accepted.  The thirteen
 * thread modes are the thirteen asserted APIs that a fixture without a GSS
 * initiator can reach; evpl_rpc2_gss_client_destroy needs an established
 * client context and is asserted without a mode here.  evpl_rpc2_client_connect,
 * evpl_rpc2_server_attach, evpl_rpc2_server_detach, evpl_rpc2_thread_destroy
 * and the two address getters are owner-thread-only too, but unchecked.
 *
 * The two wrong_evpl modes run on the owner thread and pass a second evpl to
 * a reply and to a discard: the other half of the check.
 *
 * The second thread passes the owner's evpl, so the comparison of evpl
 * pointers that discard used to make could not catch it: only a comparison of
 * threads does.  The test runs in Debug and Release builds; a check compiled
 * out of Release fails the Release run.
 */

#include <getopt.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "conn_owner_assert_xdr.h"
#include "evpl/evpl_rpc2_gss.h"
#include "lifecycle_harness.h"
#include "lifecycle_death.h"

static enum evpl_protocol_id  proto = EVPL_STREAM_SOCKET_TCP;
static int                    port  = 8000;
static const char            *mode  = "";
static const char            *argv0;

static struct lc_fixture      fixture;
static struct lc_state        state;
static struct lc_call         held_call;

static struct evpl_rpc2_conn *client_conn;

/* The visitor is never reached: the owner assertion aborts first. */
static int
never_visit(
    const struct evpl_rpc2_connection_info *info,
    void                                   *private_data)
{
    (void) info;
    (void) private_data;
    return 0;
} /* never_visit */

static void
never_gss_ready(
    struct evpl_rpc2_gss_client *client,
    int                          status,
    void                        *private_data)
{
    (void) client;
    (void) status;
    (void) private_data;
} /* never_gss_ready */

static void *
other_thread(void *arg)
{
    struct evpl_iovec dummy;
    int               truncated;

    (void) arg;
    memset(&dummy, 0, sizeof(dummy));

    if (!strcmp(mode, "send_reply")) {
        evpl_rpc2_send_reply_dispatch(fixture.evpl, state.held[0].encoding,
                                      NULL, &dummy, 0, 0);
    } else if (!strcmp(mode, "discard")) {
        evpl_rpc2_discard_request(fixture.evpl, state.held[0].encoding);
    } else if (!strcmp(mode, "call")) {
        evpl_rpc2_call(fixture.evpl, &fixture.fore.rpc2, client_conn, NULL, 1,
                       NULL, 0, 0, NULL, 0, NULL, 0, 0, NULL, NULL);
    } else if (!strcmp(mode, "client_disconnect")) {
        evpl_rpc2_client_disconnect(fixture.thread, client_conn);
    } else if (!strcmp(mode, "get_private_data")) {
        (void) evpl_rpc2_conn_get_private_data(client_conn);
    } else if (!strcmp(mode, "set_private_data")) {
        evpl_rpc2_conn_set_private_data(client_conn, NULL);
    } else if (!strcmp(mode, "get_next_xid")) {
        (void) evpl_rpc2_conn_get_next_xid(client_conn);
    } else if (!strcmp(mode, "set_next_xid")) {
        evpl_rpc2_conn_set_next_xid(client_conn, 1);
    } else if (!strcmp(mode, "gss_client_create")) {
        /* No provider: the owner assertion is the first statement of the
         * function, ahead of the provider check, so none is needed. */
        evpl_rpc2_gss_client_create(fixture.evpl, &fixture.fore.rpc2,
                                    client_conn, NULL, NULL, 0, NULL,
                                    never_gss_ready, NULL);
    } else if (!strcmp(mode, "visit_connections")) {
        (void) evpl_rpc2_visit_connections(fixture.thread, 1, never_visit, NULL,
                                           &truncated);
    } else if (!strcmp(mode, "server_connection_count")) {
        (void) evpl_rpc2_server_connection_count(fixture.thread, fixture.server);
    } else if (!strcmp(mode, "get_application_tag")) {
        (void) evpl_rpc2_conn_get_application_tag(client_conn);
    } else if (!strcmp(mode, "set_application_tag")) {
        evpl_rpc2_conn_set_application_tag(client_conn, 1);
    } else {
        fprintf(stderr, "unknown mode '%s'\n", mode);
        exit(2);
    }

    return NULL;
} /* other_thread */

static int
run(void)
{
    pthread_t         other;
    struct evpl      *second;
    struct evpl_iovec dummy;

    lc_setup(&fixture, &state, proto, port, argv0);

    client_conn = lc_connect(&fixture, &state, proto, 0);
    lc_send_greet(fixture.evpl, &fixture.fore, client_conn, 1, &held_call);
    lc_wait_until(&fixture, &state.nheld, 1, 5000, "the held call");

    if (!strncmp(mode, "wrong_evpl_", 11)) {
        /* Right thread, wrong evpl. */
        second = evpl_create(NULL);
        memset(&dummy, 0, sizeof(dummy));
        if (!strcmp(mode, "wrong_evpl_send_reply")) {
            evpl_rpc2_send_reply_dispatch(second, state.held[0].encoding,
                                          NULL, &dummy, 0, 0);
        } else if (!strcmp(mode, "wrong_evpl_discard")) {
            evpl_rpc2_discard_request(second, state.held[0].encoding);
        } else {
            fprintf(stderr, "unknown mode '%s'\n", mode);
            exit(2);
        }
        fprintf(stderr, "no abort\n");
        return 0;
    }

    pthread_create(&other, NULL, other_thread, NULL);
    pthread_join(other, NULL);

    fprintf(stderr, "no abort\n");
    return 0;
} /* run */

static void
usage(const char *prog_name)
{
    fprintf(stderr, "Usage: %s [-r protocol] [-p port] -m mode\n", prog_name);
    exit(1);
} /* usage */

int
main(
    int   argc,
    char *argv[])
{
    int opt, rc;

    argv0 = argv[0];

    test_evpl_config();

    while ((opt = getopt(argc, argv, "r:p:m:")) != -1) {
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
            case 'm':
                mode = optarg;
                break;
            default:
                usage(argv[0]);
        } /* switch */
    }

    if (!*mode) {
        usage(argv[0]);
    }

    return lc_expect_abort(run);
} /* main */
