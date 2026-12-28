// SPDX-FileCopyrightText: 2026 Ben Jarvis
//
// SPDX-License-Identifier: LGPL-2.1-only

#include "core/os.h"
/*
 * Client-side RPCSEC_GSS: establish a context and make a call under it.
 *
 * Everything else in this suite exercises the acceptor -- the conformance
 * driver hand-builds GSS calls on a raw socket precisely because rpc2 could
 * not make them.  This drives the initiator instead, through the ordinary
 * generated client stub, so what it proves is that a caller can ask for
 * RPCSEC_GSS and have the library do the rest: the NULLPROC handshake, the
 * credential and sequence number on every call, and the verifier binding them
 * to the message.
 *
 * Both ends run in this process over the same evpl, which is what makes the
 * test hermetic: the acceptor is libevpl's own, the mechanism is real MIT
 * Kerberos with a ticket minted in-process (see krb5_local.c), and no KDC,
 * realm or keytab file exists anywhere.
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
#include "hello_world_xdr.h"

static enum evpl_protocol_id proto = EVPL_STREAM_SOCKET_TCP;
static int                   port  = 8000;
/* -o: the protocol of the second connection. */
static enum evpl_protocol_id other_proto = EVPL_STREAM_SOCKET_TCP;

struct test_state {
    struct HELLO_V1             *prog;
    struct evpl                 *evpl;
    struct evpl_rpc2_conn       *conn;
    struct evpl_rpc2_gss_client *gss;
    uint32_t                     service;
    int                          server_saw_gss;
    /* The principal the acceptor saw on the last call, so a driver holding
     * several identities can check that each call arrived as its own. */
    char                         last_principal[256];
    /* The acceptor name the server saw on the last call: the service
     * principal whose key accepted the context. */
    char                         last_acceptor[256];
    int                          complete;
    int                          passed;
    /* -x: the service cannot be carried on this transport, so creating the
     * context must fail, before anything is sent. */
    int                          expect_refusal;
    /* -x: the refusal had not been delivered when the create call returned. */
    int                          refusal_late;
    int                          after_destroy_fired;
    /* -o: the context is made on a second connection, of other_proto, and
     * then named in a call on the -r connection, which cannot carry its
     * service.  How that call was completed is kept here rather than on the
     * stack of the function that makes it, because a call that was queued
     * after all is completed at disconnect, long after that function. */
    int                          other;
    int                          refused_fired;
    int                          refused_status;
    /* -o: the unauthenticated call sent behind the refused one. */
    int                          marker_done;
    int                          marker_status;
    /* -o: the server whose connection the refused call would arrive on, and
     * how many messages that connection has received. */
    struct evpl_rpc2_server     *rdma_server;
    uint64_t                     rdma_rx_msgs;
    int                          status;
    /* When set, the server revokes this acceptor's contexts while it handles
     * the call, before it sends the reply. */
    const char                  *revoke_in_call;
};

/* The ids of the call that must not be sent and of the unauthenticated call
 * that follows it (-o), clear of the ones the other phases use. */
#define REFUSED_CALL_ID 60
#define MARKER_CALL_ID  61

/* The second connection of -o, and what was built on it. */
struct other_side {
    struct evpl_rpc2_server     *server;
    struct evpl_endpoint        *endpoint;
    struct evpl_rpc2_conn       *conn;
    struct evpl_rpc2_gss_client *gss;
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
    struct test_state *state = private_data;
    struct Hello       reply;

    /* -o: the marker is sent without a credential on purpose; all it is for
     * is to be the last message on its connection. */
    if (call->id == MARKER_CALL_ID) {
        reply.id = 100;
        xdr_set_str_static(&reply, greeting, "marker", strlen("marker"));

        evpl_test_abort_if(state->prog->send_reply_GREET(evpl, NULL, &reply,
                                                         encoding),
                           "server: failed to send reply");
        return;
    }

    /*
     * The point of the test: the acceptor must see an authenticated
     * RPCSEC_GSS caller, not AUTH_NONE.  A client that quietly fell back
     * would still get its echo, so checking the credential here is what makes
     * the difference observable.
     */
    if (cred && cred->flavor == EVPL_RPC2_AUTH_RPCSEC_GSS) {
        state->server_saw_gss = 1;
        snprintf(state->last_principal, sizeof(state->last_principal), "%s",
                 cred->gss.principal ? cred->gss.principal : "");
        snprintf(state->last_acceptor, sizeof(state->last_acceptor), "%s",
                 cred->gss.acceptor ? cred->gss.acceptor : "");
        evpl_test_info("server: call authenticated as '%s', service %u",
                       cred->gss.principal ? cred->gss.principal : "(none)",
                       cred->gss.service);
        evpl_test_abort_if(cred->gss.service != state->service,
                           "server saw service %u, client asked for %u",
                           cred->gss.service, state->service);
    } else {
        evpl_test_error("server: call was NOT RPCSEC_GSS (flavor %u)",
                        cred ? cred->flavor : 0);
    }

    if (state->revoke_in_call) {
        evpl_rpc2_gss_revoke_acceptor(state->revoke_in_call);
        state->revoke_in_call = NULL;
    }

    reply.id = 100;
    xdr_set_str_static(&reply, greeting, "sealed hello", strlen("sealed hello"));

    evpl_test_abort_if(state->prog->send_reply_GREET(evpl, NULL, &reply,
                                                     encoding),
                       "server: failed to send reply");
} /* server_recv_greet */

static void
client_recv_reply(
    struct evpl                 *evpl,
    const struct evpl_rpc2_verf *verf,
    struct Hello                *reply,
    int                          status,
    void                        *private_data)
{
    struct test_state *state = private_data;

    if (status) {
        evpl_test_error("client: call failed, status %d", status);
        state->complete = 1;
        return;
    }

    evpl_test_abort_if(reply->id != 100, "reply id %u", reply->id);

    state->passed = state->server_saw_gss &&
        strcmp(state->last_acceptor, "libevpl/localhost@TEST.LIBEVPL") == 0;

    if (state->server_saw_gss && !state->passed) {
        evpl_test_error("server reported acceptor '%s', expected "
                        "'libevpl/localhost@TEST.LIBEVPL'",
                        state->last_acceptor);
    }
    state->complete = 1;
} /* client_recv_reply */

/* As client_recv_reply, for the acceptor phase: the caller compares the
 * acceptor itself, since it differs per case. */
static void
client_recv_reply_any(
    struct evpl                 *evpl,
    const struct evpl_rpc2_verf *verf,
    struct Hello                *reply,
    int                          status,
    void                        *private_data)
{
    struct test_state *state = private_data;

    (void) evpl;
    (void) verf;
    (void) reply;

    if (status) {
        evpl_test_error("client: call failed, status %d", status);
    }
    state->complete = 1;
} /* client_recv_reply_any */

/* As client_recv_reply_any, keeping the call's status. */
static void
client_recv_reply_status(
    struct evpl                 *evpl,
    const struct evpl_rpc2_verf *verf,
    struct Hello                *reply,
    int                          status,
    void                        *private_data)
{
    struct test_state *state = private_data;

    (void) evpl;
    (void) verf;
    (void) reply;

    state->status   = status;
    state->complete = 1;
} /* client_recv_reply_status */

/*
 * The second phase's completion.  What it reports is not interesting -- the
 * context it travelled under is gone by the time the reply lands, so an
 * unprotected reply to a context that no longer exists is the honest answer
 * either way.  What matters is that the call completes at all rather than
 * dereferencing the context that was freed underneath it.
 */
static void
client_recv_after_destroy(
    struct evpl                 *evpl,
    const struct evpl_rpc2_verf *verf,
    struct Hello                *reply,
    int                          status,
    void                        *private_data)
{
    struct test_state *state = private_data;

    evpl_test_info("client: in-flight call completed with status %d after the "
                   "context was retired", status);

    state->after_destroy_fired = 1;
} /* client_recv_after_destroy */

/* Waits out one context establishment for the multi-identity phase. */
struct multi_wait {
    struct evpl_rpc2_gss_client *client;
    int                          done;
};

static void
multi_ready(
    struct evpl_rpc2_gss_client *client,
    int                          status,
    void                        *private_data)
{
    struct multi_wait *w = private_data;

    w->client = status ? NULL : client;
    w->done   = 1;
} /* multi_ready */

/* Records how the call that must not be sent (-o) was completed. */
static void
client_recv_refused(
    struct evpl                 *evpl,
    const struct evpl_rpc2_verf *verf,
    struct Hello                *reply,
    int                          status,
    void                        *private_data)
{
    struct test_state *state = private_data;

    state->refused_fired  = 1;
    state->refused_status = status;
} /* client_recv_refused */

static void
client_recv_marker(
    struct evpl                 *evpl,
    const struct evpl_rpc2_verf *verf,
    struct Hello                *reply,
    int                          status,
    void                        *private_data)
{
    struct test_state *state = private_data;

    state->marker_done   = 1;
    state->marker_status = status;
} /* client_recv_marker */

/* Adds up what the connections accepted by state->rdma_server have received. */
static int
count_rdma_rx(
    const struct evpl_rpc2_connection_info *info,
    void                                   *private_data)
{
    struct test_state *state = private_data;

    if (info->server == state->rdma_server) {
        state->rdma_rx_msgs += info->rx_msgs;
    }

    return 1;
} /* count_rdma_rx */

/*
 * -o: a context made on one connection, named in a call on another.
 *
 * The context is established over a stream transport, where integrity and
 * privacy are carried, and then named in a call on the RPC-over-RDMA
 * connection, where they are not.  evpl_rpc2_gss_client_create cannot refuse
 * this -- the context is a good one -- so the call itself has to be refused,
 * before its arguments go out unprotected.  A refused call is still a call:
 * its callback is the only way the caller learns what became of it, so it has
 * to run, with EVPL_RPC2_REPLY_NOT_SENT, and since nothing was sent there is
 * no reply to wait for -- it has run by the time the stub returns.
 *
 * "Nothing was sent" is checked on the wire, not at the procedure: the server
 * refuses these services over RDMA before it dispatches, so its handler would
 * not see the call either way.  An unauthenticated call follows the refused
 * one on the same connection, and once it has been answered the server's side
 * of that connection must have received that one message and no other.
 */
static void
other_connection(
    struct evpl               *evpl,
    struct evpl_rpc2_thread   *thread,
    struct evpl_rpc2_program **programs,
    struct krb5_local         *kl,
    struct test_state         *state,
    struct other_side         *other,
    const char                *argv0)
{
    struct multi_wait     w = { 0 };
    struct evpl_rpc2_cred cred;
    struct Hello          request;
    int                   inproc = evpl_protocol_is_inproc(other_proto);
    int                   truncated;

    /* The same program on an address of its own, served by the same thread. */
    other->server   = evpl_rpc2_server_init(programs, 1);
    other->endpoint = evpl_endpoint_create(
        test_address(other_proto,
                     inproc ? "inproc://client-gss-other" : "127.0.0.1",
                     argv0),
        inproc ? 0 : port + 1);

    evpl_test_abort_if(evpl_rpc2_server_start(other->server,
                                              other_proto,
                                              other->endpoint),
                       "the second server could not listen");

    evpl_rpc2_server_attach(thread, other->server, state);

    other->conn = evpl_rpc2_client_connect(thread, other_proto,
                                           other->endpoint, NULL, 0, NULL);
    evpl_test_abort_if(!other->conn, "second client connect failed");

    evpl_rpc2_gss_client_create(evpl, programs[0], other->conn,
                                krb5_local_initiator_provider(),
                                krb5_local_initiator_arg(kl),
                                state->service, "hello@localhost",
                                multi_ready, &w);

    while (!w.done) {
        evpl_continue(evpl);
    }

    evpl_test_abort_if(!w.client,
                       "context on the second connection was not established");

    other->gss = w.client;

    memset(&cred, 0, sizeof(cred));
    cred.flavor      = EVPL_RPC2_AUTH_RPCSEC_GSS;
    cred.gss.service = state->service;
    cred.gss.client  = other->gss;

    request.id = REFUSED_CALL_ID;
    xdr_set_str_static(&request, greeting, "hello", strlen("hello"));

    state->prog->send_call_GREET(&state->prog->rpc2, evpl, state->conn, &cred,
                                 &request, 0, 0, NULL, 0, 0,
                                 client_recv_refused, state);

    if (!state->refused_fired) {
        evpl_test_error("client: service %u call over RDMA under a context "
                        "from another connection was not completed",
                        state->service);
        return;
    }

    if (state->refused_status != EVPL_RPC2_REPLY_NOT_SENT) {
        evpl_test_error("client: refused call completed with status %d, "
                        "expected EVPL_RPC2_REPLY_NOT_SENT (%d)",
                        state->refused_status, EVPL_RPC2_REPLY_NOT_SENT);
        return;
    }

    /* Messages on one connection arrive in the order they were sent, so by
     * the time the marker is answered the refused call has arrived too, had
     * it been sent after all. */
    request.id = MARKER_CALL_ID;
    xdr_set_str_static(&request, greeting, "marker", strlen("marker"));

    state->prog->send_call_GREET(&state->prog->rpc2, evpl, state->conn, NULL,
                                 &request, 0, 0, NULL, 0, 0,
                                 client_recv_marker, state);

    while (!state->marker_done) {
        evpl_continue(evpl);
    }

    if (state->marker_status) {
        evpl_test_error("client: the call after the refused one failed, "
                        "status %d", state->marker_status);
        return;
    }

    evpl_rpc2_visit_connections(thread, 16, count_rdma_rx, state, &truncated);

    if (state->rdma_rx_msgs != 1) {
        evpl_test_error("server: the RDMA connection received %llu messages, "
                        "expected only the one sent after the refused call",
                        (unsigned long long) state->rdma_rx_msgs);
        return;
    }

    evpl_test_info("client: service %u call over RDMA refused, not sent",
                   state->service);

    /* The refusal cost the context nothing: a call under it on its own
     * connection still completes authenticated. */
    request.id = 42;
    xdr_set_str_static(&request, greeting, "hello", strlen("hello"));

    state->prog->send_call_GREET(&state->prog->rpc2, evpl, other->conn, &cred,
                                 &request, 0, 0, NULL, 0, 0,
                                 client_recv_reply, state);

    while (!state->complete) {
        evpl_continue(evpl);
    }
} /* other_connection */

/* The context is ready (or was refused); either way the test moves on. */
static void
gss_ready(
    struct evpl_rpc2_gss_client *client,
    int                          status,
    void                        *private_data)
{
    struct test_state    *state = private_data;
    struct evpl_rpc2_cred cred;
    struct Hello          request;

    /*
     * -x: integrity and privacy wrap the arguments, and rpc2 does not carry a
     * wrapped call over RPC-over-RDMA.  Asking for such a context on an RDMA
     * connection has to fail here, through the callback the caller is already
     * waiting on, so no call is ever made under a service the transport
     * cannot honour.
     */
    if (state->expect_refusal) {
        if (client) {
            evpl_test_error("client: service %u context over RDMA was "
                            "established, expected it refused",
                            state->service);
        } else if (!status) {
            evpl_test_error("client: service %u context over RDMA was "
                            "refused with status 0, expected a failure",
                            state->service);
        } else {
            evpl_test_info("client: service %u context over RDMA refused",
                           state->service);
            state->passed = 1;
        }
        state->complete = 1;
        return;
    }

    if (status || !client) {
        evpl_test_error("client: context establishment failed");
        state->complete = 1;
        return;
    }

    evpl_test_info("client: context established");
    state->gss = client;

    memset(&cred, 0, sizeof(cred));
    cred.flavor      = EVPL_RPC2_AUTH_RPCSEC_GSS;
    cred.gss.service = state->service;
    cred.gss.client  = client;

    request.id = 42;
    xdr_set_str_static(&request, greeting, "hello", strlen("hello"));

    state->prog->send_call_GREET(&state->prog->rpc2, state->evpl, state->conn,
                                 &cred, &request, 0, 0, NULL, 0, 0,
                                 client_recv_reply, state);
} /* gss_ready */

static void
usage(const char *p)
{
    fprintf(stderr, "usage: %s [-r proto] [-p port] [-s none|integrity|privacy] "
            "[-x] [-o proto]\n", p);
    exit(1);
} /* usage */

int
main(
    int    argc,
    char **argv)
{
    struct evpl               *evpl;
    struct evpl_rpc2_thread   *thread;
    struct evpl_rpc2_server   *server;
    struct evpl_endpoint      *endpoint;
    struct HELLO_V1            prog;
    struct evpl_rpc2_program  *programs[1];
    struct test_state          state = { 0 };
    struct other_side          other = { 0 };
    struct krb5_local         *kl;
    struct krb5_local_service *svc_other = NULL;
    const char                *why       = NULL;
    int                        opt;

    state.service = EVPL_RPC2_GSS_SVC_NONE;

    /* Before getopt, not after: evpl_protocol_lookup() brings the shared state
    * up on its own, and a configuration handed over after that is too late. */
    test_evpl_config();

    while ((opt = getopt(argc, argv, "r:p:s:xo:")) != -1) {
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
                if (!strcmp(optarg, "none")) {
                    state.service = EVPL_RPC2_GSS_SVC_NONE;
                } else if (!strcmp(optarg, "integrity")) {
                    state.service = EVPL_RPC2_GSS_SVC_INTEGRITY;
                } else if (!strcmp(optarg, "privacy")) {
                    state.service = EVPL_RPC2_GSS_SVC_PRIVACY;
                } else {
                    usage(argv[0]);
                }
                break;
            case 'x':
                state.expect_refusal = 1;
                break;
            case 'o':
                if (evpl_protocol_lookup(&other_proto, optarg)) {
                    fprintf(stderr, "unknown protocol '%s'\n", optarg);
                    return 1;
                }
                state.other = 1;
                break;
            default:
                usage(argv[0]);
        } /* switch */
    }

    kl = krb5_local_create(&why);
    if (!kl) {
        /* No usable Kerberos on this host: skip rather than fail, matching how
         * the conformance suite treats the same absence. */
        evpl_test_info("skipping: %s", why ? why : "krb5 unavailable");
        return 77;
    }

    evpl = evpl_create(NULL);

    HELLO_V1_init(&prog);
    prog.recv_call_GREET = server_recv_greet;
    programs[0]          = &prog.rpc2;
    state.prog           = &prog;
    state.evpl           = evpl;

    server   = evpl_rpc2_server_init(programs, 1);
    endpoint = evpl_endpoint_create(test_address(proto, "127.0.0.1", argv[0]), port);

    evpl_rpc2_server_start(server, proto, endpoint);

    thread = evpl_rpc2_thread_init(evpl, programs, 1, NULL, NULL);

    /* The acceptor half: the same mechanism, so both ends of the handshake
     * are real even though neither leaves the process. */
    evpl_rpc2_set_gss_provider(thread, krb5_local_provider(),
                               krb5_local_arg(kl));

    evpl_rpc2_server_attach(thread, server, &state);

    state.rdma_server = server;

    state.conn = evpl_rpc2_client_connect(thread, proto, endpoint, NULL, 0, NULL);
    evpl_test_abort_if(!state.conn, "client connect failed");

    if (state.other) {
        other_connection(evpl, thread, programs, kl, &state, &other, argv[0]);
    } else {
        evpl_rpc2_gss_client_create(evpl, &prog.rpc2, state.conn,
                                    krb5_local_initiator_provider(),
                                    krb5_local_initiator_arg(kl),
                                    state.service, "hello@localhost",
                                    gss_ready, &state);

        /* -x: the refusal asks nothing of the peer, so it has been delivered
         * by the time the create call returns.  One that arrives later came
         * from somewhere else -- a handshake that was sent after all. */
        state.refusal_late = state.expect_refusal && !state.complete;

        while (!state.complete) {
            evpl_continue(evpl);
        }

        if (state.refusal_late) {
            evpl_test_error("client: service %u context over RDMA was not "
                            "refused before evpl_rpc2_gss_client_create "
                            "returned", state.service);
            state.passed = 0;
        }
    }

    /*
     * Several users, one connection.
     *
     * RPCSEC_GSS carries no uid: a client calling as more than one user holds
     * a context per user and names the right one in each call's credential,
     * which is what rpc.gssd builds from each user's own ccache.  This is that
     * arrangement in miniature -- two identities, two contexts, one connection
     * -- and what it checks is that the acceptor attributes each call to the
     * principal that made it rather than to whichever context came last.
     */
    if (state.passed && !state.expect_refusal && !state.other) {
        static const char *const     names[] = { "u1000", "u1001" };
        struct krb5_local_identity  *ids[2]  = { NULL, NULL };
        struct evpl_rpc2_gss_client *gss[2]  = { NULL, NULL };
        int                          i, ok = 1;

        for (i = 0; i < 2; i++) {
            struct multi_wait w = { 0 };

            ids[i] = krb5_local_identity_create(kl, names[i]);
            evpl_test_abort_if(!ids[i], "could not build identity %s",
                               names[i]);

            evpl_rpc2_gss_client_create(evpl, &prog.rpc2, state.conn,
                                        krb5_local_initiator_provider(),
                                        krb5_local_identity_arg(ids[i]),
                                        state.service, "hello@localhost",
                                        multi_ready, &w);

            while (!w.done) {
                evpl_continue(evpl);
            }

            evpl_test_abort_if(!w.client, "context for %s never established",
                               names[i]);
            gss[i] = w.client;
        }

        /* Interleaved, and the older identity last: a server that keyed the
         * identity off anything but the credential's handle would answer this
         * as the most recently established one. */
        for (i = 1; i >= 0; i--) {
            struct evpl_rpc2_cred cred;
            struct Hello          request;
            char                  want[256];

            memset(&cred, 0, sizeof(cred));
            cred.flavor      = EVPL_RPC2_AUTH_RPCSEC_GSS;
            cred.gss.service = state.service;
            cred.gss.client  = gss[i];

            request.id = 44 + i;
            xdr_set_str_static(&request, greeting, "hi", strlen("hi"));

            state.complete          = 0;
            state.last_principal[0] = '\0';

            prog.send_call_GREET(&prog.rpc2, evpl, state.conn, &cred,
                                 &request, 0, 0, NULL, 0, 0,
                                 client_recv_reply, &state);

            while (!state.complete) {
                evpl_continue(evpl);
            }

            snprintf(want, sizeof(want), "%s@TEST.LIBEVPL", names[i]);

            if (strcmp(state.last_principal, want)) {
                evpl_test_error("call under %s arrived as '%s'", names[i],
                                state.last_principal);
                ok = 0;
            }
        }

        for (i = 0; i < 2; i++) {
            evpl_rpc2_gss_client_destroy(evpl, gss[i]);
            krb5_local_identity_destroy(ids[i]);
        }

        if (ok) {
            evpl_test_info("two identities, one connection: each call "
                           "attributed to its own principal");
        } else {
            state.passed = 0;
        }
    }

    /*
     * Two service keys in one keytab, and a forged ticket.
     *
     * A server that holds several service keys must report, as the acceptor
     * of a context, the principal whose key decrypted the ticket -- not the
     * name the ticket carries in the clear, which its sender chose.  The
     * forged ticket names the realm's own service and is encrypted with the
     * second service's key: it must be refused, or reported as the second
     * service.
     *
     * Every context is established before any call is made, and the calls go
     * in reverse order, as in the phase above: a server that reported the
     * acceptor of the most recently established context, rather than of the
     * context the call names, would get the earlier cases wrong.
     */
    if (state.passed && !state.expect_refusal && !state.other) {
        struct krb5_local_service   *svc_a = krb5_local_default_service(kl);
        struct krb5_local_service   *svc_b;
        struct {
            const char                *who;
            struct krb5_local_service *named;
            struct krb5_local_service *key_of;
            int                        may_refuse;
        } cases[3];
        struct krb5_local_identity  *ids[3] = { NULL, NULL, NULL };
        struct evpl_rpc2_gss_client *gss[3] = { NULL, NULL, NULL };
        int                          i, ok = 1;

        svc_b     = krb5_local_service_add(kl, "other/localhost");
        svc_other = svc_b;
        evpl_test_abort_if(!svc_b, "could not add a second service key");
        evpl_test_abort_if(krb5_local_accept_any(kl),
                           "could not build a keytab-wide acceptor");

        cases[0].who        = "u2000";
        cases[0].named      = svc_a;
        cases[0].key_of     = svc_a;
        cases[0].may_refuse = 0;
        cases[1].who        = "u2001";
        cases[1].named      = svc_b;
        cases[1].key_of     = svc_b;
        cases[1].may_refuse = 0;
        cases[2].who        = "u2002";
        cases[2].named      = svc_a;
        cases[2].key_of     = svc_b;
        cases[2].may_refuse = 1;

        for (i = 0; i < 3; i++) {
            struct multi_wait w = { 0 };

            evpl_test_info("%s: ticket names '%s', sealed with the key of '%s'",
                           cases[i].who,
                           krb5_local_service_name(cases[i].named),
                           krb5_local_service_name(cases[i].key_of));

            ids[i] = krb5_local_identity_create_for(kl, cases[i].who,
                                                    cases[i].named,
                                                    cases[i].key_of);
            evpl_test_abort_if(!ids[i], "could not build identity %s",
                               cases[i].who);

            evpl_rpc2_gss_client_create(evpl, &prog.rpc2, state.conn,
                                        krb5_local_initiator_provider(),
                                        krb5_local_identity_arg(ids[i]),
                                        state.service, "hello@localhost",
                                        multi_ready, &w);

            while (!w.done) {
                evpl_continue(evpl);
            }

            if (!w.client) {
                if (cases[i].may_refuse) {
                    evpl_test_info("%s: forged ticket refused at establishment",
                                   cases[i].who);
                } else {
                    evpl_test_error("context for %s never established",
                                    cases[i].who);
                    ok = 0;
                }
                continue;
            }
            gss[i] = w.client;
        }

        for (i = 2; i >= 0; i--) {
            struct evpl_rpc2_cred cred;
            struct Hello          request;
            const char           *want = krb5_local_service_name(
                cases[i].key_of);

            if (!gss[i]) {
                continue;
            }

            memset(&cred, 0, sizeof(cred));
            cred.flavor      = EVPL_RPC2_AUTH_RPCSEC_GSS;
            cred.gss.service = state.service;
            cred.gss.client  = gss[i];

            request.id = 50 + i;
            xdr_set_str_static(&request, greeting, "acc", strlen("acc"));

            state.complete         = 0;
            state.last_acceptor[0] = '\0';

            prog.send_call_GREET(&prog.rpc2, evpl, state.conn, &cred,
                                 &request, 0, 0, NULL, 0, 0,
                                 client_recv_reply_any, &state);

            while (!state.complete) {
                evpl_continue(evpl);
            }

            if (strcmp(state.last_acceptor, want)) {
                evpl_test_error("%s: acceptor '%s', expected '%s'",
                                cases[i].who, state.last_acceptor, want);
                ok = 0;
            } else {
                evpl_test_info("%s: acceptor '%s'", cases[i].who,
                               state.last_acceptor);
            }
        }

        for (i = 0; i < 3; i++) {
            if (gss[i]) {
                evpl_rpc2_gss_client_destroy(evpl, gss[i]);
            }
            krb5_local_identity_destroy(ids[i]);
        }

        if (!ok) {
            state.passed = 0;
        }
    }

    /*
     * Revoking one acceptor's contexts.
     *
     * Two contexts on one connection, one accepted by each service key.
     * Revoking the second service's acceptor must end its context alone: a
     * call under it is refused, a call under the first still answers, and a
     * fresh context for the second service can be established again.
     */
    if (state.passed && !state.expect_refusal && !state.other) {
        struct krb5_local_service   *svc_a = krb5_local_default_service(kl);
        struct krb5_local_service   *svc_b = svc_other;
        struct krb5_local_identity  *ids[3];
        struct evpl_rpc2_gss_client *gss[3];
        const char                  *who[3] = { "u3000", "u3001", "u3002" };
        int                          status[3];
        int                          i, revoked, ok = 1;

        evpl_test_abort_if(!svc_b, "second service key missing");

        for (i = 0; i < 2; i++) {
            struct multi_wait w = { 0 };

            ids[i] = krb5_local_identity_create_for(kl, who[i],
                                                    i ? svc_b : svc_a,
                                                    i ? svc_b : svc_a);
            evpl_test_abort_if(!ids[i], "could not build identity %s", who[i]);
            evpl_rpc2_gss_client_create(evpl, &prog.rpc2, state.conn,
                                        krb5_local_initiator_provider(),
                                        krb5_local_identity_arg(ids[i]),
                                        state.service, "hello@localhost",
                                        multi_ready, &w);
            while (!w.done) {
                evpl_continue(evpl);
            }
            evpl_test_abort_if(!w.client, "context for %s never established",
                               who[i]);
            gss[i] = w.client;
        }

        revoked = evpl_rpc2_gss_revoke_acceptor(
            krb5_local_service_name(svc_b));
        /* At least u3001's: earlier phases may leave contexts of the same
         * acceptor whose DESTROY the server has not processed yet. */
        if (revoked < 1) {
            evpl_test_error("revoke of '%s' destroyed %d contexts, expected 1 or more",
                            krb5_local_service_name(svc_b), revoked);
            ok = 0;
        }
        if (evpl_rpc2_gss_revoke_acceptor("nobody/localhost@TEST.LIBEVPL")) {
            evpl_test_error("revoke of an unknown acceptor destroyed contexts");
            ok = 0;
        }

        for (i = 0; i < 2; i++) {
            struct evpl_rpc2_cred cred;
            struct Hello          request;

            memset(&cred, 0, sizeof(cred));
            cred.flavor      = EVPL_RPC2_AUTH_RPCSEC_GSS;
            cred.gss.service = state.service;
            cred.gss.client  = gss[i];
            request.id       = 70 + i;
            xdr_set_str_static(&request, greeting, "rv", strlen("rv"));

            state.complete = 0;
            state.status   = 0;
            prog.send_call_GREET(&prog.rpc2, evpl, state.conn, &cred,
                                 &request, 0, 0, NULL, 0, 0,
                                 client_recv_reply_status, &state);
            while (!state.complete) {
                evpl_continue(evpl);
            }
            status[i] = state.status;
        }

        if (status[0]) {
            evpl_test_error("call under the kept acceptor failed: %d",
                            status[0]);
            ok = 0;
        }
        if (!status[1]) {
            evpl_test_error("call under the revoked acceptor was answered");
            ok = 0;
        }

        /* A new context for the revoked service still works: the revoke ends
         * contexts, it does not remove keys. */
        {
            struct multi_wait w = { 0 };

            ids[2] = krb5_local_identity_create_for(kl, who[2], svc_b, svc_b);
            evpl_test_abort_if(!ids[2], "could not build identity %s", who[2]);
            evpl_rpc2_gss_client_create(evpl, &prog.rpc2, state.conn,
                                        krb5_local_initiator_provider(),
                                        krb5_local_identity_arg(ids[2]),
                                        state.service, "hello@localhost",
                                        multi_ready, &w);
            while (!w.done) {
                evpl_continue(evpl);
            }
            if (!w.client) {
                evpl_test_error("no new context after the revoke");
                ok = 0;
            }
            gss[2] = w.client;
        }

        for (i = 0; i < 3; i++) {
            if (gss[i]) {
                evpl_rpc2_gss_client_destroy(evpl, gss[i]);
            }
            krb5_local_identity_destroy(ids[i]);
        }

        if (ok) {
            evpl_test_info("revoke of one acceptor ended its context only");
        } else {
            state.passed = 0;
        }
    }

    /*
     * Revoking an acceptor while one of its calls executes.
     *
     * The server revokes the context between the call and its reply.  Under
     * integrity or privacy there is then no key to protect the results with,
     * and they must not go out unprotected: the reply is dropped and counted,
     * as for a context reaped while its call ran, and the client is left to
     * retransmit and get RPCSEC_GSS_CTXPROBLEM.  Under the none service the
     * results need no key, so the reply is delivered.
     */
    if (state.passed && !state.expect_refusal && !state.other) {
        struct krb5_local_service   *svc_b = svc_other;
        struct krb5_local_identity  *id;
        struct evpl_rpc2_gss_client *gss;
        struct multi_wait            w = { 0 };
        struct evpl_rpc2_cred        cred;
        struct Hello                 request;
        struct evpl_rpc2_gss_stats   s0, s1;
        int                          dropped;

        id = krb5_local_identity_create_for(kl, "u3003", svc_b, svc_b);
        evpl_test_abort_if(!id, "could not build identity u3003");
        evpl_rpc2_gss_client_create(evpl, &prog.rpc2, state.conn,
                                    krb5_local_initiator_provider(),
                                    krb5_local_identity_arg(id),
                                    state.service, "hello@localhost",
                                    multi_ready, &w);
        while (!w.done) {
            evpl_continue(evpl);
        }
        evpl_test_abort_if(!w.client, "context for u3003 never established");
        gss = w.client;

        memset(&cred, 0, sizeof(cred));
        cred.flavor      = EVPL_RPC2_AUTH_RPCSEC_GSS;
        cred.gss.service = state.service;
        cred.gss.client  = gss;
        request.id       = 80;
        xdr_set_str_static(&request, greeting, "rc", strlen("rc"));

        evpl_rpc2_gss_get_stats(&s0);
        state.revoke_in_call = krb5_local_service_name(svc_b);
        state.complete       = 0;
        state.status         = 0;
        prog.send_call_GREET(&prog.rpc2, evpl, state.conn, &cred,
                             &request, 0, 0, NULL, 0, 0,
                             client_recv_reply_status, &state);
        /* Either the reply arrives or the server drops it; the server runs on
         * this thread, so the drop is counted before control returns here. */
        do {
            evpl_continue(evpl);
            evpl_rpc2_gss_get_stats(&s1);
            dropped = s1.replies_dropped != s0.replies_dropped;
        } while (!state.complete && !dropped);

        if (state.service == EVPL_RPC2_GSS_SVC_NONE) {
            if (!state.complete || state.status != 0) {
                evpl_test_error("call revoked in flight under the none service "
                                "completed=%d status %d, expected a reply",
                                state.complete, state.status);
                state.passed = 0;
            } else {
                evpl_test_info("call revoked in flight answered (none service)");
            }
        } else if (state.complete || s1.replies_dropped != s0.replies_dropped + 1) {
            evpl_test_error("call revoked in flight: completed=%d status %d, "
                            "dropped %llu -> %llu; expected the reply dropped",
                            state.complete, state.status,
                            (unsigned long long) s0.replies_dropped,
                            (unsigned long long) s1.replies_dropped);
            state.passed = 0;
        } else {
            evpl_test_info("call revoked in flight: reply dropped, not sent "
                           "unprotected");
        }

        evpl_rpc2_gss_client_destroy(evpl, gss);
        krb5_local_identity_destroy(id);
    }

    /*
     * Retiring a context with a call still outstanding.  A caller is entitled
     * to do this -- and evpl_rpc2_gss_client_destroy's own DESTROY is itself
     * such a call -- so the reply path must not be left holding a pointer to
     * the freed context.  Nothing here waits for the reply: the call is put on
     * the wire and the context pulled out from under it deliberately.
     */
    if (state.gss) {
        struct evpl_rpc2_cred cred;
        struct Hello          request;

        memset(&cred, 0, sizeof(cred));
        cred.flavor      = EVPL_RPC2_AUTH_RPCSEC_GSS;
        cred.gss.service = state.service;
        cred.gss.client  = state.gss;

        request.id = 43;
        xdr_set_str_static(&request, greeting, "bye", strlen("bye"));

        prog.send_call_GREET(&prog.rpc2, evpl, state.conn, &cred,
                             &request, 0, 0, NULL, 0, 0,
                             client_recv_after_destroy, &state);

        evpl_rpc2_gss_client_destroy(evpl, state.gss);
        state.gss = NULL;

        for (int i = 0; i < 20 && !state.after_destroy_fired; i++) {
            evpl_continue(evpl);
        }

        if (!state.after_destroy_fired) {
            evpl_test_error("the call outstanding across the retirement was "
                            "never completed");
            state.passed = 0;
        }
    }

    if (other.gss) {
        evpl_rpc2_gss_client_destroy(evpl, other.gss);
    }

    evpl_rpc2_server_stop(server);
    evpl_rpc2_client_disconnect(thread, state.conn);
    evpl_rpc2_server_detach(thread, server);

    if (other.server) {
        evpl_rpc2_server_stop(other.server);
        evpl_rpc2_client_disconnect(thread, other.conn);
        evpl_rpc2_server_detach(thread, other.server);
    }

    evpl_rpc2_thread_destroy(thread, 5000);
    evpl_rpc2_server_destroy(server);

    if (other.server) {
        evpl_rpc2_server_destroy(other.server);
    }

    krb5_local_destroy(kl);
    evpl_destroy(evpl);

    if (!state.passed) {
        evpl_test_error("client GSS call did not complete authenticated");
        return 1;
    }

    evpl_test_info("client GSS (service %u) OK", state.service);
    return 0;
} /* main */
