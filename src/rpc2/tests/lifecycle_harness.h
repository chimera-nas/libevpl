// SPDX-FileCopyrightText: 2026 Ben Jarvis
//
// SPDX-License-Identifier: LGPL-2.1-only

#pragma once

/*
 * Shared fixture for the rpc2 connection-lifecycle tests: one evpl, one rpc2
 * thread serving HELLO_V1 on a listener, client connections that carry either
 * nothing or a server program of their own (the shape of an NFSv4.1
 * backchannel), and server requests the test holds instead of answering, so
 * the test decides when and how each one ends.
 *
 * A test includes its own generated "<name>_xdr.h" before this header; the
 * generated code supplies struct HELLO_V1 and struct Hello.
 *
 * Every call that reaches a handler is held.  A held request ends when the
 * test calls lc_release(): by a reply (dropped if its connection has gone) or
 * by evpl_rpc2_discard_request.  The request-end hook counts each end, so a
 * request that ends twice or never shows in held[i].ends.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "evpl/evpl.h"
#include "evpl/evpl_rpc2.h"
#include "evpl/evpl_rpc2_program.h"

#include "core/test_log.h"
#include "test_common.h"

#define LC_MAX_HELD 16

struct lc_state;

struct lc_held {
    struct lc_state           *state;
    struct evpl_rpc2_encoding *encoding;   /* NULL once the test released it */
    uint32_t                   id;         /* the call's id, echoed in the reply */
    int                        back;       /* 1: arrived on a client connection */
    int                        ends;       /* request-end hook runs */
};

struct lc_state {
    struct HELLO_V1       *fore;           /* program the listener serves */
    struct HELLO_V1       *back;           /* program a client connection carries */
    struct lc_held         held[LC_MAX_HELD];
    int                    nheld;
    int                    released;
    int                    server_disconnects;
    int                    client_disconnects;
    /* Server-side connections in accept order.  An entry is valid only until
     * that connection's DISCONNECTED notify: the connection is freed then (or
     * once its last request ends), and the entry dangles.  Prefer the server
     * side conn lc_connect_pair returns over indexing this array. */
    struct evpl_rpc2_conn *accepted[LC_MAX_HELD];
    int                    naccepted;
    int                    total_ends;      /* request-end hook runs, all requests */
};

struct lc_call {
    int      done;
    int      status;
    uint32_t reply_id;
};

struct lc_fixture {
    struct evpl              *evpl;
    struct evpl_rpc2_server  *server;
    struct evpl_rpc2_thread  *thread;
    struct evpl_endpoint     *endpoint;
    struct HELLO_V1           fore;
    struct HELLO_V1           back;
    struct evpl_rpc2_program *programs[1];
    struct evpl_rpc2_program *back_programs[1];
    struct evpl_timer         tick;
    int                       ticks;
};

static inline void
lc_reset(struct lc_state *state)
{
    struct HELLO_V1 *fore = state->fore, *back = state->back;

    memset(state, 0, sizeof(*state));
    state->fore = fore;
    state->back = back;
} /* lc_reset */

static inline void
lc_request_end(void *private_data)
{
    struct lc_held *held = private_data;

    held->ends++;
    held->state->total_ends++;
} /* lc_request_end */

/* The handler for both programs: hold every call. */
static inline void
lc_recv_greet(
    struct evpl               *evpl,
    struct evpl_rpc2_conn     *conn,
    struct evpl_rpc2_cred     *cred,
    struct Hello              *call,
    struct evpl_rpc2_encoding *encoding,
    void                      *private_data)
{
    struct lc_state *state = private_data;
    struct lc_held  *held;

    evpl_test_abort_if(state->nheld == LC_MAX_HELD, "too many held calls");

    held           = &state->held[state->nheld++];
    held->state    = state;
    held->encoding = encoding;
    held->id       = call->id;
    held->back     = conn->server_binding == NULL;
    held->ends     = 0;

    encoding->request_end_cb      = lc_request_end;
    encoding->request_end_private = held;
} /* lc_recv_greet */

static inline void
lc_notify(
    struct evpl_rpc2_thread *thread,
    struct evpl_rpc2_conn   *conn,
    struct evpl_rpc2_notify *notify,
    void                    *private_data)
{
    struct lc_state *state = private_data;

    switch (notify->notify_type) {
        case EVPL_RPC2_NOTIFY_ACCEPTED:
            evpl_test_abort_if(state->naccepted == LC_MAX_HELD,
                               "too many accepted connections");
            state->accepted[state->naccepted++] = conn;
            break;
        case EVPL_RPC2_NOTIFY_DISCONNECTED:
            if (conn->server_binding) {
                state->server_disconnects++;
            } else {
                state->client_disconnects++;
            }
            break;
    } /* switch */
} /* lc_notify */

static inline void
lc_client_reply(
    struct evpl                 *evpl,
    const struct evpl_rpc2_verf *verf,
    struct Hello                *reply,
    int                          status,
    void                        *callback_private_data)
{
    struct lc_call *call = callback_private_data;

    call->done     = 1;
    call->status   = status;
    call->reply_id = status == 0 ? reply->id : 0;
} /* lc_client_reply */

static inline void
lc_send_greet(
    struct evpl           *evpl,
    struct HELLO_V1       *prog,
    struct evpl_rpc2_conn *conn,
    uint32_t               id,
    struct lc_call        *call)
{
    struct Hello request;

    memset(call, 0, sizeof(*call));
    request.id = id;
    xdr_set_str_static(&request, greeting, "hi", 2);

    prog->send_call_GREET(&prog->rpc2, evpl, conn, NULL, &request, 0, 0, NULL,
                          0, 0, lc_client_reply, call);
} /* lc_send_greet */

static inline void
lc_setup_metrics(
    struct lc_fixture                   *f,
    struct lc_state                     *state,
    enum evpl_protocol_id                proto,
    int                                  port,
    const char                          *argv0,
    struct prometheus_histogram_series **metrics,
    int                                  nmetrics)
{
    f->evpl = evpl_create(NULL);

    HELLO_V1_init(&f->fore);
    HELLO_V1_init(&f->back);
    f->fore.recv_call_GREET = lc_recv_greet;
    f->back.recv_call_GREET = lc_recv_greet;
    f->programs[0]          = &f->fore.rpc2;
    f->back_programs[0]     = &f->back.rpc2;
    state->fore             = &f->fore;
    state->back             = &f->back;

    /* The binding reads program->metrics[0..maxproc] when it is attached. */
    evpl_test_abort_if(metrics && (int) f->fore.rpc2.maxproc >= nmetrics,
                       "metrics array has %d entries, program needs %u",
                       nmetrics, f->fore.rpc2.maxproc + 1);
    if (metrics) {
        f->fore.rpc2.metrics = metrics;
    }

    f->server   = evpl_rpc2_server_init(f->programs, 1);
    f->endpoint = evpl_endpoint_create(test_address(proto, "127.0.0.1", argv0),
                                       port);
    evpl_rpc2_server_start(f->server, proto, f->endpoint);

    f->thread = evpl_rpc2_thread_init(f->evpl, f->programs, 1, lc_notify,
                                      state);
    evpl_rpc2_server_attach(f->thread, f->server, state);
} /* lc_setup_metrics */

static inline void
lc_setup(
    struct lc_fixture    *f,
    struct lc_state      *state,
    enum evpl_protocol_id proto,
    int                   port,
    const char           *argv0)
{
    lc_setup_metrics(f, state, proto, port, argv0, NULL, 0);
} /* lc_setup */

static inline void
lc_tick_cb(
    struct evpl       *evpl,
    struct evpl_timer *timer)
{
    struct lc_fixture *f = container_of(timer, struct lc_fixture, tick);

    f->ticks++;
} /* lc_tick_cb */

/*
 * evpl_continue blocks until an event or a timer, so a wait on a condition
 * that never comes true would hang.  These helpers run a 10 ms periodic
 * timer to bound every wait.
 */

/* Run the event loop for `ticks` periods of 10 ms. */
static inline void
lc_settle(
    struct lc_fixture *f,
    int                ticks)
{
    f->ticks = 0;
    evpl_add_timer(f->evpl, &f->tick, lc_tick_cb, 10000);
    while (f->ticks < ticks) {
        evpl_continue(f->evpl);
    }
    evpl_remove_timer(f->evpl, &f->tick);
} /* lc_settle */

/* Run the loop until *value >= want; abort naming `what` after timeout_ms. */
static inline void
lc_wait_until(
    struct lc_fixture *f,
    const int         *value,
    int                want,
    int                timeout_ms,
    const char        *what)
{
    int limit = timeout_ms / 10 + 1;

    f->ticks = 0;
    evpl_add_timer(f->evpl, &f->tick, lc_tick_cb, 10000);
    while (*value < want) {
        evpl_test_abort_if(f->ticks >= limit,
                           "timed out after %d ms waiting for %s (%d of %d)",
                           timeout_ms, what, *value, want);
        evpl_continue(f->evpl);
    }
    evpl_remove_timer(f->evpl, &f->tick);
} /* lc_wait_until */

/* Connect a client; *server_side is the accepted connection for it. */
static inline struct evpl_rpc2_conn *
lc_connect_pair(
    struct lc_fixture      *f,
    struct lc_state        *state,
    enum evpl_protocol_id   proto,
    int                     with_back,
    struct evpl_rpc2_conn **server_side)
{
    struct evpl_rpc2_conn *conn;
    int                    want = state->naccepted + 1;

    conn = evpl_rpc2_client_connect(f->thread, proto, f->endpoint,
                                    with_back ? f->back_programs : NULL,
                                    with_back ? 1 : 0,
                                    with_back ? state : NULL);
    evpl_test_abort_if(!conn, "Failed to create RPC2 client");

    lc_wait_until(f, &state->naccepted, want, 5000,
                  "the server to accept the connection");

    if (server_side) {
        *server_side = state->accepted[want - 1];
    }

    return conn;
} /* lc_connect_pair */

static inline struct evpl_rpc2_conn *
lc_connect(
    struct lc_fixture    *f,
    struct lc_state      *state,
    enum evpl_protocol_id proto,
    int                   with_back)
{
    return lc_connect_pair(f, state, proto, with_back, NULL);
} /* lc_connect */

/* End held request `slot`: by a reply, or by discarding it. */
static inline void
lc_release(
    struct evpl     *evpl,
    struct lc_state *state,
    int              slot,
    int              discard)
{
    struct lc_held *held = &state->held[slot];
    struct Hello    reply;
    int             rc;

    evpl_test_abort_if(!held->encoding, "held request %d already released",
                       slot);

    if (discard) {
        evpl_rpc2_discard_request(evpl, held->encoding);
    } else {
        reply.id = held->id;
        xdr_set_str_static(&reply, greeting, "late", 4);
        rc = state->fore->send_reply_GREET(evpl, NULL, &reply, held->encoding);
        evpl_test_abort_if(rc, "send_reply_GREET for held request %d failed: %d",
                           slot, rc);
    }

    held->encoding = NULL;
    state->released++;
} /* lc_release */
