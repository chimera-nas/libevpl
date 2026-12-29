#ifndef _GNU_SOURCE
#define _GNU_SOURCE 1
#endif /* ifndef _GNU_SOURCE */
// SPDX-FileCopyrightText: 2025 Ben Jarvis
//
// SPDX-License-Identifier: LGPL-2.1-only

#include <complex.h>
#include <errno.h>
#include <stdio.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include "evpl/evpl_platform.h"
#include <time.h>
#include <utlist.h>
#include <uthash.h>

#include "core/evpl.h"
#include "evpl/evpl_rpc2.h"
#include "evpl/evpl_rpc2_gss.h"
#include "evpl/evpl_rdma.h"

#include "rpc2/common.h"
#include "rpc2_xdr.h"
#include "rpcrdma1_xdr.h"
#include "evpl/evpl_rpc2_program.h"
#include "evpl/evpl.h"
#include "core/timing.h"
#include "core/macros.h"

#include "prometheus-c.h"
#include "core/evpl_shared.h"

#include "rpc2/rpc2_cursor.h"

/* The public struct evpl_rpc2_conn grows only at its end: consumers built
 * against an earlier header read these fields at these offsets (LP64). */
#if UINTPTR_MAX == UINT64_MAX
_Static_assert(offsetof(struct evpl_rpc2_conn, server_requests) == 180 &&
               offsetof(struct evpl_rpc2_conn, state) == 184 &&
               offsetof(struct evpl_rpc2_conn, reads_waiting) == 212,
               "struct evpl_rpc2_conn offsets changed");
#endif /* if UINTPTR_MAX == UINT64_MAX */

/* Roles for the evpl_rpc2_queue_depth gauge: a request is in flight on the
 * server (CALL received, reply not yet sent) or the client (CALL sent,
 * reply not yet received).  Each rpc2 thread keeps one gauge instance per
 * role so the scrape can break out offered depth by direction and thread.
 */
#define EVPL_RPC2_ROLE_SERVER 0
#define EVPL_RPC2_ROLE_CLIENT 1
#define EVPL_RPC2_NUM_ROLES   2

static const char *evpl_rpc2_role_names[EVPL_RPC2_NUM_ROLES] = {
    [EVPL_RPC2_ROLE_SERVER] = "server",
    [EVPL_RPC2_ROLE_CLIENT] = "client",
};

/* Monotonic id stamped onto each rpc2 thread to label its gauge series.
 * Bumped atomically since threads initialize on their own cores. */
static atomic_int  evpl_rpc2_next_thread_id = 0;

/*
 * evpl_rpc2_msg represents a single received RPC message (either a CALL or REPLY).
 *
 * Each msg has its own dbuf for dynamic allocations during unmarshalling.
 * The recv_iov holds references to the received data buffers.
 */
struct evpl_rpc2_msg {
    struct xdr_dbuf       dbuf;
    struct evpl_iovec    *recv_iov;
    int                   recv_niov;
    struct evpl_iovec    *req_iov;
    int                   req_niov;
    struct evpl_rpc2_msg *next;
};

/*
 * evpl_rpc2_request represents an RPC exchange (call + reply).
 *
 * For server: created when a CALL is received, freed after reply is sent.
 * For client: created when making a call, freed after reply is received.
 *
 * The request holds metadata about the exchange (xid, proc, RDMA info)
 * and points to the associated msg containing the received data.
 */
struct evpl_rpc2_request {
    uint32_t                              xid;
    uint32_t                              proc;
    uint32_t                              rdma_credits;
    uint16_t                              pending_reads;
    int                                   read_status; /* first failure of a call chunk read */
    uint8_t                               dbg_reply_sent; /* RNR diag: 1 once reply SENT */
    uint8_t                               conn_ref;  /* on conn->request_list */
    struct evpl_rpc2_request             *conn_prev; /* conn->request_list list */
    struct evpl_rpc2_request             *conn_next;
    struct evpl_bind                     *bind;
    struct evpl_rpc2_conn                *conn;
    struct evpl_rpc2_thread              *thread;
    struct evpl_rpc2_program             *program;
    struct prometheus_stopwatch           timestamp;
    struct prometheus_histogram_instance *metric;
    struct prometheus_gauge_instance     *m_inflight;
    void                                 *callback;
    void                                 *callback_arg;
    struct UT_hash_handle                 hh;
    struct evpl_rpc2_rdma_chunk           read_chunk;
    struct evpl_rpc2_rdma_chunk           write_chunk;
    /* The write_chunk iovecs are a borrowed caller buffer (read-into), not
     * libevpl-allocated -- do not release them when the request is freed. */
    int                                   write_chunk_borrowed;
    /* Client only: the Reply chunk this side advertised (RFC 8166 sec 4.3.3),
     * into which a Responder may place a Reply too large to send inline.  The
     * backing iovec lives in the request rather than in msg->dbuf because the
     * reply path frees the call's msg before it is done with the chunk. */
    struct evpl_rpc2_rdma_chunk           reply_chunk;
    struct evpl_iovec                     reply_chunk_iov;
    struct evpl_rpc2_rdma_segment_list    reply_segments;
    struct evpl_rpc2_rdma_segment_list    write_segments;
    struct evpl_iovec                     reply_segment_iov;
    struct evpl_rpc2_msg                 *msg;
    struct evpl_rpc2_request             *next;
    struct evpl_rpc2_encoding             encoding; /* Public interface for apps */

    /* RPCSEC_GSS state for a verified DATA request.  The authenticated
     * principal is copied in (rather than holding a context pointer) so the
     * context can be reaped concurrently without dangling into the request.
     * gss_handle + gss_seq let the reply path re-find the context (under the
     * global lock) to compute the integrity checksum over the results. */
    int                                   gss_authenticated;
    /* Client side: set on the NULLPROC exchange that establishes a context,
     * so its reply is parsed as rpc_gss_init_res by the handshake rather than
     * handed to the program's (void) NULLPROC result decoder. */
    struct evpl_rpc2_gss_client          *gss_client_init;
    /* A reply nobody is waiting for: the DESTROY sent while retiring a
     * context.  Its client is freed as soon as it is sent, so the reply -- or
     * the error completion teardown synthesises for it -- must not reach back
     * for one. */
    int                                   gss_discard_reply;
    /* The context this call travelled under, and the sequence number it
     * carried: the reply is wrapped around the same number, and checking that
     * is what stops a reply being replayed onto a different call. */
    struct evpl_rpc2_gss_client          *gss_client;
    uint32_t                              gss_client_seq;
    uint32_t                              gss_service;
    uint32_t                              gss_handle;
    uint32_t                              gss_seq;
    char                                  gss_principal[EVPL_RPC2_GSS_PRINCIPAL_MAX];
    char                                  gss_acceptor[EVPL_RPC2_GSS_PRINCIPAL_MAX];
    /* Pre-computed reply verifier (e.g. a GSS MIC).  When reply_verf_flavor
     * is RPCSEC_GSS, evpl_rpc2_send_reply emits this as the accepted-reply
     * verifier instead of an AUTH_NONE verifier.  reply_verf_data is owned
     * by the request and freed in evpl_rpc2_request_free. */
    void                                 *reply_verf_data;
    uint32_t                              reply_verf_len;
    uint32_t                              reply_verf_flavor;

    /* Supported version range reported with a PROG_MISMATCH reply.  RFC 5531
     * requires the accepted-reply body for that status to carry the range the
     * server does export, so a client can retry within it. */
    uint32_t                              mismatch_low;
    uint32_t                              mismatch_high;
};

/*
 * Get the request from an encoding pointer.
 * Used internally by libevpl to access the full request from the public encoding.
 */
static inline struct evpl_rpc2_request *
evpl_rpc2_request_from_encoding(struct evpl_rpc2_encoding *encoding)
{
    return container_of(encoding, struct evpl_rpc2_request, encoding);
} /* evpl_rpc2_request_from_encoding */

/*
 * Initialize a credential from AUTH_SYS parameters.
 *
 * Converts from the XDR authsys_parms structure to the simple C types
 * used in evpl_rpc2_cred. The gids and machinename pointers are copied
 * directly (they point to dbuf-allocated storage from unmarshalling).
 */
static inline void
evpl_rpc2_cred_init_authsys(
    struct evpl_rpc2_cred      *cred,
    const struct authsys_parms *parms)
{
    cred->flavor = AUTH_SYS;

    cred->authsys.uid             = parms->uid;
    cred->authsys.gid             = parms->gid;
    cred->authsys.num_gids        = parms->num_gids;
    cred->authsys.gids            = parms->gids;
    cred->authsys.machinename     = parms->machinename.str;
    cred->authsys.machinename_len = parms->machinename.len;

    /* Clamp gids count to max allowed */
    if (cred->authsys.num_gids > EVPL_RPC2_AUTH_SYS_MAX_GIDS) {
        cred->authsys.num_gids = EVPL_RPC2_AUTH_SYS_MAX_GIDS;
    }
} /* evpl_rpc2_cred_init_authsys */

struct evpl_rpc2_server {
    struct evpl_listener      *listener;
    struct evpl_rpc2_program **programs;
    int                        nprograms;
};

struct evpl_rpc2_server_binding {
    struct evpl_rpc2_thread                *thread;
    struct evpl_rpc2_server                *server;
    struct evpl_listener_binding           *binding;
    struct prometheus_histogram_instance ***metrics;
    void                                   *private_data;
    struct evpl_rpc2_server_binding        *prev;
    struct evpl_rpc2_server_binding        *next;
    unsigned int                            active_connections; /* accepted, still open */
};

struct evpl_rpc2_thread {
    struct evpl                         *evpl;
    struct evpl_rpc2_program           **programs;
    int                                  nprograms;
    struct evpl_rpc2_conn               *conns;

    /* Connections that have disconnected with server requests still
    * outstanding (CLOSING).  They have left `conns`, but the thread cannot be
    * freed while any is here: each request points at the thread. */
    struct evpl_rpc2_conn               *closing;

    /* Set while evpl_rpc2_thread_destroy drains.  The last request of a
     * CLOSING connection can end inside a callback of the very pass of the
     * event loop that then waits, so it arms drain_wake, which makes the drain
     * loop run once more and see the empty list instead of sleeping until the
     * next event or the deadline. */
    int                                  draining;
    struct evpl_deferral                 drain_wake;

    /* Sweeps the process-global GSS context table for expired and idle
     * contexts on this thread's loop, so a table nobody is INITing into still
     * drains.  See evpl_rpc2_gss_timer. */
    struct evpl_timer                    gss_sweep_timer;
    evpl_rpc2_notify_callback_t          notify_callback;
    void                                *private_data;
    struct evpl_rpc2_msg                *free_msg;
    struct evpl_rpc2_request            *free_requests;
    struct evpl_rpc2_server_binding     *servers;
    xdr_dbuf                            *client_dbuf;
    int                                  id;

    /* The thread that created this rpc2 thread and runs its event loop.
     * Nothing about a connection or a request is atomic or locked, so every
     * connection and request on this thread belongs to that one thread.  The
     * APIs that act on a connection or a request assert they are called there
     * (evpl_rpc2_assert_owner).  evpl_rpc2_client_connect,
     * evpl_rpc2_server_attach, evpl_rpc2_server_detach,
     * evpl_rpc2_thread_destroy and the two address getters touch the same
     * state and are owner-thread-only too, but are not checked.  Init records
     * both owner_thread and the current SPDK thread (NULL when the loop is not
     * an SPDK thread); the comparison uses the SPDK thread when there is one
     * and the pthread otherwise. */
    evpl_thread_id_t                     owner_thread;
    void                                *owner_spdk;
    struct prometheus_gauge_series      *m_inflight_series[EVPL_RPC2_NUM_ROLES];
    struct prometheus_gauge_instance    *m_inflight[EVPL_RPC2_NUM_ROLES];

    /* Requests through this thread, by role: replies sent as a server, calls
     * sent as a client.  Plain adds on the owning thread. */
    struct prometheus_counter_series    *m_requests_series[EVPL_RPC2_NUM_ROLES];
    struct prometheus_counter_instance  *m_requests[EVPL_RPC2_NUM_ROLES];

    /* RPCSEC_GSS acceptor provider (NULL == RPCSEC_GSS disabled). */
    const struct evpl_rpc2_gss_provider *gss_provider;
    void                                *gss_provider_arg;

    /* Listen ids passed to evpl_rpc2_thread_close_listen.  A connection of
    * one of these listens that reaches this thread later is closed at
    * accept.  Listen ids are never reused, so an entry is never removed; the
    * array is freed with the thread.  Touched only on the owner thread. */
    uint64_t                            *closed_listens;
    unsigned int                         num_closed_listens;
    unsigned int                         max_closed_listens;
};

static inline int
evpl_rpc2_on_owner_thread(const struct evpl_rpc2_thread *thread)
{
    void *spdk = evpl_current_spdk_thread();

    if (thread->owner_spdk) {
        return spdk == thread->owner_spdk;
    }

    return spdk == NULL &&
           evpl_thread_equal(evpl_current_thread(), thread->owner_thread);
} /* evpl_rpc2_on_owner_thread */

/*
 * Abort, in every build, if `api` is running off the thread that owns
 * `thread`.  A cross-thread call is a memory-corruption bug and must fail where
 * it happens, so this is evpl_abort and is never compiled out.  `evpl` is the
 * evpl the caller passed, or NULL for an API that takes none; passing the
 * wrong one is the same bug.
 */
static inline void
evpl_rpc2_assert_owner(
    const struct evpl_rpc2_thread *thread,
    const struct evpl             *evpl,
    const char                    *api)
{
    if (unlikely(!evpl_rpc2_on_owner_thread(thread))) {
        if (thread->owner_spdk) {
            evpl_rpc2_abort("%s called off the owner thread "
                            "(owner spdk thread %p, caller spdk thread %p)",
                            api, thread->owner_spdk,
                            evpl_current_spdk_thread());
        }
        evpl_rpc2_abort("%s called off the owner thread "
                        "(owner %lu, caller %lu)",
                        api,
                        (unsigned long) (uintptr_t) thread->owner_thread,
                        (unsigned long) (uintptr_t) evpl_current_thread());
    }

    if (unlikely(evpl && evpl != thread->evpl)) {
        evpl_rpc2_abort("%s called with an evpl that does not own the "
                        "connection", api);
    }
} /* evpl_rpc2_assert_owner */

static struct evpl_rpc2_msg *
evpl_rpc2_msg_alloc(struct evpl_rpc2_thread *thread)
{
    struct evpl_rpc2_msg *msg;

    if (thread->free_msg) {
        msg = thread->free_msg;
        LL_DELETE(thread->free_msg, msg);
    } else {
        msg = evpl_zalloc(sizeof(*msg));
        xdr_dbuf_init(&msg->dbuf, 128 * 1024);
    }

    xdr_dbuf_reset(&msg->dbuf);
    msg->recv_niov = 0;
    msg->req_niov  = 0;

    return msg;
} /* evpl_rpc2_msg_alloc */

static inline void
evpl_rpc2_msg_free(
    struct evpl_rpc2_thread *thread,
    struct evpl_rpc2_msg    *msg)
{
    struct evpl *evpl = thread->evpl;

    evpl_iovecs_release_internal(evpl, msg->recv_iov, msg->recv_niov);
    evpl_iovecs_release_internal(evpl, msg->req_iov, msg->req_niov);

    LL_PREPEND(thread->free_msg, msg);
} /* evpl_rpc2_msg_free */

static struct evpl_rpc2_request *
evpl_rpc2_request_alloc(struct evpl_rpc2_thread *thread)
{
    struct evpl_rpc2_request *request;

    if (thread->free_requests) {
        request = thread->free_requests;
        LL_DELETE(thread->free_requests, request);
    } else {
        request = evpl_zalloc(sizeof(*request));
    }

    request->thread     = thread;
    request->m_inflight = NULL;
    /* Requests are recycled, and the early error paths -- bad RPC version,
     * unknown program, unknown procedure, rejected credential -- reply before
     * either of these is assigned.  Without a reset they would carry whatever
     * the previous user of this struct left behind, and the reply path would
     * charge its latency sample to an unrelated procedure's histogram. */
    request->program                     = NULL;
    request->metric                      = NULL;
    request->rdma_credits                = 1;
    request->dbg_reply_sent              = 0;
    request->conn_ref                    = 0;
    request->pending_reads               = 0;
    request->read_status                 = 0;
    request->read_chunk.niov             = 0;
    request->read_chunk.length           = 0;
    request->write_chunk.niov            = 0;
    request->write_chunk.length          = 0;
    request->write_chunk.max_length      = 0;
    request->write_chunk_borrowed        = 0;
    request->reply_chunk.iov             = &request->reply_chunk_iov;
    request->reply_chunk.niov            = 0;
    request->reply_chunk.length          = 0;
    request->write_segments.num_segments = 0;
    request->reply_segments.num_segments = 0;
    request->msg                         = NULL;
    request->gss_authenticated           = 0;
    request->gss_service                 = 0;
    request->gss_handle                  = 0;
    request->gss_seq                     = 0;
    request->reply_verf_data             = NULL;
    request->reply_verf_len              = 0;
    request->reply_verf_flavor           = AUTH_NONE;
    /* Reset any reply-capture hook left over from the previous use of
     * this recycled request -- the application must re-arm per-call. */
    request->encoding.reply_capture_cb      = NULL;
    request->encoding.reply_capture_private = NULL;
    request->encoding.request_end_cb        = NULL;
    request->encoding.request_end_private   = NULL;

    return request;
} /* evpl_rpc2_request_alloc */

static inline void
evpl_rpc2_request_free(
    struct evpl_rpc2_thread  *thread,
    struct evpl_rpc2_request *request)
{
    struct evpl *evpl = thread->evpl;

    /* Tell the application this request is over, before anything it may have
     * put in the request's dbuf is released.  Every way a request ends comes
     * through here, so this is the one place that cannot be bypassed. */
    if (request->encoding.request_end_cb) {
        evpl_rpc2_request_end_cb_t end_cb = request->encoding.request_end_cb;

        request->encoding.request_end_cb = NULL;
        end_cb(request->encoding.request_end_private);
    }

    /* Drop the in-flight count for whichever role (server/client) claimed
     * this request at allocation.  Centralized here so every teardown path
     * -- reply sent, reply received, connection error -- balances the inc. */
    if (request->m_inflight) {
        prometheus_gauge_add(request->m_inflight, -1);
        request->m_inflight = NULL;
    }

    /* The request leaves its connection's list.  The last one to leave a
     * connection that has already disconnected frees it (see
     * evpl_rpc2_conn.state). */
    if (request->conn_ref) {
        struct evpl_rpc2_conn *conn = request->conn;

        request->conn_ref = 0;
        conn->inflight--;
        conn->server_requests--;
        conn->requests_done++;
        DL_DELETE2(conn->request_list, request, conn_prev, conn_next);
        if (conn->server_requests == 0 &&
            conn->state == EVPL_RPC2_CONN_CLOSING) {
            DL_DELETE(thread->closing, conn);
            evpl_free(conn);
            if (thread->draining) {
                evpl_defer(evpl, &thread->drain_wake);
            }
        }
    }

    evpl_iovecs_release_internal(evpl, request->read_chunk.iov, request->read_chunk.niov);
    /* A borrowed write-chunk (read-into) is owned by the caller -- never release
     * it here.  On the normal reply path write_chunk.niov is already 0 (moved to
     * read_chunk); this guards the abort/error path where it is still set. */
    if (!request->write_chunk_borrowed) {
        evpl_iovecs_release_internal(evpl, request->write_chunk.iov, request->write_chunk.niov);
    }

    /* The advertised Reply chunk is always libevpl's own buffer.  Whether the
     * Responder placed the Reply in it or answered inline, it is dead once the
     * exchange is over -- the receive path clones out of it before decoding. */
    evpl_iovecs_release_internal(evpl, request->reply_chunk.iov, request->reply_chunk.niov);
    request->reply_chunk.niov = 0;

    if (request->msg) {
        evpl_rpc2_msg_free(thread, request->msg);
        request->msg = NULL;
    }

    if (request->reply_verf_data) {
        free(request->reply_verf_data);
        request->reply_verf_data   = NULL;
        request->reply_verf_len    = 0;
        request->reply_verf_flavor = AUTH_NONE;
    }

    LL_PREPEND(thread->free_requests, request);
} /* evpl_rpc2_request_free */

/* A server request joins its connection's list when its call is received
 * (evpl_rpc2_recv_msg), also when the call is denied. */
static inline void
evpl_rpc2_conn_track_request(
    struct evpl_rpc2_conn    *conn,
    struct evpl_rpc2_request *request)
{
    request->conn     = conn;
    request->conn_ref = 1;
    conn->inflight++;
    conn->server_requests++;
    DL_APPEND2(conn->request_list, request, conn_prev, conn_next);
} /* evpl_rpc2_conn_track_request */

static FORCE_INLINE uint32_t
rpc2_hton32(uint32_t value)
{
#if __BYTE_ORDER == __LITTLE_ENDIAN
    return evpl_bswap32(value);
#else  /* if __BYTE_ORDER == __LITTLE_ENDIAN */
    return value;
#endif /* if __BYTE_ORDER == __LITTLE_ENDIAN */
} /* rpc2_hton32 */

static FORCE_INLINE uint32_t
rpc2_ntoh32(uint32_t value)
{
#if __BYTE_ORDER == __LITTLE_ENDIAN
    return evpl_bswap32(value);
#else  /* if __BYTE_ORDER == __LITTLE_ENDIAN */
    return value;
#endif /* if __BYTE_ORDER == __LITTLE_ENDIAN */
} /* rpc2_ntoh32 */


static int
rpc2_segment_callback(
    struct evpl      *evpl,
    struct evpl_bind *bind,
    void             *private_data)
{
    uint32_t hdr, frag_len;
    int      length;

    length = evpl_peek(evpl, bind, &hdr, sizeof(hdr));

    if (length < (int) sizeof(hdr)) {
        return 0;
    }

    hdr      = rpc2_ntoh32(hdr);
    frag_len = hdr & 0x7FFFFFFF;

    /* Refuse an oversized fragment here, before the transport starts
     * accumulating bytes for it.  A negative return asks the transport to
     * close the connection: there is no way to answer a peer whose framing we
     * do not trust, and continuing would mean buffering on its terms. */
    if (unlikely(frag_len > evpl_config_rpc2_max_message_size())) {
        evpl_rpc2_error(
            "rpc2 record mark claims %u bytes, above the %u byte maximum; closing",
            frag_len, evpl_config_rpc2_max_message_size());
        return -1;
    }

    /* Deliver one TCP record-mark fragment (4-byte mark + payload).
     * Multi-fragment reassembly is performed in evpl_rpc2_recv_msg. */
    return (int) frag_len + 4;
} /* rpc2_segment_callback */

/* Cap on a single reassembled RPC message, applied across fragments.  Set with
 * evpl_global_config_set_rpc2_max_message_size(). */
#define EVPL_RPC2_MAX_REASM_LENGTH (evpl_config_rpc2_max_message_size())

#define EVPL_RPC2_REASM_INIT_CAP   8

/* Upper bound on the payload iovec count handed downstream.  A real client
 * keeps a message's payload in a handful of large iovecs; only a peer that
 * fragments one RPC into hundreds of tiny record marks (a conformance test)
 * exceeds this.  When it does, the payload is flattened into a minimal
 * contiguous copy so consumers can assume a bounded count -- in particular
 * the diskfs backend stages write iovecs into a fixed array (cap 260), so
 * this stays comfortably below that. */
#define EVPL_RPC2_MAX_PAYLOAD_NIOV 256

static inline int
evpl_rpc2_iovec_skip(
    struct evpl_iovec *out_iov,
    struct evpl_iovec *in_iov,
    int                niov,
    int                offset)
{
    struct evpl_iovec *outc = out_iov;
    struct evpl_iovec *inc  = in_iov;
    int                left = offset;

    while (left) {

        if (inc->length <= left) {
            left -= inc->length;
            inc++;
        } else {
            evpl_iovec_clone_segment(outc, inc, left, inc->length - left);
            inc++;
            outc++;
            left = 0;
        }
    }

    while (inc < in_iov + niov) {
        evpl_iovec_clone(outc, inc);
        inc++;
        outc++;
    }

    return outc - out_iov;
} /* evpl_rpc2_iovec_skip */

/*
 * Truncate a cloned iovec view to `len` bytes, releasing the refs of whatever
 * falls off the end.  Pairs with evpl_rpc2_iovec_skip to carve a byte range
 * out of a received message without copying its payload.
 */
static int
evpl_rpc2_iovec_limit(
    struct evpl       *evpl,
    struct evpl_iovec *iov,
    int                niov,
    uint32_t           len)
{
    uint32_t left = len;
    int      i;

    for (i = 0; i < niov; i++) {
        if (left == 0) {
            evpl_iovecs_release(evpl, &iov[i], niov - i);
            return i;
        }
        if (iov[i].length > left) {
            iov[i].length = left;
            left          = 0;
        } else {
            left -= iov[i].length;
        }
    }

    if (left) {
        /* The view is shorter than the caller was promised, so the framing
         * lied about a length.  Drop every ref before failing. */
        evpl_iovecs_release(evpl, iov, niov);
        return -1;
    }

    return niov;
} /* evpl_rpc2_iovec_limit */

/*
 * Collapse a heavily fragmented payload into a minimal contiguous copy.
 *
 * A peer that splits one RPC into hundreds of tiny record-mark fragments
 * (only a conformance-test client does this -- real clients keep the payload
 * in a few large fragments) hands us a payload iovec list with far more
 * entries than config->max_num_iovec.  Some consumers (e.g. VFS backends that
 * stage the write iovecs into a fixed array) bound that count, so flatten the
 * list here, once, into freshly allocated buffers and let the rest of the
 * stack assume a small iovec count.  This is a cold path; the memcpy cost is
 * irrelevant.
 *
 * Fills @dst (capacity @dst_cap) with the @length payload bytes drawn from
 * @src and returns the number of destination iovecs, or -1 if @length does
 * not fit in @dst_cap buffers.
 */
static int
evpl_rpc2_flatten_iovecs(
    struct evpl       *evpl,
    struct evpl_iovec *src,
    int                src_niov,
    int                length,
    struct evpl_iovec *dst,
    int                dst_cap)
{
    int    dst_niov, si = 0;
    size_t soff = 0;

    dst_niov = evpl_iovec_alloc(evpl, length, 0, dst_cap, 0, dst);

    if (unlikely(dst_niov <= 0)) {
        return -1;
    }

    for (int di = 0; di < dst_niov; di++) {
        char  *d     = dst[di].data;
        size_t dleft = dst[di].length;

        while (dleft && si < src_niov) {
            size_t savail = src[si].length - soff;
            size_t n      = dleft < savail ? dleft : savail;

            memcpy(d, (char *) src[si].data + soff, n);

            d     += n;
            dleft -= n;
            soff  += n;

            if (soff == src[si].length) {
                si++;
                soff = 0;
            }
        }
    }

    return dst_niov;
} /* evpl_rpc2_flatten_iovecs */

static void
evpl_rpc2_reasm_reset(
    struct evpl           *evpl,
    struct evpl_rpc2_conn *rpc2_conn)
{
    if (rpc2_conn->reasm_iov) {
        evpl_iovecs_release_internal(evpl, rpc2_conn->reasm_iov, rpc2_conn->reasm_niov);
        evpl_free(rpc2_conn->reasm_iov);
    }
    rpc2_conn->reasm_iov    = NULL;
    rpc2_conn->reasm_niov   = 0;
    rpc2_conn->reasm_cap    = 0;
    rpc2_conn->reasm_length = 0;
} /* evpl_rpc2_reasm_reset */

/*
 * Drives ONC RPC TCP record-mark reassembly.
 *
 * Caller delivers one fragment (the segment callback returns one
 * record-mark's worth of bytes at a time). This helper inspects the
 * 4-byte mark, accumulates payload iovecs across L=0 fragments on the
 * connection, and on the L=1 terminal fragment hands back a single
 * iovec list spanning all payload bytes from all fragments (with no
 * leading mark).
 *
 * Return:
 *   1  -> dispatch (*io_iovec, *io_niov, *io_length, *io_offset).
 *         Fast path (L=1, no pending fragments): inputs unchanged,
 *         *io_offset = 4. Reassembled path: inputs rewritten to the
 *         accumulator, *io_offset = 0, *io_length = total payload.
 *         When *io_offset == 0 the caller must evpl_free(*io_iovec)
 *         after releasing the iovec refs.
 *   0  -> intermediate fragment consumed; caller must return.
 *  -1  -> cap exceeded; caller must close the bind.
 */
/* TCP record marks may cross receive-buffer boundaries. Completion-based
 * backends naturally deliver each receive in a separate buffer. */
static uint32_t
evpl_rpc2_record_mark(
    const struct evpl_iovec *iov,
    int                      niov)
{
    uint32_t     mark;
    unsigned int copied = 0;

    for (int i = 0; i < niov && copied < sizeof(mark); i++) {
        unsigned int length = iov[i].length;
        if (length > sizeof(mark) - copied) {
            length = sizeof(mark) - copied;
        }
        memcpy((char *) &mark + copied, iov[i].data, length);
        copied += length;
    }
    evpl_rpc2_abort_if(copied != sizeof(mark), "incomplete RPC record mark");
    return rpc2_ntoh32(mark);
} /* evpl_rpc2_record_mark */

static int
evpl_rpc2_reassemble(
    struct evpl           *evpl,
    struct evpl_rpc2_conn *rpc2_conn,
    struct evpl_iovec    **io_iovec,
    int                   *io_niov,
    int                   *io_length,
    int                   *io_offset)
{
    struct evpl_iovec *iovec = *io_iovec;
    int                niov  = *io_niov;
    uint32_t           mark;
    uint32_t           frag_len;
    int                last;
    int                added;

    mark     = evpl_rpc2_record_mark(iovec, niov);
    last     = (mark & 0x80000000) != 0;
    frag_len = mark & 0x7FFFFFFF;

    /* Fast path: lone L=1 fragment, no fragments stashed. */
    if (last && rpc2_conn->reasm_niov == 0) {
        *io_offset = 4;
        return 1;
    }

    /* Cap check, overflow-safe. */
    if (frag_len > EVPL_RPC2_MAX_REASM_LENGTH - rpc2_conn->reasm_length) {
        evpl_rpc2_error(
            "RPC reassembled message exceeds %u-byte cap, dropping connection",
            EVPL_RPC2_MAX_REASM_LENGTH);
        evpl_rpc2_reasm_reset(evpl, rpc2_conn);
        evpl_iovecs_release_internal(evpl, iovec, niov);
        return -1;
    }

    /* Grow accumulator to fit reasm_niov + niov entries. */
    if (rpc2_conn->reasm_niov + niov > rpc2_conn->reasm_cap) {
        int                new_cap = rpc2_conn->reasm_cap
                ? rpc2_conn->reasm_cap : EVPL_RPC2_REASM_INIT_CAP;
        struct evpl_iovec *new_iov;
        int                k;

        while (new_cap < rpc2_conn->reasm_niov + niov) {
            new_cap *= 2;
        }

        new_iov = evpl_zalloc(sizeof(*new_iov) * new_cap);
        if (rpc2_conn->reasm_iov) {
            /* evpl_iovec_move transfers the ref (and, with iovec
             * tracing, rebinds the canary's owner to the new slot)
             * without a refcount round-trip. */
            for (k = 0; k < rpc2_conn->reasm_niov; k++) {
                evpl_iovec_move(&new_iov[k], &rpc2_conn->reasm_iov[k]);
            }
            evpl_free(rpc2_conn->reasm_iov);
        }
        rpc2_conn->reasm_iov = new_iov;
        rpc2_conn->reasm_cap = new_cap;
    }

    /* Clone payload iovecs (skipping the 4-byte mark) into the
     * accumulator. Each clone bumps the buffer refcount. */
    added = evpl_rpc2_iovec_skip(
        &rpc2_conn->reasm_iov[rpc2_conn->reasm_niov],
        iovec, niov, 4);
    rpc2_conn->reasm_niov   += added;
    rpc2_conn->reasm_length += frag_len;

    /* Drop the delivery refs; accumulator clones now own the buffer
     * references on behalf of the conn. */
    evpl_iovecs_release_internal(evpl, iovec, niov);

    if (!last) {
        return 0;
    }

    /* Terminal fragment: hand the accumulator off to the caller as a
     * single iovec list with no leading record mark. */
    *io_iovec  = rpc2_conn->reasm_iov;
    *io_niov   = rpc2_conn->reasm_niov;
    *io_length = (int) rpc2_conn->reasm_length;
    *io_offset = 0;

    rpc2_conn->reasm_iov    = NULL;
    rpc2_conn->reasm_niov   = 0;
    rpc2_conn->reasm_cap    = 0;
    rpc2_conn->reasm_length = 0;

    return 1;
} /* evpl_rpc2_reassemble */

/*
 * The only RPC-over-RDMA version this implementation speaks (RFC 8166).  Kept
 * as a name because it appears in three places that must agree: the version
 * stamped on every outbound transport header, the check applied to every
 * inbound one, and the range reported in an ERR_VERS reply.
 */
#define EVPL_RPC2_RDMA_VERSION 1

/*
 * Send an RDMA_ERROR transport message (RFC 8166 sec 4.5).
 *
 * This is the only reply a Responder can make when the request cannot be
 * answered at the transport layer at all -- either its version is one we do
 * not speak, or the chunks it offered cannot carry the Reply.  There is no RPC
 * message in it: the body is the error code, and for ERR_VERS the range of
 * versions we do support, so the Requester can retry rather than guess.
 *
 * Sent directly rather than through evpl_rpc2_send_reply, which builds an RPC
 * reply around a request: here there may be no request (a header we could not
 * use), and by definition no RPC-level answer to give.
 */
static void
evpl_rpc2_send_rdma_error(
    struct evpl      *evpl,
    struct evpl_bind *bind,
    uint32_t          xid,
    uint32_t          credit,
    rpc_rdma_errcode  err)
{
    struct rdma_msg   rdma_msg;
    struct evpl_iovec iov, out_iov;
    int               len, niov, out_niov = 0;

    memset(&rdma_msg, 0, sizeof(rdma_msg));

    rdma_msg.rdma_xid       = xid;
    rdma_msg.rdma_vers      = EVPL_RPC2_RDMA_VERSION;
    rdma_msg.rdma_credit    = credit ? credit : 1;
    rdma_msg.rdma_body.proc = RDMA_ERROR;

    rdma_msg.rdma_body.rdma_error.err = err;

    if (err == ERR_VERS) {
        /* RFC 8166 sec 4.5: "the Responder MUST return the range of versions
         * it supports", so a Requester speaking a different version learns
         * what to fall back to instead of retrying blind. */
        rdma_msg.rdma_body.rdma_error.range.rdma_vers_low  = EVPL_RPC2_RDMA_VERSION;
        rdma_msg.rdma_body.rdma_error.range.rdma_vers_high = EVPL_RPC2_RDMA_VERSION;
    }

    len = marshall_length_rdma_msg(&rdma_msg);

    niov = evpl_iovec_alloc(evpl, len, 0, 1, 0, &iov);

    if (unlikely(niov != 1)) {
        evpl_rpc2_error("rpc2 failed to allocate an RDMA_ERROR message");
        return;
    }

    marshall_rdma_msg(&rdma_msg, &iov, &out_iov, &out_niov, NULL, 0);

    if (out_niov > 0) {
        evpl_iovec_release_internal(evpl, &out_iov);
    }

    evpl_iovec_set_length(&iov, len);

    /* TAKE_REF hands our reference to the send ring, as everywhere else in
     * rpc2 -- without it the send clones and this iovec's reference stays
     * ours to drop, which is a leak per error message. */
    evpl_sendv(evpl, bind, &iov, 1, len, EVPL_SEND_FLAG_TAKE_REF);
} /* evpl_rpc2_send_rdma_error */

static void
evpl_rpc2_dispatch_reply(
    struct evpl              *evpl,
    struct evpl_rpc2_request *request,
    struct evpl_iovec        *reply_iov,
    int                       reply_niov,
    int                       reply_length)
{
    struct evpl_rpc2_thread *thread = request->thread;

    request->conn->tx_msgs++;
    request->conn->tx_bytes += reply_length;
    prometheus_counter_increment(thread->m_requests[EVPL_RPC2_ROLE_SERVER]);

    evpl_sendv(
        evpl,
        request->bind,
        reply_iov,
        reply_niov,
        reply_length,
        EVPL_SEND_FLAG_TAKE_REF);

    evpl_rpc2_request_free(thread, request);
} /* evpl_rpc2_dispatch_reply */

/* Defined in the RPCSEC_GSS section below; used by evpl_rpc2_send_reply to
 * wrap an integrity-service (krb5i) reply body as rpc_gss_integ_data. */
static int
evpl_rpc2_gss_wrap_reply_integrity(
    struct evpl              *evpl,
    struct evpl_rpc2_request *request,
    struct evpl_iovec        *msg_iov,
    int                       msg_niov,
    int                       length,
    int                       reserve,
    struct evpl_iovec        *out_iov,
    int                      *out_length);

/* Likewise for the privacy service (krb5p), as rpc_gss_priv_data. */
static int
evpl_rpc2_gss_wrap_reply_privacy(
    struct evpl              *evpl,
    struct evpl_rpc2_request *request,
    struct evpl_iovec        *msg_iov,
    int                       msg_niov,
    int                       length,
    int                       reserve,
    struct evpl_iovec        *out_iov,
    int                      *out_length);

/* Drops a krb5i or krb5p reply whose results could not be wrapped; defined
 * with the context table.  context_gone is nonzero when the wrap failed
 * because the context was no longer in the table. */
static void
evpl_rpc2_gss_drop_unwrapped_reply(
    struct evpl              *evpl,
    struct evpl_rpc2_request *request,
    struct evpl_iovec        *msg_iov,
    int                       msg_niov,
    int                       context_gone);

static int
evpl_rpc2_send_reply(
    struct evpl                 *evpl,
    struct evpl_rpc2_request    *request,
    const struct evpl_rpc2_verf *verf,
    struct evpl_iovec           *msg_iov,
    int                          msg_niov,
    int                          length,
    int                          reserve,
    reply_stat                   rstat,
    int                          error_stat)
{
    struct evpl_iovec             iov, reply_iov;
    int                           reply_len, reply_niov, offset, rpc_len, reply_chunk_len;
    uint32_t                      hdr, write_left, left, chunk, reply_chunk_cap;
    struct rpc_msg                rpc_reply;
    struct rdma_msg               rdma_msg;
    struct xdr_write_chunk        reply_chunk;
    struct xdr_write_list         write_list;
    struct xdr_rdma_segment      *target;
    struct evpl_iovec            *segment_iov, *reply_segment_iov;
    struct evpl_rpc2_iovec_cursor write_cursor, reply_cursor;
    int                           segment_niov;
    int                           i, reduce = 0, rdma = request->conn->rdma;
    struct evpl_iovec            *final_reply_iov;
    int                           final_reply_niov, final_reply_length;
    struct evpl_iovec             gss_wrapped_iov;

    evpl_rpc2_assert_owner(request->conn->thread, evpl, "evpl_rpc2_send_reply");

    /* RNR diag: affirm exactly one reply SEND per request.  A second reply for
     * the same request would post a SEND the client reserved no receive for
     * (an RNR source independent of credits).  Abort to capture it definitively. */
    evpl_rpc2_abort_if(rdma && request->dbg_reply_sent,
                       "DOUBLE REPLY SEND on xid=%u proc=%u -- second SEND with no client recv",
                       request->xid, request->proc);
    request->dbg_reply_sent = 1;

    rpc_reply.xid             = request->xid;
    rpc_reply.body.mtype      = REPLY;
    rpc_reply.body.rbody.stat = rstat;

    if (rstat == MSG_ACCEPTED) {
        (void) verf;
        if (request->reply_verf_flavor == RPCSEC_GSS) {
            /* Emit the GSS reply verifier precomputed at call-verification
             * time (a MIC over the request seq_num, or over the seq_window
             * for a completed context-establishment response). */
            rpc_reply.body.rbody.areply.verf.flavor          = RPCSEC_GSS;
            rpc_reply.body.rbody.areply.verf.rpcsec_gss.data = request->reply_verf_data;
            rpc_reply.body.rbody.areply.verf.rpcsec_gss.len  = request->reply_verf_len;
        } else {
            /* AUTH_SHORT is not implemented - always use AUTH_NONE verifier */
            rpc_reply.body.rbody.areply.verf.flavor = AUTH_NONE;
        }
        rpc_reply.body.rbody.areply.reply_data.stat = error_stat;

        /* PROG_MISMATCH is the one accepted-reply status whose body carries
         * data.  The generated marshaller emits mismatch_info for this arm
         * unconditionally, so it must be filled in or the reply ships
         * whatever the stack held. */
        if (error_stat == PROG_MISMATCH) {
            rpc_reply.body.rbody.areply.reply_data.info.low  = request->mismatch_low;
            rpc_reply.body.rbody.areply.reply_data.info.high = request->mismatch_high;
        }

        /*
         * Capture the results here, before the security layer reframes them
         * and before the RPC header is prepended: what a replay cache owes a
         * retransmit is the procedure's answer, not the bytes some earlier
         * send happened to make of it.  Wrapping is applied afresh on the
         * replay, which is what keeps a cached reply correct under a service
         * that reframes -- and correct with the retransmit's own sequence
         * number rather than the original's.
         *
         * Only for a SUCCESS reply: anything else carries no results, so there
         * is nothing to replay.  That is also what keeps a call the dispatcher
         * refused -- GARBAGE_ARGS, say -- out of an application's cache, where
         * an unauthenticated peer could otherwise evict real entries with a
         * stream of malformed requests.
         */
        if (error_stat == SUCCESS && request->encoding.reply_capture_cb) {
            request->encoding.reply_capture_cb(
                msg_iov, msg_niov, length, (uint32_t) reserve,
                request->encoding.reply_capture_private);
        }

        /* The peer this call came from has disconnected while it executed.
         * The capture above still ran -- a replay cache owes the answer to the
         * client's retransmit on its next connection -- but there is nobody
         * to send it to here.  The bind it would go out through is gone with
         * the connection, or closing: nothing may be queued on it then, least
         * of all RDMA writes into the peer's chunks.  The connection state is
         * tested first so the bind is never touched once the connection has
         * gone.  evpl_bind_is_closing also covers a local evpl_finish, so a
         * reply after one is dropped too; rpc2 itself never calls
         * evpl_finish. */
        if (unlikely(request->conn->state != EVPL_RPC2_CONN_OPEN ||
                     evpl_bind_is_closing(request->bind))) {
            evpl_rpc2_debug("rpc2 dropped the reply to xid %u: %s",
                            request->xid,
                            request->conn->state != EVPL_RPC2_CONN_OPEN ? "connection CLOSING" : "bind closing");
            evpl_iovecs_release_internal(evpl, msg_iov, msg_niov);
            evpl_rpc2_request_free(request->thread, request);
            return 0;
        }

        /* Integrity service (krb5i): reframe the proc results as
         * rpc_gss_integ_data before the RPC header is prepended.  Non-RDMA
         * only: over RDMA a call asking for this service is refused before it
         * is dispatched (evpl_rpc2_gss_handle_call).  On failure the reply is
         * dropped, never sent unwrapped: the context can have been reaped
         * while the call ran, and the client retries. */
        if (!rdma && error_stat == SUCCESS &&
            request->gss_service == EVPL_RPC2_GSS_SVC_INTEGRITY) {
            int wrapped_len;

            int wrap_rc = evpl_rpc2_gss_wrap_reply_integrity(
                evpl, request, msg_iov, msg_niov, length, reserve,
                &gss_wrapped_iov, &wrapped_len);

            if (wrap_rc == 0) {
                msg_iov  = &gss_wrapped_iov;
                msg_niov = 1;
                length   = wrapped_len;
            } else {
                evpl_rpc2_gss_drop_unwrapped_reply(evpl, request, msg_iov,
                                                   msg_niov, wrap_rc == 1);
                return 0;
            }
        }

        /* Privacy service (krb5p): seal the proc results as rpc_gss_priv_data,
         * under the same non-RDMA / SUCCESS constraints as integrity.  On
         * failure the reply is dropped: sending the results unsealed would put
         * plaintext on the wire under a service that promises none.  A wrap
         * failure is therefore not reported to the client; the provider is
         * the only place that can say why. */
        if (!rdma && error_stat == SUCCESS &&
            request->gss_service == EVPL_RPC2_GSS_SVC_PRIVACY) {
            int wrapped_len;

            int wrap_rc = evpl_rpc2_gss_wrap_reply_privacy(
                evpl, request, msg_iov, msg_niov, length, reserve,
                &gss_wrapped_iov, &wrapped_len);

            if (wrap_rc == 0) {
                msg_iov  = &gss_wrapped_iov;
                msg_niov = 1;
                length   = wrapped_len;
            } else {
                evpl_rpc2_gss_drop_unwrapped_reply(evpl, request, msg_iov,
                                                   msg_niov, wrap_rc == 1);
                return 0;
            }
        }
    } else if (error_stat == RPC_MISMATCH) {
        /* MSG_DENIED / RPC_MISMATCH: the call's RPC version is not 2.  Report
         * the range of RPC versions we support (low = high = 2) per RFC 5531. */
        rpc_reply.body.rbody.rreply.stat      = RPC_MISMATCH;
        rpc_reply.body.rbody.rreply.info.low  = 2;
        rpc_reply.body.rbody.rreply.info.high = 2;
    } else {
        /* MSG_DENIED / AUTH_ERROR: error_stat carries the auth_stat. */
        rpc_reply.body.rbody.rreply.stat = AUTH_ERROR;
        rpc_reply.body.rbody.rreply.auth = error_stat;
    }

    /* As above: the peer is gone or the bind is closing. */
    if (unlikely(request->conn->state != EVPL_RPC2_CONN_OPEN ||
                 evpl_bind_is_closing(request->bind))) {
        evpl_rpc2_debug("rpc2 dropped the reply to xid %u: %s",
                        request->xid,
                        request->conn->state != EVPL_RPC2_CONN_OPEN ? "connection CLOSING" : "bind closing");
        evpl_iovecs_release_internal(evpl, msg_iov, msg_niov);
        evpl_rpc2_request_free(request->thread, request);
        return 0;
    }

    rpc_len         = marshall_length_rpc_msg(&rpc_reply);
    reply_chunk_len = rpc_len + length - reserve;

    evpl_rpc2_abort_if(reply_chunk_len < 0,
                       "negative RPC2 RDMA reply chunk length %d", reply_chunk_len);

    if (rdma) {

        rdma_msg.rdma_xid                       = request->xid;
        rdma_msg.rdma_vers                      = 1;
        rdma_msg.rdma_credit                    = request->rdma_credits;
        rdma_msg.rdma_body.proc                 = RDMA_MSG;
        rdma_msg.rdma_body.rdma_msg.rdma_reads  = NULL;
        rdma_msg.rdma_body.rdma_msg.rdma_writes = NULL;
        rdma_msg.rdma_body.rdma_msg.rdma_reply  = NULL;

        if (request->write_segments.num_segments > 0) {
            write_list.entry.num_target = request->write_segments.num_segments;
            write_list.entry.target     = (struct xdr_rdma_segment *) request->write_segments.segments;
            write_list.next             = NULL;

            rdma_msg.rdma_body.rdma_msg.rdma_writes = &write_list;
        }

        if (request->reply_segments.num_segments > 0) {
            reply_chunk.num_target                 = request->reply_segments.num_segments;
            reply_chunk.target                     = (struct xdr_rdma_segment *) request->reply_segments.segments;
            rdma_msg.rdma_body.rdma_msg.rdma_reply = &reply_chunk;
        }

        write_left = request->write_chunk.length;

        if (request->write_segments.num_segments > 0) {

            evpl_rpc2_iovec_cursor_init(&write_cursor, request->write_chunk.iov, request->write_chunk.niov);

            for (i = 0; i < write_list.entry.num_target; i++) {
                target = &write_list.entry.target[i];

                if (write_left < target->length) {
                    target->length = write_left;
                    write_left     = 0;
                } else {
                    write_left -= target->length;
                }

                if (target->length) {

                    segment_niov = evpl_rpc2_iovec_cursor_move(&write_cursor, &request->msg->dbuf, &segment_iov,
                                                               target->length);

                    evpl_rpc2_abort_if(segment_niov < 0,
                                       "Failed to move segment iovec");

                    evpl_rdma_write(evpl, request->bind,
                                    target->handle, target->offset,
                                    segment_iov, segment_niov,
                                    EVPL_RDMA_FLAG_TAKE_REF,
                                    NULL, NULL);
                }
            }
        }

        if (request->reply_segments.num_segments > 0) {

            /* What the Requester actually offered.  The distribution loop
             * below caps each segment at the bytes still to place, so without
             * this check a Reply larger than the chunk simply loses its tail:
             * the segments fill up, `left` never reaches zero, and a Reply
             * short by exactly the overflow is announced as complete. */
            reply_chunk_cap = 0;

            for (i = 0; i < reply_chunk.num_target; i++) {
                reply_chunk_cap += reply_chunk.target[i].length;
            }

            /* RFC 8166 sec 4.5: a Reply chunk too small to hold the Reply is
             * ERR_CHUNK.  Telling the Requester is what lets it retry with a
             * chunk that fits; silently falling back to an inline Reply would
             * work once but leave it offering the same short chunk forever,
             * and truncating would be worse still. */
            if (reply_chunk_len > 512 &&
                (uint32_t) reply_chunk_len > reply_chunk_cap) {
                evpl_rpc2_error(
                    "rpc2 reply of %d bytes exceeds the %u-byte reply chunk offered; ERR_CHUNK",
                    reply_chunk_len, reply_chunk_cap);

                evpl_iovecs_release_internal(evpl, msg_iov, msg_niov);

                evpl_rpc2_send_rdma_error(evpl, request->bind, request->xid,
                                          request->rdma_credits, ERR_CHUNK);

                evpl_rpc2_request_free(request->thread, request);
                return 0;
            }

            if (reply_chunk_len > 512) {
                reduce = 1;

                rdma_msg.rdma_body.proc                  = RDMA_NOMSG;
                rdma_msg.rdma_body.rdma_nomsg.rdma_reads = NULL;

                left = reply_chunk_len;

                for (i = 0; i < reply_chunk.num_target; i++) {

                    chunk = reply_chunk.target[i].length;

                    if (left < chunk) {
                        chunk = left;
                    }

                    reply_chunk.target[ i].length = chunk;

                    left -= chunk;
                }

            } else {

                for (i = 0; i < reply_chunk.num_target; i++) {
                    reply_chunk.target[ i].length = 0;
                }
            }
        }

        offset = marshall_length_rdma_msg(&rdma_msg);

        msg_iov[0].data    = (char *) msg_iov[0].data + reserve - (rpc_len + offset);
        msg_iov[0].length -= reserve - (rpc_len + offset);
        length            -= reserve - (rpc_len + offset);

        reply_niov = 1;
        iov        = msg_iov[0];

        marshall_rdma_msg(&rdma_msg, &iov, &reply_iov, &reply_niov, NULL, 0);

        /* Release the RDMA header iovec - marshall_rpc_msg will create its own */
        evpl_iovec_release_internal(evpl, &reply_iov);

    } else {
        offset = 4;

        msg_iov[0].data    = (char *) msg_iov[0].data + reserve - (rpc_len + offset);
        msg_iov[0].length -= reserve - (rpc_len + offset);
        length            -= reserve - (rpc_len + offset);
    }

    iov = msg_iov[0];

    reply_niov = 1;
    reply_len  = marshall_rpc_msg(&rpc_reply, &iov, &reply_iov, &reply_niov, NULL, offset);

    evpl_iovec_release_internal(evpl, &reply_iov);

    evpl_rpc2_abort_if(reply_len != rpc_len + offset,
                       "marshalled reply length mismatch %d != %d", reply_len, rpc_len + offset);

    if (!rdma) {
        hdr = rpc2_hton32((length - 4) | 0x80000000);
        memcpy(msg_iov[0].data, &hdr, sizeof(hdr));
    }

    if (request->metric) {
        prometheus_time_histogram_sample(request->metric, &request->timestamp);
    }

    if (reduce) {

        final_reply_iov = xdr_dbuf_alloc_space(sizeof(*final_reply_iov), &request->msg->dbuf);

        evpl_rpc2_abort_if(final_reply_iov == NULL, "Failed to allocate reply iovec");

        evpl_iovec_clone_segment(final_reply_iov, &msg_iov[0], 0, offset);
        final_reply_niov   = 1;
        final_reply_length = offset;

        msg_iov[0].data    = (char *) msg_iov[0].data + offset;
        msg_iov[0].length -= offset;

        evpl_rpc2_iovec_cursor_init(&reply_cursor, msg_iov, msg_niov);

        for (i = 0; i < reply_chunk.num_target; i++) {

            if (reply_chunk.target[i].length == 0) {
                continue;
            }

            segment_niov = evpl_rpc2_iovec_cursor_move(&reply_cursor, &request->msg->dbuf, &reply_segment_iov,
                                                       reply_chunk.target[i].length);

            evpl_rpc2_abort_if(segment_niov < 0,
                               "Failed to move reply segment iovec");

            evpl_rdma_write(evpl, request->bind,
                            reply_chunk.target[i].handle,
                            reply_chunk.target[i].offset,
                            reply_segment_iov, segment_niov,
                            EVPL_RDMA_FLAG_TAKE_REF,
                            NULL, NULL);
        }

        /*
         * Release msg_iov - we've taken new references for final_reply_iov
         * and reply_segment_iov. The original msg_iov is no longer needed.
         */
        evpl_iovecs_release_internal(evpl, msg_iov, msg_niov);

    } else {
        final_reply_iov    = msg_iov;
        final_reply_niov   = msg_niov;
        final_reply_length = length;
    }

    evpl_rpc2_dispatch_reply(evpl, request, final_reply_iov, final_reply_niov, final_reply_length);

    return 0;
} /* evpl_rpc2_send_reply */


static inline int
evpl_rpc2_send_reply_error(
    struct evpl              *evpl,
    struct evpl_rpc2_request *request,
    int                       accept_error)
{
    struct evpl_iovec msg_iov;
    int               msg_niov = 1;

    msg_niov = evpl_iovec_alloc(evpl, 4096, 0, 1, 0, &msg_iov);

    return evpl_rpc2_send_reply(evpl, request, NULL, &msg_iov, msg_niov, 4096, 4096,
                                MSG_ACCEPTED, accept_error);
} /* evpl_rpc2_send_reply_error */

/*
 * Send an authentication error reply (MSG_DENIED, AUTH_ERROR).
 *
 * This is used to reject calls with invalid authentication flavors.
 */
static inline int
evpl_rpc2_send_reply_denied(
    struct evpl              *evpl,
    struct evpl_rpc2_request *request,
    int                       auth_error)
{
    struct evpl_iovec msg_iov;
    int               msg_niov = 1;

    msg_niov = evpl_iovec_alloc(evpl, 4096, 0, 1, 0, &msg_iov);

    return evpl_rpc2_send_reply(evpl, request, NULL, &msg_iov, msg_niov, 4096, 4096,
                                MSG_DENIED, auth_error);
} /* evpl_rpc2_send_reply_denied */

/*
 * Reject a CALL whose RPC version is not 2 (MSG_DENIED, RPC_MISMATCH).
 *
 * The supported RPC version range (low = high = 2) is filled in by
 * evpl_rpc2_send_reply's RPC_MISMATCH branch.
 */
static inline int
evpl_rpc2_send_reply_mismatch(
    struct evpl              *evpl,
    struct evpl_rpc2_request *request)
{
    struct evpl_iovec msg_iov;
    int               msg_niov = 1;

    msg_niov = evpl_iovec_alloc(evpl, 4096, 0, 1, 0, &msg_iov);

    return evpl_rpc2_send_reply(evpl, request, NULL, &msg_iov, msg_niov, 4096, 4096,
                                MSG_DENIED, RPC_MISMATCH);
} /* evpl_rpc2_send_reply_mismatch */


static inline int
evpl_rpc2_send_reply_success(
    struct evpl                 *evpl,
    struct evpl_rpc2_encoding   *encoding,
    const struct evpl_rpc2_verf *verf,
    struct evpl_iovec           *msg_iov,
    int                          msg_niov,
    int                          length)
{
    struct evpl_rpc2_request *request = evpl_rpc2_request_from_encoding(encoding);

    return evpl_rpc2_send_reply(evpl, request, verf, msg_iov, msg_niov, length,
                                request->program->reserve, MSG_ACCEPTED, SUCCESS);
} /* evpl_rpc2_send_reply_success */

/* ===================== RPCSEC_GSS (RFC 2203 / RFC 5403) =====================
 *
 * libevpl owns the RPC-level framing: the rpc_gss_cred_t credential, the
 * context-establishment handshake (carried on the program NULL procedure),
 * the per-request call verifier and sequence-number replay window, and the
 * reply verifier.  A registered provider (evpl_rpc2_set_gss_provider) wraps
 * the actual GSS mechanism (Kerberos).  All three services are implemented:
 * authentication (rpc_gss_svc_none, sec=krb5), integrity (svc_integrity,
 * sec=krb5i) and privacy (svc_privacy, sec=krb5p).
 */

/* rpc_gss_proc_t */
#define RPCSEC_GSS_DATA             0
#define RPCSEC_GSS_INIT             1
#define RPCSEC_GSS_CONTINUE_INIT    2
#define RPCSEC_GSS_DESTROY          3

#define RPCSEC_GSS_VERS_1           1
/* Per RFC 2203: sequence numbers must stay below this; past it the client
 * is expected to create a new context. */
#define RPCSEC_GSS_MAXSEQ           0x80000000u
/* Replay window we advertise and enforce.  Bounded by the uint64 bitmap. */
#define RPCSEC_GSS_SEQ_WINDOW       64

/* GSS major status values emitted in rpc_gss_init_res. */
#define EVPL_GSS_S_COMPLETE         0x00000000u
#define EVPL_GSS_S_CONTINUE_NEEDED  0x00000001u
#define EVPL_GSS_S_FAILURE          0x000d0000u

/* Headroom reserved at the front of an init-response buffer for the RPC
 * reply header plus an RPCSEC_GSS verifier (a GSS MIC). */
#define EVPL_RPC2_GSS_REPLY_RESERVE 1024

/* Contexts examined by the sweep that runs ahead of each INIT. */
#define EVPL_RPC2_GSS_INIT_SWEEP    16

struct evpl_rpc2_gss_context {
    uint32_t                             handle; /* server-minted; uthash key */
    void                                *gss_ctx; /* provider context cookie */
    /* References: one for membership of the table, one for each request that
     * is using the context.  The provider's context is destroyed, and this
     * structure freed, when the last is dropped, so a context that is reaped
     * while a call is in the middle of its crypto stays valid until that call
     * is done with it.  Taken under evpl_rpc2_gss_lock; dropped anywhere. */
    _Atomic uint32_t                     refs;
    /* Set, under evpl_rpc2_gss_lock, when the context leaves the table.  Such
     * a context can no longer be found by handle. */
    int                                  unlinked;
    /* Serializes the provider's per-message calls (get_mic, verify_mic, wrap,
     * unwrap) on this context's gss_ctx, so one gss_ctx_id_t is never used
     * from two threads at once whatever the provider promises.  Calls on
     * different contexts run in parallel.  Never held while taking
     * evpl_rpc2_gss_lock. */
    evpl_mutex_t                         use_lock;
    int                                  established;
    uint32_t                             service; /* last service seen (informational) */
    /* Sliding replay window: seq_high is the largest accepted seq_num;
     * bit i of seq_mask marks (seq_high - i) as already seen. */
    uint32_t                             seq_high;
    uint64_t                             seq_mask;
    char                                 principal[EVPL_RPC2_GSS_PRINCIPAL_MAX];
    /* The accepting side's name as the provider reported it at completion. */
    char                                 acceptor[EVPL_RPC2_GSS_PRINCIPAL_MAX];
    uint64_t                             expiry_ns; /* monotonic; 0 = no expiry */
    uint64_t                             last_used_ns; /* monotonic */
    /* Eviction at the cap takes the head of lru (least recently used).  The
     * sweep walks age (insertion order) from a rolling cursor and applies both
     * the expiry test and the idle test, so it also visits contexts that were
     * used recently. */
    struct evpl_rpc2_gss_context        *lru_prev, *lru_next;
    struct evpl_rpc2_gss_context        *age_prev, *age_next;
    /* RPCSEC_GSS handles are server-global (a context established on one
     * connection may be presented on another -- NFSv4.1 session trunking /
     * BIND_CONN_TO_SESSION), so the table below is process-wide rather than
     * per-connection.  Contexts outlive connections.  A context is reclaimed
     * by DESTROY, by expiry, by the idle sweep, by eviction at the cap, or by
     * evpl_rpc2_gss_revoke_acceptor.  The provider that accepted it is kept
     * so that it can be destroyed on any thread, an rpc2 thread or not. */
    const struct evpl_rpc2_gss_provider *provider;
    void                                *provider_arg;
    struct UT_hash_handle                hh;
};

/*
 * Process-global RPCSEC_GSS context registry.  Handles are unique server-wide
 * so a context can be looked up regardless of which connection (or rpc2
 * thread) a DATA request arrives on.
 *
 * evpl_rpc2_gss_lock protects the table, its lists, the counters, and each
 * context's replay window and last-used time.  It is held only for those, and
 * for the provider's accept(), acceptor_name() and context_time() calls, which
 * run once when a context is established; it is NOT held across the
 * per-message crypto (get_mic, verify_mic, wrap, unwrap), which used to make
 * every krb5i and krb5p request on every thread queue behind one another.  A
 * request takes a reference on its context under the lock, does its crypto
 * under that context's own use_lock, and drops the reference.  Lock order: the
 * table lock is never taken while a use_lock is held.
 *
 * The provider's destroy() runs without the table lock, on whichever thread
 * drops the last reference: by then the context has left the table and no
 * call is inside it.
 */
static struct evpl_rpc2_gss_context *evpl_rpc2_gss_table       = NULL;
static evpl_mutex_t                  evpl_rpc2_gss_lock        = EVPL_MUTEX_INITIALIZER;
static uint32_t                      evpl_rpc2_gss_next_handle = 0;
static struct evpl_rpc2_gss_context *evpl_rpc2_gss_lru         = NULL;    /* head: least recently used */
static struct evpl_rpc2_gss_context *evpl_rpc2_gss_age         = NULL;    /* insertion order */
static struct evpl_rpc2_gss_context *evpl_rpc2_gss_age_cursor  = NULL;    /* next context the sweep examines */

static struct evpl_rpc2_gss_limits   evpl_rpc2_gss_limits = {
    .idle_s           = EVPL_RPC2_GSS_DEFAULT_IDLE_S,
    .max_contexts     = EVPL_RPC2_GSS_DEFAULT_MAX,
    .evict_min_idle_s = EVPL_RPC2_GSS_DEFAULT_EVICT_S,
};
static struct evpl_rpc2_gss_stats    evpl_rpc2_gss_stats_g;

/* Added to the context clock by evpl_rpc2_gss_test_advance_clock(), so that
 * a test can let a context's lifetime or idle timeout lapse without waiting. */
static _Atomic uint64_t              evpl_rpc2_gss_clock_offset_ns;

static uint64_t
evpl_rpc2_gss_now_ns(void)
{
    struct timespec ts;

    evpl_clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t) ts.tv_sec * 1000000000ull + (uint64_t) ts.tv_nsec +
           atomic_load(&evpl_rpc2_gss_clock_offset_ns);
} /* evpl_rpc2_gss_now_ns */

SYMBOL_EXPORT void
evpl_rpc2_gss_test_advance_clock(uint64_t ns)
{
    atomic_fetch_add(&evpl_rpc2_gss_clock_offset_ns, ns);
} /* evpl_rpc2_gss_test_advance_clock */

/*
 * Log at most once per EVPL_RPC2_GSS_LOG_INTERVAL_NS for each call site slot,
 * so a full table or a failing provider is visible at the default log level
 * without a flood: every refused INIT or dropped reply would otherwise write a
 * line.
 */
#define EVPL_RPC2_GSS_LOG_INTERVAL_NS 10000000000ull
#define EVPL_RPC2_GSS_LOG_REFUSED     0
#define EVPL_RPC2_GSS_LOG_DROPPED     1

static _Atomic uint64_t evpl_rpc2_gss_log_last[2];

static int
evpl_rpc2_gss_log_allowed(int slot)
{
    uint64_t now  = evpl_rpc2_gss_now_ns();
    uint64_t last = atomic_load(&evpl_rpc2_gss_log_last[slot]);

    if (last && now - last < EVPL_RPC2_GSS_LOG_INTERVAL_NS) {
        return 0;
    }
    return atomic_compare_exchange_strong(&evpl_rpc2_gss_log_last[slot],
                                          &last, now);
} /* evpl_rpc2_gss_log_allowed */

/*
 * A krb5i or krb5p reply whose results could not be wrapped is not sent.  The
 * wrap looks the context up by handle, and the context can have been reaped
 * (ticket expiry, idle, eviction at the cap) while the call ran; that is the
 * expected case and is logged at debug level only.  Any other cause (an
 * allocation failure, an oversize MIC, the provider failing) leaves the
 * context alive, so the client's retransmit is wrapped and dropped again: the
 * mount hangs, and that is logged as an error, rate limited.
 *
 * The results must not go out in the clear under a service that promises
 * integrity or privacy; the client times out, retries and, if the context is
 * gone, is answered CTXPROBLEM and starts a new context.  The replay-cache
 * capture has already run.
 */
static void
evpl_rpc2_gss_drop_unwrapped_reply(
    struct evpl              *evpl,
    struct evpl_rpc2_request *request,
    struct evpl_iovec        *msg_iov,
    int                       msg_niov,
    int                       context_gone)
{
    evpl_mutex_lock(&evpl_rpc2_gss_lock);
    evpl_rpc2_gss_stats_g.replies_dropped++;
    evpl_mutex_unlock(&evpl_rpc2_gss_lock);

    if (context_gone) {
        evpl_rpc2_debug("rpc2 dropped the reply to xid %u: its GSS context "
                        "(handle %u) is gone", request->xid,
                        request->gss_handle);
    } else if (evpl_rpc2_gss_log_allowed(EVPL_RPC2_GSS_LOG_DROPPED)) {
        evpl_rpc2_error("rpc2 dropped the reply to xid %u: the GSS wrap "
                        "failed for a live context (handle %u, service %u); "
                        "the client's retries will fail the same way "
                        "(logged at most every 10 s)",
                        request->xid, request->gss_handle,
                        request->gss_service);
    }
    evpl_iovecs_release_internal(evpl, msg_iov, msg_niov);
    evpl_rpc2_request_free(request->thread, request);
} /* evpl_rpc2_gss_drop_unwrapped_reply */

SYMBOL_EXPORT void
evpl_rpc2_gss_set_limits(const struct evpl_rpc2_gss_limits *limits)
{
    evpl_mutex_lock(&evpl_rpc2_gss_lock);
    /* NULL, or a zero field, selects the default. */
    evpl_rpc2_gss_limits.idle_s =
        limits && limits->idle_s ? limits->idle_s : EVPL_RPC2_GSS_DEFAULT_IDLE_S;
    evpl_rpc2_gss_limits.max_contexts =
        limits && limits->max_contexts ? limits->max_contexts : EVPL_RPC2_GSS_DEFAULT_MAX;
    evpl_rpc2_gss_limits.evict_min_idle_s =
        limits && limits->evict_min_idle_s ? limits->evict_min_idle_s : EVPL_RPC2_GSS_DEFAULT_EVICT_S;
    evpl_mutex_unlock(&evpl_rpc2_gss_lock);
} /* evpl_rpc2_gss_set_limits */

SYMBOL_EXPORT void
evpl_rpc2_gss_get_limits(struct evpl_rpc2_gss_limits *limits)
{
    evpl_mutex_lock(&evpl_rpc2_gss_lock);
    *limits = evpl_rpc2_gss_limits;
    evpl_mutex_unlock(&evpl_rpc2_gss_lock);
} /* evpl_rpc2_gss_get_limits */

SYMBOL_EXPORT void
evpl_rpc2_gss_get_stats(struct evpl_rpc2_gss_stats *stats)
{
    evpl_mutex_lock(&evpl_rpc2_gss_lock);
    *stats      = evpl_rpc2_gss_stats_g;
    stats->live = HASH_CNT(hh, evpl_rpc2_gss_table);
    evpl_mutex_unlock(&evpl_rpc2_gss_lock);
} /* evpl_rpc2_gss_get_stats */

/*
 * Ceiling on a peer-minted context handle we will hold as a client.  The
 * handle is opaque to us -- this server mints a uint32, others mint what they
 * like -- so the only requirement is that it be large enough for real
 * implementations and bounded so a hostile length cannot size an allocation.
 */
#define EVPL_RPC2_GSS_MAX_HANDLE 64

/* Ceiling on a MIC we will emit as a call verifier.  krb5 aes256 is 28 bytes;
 * this is loose because it only sizes a stack buffer, and a mechanism whose
 * MIC does not fit is refused rather than truncated. */
#define EVPL_RPC2_GSS_MAX_MIC    128

/* Decoded rpc_gss_cred_t (version 1). */
struct evpl_rpc2_gss_cred {
    uint32_t       version;
    uint32_t       proc;
    uint32_t       seq;
    uint32_t       service;
    const uint8_t *handle;
    uint32_t       handle_len;
};

/*
 * A client-side RPCSEC_GSS context.
 *
 * The server keeps its half in evpl_rpc2_gss_context, keyed by a handle it
 * minted; this is the initiator's mirror.  It owns the mechanism context, the
 * handle the acceptor gave back, and the sequence number RFC 2203 section
 * 5.3.1 requires every call to carry and never repeat.
 *
 * Deliberately per-connection rather than per-thread: a context is established
 * over one connection and the acceptor scopes it there, so sharing one across
 * connections would present a handle the peer does not recognise.
 */
struct evpl_rpc2_gss_client {
    const struct evpl_rpc2_gss_provider *provider;
    void                                *provider_arg;
    void                                *gss_ctx;
    uint32_t                             service;
    /* Next sequence number.  Starts at 1: zero is legal but wastes the one
     * value a peer's replay window starts out having already seen. */
    uint32_t                             seq;
    uint8_t                              handle[EVPL_RPC2_GSS_MAX_HANDLE];
    uint32_t                             handle_len;

    /* The rpc2 thread that owns the connection this context was created on,
     * recorded at create and never cleared.  Destroy asserts the caller is on
     * its owner thread through this pointer, not through conn.  The assert
     * reads the thread's evpl and owner fields, so the context must be
     * destroyed before the thread is.  Destroy still walks conn->pending_calls
     * and, for an established context, sends through conn, so it does not
     * survive a connection that has already been freed; that remains a known
     * limit. */
    const struct evpl_rpc2_thread       *thread;

    /* Live only while the handshake is in flight. */
    struct evpl_rpc2_program            *program;
    struct evpl_rpc2_conn               *conn;
    char                                *target;
    evpl_rpc2_gss_client_callback_t      callback;
    void                                *callback_arg;
    int                                  established;
    /* The mechanism reported GSS_S_COMPLETE on the leg we last sent.  With a
     * service ticket in hand krb5 finishes in one, so the acceptor's reply is
     * an acknowledgement rather than a token to feed back -- and feeding it
     * back anyway would start a second context, leaving us signing with one
     * the acceptor never agreed to. */
    int                                  mech_complete;
};

/* --- minimal big-endian XDR cursors over contiguous byte buffers --- */

static inline uint32_t
evpl_rpc2_gss_pad4(uint32_t len)
{
    return (len + 3) & ~3u;
} /* evpl_rpc2_gss_pad4 */

static int
evpl_rpc2_gss_rd_u32(
    const uint8_t **p,
    const uint8_t  *end,
    uint32_t       *v)
{
    if (*p + 4 > end) {
        return -1;
    }
    *v = ((uint32_t) (*p)[0] << 24) | ((uint32_t) (*p)[1] << 16) |
        ((uint32_t) (*p)[2] << 8) | (uint32_t) (*p)[3];
    *p += 4;
    return 0;
} /* evpl_rpc2_gss_rd_u32 */

static int
evpl_rpc2_gss_rd_opaque(
    const uint8_t **p,
    const uint8_t  *end,
    const uint8_t **data,
    uint32_t       *len)
{
    uint32_t l, padded;

    if (evpl_rpc2_gss_rd_u32(p, end, &l)) {
        return -1;
    }
    padded = evpl_rpc2_gss_pad4(l);
    if (*p + padded > end) {
        return -1;
    }
    *data = *p;
    *len  = l;
    *p   += padded;
    return 0;
} /* evpl_rpc2_gss_rd_opaque */

static int
evpl_rpc2_gss_wr_u32(
    uint8_t **p,
    uint8_t  *end,
    uint32_t  v)
{
    if (*p + 4 > end) {
        return -1;
    }
    (*p)[0] = (v >> 24) & 0xff;
    (*p)[1] = (v >> 16) & 0xff;
    (*p)[2] = (v >> 8) & 0xff;
    (*p)[3] = v & 0xff;
    *p     += 4;
    return 0;
} /* evpl_rpc2_gss_wr_u32 */

static int
evpl_rpc2_gss_wr_opaque(
    uint8_t   **p,
    uint8_t    *end,
    const void *data,
    uint32_t    len)
{
    uint32_t padded = evpl_rpc2_gss_pad4(len);

    if (evpl_rpc2_gss_wr_u32(p, end, len)) {
        return -1;
    }
    if (*p + padded > end) {
        return -1;
    }
    /* A zero-length opaque is a legal encoding and its data pointer is then
     * meaningless -- an establishment leg with no token to send is exactly
     * that -- so the copy is conditional on there being something to copy. */
    if (len) {
        memcpy(*p, data, len);
    }

    if (padded > len) {
        memset(*p + len, 0, padded - len);
    }
    *p += padded;
    return 0;
} /* evpl_rpc2_gss_wr_opaque */

/* Copy `len` bytes starting at byte offset `off` across an iovec array. */
static int
evpl_rpc2_iov_gather(
    struct evpl_iovec *iov,
    int                niov,
    uint32_t           off,
    void              *dst,
    uint32_t           len)
{
    uint8_t *d      = dst;
    uint32_t copied = 0;
    int      i;

    for (i = 0; i < niov && copied < len; i++) {
        uint32_t ilen = iov[i].length;
        uint32_t avail, n;

        if (off >= ilen) {
            off -= ilen;
            continue;
        }
        avail = ilen - off;
        n     = len - copied;
        if (n > avail) {
            n = avail;
        }
        memcpy(d + copied, (uint8_t *) iov[i].data + off, n);
        copied += n;
        off     = 0;
    }
    return copied == len ? 0 : -1;
} /* evpl_rpc2_iov_gather */

static int
evpl_rpc2_gss_decode_cred(
    const void                *blob,
    uint32_t                   bloblen,
    struct evpl_rpc2_gss_cred *c)
{
    const uint8_t *p   = blob;
    const uint8_t *end = (const uint8_t *) blob + bloblen;

    if (evpl_rpc2_gss_rd_u32(&p, end, &c->version) ||
        evpl_rpc2_gss_rd_u32(&p, end, &c->proc) ||
        evpl_rpc2_gss_rd_u32(&p, end, &c->seq) ||
        evpl_rpc2_gss_rd_u32(&p, end, &c->service) ||
        evpl_rpc2_gss_rd_opaque(&p, end, &c->handle, &c->handle_len)) {
        return -1;
    }
    return 0;
} /* evpl_rpc2_gss_decode_cred */

/* --- process-global context table --- */
/* The following helpers operate on the global table and assume the caller
 * holds evpl_rpc2_gss_lock. */

static struct evpl_rpc2_gss_context *
evpl_rpc2_gss_ctx_lookup(uint32_t handle)
{
    struct evpl_rpc2_gss_context *ctx;

    HASH_FIND(hh, evpl_rpc2_gss_table, &handle, sizeof(handle), ctx);
    return ctx;
} /* evpl_rpc2_gss_ctx_lookup */

static struct evpl_rpc2_gss_context *
evpl_rpc2_gss_ctx_create(struct evpl_rpc2_thread *thread)
{
    struct evpl_rpc2_gss_context *ctx = evpl_zalloc(sizeof(*ctx));

    /* Handle 0 is reserved to mean "no handle" on the wire (INIT). */
    do {
        ctx->handle = ++evpl_rpc2_gss_next_handle;
    } while (ctx->handle == 0 || evpl_rpc2_gss_ctx_lookup(ctx->handle));

    ctx->last_used_ns = evpl_rpc2_gss_now_ns();
    ctx->provider     = thread->gss_provider;
    ctx->provider_arg = thread->gss_provider_arg;
    atomic_store(&ctx->refs, 1);       /* the table's */
    evpl_mutex_init(&ctx->use_lock, NULL);
    HASH_ADD(hh, evpl_rpc2_gss_table, handle, sizeof(ctx->handle), ctx);
    DL_APPEND2(evpl_rpc2_gss_lru, ctx, lru_prev, lru_next);
    DL_APPEND2(evpl_rpc2_gss_age, ctx, age_prev, age_next);
    return ctx;
} /* evpl_rpc2_gss_ctx_create */

/* Take a reference on a context found in the table.  Caller holds
 * evpl_rpc2_gss_lock. */
static void
evpl_rpc2_gss_ctx_ref(struct evpl_rpc2_gss_context *ctx)
{
    atomic_fetch_add(&ctx->refs, 1);
} /* evpl_rpc2_gss_ctx_ref */

/* Drop a reference.  The last one destroys the provider's context and frees
 * this one.  Needs no lock: a context with no references has left the table,
 * so nothing can find it, and nobody is using it. */
static void
evpl_rpc2_gss_ctx_put(
    struct evpl_rpc2_thread      *thread,
    struct evpl_rpc2_gss_context *ctx)
{
    /* thread may be NULL: evpl_rpc2_gss_revoke_acceptor drops the table's
     * reference from outside any rpc2 thread, and the last reference may be
     * dropped on another thread than the one that accepted the context, so
     * the provider comes from the context. */
    (void) thread;

    if (atomic_fetch_sub(&ctx->refs, 1) != 1) {
        return;
    }
    if (ctx->gss_ctx && ctx->provider && ctx->provider->destroy) {
        ctx->provider->destroy(ctx->provider_arg, ctx->gss_ctx);
    }
    evpl_mutex_destroy(&ctx->use_lock);
    evpl_free(ctx);
} /* evpl_rpc2_gss_ctx_put */

/*
 * Remove a context from the table and drop the table's reference.  The
 * context can no longer be found by handle; if a request is still using it,
 * it lives until that request is done.  Caller holds evpl_rpc2_gss_lock.
 * Calling it again for a context already removed does nothing.  thread may
 * be NULL (see evpl_rpc2_gss_ctx_put).
 */
static void
evpl_rpc2_gss_ctx_unlink(
    struct evpl_rpc2_thread      *thread,
    struct evpl_rpc2_gss_context *ctx)
{
    if (ctx->unlinked) {
        return;
    }
    ctx->unlinked = 1;

    if (evpl_rpc2_gss_age_cursor == ctx) {
        evpl_rpc2_gss_age_cursor = ctx->age_next;
    }
    DL_DELETE2(evpl_rpc2_gss_lru, ctx, lru_prev, lru_next);
    DL_DELETE2(evpl_rpc2_gss_age, ctx, age_prev, age_next);
    HASH_DELETE(hh, evpl_rpc2_gss_table, ctx);
    evpl_rpc2_gss_ctx_put(thread, ctx);
} /* evpl_rpc2_gss_ctx_unlink */

/* Record a use: move the context to the most-recently-used end. */
static void
evpl_rpc2_gss_lru_touch(struct evpl_rpc2_gss_context *ctx)
{
    ctx->last_used_ns = evpl_rpc2_gss_now_ns();
    DL_DELETE2(evpl_rpc2_gss_lru, ctx, lru_prev, lru_next);
    DL_APPEND2(evpl_rpc2_gss_lru, ctx, lru_prev, lru_next);
} /* evpl_rpc2_gss_lru_touch */

/*
 * Examine up to `budget` contexts from the rolling cursor and reap the expired
 * and idle ones.  Caller holds evpl_rpc2_gss_lock.  Returns the number reaped.
 * A context still being established (not yet complete) has no expiry but is
 * subject to the idle test, so an abandoned half-built context is reclaimed.
 * CONTINUE_INIT does not refresh the last-used time, so a handshake whose legs
 * together outlast the idle timeout can be reaped part way through.
 */
static int
evpl_rpc2_gss_sweep(
    struct evpl_rpc2_thread *thread,
    int                      budget)
{
    uint64_t now      = evpl_rpc2_gss_now_ns();
    uint32_t idle_s   = evpl_rpc2_gss_limits.idle_s;
    uint64_t idle     = (uint64_t) idle_s * 1000000000ull;
    uint32_t live     = HASH_CNT(hh, evpl_rpc2_gss_table);
    int      examined = 0;

    /* Never more than one pass over the table: with a small table the cursor
     * would otherwise wrap and look at the same contexts again. */
    if ((uint32_t) budget > live) {
        budget = (int) live;
    }

    for (int i = 0; i < budget && evpl_rpc2_gss_age; i++) {
        struct evpl_rpc2_gss_context *ctx = evpl_rpc2_gss_age_cursor ?
            evpl_rpc2_gss_age_cursor : evpl_rpc2_gss_age;

        /* A NULL cursor means "start at the head" on the next pass. */
        evpl_rpc2_gss_age_cursor = ctx->age_next;
        examined++;

        if (ctx->expiry_ns && now >= ctx->expiry_ns) {
            evpl_rpc2_gss_stats_g.reaped_expired++;
            evpl_rpc2_debug("rpcsec_gss: reaped expired context %u", ctx->handle);
        } else if (idle_s != EVPL_RPC2_GSS_INDEFINITE &&
                   now - ctx->last_used_ns >= idle) {
            evpl_rpc2_gss_stats_g.reaped_idle++;
            evpl_rpc2_debug("rpcsec_gss: reaped idle context %u", ctx->handle);
        } else {
            continue;
        }
        evpl_rpc2_gss_ctx_unlink(thread, ctx);
    }
    return examined;
} /* evpl_rpc2_gss_sweep */

/*
 * The periodic sweep.  The period is EVPL_RPC2_GSS_SWEEP_PERIOD_US unless the
 * environment variable EVPL_RPC2_GSS_SWEEP_PERIOD_MS names another, read once
 * when the thread is created; that variable exists for the tests, which cannot
 * wait a minute, and is not part of the supported interface.
 *
 * Each firing examines at most EVPL_RPC2_GSS_SWEEP_TOTAL contexts, in chunks of
 * EVPL_RPC2_GSS_SWEEP_CHUNK, taking the global lock afresh for every chunk so
 * that the calls of every other thread are never held up for more than a chunk.
 * The cursor persists across firings, so a table larger than one firing's
 * budget is covered over several.  A thread with no provider does nothing: the
 * provider is registered after the thread is created.
 */
#define EVPL_RPC2_GSS_SWEEP_PERIOD_US 60000000ull
#define EVPL_RPC2_GSS_SWEEP_CHUNK     64
#define EVPL_RPC2_GSS_SWEEP_TOTAL     1024

static void
evpl_rpc2_gss_timer(
    struct evpl       *evpl,
    struct evpl_timer *timer)
{
    struct evpl_rpc2_thread *thread = container_of(timer,
                                                   struct evpl_rpc2_thread,
                                                   gss_sweep_timer);

    (void) evpl;

    if (!thread->gss_provider) {
        return;
    }

    for (int done = 0; done < EVPL_RPC2_GSS_SWEEP_TOTAL;
         done += EVPL_RPC2_GSS_SWEEP_CHUNK) {
        int examined;

        evpl_mutex_lock(&evpl_rpc2_gss_lock);
        examined = evpl_rpc2_gss_sweep(thread, EVPL_RPC2_GSS_SWEEP_CHUNK);
        evpl_mutex_unlock(&evpl_rpc2_gss_lock);

        /* A short chunk means the table is smaller than the chunk: that was
         * a full pass, and a further chunk would only repeat it. */
        if (examined < EVPL_RPC2_GSS_SWEEP_CHUNK) {
            break;
        }
    }
} /* evpl_rpc2_gss_timer */

/*
 * Admission check for a new context, made before the token is parsed.  Caller
 * holds evpl_rpc2_gss_lock.  Below the cap there is nothing to do.  At the cap
 * the INIT may go on only if the least recently used context has been idle at
 * least the eviction floor (an active context is never evicted); otherwise it
 * is refused.  Nothing is evicted here: that waits until the provider has
 * accepted a leg (evpl_rpc2_gss_evict_over_cap), which a bad token or a failed
 * accept never reaches.  Known gap: a first leg that returns continue-needed
 * counts as accepted, so a mechanism that does so without authenticating the
 * peer can still evict an idle context.  Returns 0 to go on, -1 to refuse.
 */
static int
evpl_rpc2_gss_admit(void)
{
    struct evpl_rpc2_gss_context *oldest;
    uint64_t                      floor;

    if (HASH_CNT(hh, evpl_rpc2_gss_table) < evpl_rpc2_gss_limits.max_contexts) {
        return 0;
    }

    oldest = evpl_rpc2_gss_lru;        /* head: least recently used */
    floor  = (uint64_t) evpl_rpc2_gss_limits.evict_min_idle_s * 1000000000ull;

    if (oldest && evpl_rpc2_gss_now_ns() - oldest->last_used_ns >= floor) {
        return 0;
    }

    evpl_rpc2_gss_stats_g.refused++;
    if (evpl_rpc2_gss_log_allowed(EVPL_RPC2_GSS_LOG_REFUSED)) {
        evpl_rpc2_error("rpcsec_gss: INIT refused, the context table is full "
                        "(%u live, max %u) and none has been idle %u s "
                        "(logged at most every 10 s)",
                        (unsigned) HASH_CNT(hh, evpl_rpc2_gss_table),
                        (unsigned) evpl_rpc2_gss_limits.max_contexts,
                        (unsigned) evpl_rpc2_gss_limits.evict_min_idle_s);
    }
    return -1;
} /* evpl_rpc2_gss_admit */

/*
 * Called once accept_sec_context has returned success for a new INIT, whether
 * the leg completed or asked for another (continue-needed); a failed accept
 * never gets here.  The new context is already in the table, so it may hold
 * cap plus one; evict the
 * least recently used context to bring it back.  The new context sits at the
 * most-recently-used end, so it is never the one evicted.  Caller holds
 * evpl_rpc2_gss_lock, so a table that is one over only because of this INIT
 * is not seen by another thread.
 */
static void
evpl_rpc2_gss_evict_over_cap(
    struct evpl_rpc2_thread      *thread,
    struct evpl_rpc2_gss_context *fresh)
{
    struct evpl_rpc2_gss_context *oldest = evpl_rpc2_gss_lru;

    if (HASH_CNT(hh, evpl_rpc2_gss_table) <= evpl_rpc2_gss_limits.max_contexts) {
        return;
    }
    /* The table is over the cap, so it holds at least two contexts and the
     * head of lru is not `fresh`, which was just appended at the other end. */
    if (oldest && oldest != fresh) {
        evpl_rpc2_gss_stats_g.evicted++;
        evpl_rpc2_debug("rpcsec_gss: evicted context %u at the cap",
                        oldest->handle);
        evpl_rpc2_gss_ctx_unlink(thread, oldest);
    }
} /* evpl_rpc2_gss_evict_over_cap */

/*
 * End every established context whose acceptor is `acceptor`.  A client
 * that presents the handle of such a context afterwards gets
 * RPCSEC_GSS_CTXPROBLEM and has to establish a new one, which takes a key the
 * server still holds.  The connections, and whatever the upper protocol keeps
 * per client, are untouched.
 */
SYMBOL_EXPORT int
evpl_rpc2_gss_revoke_acceptor(const char *acceptor)
{
    struct evpl_rpc2_gss_context *ctx, *tmp;
    int                           revoked = 0;

    if (!acceptor || !acceptor[0]) {
        return 0;
    }

    evpl_mutex_lock(&evpl_rpc2_gss_lock);
    HASH_ITER(hh, evpl_rpc2_gss_table, ctx, tmp)
    {
        if (ctx->established && strcmp(ctx->acceptor, acceptor) == 0) {
            evpl_rpc2_gss_ctx_unlink(NULL, ctx);
            revoked++;
        }
    }
    evpl_mutex_unlock(&evpl_rpc2_gss_lock);

    if (revoked) {
        evpl_rpc2_info("rpcsec_gss: revoked %d context(s) of acceptor '%s'",
                       revoked, acceptor);
    }
    return revoked;
} /* evpl_rpc2_gss_revoke_acceptor */

/*
 * Connection teardown does NOT reap GSS contexts.  RPCSEC_GSS context handles
 * are server-global and routinely outlive the connection they were
 * established on: the Linux client establishes contexts via rpc.gssd on a
 * short-lived dedicated connection, then presents the handle on the separate
 * (long-lived) NFS connection.  Reaping on the establishing connection's
 * disconnect would make every such handle unusable.
 *
 * Contexts outlive connections.  A context is reclaimed by DESTROY (which
 * clients send on unmount), by expiry, by the idle sweep, or by eviction at
 * the cap.
 */
static void
evpl_rpc2_gss_conn_cleanup(
    struct evpl_rpc2_thread *thread,
    struct evpl_rpc2_conn   *conn)
{
    (void) thread;
    (void) conn;
} /* evpl_rpc2_gss_conn_cleanup */

/*
 * Advance the replay window for a DATA request.  Returns 0 if the sequence
 * number is fresh and acceptable, -1 if it is a replay or has fallen out of
 * the window (caller should silently drop per RFC 2203).
 */
static int
evpl_rpc2_gss_seq_check(
    struct evpl_rpc2_gss_context *ctx,
    uint32_t                      seq)
{
    uint32_t diff;

    if (seq > RPCSEC_GSS_MAXSEQ) {
        return -1;
    }

    if (seq > ctx->seq_high) {
        uint32_t shift = seq - ctx->seq_high;

        if (shift >= 64) {
            ctx->seq_mask = 0;
        } else {
            ctx->seq_mask <<= shift;
        }
        ctx->seq_mask |= 1;
        ctx->seq_high  = seq;
        return 0;
    }

    diff = ctx->seq_high - seq;
    if (diff >= RPCSEC_GSS_SEQ_WINDOW) {
        return -1; /* too old */
    }
    if (ctx->seq_mask & (1ULL << diff)) {
        return -1; /* replay */
    }
    ctx->seq_mask |= (1ULL << diff);
    return 0;
} /* evpl_rpc2_gss_seq_check */

/*
 * Integrity service (krb5i): the call arguments are wrapped as
 *   rpc_gss_integ_data { opaque databody<>; opaque checksum<>; }
 * where databody = XDR(seq_num) || XDR(proc_args) and checksum is a GSS MIC
 * over databody.  Verify the checksum and the embedded seq, then repoint
 * (*iov_p, *niov_p, *len_p) to the inner proc arguments (databody after the
 * 4-byte seq), so normal program dispatch sees the unwrapped call.
 *
 * databody spans the whole call arguments, so for a WRITE it is the payload:
 * this runs without copying it.  The verified range is a ref-counted view of
 * the receive buffers, and the inner arguments are that view trimmed past the
 * seq -- the same zero-copy shape the unauthenticated path gets from
 * evpl_rpc2_iovec_skip.  Only a provider that cannot verify a scattered MIC
 * falls back to gathering, and then from the bulk allocator.
 *
 * Must be called with ctx->use_lock held (it touches ctx->gss_ctx).
 * Returns 0 on success, -1 on a framing/verification failure.
 */
static int
evpl_rpc2_gss_unwrap_integrity(
    struct evpl_rpc2_request     *request,
    struct evpl_rpc2_gss_context *ctx,
    uint32_t                      seq,
    struct evpl_iovec           **iov_p,
    int                          *niov_p,
    int                          *len_p)
{
    struct evpl_rpc2_thread *thread = request->thread;
    struct evpl             *evpl   = thread->evpl;
    struct xdr_dbuf         *dbuf   = &request->msg->dbuf;
    struct evpl_iovec       *iov    = *iov_p;
    int                      niov   = *niov_p;
    uint8_t                  lenbuf[4];
    const uint8_t           *lp;
    uint32_t                 db_len, ck_off, ck_len, embedded, inner_len;
    uint8_t                 *checksum;
    struct evpl_iovec       *body, *inner;
    int                      nbody, ninner, rc;

    /* databody length prefix */
    if (evpl_rpc2_iov_gather(iov, niov, 0, lenbuf, 4)) {
        return -1;
    }
    lp = lenbuf;
    if (evpl_rpc2_gss_rd_u32(&lp, lenbuf + 4, &db_len) || db_len < 4) {
        return -1;
    }

    /* checksum opaque follows the (padded) databody.  Small and needed
     * contiguously by the MIC call, so the request arena is its right home --
     * unlike the databody, which is the whole call arguments. */
    ck_off = 4 + evpl_rpc2_gss_pad4(db_len);
    if (evpl_rpc2_iov_gather(iov, niov, ck_off, lenbuf, 4)) {
        return -1;
    }
    lp = lenbuf;
    evpl_rpc2_gss_rd_u32(&lp, lenbuf + 4, &ck_len);
    checksum = xdr_dbuf_alloc_space(ck_len ? ck_len : 1, dbuf);
    if (!checksum || evpl_rpc2_iov_gather(iov, niov, ck_off + 4, checksum, ck_len)) {
        return -1;
    }

    /* The seq embedded in databody must match the credential seq. */
    if (evpl_rpc2_iov_gather(iov, niov, 4, lenbuf, 4)) {
        return -1;
    }
    lp = lenbuf;
    evpl_rpc2_gss_rd_u32(&lp, lenbuf + 4, &embedded);
    if (embedded != seq) {
        evpl_rpc2_debug("rpcsec_gss: integ seq mismatch embedded=%u cred=%u",
                        embedded, seq);
        return -1;
    }

    /* The databody is the entire call arguments -- an NFS WRITE payload
     * included -- so it is never gathered into the arena: that is a scratch
     * allocator for small encode/decode odds and ends, not for bulk payload.
     * Carve a ref-counted view of [4, 4 + db_len) out of the received iovecs
     * instead and verify the MIC where the bytes already lie.  Only the small
     * array of struct evpl_iovec comes from the arena. */
    body = xdr_dbuf_alloc_space(sizeof(*body) * niov, dbuf);
    if (!body) {
        return -1;
    }
    nbody = evpl_rpc2_iovec_skip(body, iov, niov, 4);
    nbody = evpl_rpc2_iovec_limit(evpl, body, nbody, db_len);
    if (nbody < 0) {
        return -1;
    }

    if (thread->gss_provider->verify_mic_iov) {
        rc = thread->gss_provider->verify_mic_iov(thread->gss_provider_arg,
                                                  ctx->gss_ctx, body, nbody,
                                                  checksum, ck_len);
    } else {
        /* A provider without the scattered entry point still has to see one
         * contiguous block.  Take it from the bulk allocator rather than the
         * arena, so the ceiling is a buffer rather than the arena's scratch
         * budget, and free it as soon as the MIC is checked. */
        struct evpl_iovec flat;
        int               nflat;

        nflat = evpl_iovec_alloc(evpl, db_len, 8, 1, 0, &flat);
        if (nflat != 1) {
            evpl_iovecs_release(evpl, body, nbody);
            return -1;
        }
        if (evpl_rpc2_iov_gather(body, nbody, 0, flat.data, db_len)) {
            evpl_iovec_release(evpl, &flat);
            evpl_iovecs_release(evpl, body, nbody);
            return -1;
        }
        rc = thread->gss_provider->verify_mic(thread->gss_provider_arg,
                                              ctx->gss_ctx, flat.data, db_len,
                                              checksum, ck_len);
        evpl_iovec_release(evpl, &flat);
    }

    if (rc) {
        evpl_rpc2_debug("rpcsec_gss: integ databody MIC failed db_len=%u "
                        "ck_len=%u niov=%d", db_len, ck_len, niov);
        evpl_iovecs_release(evpl, body, nbody);
        return -1;
    }

    /* The inner proc arguments are the databody past its 4-byte seq.  Trim
     * the verified view rather than building a second one, so dispatch reads
     * the payload straight out of the receive buffers. */
    inner_len = db_len - 4;
    inner     = xdr_dbuf_alloc_space(sizeof(*inner) * nbody, dbuf);
    if (!inner) {
        evpl_iovecs_release(evpl, body, nbody);
        return -1;
    }
    ninner = evpl_rpc2_iovec_skip(inner, body, nbody, 4);
    ninner = evpl_rpc2_iovec_limit(evpl, inner, ninner, inner_len);
    evpl_iovecs_release(evpl, body, nbody);
    if (ninner < 0) {
        return -1;
    }

    evpl_iovecs_release(evpl, request->msg->req_iov, request->msg->req_niov);
    request->msg->req_iov  = inner;
    request->msg->req_niov = ninner;

    *iov_p  = inner;
    *niov_p = ninner;
    *len_p  = (int) inner_len;
    return 0;
} /* evpl_rpc2_gss_unwrap_integrity */

/*
 * Privacy service (krb5p): the call arguments arrive as
 *   rpc_gss_priv_data { opaque databody_priv<>; }
 * where databody_priv is the GSS-sealed token of XDR(seq_num) || XDR(args).
 * Unseal it, check the embedded seq against the credential, and repoint
 * (*iov_p, *niov_p, *len_p) at the inner proc arguments so dispatch sees a
 * plain call.
 *
 * Unlike integrity -- where the databody is verified where it already lies
 * and the inner arguments are a trimmed view of it -- the plaintext here does
 * not exist until the mechanism produces it, and the mechanism owns the buffer
 * it produces.  So one copy out of that buffer into a ref-counted iovec is
 * structural, not incidental: the unmarshallers need iovecs whose lifetime the
 * request controls.  What IS avoided is gathering the ciphertext: when the
 * token already lies contiguously in a single received iovec, it is handed to
 * unwrap() where it is, and only a scattered token is gathered -- from the
 * bulk allocator, never the request arena, for the same reason the integrity
 * path gave up on the arena.
 *
 * Must be called with ctx->use_lock held (it touches ctx->gss_ctx).
 * Returns 0 on success, -1 on a framing or unseal failure.
 */
static int
evpl_rpc2_gss_unwrap_privacy(
    struct evpl_rpc2_request     *request,
    struct evpl_rpc2_gss_context *ctx,
    uint32_t                      seq,
    struct evpl_iovec           **iov_p,
    int                          *niov_p,
    int                          *len_p)
{
    struct evpl_rpc2_thread *thread = request->thread;
    struct evpl             *evpl   = thread->evpl;
    struct xdr_dbuf         *dbuf   = &request->msg->dbuf;
    struct evpl_iovec       *iov    = *iov_p;
    int                      niov   = *niov_p;
    uint8_t                  lenbuf[4];
    const uint8_t           *lp;
    uint32_t                 tok_len, embedded, inner_len;
    struct evpl_iovec       *token;
    struct evpl_iovec        flat;
    const void              *tok_data;
    size_t                   plain_len = 0;
    struct evpl_iovec       *inner     = NULL;
    int                      ntoken, ninner, have_flat = 0, have_inner = 0;
    int                      rc = -1;

    /* databody_priv opaque length prefix */
    if (evpl_rpc2_iov_gather(iov, niov, 0, lenbuf, 4)) {
        return -1;
    }
    lp = lenbuf;
    if (evpl_rpc2_gss_rd_u32(&lp, lenbuf + 4, &tok_len) || tok_len == 0) {
        return -1;
    }

    /* Carve a ref-counted view of [4, 4 + tok_len).  iovec_limit fails when
     * the framing claimed more than actually arrived, which is what bounds
     * tok_len -- no separate ceiling is needed, and none would be right: the
     * token can legitimately be as large as a whole WRITE plus GSS overhead. */
    token = xdr_dbuf_alloc_space(sizeof(*token) * niov, dbuf);
    if (!token) {
        return -1;
    }
    ntoken = evpl_rpc2_iovec_skip(token, iov, niov, 4);
    ntoken = evpl_rpc2_iovec_limit(evpl, token, ntoken, tok_len);
    if (ntoken < 0) {
        return -1;
    }

    if (ntoken == 1) {
        /* Already contiguous where it landed: unseal it in place. */
        tok_data = token[0].data;
    } else {
        /* Scattered.  gss_unwrap takes one contiguous block, so gather -- from
         * the bulk allocator, so the ceiling is a buffer rather than the
         * arena's scratch budget, and freed as soon as the unseal is done. */
        if (evpl_iovec_alloc(evpl, tok_len, 8, 1, 0, &flat) != 1) {
            goto out;
        }
        have_flat = 1;
        if (evpl_rpc2_iov_gather(token, ntoken, 0, flat.data, tok_len)) {
            goto out;
        }
        tok_data = flat.data;
    }

    /*
     * Unseal straight into the iovec dispatch will read from.  A plaintext is
     * never larger than the token it came from, so tok_len is a safe capacity,
     * and the configuration guarantees a whole message fits inside one buffer
     * (evpl_init rejects a config where it could not), so this allocation is
     * always a single iovec.
     */
    inner = xdr_dbuf_alloc_space(sizeof(*inner), dbuf);
    if (!inner) {
        goto out;
    }
    ninner = evpl_iovec_alloc(evpl, tok_len, 8, 1, 0, inner);
    if (ninner != 1) {
        goto out;
    }
    have_inner = 1;

    if (thread->gss_provider->unwrap(thread->gss_provider_arg, ctx->gss_ctx,
                                     tok_data, tok_len, inner->data, tok_len,
                                     &plain_len) || plain_len < 4) {
        evpl_rpc2_debug("rpcsec_gss: privacy unseal failed tok_len=%u "
                        "plain_len=%zu", tok_len, plain_len);
        goto out;
    }

    /* The seq sealed inside the token must match the credential's.  Checking
     * it rather than trusting the header seq is the point of sealing it: the
     * header travels in the clear and can be edited, the seal cannot be
     * without the key. */
    lp = inner->data;
    evpl_rpc2_gss_rd_u32(&lp, (const uint8_t *) (char *) inner->data + 4, &embedded);
    if (embedded != seq) {
        evpl_rpc2_debug("rpcsec_gss: privacy seq mismatch embedded=%u cred=%u",
                        embedded, seq);
        goto out;
    }

    /* Dispatch wants the arguments, which are the plaintext past its 4-byte
     * seq.  Advance the view rather than copying; the buffer reference is
     * unchanged, so releasing this iovec still frees the whole allocation. */
    inner_len     = (uint32_t) plain_len - 4;
    inner->data   = (uint8_t *) (char *) inner->data + 4;
    inner->length = inner_len;

    /* The received iovecs held the ciphertext and nothing else needs them. */
    evpl_iovecs_release(evpl, request->msg->req_iov, request->msg->req_niov);
    request->msg->req_iov  = inner;
    request->msg->req_niov = 1;

    *iov_p  = inner;
    *niov_p = 1;
    *len_p  = (int) inner_len;
    rc      = 0;

 out:
    evpl_iovecs_release(evpl, token, ntoken);
    if (have_flat) {
        evpl_iovec_release(evpl, &flat);
    }
    /* On success the inner iovec became the request's arguments and the msg
     * owns it; only a failure leaves it ours to drop. */
    if (rc && have_inner) {
        evpl_iovec_release(evpl, inner);
    }
    return rc;
} /* evpl_rpc2_gss_unwrap_privacy */

/*
 * Integrity service reply wrap: reframe the marshalled proc results as
 *   rpc_gss_integ_data { databody = seq_num || results; checksum = MIC; }
 * into a fresh buffer that keeps `reserve` bytes of RPC-header headroom at the
 * front (matching the unwrapped reply convention).  The original reply iovecs
 * are released.  Returns 0 and fills out_iov/out_length; 1 when the context
 * is no longer in the table (reaped while the call ran); -1 on any other
 * failure.
 */
static int
evpl_rpc2_gss_wrap_reply_integrity(
    struct evpl              *evpl,
    struct evpl_rpc2_request *request,
    struct evpl_iovec        *msg_iov,
    int                       msg_niov,
    int                       length,
    int                       reserve,
    struct evpl_iovec        *out_iov,
    int                      *out_length)
{
    struct evpl_rpc2_thread      *thread = request->thread;
    struct evpl_rpc2_gss_context *ctx;
    uint32_t                      bodylen = length - reserve;
    uint32_t                      db_len  = 4 + bodylen; /* seq || results */
    uint32_t                      db_pad  = evpl_rpc2_gss_pad4(db_len);
    uint32_t                      cap, newbodylen;
    uint8_t                      *p, *databody, *cksum_pos, *pp;
    void                         *mic     = NULL;
    size_t                        mic_len = 0;
    int                           niov, gone = 0;

    /* reserve headroom + db_len prefix + padded databody + checksum opaque
     * (4 + padded MIC; krb5 MICs are well under 512). */
    cap  = reserve + 4 + db_pad + 4 + 512;
    niov = evpl_iovec_alloc(evpl, cap, 8, 1, 0, out_iov);
    if (niov != 1) {
        return -1;
    }

    p = (uint8_t *) (char *) out_iov->data + reserve;

    /* databody length prefix */
    pp = p;
    if (evpl_rpc2_gss_wr_u32(&pp, p + 4, db_len)) {
        goto fail;
    }
    databody = p + 4;

    /* databody = seq || results (written contiguously so we can MIC it) */
    pp = databody;
    if (evpl_rpc2_gss_wr_u32(&pp, databody + 4, request->gss_seq)) {
        goto fail;
    }
    if (bodylen &&
        evpl_rpc2_iov_gather(msg_iov, msg_niov, reserve, databody + 4, bodylen)) {
        goto fail;
    }
    if (db_pad > db_len) {
        memset(databody + db_len, 0, db_pad - db_len);
    }

    /* checksum = MIC over databody, under the context's own lock */
    evpl_mutex_lock(&evpl_rpc2_gss_lock);
    ctx = evpl_rpc2_gss_ctx_lookup(request->gss_handle);
    if (ctx) {
        evpl_rpc2_gss_ctx_ref(ctx);
    } else {
        gone = 1;
    }
    evpl_mutex_unlock(&evpl_rpc2_gss_lock);

    if (ctx) {
        evpl_mutex_lock(&ctx->use_lock);
        thread->gss_provider->get_mic(thread->gss_provider_arg, ctx->gss_ctx,
                                      databody, db_len, &mic, &mic_len);
        evpl_mutex_unlock(&ctx->use_lock);
        evpl_rpc2_gss_ctx_put(thread, ctx);
    }

    if (gone) {
        evpl_iovec_release(evpl, out_iov);
        return 1;
    }

    if (!mic || mic_len > 512) {
        if (mic) {
            free(mic);
        }
        goto fail;
    }

    cksum_pos = databody + db_pad;
    pp        = cksum_pos;
    if (evpl_rpc2_gss_wr_opaque(&pp, cksum_pos + 4 + evpl_rpc2_gss_pad4(mic_len),
                                mic, mic_len)) {
        free(mic);
        goto fail;
    }
    free(mic);

    newbodylen      = 4 + db_pad + 4 + evpl_rpc2_gss_pad4(mic_len);
    out_iov->length = reserve + newbodylen;
    *out_length     = reserve + newbodylen;

    evpl_iovecs_release(evpl, msg_iov, msg_niov);
    return 0;

 fail:
    evpl_iovec_release(evpl, out_iov);
    return -1;
} /* evpl_rpc2_gss_wrap_reply_integrity */

/*
 * Privacy service reply wrap: reframe the marshalled proc results as
 *   rpc_gss_priv_data { opaque databody_priv<>; }
 * where databody_priv is the sealed token of seq_num || results, into a fresh
 * buffer keeping `reserve` bytes of RPC-header headroom.  The original reply
 * iovecs are released.  Returns 0 and fills out_iov/out_length; 1 when the
 * context is no longer in the table (reaped while the call ran); -1 on any
 * other failure.
 *
 * The plaintext is staged contiguously first because gss_wrap takes one block,
 * exactly as the integrity path stages it for get_mic; the seal then adds its
 * own header, confounder and trailer, so the token is allocated to the size
 * the mechanism reports rather than guessed at.
 */
static int
evpl_rpc2_gss_wrap_reply_privacy(
    struct evpl              *evpl,
    struct evpl_rpc2_request *request,
    struct evpl_iovec        *msg_iov,
    int                       msg_niov,
    int                       length,
    int                       reserve,
    struct evpl_iovec        *out_iov,
    int                      *out_length)
{
    struct evpl_rpc2_thread      *thread = request->thread;
    struct evpl_rpc2_gss_context *ctx;
    uint32_t                      bodylen = length - reserve;
    uint32_t                      pt_len  = 4 + bodylen; /* seq || results */
    struct evpl_iovec             plain_iov;
    uint8_t                      *pt, *pp;
    size_t                        token_len = 0;
    uint32_t                      newbodylen, cap;
    uint8_t                      *tok;
    int                           niov, rc = -1, gone = 0;

    /* Stage seq || results contiguously for the seal. */
    if (evpl_iovec_alloc(evpl, pt_len, 8, 1, 0, &plain_iov) != 1) {
        return -1;
    }
    pt = plain_iov.data;
    pp = pt;
    if (evpl_rpc2_gss_wr_u32(&pp, pt + 4, request->gss_seq)) {
        evpl_iovec_release(evpl, &plain_iov);
        return -1;
    }
    if (bodylen &&
        evpl_rpc2_iov_gather(msg_iov, msg_niov, reserve, pt + 4, bodylen)) {
        evpl_iovec_release(evpl, &plain_iov);
        return -1;
    }

    /*
     * The token is sealed straight into the reply buffer, so that buffer is
     * allocated first: headroom, the databody_priv length prefix, then room
     * for the plaintext plus whatever framing the seal adds.  Nothing is
     * copied out of a mechanism-owned buffer afterwards -- that copy is what
     * the caller-owned output convention exists to remove.
     */
    cap  = reserve + 4 + evpl_rpc2_gss_pad4(pt_len + EVPL_RPC2_GSS_SEAL_MAX);
    niov = evpl_iovec_alloc(evpl, cap, 8, 1, 0, out_iov);
    if (niov != 1) {
        evpl_iovec_release(evpl, &plain_iov);
        return -1;
    }

    tok = (uint8_t *) (char *) out_iov->data + reserve + 4;

    evpl_mutex_lock(&evpl_rpc2_gss_lock);
    ctx = evpl_rpc2_gss_ctx_lookup(request->gss_handle);
    if (ctx) {
        evpl_rpc2_gss_ctx_ref(ctx);
    } else {
        gone = 1;
    }
    evpl_mutex_unlock(&evpl_rpc2_gss_lock);

    if (ctx) {
        evpl_mutex_lock(&ctx->use_lock);
        rc = thread->gss_provider->wrap(thread->gss_provider_arg, ctx->gss_ctx,
                                        pt, pt_len, tok,
                                        cap - reserve - 4, &token_len);
        evpl_mutex_unlock(&ctx->use_lock);
        evpl_rpc2_gss_ctx_put(thread, ctx);
    }

    evpl_iovec_release(evpl, &plain_iov);

    if (gone) {
        evpl_iovec_release(evpl, out_iov);
        return 1;
    }

    if (rc || token_len == 0) {
        evpl_iovec_release(evpl, out_iov);
        return -1;
    }

    /* databody_priv opaque: the length prefix, the token already in place,
     * then the XDR pad. */
    pp = (uint8_t *) (char *) out_iov->data + reserve;
    if (evpl_rpc2_gss_wr_u32(&pp, pp + 4, (uint32_t) token_len)) {
        evpl_iovec_release(evpl, out_iov);
        return -1;
    }

    newbodylen = 4 + evpl_rpc2_gss_pad4((uint32_t) token_len);
    if (newbodylen > 4 + token_len) {
        memset(tok + token_len, 0, newbodylen - 4 - token_len);
    }

    out_iov->length = reserve + newbodylen;
    *out_length     = reserve + newbodylen;

    evpl_iovecs_release(evpl, msg_iov, msg_niov);
    return 0;
} /* evpl_rpc2_gss_wrap_reply_privacy */

/*
 * Emit an rpc_gss_init_res reply for the context-establishment handshake.
 * The response body (handle, major, minor, seq_window, token) is marshalled
 * into a fresh buffer with header headroom and sent as MSG_ACCEPTED/SUCCESS.
 * On a completed context, the reply verifier is a GSS MIC over the
 * advertised seq_window (RFC 2203 sec 5.2.3.1); on an intermediate leg the
 * verifier is AUTH_NONE.
 */
static void
evpl_rpc2_gss_send_init_res(
    struct evpl                  *evpl,
    struct evpl_rpc2_request     *request,
    struct evpl_rpc2_gss_context *ctx,
    uint32_t                      gss_major,
    const void                   *token,
    uint32_t                      token_len,
    int                           complete)
{
    struct evpl_rpc2_thread *thread = request->thread;
    struct evpl_iovec        iov;
    uint8_t                 *p, *end, *body;
    uint32_t                 body_len;
    int                      niov;

    niov = evpl_iovec_alloc(evpl, EVPL_RPC2_GSS_REPLY_RESERVE + 512 + token_len,
                            8, 1, 0, &iov);
    evpl_rpc2_abort_if(niov != 1, "Failed to allocate gss init reply iovec");

    body = (uint8_t *) (char *) iov.data + EVPL_RPC2_GSS_REPLY_RESERVE;
    p    = body;
    end  = (uint8_t *) (char *) iov.data + iov.length;

    evpl_rpc2_abort_if(
        evpl_rpc2_gss_wr_opaque(&p, end, &ctx->handle, sizeof(ctx->handle)) ||
        evpl_rpc2_gss_wr_u32(&p, end, gss_major) ||
        evpl_rpc2_gss_wr_u32(&p, end, 0 /* gss_minor */) ||
        evpl_rpc2_gss_wr_u32(&p, end, RPCSEC_GSS_SEQ_WINDOW) ||
        evpl_rpc2_gss_wr_opaque(&p, end, token, token_len),
        "Failed to marshall rpc_gss_init_res");

    body_len = p - body;

    /* On completion, sign the seq_window so the client can verify us. */
    if (complete && thread->gss_provider && thread->gss_provider->get_mic) {
        uint32_t window_be = rpc2_hton32(RPCSEC_GSS_SEQ_WINDOW);
        void    *mic       = NULL;
        size_t   mic_len   = 0;

        if (thread->gss_provider->get_mic(thread->gss_provider_arg, ctx->gss_ctx,
                                          &window_be, sizeof(window_be),
                                          &mic, &mic_len) == 0) {
            request->reply_verf_data   = mic;
            request->reply_verf_len    = mic_len;
            request->reply_verf_flavor = RPCSEC_GSS;
        }
    }

    iov.length = EVPL_RPC2_GSS_REPLY_RESERVE + body_len;

    evpl_rpc2_send_reply(evpl, request, NULL, &iov, 1,
                         EVPL_RPC2_GSS_REPLY_RESERVE + body_len,
                         EVPL_RPC2_GSS_REPLY_RESERVE, MSG_ACCEPTED, SUCCESS);
} /* evpl_rpc2_gss_send_init_res */

/*
 * Handle a context-establishment leg (INIT / CONTINUE_INIT).  The argument
 * is an rpc_gss_init_arg, i.e. a single opaque GSS token at the front of the
 * call args.  Always consumes the request (sends a reply or drops it).
 */
static void
evpl_rpc2_gss_handle_init(
    struct evpl_rpc2_request        *request,
    const struct evpl_rpc2_gss_cred *cred,
    struct evpl_iovec               *req_iov,
    int                              req_niov,
    uint32_t                         request_length)
{
    struct evpl_rpc2_thread      *thread = request->thread;
    struct evpl                  *evpl   = thread->evpl;
    struct evpl_rpc2_gss_context *ctx;
    uint8_t                       lenbuf[4];
    const uint8_t                *lp = lenbuf;
    uint32_t                      token_len, gss_major;
    void                         *in_token   = NULL;
    void                         *out_token  = NULL;
    size_t                        out_len    = 0;
    int                           complete   = 0;
    uint32_t                      lifetime_s = EVPL_RPC2_GSS_INDEFINITE;
    int                           rc;

    if (!thread->gss_provider) {
        evpl_rpc2_send_reply_denied(evpl, request, AUTH_REJECTEDCRED);
        return;
    }

    evpl_mutex_lock(&evpl_rpc2_gss_lock);

    /* INIT starts a new context; CONTINUE_INIT resumes an existing one. */
    if (cred->proc == RPCSEC_GSS_INIT) {
        evpl_rpc2_gss_sweep(thread, EVPL_RPC2_GSS_INIT_SWEEP);
        if (evpl_rpc2_gss_admit()) {
            evpl_mutex_unlock(&evpl_rpc2_gss_lock);
            evpl_rpc2_send_reply_denied(evpl, request, RPCSEC_GSS_CTXPROBLEM);
            return;
        }
        ctx = evpl_rpc2_gss_ctx_create(thread);
    } else {
        uint32_t handle = 0;

        if (cred->handle_len == sizeof(handle)) {
            memcpy(&handle, cred->handle, sizeof(handle));
        }
        ctx = evpl_rpc2_gss_ctx_lookup(handle);

        /* The handle is the peer's to name.  Only a context still in its
         * handshake can be continued, and so destroyed by a failed leg; an
         * established one is left alone. */
        if (!ctx || ctx->established) {
            evpl_mutex_unlock(&evpl_rpc2_gss_lock);
            evpl_rpc2_send_reply_denied(evpl, request, RPCSEC_GSS_CTXPROBLEM);
            return;
        }
    }

    /* Pull the GSS token (opaque<>) out of the call arguments. */
    if (evpl_rpc2_iov_gather(req_iov, req_niov, 0, lenbuf, 4)) {
        goto ctx_problem;
    }
    if (evpl_rpc2_gss_rd_u32(&lp, lenbuf + 4, &token_len)) {
        goto ctx_problem;
    }
    if (4 + (uint64_t) token_len > request_length) {
        goto ctx_problem;
    }

    if (token_len) {
        in_token = malloc(token_len);
        evpl_rpc2_abort_if(in_token == NULL, "Failed to allocate gss token");
        if (evpl_rpc2_iov_gather(req_iov, req_niov, 4, in_token, token_len)) {
            free(in_token);
            goto ctx_problem;
        }
    }

    rc = thread->gss_provider->accept(thread->gss_provider_arg, &ctx->gss_ctx,
                                      in_token, token_len,
                                      &out_token, &out_len, &complete,
                                      ctx->principal, sizeof(ctx->principal));
    free(in_token);

    /* A completed context whose acceptor the provider cannot name is refused
     * like a failed accept: a server that binds contexts to acceptors must
     * not be handed one with an empty or partial name. */
    if (!rc && complete && thread->gss_provider->acceptor_name &&
        thread->gss_provider->acceptor_name(thread->gss_provider_arg,
                                            ctx->gss_ctx, ctx->acceptor,
                                            sizeof(ctx->acceptor))) {
        evpl_rpc2_debug("rpcsec_gss: provider could not name the acceptor");
        rc = -1;
    }

    if (rc) {
        evpl_rpc2_debug("rpcsec_gss: accept_sec_context failed");
        if (out_token) {
            free(out_token);
        }
        evpl_rpc2_gss_ctx_unlink(thread, ctx);
        evpl_mutex_unlock(&evpl_rpc2_gss_lock);
        evpl_rpc2_send_reply_denied(evpl, request, RPCSEC_GSS_CTXPROBLEM);
        return;
    }

    if (cred->proc == RPCSEC_GSS_INIT) {
        evpl_rpc2_gss_evict_over_cap(thread, ctx);
    }

    if (complete) {
        /* The provider is asked for the lifetime only once the context is
         * complete; one that cannot say gets a context that never expires. */
        if (thread->gss_provider->context_time &&
            thread->gss_provider->context_time(thread->gss_provider_arg,
                                               ctx->gss_ctx, &lifetime_s)) {
            lifetime_s = EVPL_RPC2_GSS_INDEFINITE;
        }
        ctx->established = 1;
        ctx->expiry_ns   = lifetime_s == EVPL_RPC2_GSS_INDEFINITE ? 0 :
            evpl_rpc2_gss_now_ns() + (uint64_t) lifetime_s * 1000000000ull;
        gss_major = EVPL_GSS_S_COMPLETE;
        evpl_rpc2_info("rpcsec_gss: context established for principal '%s' "
                       "acceptor '%s'", ctx->principal, ctx->acceptor);
    } else {
        gss_major = EVPL_GSS_S_CONTINUE_NEEDED;
    }

    /* Builds the reply (and, on completion, the seq_window MIC verifier).  It
     * calls get_mic on ctx->gss_ctx without ctx->use_lock, which is safe: the
     * context is not yet established, and `established` is set in this same
     * table-lock hold, so no other thread can have found it. */
    evpl_rpc2_gss_send_init_res(evpl, request, ctx, gss_major,
                                out_token, (uint32_t) out_len, complete);

    evpl_mutex_unlock(&evpl_rpc2_gss_lock);

    if (out_token) {
        free(out_token);
    }
    return;

 ctx_problem:
    evpl_rpc2_gss_ctx_unlink(thread, ctx);   /* INIT and CONTINUE_INIT alike */
    evpl_mutex_unlock(&evpl_rpc2_gss_lock);
    evpl_rpc2_send_reply_denied(evpl, request, RPCSEC_GSS_CTXPROBLEM);
} /* evpl_rpc2_gss_handle_init */

/*
 * Front door for an incoming RPCSEC_GSS call.  Returns:
 *   1  -- a DATA request that passed verification; the caller should proceed
 *         to normal program dispatch (request->gss_context is populated).
 *   0  -- the request was fully handled here (init handshake, destroy,
 *         replay drop, or auth failure); the caller must not dispatch it.
 */
static int
evpl_rpc2_gss_handle_call(
    struct evpl_rpc2_request *request,
    const void               *cred_blob,
    uint32_t                  cred_blob_len,
    uint32_t                  verf_flavor,
    const void               *verf_blob,
    uint32_t                  verf_blob_len,
    uint32_t                  hdr_offset,
    struct evpl_iovec       **req_iov_p,
    int                      *req_niov_p,
    int                      *request_length_p)
{
    struct evpl_rpc2_thread      *thread = request->thread;
    struct evpl                  *evpl   = thread->evpl;
    struct evpl_rpc2_gss_cred     cred;
    struct evpl_rpc2_gss_context *ctx;
    uint32_t                      handle, seq_be, signed_len;
    int                           vrc, unwrap_failed;
    uint8_t                       signed_buf[512];
    void                         *mic     = NULL;
    size_t                        mic_len = 0;

    if (!thread->gss_provider) {
        evpl_rpc2_send_reply_denied(evpl, request, AUTH_REJECTEDCRED);
        return 0;
    }

    if (evpl_rpc2_gss_decode_cred(cred_blob, cred_blob_len, &cred) ||
        cred.version != RPCSEC_GSS_VERS_1) {
        evpl_rpc2_send_reply_denied(evpl, request, AUTH_BADCRED);
        return 0;
    }

    switch (cred.proc) {
        case RPCSEC_GSS_INIT:
        case RPCSEC_GSS_CONTINUE_INIT:
            evpl_rpc2_gss_handle_init(request, &cred, *req_iov_p, *req_niov_p,
                                      *request_length_p);
            return 0;

        /* RFC 2203 sec 5.4: a DESTROY is an ordinary authenticated call.  It
         * shares the DATA path below so that the context handle, the header
         * MIC and the sequence number are all verified before anything is
         * retired -- destroying on the strength of a handle alone would let
         * any peer that can guess one retire another client's context. */
        case RPCSEC_GSS_DESTROY:
        case RPCSEC_GSS_DATA:
            break;

        default:
            evpl_rpc2_send_reply_denied(evpl, request, AUTH_BADCRED);
            return 0;
    } /* switch */

    /* DATA: authentication (krb5), integrity (krb5i) and privacy (krb5p) are
     * all supported; anything outside that set is not a service we can honour,
     * and RFC 5531 answers that by refusing the credential rather than by
     * silently downgrading it. */
    if (cred.service != EVPL_RPC2_GSS_SVC_NONE &&
        cred.service != EVPL_RPC2_GSS_SVC_INTEGRITY &&
        cred.service != EVPL_RPC2_GSS_SVC_PRIVACY) {
        evpl_rpc2_debug("rpcsec_gss: DATA proc=%u service=%u unsupported "
                        "-> AUTH_TOOWEAK", cred.proc, cred.service);
        evpl_rpc2_send_reply_denied(evpl, request, AUTH_TOOWEAK);
        return 0;
    }

    /*
     * Over RPC-over-RDMA only the authentication service is carried.  Under
     * integrity or privacy a client sends every call whole (RFC 8166 sec
     * 8.2.2.3), so a wrapped call too large to go inline arrives as a long
     * call -- RDMA_NOMSG with a position-zero read chunk -- and an RDMA_NOMSG
     * is taken here only as a reply to one of this side's own calls.  Serving
     * the calls that do fit inline would leave the larger ones with no answer
     * at all, so the service is refused for every call instead.
     *
     * RFC 2203 names no auth_stat for a legal service the server will not
     * carry.  AUTH_BADCRED is the status sec 5.3.3.3 gives for "an illegal
     * service", and is used here by analogy; it also puts the client in the
     * class that must not refresh the context.  AUTH_TOOWEAK, which the check
     * above gives a service outside rpc_gss_service_t, would suggest to the
     * client that it needs stronger authentication.
     *
     * Only DATA: context creation fixes no service (sec 5.2.2), and a DESTROY
     * carries no body to wrap.  The check comes before the context is looked
     * up, so a refused call leaves the context and its sequence window alone.
     */
    if (cred.proc == RPCSEC_GSS_DATA && request->conn->rdma &&
        cred.service != EVPL_RPC2_GSS_SVC_NONE) {
        evpl_rpc2_debug("rpcsec_gss: DATA service=%u not carried over "
                        "RPC-over-RDMA -> AUTH_BADCRED", cred.service);
        evpl_rpc2_send_reply_denied(evpl, request, AUTH_BADCRED);
        return 0;
    }

    handle = 0;
    if (cred.handle_len == sizeof(handle)) {
        memcpy(&handle, cred.handle, sizeof(handle));
    }

    evpl_mutex_lock(&evpl_rpc2_gss_lock);

    ctx = evpl_rpc2_gss_ctx_lookup(handle);
    if (!ctx || !ctx->established) {
        evpl_mutex_unlock(&evpl_rpc2_gss_lock);
        evpl_rpc2_debug("rpcsec_gss: DATA ctx lookup miss handle=%u hlen=%u "
                        "found=%d proc=%u service=%u", handle, cred.handle_len,
                        ctx ? 1 : 0, cred.proc, cred.service);
        evpl_rpc2_send_reply_denied(evpl, request, RPCSEC_GSS_CTXPROBLEM);
        return 0;
    }

    /* An expired context is reaped on contact; the peer re-establishes. */
    if (ctx->expiry_ns && evpl_rpc2_gss_now_ns() >= ctx->expiry_ns) {
        evpl_rpc2_gss_stats_g.reaped_expired++;
        evpl_rpc2_gss_ctx_unlink(thread, ctx);
        evpl_mutex_unlock(&evpl_rpc2_gss_lock);
        evpl_rpc2_send_reply_denied(evpl, request, RPCSEC_GSS_CTXPROBLEM);
        return 0;
    }

    /* From here the crypto runs outside the table lock, so the context is held
     * by a reference: a reap or DESTROY on another thread unlinks it but does
     * not free it until this call has put its reference. */
    evpl_rpc2_gss_ctx_ref(ctx);
    evpl_mutex_unlock(&evpl_rpc2_gss_lock);

    /* Verify the call verifier: a GSS MIC over the RPC header from the xid
     * through the credential (everything signed by the client before verf). */
    signed_len = 24 + 8 + evpl_rpc2_gss_pad4(cred_blob_len);
    if (verf_flavor != RPCSEC_GSS || signed_len > sizeof(signed_buf) ||
        evpl_rpc2_iov_gather(request->msg->recv_iov, request->msg->recv_niov,
                             hdr_offset, signed_buf, signed_len)) {
        evpl_rpc2_gss_ctx_put(thread, ctx);
        evpl_rpc2_send_reply_denied(evpl, request, AUTH_BADVERF);
        return 0;
    }

    evpl_mutex_lock(&ctx->use_lock);
    vrc = thread->gss_provider->verify_mic(thread->gss_provider_arg, ctx->gss_ctx,
                                           signed_buf, signed_len,
                                           verf_blob, verf_blob_len);
    evpl_mutex_unlock(&ctx->use_lock);

    if (vrc) {
        evpl_rpc2_gss_ctx_put(thread, ctx);
        evpl_rpc2_debug("rpcsec_gss: HEADER verify_mic failed proc=%u service=%u",
                        cred.proc, cred.service);
        evpl_rpc2_send_reply_denied(evpl, request, RPCSEC_GSS_CTXPROBLEM);
        return 0;
    }

    /* The header verified, so the replay window may move.  The window and the
     * last-used time belong to the table lock.  A context reaped while the
     * header was being verified is answered as one that is gone. */
    evpl_mutex_lock(&evpl_rpc2_gss_lock);

    if (ctx->unlinked) {
        evpl_mutex_unlock(&evpl_rpc2_gss_lock);
        evpl_rpc2_gss_ctx_put(thread, ctx);
        evpl_rpc2_send_reply_denied(evpl, request, RPCSEC_GSS_CTXPROBLEM);
        return 0;
    }

    /* Replay/sequence-window enforcement; silently drop stale or replayed. */
    if (evpl_rpc2_gss_seq_check(ctx, cred.seq)) {
        evpl_mutex_unlock(&evpl_rpc2_gss_lock);
        evpl_rpc2_gss_ctx_put(thread, ctx);
        evpl_rpc2_debug("rpcsec_gss: dropping replayed/stale seq %u", cred.seq);
        evpl_rpc2_request_free(thread, request);
        return 0;
    }

    /* Last-used moves only for a request whose header verified and that is
     * not a replay: a replayed packet must not keep a context alive. */
    evpl_rpc2_gss_lru_touch(ctx);
    ctx->service = cred.service;

    evpl_mutex_unlock(&evpl_rpc2_gss_lock);

    /* Pre-compute the reply verifier: a GSS MIC over the request seq_num.
     * Computed here, ahead of any work on the body, because a DESTROY has no
     * body but its reply still carries this verifier.
     *
     * For integrity the arguments are unwrapped -> inner proc args (verifies
     * the databody checksum + embedded seq); for privacy they are unsealed
     * (verifies the sealed seq).  The reply is wrapped symmetrically in
     * evpl_rpc2_send_reply, keyed on request->gss_service.  A DESTROY carries
     * no arguments, so there is nothing to unwrap even under integrity.  One
     * hold of the context's lock covers all of it. */
    seq_be        = rpc2_hton32(cred.seq);
    unwrap_failed = 0;

    evpl_mutex_lock(&ctx->use_lock);
    if (thread->gss_provider->get_mic(thread->gss_provider_arg, ctx->gss_ctx,
                                      &seq_be, sizeof(seq_be),
                                      &mic, &mic_len) == 0) {
        request->reply_verf_data   = mic;
        request->reply_verf_len    = mic_len;
        request->reply_verf_flavor = RPCSEC_GSS;
    }

    if (cred.proc != RPCSEC_GSS_DESTROY) {
        if (cred.service == EVPL_RPC2_GSS_SVC_INTEGRITY) {
            unwrap_failed = evpl_rpc2_gss_unwrap_integrity(request, ctx,
                                                           cred.seq, req_iov_p,
                                                           req_niov_p,
                                                           request_length_p);
        } else if (cred.service == EVPL_RPC2_GSS_SVC_PRIVACY) {
            unwrap_failed = evpl_rpc2_gss_unwrap_privacy(request, ctx,
                                                         cred.seq, req_iov_p,
                                                         req_niov_p,
                                                         request_length_p);
        }
    }
    evpl_mutex_unlock(&ctx->use_lock);

    /* RFC 2203 sec 5.4: now that the caller has proved it holds the context,
     * retire it and acknowledge with an empty successful reply. */
    if (cred.proc == RPCSEC_GSS_DESTROY) {
        int gone;

        /* The table lock was dropped since the window check, so a sweep, an
         * eviction or another DESTROY may have retired the context already.
         * Then this DESTROY did not retire it, and it must not be counted or
         * acknowledged as if it had: the context is gone, as for any call
         * that arrives after that. */
        evpl_mutex_lock(&evpl_rpc2_gss_lock);
        gone = ctx->unlinked;
        evpl_rpc2_gss_ctx_unlink(thread, ctx);
        evpl_mutex_unlock(&evpl_rpc2_gss_lock);
        evpl_rpc2_gss_ctx_put(thread, ctx);
        if (gone) {
            evpl_rpc2_send_reply_denied(evpl, request, RPCSEC_GSS_CTXPROBLEM);
            return 0;
        }
        evpl_rpc2_send_reply_error(evpl, request, SUCCESS);
        return 0;
    }

    /* Only a call that got this far is marked authenticated: a reply to one
     * whose arguments would not unwrap is not itself wrapped.  Copy the
     * principal out (it is fixed once the context is established) so the
     * request never dereferences the context after the reference is put;
     * gss_handle + gss_seq let the reply path re-find the context for the
     * integrity MIC. */
    if (!unwrap_failed) {
        snprintf(request->gss_principal, sizeof(request->gss_principal), "%s",
                 ctx->principal);
        snprintf(request->gss_acceptor, sizeof(request->gss_acceptor), "%s",
                 ctx->acceptor);
        request->gss_authenticated = 1;
        request->gss_service       = cred.service;
        request->gss_handle        = handle;
        request->gss_seq           = cred.seq;
    }

    evpl_rpc2_gss_ctx_put(thread, ctx);

    if (unwrap_failed) {
        evpl_rpc2_debug("rpcsec_gss: %s failed proc=%u seq=%u reqlen=%d",
                        cred.service == EVPL_RPC2_GSS_SVC_INTEGRITY ?
                        "integrity UNWRAP" : "privacy UNWRAP",
                        cred.proc, cred.seq, *request_length_p);
        /* RFC 2203 sec 5.3.3.4.2 separates the two integrity failures.  A
         * bad *header* verifier means the caller is not authenticated and
         * is denied above; a bad checksum over the *call arguments* (or a
         * databody seq_num that contradicts the header, sec 5.3.2.2) means
         * the caller is known but its arguments are unusable, which is
         * MSG_ACCEPTED with GARBAGE_ARGS.  Denying here instead would make
         * a client tear down and re-establish a context that is fine.  The
         * same holds for a privacy token that will not unseal. */
        evpl_rpc2_send_reply_error(evpl, request, GARBAGE_ARGS);
        return 0;
    }

    return 1;
} /* evpl_rpc2_gss_handle_call */

/* =================== RPCSEC_GSS, initiator side =========================
 *
 * Everything above answers calls; this makes them.  The two halves share the
 * wire format and the cursors, and nothing else: an acceptor is driven by what
 * arrives, an initiator by what it decides to send, so the state each keeps is
 * different and lives apart.
 *
 * What a client owes per RFC 2203, and what is implemented here:
 *
 *   - a context, established over the program's NULL procedure (sec 5.2)
 *   - an rpc_gss_cred_t on every call naming that context, the service, and a
 *     sequence number that never repeats (sec 5.3.1)
 *   - a verifier that is a MIC over the call header through the credential,
 *     which is what binds the sequence number to the request (sec 5.3.1)
 *   - under integrity or privacy, arguments reframed as rpc_gss_integ_data or
 *     rpc_gss_priv_data, and results unwrapped symmetrically (sec 5.3.2)
 */

/* Build the rpc_gss_cred_t body for a call.  Returns its length, or 0 if it
 * would not fit -- which cannot happen for any handle we accepted. */
static uint32_t
evpl_rpc2_gss_client_cred_blob(
    struct evpl_rpc2_gss_client *gc,
    uint32_t                     proc,
    uint32_t                     seq,
    uint8_t                     *out,
    uint32_t                     out_cap)
{
    uint8_t *p   = out;
    uint8_t *end = out + out_cap;

    if (evpl_rpc2_gss_wr_u32(&p, end, RPCSEC_GSS_VERS_1) ||
        evpl_rpc2_gss_wr_u32(&p, end, proc) ||
        evpl_rpc2_gss_wr_u32(&p, end, seq) ||
        evpl_rpc2_gss_wr_u32(&p, end, gc->service) ||
        evpl_rpc2_gss_wr_opaque(&p, end, gc->handle, gc->handle_len)) {
        return 0;
    }

    return (uint32_t) (p - out);
} /* evpl_rpc2_gss_client_cred_blob */

/*
 * Parse an rpc_gss_init_res from a reply body:
 *   { opaque handle<>; unsigned major; unsigned minor; unsigned seq_window;
 *     opaque gss_token<>; }
 *
 * Returns 0 on a well-formed response, -1 otherwise.  A mechanism-level
 * failure is well-formed -- major says so -- and is reported through *major
 * rather than as a parse error, because the two call for different answers.
 */
static int
evpl_rpc2_gss_client_parse_init_res(
    struct evpl_rpc2_gss_client *gc,
    const uint8_t               *body,
    uint32_t                     len,
    uint32_t                    *r_major,
    const uint8_t              **r_token,
    uint32_t                    *r_token_len)
{
    const uint8_t *p   = body;
    const uint8_t *end = body + len;
    const uint8_t *hand;
    uint32_t       hlen, minor, window;

    if (evpl_rpc2_gss_rd_opaque(&p, end, &hand, &hlen) ||
        evpl_rpc2_gss_rd_u32(&p, end, r_major) ||
        evpl_rpc2_gss_rd_u32(&p, end, &minor) ||
        evpl_rpc2_gss_rd_u32(&p, end, &window) ||
        evpl_rpc2_gss_rd_opaque(&p, end, r_token, r_token_len)) {
        return -1;
    }

    if (hlen > EVPL_RPC2_GSS_MAX_HANDLE) {
        evpl_rpc2_debug("rpcsec_gss: peer handle is %u bytes, over the %u we hold",
                        hlen, EVPL_RPC2_GSS_MAX_HANDLE);
        return -1;
    }

    /* Adopt the handle from every leg: RFC 2203 sec 5.2.2 lets the acceptor
     * change it between legs, and the last one is the one that counts. */
    memcpy(gc->handle, hand, hlen);
    gc->handle_len = hlen;

    return 0;
} /* evpl_rpc2_gss_client_parse_init_res */

/*
 * Reframe call arguments for the integrity service:
 *   rpc_gss_integ_data { opaque databody<>; opaque checksum<>; }
 * with databody = seq_num || args and checksum a MIC over it.
 *
 * The mirror of evpl_rpc2_gss_wrap_reply_integrity, and deliberately shaped
 * the same way -- headroom preserved at the front, the caller's iovecs
 * released, one contiguous result -- because the two are the same
 * transformation seen from opposite ends, and a difference between them would
 * be a bug in one of them.
 */
static int
evpl_rpc2_gss_wrap_call_integrity(
    struct evpl                 *evpl,
    struct evpl_rpc2_gss_client *gc,
    uint32_t                     seq,
    struct evpl_iovec           *msg_iov,
    int                          msg_niov,
    int                          length,
    int                          reserve,
    struct evpl_iovec           *out_iov,
    int                         *out_length)
{
    uint32_t bodylen = length - reserve;
    uint32_t db_len  = 4 + bodylen;
    uint32_t db_pad  = evpl_rpc2_gss_pad4(db_len);
    uint32_t cap, newbodylen;
    uint8_t *p, *databody, *cksum_pos, *pp;
    void    *mic     = NULL;
    size_t   mic_len = 0;

    cap = reserve + 4 + db_pad + 4 + EVPL_RPC2_GSS_MAX_MIC;

    if (evpl_iovec_alloc(evpl, cap, 8, 1, 0, out_iov) != 1) {
        return -1;
    }

    p  = (uint8_t *) (char *) out_iov->data + reserve;
    pp = p;

    if (evpl_rpc2_gss_wr_u32(&pp, p + 4, db_len)) {
        goto fail;
    }

    databody = p + 4;
    pp       = databody;

    if (evpl_rpc2_gss_wr_u32(&pp, databody + 4, seq)) {
        goto fail;
    }

    if (bodylen &&
        evpl_rpc2_iov_gather(msg_iov, msg_niov, reserve, databody + 4, bodylen)) {
        goto fail;
    }

    if (db_pad > db_len) {
        memset(databody + db_len, 0, db_pad - db_len);
    }

    if (gc->provider->get_mic(gc->provider_arg, gc->gss_ctx, databody, db_len,
                              &mic, &mic_len) || !mic ||
        mic_len > EVPL_RPC2_GSS_MAX_MIC) {
        if (mic) {
            free(mic);
        }
        goto fail;
    }

    cksum_pos = databody + db_pad;
    pp        = cksum_pos;

    if (evpl_rpc2_gss_wr_opaque(&pp, cksum_pos + 4 +
                                evpl_rpc2_gss_pad4((uint32_t) mic_len),
                                mic, mic_len)) {
        free(mic);
        goto fail;
    }

    free(mic);

    newbodylen      = 4 + db_pad + 4 + evpl_rpc2_gss_pad4((uint32_t) mic_len);
    out_iov->length = reserve + newbodylen;
    *out_length     = reserve + newbodylen;

    evpl_iovecs_release(evpl, msg_iov, msg_niov);
    return 0;

 fail:
    evpl_iovec_release(evpl, out_iov);
    return -1;
} /* evpl_rpc2_gss_wrap_call_integrity */

/*
 * The privacy counterpart: rpc_gss_priv_data, one opaque holding the sealed
 * token of seq_num || args.  Staged contiguously first because the mechanism
 * seals one block, then sealed straight into the outgoing buffer -- the same
 * caller-owned-output shape the reply path uses, so the token is never copied
 * out of mechanism storage.
 */
static int
evpl_rpc2_gss_wrap_call_privacy(
    struct evpl                 *evpl,
    struct evpl_rpc2_gss_client *gc,
    uint32_t                     seq,
    struct evpl_iovec           *msg_iov,
    int                          msg_niov,
    int                          length,
    int                          reserve,
    struct evpl_iovec           *out_iov,
    int                         *out_length)
{
    uint32_t          bodylen = length - reserve;
    uint32_t          pt_len  = 4 + bodylen;
    struct evpl_iovec plain_iov;
    uint8_t          *pt, *pp, *tok;
    size_t            token_len = 0;
    uint32_t          cap, newbodylen;

    if (evpl_iovec_alloc(evpl, pt_len, 8, 1, 0, &plain_iov) != 1) {
        return -1;
    }

    pt = plain_iov.data;
    pp = pt;

    if (evpl_rpc2_gss_wr_u32(&pp, pt + 4, seq) ||
        (bodylen &&
         evpl_rpc2_iov_gather(msg_iov, msg_niov, reserve, pt + 4, bodylen))) {
        evpl_iovec_release(evpl, &plain_iov);
        return -1;
    }

    cap = reserve + 4 + evpl_rpc2_gss_pad4(pt_len + EVPL_RPC2_GSS_SEAL_MAX);

    if (evpl_iovec_alloc(evpl, cap, 8, 1, 0, out_iov) != 1) {
        evpl_iovec_release(evpl, &plain_iov);
        return -1;
    }

    tok = (uint8_t *) (char *) out_iov->data + reserve + 4;

    if (gc->provider->wrap(gc->provider_arg, gc->gss_ctx, pt, pt_len, tok,
                           cap - reserve - 4, &token_len) || token_len == 0) {
        evpl_iovec_release(evpl, &plain_iov);
        evpl_iovec_release(evpl, out_iov);
        return -1;
    }

    evpl_iovec_release(evpl, &plain_iov);

    pp = (uint8_t *) (char *) out_iov->data + reserve;

    if (evpl_rpc2_gss_wr_u32(&pp, pp + 4, (uint32_t) token_len)) {
        evpl_iovec_release(evpl, out_iov);
        return -1;
    }

    newbodylen = 4 + evpl_rpc2_gss_pad4((uint32_t) token_len);

    if (newbodylen > 4 + token_len) {
        memset(tok + token_len, 0, newbodylen - 4 - token_len);
    }

    out_iov->length = reserve + newbodylen;
    *out_length     = reserve + newbodylen;

    evpl_iovecs_release(evpl, msg_iov, msg_niov);
    return 0;
} /* evpl_rpc2_gss_wrap_call_privacy */

/*
 * Unwrap a reply the peer wrapped, and repoint (*iov_p, *niov_p, *len_p) at
 * the results inside it.
 *
 * The acceptor's mirror of this checks a sequence number the initiator chose;
 * here the initiator checks one the acceptor echoed, and it is the same
 * number.  A reply carrying a different one is a reply to some other call --
 * which on a connection that multiplexes is worth catching, because the xid
 * alone would not notice a peer that answered the wrong request under the
 * right identifier.
 */
static int
evpl_rpc2_gss_unwrap_reply(
    struct evpl                 *evpl,
    struct evpl_rpc2_gss_client *gc,
    uint32_t                     seq,
    struct xdr_dbuf             *dbuf,
    struct evpl_iovec          **iov_p,
    int                         *niov_p,
    int                         *len_p)
{
    struct evpl_iovec *iov  = *iov_p;
    int                niov = *niov_p;
    uint8_t            lenbuf[4];
    const uint8_t     *lp;
    uint32_t           outer, embedded, inner_len;
    struct evpl_iovec *inner;
    struct evpl_iovec  flat;
    int                ninner, rc = -1;

    if (evpl_rpc2_iov_gather(iov, niov, 0, lenbuf, 4)) {
        return -1;
    }

    lp = lenbuf;

    if (evpl_rpc2_gss_rd_u32(&lp, lenbuf + 4, &outer) || outer < 4) {
        return -1;
    }

    if (4 + (uint64_t) outer > (uint64_t) (uint32_t) *len_p) {
        return -1;
    }

    inner = xdr_dbuf_alloc_space(sizeof(*inner), dbuf);

    if (!inner) {
        return -1;
    }

    /* Both services put a length-prefixed blob first, so the gather is
     * common; what differs is whether the bytes are the plaintext (integrity,
     * where the checksum follows and is verified) or a token to unseal. */
    if (evpl_iovec_alloc(evpl, outer, 8, 1, 0, &flat) != 1) {
        return -1;
    }

    if (evpl_rpc2_iov_gather(iov, niov, 4, flat.data, outer)) {
        goto out;
    }

    if (gc->service == EVPL_RPC2_GSS_SVC_INTEGRITY) {
        uint32_t       ck_off = 4 + evpl_rpc2_gss_pad4(outer);
        uint32_t       ck_len;
        const uint8_t *ck;
        uint8_t        ckbuf[EVPL_RPC2_GSS_MAX_MIC];

        if (evpl_rpc2_iov_gather(iov, niov, ck_off, lenbuf, 4)) {
            goto out;
        }

        lp = lenbuf;
        evpl_rpc2_gss_rd_u32(&lp, lenbuf + 4, &ck_len);

        if (ck_len == 0 || ck_len > sizeof(ckbuf) ||
            evpl_rpc2_iov_gather(iov, niov, ck_off + 4, ckbuf, ck_len)) {
            goto out;
        }

        ck = ckbuf;

        if (gc->provider->verify_mic(gc->provider_arg, gc->gss_ctx,
                                     flat.data, outer, ck, ck_len)) {
            evpl_rpc2_debug("rpcsec_gss: reply checksum did not verify");
            goto out;
        }

        if (evpl_iovec_alloc(evpl, outer, 8, 1, 0, inner) != 1) {
            goto out;
        }

        memcpy(inner->data, flat.data, outer);
        inner->length = outer;
        inner_len     = outer;
    } else {
        size_t plain_len = 0;

        if (evpl_iovec_alloc(evpl, outer, 8, 1, 0, inner) != 1) {
            goto out;
        }

        if (gc->provider->unwrap(gc->provider_arg, gc->gss_ctx, flat.data,
                                 outer, inner->data, outer, &plain_len) ||
            plain_len < 4) {
            evpl_rpc2_debug("rpcsec_gss: reply would not unseal");
            evpl_iovec_release(evpl, inner);
            goto out;
        }

        inner->length = (uint32_t) plain_len;
        inner_len     = (uint32_t) plain_len;
    }

    lp = inner->data;
    evpl_rpc2_gss_rd_u32(&lp, (const uint8_t *) (char *) inner->data + 4, &embedded);

    if (embedded != seq) {
        evpl_rpc2_debug("rpcsec_gss: reply seq %u, expected %u", embedded, seq);
        evpl_iovec_release(evpl, inner);
        goto out;
    }

    /* Past the echoed seq lie the results themselves. */
    inner->data   = (uint8_t *) (char *) inner->data + 4;
    inner->length = inner_len - 4;

    ninner  = 1;
    *iov_p  = inner;
    *niov_p = ninner;
    *len_p  = (int) (inner_len - 4);
    rc      = 0;

 out:
    evpl_iovec_release(evpl, &flat);
    return rc;
} /* evpl_rpc2_gss_unwrap_reply */

/* Forward: the handshake sends ordinary calls, which the sender defines. */
static int
evpl_rpc2_call_gss_init(
    struct evpl                 *evpl,
    struct evpl_rpc2_gss_client *gc,
    const void                  *token,
    size_t                       token_len,
    uint32_t                     proc);

static void
evpl_rpc2_gss_client_fail(
    struct evpl                 *evpl,
    struct evpl_rpc2_gss_client *gc)
{
    evpl_rpc2_gss_client_callback_t cb  = gc->callback;
    void                           *arg = gc->callback_arg;

    if (gc->gss_ctx && gc->provider->destroy) {
        gc->provider->destroy(gc->provider_arg, gc->gss_ctx);
    }
    free(gc->target);
    free(gc);

    if (cb) {
        cb(NULL, -1, arg);
    }
} /* evpl_rpc2_gss_client_fail */

/*
 * One leg of the handshake has come back.  Feed the acceptor's token to the
 * mechanism; either it is satisfied, or it produces another token to send.
 *
 * Called from the client reply path, which routes here rather than to the
 * program's result decoder because these results are an rpc_gss_init_res and
 * the procedure carrying them is NULLPROC, whose results are void.
 */
static void
evpl_rpc2_gss_client_init_reply(
    struct evpl                 *evpl,
    struct evpl_rpc2_gss_client *gc,
    const uint8_t               *body,
    uint32_t                     body_len,
    int                          status)
{
    const uint8_t *token     = NULL;
    uint32_t       token_len = 0;
    uint32_t       major     = 0;
    void          *out       = NULL;
    size_t         out_len   = 0;
    int            complete  = 0;

    if (status) {
        evpl_rpc2_debug("rpcsec_gss: context establishment refused, status=%d",
                        status);
        evpl_rpc2_gss_client_fail(evpl, gc);
        return;
    }

    if (evpl_rpc2_gss_client_parse_init_res(gc, body, body_len, &major,
                                            &token, &token_len)) {
        evpl_rpc2_debug("rpcsec_gss: malformed rpc_gss_init_res (%u bytes)",
                        body_len);
        evpl_rpc2_gss_client_fail(evpl, gc);
        return;
    }

    /* GSS_S_COMPLETE is 0; anything else with the error bits set is the
     * acceptor telling us the mechanism refused, which no amount of further
     * legs will fix. */
    if (major & 0xffff0000u) {
        evpl_rpc2_debug("rpcsec_gss: acceptor rejected the context, major=0x%x",
                        major);
        evpl_rpc2_gss_client_fail(evpl, gc);
        return;
    }

    if (gc->mech_complete) {
        /* Already established locally; the reply only carried the handle,
         * which parse_init_res has taken. */
        complete = 1;
    } else if (gc->provider->init(gc->provider_arg, &gc->gss_ctx, gc->target,
                                  token_len ? token : NULL, token_len,
                                  &out, &out_len, &complete)) {
        evpl_rpc2_debug("rpcsec_gss: initiator rejected the acceptor's token");
        evpl_rpc2_gss_client_fail(evpl, gc);
        return;
    }

    gc->mech_complete = complete;

    if (!complete) {
        /* Another leg.  RFC 2203 sec 5.2.2: continuation legs carry
         * RPCSEC_GSS_CONTINUE_INIT and the handle the acceptor gave us. */
        if (evpl_rpc2_call_gss_init(evpl, gc, out, out_len,
                                    RPCSEC_GSS_CONTINUE_INIT)) {
            free(out);
            evpl_rpc2_gss_client_fail(evpl, gc);
            return;
        }
        free(out);
        return;
    }

    if (out) {
        /* A final token the acceptor does not need: the context is complete
         * on our side and the peer said it was complete on its own. */
        free(out);
    }

    gc->established = 1;
    gc->seq         = 1;

    if (gc->callback) {
        gc->callback(gc, 0, gc->callback_arg);
    }
} /* evpl_rpc2_gss_client_init_reply */

SYMBOL_EXPORT void
evpl_rpc2_gss_client_create(
    struct evpl                         *evpl,
    struct evpl_rpc2_program            *program,
    struct evpl_rpc2_conn               *conn,
    const struct evpl_rpc2_gss_provider *provider,
    void                                *provider_arg,
    uint32_t                             service,
    const char                          *target,
    evpl_rpc2_gss_client_callback_t      callback,
    void                                *private_data)
{
    struct evpl_rpc2_gss_client *gc;
    void                        *token     = NULL;
    size_t                       token_len = 0;
    int                          complete  = 0;

    evpl_rpc2_assert_owner(conn->thread, evpl, "evpl_rpc2_gss_client_create");

    evpl_rpc2_abort_if(!provider || !provider->init,
                       "evpl_rpc2_gss_client_create: provider has no initiator");

    /*
     * Integrity and privacy are not carried over RPC-over-RDMA: a wrapped
     * call has to travel whole (RFC 8166 sec 8.2.2.3), so one too large to go
     * inline would need a long call, which rpc2 neither sends nor receives.
     * Refuse the context here, through the callback the caller is waiting on,
     * so that no call is ever made under a service the transport cannot
     * honour.
     */
    if (conn->rdma && service != EVPL_RPC2_GSS_SVC_NONE) {
        evpl_rpc2_error("rpcsec_gss: service %u is not carried over "
                        "RPC-over-RDMA; context refused", service);
        if (callback) {
            callback(NULL, -1, private_data);
        }
        return;
    }

    gc = calloc(1, sizeof(*gc));

    gc->provider     = provider;
    gc->provider_arg = provider_arg;
    gc->service      = service;
    gc->program      = program;
    gc->conn         = conn;
    gc->thread       = conn->thread;
    gc->target       = target ? strdup(target) : NULL;
    gc->callback     = callback;
    gc->callback_arg = private_data;

    /* First leg: no acceptor token yet. */
    if (provider->init(provider_arg, &gc->gss_ctx, gc->target, NULL, 0,
                       &token, &token_len, &complete)) {
        evpl_rpc2_debug("rpcsec_gss: initiator would not start a context");
        evpl_rpc2_gss_client_fail(evpl, gc);
        return;
    }

    gc->mech_complete = complete;

    if (evpl_rpc2_call_gss_init(evpl, gc, token, token_len, RPCSEC_GSS_INIT)) {
        free(token);
        evpl_rpc2_gss_client_fail(evpl, gc);
        return;
    }

    free(token);
} /* evpl_rpc2_gss_client_create */

SYMBOL_EXPORT void
evpl_rpc2_gss_client_destroy(
    struct evpl                 *evpl,
    struct evpl_rpc2_gss_client *client)
{
    if (!client) {
        return;
    }

    evpl_rpc2_assert_owner(client->thread, evpl,
                           "evpl_rpc2_gss_client_destroy");

    /* Best effort: tell the peer so it can drop its half now rather than at
     * expiry (RFC 2203 sec 5.4).  A DESTROY that never lands costs the peer a
     * timeout, not correctness, so its failure is not worth reporting. */
    if (client->established) {
        evpl_rpc2_call_gss_init(evpl, client, NULL, 0, RPCSEC_GSS_DESTROY);
    }

    /* A call made under this context may still be outstanding -- the caller
     * is entitled to retire a context without first draining what it carried,
     * and the DESTROY just queued is itself such a call.  Their replies still
     * have to be dispatched, so the back-references are cleared rather than
     * the requests cancelled: a reply that arrives after this point is
     * delivered unwrapped and unverified, which is what an unprotected reply
     * to a context that no longer exists is. */
    if (client->conn) {
        struct evpl_rpc2_request *request, *tmp;

        HASH_ITER(hh, client->conn->pending_calls, request, tmp)
        {
            if (request->gss_client == client) {
                request->gss_client = NULL;
            }

            if (request->gss_client_init == client) {
                request->gss_client_init   = NULL;
                request->gss_discard_reply = 1;
            }
        }
    }

    if (client->gss_ctx && client->provider->destroy) {
        client->provider->destroy(client->provider_arg, client->gss_ctx);
    }

    free(client->target);
    free(client);
} /* evpl_rpc2_gss_client_destroy */

SYMBOL_EXPORT void
evpl_rpc2_set_gss_provider(
    struct evpl_rpc2_thread             *thread,
    const struct evpl_rpc2_gss_provider *provider,
    void                                *provider_arg)
{
    thread->gss_provider     = provider;
    thread->gss_provider_arg = provider_arg;
} /* evpl_rpc2_set_gss_provider */

static void
evpl_rpc2_server_handle_request(
    struct evpl_rpc2_request   *request,
    struct evpl_iovec          *req_iov,
    int                         req_niov,
    int                         request_length,
    const struct authsys_parms *authsys,
    auth_flavor                 flavor)
{
    struct evpl_rpc2_conn   *conn   = request->conn;
    struct evpl_rpc2_thread *thread = request->thread;
    struct evpl             *evpl   = thread->evpl;
    struct evpl_rpc2_cred    cred;
    struct evpl_rpc2_cred   *cred_ptr = NULL;
    int                      error;

    /* Construct credential on stack from authsys data */
    if (flavor == AUTH_SYS && authsys) {
        evpl_rpc2_cred_init_authsys(&cred, authsys);
        cred_ptr = &cred;
    } else if (flavor == AUTH_NONE) {
        cred.flavor = AUTH_NONE;
        cred_ptr    = &cred;
    } else if (flavor == RPCSEC_GSS && request->gss_authenticated) {
        /* DATA request on an established GSS context (verified upstream in
         * evpl_rpc2_gss_handle_call).  Surface the authenticated principal
         * and service to the program layer. */
        cred.flavor        = EVPL_RPC2_AUTH_RPCSEC_GSS;
        cred.gss.principal = request->gss_principal;
        cred.gss.acceptor  = request->gss_acceptor;
        cred.gss.service   = request->gss_service;
        cred.gss.gss_ctx   = NULL;
        cred_ptr           = &cred;
    }
    /* cred_ptr remains NULL for unknown auth flavors */

    /* Initialize the encoding struct - the public interface for apps */
    request->encoding.program     = request->program;
    request->encoding.dbuf        = &request->msg->dbuf;
    request->encoding.read_chunk  = &request->read_chunk;
    request->encoding.write_chunk = &request->write_chunk;

    error = request->program->recv_call_dispatch(evpl, conn, &request->encoding,
                                                 request->proc,
                                                 request->program->program_data,
                                                 cred_ptr, req_iov, req_niov, request_length,
                                                 conn->server_private_data);

    if (unlikely(error)) {
        if (error == 1) {
            evpl_rpc2_error("rpc2 procedure %u not implemented", request->proc);
            evpl_rpc2_send_reply_error(evpl, request, PROC_UNAVAIL);
        } else if (error == 2) {
            evpl_rpc2_error("rpc2 failed to decode procedure %u arguments", request->proc);
            evpl_rpc2_send_reply_error(evpl, request, GARBAGE_ARGS);
        } else {
            evpl_rpc2_error("Failed to dispatch rpc2 call: %d", error);
            evpl_rpc2_send_reply_error(evpl, request, SYSTEM_ERR);
        }
    }

} /* evpl_rpc2_server_handle_request */

/*
 * Context for RDMA read completion callback.
 * Stores all data needed to dispatch the request after reads complete.
 */
struct evpl_rpc2_rdma_read_ctx {
    struct evpl_rpc2_request *request;
    struct evpl_iovec        *req_iov;
    int                       req_niov;
    int                       request_length;
    auth_flavor               flavor;
    /* authsys points into &request->msg->dbuf which persists */
};

static void
evpl_rpc2_read_segment_callback(
    int   status,
    void *private_data)
{
    struct evpl_rpc2_rdma_read_ctx *ctx     = private_data;
    struct evpl_rpc2_request       *request = ctx->request;
    const struct authsys_parms     *authsys;

    /* A read of the Requester's chunk can fail.  A region that is not, or no
     * longer, registered, or a length past its end, is a Remote Access Error
     * (RFC 8166 sec 4.5.3); a connection lost while the read is in flight
     * fails it too.  The handle is untrusted input, so neither says anything
     * about the server. */
    if (unlikely(status) && !request->read_status) {
        request->read_status = status;
    }

    request->pending_reads--;

    if (request->pending_reads == 0) {
        /* Its last read is back; see evpl_rpc2_conn.reads_waiting.  The
         * request holds the connection, so it is still allocated. */
        request->conn->reads_waiting--;
    }

    if (request->pending_reads == 0 && unlikely(request->read_status)) {
        /* Every read is back, so nothing still refers to this request.  The
        * call's arguments are incomplete and it is not executed; RFC 8166
        * sec 4.5.3: answer ERR_CHUNK, "no RPC-level reply is possible for
        * that XID".  The same section notes such errors are typically fatal
        * to the connection: on a real RC queue pair it is already in error
        * and the answer is never delivered, so only send it on a connection
        * that is not on its way out.  The connection state is tested first
        * so the bind is never touched once the connection has gone.  It cannot
        * be CLOSING here: the request counted in reads_waiting until
        * just above, and the disconnect handler aborts while that count is
        * non-zero, so the disconnect has not been processed yet.  The test
        * is kept so this path never reads a bind that has been released. */
        if (request->conn->state == EVPL_RPC2_CONN_OPEN &&
            !evpl_bind_is_closing(request->bind)) {
            evpl_rpc2_debug("rpc2 could not read the call chunk of xid %u "
                            "(status %d); ERR_CHUNK",
                            request->xid, request->read_status);

            evpl_rpc2_send_rdma_error(request->thread->evpl, request->bind,
                                      request->xid, request->rdma_credits,
                                      ERR_CHUNK);
        } else {
            evpl_rpc2_debug("rpc2 could not read the call chunk of xid %u "
                            "(status %d) on a closing connection",
                            request->xid, request->read_status);
        }

        evpl_rpc2_request_free(request->thread, request);
        return;
    }

    if (request->pending_reads == 0 && unlikely(request->conn->listen_closed)) {
        /* evpl_rpc2_thread_close_listen closed the connection while this
         * call read its chunk: free it unanswered instead of dispatching it,
         * as evpl_rpc2_recv_msg drops a call that arrives after the close.
         * The free releases the chunk, the message and with it ctx and the
         * call's iovecs, and the request's hold on the connection. */
        evpl_rpc2_debug("rpc2 dropped call xid %u after its chunk was read: "
                        "its listen was closed", request->xid);
        evpl_rpc2_request_free(request->thread, request);
        return;
    }

    if (request->pending_reads == 0) {
        /* authsys is stored right after the ctx in msg->dbuf */
        authsys = (ctx->flavor == AUTH_SYS) ? (const struct authsys_parms *) (ctx + 1) : NULL;
        evpl_rpc2_server_handle_request(request, ctx->req_iov, ctx->req_niov,
                                        ctx->request_length, authsys, ctx->flavor);
    }
} /* evpl_rpc2_read_segment_callback */

static void
evpl_rpc2_client_handle_reply(
    struct evpl_rpc2_request    *request,
    const struct evpl_rpc2_verf *verf,
    struct evpl_iovec           *reply_iov,
    int                          reply_niov,
    int                          reply_length,
    int                          status)
{
    struct evpl_rpc2_thread *thread = request->thread;
    struct evpl_rpc2_conn   *conn   = request->conn;
    int                      error;
    int                      chunk_unclaimed = 0;
    struct evpl             *evpl            = thread->evpl;
    struct evpl_iovec       *gss_opened_iov  = NULL;

    /*
     * A context-establishment reply.  Its results are an rpc_gss_init_res, and
     * the procedure that carried them is NULLPROC, whose results the program's
     * generated decoder knows to be void -- so it has to be intercepted here,
     * before dispatch, rather than decoded as the call's own output.
     */
    if (request->gss_discard_reply) {
        evpl_rpc2_request_free(thread, request);
        return;
    }

    if (request->gss_client_init) {
        struct evpl_rpc2_gss_client *gc = request->gss_client_init;
        uint8_t                      body[512];
        uint32_t                     body_len = 0;

        if (!status && reply_length > 0) {
            body_len = (uint32_t) reply_length;
            if (body_len > sizeof(body) ||
                evpl_rpc2_iov_gather(reply_iov, reply_niov, 0, body, body_len)) {
                body_len = 0;
                status   = -1;
            }
        }

        /* DESTROY is fire and forget: the context is already being torn down
         * locally, so there is nothing an answer could change. */
        if (!gc->established || gc->callback) {
            evpl_rpc2_gss_client_init_reply(evpl, gc, body, body_len, status);
        }

        /* The reply iovecs belong to request->msg, which request_free
         * releases; releasing them here as well would drop the reference
         * twice. */
        evpl_rpc2_request_free(thread, request);
        return;
    }

    if (request->read_chunk.niov) {
        /* Since server has replied, it will have finished reading our read chunk.
         * Release the iovecs we moved into request in evpl_rpc2_call. Since we used
         * evpl_iovec_move (not clone), the caller's original iovecs are now invalid
         * (data=NULL) and the caller does NOT need to release them. This matches
         * TCP behavior where marshalling moves iovecs inline.
         * This is functionally necessary to null now otherwise the xdr
         * unmarshalling code that comes next will incorrectly use it again
         * when unmarshalling the reply.
         */
        evpl_iovecs_release_internal(evpl, request->read_chunk.iov, request->read_chunk.niov);
        request->read_chunk.niov   = 0;
        request->read_chunk.length = 0;
    }

    if (request->write_chunk.niov) {
        /* Unmarshall code expects an RDMA chunk in this position */
        request->read_chunk.iov          = request->write_chunk.iov;
        request->read_chunk.niov         = request->write_chunk.niov;
        request->read_chunk.length       = request->write_chunk.length;
        request->read_chunk.xdr_position = UINT32_MAX;

        /* Clearing read_chunk.niov after dispatch (below) assumes the decoder
         * aliased this chunk into the reply, making it the caller's to
         * release.  That only happens when there were bytes to alias and there
         * were results to decode at all: the zero-copy decoder short-circuits
         * to the chunk only for a non-zero length, and no results are decoded
         * for a non-SUCCESS reply.  Neither is an error -- RFC 8166 sec 3.4.6
         * lets a Responder leave a Write chunk unused, "returns only empty
         * segments in that Write chunk" -- so the chunk simply comes back
         * unclaimed, and unless the buffer was borrowed from the caller
         * (read-into, never ours) the references are still ours to drop. */
        chunk_unclaimed = (request->read_chunk.length == 0 || status != 0) &&
            !request->write_chunk_borrowed;

        request->write_chunk.niov   = 0;
        request->write_chunk.length = 0;
    }

    /* A reply to a wrapped call is wrapped too (RFC 2203 sec 5.3.3.2/5.3.3.3),
    * so it has to be opened before the program's decoder sees it -- which
    * would otherwise be handed rpc_gss_integ_data where it expects results. */
    if (request->gss_client && !status &&
        request->gss_client->service != EVPL_RPC2_GSS_SVC_NONE) {
        if (evpl_rpc2_gss_unwrap_reply(evpl, request->gss_client,
                                       request->gss_client_seq,
                                       &request->msg->dbuf, &reply_iov,
                                       &reply_niov, &reply_length)) {
            status = EVPL_RPC2_REPLY_DENIED;
        } else {
            /* The opened results live in a buffer of their own rather than in
             * the ones the reply arrived in, so they have to be dropped
             * separately -- and only once the decoder has read them. */
            gss_opened_iov = reply_iov;
        }
    }

    error = request->program->recv_reply_dispatch(evpl, conn, &request->msg->dbuf,
                                                  request->proc,
                                                  &request->read_chunk,
                                                  verf, reply_iov, reply_niov, reply_length,
                                                  status,
                                                  request->callback,
                                                  request->callback_arg);

    if (gss_opened_iov) {
        evpl_iovec_release(evpl, gss_opened_iov);
    }

    if (chunk_unclaimed) {
        evpl_iovecs_release_internal(evpl, request->read_chunk.iov,
                                     request->read_chunk.niov);
    }

    request->read_chunk.niov = 0;

    evpl_rpc2_abort_if(error, "Failed to dispatch rpc2 reply: %d", error);

    evpl_rpc2_request_free(thread, request);
} /* evpl_rpc2_client_handle_reply */

/*
 * Handle an inbound RDMA_ERROR (RFC 8166 sec 4.5).
 *
 * Errors flow Responder -> Requester, so this normally arrives on a client
 * with a call outstanding under the reported xid.  Fail exactly that call: the
 * transport refused it, so no RPC reply is coming, and a caller that is not
 * told would wait for one forever.
 *
 * An xid we do not recognise is dropped in silence, for the same reason a
 * stray reply is (see the REPLY path): there is nothing to fail, and the
 * connection remains perfectly usable.  A server receiving one of these is a
 * peer confused about which end it is, and is likewise not worth a teardown.
 */
static void
evpl_rpc2_rdma_error_received(
    struct evpl           *evpl,
    struct evpl_rpc2_conn *rpc2_conn,
    const struct rdma_msg *rdma_msg)
{
    struct evpl_rpc2_request *request;
    struct evpl_rpc2_verf     verf = { .data = NULL, .len = 0 };
    uint32_t                  xid  = rdma_msg->rdma_xid;

    if (rdma_msg->rdma_body.rdma_error.err == ERR_VERS) {
        evpl_rpc2_error(
            "rpc2 peer rejected our RPC-over-RDMA version; it supports %u-%u",
            rdma_msg->rdma_body.rdma_error.range.rdma_vers_low,
            rdma_msg->rdma_body.rdma_error.range.rdma_vers_high);
    } else {
        evpl_rpc2_error("rpc2 peer reported a chunk error (ERR_CHUNK) for xid %u",
                        xid);
    }

    HASH_FIND(hh, rpc2_conn->pending_calls, &xid, sizeof(xid), request);

    if (!request) {
        evpl_rpc2_debug("rpc2 dropping RDMA_ERROR for unknown call %u", xid);
        return;
    }

    HASH_DELETE(hh, rpc2_conn->pending_calls, request);

    evpl_rpc2_client_handle_reply(request, &verf, NULL, 0, 0,
                                  EVPL_RPC2_REPLY_RDMA_ERROR);
} /* evpl_rpc2_rdma_error_received */

/*
 * Consume an RDMA_NOMSG reply by swapping the delivered payload for the Reply
 * chunk this side advertised in the matching call.
 *
 * RFC 8166 sec 4.3.3: "the Responder MUST copy that chunk into the Transport
 * header of the RPC Reply message ... modifie[d] ... to reflect the actual
 * amount of data that is being returned in the Reply chunk."  So the returned
 * segment lengths, not the size that was offered, bound the message.
 *
 * On success iovec/niov/length are replaced with a reference to the chunk
 * truncated to what was written, and 1 is returned.  0 means drop the message,
 * -1 means drop it and the connection with it.  The delivered iovecs are
 * released in every case -- the transport header they carry is already decoded
 * and nothing downstream wants them.
 */
static int
evpl_rpc2_take_reply_chunk(
    struct evpl           *evpl,
    struct evpl_rpc2_conn *rpc2_conn,
    struct evpl_rpc2_msg  *msg,
    const struct rdma_msg *rdma_msg,
    struct evpl_iovec    **iovec,
    int                   *niov,
    int                   *length)
{
    struct evpl_rpc2_request *request;
    struct xdr_write_chunk   *chunk;
    struct evpl_iovec        *chunk_iov = NULL;
    uint32_t                  written   = 0;
    uint32_t                  xid       = rdma_msg->rdma_xid;
    int                       i, rc = -1;

    HASH_FIND(hh, rpc2_conn->pending_calls, &xid, sizeof(xid), request);

    chunk = rdma_msg->rdma_body.rdma_nomsg.rdma_reply;

    if (chunk) {
        for (i = 0; i < chunk->num_target; i++) {
            written += chunk->target[i].length;
        }
    }

    if (unlikely(!request)) {
        /* Late, duplicate, or already-reaped: there is no chunk of ours to
         * read it out of, and ONC RPC has no way to acknowledge a reply, so
         * the only correct action is to drop it.  Same reasoning as the
         * unmatched inline REPLY. */
        evpl_rpc2_debug("rpc2 dropping RDMA_NOMSG reply for unknown call %u", xid);
        rc = 0;
    } else if (unlikely(request->reply_chunk.niov == 0 || written == 0 ||
                        written > request->reply_chunk.length)) {
        /* Either no Reply chunk was ever advertised for this xid, or the
         * Responder claims to have written more than it was given.  Either way
         * what is in our memory is not what the header describes, and there is
         * nothing safe to decode. */
        evpl_rpc2_error(
            "rpc2 RDMA_NOMSG reply for call %u claims %u bytes in a %u byte reply chunk",
            xid, written,
            request->reply_chunk.niov ? request->reply_chunk.length : 0);
    } else {
        chunk_iov = xdr_dbuf_alloc_space(sizeof(*chunk_iov), &msg->dbuf);

        evpl_rpc2_abort_if(chunk_iov == NULL, "Failed to allocate reply chunk iovec");

        evpl_iovec_clone_segment(chunk_iov, request->reply_chunk.iov, 0, written);

        rc = 1;
    }

    evpl_iovecs_release_internal(evpl, *iovec, *niov);

    if (rc == 1) {
        *iovec  = chunk_iov;
        *niov   = 1;
        *length = (int) written;
    }

    return rc;
} /* evpl_rpc2_take_reply_chunk */

static void
evpl_rpc2_recv_msg(
    struct evpl       *evpl,
    struct evpl_bind  *bind,
    struct evpl_iovec *iovec,
    int                niov,
    int                length,
    void              *private_data)
{
    struct evpl_rpc2_conn           *rpc2_conn = private_data;
    struct evpl_rpc2_thread         *thread    = rpc2_conn->thread;
    struct evpl_rpc2_msg            *msg;
    struct evpl_rpc2_request        *request;
    struct evpl_rpc2_server_binding *server_binding = rpc2_conn->server_binding;
    struct evpl_rpc2_program        *program;
    struct rpc_msg                   rpc_msg;
    struct rdma_msg                  rdma_msg;
    uint32_t                         hdr;
    struct evpl_iovec               *hdr_iov, *req_iov;
    int                              hdr_niov, req_niov;
    int                              i, rc, offset, rdma, request_length;
    int                              nomsg_rc;
    int                              prog_exported, can_deny;
    uint32_t                         vers_low, vers_high, deny_xid;
    struct xdr_read_list            *read_list;
    struct xdr_write_list           *write_list;
    struct evpl_iovec               *segment_iov;
    int                              segment_offset;
    auth_flavor                      flavor;
    struct authsys_parms            *authsys = NULL;

    rpc2_conn->rx_msgs++;
    rpc2_conn->rx_bytes += length;

    /* Allocate msg first - this gives us a dbuf for unmarshalling */
    msg = evpl_rpc2_msg_alloc(thread);

    rdma = rpc2_conn->rdma;

    if (rdma) {
        /* RPC2 on RDMA has no header since its message based,
         * instead we should have an rdma_msg xdr structure
         * which describes the rdma particulars of the message */

        offset = unmarshall_rdma_msg(&rdma_msg,
                                     iovec,
                                     niov,
                                     NULL,
                                     &msg->dbuf);

        /* RFC 8166 sec 4.5: a header whose version we do not speak cannot be
         * interpreted beyond its first three fields, whose position is fixed
         * for all versions.  Answer with the range we do support and stop --
         * parsing the body under our own version's rules would be reading a
         * layout the peer never sent. */
        if (unlikely(rdma_msg.rdma_vers != EVPL_RPC2_RDMA_VERSION)) {
            evpl_rpc2_error("rpc2 received RPC-over-RDMA version %u, expected %u",
                            rdma_msg.rdma_vers, EVPL_RPC2_RDMA_VERSION);

            evpl_rpc2_send_rdma_error(evpl, bind, rdma_msg.rdma_xid,
                                      rdma_msg.rdma_credit, ERR_VERS);

            evpl_rpc2_msg_free(thread, msg);
            evpl_iovecs_release_internal(evpl, iovec, niov);
            return;
        }

        /* An RDMA_ERROR is the peer telling us our own request was unusable at
         * the transport layer, so there is no RPC reply coming for this xid.
         * Complete the caller rather than leaving it waiting: this is exactly
         * the "no reply can arrive" case the disconnect path handles, minus
         * the disconnect -- the connection stays up and usable. */
        if (unlikely(rdma_msg.rdma_body.proc == RDMA_ERROR)) {
            evpl_rpc2_rdma_error_received(evpl, rpc2_conn, &rdma_msg);
            evpl_rpc2_msg_free(thread, msg);
            evpl_iovecs_release_internal(evpl, iovec, niov);
            return;
        }

        if (rdma_msg.rdma_body.proc == RDMA_NOMSG) {
            /* RFC 8166 sec 4.3.3: the Responder placed the whole RPC Reply
             * message in the Reply chunk this side advertised, so the SEND
             * carries the transport header alone and the message itself is
             * already sitting in our buffer.  The returned chunk says how much
             * of it was written.  Substituting it for the received payload
             * here means everything downstream -- header decode, dispatch,
             * results decode -- runs exactly as it does for an inline reply. */
            nomsg_rc = evpl_rpc2_take_reply_chunk(evpl, rpc2_conn, msg, &rdma_msg,
                                                  &iovec, &niov, &length);

            if (nomsg_rc <= 0) {
                evpl_rpc2_msg_free(thread, msg);

                if (nomsg_rc < 0) {
                    evpl_close(evpl, bind);
                }
                return;
            }

            offset = 0;
        }

    } else {
        /* We expect RPC2 on TCP to start with a 4 byte header.
         * Multi-fragment reassembly (RFC 5531 §11) is handled by
         * evpl_rpc2_reassemble; on the fast path (lone L=1 fragment)
         * it leaves iovec/niov/length untouched and sets offset=4. */

        rc = evpl_rpc2_reassemble(evpl, rpc2_conn,
                                  &iovec, &niov, &length, &offset);

        if (rc == 0) {
            /* Intermediate fragment stashed; await terminal fragment. */
            evpl_rpc2_msg_free(thread, msg);
            return;
        }

        if (rc < 0) {
            /* Cap exceeded; helper already released the delivered
             * iovecs and reset accumulator state. */
            evpl_rpc2_msg_free(thread, msg);
            evpl_close(evpl, bind);
            return;
        }

        if (offset == 4) {
            /* Fast path: validate the 4-byte record mark. */
            hdr = evpl_rpc2_record_mark(iovec, niov);

            evpl_rpc2_abort_if((hdr & 0x7FFFFFFF) + 4 != length
                               ,
                               "RPC message length mismatch %d != %d",
                               (hdr & 0x7FFFFFFF) + 4, length);
        }
        /* offset == 0: reassembled iovec list with no leading mark. */
    }

    /* Pathological-fragmentation guard.  A peer that fragments one RPC into
     * hundreds of tiny record marks produces more payload iovecs than
     * config->max_num_iovec; flatten that into a minimal contiguous copy so
     * downstream consumers can rely on a bounded iovec count.  Only reachable
     * on the reassembled TCP path -- a single delivered fragment is already
     * capped at max_num_iovec -- so offset is 0 and the source array is the
     * heap accumulator owned here. */
    if (!rdma && niov > EVPL_RPC2_MAX_PAYLOAD_NIOV) {
        struct evpl_iovec *flat;
        int                flat_niov;

        flat = evpl_zalloc(sizeof(*flat) * EVPL_RPC2_MAX_PAYLOAD_NIOV);

        flat_niov = evpl_rpc2_flatten_iovecs(evpl, iovec, niov, length, flat,
                                             EVPL_RPC2_MAX_PAYLOAD_NIOV);

        evpl_rpc2_abort_if(flat_niov <= 0,
                           "Failed to flatten %d-iovec RPC payload (%d bytes)",
                           niov, length);

        evpl_iovecs_release_internal(evpl, iovec, niov);

        if (offset == 0) {
            /* Reassembled path: free the heap accumulator array. */
            evpl_free(iovec);
        }

        iovec  = flat;
        niov   = flat_niov;
        offset = 0;
    }

    hdr_iov = xdr_dbuf_alloc_space(sizeof(*hdr_iov) * niov, &msg->dbuf);

    evpl_rpc2_abort_if(hdr_iov == NULL, "Failed to allocate hdr iovec");

    hdr_niov = evpl_rpc2_iovec_skip(hdr_iov, iovec, niov, offset);

    rc = unmarshall_rpc_msg(&rpc_msg, hdr_iov, hdr_niov, NULL, &msg->dbuf);

    if (rc < 0) {
        /* Truncated / undecodable RPC header (RFC 5531 §8).  Reusing the
         * negative return as a byte offset below would drive a
         * negative-offset, over-length iovec clone, so nothing further may be
         * parsed out of this message.
         *
         * The xid and mtype are the first two fields of every RPC message and
         * sit at fixed offsets, ahead of the credential and verifier that are
         * the usual reason the rest fails to decode.  When they are present
         * and identify a CALL, the call can still be answered: RFC 5531
         * rejects a credential the server cannot accept with MSG_DENIED /
         * AUTH_ERROR, and answering leaves the peer able to tell rejection
         * from a network fault -- closing the connection does not.  Only when
         * even that much is unreadable is there nothing to address a reply
         * to, and the connection is dropped. */
        deny_xid = 0;
        can_deny = 0;

        if (hdr_niov > 0 && hdr_iov[0].length >= 2 * sizeof(uint32_t)) {
            const uint32_t *words = hdr_iov[0].data;

            if (rpc2_ntoh32(words[1]) == CALL) {
                deny_xid = rpc2_ntoh32(words[0]);
                can_deny = 1;
            }
        }

        evpl_iovecs_release_internal(evpl, hdr_iov, hdr_niov);
        evpl_iovecs_release_internal(evpl, iovec, niov);
        if (!rdma && offset == 0) {
            evpl_free(iovec);
        }

        /* A connection whose listen was closed answers no call. */
        if (can_deny && !rpc2_conn->listen_closed) {
            evpl_rpc2_debug("rpc2 call xid %u has an undecodable header; "
                            "rejecting with AUTH_BADCRED", deny_xid);

            request      = evpl_rpc2_request_alloc(thread);
            request->msg = msg;

            request->m_inflight = thread->m_inflight[EVPL_RPC2_ROLE_SERVER];
            prometheus_gauge_add(request->m_inflight, 1);

            evpl_rpc2_conn_track_request(rpc2_conn, request);
            request->bind         = bind;
            request->xid          = deny_xid;
            request->encoding.xid = deny_xid;
            prometheus_stopwatch_start(&request->timestamp);

            evpl_rpc2_send_reply_denied(evpl, request, AUTH_BADCRED);
            return;
        }

        evpl_rpc2_msg_free(thread, msg);
        evpl_close(evpl, bind);
        return;
    }

    /* Clone recv iovecs to msg - this keeps the buffer data alive */
    msg->recv_iov = xdr_dbuf_alloc_space(sizeof(*msg->recv_iov) * niov, &msg->dbuf);

    evpl_rpc2_abort_if(msg->recv_iov == NULL, "Failed to allocate recv iovec");

    for (i = 0; i < niov; i++) {
        evpl_iovec_clone(&msg->recv_iov[i], &iovec[i]);
    }
    msg->recv_niov = niov;

    /* Release the original iovec array references from evpl_iovec_ring_copyv */
    evpl_iovecs_release_internal(evpl, iovec, niov);

    /* On the reassembled path, iovec points at the heap accumulator
     * array handed off by evpl_rpc2_reassemble; free it now that all
     * refs have been moved to msg->recv_iov. offset is set to 0 only
     * on the reassembled path (RDMA uses an unmarshalled RDMA header
     * length, TCP fast path uses 4). */
    if (!rdma && offset == 0) {
        evpl_free(iovec);
    }

    req_iov = xdr_dbuf_alloc_space(sizeof(*req_iov) * hdr_niov, &msg->dbuf);

    evpl_rpc2_abort_if(req_iov == NULL, "Failed to allocate req iovec");

    req_niov = evpl_rpc2_iovec_skip(req_iov, hdr_iov, hdr_niov, rc);

    /* Store req_iov in msg so it can be released when msg is freed */
    msg->req_iov  = req_iov;
    msg->req_niov = req_niov;

    /* Release hdr_iov references - they were addref'd by evpl_rpc2_iovec_skip */
    evpl_iovecs_release_internal(evpl, hdr_iov, hdr_niov);

    request_length = length - (rc + offset);

    switch (rpc_msg.body.mtype) {
        case CALL:
            /* evpl_rpc2_thread_close_listen has closed this connection.  The
             * loop runs ready reads before the deferred close, so a call that
             * was already in the socket would otherwise still reach the
             * application.  Drop it, unanswered.  Replies to calls this side
             * made are still taken below, as on any connection whose close is
             * pending; a call that gets none ends with
             * EVPL_RPC2_REPLY_CONN_LOST at the disconnect.  A call still
             * reading its RDMA chunk when the listen is closed is freed, not
             * dispatched, when the read ends (evpl_rpc2_read_segment_callback).
             * A wrong-version RPC-over-RDMA header on such a connection still
             * gets its transport-level ERR_VERS above, which never reaches
             * the application. */
            if (unlikely(rpc2_conn->listen_closed)) {
                evpl_rpc2_debug("rpc2 dropped call xid %u: its listen was closed",
                                rpc_msg.xid);
                evpl_rpc2_msg_free(thread, msg);
                return;
            }

            /* Allocate request and attach msg */
            request      = evpl_rpc2_request_alloc(thread);
            request->msg = msg;

            request->m_inflight = thread->m_inflight[EVPL_RPC2_ROLE_SERVER];
            prometheus_gauge_add(request->m_inflight, 1);

            evpl_rpc2_conn_track_request(rpc2_conn, request);
            request->bind         = bind;
            request->xid          = rpc_msg.xid;
            request->encoding.xid = request->xid;
            request->proc         = rpc_msg.body.cbody.proc;
            prometheus_stopwatch_start(&request->timestamp);

            /* RFC 5531: rpcvers MUST equal 2.  A call claiming a different RPC
             * version is rejected with MSG_DENIED / RPC_MISMATCH (advertising
             * the supported version range) rather than being dispatched as if
             * it were version 2. */
            if (unlikely(rpc_msg.body.cbody.rpcvers != 2)) {
                evpl_rpc2_debug("rpc2 received call with unsupported rpcvers %u",
                                rpc_msg.body.cbody.rpcvers);

                evpl_rpc2_send_reply_mismatch(evpl, request);
                return;
            }

            /* Parse credentials - authsys data is in msg->dbuf which persists */
            flavor = rpc_msg.body.cbody.cred.flavor;

            switch (flavor) {
                case AUTH_NONE:
                    /* No credential data needed for AUTH_NONE */
                    break;

                case AUTH_SYS:
                    /* authsys points into msg->dbuf - persists for request lifetime */
                    authsys = &rpc_msg.body.cbody.cred.authsys;
                    break;

                case RPCSEC_GSS:
                {
                    /* The credential and verifier bodies are opaque blobs in
                    * msg->dbuf; the GSS layer decodes/verifies them.  INIT,
                    * CONTINUE_INIT, DESTROY and replayed DATA are handled
                    * entirely there; a verified DATA request falls through to
                    * normal dispatch with request->gss_context populated. */
                    const void *cred_blob     = rpc_msg.body.cbody.cred.rpcsec_gss.data;
                    uint32_t    cred_blob_len = rpc_msg.body.cbody.cred.rpcsec_gss.len;
                    uint32_t    vflavor       = rpc_msg.body.cbody.verf.flavor;
                    const void *vblob         = NULL;
                    uint32_t    vlen          = 0;

                    if (vflavor == RPCSEC_GSS) {
                        vblob = rpc_msg.body.cbody.verf.rpcsec_gss.data;
                        vlen  = rpc_msg.body.cbody.verf.rpcsec_gss.len;
                    }

                    if (evpl_rpc2_gss_handle_call(request, cred_blob, cred_blob_len,
                                                  vflavor, vblob, vlen, offset,
                                                  &req_iov, &req_niov, &request_length) == 0) {
                        return;
                    }
                    break;
                }

                default:
                    /* Reject unsupported auth flavors */
                    evpl_rpc2_debug("Rejecting unsupported auth flavor %d", flavor);
                    evpl_rpc2_send_reply_denied(evpl, request, AUTH_TOOWEAK);
                    return;
            } /* switch */

            if (rdma) {
                /* Grant the requester exactly the credit it asked for.  Per
                 * RFC 8166 this is the max number of RPCs the client may keep
                 * outstanding on this connection; previously we shipped an
                 * uninitialized request->rdma_credits (always 0), which the
                 * Linux client floored to 1 -- serializing each connection.
                 * NOTE: experimental echo with no server-side ceiling; a
                 * proper grant should clamp to receive capacity. */
                request->rdma_credits = rdma_msg.rdma_credit ? rdma_msg.rdma_credit : 1;

                if (rdma_msg.rdma_body.proc == RDMA_MSG) {

                    write_list = rdma_msg.rdma_body.rdma_msg.rdma_writes;

                    while (write_list) {

                        for (i = 0; i < write_list->entry.num_target; i++) {
                            request->write_chunk.max_length += write_list->entry.target[i].length;
                        }

                        evpl_rpc2_abort_if(write_list->entry.num_target >
                                           (int) (sizeof(request->write_segments.segments) /
                                                  sizeof(request->write_segments.segments[0])),
                                           "Too many RPC2 RDMA write segments: %u",
                                           write_list->entry.num_target);

                        request->write_segments.num_segments = write_list->entry.num_target;
                        memcpy(request->write_segments.segments,
                               write_list->entry.target,
                               write_list->entry.num_target * sizeof(struct xdr_rdma_segment));

                        write_list = write_list->next;
                    }

                    if (rdma_msg.rdma_body.rdma_msg.rdma_reply) {
                        evpl_rpc2_abort_if(rdma_msg.rdma_body.rdma_msg.rdma_reply->num_target >
                                           (int) (sizeof(request->reply_segments.segments) /
                                                  sizeof(request->reply_segments.segments[0])),
                                           "Too many RPC2 RDMA reply segments: %u",
                                           rdma_msg.rdma_body.rdma_msg.rdma_reply->num_target);

                        request->reply_segments.num_segments =
                            rdma_msg.rdma_body.rdma_msg.rdma_reply->num_target;
                        memcpy(request->reply_segments.segments,
                               rdma_msg.rdma_body.rdma_msg.rdma_reply->target,
                               request->reply_segments.num_segments * sizeof(struct xdr_rdma_segment));
                    }

                } else {
                    evpl_rpc2_error("rpc2 received rdma msg with unhandled proc %d", rdma_msg.rdma_body.proc);
                }
            }

            /* Look for an exact (program, version) match, and while scanning
             * note whether the program number is exported at all and over
             * what version range.  RFC 5531 distinguishes the two failures: a
             * program we do not export is PROG_UNAVAIL, while a program we do
             * export at other versions is PROG_MISMATCH carrying the range.
             * Clients use that difference to decide between downgrading and
             * giving up. */
            request->program = NULL;
            prog_exported    = 0;
            vers_low         = UINT32_MAX;
            vers_high        = 0;

            for (i = 0; i < rpc2_conn->num_server_programs; i++) {
                program = rpc2_conn->server_programs[i];

                if (program->program != rpc_msg.body.cbody.prog) {
                    continue;
                }

                prog_exported = 1;

                if (program->version < vers_low) {
                    vers_low = program->version;
                }

                if (program->version > vers_high) {
                    vers_high = program->version;
                }

                if (program->version == rpc_msg.body.cbody.vers) {
                    request->program = program;
                    break;
                }
            }

            if (unlikely(!request->program)) {
                if (prog_exported) {
                    evpl_rpc2_debug(
                        "rpc2 received call for program %u at unsupported vers %u (supported %u-%u)",
                        rpc_msg.body.cbody.prog,
                        rpc_msg.body.cbody.vers,
                        vers_low,
                        vers_high);

                    request->mismatch_low  = vers_low;
                    request->mismatch_high = vers_high;

                    evpl_rpc2_send_reply_error(evpl, request, PROG_MISMATCH);
                } else {
                    evpl_rpc2_debug(
                        "rpc2 received call for unexported program %u vers %u",
                        rpc_msg.body.cbody.prog,
                        rpc_msg.body.cbody.vers);

                    evpl_rpc2_send_reply_error(evpl, request, PROG_UNAVAIL);
                }
                return;
            }

            /* The proc number is unauthenticated input from the wire.  Range
             * check it against the program's maxproc BEFORE using it to index
             * the per-program metrics array (sized maxproc + 1).  An
             * out-of-range proc is answered with PROC_UNAVAIL per RFC 5531
             * rather than indexing the array with a wild value. */
            if (unlikely(request->proc > program->maxproc)) {
                evpl_rpc2_debug(
                    "rpc2 received call for out-of-range proc %u (prog %u vers %u maxproc %u)",
                    request->proc,
                    rpc_msg.body.cbody.prog,
                    rpc_msg.body.cbody.vers,
                    program->maxproc);

                evpl_rpc2_send_reply_error(evpl, request, PROC_UNAVAIL);
                return;
            }

            /* The call is accepted for dispatch: note, for inspection, that
             * this connection has used program i. */
            rpc2_conn->observed_program_mask |= 1U << i;

            request->metric = server_binding ? server_binding->metrics[i][request->proc] : NULL;

            /* Read the call's chunk only now that the call is known to be one
             * we will run.  A reject above answers and frees the request at
             * once, so reads issued before it would complete on a freed
             * request. */
            if (rdma && rdma_msg.rdma_body.proc == RDMA_MSG &&
                rdma_msg.rdma_body.rdma_msg.rdma_reads) {
                read_list = rdma_msg.rdma_body.rdma_msg.rdma_reads;

                if (read_list) {
                    request->read_chunk.xdr_position = read_list->entry.position - rc;
                }

                while (read_list) {
                    request->read_chunk.length += read_list->entry.target.length;

                    read_list = read_list->next;
                }

                request->read_chunk.iov = xdr_dbuf_alloc_space(sizeof(*request->read_chunk.iov), &msg->dbuf);

                evpl_rpc2_abort_if(request->read_chunk.iov == NULL, "Failed to allocate read chunk iovec");

                request->read_chunk.niov = evpl_iovec_alloc(evpl, request->read_chunk.length, 4096, 1, 0,
                                                            request->read_chunk.iov);

                read_list = rdma_msg.rdma_body.rdma_msg.rdma_reads;

                /* Counted until its last read is back; see
                 * evpl_rpc2_conn.reads_waiting. */
                rpc2_conn->reads_waiting++;

                segment_offset = 0;

                while (read_list) {
                    /* Allocate context for RDMA read callback */
                    struct evpl_rpc2_rdma_read_ctx *ctx;
                    size_t                          ctx_size = sizeof(*ctx);

                    /* If AUTH_SYS, allocate space for authsys after ctx */
                    if (flavor == AUTH_SYS) {
                        ctx_size += sizeof(struct authsys_parms);
                    }

                    ctx = xdr_dbuf_alloc_space(ctx_size, &msg->dbuf);
                    evpl_rpc2_abort_if(ctx == NULL, "Failed to allocate rdma read ctx");

                    ctx->request        = request;
                    ctx->req_iov        = req_iov;
                    ctx->req_niov       = req_niov;
                    ctx->request_length = request_length;
                    ctx->flavor         = flavor;

                    /* Copy authsys right after ctx if needed */
                    if (flavor == AUTH_SYS && authsys) {
                        struct authsys_parms *ctx_authsys = (struct authsys_parms *) (ctx + 1);
                        *ctx_authsys = *authsys;
                    }

                    segment_iov = xdr_dbuf_alloc_space(sizeof(*segment_iov), &msg->dbuf);

                    evpl_rpc2_abort_if(segment_iov == NULL, "Failed to allocate segment iovec");

                    evpl_iovec_clone_segment(segment_iov, request->read_chunk.iov, segment_offset,
                                             read_list->entry.target.length);

                    evpl_rdma_read(evpl, request->bind,
                                   read_list->entry.target.handle, read_list->entry.target.offset,
                                   segment_iov, 1,
                                   evpl_rpc2_read_segment_callback, ctx);

                    /* evpl_rdma_read takes its own clone, so release our reference */
                    evpl_iovec_release_internal(evpl, segment_iov);

                    request->pending_reads++;

                    segment_offset += read_list->entry.target.length;

                    read_list = read_list->next;
                }
            }

            if (request->pending_reads == 0) {
                evpl_rpc2_server_handle_request(request, req_iov, req_niov, request_length, authsys, flavor);
            }
            break;
        case REPLY:
        {
            /* AUTH_SHORT is not implemented - pass empty verifier */
            struct evpl_rpc2_verf verf = { .data = NULL, .len = 0 };
            int                   reply_status;

            /* Find request by xid */
            HASH_FIND(hh, rpc2_conn->pending_calls, &rpc_msg.xid, sizeof(rpc_msg.xid), request);

            if (unlikely(!request)) {
                /* A REPLY that matches no outstanding call is benign: it is a
                 * late, duplicate, or already-timed-out reply (e.g. an NFSv4.1
                 * backchannel call we have already reaped).  ONC RPC has no way
                 * to acknowledge a reply, so the only correct action is to drop
                 * it.  Do not tear down the connection: each RDMA receive is a
                 * discrete message and each TCP record is independently framed,
                 * so a stray reply cannot desync the stream. */
                evpl_rpc2_debug("rpc2 dropping reply for unknown call %u", rpc_msg.xid);
                evpl_rpc2_msg_free(thread, msg);
                return;
            }

            HASH_DELETE(hh, rpc2_conn->pending_calls, request);

            /* RFC 8166 sec 4.3.2: "The Responder MUST copy the segment count
             * and all segments from the Requester-provided Write chunk into
             * the RPC Reply message's Transport header.  As it does so, the
             * Responder updates each segment length field to reflect the
             * actual amount of data that is being returned in that segment."
             *
             * Those returned lengths -- not the size this side advertised --
             * are how much of the write-chunk buffer holds result data, so the
             * chunk length has to be taken from the Reply's Write list before
             * the results are decoded out of it.  Keeping the advertised size
             * reports every DDP-placed result as exactly max_rdma_write_chunk
             * bytes long, whatever was really written.  A Responder that
             * declined the chunk returns it unused (all segments empty, sec
             * 3.4.6), which lands here as length 0 and correctly sends the
             * decoder back to the inline payload. */
            if (rdma && rdma_msg.rdma_body.proc == RDMA_MSG &&
                request->write_chunk.niov) {
                uint32_t written = 0;

                write_list = rdma_msg.rdma_body.rdma_msg.rdma_writes;

                while (write_list) {
                    for (i = 0; i < write_list->entry.num_target; i++) {
                        written += write_list->entry.target[i].length;
                    }
                    write_list = write_list->next;
                }

                request->write_chunk.length = written;
            }

            /* Free the old msg allocated for the call, replace with reply msg */
            if (request->msg) {
                evpl_rpc2_msg_free(thread, request->msg);
            }
            request->msg = msg;

            /* RFC 5531 sec 9: procedure results follow only on MSG_ACCEPTED
             * with accept_stat SUCCESS.  Every other reply -- MSG_DENIED, an
             * accept_stat the server set to report that it did not run the
             * call, or a reply_stat that is neither -- carries no results, so
             * whatever bytes follow must not be decoded as though they were.
             * Handing them to the caller as a successful reply would report a
             * refusal as a success and pass off the refuser's payload as the
             * procedure's own output. */
            if (rpc_msg.body.rbody.stat == MSG_ACCEPTED) {
                reply_status = rpc_msg.body.rbody.areply.reply_data.stat;
                if (reply_status == SUCCESS) {
                    reply_status = 0;
                }
            } else {
                reply_status = EVPL_RPC2_REPLY_DENIED;
            }

            evpl_rpc2_client_handle_reply(request, &verf, req_iov, req_niov,
                                          request_length, reply_status);
        }
        break;
        default:
            evpl_rpc2_error("rpc2 received unexpected message type %d", rpc_msg.body.mtype);
            evpl_rpc2_msg_free(thread, msg);
            evpl_close(evpl, bind);
    } /* switch */

} /* evpl_rpc2_recv_msg */


static void
evpl_rpc2_event(
    struct evpl        *evpl,
    struct evpl_bind   *bind,
    struct evpl_notify *notify,
    void               *private_data)
{
    struct evpl_rpc2_conn    *rpc2_conn   = private_data;
    struct evpl_rpc2_thread  *rpc2_thread = rpc2_conn->thread;
    struct evpl_rpc2_notify   rpc2_notify;
    struct evpl_rpc2_request *rpc2_request, *tmp;

    switch (notify->notify_type) {
        case EVPL_NOTIFY_CONNECTED:
            if (rpc2_conn->thread->notify_callback) {
                rpc2_notify.notify_type = EVPL_RPC2_NOTIFY_CONNECTED;
                rpc2_thread->notify_callback(rpc2_thread, rpc2_conn, &rpc2_notify, rpc2_thread->private_data
                                             );
            }
            break;
        case EVPL_NOTIFY_DISCONNECTED:
            if (rpc2_conn->server_binding) {
                rpc2_conn->server_binding->active_connections--;
            }
            /* The transport completes every RDMA read before it reports the
             * disconnect, so no request here can still wait on its chunk.
             * One that did would never end, and the connection would leak. */
            evpl_rpc2_abort_if(rpc2_conn->reads_waiting,
                               "rpc2 connection disconnected with %d server requests still waiting on RDMA reads",
                               rpc2_conn->reads_waiting);
            DL_DELETE(rpc2_thread->conns, rpc2_conn);
            HASH_ITER(hh, rpc2_conn->pending_calls, rpc2_request, tmp)
            {
                struct evpl_rpc2_verf verf = { .data = NULL, .len = 0 };

                HASH_DELETE(hh, rpc2_conn->pending_calls, rpc2_request);

                /* No reply can arrive for these now, so complete each caller
                 * with EVPL_RPC2_REPLY_CONN_LOST instead of freeing the
                 * request behind its back -- a callback that never runs leaves
                 * the caller waiting forever on a call that is already dead.
                 * handle_reply releases the request once the callback returns.
                 */
                evpl_rpc2_client_handle_reply(rpc2_request, &verf, NULL, 0, 0,
                                              EVPL_RPC2_REPLY_CONN_LOST);
            }
            if (rpc2_conn->thread->notify_callback) {
                rpc2_notify.notify_type = EVPL_RPC2_NOTIFY_DISCONNECTED;
                rpc2_conn->thread->notify_callback(rpc2_conn->thread, rpc2_conn, &rpc2_notify, rpc2_thread->private_data
                                                   );
            }
            /* Release any iovecs stashed mid-reassembly. */
            evpl_rpc2_reasm_reset(evpl, rpc2_conn);
            /* RPCSEC_GSS contexts outlive the connection; this is a no-op. */
            evpl_rpc2_gss_conn_cleanup(rpc2_conn->thread, rpc2_conn);
            /* Calls still executing hold the connection, which is then
             * CLOSING; the last of them to end frees it
             * (evpl_rpc2_request_free).  The state stays OPEN through the
             * notify callback above and changes only here, after it has
             * returned: a request the handler ends inside the callback only
             * decrements server_requests, and must not free a connection the
             * handler is still using.  From CLOSING on, the bind is back on
             * the free list, so every state test comes before any bind test. */
            if (rpc2_conn->server_requests == 0) {
                evpl_free(rpc2_conn);
            } else {
                rpc2_conn->state = EVPL_RPC2_CONN_CLOSING;
                DL_APPEND(rpc2_thread->closing, rpc2_conn);
            }
            break;
        case EVPL_NOTIFY_RECV_MSG:

            evpl_rpc2_recv_msg(evpl,
                               bind,
                               notify->recv_msg.iovec, notify->recv_msg.niov, notify->recv_msg.length,
                               private_data);
            break;
    } /* switch */

} /* evpl_rpc2_event */

static int
evpl_rpc2_listen_closed(
    const struct evpl_rpc2_thread *thread,
    uint64_t                       listen_id)
{
    for (unsigned int i = 0; i < thread->num_closed_listens; i++) {
        if (thread->closed_listens[i] == listen_id) {
            return 1;
        }
    }
    return 0;
} /* evpl_rpc2_listen_closed */

/* Notifications of a bind refused at accept: nothing is kept, so only the
 * buffers of a message that arrives before the close are given back. */
static void
evpl_rpc2_refused_event(
    struct evpl        *evpl,
    struct evpl_bind   *bind,
    struct evpl_notify *notify,
    void               *private_data)
{
    (void) bind; (void) private_data;

    if (notify->notify_type == EVPL_NOTIFY_RECV_MSG) {
        for (int i = 0; i < notify->recv_msg.niov; i++) {
            evpl_iovec_release(evpl, &notify->recv_msg.iovec[i]);
        }
    }
} /* evpl_rpc2_refused_event */

static void
evpl_rpc2_accept(
    struct evpl             *evpl,
    struct evpl_bind        *bind,
    evpl_notify_callback_t  *notify_callback,
    evpl_segment_callback_t *segment_callback,
    void                   **conn_private_data,
    void                    *private_data)
{
    struct evpl_rpc2_server_binding *server_binding = private_data;
    struct evpl_rpc2_conn           *rpc2_conn;
    struct evpl_rpc2_notify          rpc2_notify;
    uint64_t                         listen_id = evpl_bind_get_listen_id(bind);

    /* A connection of a listen this thread has closed with
     * evpl_rpc2_thread_close_listen arrived after the close: it was accepted
     * before the listening socket went away and queued to this thread.  Close
     * it without telling the application.  The close is deferred, so it
     * happens after the transport has attached the bind.  Tested on socket
     * TCP and DATAGRAM_TCP_RDMA (tests/rpc2_netns.c); TLS, whose attach builds
     * its wire bind the same way as TCP_RDMA, was checked by reading only, and
     * the other transports are untested. */
    if (listen_id && evpl_rpc2_listen_closed(server_binding->thread, listen_id)) {
        *notify_callback   = evpl_rpc2_refused_event;
        *segment_callback  = NULL;
        *conn_private_data = NULL;
        evpl_close(evpl, bind);
        return;
    }

    rpc2_conn                 = evpl_zalloc(sizeof(*rpc2_conn));
    rpc2_conn->server_binding = server_binding;
    rpc2_conn->thread         = server_binding->thread;
    rpc2_conn->bind           = bind;
    rpc2_conn->protocol       = evpl_bind_get_protocol(bind);
    /* Copied, not read through the bind: a CLOSING connection outlives its
     * bind, which may by then belong to another connection. */
    rpc2_conn->listen_id = listen_id;
    snprintf(rpc2_conn->label, sizeof(rpc2_conn->label), "%s", evpl_bind_get_label(bind));
    evpl_bind_get_remote_sockaddr(bind, &rpc2_conn->peer, &rpc2_conn->peer_len);
    /* RPC-over-RDMA requires message boundaries. A stream may expose RMA
     * operations too, but RPC on that stream still uses record marking. */
    rpc2_conn->rdma = evpl_bind_is_rdma(bind) &&
        !evpl_protocol_is_stream(rpc2_conn->protocol);

    memcpy(rpc2_conn->server_programs,
           server_binding->server->programs,
           server_binding->server->nprograms * sizeof(*rpc2_conn->server_programs));

    rpc2_conn->num_server_programs = server_binding->server->nprograms;
    rpc2_conn->server_private_data = server_binding->private_data;

    *notify_callback   = evpl_rpc2_event;
    *segment_callback  = rpc2_segment_callback;
    *conn_private_data = rpc2_conn;

    DL_APPEND(server_binding->thread->conns, rpc2_conn);
    server_binding->active_connections++;

    if (server_binding->thread->notify_callback) {
        rpc2_notify.notify_type = EVPL_RPC2_NOTIFY_ACCEPTED;
        server_binding->thread->notify_callback(server_binding->thread,
                                                rpc2_conn,
                                                &rpc2_notify,
                                                server_binding->
                                                private_data);
    }

} /* evpl_rpc2_accept */

SYMBOL_EXPORT struct evpl_rpc2_thread *
evpl_rpc2_thread_init(
    struct evpl                *evpl,
    struct evpl_rpc2_program  **programs,
    int                         nprograms,
    evpl_rpc2_notify_callback_t notify_callback,
    void                       *private_data)
{
    struct evpl_rpc2_thread    *thread;
    struct evpl_thread_identity identity;
    char                        thread_id_str[sizeof(identity.name)];
    int                         role;

    thread = evpl_zalloc(sizeof(*thread));

    thread->evpl            = evpl;
    thread->owner_thread    = evpl_current_thread();
    thread->owner_spdk      = evpl_current_spdk_thread();
    thread->nprograms       = nprograms;
    thread->notify_callback = notify_callback;
    thread->private_data    = private_data;
    thread->client_dbuf     = xdr_dbuf_alloc(128 * 1024);

    thread->id = atomic_fetch_add_explicit(&evpl_rpc2_next_thread_id, 1,
                                           memory_order_relaxed);

    /* One in-flight gauge instance per role, labelled with role and the name
     * of the event loop thread, so the series are the same from run to run
     * whatever order threads start in.  A thread without a name falls back to
     * the creation counter.  Several rpc2 contexts on one thread share the
     * series.  The I/O path mutates the instance on this thread only. */
    evpl_thread_get_identity(evpl, &identity);

    if (identity.name[0]) {
        snprintf(thread_id_str, sizeof(thread_id_str), "%s", identity.name);
    } else {
        snprintf(thread_id_str, sizeof(thread_id_str), "%d", thread->id);
    }

    for (role = 0; role < EVPL_RPC2_NUM_ROLES; ++role) {
        thread->m_inflight_series[role] =
            evpl_rpc2_queue_depth_create_series(
                evpl_rpc2_role_names[role],
                thread_id_str);
        thread->m_inflight[role] = prometheus_gauge_series_create_instance(
            thread->m_inflight_series[role]);
    }

    for (role = 0; role < EVPL_RPC2_NUM_ROLES; ++role) {
        thread->m_requests_series[role] =
            evpl_rpc2_requests_create_series(
                evpl_rpc2_role_names[role], thread_id_str);
        thread->m_requests[role] =
            prometheus_counter_series_create_instance(
                thread->m_requests_series[role]);
    }

    if (nprograms) {
        thread->programs = evpl_zalloc(nprograms * sizeof(*programs));
        memcpy(thread->programs, programs, nprograms * sizeof(*programs));
    } else {
        thread->programs = NULL;
    }

    {
        uint64_t    period_us = EVPL_RPC2_GSS_SWEEP_PERIOD_US;
        const char *env       = getenv("EVPL_RPC2_GSS_SWEEP_PERIOD_MS");

        if (env) {
            char *end = NULL;
            long  ms  = strtol(env, &end, 10);

            if (end != env && *end == '\0' && ms > 0 && ms <= 3600000) {
                period_us = (uint64_t) ms * 1000ull;
            } else {
                evpl_rpc2_error("ignoring EVPL_RPC2_GSS_SWEEP_PERIOD_MS=%s: "
                                "not a number of milliseconds from 1 to "
                                "3600000", env);
            }
        }

        evpl_add_timer(evpl, &thread->gss_sweep_timer, evpl_rpc2_gss_timer,
                       period_us);
    }

    return thread;
} /* evpl_rpc2_thread_init */

static void
evpl_rpc2_drain_wake(
    struct evpl *evpl,
    void        *private_data)
{
    /* Nothing to do: the pass of the loop is the wakeup. */
} /* evpl_rpc2_drain_wake */

/* The drain runs the thread's event loop until every connection has been freed.
 * Two timers on that loop bound and report it: a warning that names what the
 * thread still holds, and the deadline, which aborts with the same account if
 * the loop is still running when it fires.  The loop leaves only when
 * `conns` and `closing` are both empty, so a deadline that fires while the
 * loop runs finds something left: the loop tests both lists before every pass
 * and runs timers before it processes any close.  Both timers are on the
 * thread's own event loop, so on a virtual clock they fire when the test moves
 * time. */

/* How often the warning repeats once a drain has no deadline. */
#define EVPL_RPC2_DRAIN_REPEAT_MS 60000

/* How many held requests a report lists, one line each. */
#define EVPL_RPC2_DRAIN_LIST_MAX  4

struct evpl_rpc2_drain {
    struct evpl_rpc2_thread *thread;
    uint64_t                 deadline_ms;
    struct evpl_timer        warn_timer;
    struct evpl_timer        deadline_timer;
};

/* Server requests still in flight on the thread: on its connections, and on
 * the CLOSING connections that have already left that list. */
static int
evpl_rpc2_thread_server_requests(struct evpl_rpc2_thread *thread)
{
    struct evpl_rpc2_conn *conn;
    int                    n = 0;

    DL_FOREACH(thread->conns, conn)
    {
        n += conn->server_requests;
    }

    DL_FOREACH(thread->closing, conn)
    {
        n += conn->server_requests;
    }

    return n;
} /* evpl_rpc2_thread_server_requests */

static void
evpl_rpc2_drain_log_request(
    struct evpl_rpc2_thread  *thread,
    struct evpl_rpc2_request *request)
{
    uint64_t age_ms = prometheus_stopwatch_elapsed_ns(&request->timestamp) /
        1000000;

    /* request->program is NULL for a call that was denied before dispatch.
     * Nothing here reads a connection's bind: a CLOSING connection's bind is
     * already back on the free list. */
    evpl_rpc2_error("rpc2 thread %d drain: held request xid %u "
                    "program %u version %u procedure %u, %llu ms old",
                    thread->id, request->xid,
                    request->program ? request->program->program : 0,
                    request->program ? request->program->version : 0,
                    request->proc,
                    (unsigned long long) age_ms);
} /* evpl_rpc2_drain_log_request */

/* One line of totals, then up to EVPL_RPC2_DRAIN_LIST_MAX held requests. */
static void
evpl_rpc2_drain_report(
    struct evpl_rpc2_thread *thread,
    const char              *what)
{
    struct evpl_rpc2_conn    *conn;
    struct evpl_rpc2_request *request;
    int                       nconns = 0, nclosing = 0, listed = 0;
    int                       n = evpl_rpc2_thread_server_requests(thread);

    DL_COUNT(thread->conns, conn, nconns);
    DL_COUNT(thread->closing, conn, nclosing);

    evpl_rpc2_error("rpc2 thread %d drain: %s: %d server requests in flight, "
                    "%d open connections, %d closing connections",
                    thread->id, what, n, nconns, nclosing);

    DL_FOREACH(thread->conns, conn)
    {
        DL_FOREACH2(conn->request_list, request, conn_next)
        {
            if (listed++ < EVPL_RPC2_DRAIN_LIST_MAX) {
                evpl_rpc2_drain_log_request(thread, request);
            }
        }
    }

    DL_FOREACH(thread->closing, conn)
    {
        DL_FOREACH2(conn->request_list, request, conn_next)
        {
            if (listed++ < EVPL_RPC2_DRAIN_LIST_MAX) {
                evpl_rpc2_drain_log_request(thread, request);
            }
        }
    }
} /* evpl_rpc2_drain_report */

static void
evpl_rpc2_drain_warn(
    struct evpl       *evpl,
    struct evpl_timer *timer)
{
    struct evpl_rpc2_drain *drain = container_of(timer, struct evpl_rpc2_drain,
                                                 warn_timer);

    if (drain->thread->conns || drain->thread->closing) {
        evpl_rpc2_drain_report(drain->thread, "still draining");

        /* With no deadline this is the only sign of a hang that can last
         * forever, so it repeats, slowly. */
        if (drain->deadline_ms >= EVPL_RPC2_DRAIN_MAX_MS) {
            evpl_add_oneshot_timer(evpl, timer, evpl_rpc2_drain_warn,
                                   EVPL_RPC2_DRAIN_REPEAT_MS * 1000);
        }
    }
} /* evpl_rpc2_drain_warn */

static void
evpl_rpc2_drain_expired(
    struct evpl       *evpl,
    struct evpl_timer *timer)
{
    struct evpl_rpc2_drain  *drain = container_of(timer, struct evpl_rpc2_drain,
                                                  deadline_timer);
    struct evpl_rpc2_thread *thread = drain->thread;

    (void) evpl;

    if (thread->conns || thread->closing) {
        evpl_rpc2_drain_report(thread, "deadline passed");
    }

    evpl_rpc2_abort_if(thread->conns || thread->closing,
                       "rpc2 thread %d drain: connections or requests still "
                       "held after %llu ms",
                       thread->id, (unsigned long long) drain->deadline_ms);
} /* evpl_rpc2_drain_expired */

SYMBOL_EXPORT void
evpl_rpc2_thread_destroy(
    struct evpl_rpc2_thread *thread,
    uint64_t                 drain_deadline_ms)
{
    struct evpl_rpc2_msg     *msg;
    struct evpl_rpc2_request *request;
    struct evpl_rpc2_conn    *rpc2_conn;
    struct evpl_rpc2_drain    drain = { .thread = thread, .deadline_ms = drain_deadline_ms };
    int                       role;

    evpl_rpc2_abort_if(thread->servers,
                       "rpc2 thread %d destroyed with a server still "
                       "attached; call evpl_rpc2_server_detach for every "
                       "server first", thread->id);

    /* Nothing sweeps on behalf of a thread that is going away. */
    evpl_remove_timer(thread->evpl, &thread->gss_sweep_timer);

    DL_FOREACH(thread->conns, rpc2_conn)
    {
        evpl_close(thread->evpl, rpc2_conn->bind);
    }

    evpl_deferral_init(&thread->drain_wake, evpl_rpc2_drain_wake, thread);
    thread->draining = 1;

    /* The warning is armed only for a deadline longer than it. */
    if (drain_deadline_ms > EVPL_RPC2_DRAIN_WARN_MS) {
        evpl_add_oneshot_timer(thread->evpl, &drain.warn_timer,
                               evpl_rpc2_drain_warn,
                               EVPL_RPC2_DRAIN_WARN_MS * 1000);
    }

    if (drain_deadline_ms < EVPL_RPC2_DRAIN_MAX_MS) {
        evpl_add_oneshot_timer(thread->evpl, &drain.deadline_timer,
                               evpl_rpc2_drain_expired,
                               drain_deadline_ms * 1000);
    }

    /* Keep the loop running so that the application can end the requests it
     * holds; their replies are dropped, as the connections are closing.  A
     * connection leaves `conns` when it disconnects and `closing` when its last
     * request ends; the thread is freed only when both are empty. */
    while (thread->conns || thread->closing) {
        evpl_continue(thread->evpl);
    }

    thread->draining = 0;
    evpl_remove_deferral(thread->evpl, &thread->drain_wake);
    evpl_remove_timer(thread->evpl, &drain.warn_timer);
    evpl_remove_timer(thread->evpl, &drain.deadline_timer);

    while (thread->free_msg) {
        msg = thread->free_msg;
        LL_DELETE(thread->free_msg, msg);
        xdr_dbuf_destroy(&msg->dbuf);
        evpl_free(msg);
    }

    while (thread->free_requests) {
        request = thread->free_requests;
        LL_DELETE(thread->free_requests, request);
        evpl_free(request);
    }

    if (thread->programs) {
        evpl_free(thread->programs);
    }

    if (thread->client_dbuf) {
        xdr_dbuf_free(thread->client_dbuf);
    }

    if (thread->closed_listens) {
        evpl_free(thread->closed_listens);
    }

    for (role = 0; role < EVPL_RPC2_NUM_ROLES; ++role) {
        if (thread->m_inflight[role]) {
            prometheus_gauge_series_destroy_instance(
                thread->m_inflight_series[role],
                thread->m_inflight[role]);
        }

        if (thread->m_inflight_series[role]) {
            evpl_rpc2_queue_depth_destroy_series(
                thread->m_inflight_series[role]);
        }
    }

    for (int role = 0; role < EVPL_RPC2_NUM_ROLES; ++role) {
        if (thread->m_requests[role]) {
            prometheus_counter_series_destroy_instance(
                thread->m_requests_series[role],
                thread->m_requests[role]);
        }

        if (thread->m_requests_series[role]) {
            evpl_rpc2_requests_destroy_series(thread->m_requests_series[role]);
        }
    }

    evpl_free(thread);
} /* evpl_rpc2_thread_destroy */

SYMBOL_EXPORT void *
evpl_rpc2_thread_get_client_dbuf(struct evpl_rpc2_thread *thread)
{
    xdr_dbuf_reset(thread->client_dbuf);
    return thread->client_dbuf;
} /* evpl_rpc2_thread_get_client_dbuf */

SYMBOL_EXPORT struct evpl_rpc2_server *
evpl_rpc2_server_init(
    struct evpl_rpc2_program **programs,
    int                        nprograms)
{
    struct evpl_rpc2_server *server;
    char                     listener_name[32];

    server = evpl_zalloc(sizeof(*server));

    /* Name the accept thread after the server's first program, e.g.
     * evpl_rpc_100003 for NFS, so the listeners of servers for different
     * programs can be told apart.  Two servers that start with the same
     * program share a name. */
    if (nprograms > 0) {
        snprintf(listener_name, sizeof(listener_name), "evpl_rpc_%u",
                 programs[0]->program);
        server->listener = evpl_listener_create_named(listener_name);
    } else {
        server->listener = evpl_listener_create();
    }

    server->programs  = evpl_zalloc(nprograms * sizeof(*programs));
    server->nprograms = nprograms;
    memcpy(server->programs, programs, nprograms * sizeof(*programs));

    for (int i = 0; i < nprograms; i++) {
        server->programs[i]->send_reply_dispatch = evpl_rpc2_send_reply_success;
    }

    return server;
} /* evpl_rpc2_listen */

SYMBOL_EXPORT int
evpl_rpc2_server_start(
    struct evpl_rpc2_server *server,
    int                      protocol,
    struct evpl_endpoint    *endpoint)
{
    return evpl_listen(
        server->listener,
        protocol,
        endpoint);
} /* evpl_rpc2_start */

SYMBOL_EXPORT int
evpl_rpc2_server_listen(
    struct evpl_rpc2_server *server,
    int                      protocol,
    struct evpl_endpoint    *endpoint,
    const char              *netns,
    const char              *label,
    uint64_t                *listen_id)
{
    /* evpl_rpc2_server_stop has destroyed the listener. */
    if (!server->listener) {
        return ECANCELED;
    }

    return evpl_listen_ns(server->listener, protocol, endpoint, netns, label, listen_id);
} /* evpl_rpc2_server_listen */

SYMBOL_EXPORT int
evpl_rpc2_server_unlisten(
    struct evpl_rpc2_server *server,
    uint64_t                 listen_id)
{
    if (!server->listener) {
        return ECANCELED;
    }

    return evpl_unlisten(server->listener, listen_id);
} /* evpl_rpc2_server_unlisten */

SYMBOL_EXPORT void
evpl_rpc2_server_attach(
    struct evpl_rpc2_thread *thread,
    struct evpl_rpc2_server *server,
    void                    *private_data)
{
    struct evpl_rpc2_server_binding *server_binding;
    struct evpl_rpc2_program        *program;
    int                              i, j;

    server_binding = evpl_zalloc(sizeof(*server_binding));

    server_binding->thread       = thread;
    server_binding->server       = server;
    server_binding->private_data = private_data;
    server_binding->metrics      = evpl_zalloc(server->nprograms * sizeof(*server_binding->metrics));

    for (i = 0; i < server->nprograms; i++) {

        program = server->programs[i];

        server_binding->metrics[i] = evpl_zalloc(
            (program->maxproc + 1) * sizeof(struct prometheus_histogram_instance *)
            );

        for (j = 0; j <= program->maxproc; j++) {
            if (program->metrics && program->metrics[j]) {
                server_binding->metrics[i][j] = prometheus_histogram_series_create_instance(program->metrics[j]);
            }
        }
    }

    server_binding->binding = evpl_listener_attach(
        thread->evpl,
        server->listener,
        evpl_rpc2_accept,
        server_binding);

    DL_APPEND(thread->servers, server_binding);

} /* evpl_rpc2_attach */

/* A connection accepted through `server_binding` stops pointing at it.  The
 * binding's histogram instances are freed with it, and an in-flight request
 * holds one in request->metric, which the reply path samples, so every such
 * request forgets it first.  A request that ends without a metric is simply
 * not sampled. */
static void
evpl_rpc2_conn_detach_binding(
    struct evpl_rpc2_conn           *conn,
    struct evpl_rpc2_server_binding *server_binding)
{
    struct evpl_rpc2_request *request;

    if (conn->server_binding != server_binding) {
        return;
    }

    DL_FOREACH2(conn->request_list, request, conn_next)
    {
        request->metric = NULL;
    }

    conn->server_binding = NULL;
} /* evpl_rpc2_conn_detach_binding */

SYMBOL_EXPORT void
evpl_rpc2_server_detach(
    struct evpl_rpc2_thread *thread,
    struct evpl_rpc2_server *server)
{
    int                              i, j;
    struct evpl_rpc2_program        *program;
    struct evpl_rpc2_server_binding *server_binding;
    struct evpl_rpc2_conn           *conn;

    DL_FOREACH(thread->servers, server_binding)
    {
        if (server_binding->server == server) {
            break;
        }
    }

    evpl_rpc2_abort_if(!server_binding, "Server binding not found");

    DL_DELETE(thread->servers, server_binding);

    evpl_listener_detach(thread->evpl, server_binding->binding);

    /* Accepted connections can outlive the listener.  They point at the
     * binding for its metric instances and for inspection, and both are freed
     * below, so cut that link first. */
    DL_FOREACH(thread->conns, conn)
    {
        evpl_rpc2_conn_detach_binding(conn, server_binding);
    }

    DL_FOREACH(thread->closing, conn)
    {
        evpl_rpc2_conn_detach_binding(conn, server_binding);
    }

    for (i = 0; i < server->nprograms; i++) {
        program = server->programs[i];
        for (j = 0; j <= program->maxproc; j++) {
            if (server_binding->metrics[i][j]) {
                prometheus_histogram_series_destroy_instance(program->metrics[j], server_binding->metrics[i][j]);
            }
        }
    }

    for (i = 0; i < server->nprograms; i++) {
        evpl_free(server_binding->metrics[i]);
    }

    evpl_free(server_binding->metrics);
    evpl_free(server_binding);

} /* evpl_rpc2_detach */

SYMBOL_EXPORT void
evpl_rpc2_server_stop(struct evpl_rpc2_server *server)
{
    evpl_listener_destroy(server->listener);
    server->listener = NULL;
} /* evpl_rpc2_stop */

SYMBOL_EXPORT void
evpl_rpc2_server_destroy(struct evpl_rpc2_server *server)
{
    if (server->listener) {
        evpl_listener_destroy(server->listener);
    }

    evpl_free(server->programs);
    evpl_free(server);
} /* evpl_rpc2_server_destroy */

SYMBOL_EXPORT struct evpl_rpc2_conn *
evpl_rpc2_client_connect(
    struct evpl_rpc2_thread   *thread,
    int                        protocol,
    struct evpl_endpoint      *endpoint,
    struct evpl_rpc2_program **server_programs,
    int                        num_server_programs,
    void                      *server_private_data)
{
    return evpl_rpc2_client_connect_ns(thread, protocol, endpoint, NULL,
                                       server_programs, num_server_programs,
                                       server_private_data);
} /* evpl_rpc2_client_connect */

SYMBOL_EXPORT struct evpl_rpc2_conn *
evpl_rpc2_client_connect_ns(
    struct evpl_rpc2_thread   *thread,
    int                        protocol,
    struct evpl_endpoint      *endpoint,
    const char                *netns,
    struct evpl_rpc2_program **server_programs,
    int                        num_server_programs,
    void                      *server_private_data)
{
    struct evpl_rpc2_conn *conn;
    int                    i;

    evpl_rpc2_abort_if(thread->draining,
                       "evpl_rpc2_client_connect on rpc2 thread %d while it "
                       "is being destroyed", thread->id);

    conn = evpl_zalloc(sizeof(*conn));

    conn->thread         = thread;
    conn->protocol       = protocol;
    conn->server_binding = NULL;
    conn->next_xid       = 1;

    memcpy(conn->server_programs, server_programs, num_server_programs * sizeof(*conn->server_programs));
    conn->num_server_programs = num_server_programs;
    conn->server_private_data = server_private_data;

    for (i = 0; i < num_server_programs; i++) {
        conn->server_programs[i]->send_reply_dispatch = evpl_rpc2_send_reply_success;
    }

    DL_APPEND(thread->conns, conn);

    /* A NULL netns is exactly evpl_connect. */
    conn->bind = evpl_connect_ns(
        thread->evpl,
        protocol,
        NULL,  /* local_endpoint - let system choose */
        endpoint,  /* remote_endpoint */
        netns,
        evpl_rpc2_event,
        rpc2_segment_callback,
        conn);

    if (!conn->bind) {
        DL_DELETE(thread->conns, conn);
        evpl_free(conn);
        return NULL;
    }

    conn->rdma = evpl_bind_is_rdma(conn->bind) &&
        !evpl_protocol_is_stream(protocol);

    return conn;
} /* evpl_rpc2_client_connect_ns */

SYMBOL_EXPORT void
evpl_rpc2_client_disconnect(
    struct evpl_rpc2_thread *thread,
    struct evpl_rpc2_conn   *conn)
{
    evpl_rpc2_assert_owner(conn->thread, thread->evpl,
                           "evpl_rpc2_client_disconnect");

    /* A CLOSING connection's bind is already released and may belong to
     * another connection by now, so there is nothing to close. */
    if (conn->state != EVPL_RPC2_CONN_OPEN) {
        return;
    }

    evpl_close(thread->evpl, conn->bind);
} /* evpl_rpc2_client_disconnect */

static int
evpl_rpc2_call_full(
    struct evpl                 *evpl,
    struct evpl_rpc2_program    *program,
    struct evpl_rpc2_conn       *conn,
    const struct evpl_rpc2_cred *cred,
    uint32_t                     procedure,
    struct evpl_iovec           *req_iov,
    int                          req_niov,
    int                          req_length,
    struct evpl_rpc2_rdma_chunk *rdma_chunk,
    int                          max_rdma_write_chunk,
    struct evpl_iovec           *write_chunk_iov,
    int                          write_chunk_niov,
    int                          max_rdma_reply_chunk,
    void                        *callback,
    void                        *private_data,
    struct evpl_rpc2_gss_client *gss_init_client,
    const uint8_t               *gss_init_cred,
    uint32_t                     gss_init_cred_len,
    int                          gss_discard);

/*
 * Send one context-establishment leg on the program's NULL procedure.
 *
 * RFC 2203 sec 5.2: the GSS token travels as rpc_gss_init_arg -- a lone opaque
 * in the call arguments -- and the credential carries the procedure and the
 * handle so far.  DESTROY reuses the same shape with no token, which is why it
 * is sent from here rather than from a path of its own.
 */
static int
evpl_rpc2_call_gss_init(
    struct evpl                 *evpl,
    struct evpl_rpc2_gss_client *gc,
    const void                  *token,
    size_t                       token_len,
    uint32_t                     proc)
{
    uint8_t           cred_buf[32 + EVPL_RPC2_GSS_MAX_HANDLE];
    uint32_t          cred_len;
    struct evpl_iovec arg_iov;
    uint8_t          *p, *end;
    uint32_t          arg_len = 4 + evpl_rpc2_gss_pad4((uint32_t) token_len);
    int               reserve = gc->program->reserve;
    int               rc;

    /* A DESTROY names the context and carries no token; the sequence number it
     * spends is a real one from the window, because the acceptor authenticates
     * it exactly like any other call (sec 5.4). */
    cred_len = evpl_rpc2_gss_client_cred_blob(gc, proc,
                                              proc == RPCSEC_GSS_DESTROY ?
                                              gc->seq++ : 0,
                                              cred_buf, sizeof(cred_buf));
    if (!cred_len) {
        return -1;
    }

    if (evpl_iovec_alloc(evpl, reserve + arg_len, 8, 1, 0, &arg_iov) != 1) {
        return -1;
    }

    p   = (uint8_t *) (char *) arg_iov.data + reserve;
    end = p + arg_len;

    if (evpl_rpc2_gss_wr_opaque(&p, end, token, token_len)) {
        evpl_iovec_release(evpl, &arg_iov);
        return -1;
    }

    arg_iov.length = reserve + arg_len;

    rc = evpl_rpc2_call_full(evpl, gc->program, gc->conn, NULL, 0,
                             &arg_iov, 1, reserve + arg_len,
                             NULL, 0, NULL, 0, 0, NULL, NULL,
                             gc, cred_buf, cred_len,
                             proc == RPCSEC_GSS_DESTROY);

    /* arg_iov is consumed by the call path (marshalling moves it inline and
     * the send holds what it needs), so it must not be released here. */
    return rc;
} /* evpl_rpc2_call_gss_init */

SYMBOL_EXPORT int
evpl_rpc2_call(
    struct evpl                 *evpl,
    struct evpl_rpc2_program    *program,
    struct evpl_rpc2_conn       *conn,
    const struct evpl_rpc2_cred *cred,
    uint32_t                     procedure,
    struct evpl_iovec           *req_iov,
    int                          req_niov,
    int                          req_length,
    struct evpl_rpc2_rdma_chunk *rdma_chunk,
    int                          max_rdma_write_chunk,
    struct evpl_iovec           *write_chunk_iov,
    int                          write_chunk_niov,
    int                          max_rdma_reply_chunk,
    void                        *callback,
    void                        *private_data)
{
    return evpl_rpc2_call_full(evpl, program, conn, cred, procedure, req_iov,
                               req_niov, req_length, rdma_chunk,
                               max_rdma_write_chunk, write_chunk_iov,
                               write_chunk_niov, max_rdma_reply_chunk,
                               callback, private_data, NULL, 0, 0, 0);
} /* evpl_rpc2_call */

static int
evpl_rpc2_call_full(
    struct evpl                 *evpl,
    struct evpl_rpc2_program    *program,
    struct evpl_rpc2_conn       *conn,
    const struct evpl_rpc2_cred *cred,
    uint32_t                     procedure,
    struct evpl_iovec           *req_iov,
    int                          req_niov,
    int                          req_length,
    struct evpl_rpc2_rdma_chunk *rdma_chunk,
    int                          max_rdma_write_chunk,
    struct evpl_iovec           *write_chunk_iov,
    int                          write_chunk_niov,
    int                          max_rdma_reply_chunk,
    void                        *callback,
    void                        *private_data,
    struct evpl_rpc2_gss_client *gss_init_client,
    const uint8_t               *gss_init_cred,
    uint32_t                     gss_init_cred_len,
    int                          gss_discard)
{
    struct evpl_rpc2_thread     *thread = conn->thread;
    struct evpl_rpc2_request    *request;
    struct evpl_rpc2_msg        *msg;
    struct rpc_msg               rpc_msg;
    struct rdma_msg              rdma_msg;
    struct evpl_iovec            hdr_iov, hdr_out_iov;
    struct xdr_read_list         read_list;
    struct xdr_write_list        write_list;
    struct xdr_rdma_segment      write_chunk_segment;
    struct xdr_write_chunk       reply_chunk;
    struct xdr_rdma_segment      reply_chunk_segment;
    int                          transport_hdr_len, rpc_len, i;
    struct evpl_rpc2_gss_client *gss_client   = NULL;
    uint32_t                     gss_seq      = 0;
    uint32_t                     gss_cred_len = 0;
    uint8_t                      gss_cred_buf[32 + EVPL_RPC2_GSS_MAX_HANDLE];
    uint8_t                      gss_verf_buf[EVPL_RPC2_GSS_MAX_MIC];
    struct evpl_iovec            gss_wrapped_iov;
    int                          out_niov   = 1;
    int                          pay_length = req_length - program->reserve;
    int                          total_length;
    int                          rdma = conn->rdma;

    evpl_rpc2_assert_owner(thread, evpl, "evpl_rpc2_call");

    /*
     * Integrity and privacy are not carried over RPC-over-RDMA, and
     * evpl_rpc2_gss_client_create refuses such a context on an RDMA
     * connection.  A context made on another connection can still be named
     * here, so refuse the call too rather than send its arguments unprotected
     * under a service that promises otherwise.
     *
     * A refused call is still completed.  The callback is the only way a
     * caller learns what became of a call -- the generated stubs return
     * nothing -- so one that never ran would leave the caller waiting for
     * good, on a call no disconnect can fail either, because it was never
     * pending.  Nothing was sent, so there is no reply to wait for: the call
     * is completed here, with EVPL_RPC2_REPLY_NOT_SENT, through the same path
     * a reply takes.  The arguments and any read chunk are consumed as a sent
     * call consumes them, and nothing of the caller's is touched once the
     * callback has run -- it may have closed the connection or retired the
     * context.
     */
    if (rdma && cred && cred->flavor == EVPL_RPC2_AUTH_RPCSEC_GSS &&
        cred->gss.client &&
        cred->gss.client->service != EVPL_RPC2_GSS_SVC_NONE) {
        struct evpl_rpc2_verf verf = { .data = NULL, .len = 0 };

        evpl_rpc2_error("rpcsec_gss: service %u is not carried over "
                        "RPC-over-RDMA; call refused",
                        cred->gss.client->service);

        evpl_iovecs_release_internal(evpl, req_iov, req_niov);

        /* Never on conn->pending_calls and never counted in flight: it holds
         * the callback and the dbuf the reply dispatch works in, and is freed
         * by the completion. */
        request                    = evpl_rpc2_request_alloc(thread);
        request->msg               = evpl_rpc2_msg_alloc(thread);
        request->conn              = conn;
        request->program           = program;
        request->proc              = procedure;
        request->callback          = callback;
        request->callback_arg      = private_data;
        request->gss_client        = NULL;
        request->gss_client_init   = NULL;
        request->gss_discard_reply = 0;

        /* A read chunk's buffers are the caller's own argument iovecs.  They
         * are moved into the request, as for a call that is sent, and not
         * just released: the move is what marks the caller's descriptors as
         * spent, and a caller that found them still live could release the
         * buffers a second time.  The completion drops them. */
        if (rdma_chunk && rdma_chunk->niov > 0) {
            request->read_chunk.iov =
                xdr_dbuf_alloc_space(sizeof(*request->read_chunk.iov) *
                                     rdma_chunk->niov, &request->msg->dbuf);

            evpl_rpc2_abort_if(request->read_chunk.iov == NULL,
                               "Failed to allocate read chunk iovec");

            for (i = 0; i < rdma_chunk->niov; i++) {
                evpl_iovec_move(&request->read_chunk.iov[i],
                                &rdma_chunk->iov[i]);
            }

            request->read_chunk.niov   = rdma_chunk->niov;
            request->read_chunk.length = rdma_chunk->length;
        }

        evpl_rpc2_client_handle_reply(request, &verf, NULL, 0, 0,
                                      EVPL_RPC2_REPLY_NOT_SENT);
        return 0;
    }

    /* Allocate request for the exchange */
    request = evpl_rpc2_request_alloc(thread);

    request->m_inflight = thread->m_inflight[EVPL_RPC2_ROLE_CLIENT];
    prometheus_gauge_add(request->m_inflight, 1);

    /* Allocate msg for client - needed for dbuf in RDMA case */
    msg          = evpl_rpc2_msg_alloc(thread);
    request->msg = msg;

    request->conn              = conn;
    request->gss_client_init   = gss_init_client;
    request->gss_discard_reply = gss_discard;
    request->program           = program;
    request->xid               = conn->next_xid++;
    request->proc              = procedure;
    request->callback          = callback;
    request->callback_arg      = private_data;

    HASH_ADD(hh, conn->pending_calls, xid, sizeof(request->xid), request);

    rpc_msg.xid                    = request->xid;
    rpc_msg.body.mtype             = CALL;
    rpc_msg.body.cbody.rpcvers     = 2;
    rpc_msg.body.cbody.prog        = program->program;
    rpc_msg.body.cbody.vers        = program->version;
    rpc_msg.body.cbody.proc        = procedure;
    rpc_msg.body.cbody.verf.flavor = AUTH_NONE;

    /* Set credentials based on cred parameter */
    if (cred && cred->flavor == AUTH_SYS) {
        /* Populate authsys directly in the opaque_union - marshalling handles length prefix */
        rpc_msg.body.cbody.cred.flavor                  = AUTH_SYS;
        rpc_msg.body.cbody.cred.authsys.stamp           = 0;
        rpc_msg.body.cbody.cred.authsys.machinename.str = (char *) cred->authsys.machinename;
        rpc_msg.body.cbody.cred.authsys.machinename.len = cred->authsys.machinename_len;
        rpc_msg.body.cbody.cred.authsys.uid             = cred->authsys.uid;
        rpc_msg.body.cbody.cred.authsys.gid             = cred->authsys.gid;
        rpc_msg.body.cbody.cred.authsys.num_gids        = cred->authsys.num_gids;
        rpc_msg.body.cbody.cred.authsys.gids            = cred->authsys.gids;
    } else if (cred && cred->flavor == EVPL_RPC2_AUTH_RPCSEC_GSS &&
               cred->gss.client) {
        struct evpl_rpc2_gss_client *gc = cred->gss.client;

        /* An established context: DATA, carrying the next sequence number.
         * RFC 2203 sec 5.3.1 -- the number must never repeat on a context,
         * which is why it lives in the context and not in the caller. */
        gss_client   = gc;
        gss_seq      = gc->seq++;
        gss_cred_len = evpl_rpc2_gss_client_cred_blob(gc, RPCSEC_GSS_DATA,
                                                      gss_seq, gss_cred_buf,
                                                      sizeof(gss_cred_buf));
        if (!gss_cred_len) {
            evpl_rpc2_request_free(thread, request);
            return -1;
        }

        /*
         * Under integrity or privacy the arguments do not travel as
         * themselves: they are reframed around the same sequence number the
         * credential carries, which is what ties the two together and what
         * the acceptor checks.  Done here, before the header is sized, so
         * everything downstream measures the wrapped payload.
         *
         * Never on RDMA: a call asking for either service there was refused
         * on entry.
         */
        if (!rdma && gc->service != EVPL_RPC2_GSS_SVC_NONE) {
            int wrapped_len = 0;
            int rc;

            /* Allocated straight into the variable that will carry it, not
             * into a temporary that is then copied: an iovec records where it
             * lives, and moving one to another address is what the trace
             * build's canary exists to catch. */
            if (gc->service == EVPL_RPC2_GSS_SVC_INTEGRITY) {
                rc = evpl_rpc2_gss_wrap_call_integrity(evpl, gc, gss_seq,
                                                       req_iov, req_niov,
                                                       req_length,
                                                       program->reserve,
                                                       &gss_wrapped_iov,
                                                       &wrapped_len);
            } else {
                rc = evpl_rpc2_gss_wrap_call_privacy(evpl, gc, gss_seq,
                                                     req_iov, req_niov,
                                                     req_length,
                                                     program->reserve,
                                                     &gss_wrapped_iov,
                                                     &wrapped_len);
            }

            if (rc) {
                evpl_rpc2_debug("rpcsec_gss: could not wrap call arguments "
                                "for service %u", gc->service);
                evpl_rpc2_request_free(thread, request);
                return -1;
            }

            req_iov    = &gss_wrapped_iov;
            req_niov   = 1;
            pay_length = wrapped_len - program->reserve;
        }

        rpc_msg.body.cbody.cred.flavor          = RPCSEC_GSS;
        rpc_msg.body.cbody.cred.rpcsec_gss.data = gss_cred_buf;
        rpc_msg.body.cbody.cred.rpcsec_gss.len  = gss_cred_len;
        rpc_msg.body.cbody.verf.flavor          = RPCSEC_GSS;
    } else if (gss_init_client) {
        memcpy(gss_cred_buf, gss_init_cred, gss_init_cred_len);
        gss_cred_len = gss_init_cred_len;
        /* A context-establishment leg.  The credential names the procedure
        * (INIT / CONTINUE_INIT / DESTROY) and the handle so far; there is no
        * verifier yet, because there is not yet a context to sign with. */
        rpc_msg.body.cbody.cred.flavor          = RPCSEC_GSS;
        rpc_msg.body.cbody.cred.rpcsec_gss.data = gss_cred_buf;
        rpc_msg.body.cbody.cred.rpcsec_gss.len  = gss_cred_len;
    } else {
        rpc_msg.body.cbody.cred.flavor = AUTH_NONE;
    }

    /*
     * The call verifier is a MIC over the header from the xid through the
     * credential -- everything the acceptor must be able to trust, and
     * nothing that follows it.  The signed prefix does not depend on the
     * verifier, so it can be computed before the verifier exists: marshal to
     * learn the bytes, sign them, then marshal again with the real verifier
     * in place.  Two passes over a header of a few dozen bytes.
     */
    if (gss_client && gss_client->provider->get_mic) {
        struct evpl_iovec probe_iov;
        uint32_t          signed_len = 24 + 8 + evpl_rpc2_gss_pad4(gss_cred_len);
        void             *mic        = NULL;
        size_t            mic_len    = 0;

        struct evpl_iovec probe_out;
        int               probe_niov = 1;
        int               rc;

        if (evpl_iovec_alloc(evpl, signed_len + 512, 8, 1, 0, &probe_iov) != 1) {
            evpl_rpc2_request_free(thread, request);
            return -1;
        }

        /* Marshal with an AUTH_NONE verifier: the signed prefix ends at the
         * credential, so the verifier's own encoding cannot affect it, and
         * leaving the RPCSEC_GSS verifier fields unset here would hand the
         * marshaller a length it never assigned. */
        rpc_msg.body.cbody.verf.flavor = AUTH_NONE;

        marshall_rpc_msg(&rpc_msg, &probe_iov, &probe_out, &probe_niov,
                         NULL, 0);

        rc = gss_client->provider->get_mic(gss_client->provider_arg,
                                           gss_client->gss_ctx,
                                           probe_out.data, signed_len,
                                           &mic, &mic_len);

        /* Both halves are ours: probe_out is the marshaller's view of what it
         * wrote, probe_iov the buffer it wrote into.  On the send path the
         * latter reference is spent by evpl_sendv, but these bytes never go
         * anywhere -- they exist only to be signed. */
        evpl_iovec_release_internal(evpl, &probe_out);
        evpl_iovec_release_internal(evpl, &probe_iov);

        if (rc) {
            evpl_rpc2_request_free(thread, request);
            return -1;
        }

        if (mic_len > sizeof(gss_verf_buf)) {
            free(mic);
            evpl_rpc2_request_free(thread, request);
            return -1;
        }

        memcpy(gss_verf_buf, mic, mic_len);
        free(mic);

        rpc_msg.body.cbody.verf.flavor          = RPCSEC_GSS;
        rpc_msg.body.cbody.verf.rpcsec_gss.data = gss_verf_buf;
        rpc_msg.body.cbody.verf.rpcsec_gss.len  = (uint32_t) mic_len;
    }

    /* Recorded here rather than with the rest of the request fields: the
     * credential branch above is what decides whether this call travels under
     * a context at all, and copying the pointer before that ran would leave
     * every reply looking unwrapped. */
    request->gss_client     = gss_client;
    request->gss_client_seq = gss_seq;

    rpc_len = marshall_length_rpc_msg(&rpc_msg);

    if (rdma) {
        rdma_msg.rdma_xid                       = request->xid;
        rdma_msg.rdma_vers                      = 1;
        rdma_msg.rdma_credit                    = 1;
        rdma_msg.rdma_body.proc                 = RDMA_MSG;
        rdma_msg.rdma_body.rdma_msg.rdma_reads  = NULL;
        rdma_msg.rdma_body.rdma_msg.rdma_writes = NULL;
        rdma_msg.rdma_body.rdma_msg.rdma_reply  = NULL;

        if (rdma_chunk && rdma_chunk->niov > 0) {
            evpl_rpc2_abort_if(rdma_chunk->niov > 1, "rdma_chunk niov is greater than 1");

            /* Get RDMA address BEFORE moving iovecs (move invalidates source) */
            rdma_msg.rdma_body.rdma_msg.rdma_reads = &read_list;
            read_list.next                         = NULL;
            read_list.entry.position               = rdma_chunk->xdr_position + rpc_len;
            read_list.entry.target.length          = rdma_chunk->length;

            evpl_rdma_get_address(evpl, conn->bind,
                                  rdma_chunk->iov,
                                  &read_list.entry.target.handle,
                                  &read_list.entry.target.offset);

            /* Move iovecs from caller to request (transfers ownership, invalidates caller's iovecs).
             * This matches TCP behavior where marshalling moves iovecs inline. */
            request->read_chunk.iov = xdr_dbuf_alloc_space(sizeof(*request->read_chunk.iov) * rdma_chunk->niov,
                                                           &msg->dbuf);

            evpl_rpc2_abort_if(request->read_chunk.iov == NULL, "Failed to allocate read chunk iovec");

            for (i = 0; i < rdma_chunk->niov; i++) {
                evpl_iovec_move(&request->read_chunk.iov[i], &rdma_chunk->iov[i]);
            }
            request->read_chunk.niov         = rdma_chunk->niov;
            request->read_chunk.length       = rdma_chunk->length;
            request->read_chunk.max_length   = rdma_chunk->max_length;
            request->read_chunk.xdr_position = rdma_chunk->xdr_position;
        }

        if (max_rdma_write_chunk) {

            request->write_chunk.iov = xdr_dbuf_alloc_space(sizeof(*request->write_chunk.iov), &msg->dbuf);

            evpl_rpc2_abort_if(request->write_chunk.iov == NULL, "Failed to allocate write chunk iovec");

            if (write_chunk_iov && write_chunk_niov == 1) {
                /* read-into: borrow the caller's buffer as the write-chunk
                 * destination so the server RDMA-writes the reply data straight
                 * into it (zero copy).  Shallow-copy the iovec (no ref taken --
                 * the caller keeps ownership and the buffer alive until the
                 * reply); write_chunk_borrowed keeps the free path from releasing
                 * it.  evpl_rdma_get_address reads the registration off the
                 * caller's (same-evpl, registered) buffer below. */
                request->write_chunk.iov[0]   = write_chunk_iov[0];
                request->write_chunk.niov     = 1;
                request->write_chunk.length   = max_rdma_write_chunk;
                request->write_chunk_borrowed = 1;
            } else {
                request->write_chunk.niov = evpl_iovec_alloc(evpl, max_rdma_write_chunk, 4096, 1, 0,
                                                             request->write_chunk.iov);
                request->write_chunk.length = max_rdma_write_chunk;
            }

            rdma_msg.rdma_body.rdma_msg.rdma_writes = &write_list;
            write_list.next                         = NULL;
            write_list.entry.num_target             = 1;
            write_list.entry.target                 = &write_chunk_segment;

            evpl_rdma_get_address(evpl, conn->bind,
                                  request->write_chunk.iov,
                                  &write_chunk_segment.handle,
                                  &write_chunk_segment.offset);

            write_chunk_segment.length = max_rdma_write_chunk;

        }

        /* RFC 8166 sec 4.3.3: a Requester that cannot be sure the Reply will
         * fit within the inline threshold provides a Reply chunk, and the
         * Responder places the whole RPC Reply message there (as RDMA_NOMSG)
         * rather than sending it inline.  The chunk is advertised here and
         * consumed by the RDMA_NOMSG arm of evpl_rpc2_recv_msg.
         *
         * This argument used to be accepted and then ignored, so no Reply
         * chunk ever reached the wire and a Responder had no choice but to
         * answer inline whatever the caller asked for. */
        if (max_rdma_reply_chunk) {

            request->reply_chunk.iov  = &request->reply_chunk_iov;
            request->reply_chunk.niov = evpl_iovec_alloc(evpl, max_rdma_reply_chunk, 4096, 1, 0,
                                                         request->reply_chunk.iov);
            request->reply_chunk.length = max_rdma_reply_chunk;

            rdma_msg.rdma_body.rdma_msg.rdma_reply = &reply_chunk;
            reply_chunk.num_target                 = 1;
            reply_chunk.target                     = &reply_chunk_segment;

            evpl_rdma_get_address(evpl, conn->bind,
                                  request->reply_chunk.iov,
                                  &reply_chunk_segment.handle,
                                  &reply_chunk_segment.offset);

            reply_chunk_segment.length = max_rdma_reply_chunk;
        }

        transport_hdr_len = marshall_length_rdma_msg(&rdma_msg);
    } else {
        transport_hdr_len = 4;
    }

    total_length = transport_hdr_len + rpc_len + pay_length;

    /* Adjust iovec to point to where payload data starts */
    req_iov[0].data   = (char *) req_iov[0].data + (program->reserve - (rpc_len + transport_hdr_len));
    req_iov[0].length = req_iov[0].length - (program->reserve - (rpc_len + transport_hdr_len));

    hdr_iov = req_iov[0];

    marshall_rpc_msg(&rpc_msg, &hdr_iov, &hdr_out_iov, &out_niov, NULL, transport_hdr_len);

    if (out_niov > 0) {
        evpl_iovec_release_internal(evpl, &hdr_out_iov);
    }

    if (rdma) {
        marshall_rdma_msg(&rdma_msg, &hdr_iov, &hdr_out_iov, &out_niov, NULL, 0);
        /* Release the RDMA header iovec - the actual data is in req_iov which gets sent */
        evpl_iovec_release_internal(evpl, &hdr_out_iov);
    } else {
        /* Add 4-byte record marking header for TCP at the start of the output buffer */
        *(uint32_t *) req_iov[0].data = rpc2_hton32((total_length - 4) | 0x80000000);
    }

    /* Send the request - use out_iov which contains the marshalled header + payload */

    evpl_sendv(evpl, conn->bind, req_iov, req_niov, total_length, EVPL_SEND_FLAG_TAKE_REF);

    conn->tx_msgs++;
    conn->tx_bytes += total_length;
    prometheus_counter_increment(conn->thread->m_requests[EVPL_RPC2_ROLE_CLIENT]);

    return 0;
} /* evpl_rpc2_call */

SYMBOL_EXPORT void
evpl_rpc2_conn_get_local_address(
    struct evpl_rpc2_conn *conn,
    char                  *str,
    int                    len)
{
    evpl_bind_get_local_address(conn->bind, str, len);
} /* evpl_rpc2_conn_get_local_address */

SYMBOL_EXPORT void
evpl_rpc2_conn_get_remote_address(
    struct evpl_rpc2_conn *conn,
    char                  *str,
    int                    len)
{
    evpl_bind_get_remote_address(conn->bind, str, len);
} /* evpl_rpc2_conn_get_remote_address */

SYMBOL_EXPORT const char *
evpl_rpc2_conn_get_label(const struct evpl_rpc2_conn *conn)
{
    return conn->label;
} /* evpl_rpc2_conn_get_label */

SYMBOL_EXPORT uint64_t
evpl_rpc2_conn_get_listen_id(const struct evpl_rpc2_conn *conn)
{
    return conn->listen_id;
} /* evpl_rpc2_conn_get_listen_id */

SYMBOL_EXPORT void
evpl_rpc2_conn_get_peer(
    const struct evpl_rpc2_conn *conn,
    struct sockaddr_storage     *ss,
    int                         *len)
{
    *len = conn->peer_len;
    if (conn->peer_len) {
        memcpy(ss, &conn->peer, conn->peer_len);
    }
} /* evpl_rpc2_conn_get_peer */

SYMBOL_EXPORT void
evpl_rpc2_conn_set_private_data(
    struct evpl_rpc2_conn *conn,
    void                  *private_data)
{
    evpl_rpc2_assert_owner(conn->thread, NULL,
                           "evpl_rpc2_conn_set_private_data");
    conn->private_data = private_data;
} /* evpl_rpc2_conn_set_private_data */

SYMBOL_EXPORT void *
evpl_rpc2_conn_get_private_data(struct evpl_rpc2_conn *conn)
{
    evpl_rpc2_assert_owner(conn->thread, NULL,
                           "evpl_rpc2_conn_get_private_data");
    return conn->private_data;
} /* evpl_rpc2_conn_get_private_data */

SYMBOL_EXPORT uint32_t
evpl_rpc2_conn_get_next_xid(struct evpl_rpc2_conn *conn)
{
    evpl_rpc2_assert_owner(conn->thread, NULL, "evpl_rpc2_conn_get_next_xid");
    return conn->next_xid;
} /* evpl_rpc2_conn_get_next_xid */

SYMBOL_EXPORT void
evpl_rpc2_conn_set_next_xid(
    struct evpl_rpc2_conn *conn,
    uint32_t               xid)
{
    evpl_rpc2_assert_owner(conn->thread, NULL, "evpl_rpc2_conn_set_next_xid");
    conn->next_xid = xid;
} /* evpl_rpc2_conn_set_next_xid */

SYMBOL_EXPORT void
evpl_rpc2_discard_request(
    struct evpl               *evpl,
    struct evpl_rpc2_encoding *encoding)
{
    struct evpl_rpc2_request *request = evpl_rpc2_request_from_encoding(encoding);

    evpl_rpc2_assert_owner(request->thread, evpl, "evpl_rpc2_discard_request");

    /* The same teardown a sent reply ends in (evpl_rpc2_dispatch_reply), minus
     * the send: chunks, message, dbuf and verifier go back, and the in-flight
     * gauge is balanced. */
    evpl_rpc2_request_free(request->thread, request);
} /* evpl_rpc2_discard_request */

SYMBOL_EXPORT unsigned int
evpl_rpc2_visit_connections(
    struct evpl_rpc2_thread *thread,
    unsigned int limit,
    int ( *visit )(const struct evpl_rpc2_connection_info *, void *),
    void *private_data,
    int *truncated)
{
    struct evpl_rpc2_conn *conn;
    unsigned int           scanned = 0;
    int                    i;

    evpl_rpc2_assert_owner(thread, NULL, "evpl_rpc2_visit_connections");

    *truncated = 0;

    DL_FOREACH(thread->conns, conn)
    {
        struct evpl_rpc2_connection_info info = { 0 };

        if (scanned == limit) {
            *truncated = 1;
            break;
        }

        scanned++;

        if (!conn->server_binding) {
            continue;
        }

        evpl_bind_get_info(conn->bind, &info.bind);

        info.server          = conn->server_binding->server;
        info.application_tag = conn->application_tag;
        info.rx_msgs         = conn->rx_msgs;
        info.tx_msgs         = conn->tx_msgs;
        info.rx_bytes        = conn->rx_bytes;
        info.tx_bytes        = conn->tx_bytes;
        info.requests_done   = conn->requests_done;
        info.inflight        = conn->inflight;
        info.rdma_framing    = conn->rdma;

        for (i = 0; i < conn->num_server_programs; i++) {
            if (conn->observed_program_mask & (1U << i)) {
                info.programs[info.nprograms].program = conn->server_programs[i]->program;
                info.programs[info.nprograms].version = conn->server_programs[i]->version;
                info.nprograms++;
            }
        }

        if (!visit(&info, private_data)) {
            *truncated = conn->next != NULL;
            break;
        }
    }

    return scanned;
} /* evpl_rpc2_visit_connections */

SYMBOL_EXPORT unsigned int
evpl_rpc2_server_connection_count(
    struct evpl_rpc2_thread *thread,
    struct evpl_rpc2_server *server)
{
    struct evpl_rpc2_server_binding *binding;
    unsigned int                     count = 0;

    evpl_rpc2_assert_owner(thread, NULL, "evpl_rpc2_server_connection_count");

    DL_FOREACH(thread->servers, binding)
    {
        if (binding->server == server) {
            count += binding->active_connections;
        }
    }

    return count;
} /* evpl_rpc2_server_connection_count */

SYMBOL_EXPORT unsigned int
evpl_rpc2_thread_close_listen(
    struct evpl_rpc2_thread *thread,
    uint64_t                 listen_id)
{
    struct evpl_rpc2_conn *conn, *tmp;
    unsigned int           count = 0;

    evpl_rpc2_assert_owner(thread, NULL, "evpl_rpc2_thread_close_listen");

    /* 0 is the listen id of every connection not accepted through
     * evpl_rpc2_server_listen, outbound ones included. */
    if (!listen_id) {
        return 0;
    }

    if (!evpl_rpc2_listen_closed(thread, listen_id)) {
        if (thread->num_closed_listens == thread->max_closed_listens) {
            thread->max_closed_listens = thread->max_closed_listens ?
                thread->max_closed_listens * 2 : 4;
            thread->closed_listens = evpl_realloc(thread->closed_listens,
                                                  thread->max_closed_listens *
                                                  sizeof(*thread->closed_listens));
        }
        thread->closed_listens[thread->num_closed_listens++] = listen_id;
    }

    /* `conns` holds only OPEN connections: one leaves it in its DISCONNECTED
     * notification.  evpl_close only marks the bind and defers the close, so
     * no connection leaves the list, and none is freed, during this walk. */
    DL_FOREACH_SAFE(thread->conns, conn, tmp)
    {
        if (conn->listen_id == listen_id && !conn->listen_closed) {
            conn->listen_closed = 1;
            evpl_close(thread->evpl, conn->bind);
            count++;
        }
    }

    return count;
} /* evpl_rpc2_thread_close_listen */

SYMBOL_EXPORT uint64_t
evpl_rpc2_conn_get_application_tag(struct evpl_rpc2_conn *conn)
{
    evpl_rpc2_assert_owner(conn->thread, NULL,
                           "evpl_rpc2_conn_get_application_tag");
    return conn->application_tag;
} /* evpl_rpc2_conn_get_application_tag */

SYMBOL_EXPORT void
evpl_rpc2_conn_set_application_tag(
    struct evpl_rpc2_conn *conn,
    uint64_t               tag)
{
    evpl_rpc2_assert_owner(conn->thread, NULL,
                           "evpl_rpc2_conn_set_application_tag");
    conn->application_tag = tag;
} /* evpl_rpc2_conn_set_application_tag */
