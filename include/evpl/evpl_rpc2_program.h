// SPDX-FileCopyrightText: 2025 Ben Jarvis
//
// SPDX-License-Identifier: LGPL-2.1-only

#pragma once
#include "evpl/evpl_export.h"

#include <stddef.h>
#include <uthash.h>

#include "evpl/evpl_rpc2.h"
#define EVPL_RPC2                    1

/*
 * Status passed to a client reply callback when the peer's reply could not be
 * decoded (truncated, malformed, or wrong length).  The reply argument is NULL
 * (or a zero value for a by-value reply), so callbacks -- which must check
 * status before touching the reply -- treat it as a failed call rather than the
 * connection being torn down by an abort.  Negative so it cannot collide with a
 * protocol status code.
 */
#define EVPL_RPC2_REPLY_DECODE_ERROR (-1)

/*
 * Status passed to a client reply callback when the peer refused the call
 * outright: an RFC 5531 MSG_DENIED reply, or a reply_stat that is neither
 * MSG_ACCEPTED nor MSG_DENIED.  There are no results in either case, so the
 * reply argument is NULL (or zero for a by-value reply).
 *
 * A call the peer accepted but did not run -- MSG_ACCEPTED with an accept_stat
 * other than SUCCESS -- is reported as that accept_stat instead, which is
 * positive and so distinguishable from the codes here.
 */
#define EVPL_RPC2_REPLY_DENIED       (-2)

/*
 * Status passed to a client reply callback when the connection was lost before
 * a reply arrived.  Every call still outstanding on a connection is completed
 * with this when it goes down, so that a caller is never left waiting on a
 * completion that can no longer happen.
 */
#define EVPL_RPC2_REPLY_CONN_LOST    (-3)

/*
 * Status passed to a client reply callback when the peer answered with an
 * RPC-over-RDMA RDMA_ERROR (RFC 8166 sec 4.5) rather than an RPC reply: the
 * transport could not carry the call, so it never ran.  Distinct from
 * EVPL_RPC2_REPLY_DENIED, which means the call reached the RPC layer and was
 * refused there, and from CONN_LOST, which leaves the connection unusable --
 * here the connection is fine and the caller may retry, typically by offering
 * a larger chunk.
 */
#define EVPL_RPC2_REPLY_RDMA_ERROR   (-4)

/*
 * Status passed to a client reply callback when the call was refused on this
 * side and never sent: the connection cannot carry what its credential asks
 * for.  Today that is one case, an RPCSEC_GSS context with the integrity or
 * privacy service named in a call on an RPC-over-RDMA connection, where rpc2
 * carries only the authentication service; sending the arguments unprotected
 * under such a credential is not an answer.  The peer saw nothing and the
 * connection is fine: the same call can be made under a credential the
 * connection does carry, or on a connection that carries this one.
 *
 * Unlike every other completion this one cannot wait for the peer, so the
 * callback runs before evpl_rpc2_call returns.
 */
#define EVPL_RPC2_REPLY_NOT_SENT     (-5)

struct prometheus_histogram_instance;

#ifndef container_of
#define container_of(ptr, type, member) \
        ((type *) ((char *) (ptr) - offsetof(type, member)))
#endif // ifndef container_of

struct evpl;
struct evpl_iovec;
struct evpl_rpc2_conn;
struct evpl_rpc2_program;
struct evpl_rpc2_cred;
struct rpc_msg;
struct rdma_msg;

struct evpl_rpc2_rdma_chunk {
    uint32_t           xdr_position;
    uint32_t           length;
    uint32_t           max_length;
    struct evpl_iovec *iov;
    int                niov;
};

struct evpl_rpc2_rdma_segment {
    uint32_t handle;
    uint32_t length;
    uint64_t offset;
};

struct evpl_rpc2_rdma_segment_list {
    struct evpl_rpc2_rdma_segment segments[16];
    int                           num_segments;
};

/*
 * Optional pre-dispatch reply-capture callback.
 *
 * If set on an evpl_rpc2_encoding before a send_reply call, libevpl invokes
 * this callback inside send_reply, once the procedure's results have been
 * marshalled and before anything else is done to them.  This is what lets an
 * application keep a reply for later replay: an NFSv4.1 session cache, an
 * NFSv3 duplicate-request cache.
 *
 * What the callback is shown is the RESULTS -- not the outgoing message.  The
 * iov array spans a buffer whose first `body_offset` bytes are reserved
 * headroom; the results run from there to total_length, and that span is the
 * whole of what to store.
 *
 * That is deliberately narrower than the wire form, because everything the
 * wire form adds is a property of the send rather than of the answer.  The
 * transport framing has to be rebuilt for a retransmit anyway.  The RPC header
 * carries the retransmit's own xid and verifier.  And under RPCSEC_GSS
 * integrity or privacy the security layer reframes the results around the
 * sequence number of the call being answered (RFC 2203 sec 5.3.3.2/5.3.3.3),
 * so a cached wire reply replayed for a later call is wrapped around the wrong
 * one -- and, sent back through the same path, is wrapped a second time.
 * Storing the results and letting the reply be built afresh is what keeps a
 * cached reply correct under every service.
 *
 * The callback runs before any Reply-chunk reduction, so the results are
 * always present in full here even when the wire form sends the body by RDMA
 * write and leaves only the header inline.  It runs only for a MSG_ACCEPTED /
 * SUCCESS reply: anything else carries no results, so there is nothing to
 * replay -- which is also what keeps a call the dispatcher refused out of an
 * application's cache.
 *
 * Pointers are valid only for the duration of the callback; the callback must
 * copy any bytes it wishes to retain.
 */
typedef void (*evpl_rpc2_reply_capture_cb_t)(
    const struct evpl_iovec *iov,
    int                      niov,
    int                      total_length,
    uint32_t                 body_offset,
    void                    *private_data);

/*
 * Optional request-end hook for server requests: called exactly once when the
 * request ends, whichever way it ends -- a reply sent, a reply dropped because
 * the connection had closed, an RPC-level error reply, or
 * evpl_rpc2_discard_request.  It runs on the request's own thread, before the
 * request and its dbuf are released, so private_data may live in the dbuf; the
 * encoding must not be used from inside it.  Combined with the reply-capture
 * hook it tells an application, without exception, that a call it was waiting
 * on is over and whether its reply was seen.
 */
typedef void (*evpl_rpc2_request_end_cb_t)(
    void *private_data);

/*
 * evpl_rpc2_encoding is the public interface between libevpl and applications.
 *
 * This structure contains pointers to everything needed for XDR encoding/decoding
 * and is passed to application handlers instead of exposing internal structures.
 * xdrzcc-generated code can access these fields directly.
 */
struct evpl_rpc2_encoding {
    struct evpl_rpc2_program    *program;     /* RPC program (contains reserve size) */
    struct xdr_dbuf             *dbuf;        /* Dynamic buffer for allocations */
    struct evpl_rpc2_rdma_chunk *read_chunk;  /* RDMA read chunk (for writes) */
    struct evpl_rpc2_rdma_chunk *write_chunk; /* RDMA write chunk (for replies) */
    uint32_t                     xid;         /* RPC transaction id for this request */
    /* Optional reply-capture hook -- see evpl_rpc2_reply_capture_cb_t.
     * NULL means "do not capture". */
    evpl_rpc2_reply_capture_cb_t reply_capture_cb;
    void                        *reply_capture_private;
    /* Optional request-end hook -- see evpl_rpc2_request_end_cb_t.  Server
     * requests only; NULL means "not interested". */
    evpl_rpc2_request_end_cb_t   request_end_cb;
    void                        *request_end_private;
};

struct evpl_rpc2_program {
    uint32_t                             program;
    uint32_t                             version;
    uint32_t                             maxproc;
    uint32_t                             reserve;
    struct prometheus_histogram_series **metrics;
    const char                         **procs;
    void                                *program_data;

    int                                  (*recv_call_dispatch)(
        struct evpl               *evpl,
        struct evpl_rpc2_conn     *conn,
        struct evpl_rpc2_encoding *encoding,
        uint32_t                   proc,
        void                      *program_data,
        struct evpl_rpc2_cred     *cred,
        xdr_iovec                 *iov,
        int                        niov,
        int                        length,
        void                      *private_data);

    int                                  (*recv_reply_dispatch)(
        struct evpl                 *evpl,
        struct evpl_rpc2_conn       *conn,
        struct xdr_dbuf             *dbuf,
        uint32_t                     proc,
        struct evpl_rpc2_rdma_chunk *read_chunk,
        const struct evpl_rpc2_verf *verf,
        xdr_iovec                   *iov,
        int                          niov,
        int                          length,
        int                          status,
        void                        *callback_fn,
        void                        *callback_private_data);


    int                                  (*send_reply_dispatch)(
        struct evpl                 *evpl,
        struct evpl_rpc2_encoding   *encoding,
        const struct evpl_rpc2_verf *verf,
        xdr_iovec                   *iov,
        int                          niov,
        int                          length);
};

/*
 * Issue an RPC call.
 *
 * write_chunk_iov/write_chunk_niov (optional, NULL/0 to omit) supply a
 * caller-owned buffer for the reply's RDMA write chunk to land in directly
 * (zero-copy read-into) instead of an internally allocated one.  Borrow
 * semantics: the caller keeps ownership, must keep the buffer alive until the
 * reply, and releases it itself; libevpl never releases it.  Only honored over
 * RDMA and only when niov == 1 (a single contiguous, RDMA-registered buffer);
 * otherwise an internal chunk is allocated.  max_rdma_write_chunk still gives
 * the advertised chunk length.
 *
 * max_rdma_reply_chunk (0 to omit) advertises an RFC 8166 Reply chunk of that
 * size: storage for the whole RPC reply message, which the responder may use
 * instead of sending the reply inline.  Size it for the entire reply, header
 * and all, not just the payload -- a responder handed a chunk too small for
 * the reply declines it and answers inline.  Only honored over RDMA; the
 * buffer is libevpl's and is released with the request.
 *
 * A call that returns 0 is completed through `callback`, never more than
 * once: with its reply, or with a negative EVPL_RPC2_REPLY_* status when there
 * is none.  req_iov, and the buffers of a read chunk in rdma_chunk, are
 * consumed either way.  A call refused on this side before it is sent
 * (EVPL_RPC2_REPLY_NOT_SENT) is completed before this function returns; every
 * other completion comes later, from the event loop.  A non-zero return means
 * the call could not be put together -- an RPCSEC_GSS credential, checksum or
 * wrap failure -- and was not sent.
 */
EVPL_RPC2_API int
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
    void                        *private_data);

/*
 * Transfer ownership of read_chunk iovecs to the caller.
 *
 * After this call, the caller owns the iovecs and is responsible for releasing
 * them. The read_chunk's niov is set to 0 to prevent double-releasing.
 *
 * This is typically used when a server receives write data via RDMA read_chunk
 * and needs to pass ownership to a lower layer (e.g., VFS) for processing.
 */
static inline void
evpl_rpc2_encoding_take_read_chunk(
    struct evpl_rpc2_encoding *encoding,
    struct evpl_iovec        **iov_out,
    int                       *niov_out)
{
    if (iov_out) {
        *iov_out = encoding->read_chunk->iov;
    }
    if (niov_out) {
        *niov_out = encoding->read_chunk->niov;
    }
    encoding->read_chunk->niov = 0;
} /* evpl_rpc2_encoding_take_read_chunk */

/*
 * Transfer ownership of write_chunk iovecs to the caller.
 *
 * After this call, the caller owns the iovecs and is responsible for releasing
 * them. The write_chunk's niov is set to 0 to prevent double-releasing.
 *
 * This is typically used when a client receives read data via RDMA write_chunk
 * and needs to pass ownership to the application callback.
 */
static inline void
evpl_rpc2_encoding_take_write_chunk(
    struct evpl_rpc2_encoding *encoding,
    struct evpl_iovec        **iov_out,
    int                       *niov_out)
{
    if (iov_out) {
        *iov_out = encoding->write_chunk->iov;
    }
    if (niov_out) {
        *niov_out = encoding->write_chunk->niov;
    }
    encoding->write_chunk->niov = 0;
} /* evpl_rpc2_encoding_take_write_chunk */

static inline int
evpl_rpc2_send_reply_dispatch(
    struct evpl                 *evpl,
    struct evpl_rpc2_encoding   *encoding,
    const struct evpl_rpc2_verf *verf,
    xdr_iovec                   *iov,
    int                          niov,
    int                          length)
{
    return encoding->program->send_reply_dispatch(evpl, encoding, verf, iov, niov, length);
} // evpl_rpc2_send_reply_dispatch

/*
 * Release a server request without sending any reply.
 *
 * For a server that has decided a call must go unanswered -- typically a
 * duplicate-request cache dropping a retransmit of a call that is still in
 * progress, which the client will simply retransmit again.  The request and
 * everything allocated from its encoding's dbuf (decoded arguments, iovecs,
 * any context the application bump-allocated there) are released, so neither
 * may be touched afterwards.
 *
 * Exactly one of a reply or this call must end every server request, and it
 * must be made on the thread that received the call: a call from another
 * thread aborts the process.  A request may end after its connection has
 * disconnected; its reply is then dropped, and the connection is freed when
 * its last request ends.
 */
EVPL_RPC2_API void
evpl_rpc2_discard_request(
    struct evpl               *evpl,
    struct evpl_rpc2_encoding *encoding);
