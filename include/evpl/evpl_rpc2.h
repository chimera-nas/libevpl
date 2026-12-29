// SPDX-FileCopyrightText: 2025 Ben Jarvis
//
// SPDX-License-Identifier: LGPL-2.1-only

#pragma once
#include "evpl/evpl_export.h"

#include <stdint.h>
#include <evpl/evpl.h>
struct xdr_dbuf;

struct evpl;
struct evpl_rpc2_thread;
struct evpl_rpc2_server;
struct evpl_rpc2_request;
struct evpl_endpoint;
struct evpl_iovec;
struct evpl_rpc2_program;
struct evpl_rpc2_call;
struct evpl_rpc2_gss_context;
struct evpl_rpc2_gss_client;

/*
 * Verifier structure for RPC authentication.
 *
 * For AUTH_SHORT, the server returns the credential handle in the reply
 * verifier. The client can then use this handle for subsequent requests.
 */
struct evpl_rpc2_verf {
    const void *data;
    uint32_t    len;
};

/*
 * Maximum number of supplementary groups in AUTH_SYS credentials.
 * Per RFC 1831, this is limited to 16.
 */
#define EVPL_RPC2_AUTH_SYS_MAX_GIDS 16

/*
 * Authentication flavor values (from ONC RPC).
 */
#define EVPL_RPC2_AUTH_NONE         0
#define EVPL_RPC2_AUTH_SYS          1
#define EVPL_RPC2_AUTH_SHORT        2
#define EVPL_RPC2_AUTH_RPCSEC_GSS   6

/*
 * RPC2 credential structure.
 *
 * This structure holds the parsed authentication credentials from an
 * incoming RPC call. It supports AUTH_NONE and AUTH_SYS flavors.
 *
 * For AUTH_SYS, the authsys struct contains the credentials using simple
 * C types. The gids pointer points to externally managed storage:
 * - Server side: allocated by dbuf during unmarshalling
 * - Client side: points directly to the caller's credential storage
 */
struct evpl_rpc2_cred {
    uint32_t flavor; /* auth_flavor: AUTH_NONE, AUTH_SYS, AUTH_SHORT, RPCSEC_GSS */

    struct {
        uint32_t    uid;
        uint32_t    gid;
        uint32_t    num_gids;
        uint32_t   *gids;
        const char *machinename;
        int         machinename_len;
    } authsys;

    /*
     * Populated when flavor == EVPL_RPC2_AUTH_RPCSEC_GSS and the request
     * carried an established context (a DATA request).  principal is the
     * authenticated GSS source name (e.g. "user@REALM" or "nfs/host@REALM");
     * acceptor is the name the mechanism reported for the accepting side of
     * the context (for Kerberos, the principal of the keytab entry whose key
     * decrypted the ticket), empty when it reported none; service is one of
     * EVPL_RPC2_GSS_SVC_*.  gss_ctx is the opaque provider context cookie,
     * for callers that need to re-key off it.
     */
    struct {
        const char                  *principal;
        const char                  *acceptor;
        uint32_t                     service;
        void                        *gss_ctx;
        /* Client side: the established context a call travels under.  Set by
         * a caller building a credential to SEND; NULL in the credential a
         * server RECEIVES, where the fields above describe the context the
         * call arrived under instead: principal names the peer, acceptor the
         * server's own side. */
        struct evpl_rpc2_gss_client *client;
    } gss;
};

#define EVPL_RPC2_NOTIFY_ACCEPTED     1
#define EVPL_RPC2_NOTIFY_CONNECTED    2
#define EVPL_RPC2_NOTIFY_DISCONNECTED 3

struct evpl_rpc2_notify {
    unsigned int notify_type;
};


/*
 * Lifecycle of an rpc2 connection, all of it on the thread that owns it.
 *
 * OPEN: from the moment a server accepts the connection, or
 * evpl_rpc2_client_connect creates it (before its transport is up).  When the
 * transport goes down, the connection stays OPEN for the whole
 * EVPL_RPC2_NOTIFY_DISCONNECTED callback, so a request ended inside the
 * callback only counts down.  After the callback returns the connection is
 * freed at once if no server request is outstanding, otherwise it becomes
 * CLOSING.
 * CLOSING: the transport is gone, but server requests received on it have not
 * ended, and each still points here.  A reply sent now is dropped and its
 * request ends; the last request to end frees the connection.  Once CLOSING,
 * the connection's bind is gone, and may already belong to another
 * connection, so any code that looks at both tests the state before the bind.
 *
 * Freed is not a state: it is the connection's memory being released, so no
 * state value is ever read from a freed connection.  A server connection and
 * a client connection that carries server programs (a backchannel) follow the
 * same lifecycle.
 */
enum evpl_rpc2_conn_state {
    EVPL_RPC2_CONN_OPEN    = 0,
    EVPL_RPC2_CONN_CLOSING = 1,
};


struct evpl_rpc2_conn {
    enum evpl_protocol_id            protocol;
    int                              rdma;
    struct evpl_rpc2_thread         *thread;
    struct evpl_rpc2_server_binding *server_binding;
    struct evpl_bind                *bind;
    struct evpl_rpc2_request        *pending_calls;
    uint32_t                         next_xid;
    void                            *private_data;
    struct evpl_rpc2_conn           *prev;
    struct evpl_rpc2_conn           *next;
    void                            *server_private_data;
    int                              num_server_programs;
    struct evpl_rpc2_program        *server_programs[4];

    /* Inspection state.  Plain fields: only the thread that owns the
     * connection writes them, and only that thread reads them (see
     * evpl_rpc2_visit_connections).  inflight counts server requests received
     * and not yet ended; requests_done counts those that have ended.
     * observed_program_mask has bit i set once a call for server_programs[i]
     * has been accepted for dispatch. */
    uint64_t                         application_tag;
    uint64_t                         rx_msgs, tx_msgs, rx_bytes, tx_bytes;
    uint64_t                         requests_done, inflight;
    uint32_t                         observed_program_mask;

    /* Number of server requests received on this connection and not yet
     * ended (replied to or discarded); the list itself is request_list at the
     * end of the struct.  A server may still be executing calls when the peer
     * goes away, and each of those requests keeps pointing here; so a
     * connection that disconnects with any outstanding becomes
     * EVPL_RPC2_CONN_CLOSING, and is freed when the last of them ends.  Their
     * replies are not sent. */
    int                              server_requests;
    enum evpl_rpc2_conn_state        state;

    /* TCP record-mark reassembly accumulator (unused for RDMA).
     * Holds clones of payload iovecs from prior L=0 fragments. */
    struct evpl_iovec               *reasm_iov;
    int                              reasm_niov;
    int                              reasm_cap;
    uint32_t                         reasm_length;

    /* Server requests on this connection still reading their call chunks.
     * The transport completes every RDMA read before it reports the
     * disconnect, so this is zero by then; rpc2 aborts if it is not.
     * Fields are appended at the end of the struct to keep earlier fields at
     * their offsets. */
    int                              reads_waiting;

    /* The server requests counted by server_requests, as a doubly linked list
     * through fields private to rpc2.c; NULL when there are none.  A request
     * joins when its call is received (also one that is denied) and leaves
     * when it ends.  Touched only on the owner thread.  Consumers that want a
     * count read `inflight`. */
    struct evpl_rpc2_request        *request_list;

    /* The label and listen id of the evpl_rpc2_server_listen that accepted
     * this connection, copied from its bind at accept; "" and 0 for any other
     * connection.  Never changed afterwards, so they stay valid while the
     * connection is CLOSING, when the bind is gone.  Read them through
     * evpl_rpc2_conn_get_label and evpl_rpc2_conn_get_listen_id. */
    char                             label[EVPL_LABEL_MAX];
    uint64_t                         listen_id;

    /* Set by evpl_rpc2_thread_close_listen on the owner thread: the
     * connection is closing, and a call that arrives on it is dropped
     * without being dispatched or answered. */
    int                              listen_closed;

    /* The peer's socket address, copied from the bind at accept like the
     * label, so it stays valid while the connection is CLOSING; peer_len is
     * 0 when unknown and for a connection this side opened.  Read it through
     * evpl_rpc2_conn_get_peer. */
    struct sockaddr_storage          peer;
    int                              peer_len;
};

typedef void (*evpl_rpc2_notify_callback_t)(
    struct evpl_rpc2_thread *thread,
    struct evpl_rpc2_conn   *conn,
    struct evpl_rpc2_notify *notify,
    void                    *private_data);

/*
 * Create an rpc2 thread.  Call it on the thread that runs `evpl`'s event
 * loop: that thread becomes the owner of every connection and request on the
 * rpc2 thread.  Nothing about a connection or a request is atomic or locked,
 * so evpl_rpc2_call, evpl_rpc2_client_disconnect,
 * evpl_rpc2_conn_get_private_data, evpl_rpc2_conn_set_private_data,
 * evpl_rpc2_conn_get_next_xid, evpl_rpc2_conn_set_next_xid,
 * evpl_rpc2_conn_get_application_tag, evpl_rpc2_conn_set_application_tag,
 * evpl_rpc2_visit_connections, evpl_rpc2_server_connection_count,
 * evpl_rpc2_gss_client_create, evpl_rpc2_gss_client_destroy,
 * evpl_rpc2_discard_request and a reply sent through the program's reply
 * dispatch must all be called on the owner thread, and so must
 * evpl_rpc2_thread_close_listen.
 * A call from another thread aborts the process in every build, and the
 * message names the API.  evpl_rpc2_client_connect,
 * evpl_rpc2_client_connect_ns, evpl_rpc2_server_attach,
 * evpl_rpc2_server_detach and evpl_rpc2_thread_destroy are owner-thread-only
 * as well, but are not checked.  The two address getters are owner-thread-only
 * and valid only while the connection is OPEN: they read the connection's bind,
 * which a CLOSING connection no longer has.
 */
EVPL_RPC2_API struct evpl_rpc2_thread *
evpl_rpc2_thread_init(
    struct evpl                *evpl,
    struct evpl_rpc2_program  **programs,
    int                         nprograms,
    evpl_rpc2_notify_callback_t notify_callback,
    void                       *private_data);

/*
 * The drain deadline is in milliseconds.  EVPL_RPC2_DRAIN_WARN_MS is how long a
 * drain runs before it reports what it still holds.  A deadline of
 * EVPL_RPC2_DRAIN_MAX_MS (1000000000 ms, about 11.6 days) or more means no
 * deadline; EVPL_RPC2_DRAIN_NO_DEADLINE says so at the call site.  The timer
 * interval is in microseconds and is converted to nanoseconds, so below the
 * maximum the product stays under 2^64.
 */
#define EVPL_RPC2_DRAIN_WARN_MS     5000
#define EVPL_RPC2_DRAIN_MAX_MS      1000000000ULL
#define EVPL_RPC2_DRAIN_NO_DEADLINE EVPL_RPC2_DRAIN_MAX_MS

/*
 * Destroy an rpc2 thread.
 *
 * Closes every connection on the thread, then drains.  The drain keeps running
 * the thread's event loop, and returns only when every server request on the
 * thread has ended, by reply or by discard, and every connection, including
 * one that disconnected with requests outstanding, has been freed.  The
 * request-end hook of each request has then run exactly once.  Only then is
 * the thread freed.
 *
 * The connections are already closing, so a reply sent during the drain is
 * dropped, not sent: send every reply the clients are to receive before
 * calling this.  The drain only lets the application end what it holds.  It
 * does not end requests on the application's behalf.
 *
 * Requirements:
 *  - Stop and detach every server on the thread first (evpl_rpc2_server_detach).
 *    A server still attached when this is called aborts the process.
 *  - Open no client connections during the drain; evpl_rpc2_client_connect
 *    aborts the process while it runs.
 *  - Call it on the owner thread.  The caller is blocked in it, so held
 *    requests must be ended from callbacks that the drain's own loop runs:
 *    timers, deferrals and doorbells on the thread's evpl.
 *
 * drain_deadline_ms bounds the whole drain.  If any connection or request is
 * still held when it expires, the process aborts; the error log names the
 * thread and lists up to four held requests with their xid, program, version,
 * procedure and age.  The deadline timer runs before the loop processes any
 * close, so a deadline of zero aborts if the thread holds any connection when
 * destroy is called.  When the deadline is longer than
 * EVPL_RPC2_DRAIN_WARN_MS, the same report is logged at error level that long
 * into a drain that is still running; with no deadline it repeats every minute.
 * A drain that finishes sooner logs nothing.
 */
EVPL_RPC2_API void
evpl_rpc2_thread_destroy(
    struct evpl_rpc2_thread *thread,
    uint64_t                 drain_deadline_ms);


/*
 * Get the client dbuf from a thread for use by client call marshalling.
 */
EVPL_RPC2_API void *
evpl_rpc2_thread_get_client_dbuf(
    struct evpl_rpc2_thread *thread);

EVPL_RPC2_API struct evpl_rpc2_server *
evpl_rpc2_server_init(
    struct evpl_rpc2_program **programs,
    int                        nprograms);

/* Begin serving on endpoint.  Returns 0, or -1 if the listen could not be
 * established -- see evpl_listen(). */
EVPL_RPC2_API int
evpl_rpc2_server_start(
    struct evpl_rpc2_server *server,
    int                      protocol,
    struct evpl_endpoint    *endpoint);

/*
 * Begin serving on endpoint inside a named network namespace, with a label:
 * evpl_listen_ns() on the server's listener (see evpl_bind.h for the rules).
 *
 * netns names a namespace under /run/netns, as `ip netns` creates it; NULL
 * listens in the namespace of the server's listener thread.  Only
 * EVPL_STREAM_SOCKET_TCP takes a namespace.  label, NULL or shorter than
 * EVPL_LABEL_MAX, and the listen id are copied onto every connection this
 * listen accepts (evpl_rpc2_conn_get_label, evpl_rpc2_conn_get_listen_id).
 *
 * Accepted connections are spread over the rpc2 threads the server is
 * attached to as for evpl_rpc2_server_start: one listening socket on the
 * listener thread hands them to the attached threads in turn.
 *
 * Blocks until the listener thread has opened the socket.  Returns 0 and sets
 * *listen_id to an id unique in the process, never 0; or returns an errno
 * value from evpl_listen_ns() and leaves *listen_id alone, for example
 * EINVAL, ENOTSUP, ENOENT (no such namespace), EPERM, EADDRINUSE,
 * EWOULDBLOCK (an SPDK thread); ECANCELED after evpl_rpc2_server_stop.
 *
 * Any thread that is not an SPDK thread may call it, an rpc2 thread of this
 * server included (its loop stalls for the call): the listener thread is
 * private to the server and runs no application code.  It must not run
 * concurrently with evpl_rpc2_server_stop or evpl_rpc2_server_destroy on the
 * same server; the application serialises them.
 */
EVPL_RPC2_API int
evpl_rpc2_server_listen(
    struct evpl_rpc2_server *server,
    int                      protocol,
    struct evpl_endpoint    *endpoint,
    const char              *netns,
    const char              *label,
    uint64_t                *listen_id);

/*
 * Close the listening socket of one evpl_rpc2_server_listen: evpl_unlisten()
 * on the server's listener.  The connections it accepted stay open; close
 * them with evpl_rpc2_thread_close_listen on each thread the server is
 * attached to.
 *
 * Blocks until the listener thread has closed the socket, so the address can
 * be listened on again when this returns.  The listener thread is private to
 * the server and runs no application code, so any thread may call this, an
 * rpc2 thread of the server included (its loop stalls for the call), except
 * an SPDK thread, which gets EWOULDBLOCK.
 *
 * Returns 0; ENOENT when the server has no listen with that id (0 never is
 * one); ECANCELED when the listener is being destroyed or after
 * evpl_rpc2_server_stop; EWOULDBLOCK on an SPDK thread.
 *
 * It must not run concurrently with evpl_rpc2_server_stop or
 * evpl_rpc2_server_destroy on the same server; the application serialises
 * them.
 */
EVPL_RPC2_API int
evpl_rpc2_server_unlisten(
    struct evpl_rpc2_server *server,
    uint64_t                 listen_id);

EVPL_RPC2_API void
evpl_rpc2_server_attach(
    struct evpl_rpc2_thread *thread,
    struct evpl_rpc2_server *server,
    void                    *private_data);

EVPL_RPC2_API void
evpl_rpc2_server_detach(
    struct evpl_rpc2_thread *thread,
    struct evpl_rpc2_server *server);

EVPL_RPC2_API void
evpl_rpc2_server_stop(
    struct evpl_rpc2_server *server);

EVPL_RPC2_API void
evpl_rpc2_server_destroy(
    struct evpl_rpc2_server *server);


EVPL_RPC2_API struct evpl_rpc2_conn *
evpl_rpc2_client_connect(
    struct evpl_rpc2_thread   *thread,
    int                        protocol,
    struct evpl_endpoint      *endpoint,
    struct evpl_rpc2_program **server_programs,
    int                        num_server_programs,
    void                      *server_private_data);

/*
 * evpl_rpc2_client_connect with the socket created inside a named network
 * namespace: evpl_connect_ns() (see evpl_bind.h).  netns NULL is exactly
 * evpl_rpc2_client_connect.  The endpoint is resolved in the caller's own
 * namespace.  Only EVPL_STREAM_SOCKET_TCP connects in a namespace.
 *
 * Returns the connection, or NULL, with nothing allocated, for a protocol
 * other than EVPL_STREAM_SOCKET_TCP with a netns, a refused name, a namespace
 * that cannot be entered (missing, or no CAP_SYS_ADMIN), or an endpoint
 * evpl_rpc2_client_connect would refuse.  Call it on the owner thread.
 */
EVPL_RPC2_API struct evpl_rpc2_conn *
evpl_rpc2_client_connect_ns(
    struct evpl_rpc2_thread   *thread,
    int                        protocol,
    struct evpl_endpoint      *endpoint,
    const char                *netns,
    struct evpl_rpc2_program **server_programs,
    int                        num_server_programs,
    void                      *server_private_data);

/*
 * Close a connection from the owner thread. Calling it on a connection
 * that is already CLOSING does nothing: the transport has gone and the
 * DISCONNECTED notification has already been delivered.
 */
EVPL_RPC2_API void
evpl_rpc2_client_disconnect(
    struct evpl_rpc2_thread *thread,
    struct evpl_rpc2_conn   *conn);

/*
 * Connection accessor functions - allow access to connection properties
 * without requiring the full struct definition.
 */

EVPL_RPC2_API void
evpl_rpc2_conn_get_local_address(
    struct evpl_rpc2_conn *conn,
    char                  *str,
    int                    len);

EVPL_RPC2_API void
evpl_rpc2_conn_get_remote_address(
    struct evpl_rpc2_conn *conn,
    char                  *str,
    int                    len);

/*
 * The label and listen id of the evpl_rpc2_server_listen that accepted conn;
 * "" and 0 for a connection accepted through evpl_rpc2_server_start and for
 * one this side opened.  They are fixed at accept, so unlike the address
 * getters they stay valid while the connection is CLOSING, for a request
 * that ends after the disconnect.
 */
EVPL_RPC2_API const char *
evpl_rpc2_conn_get_label(
    const struct evpl_rpc2_conn *conn);

EVPL_RPC2_API uint64_t
evpl_rpc2_conn_get_listen_id(
    const struct evpl_rpc2_conn *conn);

/*
 * Copy the peer's socket address of a connection a server accepted into *ss
 * and its length into *len; *len is 0 when it is unknown and for a
 * connection this side opened.  Fixed at accept like the label, so it stays
 * valid while the connection is CLOSING.
 */
EVPL_RPC2_API void
evpl_rpc2_conn_get_peer(
    const struct evpl_rpc2_conn *conn,
    struct sockaddr_storage     *ss,
    int                         *len);

EVPL_RPC2_API void
evpl_rpc2_conn_set_private_data(
    struct evpl_rpc2_conn *conn,
    void                  *private_data);

EVPL_RPC2_API void *
evpl_rpc2_conn_get_private_data(
    struct evpl_rpc2_conn *conn);

/*
 * The XID a client connection will place on its next call, and a way to choose
 * it.  RFC 5531 makes the XID the caller's property: it exists so the caller
 * can match a reply to a call, and a retransmission of a call carries the XID
 * of the original.  A caller that has to reproduce a call exactly -- a
 * retransmit after a timeout, a proxy forwarding a client's own XID -- needs to
 * say which XID that is, and a caller that wants to recognise the reply later
 * needs to read the one about to be used.
 *
 * Reading is always safe.  Setting only affects the next call issued on `conn`,
 * so the usual shape is to save the counter, set it, make the call, and restore
 * it.  Two calls outstanding on one connection must not share an XID: replies
 * are matched by XID, so the second would displace the first's pending record
 * and the first reply would be dropped as unknown.
 *
 * Both accessors must be called on the connection's owner thread; any other
 * thread aborts the process.
 */
EVPL_RPC2_API uint32_t
evpl_rpc2_conn_get_next_xid(
    struct evpl_rpc2_conn *conn);

EVPL_RPC2_API void
evpl_rpc2_conn_set_next_xid(
    struct evpl_rpc2_conn *conn,
    uint32_t               xid);
/*
 * Connection inspection.
 *
 * Call these only from the thread that runs the event loop of `thread`; a call
 * from any other thread aborts the process.  The connection list and the
 * per-connection counters are plain data with no synchronization.  A visitor
 * gets a copy of each connection's state: it must not keep pointers into it,
 * and must not create or close connections.  It returns 0 to stop the walk
 * early.
 *
 * Only connections accepted by a server are visited.  `limit` bounds how many
 * connections are examined; *truncated is set when some were left unvisited.
 * The return value is the number examined.
 */
struct evpl_rpc2_connection_info {
    struct evpl_bind_info    bind;
    struct evpl_rpc2_server *server; /* identity only, valid during the callback */
    uint64_t                 application_tag;
    uint64_t                 rx_msgs, tx_msgs, rx_bytes, tx_bytes;
    uint64_t                 requests_done, inflight;
    int                      rdma_framing;
    int                      nprograms;
    struct {
        uint32_t program, version;
    } programs[4];
};

EVPL_RPC2_API unsigned int
evpl_rpc2_visit_connections(
    struct evpl_rpc2_thread *thread,
    unsigned int limit,
    int ( *visit )(const struct evpl_rpc2_connection_info *, void *),
    void *private_data,
    int *truncated);

/* Connections `server` has accepted on this thread that are still open.  Call
 * it on the owner thread of `thread`; any other thread aborts the process. */
EVPL_RPC2_API unsigned int
evpl_rpc2_server_connection_count(
    struct evpl_rpc2_thread *thread,
    struct evpl_rpc2_server *server);

/*
 * Close every open connection on this thread that the evpl_rpc2_server_listen
 * with listen_id accepted, and return how many.  A connection an earlier call
 * already closed is neither closed nor counted again.  Connections of other
 * listens, of evpl_rpc2_server_start and outbound ones are left alone.  A
 * connection of that listen is closed also when the server has been detached
 * from the thread.  From then on the thread also closes, at accept, any
 * connection of that listen that reaches it later: one the listener accepted
 * before its socket closed that was still on its way to this thread.  The
 * thread keeps the id, 8 bytes, until it is destroyed.
 *
 * After evpl_rpc2_thread_close_listen returns on a thread, no new call from a
 * connection of that listen is dispatched on that thread and no ACCEPTED is
 * delivered for it; each closed connection still reports its DISCONNECTED
 * when the loop runs; requests that were already dispatched keep running and
 * end later, their replies dropped, and the connection's label and listen id
 * stay readable until they end.  An application that retires state for a
 * listen must wait for every DISCONNECTED of that listen and for its running
 * requests to end.
 *
 * A call that arrives on a closed connection is dropped without an answer,
 * and one still reading its RDMA chunk is freed, not dispatched, when the
 * read ends.  Replies to calls this side made on it may still be taken until
 * the disconnect, depending on the transport, as on any connection whose
 * close is pending; a call without a reply by then ends with
 * EVPL_RPC2_REPLY_CONN_LOST.  Run this call and
 * evpl_rpc2_server_unlisten, in either order, the former on every thread the
 * server is attached to, to end a listen.
 *
 * listen_id 0 names no listen: closes nothing, records nothing, returns 0.
 * Call it on the owner thread of `thread`; any other thread aborts the
 * process.
 */
EVPL_RPC2_API unsigned int
evpl_rpc2_thread_close_listen(
    struct evpl_rpc2_thread *thread,
    uint64_t                 listen_id);

/* An opaque value the application can attach to a connection and read back
 * during inspection, for example to identify the client the connection
 * belongs to.  It is 0 until set.  Both accessors must be called on the
 * connection's owner thread; any other thread aborts the process. */
EVPL_RPC2_API uint64_t
evpl_rpc2_conn_get_application_tag(
    struct evpl_rpc2_conn *conn);

EVPL_RPC2_API void
evpl_rpc2_conn_set_application_tag(
    struct evpl_rpc2_conn *conn,
    uint64_t               tag);
