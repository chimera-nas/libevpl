// SPDX-FileCopyrightText: 2025 Ben Jarvis
//
// SPDX-License-Identifier: LGPL-2.1-only

#pragma once
#include "evpl/evpl_export.h"

#ifndef EVPL_INCLUDED
#error "Do not include evpl_bind.h directly, include evpl/evpl.h instead"
#endif /* ifndef EVPL_INCLUDED */

struct evpl_listener;
struct evpl_bind;
struct evpl_listener_binding;

struct iovec;

struct evpl_notify {
    unsigned int notify_type;
    int          notify_status;
    union {
        struct {
            struct evpl_iovec   *iovec;
            unsigned int         niov;
            unsigned int         length;
            /* Borrowed until this callback returns; sendto/sendtov retain
             * it when queuing a reply. */
            struct evpl_address *addr;
        } recv_msg;
        struct {
            uint64_t bytes;
            uint64_t msgs;
        } sent;
    };
};

#define EVPL_NOTIFY_CONNECTED    1
#define EVPL_NOTIFY_DISCONNECTED 2
#define EVPL_NOTIFY_RECV_DATA    3
#define EVPL_NOTIFY_RECV_MSG     4
#define EVPL_NOTIFY_SENT         5

typedef void (*evpl_notify_callback_t)(
    struct evpl        *evpl,
    struct evpl_bind   *bind,
    struct evpl_notify *notify,
    void               *private_data);

/* Transfers iovec ownership only; destination addresses remain borrowed. */
#define EVPL_SEND_FLAG_TAKE_REF 0x01

/*
 * Framing callback for a stream transport: inspect what has been buffered so
 * far (evpl_peek) and report how the next message is delimited.
 *
 *   > 0  the length of the next complete message, including whatever framing
 *        header the protocol uses.  Delivered once that many bytes arrive.
 *   == 0 no complete message is available yet -- typically the length prefix
 *        itself has not fully arrived.  The connection is left alone and the
 *        callback is polled again as more data lands.
 *   < 0  the framing is unusable and the connection must be closed.  Use this
 *        for a length that cannot be honoured, not for "need more data": a
 *        peer can otherwise make the transport buffer on its terms.
 */
typedef int (*evpl_segment_callback_t)(
    struct evpl      *evpl,
    struct evpl_bind *bind,
    void             *private_data);

typedef void (*evpl_attach_callback_t)(
    struct evpl             *evpl,
    struct evpl_bind        *bind,
    evpl_notify_callback_t  *notify_callback,
    evpl_segment_callback_t *segment_callback,
    void                   **conn_private_data,
    void                    *private_data);

EVPL_API struct evpl_listener *
evpl_listener_create(
    void);

EVPL_API void
evpl_listener_destroy(
    struct evpl_listener *listener);

/*
 * How the listener chooses the attached worker for each connection it accepts.
 *
 * "round_robin" (the default) takes the workers in turn.
 *
 * "client_balanced" takes the worker with the fewest live connections from the
 * connecting client, then the fewest live connections on this listener, then
 * the next in rotation.  A client is its source IP address, whatever the port;
 * an IPv4-mapped IPv6 address is the IPv4 client, and a link-local IPv6
 * address is told apart by its scope id.  A peer with no IP address (unix,
 * inproc) is placed by the listener total and the rotation.  A connection is
 * live until the first evpl_close() of its bind.
 *
 * The policy does not apply to a listen that a protocol distributes over the
 * workers, each accepting on its own socket (io_uring TCP with zero-copy
 * receive); one message is logged when that happens.
 *
 * Call before the first evpl_listener_attach() or listen on the listener.
 * Returns 0, EINVAL for an unknown name, or EBUSY when called too late or
 * while the listener is being destroyed.
 */
EVPL_API int
evpl_listener_set_placement(
    struct evpl_listener *listener,
    const char           *name);

/* 1 if evpl_listener_set_placement() knows name, 0 if not or name is NULL. */
EVPL_API int
evpl_listener_placement_is_valid(
    const char *name);

/* The valid names, index 0 upward, the default first; NULL past the last. */
EVPL_API const char *
evpl_listener_placement_name(
    unsigned int index);

EVPL_API struct evpl_listener_binding *
evpl_listener_attach(
    struct evpl           *evpl,
    struct evpl_listener  *listener,
    evpl_attach_callback_t attach_callback,
    void                  *private_data);

EVPL_API void evpl_listener_detach(
    struct evpl                  *evpl,
    struct evpl_listener_binding *binding);

EVPL_API int
evpl_listen(
    struct evpl_listener *listener,
    enum evpl_protocol_id protocol,
    struct evpl_endpoint *endpoint);

EVPL_API struct evpl_bind *
evpl_connect(
    struct evpl            *evpl,
    enum evpl_protocol_id   protocol_id,
    struct evpl_endpoint   *local_endpoint,
    struct evpl_endpoint   *remote_endpoint,
    evpl_notify_callback_t  notify_callback,
    evpl_segment_callback_t segment_callback,
    void                   *private_data);

/* Largest label, including its terminating NUL. */
#define EVPL_LABEL_MAX 64

/*
 * evpl_listen() inside a named network namespace, with a label.
 *
 * netns_name names a namespace under /run/netns, as `ip netns` creates it;
 * NULL listens in the listener thread's own namespace.  A name that is
 * empty, ".", ".." or contains '/' is refused with EINVAL, and one longer
 * than NAME_MAX with ENAMETOOLONG.  Entering a namespace needs CAP_SYS_ADMIN;
 * without it the call returns EPERM.  Only EVPL_STREAM_SOCKET_TCP takes a
 * namespace; any other protocol with a netns_name gets ENOTSUP.
 *
 * label, NULL or at most EVPL_LABEL_MAX - 1 bytes (else EINVAL), and the
 * listen id are copied onto every bind this listen accepts; see
 * evpl_bind_get_label() and evpl_bind_get_listen_id().
 *
 * On success *listen_id is set to an id unique in the process and never 0,
 * which evpl_unlisten() takes.  Such a listen always uses one listening
 * socket on the listener thread, never a protocol's per-worker listen.
 *
 * Returns 0 or an errno value, and on error leaves *listen_id unchanged:
 *   EINVAL        listen_id is NULL, the label is too long, the name is
 *                 refused, or the endpoint does not suit the protocol
 *   ENAMETOOLONG  the name is longer than NAME_MAX
 *   ENOTSUP       the protocol cannot listen, or cannot in a namespace
 *   EWOULDBLOCK   called on an SPDK thread (this call blocks)
 *   ECANCELED     the listener is being destroyed
 *   an errno from entering the namespace: ENOENT when it does not exist,
 *                 EPERM without CAP_SYS_ADMIN, EINVAL when the path is not
 *                 a network namespace
 *   EADDRNOTAVAIL the endpoint does not resolve
 *   the protocol's own failure: for EVPL_STREAM_SOCKET_TCP the errno of
 *                 socket(), setsockopt(), bind(), fcntl() or listen(), for
 *                 example EADDRINUSE, or EADDRNOTAVAIL when no interface in
 *                 the namespace has the address.  For other protocols the
 *                 value is best effort, EIO when unknown.
 */
EVPL_API int
evpl_listen_ns(
    struct evpl_listener *listener,
    enum evpl_protocol_id protocol,
    struct evpl_endpoint *endpoint,
    const char           *netns_name,
    const char           *label,
    uint64_t             *listen_id);

/*
 * Close the listening socket of one evpl_listen_ns() call.  Connections it
 * already accepted are left open.
 *
 * Blocks until the listener thread has closed the socket, so the address
 * can be listened on again as soon as this returns.  Must not be called
 * from the listener thread itself, which would wait for itself.
 *
 * Returns 0; ENOENT when the listener has no listen with that id (0 never
 * is one); ECANCELED when the listener is being destroyed; EWOULDBLOCK when
 * called on an SPDK thread.
 */
EVPL_API int
evpl_unlisten(
    struct evpl_listener *listener,
    uint64_t              listen_id);

/*
 * evpl_connect() with the socket created inside a named network namespace
 * (see evpl_listen_ns() for the name rules).  NULL netns_name is plain
 * evpl_connect().
 *
 * The endpoints are resolved in the caller's own namespace, before the
 * namespace is entered, so a host name is looked up there; only the socket
 * and the start of the connect happen inside it.
 *
 * Only EVPL_STREAM_SOCKET_TCP connects in a namespace.  Returns NULL, with a
 * log line, for any other protocol (checked before the namespace is
 * entered), a refused name, an endpoint evpl_connect() would refuse, or a
 * namespace that cannot be entered.
 */
EVPL_API struct evpl_bind *
evpl_connect_ns(
    struct evpl            *evpl,
    enum evpl_protocol_id   protocol_id,
    struct evpl_endpoint   *local_endpoint,
    struct evpl_endpoint   *remote_endpoint,
    const char             *netns_name,
    evpl_notify_callback_t  notify_callback,
    evpl_segment_callback_t segment_callback,
    void                   *private_data);

/* The label of the evpl_listen_ns() call that accepted bind; "" when none. */
EVPL_API const char *
evpl_bind_get_label(
    const struct evpl_bind *bind);

/* The listen id of the evpl_listen_ns() call that accepted bind, or 0. */
EVPL_API uint64_t
evpl_bind_get_listen_id(
    const struct evpl_bind *bind);

EVPL_API struct evpl_bind *
evpl_bind(
    struct evpl           *evpl,
    enum evpl_protocol_id  protocol,
    struct evpl_endpoint  *endpoint,
    evpl_notify_callback_t callback,
    void                  *private_data);

EVPL_API void evpl_bind_request_send_notifications(
    struct evpl      *evpl,
    struct evpl_bind *bind);

EVPL_API void evpl_send(
    struct evpl      *evpl,
    struct evpl_bind *bind,
    const void       *buffer,
    unsigned int      length);

EVPL_API void evpl_sendv(
    struct evpl       *evpl,
    struct evpl_bind  *bind,
    struct evpl_iovec *iovecs,
    int                nbufvecs,
    int                length,
    unsigned int       flags);

EVPL_API void evpl_sendto(
    struct evpl         *evpl,
    struct evpl_bind    *bind,
    struct evpl_address *address,
    const void          *buffer,
    unsigned int         length);

EVPL_API void evpl_sendtoep(
    struct evpl          *evpl,
    struct evpl_bind     *bind,
    struct evpl_endpoint *endpoint,
    const void           *buffer,
    unsigned int          length);

EVPL_API void evpl_sendtov(
    struct evpl         *evpl,
    struct evpl_bind    *bind,
    struct evpl_address *address,
    struct evpl_iovec   *iovecs,
    int                  nbufvecs,
    int                  length,
    unsigned int         flags);

EVPL_API void evpl_sendtoepv(
    struct evpl          *evpl,
    struct evpl_bind     *bind,
    struct evpl_endpoint *endpoint,
    struct evpl_iovec    *iovecs,
    int                   nbufvecs,
    int                   length,
    unsigned int          flags);

EVPL_API int evpl_peek(
    struct evpl      *evpl,
    struct evpl_bind *bind,
    void             *buffer,
    int               length);

EVPL_API int evpl_peekv(
    struct evpl       *evpl,
    struct evpl_bind  *bind,
    struct evpl_iovec *iovecs,
    int                maxiovecs,
    int                length);

EVPL_API int evpl_consume(
    struct evpl      *evpl,
    struct evpl_bind *bind,
    int               length);

#define EVPL_RECV_FLAG_ALL_OR_NONE 0x1

EVPL_API int evpl_recv(
    struct evpl      *evpl,
    struct evpl_bind *bind,
    void             *buffer,
    int               maxlength,
    unsigned int      flags);

EVPL_API int evpl_recvv(
    struct evpl       *evpl,
    struct evpl_bind  *bind,
    struct evpl_iovec *iovecs,
    int                maxiovecs,
    int                maxlength,
    int               *length);

EVPL_API void evpl_close(
    struct evpl      *evpl,
    struct evpl_bind *bind);

EVPL_API void evpl_finish(
    struct evpl      *evpl,
    struct evpl_bind *bind);

/* Size a buffer passed to evpl_bind_get_local_address() or
* evpl_bind_get_remote_address() to at least this and no representable
* address is truncated.  The longest form is an inproc connection,
* "inproc:" + a 107-byte name + "#" + a 10-digit serial. */
#define EVPL_ADDRESS_STRLEN 128

EVPL_API void evpl_bind_get_local_address(
    struct evpl_bind *bind,
    char             *str,
    int               len);

EVPL_API void evpl_bind_get_remote_address(
    struct evpl_bind *bind,
    char             *str,
    int               len);

EVPL_API enum evpl_protocol_id evpl_bind_get_protocol(
    struct evpl_bind *bind);

EVPL_API int evpl_bind_is_rdma(
    struct evpl_bind *bind);

/* True once the peer's close has been observed on this bind (read-side FIN seen,
 * half-close requested, or destroy in progress) but possibly before
 * EVPL_NOTIFY_DISCONNECTED has been dispatched for it.  A genuinely live,
 * fully-connected bind returns 0.  Lets a caller distinguish a peer that is on
 * its way out (its reservations will be released once the disconnect lands) from
 * one that is still connected, even in the window before the disconnect callback
 * runs. */
EVPL_API int evpl_bind_is_closing(
    struct evpl_bind *bind);

/* Consumes config; NULL inherits the global default. Use the same selected
 * backend as the attached workers when creating an SPDK listener. */
EVPL_API struct evpl_listener * evpl_listener_create_config(
    struct evpl_thread_config *config);
/* evpl_listener_create() with a name for its native accept thread, which ps
 * and top then show.  An SPDK listener keeps the unnamed default, so its
 * spdk_thread stays evpl-<id>. */
EVPL_API struct evpl_listener * evpl_listener_create_named(
    const char *name);
/* Completion runs on the listener worker; validation failures may complete
* inline. Endpoint resolution follows the existing synchronous resolver. */
EVPL_API void evpl_listen_async(
    struct evpl_listener *listener,
    enum evpl_protocol_id protocol_id,
    struct evpl_endpoint *endpoint,
    void (               *callback )(
        int   status,
        void *private_data),
    void                 *private_data);
/* Consumes listener; completion follows worker guest cleanup. */
EVPL_API void evpl_listener_destroy_async(
    struct evpl_listener *listener,
    evpl_completion_t     callback,
    void                 *private_data);

/*
 * Inspection.  Endpoint metadata is copied out; `port` is -1 for endpoints
 * that have no IP port (unix, inproc).
 */
struct evpl_endpoint_info {
    char     family[16];
    char     address[256];
    int      port;
    uint32_t scope_id;
};

/*
 * `serial` numbers the binds created on one event loop in creation order,
 * starting at 1.  It is unique within the thread that owns the bind, not
 * across threads, so name a bind by (thread, serial).
 */
struct evpl_bind_info {
    uint64_t                  serial;
    uint64_t                  created_monotonic_ns;
    enum evpl_protocol_id protocol;
    int                       closing;
    struct evpl_endpoint_info local, remote;
};

/* Call from the thread that owns `bind`.  The result holds copies only. */
EVPL_API void evpl_bind_get_info(
    struct evpl_bind      *bind,
    struct evpl_bind_info *info);
