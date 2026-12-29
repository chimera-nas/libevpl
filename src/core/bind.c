// SPDX-FileCopyrightText: 2025 Ben Jarvis
//
// SPDX-License-Identifier: LGPL-2.1-only

#include <errno.h>
#include <string.h>
#include <utlist.h>

#include "core/macros.h"
#include "core/logging.h"
#include "core/evpl_shared.h"
#include "core/bind.h"
#include "core/endpoint.h"
#include "core/evpl.h"

/* Check the endpoints against the protocol and resolve them.  Returns 0 with
 * *local (NULL without a local endpoint) and *remote held, or -1 after
 * logging. */
static int
evpl_connect_resolve(
    struct evpl_protocol *protocol,
    struct evpl_endpoint *local_endpoint,
    struct evpl_endpoint *remote_endpoint,
    struct evpl_address **local,
    struct evpl_address **remote)
{
    *local = NULL;

    /* A recoverable error rather than an abort: the address usually comes
     * from configuration, so a mismatch is bad input, not a bug.  Left
     * unchecked it surfaces far downstream -- the backend derives the socket
     * domain from sa_family, so socket() and connect() both succeed and it
     * dies later on a setsockopt the wrong family does not support. */
    if (unlikely(evpl_endpoint_check_protocol(remote_endpoint, protocol) < 0)) {
        evpl_core_error(
            "evpl_connect: protocol %s cannot be used with %s endpoint '%s'",
            protocol->name,
            evpl_endpoint_kind_name(remote_endpoint->kind),
            remote_endpoint->address);
        return -1;
    }

    *remote = evpl_endpoint_resolve(remote_endpoint);

    if (unlikely(!*remote)) {
        evpl_core_error("evpl_connect: failed to resolve '%s'",
                        remote_endpoint->address);
        return -1;
    }

    if (local_endpoint) {
        if (unlikely(evpl_endpoint_check_protocol(local_endpoint, protocol) < 0)) {
            evpl_core_error(
                "evpl_connect: local endpoint '%s' does not match protocol %s",
                local_endpoint->address, protocol->name);
            evpl_address_release(*remote);
            return -1;
        }

        *local = evpl_endpoint_resolve(local_endpoint);

        if (unlikely(!*local)) {
            evpl_core_error("evpl_connect: failed to resolve local '%s'",
                            local_endpoint->address);
            evpl_address_release(*remote);
            return -1;
        }
    }

    return 0;
} /* evpl_connect_resolve */

static struct evpl_bind *
evpl_connect_start(
    struct evpl            *evpl,
    struct evpl_protocol   *protocol,
    struct evpl_address    *local,
    struct evpl_address    *remote,
    evpl_notify_callback_t  notify_callback,
    evpl_segment_callback_t segment_callback,
    void                   *private_data)
{
    struct evpl_bind *bind;

    bind                   = evpl_bind_prepare(evpl, protocol, local, remote);
    bind->notify_callback  = notify_callback;
    bind->segment_callback = segment_callback;
    bind->private_data     = private_data;

    bind->protocol->connect(evpl, bind);

    return bind;
} /* evpl_connect_start */

SYMBOL_EXPORT struct evpl_bind *
evpl_connect(
    struct evpl            *evpl,
    enum evpl_protocol_id   protocol_id,
    struct evpl_endpoint   *local_endpoint,
    struct evpl_endpoint   *remote_endpoint,
    evpl_notify_callback_t  notify_callback,
    evpl_segment_callback_t segment_callback,
    void                   *private_data)
{
    struct evpl_protocol *protocol = evpl_shared->protocol[protocol_id];
    struct evpl_address  *local, *remote;

    if (!protocol) {
        return NULL;
    }

    evpl_core_abort_if(!protocol->connect,
                       "Called evpl_connect with non-connection oriented protocol");

    if (evpl_connect_resolve(protocol, local_endpoint, remote_endpoint,
                             &local, &remote)) {
        return NULL;
    }

    return evpl_connect_start(evpl, protocol, local, remote,
                              notify_callback, segment_callback, private_data);
} /* evpl_connect */

SYMBOL_EXPORT struct evpl_bind *
evpl_connect_ns(
    struct evpl            *evpl,
    enum evpl_protocol_id   protocol_id,
    struct evpl_endpoint   *local_endpoint,
    struct evpl_endpoint   *remote_endpoint,
    const char             *netns_name,
    evpl_notify_callback_t  notify_callback,
    evpl_segment_callback_t segment_callback,
    void                   *private_data)
{
    struct evpl_netns_scope scope;
    struct evpl_protocol   *protocol;
    struct evpl_address    *local, *remote;
    struct evpl_bind       *bind;
    char                    path[EVPL_NETNS_PATH_MAX];
    int                     rc;

    if (!netns_name) {
        return evpl_connect(evpl, protocol_id, local_endpoint, remote_endpoint,
                            notify_callback, segment_callback, private_data);
    }

    /* Checked before anything else, and so before the namespace is entered. */
    if (protocol_id != EVPL_STREAM_SOCKET_TCP) {
        evpl_core_error("evpl_connect_ns: protocol %d cannot connect in a network namespace",
                        protocol_id);
        return NULL;
    }

    protocol = evpl_shared->protocol[protocol_id];

    if (!protocol) {
        return NULL;
    }

    rc = evpl_netns_path(path, sizeof(path), netns_name);

    if (rc) {
        evpl_core_error("evpl_connect_ns: bad network namespace name '%s': %s",
                        netns_name, strerror(rc));
        return NULL;
    }

    /* Resolve in the caller's namespace: a host name is looked up there, and
     * the lookup does not run with the thread inside the other namespace. */
    if (evpl_connect_resolve(protocol, local_endpoint, remote_endpoint,
                             &local, &remote)) {
        return NULL;
    }

    rc = evpl_netns_scope_enter(&scope, path);

    if (rc) {
        evpl_core_error("evpl_connect_ns: cannot enter network namespace %s: %s",
                        path, strerror(rc));
        if (local) {
            evpl_address_release(local);
        }
        evpl_address_release(remote);
        return NULL;
    }

    /* TCP creates its socket and starts the connect inside ->connect, so
     * only that runs in the namespace; the scope ends before the loop runs
     * again. */
    bind = evpl_connect_start(evpl, protocol, local, remote,
                              notify_callback, segment_callback, private_data);

    evpl_netns_scope_leave(&scope);

    return bind;
} /* evpl_connect_ns */

SYMBOL_EXPORT struct evpl_bind *
evpl_bind(
    struct evpl           *evpl,
    enum evpl_protocol_id  protocol_id,
    struct evpl_endpoint  *endpoint,
    evpl_notify_callback_t callback,
    void                  *private_data)
{
    struct evpl_bind     *bind;
    struct evpl_protocol *protocol = evpl_shared->protocol[protocol_id];
    struct evpl_address  *local;

    if (!protocol) {
        return NULL;
    }

    evpl_core_abort_if(!protocol->bind,
                       "Called evpl_bind with connection oriented protocol");

    if (unlikely(evpl_endpoint_check_protocol(endpoint, protocol) < 0)) {
        evpl_core_error(
            "evpl_bind: protocol %s cannot be used with %s endpoint '%s'",
            protocol->name,
            evpl_endpoint_kind_name(endpoint->kind),
            endpoint->address);
        return NULL;
    }

    local = evpl_endpoint_resolve(endpoint);

    if (unlikely(!local)) {
        evpl_core_error("evpl_bind: failed to resolve '%s'", endpoint->address);
        return NULL;
    }

    bind = evpl_bind_prepare(evpl, protocol, local, NULL);

    bind->notify_callback  = callback;
    bind->segment_callback = NULL;
    bind->private_data     = private_data;

    bind->protocol->bind(evpl, bind);

    return bind;
} /* evpl_bind */


static void
evpl_bind_close_deferral(
    struct evpl *evpl,
    void        *private_data)
{
    struct evpl_bind *bind = private_data;

    evpl_core_abort_if(bind->flags & EVPL_BIND_CLOSED,
                       "bind %p already closed", bind);

    evpl_core_abort_if(!(bind->flags & EVPL_BIND_PENDING_CLOSED),
                       "bind %p in close deferral but not pending close ", bind)
    ;

    DL_DELETE(evpl->binds, bind);
    DL_APPEND(evpl->pending_close_binds, bind);

    bind->protocol->pending_close(evpl, bind);
} /* evpl_bind_close_deferral */

static void
evpl_bind_flush_deferral(
    struct evpl *evpl,
    void        *private_data)
{
    struct evpl_bind *conn = private_data;

    if (unlikely(evpl->running == 0)) {
        return;
    }

    if (conn->protocol->flush) {
        conn->protocol->flush(evpl, conn);
    }
} /* evpl_bind_flush_deferral */


struct evpl_bind *
evpl_bind_prepare(
    struct evpl          *evpl,
    struct evpl_protocol *protocol,
    struct evpl_address  *local,
    struct evpl_address  *remote)
{
    struct evpl_framework *framework = protocol->framework;
    struct evpl_bind      *bind;

    if (framework) {
        evpl_attach_framework(evpl, framework->id);
    }

    if (evpl->free_binds) {
        bind = evpl->free_binds;
        DL_DELETE(evpl->free_binds, bind);
    } else {

        bind = evpl_zalloc(sizeof(*bind) + EVPL_MAX_PRIVATE);

        evpl_iovec_ring_alloc(
            &bind->iovec_send,
            evpl_shared->config->iovec_ring_size,
            evpl_shared->config->page_size);

        evpl_dgram_ring_alloc(
            &bind->dgram_send,
            evpl_shared->config->dgram_ring_size,
            evpl_shared->config->page_size);

        evpl_iovec_ring_alloc(
            &bind->iovec_rdma_read,
            evpl_shared->config->iovec_ring_size,
            evpl_shared->config->page_size);

        evpl_iovec_ring_alloc(
            &bind->iovec_send_framed,
            evpl_shared->config->iovec_ring_size,
            evpl_shared->config->page_size);

        evpl_iovec_ring_alloc(
            &bind->iovec_recv,
            evpl_shared->config->iovec_ring_size,
            evpl_shared->config->page_size);

        evpl_dgram_ring_alloc(
            &bind->dgram_read,
            evpl_shared->config->dgram_ring_size,
            evpl_shared->config->page_size);

        evpl_deferral_init(&bind->close_deferral,
                           evpl_bind_close_deferral, bind);

        evpl_deferral_init(&bind->flush_deferral,
                           evpl_bind_flush_deferral, bind);
    }

    DL_APPEND(evpl->binds, bind);

    bind->accept_callback  = NULL;
    bind->notify_callback  = NULL;
    bind->segment_callback = NULL;
    bind->private_data     = NULL;
    bind->flags            = 0;

    struct timespec now;
    evpl_clock_gettime(CLOCK_MONOTONIC, &now);
    bind->serial               = ++evpl->next_bind_serial;
    bind->created_monotonic_ns = (uint64_t) now.tv_sec * 1000000000 + now.tv_nsec;
    bind->outstanding          = 0;
    bind->protocol             = protocol;
    bind->local                = local;
    bind->remote               = remote;
    bind->listen_id            = 0;
    bind->label[0]             = '\0';

    memset(bind + 1, 0, EVPL_MAX_PRIVATE);

    return bind;
} /* evpl_bind_prepare */

SYMBOL_EXPORT void
evpl_close(
    struct evpl      *evpl,
    struct evpl_bind *bind)
{

    evpl_core_abort_if(bind->flags & EVPL_BIND_CLOSED,
                       "bind %p already closed", bind);

    if (!(bind->flags & EVPL_BIND_PENDING_CLOSED)) {
        bind->flags |= EVPL_BIND_PENDING_CLOSED;
        evpl_defer(evpl, &bind->close_deferral);
    }
} /* evpl_close */

SYMBOL_EXPORT void
evpl_finish(
    struct evpl      *evpl,
    struct evpl_bind *bind)
{

    bind->flags |= EVPL_BIND_FINISH;
    if (bind->protocol->finish) {
        bind->protocol->finish(evpl, bind);
        return;
    }

    /* Close once nothing is left to send.  Transports that frame their output
     * (TCP_RDMA) hold ready-to-write bytes in iovec_send_framed, so it must be
     * drained too, not just the raw iovec_send staging ring. */
    if (evpl_iovec_ring_is_empty(&bind->iovec_send) &&
        evpl_iovec_ring_is_empty(&bind->iovec_send_framed)) {
        evpl_close(evpl, bind);
    }

} /* evpl_finish */

/* Every RDMA read or write an application queues completes exactly once, and
 * before the bind's EVPL_NOTIFY_DISCONNECTED.  By the time a bind is destroyed
 * its transport has finished with it: TCP-emulated RDMA completes its started
 * operations in its close, libfabric frees the posted contexts without a
 * callback, and RDMA CM does not let a bind close while a posted RDMA read or
 * write is still owed a completion.  INPROC does neither, so what is queued on
 * an INPROC bind when it closes is still on the rings.  Whatever is on the
 * rings here was never started, or was given up without a completion;
 * complete each with ECONNRESET, as TCP-emulated RDMA does for its own
 * started operations.  evpl_bind_destroy then releases the library's
 * references to their buffers, also before DISCONNECTED.  A callback may queue
 * another read or write on this bind, onto either ring, so both are drained
 * again until a whole pass finds them empty.  A callback that queues its
 * operation again on ECONNRESET therefore never ends the loop; the abort for
 * queuing only arms once DISCONNECTING is set in evpl_bind_destroy. */
static void
evpl_bind_complete_rdma(
    struct evpl      *evpl,
    struct evpl_bind *bind)
{
    void               (*callback)(
        int   status,
        void *private_data);
    struct evpl_dgram *dgram;
    void              *private_data;

    (void) evpl;

    do {
        while ((dgram = evpl_dgram_ring_tail(&bind->dgram_read)) != NULL) {
            callback     = dgram->callback;
            private_data = dgram->private_data;
            evpl_dgram_ring_remove(&bind->dgram_read);
            if (callback) {
                callback(ECONNRESET, private_data);
            }
        }

        while ((dgram = evpl_dgram_ring_tail(&bind->dgram_send)) != NULL) {
            callback = dgram->dgram_type == EVPL_DGRAM_TYPE_RDMA_WRITE ?
                dgram->callback : NULL;
            private_data = dgram->private_data;
            evpl_dgram_ring_remove(&bind->dgram_send);
            if (callback) {
                callback(ECONNRESET, private_data);
            }
        }
    } while (!evpl_dgram_ring_is_empty(&bind->dgram_read) ||
             !evpl_dgram_ring_is_empty(&bind->dgram_send));
} /* evpl_bind_complete_rdma */

void
evpl_bind_destroy(
    struct evpl      *evpl,
    struct evpl_bind *bind)
{
    struct evpl_notify notify;

    evpl_core_abort_if(!(bind->flags & EVPL_BIND_PENDING_CLOSED),
                       "bind %p not pending closed at destroy", bind);

    /* Every RDMA callback runs before DISCONNECTED, never after it: an
     * application frees its per-connection state there and must not be
     * called into afterwards. */
    evpl_bind_complete_rdma(evpl, bind);

    /* Nothing refers to the buffers of the operations just completed: their
     * dgrams are gone and the transport closed before this.  Drop the
     * library's references now, so that by DISCONNECTED the application owns
     * its buffers again.  The clears below release whatever the notification
     * handler queues. */
    evpl_iovec_ring_clear(evpl, &bind->iovec_rdma_read);
    evpl_iovec_ring_clear(evpl, &bind->iovec_send);
    evpl_iovec_ring_clear(evpl, &bind->iovec_send_framed);

    /* From here on no RDMA read or write may be queued: evpl_rdma_read and
     * evpl_rdma_write abort on this flag (see evpl_rdma.h). */
    bind->flags |= EVPL_BIND_DISCONNECTING;

    if (bind->notify_callback) {
        notify.notify_type   = EVPL_NOTIFY_DISCONNECTED;
        notify.notify_status = 0;

        bind->notify_callback(evpl, bind, &notify, bind->private_data);
    }

    /* A flush armed for this bind must not run against it once destroyed. */
    evpl_remove_deferral(evpl, &bind->flush_deferral);

    evpl_iovec_ring_clear(evpl, &bind->iovec_recv);
    evpl_iovec_ring_clear(evpl, &bind->iovec_send);
    evpl_iovec_ring_clear(evpl, &bind->iovec_send_framed);
    evpl_iovec_ring_clear(evpl, &bind->iovec_rdma_read);
    evpl_dgram_ring_clear(evpl, &bind->dgram_send);
    evpl_dgram_ring_clear(evpl, &bind->dgram_read);

    bind->flags |= EVPL_BIND_CLOSED;

    if (bind->local) {
        evpl_address_release(bind->local);
    }

    if (bind->remote) {
        evpl_address_release(bind->remote);
    }
    DL_DELETE(evpl->pending_close_binds, bind);
    DL_PREPEND(evpl->free_binds, bind);
} /* evpl_bind_destroy */

void
evpl_bind_abort(
    struct evpl      *evpl,
    struct evpl_bind *bind)
{
    /* Discards a bind that never became live, i.e. one whose protocol failed
     * to establish it.  Unlike evpl_bind_destroy() there is no connection to
     * report as disconnected and nothing on the pending-close list, so the
     * bind just gives up its addresses and returns to the freelist.  The
     * protocol is responsible for having released its own resources before
     * reporting failure. */
    if (bind->local) {
        evpl_address_release(bind->local);
        bind->local = NULL;
    }

    if (bind->remote) {
        evpl_address_release(bind->remote);
        bind->remote = NULL;
    }

    DL_DELETE(evpl->binds, bind);
    DL_PREPEND(evpl->free_binds, bind);
} /* evpl_bind_abort */

SYMBOL_EXPORT void
evpl_bind_get_local_address(
    struct evpl_bind *bind,
    char             *str,
    int               len)
{
    evpl_address_get_address(bind->local, str, len);
} /* evpl_bind_get_local_address */

SYMBOL_EXPORT void
evpl_bind_get_remote_address(
    struct evpl_bind *bind,
    char             *str,
    int               len)
{
    evpl_address_get_address(bind->remote, str, len);
} /* evpl_bind_get_remote_address */

SYMBOL_EXPORT void
evpl_bind_get_remote_sockaddr(
    const struct evpl_bind  *bind,
    struct sockaddr_storage *ss,
    int                     *len)
{
    const struct evpl_address *a = bind->remote;

    *len = 0;
    if (!a || !a->addr || a->addrlen == 0 || a->addrlen > sizeof(*ss)) {
        return;
    }
    memcpy(ss, a->addr, a->addrlen);
    *len = (int) a->addrlen;
} /* evpl_bind_get_remote_sockaddr */

SYMBOL_EXPORT enum evpl_protocol_id
evpl_bind_get_protocol(struct evpl_bind *bind)
{
    return bind->protocol->id;
} /* evpl_bind_get_protocol */

SYMBOL_EXPORT int
evpl_bind_is_rdma(struct evpl_bind *bind)
{
    return bind->protocol->rdma;
} /* evpl_bind_is_rdma */

SYMBOL_EXPORT int
evpl_bind_is_closing(struct evpl_bind *bind)
{
    /* True once the peer's close has been observed on this bind but before the
     * deferred destroy dispatches EVPL_NOTIFY_DISCONNECTED: a read-side FIN
     * (recv returns 0) calls evpl_close, which sets EVPL_BIND_PENDING_CLOSED
     * synchronously and defers the destroy; a half-close (evpl_finish) sets
     * EVPL_BIND_FINISH; the destroy itself sets EVPL_BIND_CLOSED.  A genuinely
     * live bind has none of these set.  Lets a caller distinguish a peer that is
     * on its way out (its reservations will be released once the disconnect
     * callback lands) from one that is still fully connected. */
    return (bind->flags & (EVPL_BIND_PENDING_CLOSED |
                           EVPL_BIND_CLOSED |
                           EVPL_BIND_FINISH)) != 0;
} /* evpl_bind_is_closing */

SYMBOL_EXPORT void
evpl_bind_request_send_notifications(
    struct evpl      *evpl,
    struct evpl_bind *bind)
{
    bind->flags |= EVPL_BIND_SENT_NOTIFY;
} /* evpl_bind_request_send_notifications */

static void
evpl_endpoint_copy_info(
    struct evpl_address       *address,
    struct evpl_endpoint_info *info)
{
    memset(info, 0, sizeof(*info));
    info->port = -1;
    snprintf(info->family, sizeof(info->family), "unknown");
    if (!address) {
        return;
    }
    switch (address->addr->sa_family) {
        case AF_INET: {
            struct sockaddr_in *sa = (struct sockaddr_in *) address->addr;
            snprintf(info->family, sizeof(info->family), "ipv4");
            inet_ntop(AF_INET, &sa->sin_addr, info->address, sizeof(info->address));
            info->port = ntohs(sa->sin_port);
            break;
        }
        case AF_INET6: {
            struct sockaddr_in6 *sa = (struct sockaddr_in6 *) address->addr;
            snprintf(info->family, sizeof(info->family), "ipv6");
            inet_ntop(AF_INET6, &sa->sin6_addr, info->address, sizeof(info->address));
            info->port     = ntohs(sa->sin6_port);
            info->scope_id = sa->sin6_scope_id;
            break;
        }
        case AF_UNIX: {
            const struct sockaddr_un *sa     = (const struct sockaddr_un *) address->addr;
            int                       length = (int) address->addrlen - (int) offsetof(struct sockaddr_un, sun_path);
            snprintf(info->family, sizeof(info->family), "unix");
            if (length > (int) sizeof(sa->sun_path)) {
                length = sizeof(sa->sun_path);
            }
            if (length <= 0) {
                snprintf(info->address, sizeof(info->address), "*");
            } else if (sa->sun_path[0]) {
                snprintf(info->address, sizeof(info->address), "%.*s", length, sa->sun_path);
            } else {
#ifdef __linux__
                snprintf(info->address, sizeof(info->address), "@%.*s", length - 1, sa->sun_path + 1);
#else  /* ifdef __linux__ */
                snprintf(info->address, sizeof(info->address), "*");
#endif /* ifdef __linux__ */
            }
            break;
        }
        case EVPL_AF_INPROC: {
            const struct evpl_sockaddr_inproc *sa = (const struct evpl_sockaddr_inproc *) address->addr;
            snprintf(info->family, sizeof(info->family), "inproc");
            if (sa->id) {
                snprintf(info->address, sizeof(info->address), "%.*s#%u", (int) sizeof(sa->name), sa->name, sa->id);
            } else {
                snprintf(info->address, sizeof(info->address), "%.*s", (int) sizeof(sa->name), sa->name);
            }
            break;
        }
    } /* switch */
} /* evpl_endpoint_copy_info */

SYMBOL_EXPORT void
evpl_bind_get_info(
    struct evpl_bind      *bind,
    struct evpl_bind_info *info)
{
    memset(info, 0, sizeof(*info));
    info->serial               = bind->serial;
    info->created_monotonic_ns = bind->created_monotonic_ns;
    info->protocol             = bind->protocol->id;
    info->closing              = evpl_bind_is_closing(bind);
    evpl_endpoint_copy_info(bind->local, &info->local);
    evpl_endpoint_copy_info(bind->remote, &info->remote);
} /* evpl_bind_get_info */
