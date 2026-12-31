// SPDX-FileCopyrightText: 2025 Ben Jarvis
//
// SPDX-License-Identifier: LGPL-2.1-only

#include "core/os.h"
#include "evpl/evpl_platform.h"

#include <errno.h>
#include <string.h>
#include <utlist.h>

#include "core/bind.h"
#include "core/macros.h"
#include "core/logging.h"
#include "core/endpoint.h"
#include "core/evpl_shared.h"
#include "core/evpl.h"
#include "core/placement.h"

static evpl_mutex_t         EvplListenerLock = EVPL_MUTEX_INITIALIZER;

/* Ids handed out by evpl_listen_ns(), unique in the process; 0 is never one. */
static atomic_uint_fast64_t EvplListenId = 1;

void
evpl_listener_binding_release(struct evpl_listener_binding *binding)
{
    if (atomic_fetch_sub_explicit(&binding->refs, 1, memory_order_acq_rel) == 1) {
        evpl_free(binding);
    }
} /* evpl_listener_binding_release */

/* XLIO needs to attach its detached socket to a poll group before closing.
 * Its ordinary bind lifecycle performs that operation and drains callbacks. */
static void
evpl_listener_discard_notify(
    struct evpl        *evpl,
    struct evpl_bind   *bind,
    struct evpl_notify *notify,
    void               *private_data)
{
    (void) evpl; (void) bind; (void) private_data;
    if (notify->notify_type == EVPL_NOTIFY_RECV_MSG) {
        for (int i = 0; i < notify->recv_msg.niov; i++) {
            evpl_iovec_release(evpl, &notify->recv_msg.iovec[i]);
        }
    }
} /* evpl_listener_discard_notify */

void
evpl_listener_discard(
    struct evpl          *evpl,
    struct evpl_protocol *protocol,
    struct evpl_address  *remote,
    void                 *accepted)
{
    if (protocol->discard_accepted) {
        protocol->discard_accepted(evpl, accepted);
        evpl_address_release(remote);
    } else {
        struct evpl_bind *bind = evpl_bind_prepare(evpl, protocol, NULL, remote);
        bind->notify_callback = evpl_listener_discard_notify;
        protocol->attach(evpl, bind, accepted);
        evpl_close(evpl, bind);
    }
} /* evpl_listener_discard */

/* Listen-time accept callback for distributedly-listened binds. The
 * worker thread owns both the listen socket and the io_uring ring, so
 * when an accept CQE fires we are ALREADY running on the worker — no
 * cross-thread doorbell needed. Invoke the user's attach_callback (set
 * via evpl_listener_attach on this worker) directly, then call into
 * the protocol's attach so it can wire up recv on the accepted socket.
 *
 * private_data here is the evpl_listener_binding we attached on this
 * worker, NOT the listener pointer used by the centralized dispatcher.
 */
void
evpl_listener_accept_local(
    struct evpl         *evpl,
    struct evpl_bind    *listen_bind,
    struct evpl_address *remote_address,
    void                *accepted,
    void                *private_data)
{
    struct evpl_listener_binding *binding = private_data;
    struct evpl_bind             *new_bind;

    new_bind = evpl_bind_prepare(evpl,
                                 listen_bind->protocol,
                                 NULL,
                                 remote_address);

    binding->attach_callback(evpl,
                             new_bind,
                             &new_bind->notify_callback,
                             &new_bind->segment_callback,
                             &new_bind->private_data,
                             binding->private_data);

    listen_bind->protocol->attach(evpl, new_bind, accepted);
} /* evpl_listener_accept_local */

static void
evpl_listener_accept(
    struct evpl         *evpl,
    struct evpl_bind    *listen_bind,
    struct evpl_address *remote_address,
    void                *accepted,
    void                *private_data)
{
    struct evpl_listener         *listener = private_data;
    struct evpl_listener_binding *binding;
    struct evpl_connect_request  *request;
    struct evpl_placement_token  *token = NULL;
    int                           index;

    evpl_mutex_lock(&EvplListenerLock);

    if (listener->num_attached == 0) {
        evpl_mutex_unlock(&EvplListenerLock);
        evpl_listener_discard(evpl, listen_bind->protocol, remote_address, accepted);
        return;
    }

    if (listener->placement) {
        token = evpl_placement_acquire(listener->placement, remote_address,
                                       listener->rotor, &index);
    } else {
        index = listener->policy->choose(NULL, listener->num_attached,
                                         listener->rotor);
    }

    binding = listener->attached[index];

    /* Rotation resumes after the worker just used. */
    listener->rotor = index + 1;

    if (listener->rotor >= listener->num_attached) {
        listener->rotor = 0;
    }

    request = evpl_zalloc(sizeof(struct evpl_connect_request));

    /* Note: local_address is left NULL here. The protocol attach function
    * will set it to the actual interface address using getsockname() or
    * equivalent. This is important when the server binds to 0.0.0.0/:: */
    request->local_address  = NULL;
    request->remote_address = remote_address;
    request->protocol       = listen_bind->protocol;
    request->binding        = binding;
    atomic_fetch_add_explicit(&binding->refs, 1, memory_order_relaxed);
    request->placement_token = token;
    request->accepted        = accepted;
    request->listen_id       = listen_bind->listen_id;
    memcpy(request->label, listen_bind->label, sizeof(request->label));

    evpl_mutex_lock(&binding->evpl->lock);
    DL_APPEND(binding->evpl->connect_requests, request);
    evpl_mutex_unlock(&binding->evpl->lock);

    evpl_ring_doorbell(&binding->evpl->run_doorbell);

    evpl_mutex_unlock(&EvplListenerLock);
} /* evpl_listener_accept */

static void
evpl_listen_complete(struct evpl_listen_request *request)
{
    if (request->callback) {
        request->callback(request->status, request->private_data);
        evpl_free(request);
    } else {
        evpl_mutex_lock(&request->lock);
        request->complete = 1;
        evpl_cond_signal(&request->cond);
        evpl_mutex_unlock(&request->lock);
    }
} /* evpl_listen_complete */

/* The listening bind of an evpl_unlisten() is gone, and with it its socket:
 * complete the requests that wait for it. */
static void
evpl_listener_unlisten_notify(
    struct evpl        *evpl,
    struct evpl_bind   *bind,
    struct evpl_notify *notify,
    void               *private_data)
{
    struct evpl_listener       *listener = private_data;
    struct evpl_listen_request *request;

    (void) evpl;

    if (notify->notify_type != EVPL_NOTIFY_DISCONNECTED) {
        return;
    }

    /* One request at a time, each looked up afresh: completing a request
     * frees it. */
    for (;;) {
        DL_SEARCH_SCALAR(listener->unlistening, request, listen_id,
                         bind->listen_id);
        if (!request) {
            break;
        }
        DL_DELETE(listener->unlistening, request);
        request->status = 0;
        evpl_listen_complete(request);
    }
} /* evpl_listener_unlisten_notify */

/* Close the listening bind of one evpl_listen_ns() call.  Runs on the
 * listener thread, which owns listener->binds.  Returns ENOENT, to complete
 * the request now, or 0 when the request waits for the bind to close. */
static int
evpl_listener_unlisten_bind(
    struct evpl                *evpl,
    struct evpl_listener       *listener,
    struct evpl_listen_request *request)
{
    struct evpl_bind *bind;

    if (!request->listen_id) {
        return ENOENT;
    }

    for (int i = 0; i < listener->num_binds; i++) {
        bind = listener->binds[i];

        if (bind->listen_id != request->listen_id) {
            continue;
        }

        if (i + 1 < listener->num_binds) {
            memmove(&listener->binds[i], &listener->binds[i + 1],
                    (listener->num_binds - i - 1) * sizeof(*listener->binds));
        }
        listener->num_binds--;

        /* The close is deferred; the request completes from the bind's
         * DISCONNECTED notification, which follows the protocol's close of
         * the socket, so the address is free when evpl_unlisten returns. */
        DL_APPEND(listener->unlistening, request);
        bind->notify_callback = evpl_listener_unlisten_notify;
        evpl_close(evpl, bind);
        return 0;
    }

    return ENOENT;
} /* evpl_listener_unlisten_bind */

static void
evpl_listener_callback(
    struct evpl          *evpl,
    struct evpl_doorbell *doorbell)
{
    struct evpl_listener       *listener = container_of(doorbell, struct evpl_listener, doorbell);
    struct evpl_listen_request *request;
    struct evpl_bind           *bind;
    struct evpl_protocol       *proto;
    struct evpl_netns_scope     scope;
    int                         closing;

    for (;;) {
        evpl_mutex_lock(&EvplListenerLock);
        request = listener->requests;
        closing = listener->closing;
        if (request) {
            DL_DELETE(listener->requests, request);
        }
        evpl_mutex_unlock(&EvplListenerLock);
        if (!request) {
            break;
        }
        if (closing) {
            if (request->address) {
                evpl_address_release(request->address);
            }
            request->status = ECANCELED;
            evpl_listen_complete(request);
            continue;
        }

        if (request->unlisten) {
            request->status = evpl_listener_unlisten_bind(evpl, listener, request);
            if (request->status) {
                evpl_listen_complete(request);
            }
            continue;
        }

        proto = evpl_shared->protocol[request->protocol_id];

        /* Give the protocol a chance to handle the listen distributedly
         * (e.g. io_uring_tcp with ZCRX fans the listen out to a per-worker
         * ring + ifq + listen socket). If it returns 0 the listen is done
         * and the centralized bind_prepare + ->listen path is skipped
         * entirely. A non-zero return -- or a NULL method, as for every
         * protocol other than io_uring_tcp -- is not an error: it means
         * "fall through to the centralized single-bind path".
         *
         * A listen from evpl_listen_ns() always takes the centralized path:
         * evpl_unlisten() finds it among listener->binds, its label and id
         * live on that one bind, and the namespace scope below covers only
         * this thread.
         */
        if (!request->listen_id && proto->listen_distributed &&
            proto->listen_distributed(listener, request->protocol_id,
                                      request->address) == 0) {
            /* Each worker accepts on its own socket, so nothing is placed. */
            if (listener->policy != evpl_placement_policy_default() &&
                !listener->placement_bypass_warned) {
                listener->placement_bypass_warned = 1;
                evpl_core_info("listener placement policy '%s' is ignored: "
                               "protocol %s accepts on each worker",
                               listener->policy->name, proto->name);
            }
            request->status = 0;
            evpl_listen_complete(request);
            continue;
        }

        request->status = evpl_netns_scope_enter(&scope, request->netns_path);
        if (request->status) {
            evpl_address_release(request->address);
            evpl_listen_complete(request);
            continue;
        }

        bind                  = evpl_bind_prepare(evpl, proto, request->address, NULL);
        bind->accept_callback = evpl_listener_accept;
        bind->private_data    = listener;
        bind->listen_id       = request->listen_id;
        memcpy(bind->label, request->label, sizeof(bind->label));
        errno           = 0;
        request->status = bind->protocol->listen(evpl, bind);
        /* evpl_listen_ns() reports the cause; a protocol's listen returns -1
         * and leaves it in errno.  Read it before anything else runs.  A
         * plain evpl_listen keeps the protocol's own value. */
        if (request->status < 0 && request->listen_id) {
            request->status = errno ? errno : EIO;
        }
        evpl_netns_scope_leave(&scope);
        if (request->status) {
            evpl_bind_abort(evpl, bind);
        } else {
            if (listener->num_binds == listener->max_binds) {
                listener->max_binds *= 2;
                listener->binds      = evpl_realloc(listener->binds,
                                                    listener->max_binds * sizeof(*listener->binds));
            }
            listener->binds[listener->num_binds++] = bind;
        }
        /* Never invoke application callbacks under the global listener lock. */
        evpl_listen_complete(request);
    }
} /* evpl_listener_callback */

static void
evpl_listener_shutdown(
    struct evpl *evpl,
    void        *private_data)
{
    struct evpl_listener *listener = private_data;

    evpl_listener_callback(evpl, &listener->doorbell);
    evpl_remove_doorbell(evpl, &listener->doorbell);
} /* evpl_listener_shutdown */

static void *
evpl_listener_init(
    struct evpl *evpl,
    void        *private_data)
{
    struct evpl_listener *listener = private_data;

    /* The doorbell wakeup was opened by evpl_listener_create before the
     * thread existed, so rings issued before this registration are retained
     * and dispatched on the first loop pass. */
#ifdef HAVE_SPDK
    evpl_add_doorbell_opened(evpl, &listener->doorbell, evpl_listener_callback);
#else  /* ifdef HAVE_SPDK */
    evpl_add_doorbell(evpl, &listener->doorbell, evpl_listener_callback);
#endif /* ifdef HAVE_SPDK */

    return listener;

} /* evpl_listener_init */

SYMBOL_EXPORT struct evpl_listener *
evpl_listener_create_config(struct evpl_thread_config *config)
{
    struct evpl_listener *listener;

    __evpl_init();

    listener = evpl_zalloc(sizeof(*listener));

    /* Open the doorbell before the worker exists so evpl_listen can ring it
     * immediately; the worker registers it on its own evpl in
     * evpl_listener_init and picks up any retained rings.  No readiness wait
     * is needed, which also keeps this callable in SPDK guest mode where the
     * worker may share a reactor with the caller. */
#ifdef HAVE_SPDK
    evpl_doorbell_open(&listener->doorbell);
#endif /* ifdef HAVE_SPDK */


    listener->max_binds = 64;
    listener->binds     = evpl_calloc(listener->max_binds, sizeof(struct evpl_bind *));

    listener->policy = evpl_placement_policy_default();

    listener->max_attached = 64;
    listener->attached     = evpl_calloc(listener->max_attached, sizeof(struct evpl_listener_binding *));

#ifdef HAVE_SPDK
    listener->thread = evpl_thread_create_async(config, evpl_listener_init,
#else  /* ifdef HAVE_SPDK */
    listener->thread = evpl_thread_create(config, evpl_listener_init,
#endif /* ifdef HAVE_SPDK */
                                                evpl_listener_shutdown, listener);
    return listener;
} /* evpl_listener_create_config */

SYMBOL_EXPORT struct evpl_listener *
evpl_listener_create_named(const char *name)
{
    struct evpl_thread_config *config = NULL;

    /* A copy of the thread defaults behaves exactly like no config.  Only a
     * native accept thread takes the name, which ps and top then show. */
    if (!evpl_thread_config_is_spdk(NULL)) {
        config = evpl_thread_config_init();
        evpl_thread_config_set_name(config, name);
    }

    return evpl_listener_create_config(config);
} /* evpl_listener_create_named */

SYMBOL_EXPORT struct evpl_listener *
evpl_listener_create(void)
{
    return evpl_listener_create_named("evpl_listen");
} /* evpl_listener_create */

static void
evpl_listener_stop(struct evpl_listener *listener)
{
    evpl_mutex_lock(&EvplListenerLock);
    listener->closing = 1;
    for (int i = 0; i < listener->num_attached; i++) {
        listener->attached[i]->listener = NULL;
    }
    listener->num_attached = 0;
    evpl_mutex_unlock(&EvplListenerLock);
} /* evpl_listener_stop */

static void
evpl_listener_finished(void *arg)
{
    struct evpl_listener *listener     = arg;
    evpl_completion_t     callback     = listener->completion;
    void                 *private_data = listener->completion_private;

    /* Connections still open keep their own references. */
    if (listener->placement) {
        evpl_placement_destroy(listener->placement);
    }

    evpl_free(listener->binds);
    evpl_free(listener->attached);
    evpl_free(listener);
    if (callback) {
        callback(private_data);
    }
} /* evpl_listener_finished */

SYMBOL_EXPORT void
evpl_listener_destroy_async(
    struct evpl_listener *listener,
    evpl_completion_t     callback,
    void                 *private_data)
{
    listener->completion         = callback;
    listener->completion_private = private_data;
    evpl_listener_stop(listener);
    evpl_thread_destroy_async(listener->thread, evpl_listener_finished, listener);
} /* evpl_listener_destroy_async */

SYMBOL_EXPORT void
evpl_listener_destroy(struct evpl_listener *listener)
{
    if (evpl_current_spdk_thread()) {
        evpl_listener_destroy_async(listener, NULL, NULL);
        return;
    }
    evpl_listener_stop(listener);
    evpl_thread_destroy(listener->thread);
    evpl_listener_finished(listener);
} /* evpl_listener_destroy */

SYMBOL_EXPORT int
evpl_listener_set_placement(
    struct evpl_listener *listener,
    const char           *name)
{
    const struct evpl_placement_policy *policy;
    struct evpl_placement              *placement = NULL, *old;

    policy = evpl_placement_policy_find(name);

    if (!policy) {
        return EINVAL;
    }

    if (policy->needs_counts) {
        placement = evpl_placement_create(name);
    }

    evpl_mutex_lock(&EvplListenerLock);

    if (listener->placement_fixed || listener->closing) {
        evpl_mutex_unlock(&EvplListenerLock);
        if (placement) {
            evpl_placement_destroy(placement);
        }
        return EBUSY;
    }

    old                 = listener->placement;
    listener->policy    = policy;
    listener->placement = placement;

    evpl_mutex_unlock(&EvplListenerLock);

    if (old) {
        evpl_placement_destroy(old);
    }

    return 0;
} /* evpl_listener_set_placement */

SYMBOL_EXPORT struct evpl_listener_binding *
evpl_listener_attach(
    struct evpl           *evpl,
    struct evpl_listener  *listener,
    evpl_attach_callback_t attach_callback,
    void                  *private_data)
{
    struct evpl_listener_binding *binding, **new_attached;

    binding = evpl_zalloc(sizeof(struct evpl_listener_binding));

    binding->evpl            = evpl;
    binding->listener        = listener;
    binding->attach_callback = attach_callback;
    binding->private_data    = private_data;
    binding->enabled         = 1;
    atomic_init(&binding->refs, 1);

    DL_APPEND(evpl->listener_bindings, binding);

    evpl_mutex_lock(&EvplListenerLock);

    if (listener->num_attached >= listener->max_attached) {

        listener->max_attached *= 2;

        new_attached = evpl_zalloc(sizeof(struct evpl_listener_binding * ) * listener->max_attached);

        memcpy(new_attached, listener->attached, listener->num_attached * sizeof(struct evpl_listener_binding *));

        evpl_free(listener->attached);

        listener->attached = new_attached;
    }

    listener->attached[listener->num_attached++] = binding;

    listener->placement_fixed = 1;

    if (listener->placement) {
        binding->placement_slot = evpl_placement_attach(listener->placement);
    }

    evpl_mutex_unlock(&EvplListenerLock);

    return binding;
} /* evpl_listener_attach */

SYMBOL_EXPORT void
evpl_listener_detach(
    struct evpl                  *evpl,
    struct evpl_listener_binding *binding)
{
    struct evpl_listener *listener;

    evpl_core_abort_if(!binding,
                       "evpl_listener_detach called with NULL binding");

    evpl_mutex_lock(&EvplListenerLock);

    listener = binding->listener;

    if (listener) {

        for (int i = 0; i < listener->num_attached; i++) {
            if (listener->attached[i] == binding) {

                if (i + 1 < listener->num_attached) {
                    memmove(&listener->attached[i], &listener->attached[i + 1],
                            (listener->num_attached - i - 1) * sizeof(struct evpl_listener_binding *));
                }

                listener->num_attached--;

                if (listener->placement) {
                    evpl_placement_detach(listener->placement,
                                          binding->placement_slot);
                }

                if (listener->rotor >= listener->num_attached) {
                    listener->rotor = 0;
                }
                break;
            }
        }

    }

    evpl_mutex_unlock(&EvplListenerLock);

    DL_DELETE(evpl->listener_bindings, binding);

    binding->enabled = 0;
    evpl_listener_binding_release(binding);

} /* evpl_listener_detach */

static int
evpl_listen_submit(
    struct evpl_listener       *listener,
    enum evpl_protocol_id       protocol_id,
    struct evpl_endpoint       *endpoint,
    struct evpl_listen_request *request)
{
    struct evpl_protocol *protocol;

    if ((unsigned int) protocol_id >= EVPL_NUM_PROTO) {
        return ENOTSUP;
    }
    protocol = evpl_shared->protocol[protocol_id];
    if (!protocol || !protocol->listen) {
        return ENOTSUP;
    }
    if (!endpoint || evpl_endpoint_check_protocol(endpoint, protocol) < 0) {
        return EINVAL;
    }
    request->address = evpl_endpoint_resolve(endpoint);
    if (!request->address) {
        return EADDRNOTAVAIL;
    }
    request->protocol_id = protocol_id;
    evpl_mutex_lock(&EvplListenerLock);
    if (listener->closing) {
        evpl_mutex_unlock(&EvplListenerLock);
        evpl_address_release(request->address);
        return ECANCELED;
    }
    listener->placement_fixed = 1;
    DL_APPEND(listener->requests, request);
    evpl_ring_doorbell(&listener->doorbell);
    evpl_mutex_unlock(&EvplListenerLock);
    return 0;
} /* evpl_listen_submit */

SYMBOL_EXPORT void
evpl_listen_async(
    struct evpl_listener *listener,
    enum evpl_protocol_id protocol_id,
    struct evpl_endpoint *endpoint,
    void (*callback)(int status, void *private_data),
          void *private_data)
{
    struct evpl_listen_request *request = evpl_zalloc(sizeof(*request));
    int                         status;

    evpl_core_abort_if(!callback, "evpl_listen_async requires a callback");
    request->callback = callback;
    request->private_data = private_data;
    status = evpl_listen_submit(listener, protocol_id, endpoint, request);
    if (status) {
        request->status = status;
        evpl_listen_complete(request);
    }
} /* evpl_listen_async */

/* Queue a request on the listener thread and wait for it.  The synchronous
 * convenience is only for callers outside reactors. */
static int
evpl_listen_request_wait(
    struct evpl_listener       *listener,
    enum evpl_protocol_id       protocol_id,
    struct evpl_endpoint       *endpoint,
    struct evpl_listen_request *request)
{
    int status;

    evpl_mutex_init(&request->lock, NULL);
    evpl_cond_init(&request->cond, NULL);
    if (request->unlisten) {
        evpl_mutex_lock(&EvplListenerLock);
        if (listener->closing) {
            status = ECANCELED;
        } else {
            DL_APPEND(listener->requests, request);
            evpl_ring_doorbell(&listener->doorbell);
            status = 0;
        }
        evpl_mutex_unlock(&EvplListenerLock);
    } else {
        status = evpl_listen_submit(listener, protocol_id, endpoint, request);
    }
    if (!status) {
        evpl_mutex_lock(&request->lock);
        while (!request->complete) {
            evpl_cond_wait(&request->cond, &request->lock);
        }
        status = request->status;
        evpl_mutex_unlock(&request->lock);
    }
    evpl_cond_destroy(&request->cond);
    evpl_mutex_destroy(&request->lock);
    return status;
} /* evpl_listen_request_wait */

SYMBOL_EXPORT int
evpl_listen_ns(
    struct evpl_listener *listener,
    enum evpl_protocol_id protocol_id,
    struct evpl_endpoint *endpoint,
    const char           *netns_name,
    const char           *label,
    uint64_t             *listen_id)
{
    struct evpl_listen_request *request;
    int                         status;

    if (!listen_id) {
        return EINVAL;
    }
    if (label && strlen(label) >= EVPL_LABEL_MAX) {
        return EINVAL;
    }
    if (evpl_current_spdk_thread()) {
        return EWOULDBLOCK;
    }

    request = evpl_zalloc(sizeof(*request));

    if (netns_name) {
        status = evpl_netns_path(request->netns_path, sizeof(request->netns_path),
                                 netns_name);
        if (!status && protocol_id != EVPL_STREAM_SOCKET_TCP) {
            status = ENOTSUP;
        }
        if (status) {
            evpl_free(request);
            return status;
        }
    }
    if (label) {
        memcpy(request->label, label, strlen(label) + 1);
    }
    request->listen_id = atomic_fetch_add_explicit(&EvplListenId, 1,
                                                   memory_order_relaxed);

    status = evpl_listen_request_wait(listener, protocol_id, endpoint, request);
    if (!status) {
        *listen_id = request->listen_id;
    }
    evpl_free(request);
    return status;
} /* evpl_listen_ns */

SYMBOL_EXPORT int
evpl_unlisten(
    struct evpl_listener *listener,
    uint64_t              listen_id)
{
    struct evpl_listen_request *request;
    int                         status;

    if (evpl_current_spdk_thread()) {
        return EWOULDBLOCK;
    }

    request            = evpl_zalloc(sizeof(*request));
    request->unlisten  = 1;
    request->listen_id = listen_id;

    status = evpl_listen_request_wait(listener, 0, NULL, request);
    evpl_free(request);
    return status;
} /* evpl_unlisten */

SYMBOL_EXPORT const char *
evpl_bind_get_label(const struct evpl_bind *bind)
{
    return bind->label;
} /* evpl_bind_get_label */

SYMBOL_EXPORT uint64_t
evpl_bind_get_listen_id(const struct evpl_bind *bind)
{
    return bind->listen_id;
} /* evpl_bind_get_listen_id */

SYMBOL_EXPORT int
evpl_listen(
    struct evpl_listener *listener,
    enum evpl_protocol_id protocol_id,
    struct evpl_endpoint *endpoint)
{
    struct evpl_listen_request *request;
    int                         status;

    /* The synchronous convenience is only for callers outside reactors. */
    if (evpl_current_spdk_thread()) {
        return EWOULDBLOCK;
    }
    /* No namespace, no label and listen id 0: the protocol may still spread
     * the listen over its workers, and accepted binds carry nothing. */
    request = evpl_zalloc(sizeof(*request));
    status  = evpl_listen_request_wait(listener, protocol_id, endpoint, request);
    evpl_free(request);
    return status ? -1 : 0;
} /* evpl_listen */
