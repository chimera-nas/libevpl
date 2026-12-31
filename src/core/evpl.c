#ifndef _GNU_SOURCE
#define _GNU_SOURCE 1
#endif /* ifndef _GNU_SOURCE */
#include "core/os.h"
// SPDX-FileCopyrightText: 2024 - 2025 Ben Jarvis
//
// SPDX-License-Identifier: LGPL-2.1-only


#include <stdio.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>

#include <fcntl.h>
#include <errno.h>
#include "evpl/evpl_platform.h"
#include <sys/types.h>





#include <utlist.h>
#include <signal.h>

#ifdef __x86_64__
#include <x86intrin.h>
#endif /* ifdef __x86_64__ */


#include "core/evpl.h"
#include "core/placement.h"
#include "core/event_fn.h"
#include "core/poll.h"
#include "evpl/evpl.h"
#include "core/evpl_shared.h"
#include "core/protocol.h"
#include "core/allocator.h"
#include "core/bind.h"
#include "core/endpoint.h"
#include "core/timer.h"
#include "core/protocol.h"
#include "core/timing.h"
#include "core/numa.h"

#ifdef HAVE_SPDK
#include <spdk/thread.h>
#include "core/spdk/spdk_managed.h"
#endif /* ifdef HAVE_SPDK */

#ifdef HAVE_IO_URING
#include "io_uring/io_uring.h"
#endif /* ifdef HAVE_IO_URING */

#ifdef HAVE_RDMACM
#include "rdmacm/rdmacm.h"
#endif /* ifdef HAVE_RDMACM */

#ifdef HAVE_LIBFABRIC
#include "libfabric/libfabric.h"
#endif /* ifdef HAVE_LIBFABRIC */

#ifdef HAVE_VFIO
#include "vfio/vfio.h"
#endif /* ifdef HAVE_VFIO */

#ifdef HAVE_XLIO
#include "xlio/xlio.h"
#endif /* ifdef HAVE_XLIO */

#ifdef HAVE_LIBAIO
#include "libaio/libaio.h"
#endif /* ifdef HAVE_LIBAIO */

#include "pread/pread.h"

#include "socket/udp.h"
#include "socket/tcp.h"
#include "socket/tcp_rdma.h"
#include "socket/unix_stream.h"
#include "inproc/inproc.h"

#ifdef HAVE_TLS
#include "tls/tls.h"
#endif /* ifdef HAVE_TLS */

SYMBOL_EXPORT void *
evpl_current_spdk_thread(void)
{
#ifdef HAVE_SPDK
    return spdk_get_thread();
#else  /* ifdef HAVE_SPDK */
    return NULL;
#endif /* ifdef HAVE_SPDK */
} /* evpl_current_spdk_thread */

evpl_once_t         evpl_shared_once = EVPL_ONCE_INIT;
struct evpl_shared *evpl_shared      = NULL;

#ifdef EVPL_IOVEC_PROFILE
static void
evpl_iovec_profile_signal(int signum)
{
    (void) signum;
    evpl_iovec_profile_dump("SIGUSR2");
} /* evpl_iovec_profile_signal */
#endif /* EVPL_IOVEC_PROFILE */

/*
 * Validate the requested core mechanism up front, so a misconfiguration fails
 * loudly at init rather than at the first evpl_create.  Every mechanism the
 * build platform supports is compiled in; anything else (e.g. epoll on macOS)
 * is a hard configuration error.
 */
static void
evpl_check_core_mech(unsigned int requested)
{
    evpl_core_abort_if(!evpl_core_ops_lookup(requested),
                       "evpl_init: core mechanism '%s' is not available on this platform",
                       evpl_core_mech_name(requested));
} /* evpl_check_core_mech */

/*
 * An RPC2 message must fit inside one iovec buffer, with room to spare.
 *
 * RPCSEC_GSS privacy is what makes this a hard requirement rather than a
 * preference: gss_unwrap takes one contiguous token, so a sealed call has to
 * be gathered into a single allocation, and evpl_iovec_alloc cannot satisfy a
 * single-iovec request larger than one buffer.  Left unchecked, the two knobs
 * look independent while a message between buffer_size and
 * rpc2_max_message_size arrives fine and then fails to unseal -- a dead band
 * that only appears under krb5p, only above a size nobody tests at, and
 * reports itself as GARGABE_ARGS from the client's point of view.
 *
 * The margin covers what sits alongside the payload in that same buffer: the
 * RPC and record-marking headers, the GSS credential and verifier, and the
 * framing a seal adds around the plaintext.  Refusing at init is deliberate --
 * this is a static property of the configuration, so the only useful moment to
 * complain is before any traffic depends on it.
 */
static void
evpl_check_message_size(struct evpl_global_config *config)
{
    /* Only an explicit setting can be wrong.  Zero means the ceiling is
     * derived from buffer_size when read, which is coherent by construction;
     * judging that here would abort configurations that do not participate in
     * the constraint at all -- the core conformance test runs a deliberately
     * tiny 32 KiB buffer and never speaks RPC2. */
    if (!config->rpc2_max_message_size) {
        return;
    }

    evpl_core_abort_if(config->rpc2_max_message_size +
                       EVPL_MESSAGE_BUFFER_MARGIN(config->buffer_size) >
                       config->buffer_size,
                       "evpl_init: rpc2_max_message_size (%u) must leave %u "
                       "bytes of headroom inside buffer_size (%u); raise the "
                       "buffer size or lower the message size",
                       config->rpc2_max_message_size,
                       EVPL_MESSAGE_BUFFER_MARGIN(config->buffer_size),
                       config->buffer_size);
} /* evpl_check_message_size */

static void
evpl_shared_init(struct evpl_global_config *config)
{
#ifdef _WIN32
    WSADATA wsa;
    evpl_core_abort_if(WSAStartup(MAKEWORD(2, 2), &wsa), "WSAStartup failed");
#endif /* ifdef _WIN32 */
    evpl_shared = evpl_zalloc(sizeof(*evpl_shared));

    evpl_mutex_init(&evpl_shared->lock, NULL);

    if (!config) {
        config = evpl_global_config_init();
    }

    evpl_check_core_mech(config->core_mech);
    evpl_check_message_size(config);

    evpl_shared->config = config;

#ifdef HAVE_SPDK
    /* Own the SPDK env/reactors unless the host opted out; must be up before
    * any worker spdk_thread is created and before the framework attaches. */
    if (config->core_mech == EVPL_CORE_MECH_SPDK && config->spdk_managed) {
        evpl_spdk_managed_init(config);
    }
#endif /* ifdef HAVE_SPDK */

    if (evpl_shared->config->hf_time_mode == 2) {
        /* Deetect if nonstop_tsc is supported, enable iff so */

        /* Assume the worst until proven otherwise*/
        evpl_shared->config->hf_time_mode = 0;

        FILE *cpuinfo = fopen("/proc/cpuinfo", "r");

        if (cpuinfo) {
            char line[160];
            while (fgets(line, sizeof(line), cpuinfo)) {
                if (strstr(line, "nonstop_tsc")) {
                    evpl_shared->config->hf_time_mode = 1;
                    break;
                }
            }

            fclose(cpuinfo);
        }
    }

#ifndef _WIN32
    signal(SIGPIPE, SIG_IGN);
#endif /* ifndef _WIN32 */
#ifdef EVPL_IOVEC_PROFILE
    signal(SIGUSR2, evpl_iovec_profile_signal);
#endif /* EVPL_IOVEC_PROFILE */

    evpl_shared->numa_config = evpl_numa_discover();

    /* Registry for libevpl's own metrics.  Created before the allocator
     * so the allocator can self-register its counters/gauges on it.
     * Exposed to embedders via evpl_metrics_scrape().
     */
    evpl_shared->metrics = prometheus_metrics_create(NULL, NULL, 0);

    /* Initialize the process-wide TSC clock and anchor it to wall-clock
     * monotonic time. Captured adjacently so the anchor is tight.
     */
    stopwatch_context_init(&evpl_shared->hf_stopwatch);
    evpl_clock_gettime(CLOCK_MONOTONIC, &evpl_shared->hf_base_time);
    stopwatch_start(&evpl_shared->hf_stopwatch, &evpl_shared->hf_base_sw);

    /* Lifted out of the config so the time path reads one cache line rather
     * than chasing the config pointer on every call. */
    evpl_shared->virtual_clock = evpl_shared->config->virtual_clock;
    evpl_shared->virtual_ticks = 0;

    /* Block I/O metric definitions.  Per-device series (labelled by
     * device and type) are created lazily when a device is opened; the
     * histograms use base-2 buckets, so 32 buckets cover up to ~2.1s of
     * latency and ~2GiB of request size.
     */
    evpl_shared->block_latency = prometheus_metrics_create_histogram_time(
        evpl_shared->metrics, "evpl_block_latency_nanoseconds",
        "Block I/O request latency in nanoseconds", 34);

    evpl_shared->block_request_size = prometheus_metrics_create_histogram_exponential(
        evpl_shared->metrics, "evpl_block_request_bytes",
        "Block I/O request size in bytes", 32);

    evpl_shared->block_queue_depth = prometheus_metrics_create_gauge(
        evpl_shared->metrics, "evpl_block_queue_depth",
        "Outstanding block I/O requests");

    /* RPC2 in-flight request gauge.  Per-thread series (labelled by role
     * server/client and a thread id) are created when an rpc2 thread is
     * initialized; the I/O path mutates each instance lock-free on its
     * own thread.
     */
    evpl_shared->rpc2_queue_depth = prometheus_metrics_create_gauge(
        evpl_shared->metrics, "evpl_rpc2_queue_depth",
        "Outstanding RPC2 requests");

    /* RPC2 requests per thread, labelled by role and thread name like the
     * queue depth: replies sent by the server side, calls sent by the client
     * side.  Two series per thread. */
    evpl_shared->rpc2_requests = prometheus_metrics_create_counter(
        evpl_shared->metrics, "evpl_rpc2_requests_total",
        "RPC2 requests served and issued");

    evpl_shared->allocator = evpl_allocator_create();

    evpl_protocol_init(evpl_shared, EVPL_DATAGRAM_SOCKET_UDP,
                       &evpl_socket_udp);

    evpl_protocol_init(evpl_shared, EVPL_STREAM_SOCKET_TCP,
                       &evpl_socket_tcp);

#ifndef _WIN32
    evpl_protocol_init(evpl_shared, EVPL_STREAM_SOCKET_UNIX,
                       &evpl_socket_unix_stream);
#endif /* ifndef _WIN32 */

#ifdef HAVE_TLS
    evpl_framework_init(evpl_shared, EVPL_FRAMEWORK_TLS,
                        &evpl_framework_tls);

    evpl_protocol_init(evpl_shared, EVPL_STREAM_SOCKET_TLS,
                       &evpl_socket_tls);
#endif /* ifdef HAVE_TLS */

    evpl_framework_init(evpl_shared, EVPL_FRAMEWORK_TCP_RDMA,
                        &evpl_framework_tcp_rdma);

    evpl_protocol_init(evpl_shared, EVPL_DATAGRAM_TCP_RDMA,
                       &evpl_tcp_rdma_datagram);


    /* Needs no kernel facility of any kind, so like the socket protocols it is
     * always present rather than gated on a build option. */
    evpl_framework_init(evpl_shared, EVPL_FRAMEWORK_INPROC,
                        &evpl_framework_inproc);

    evpl_protocol_init(evpl_shared, EVPL_STREAM_INPROC,
                       &evpl_inproc_stream);

    evpl_protocol_init(evpl_shared, EVPL_DATAGRAM_INPROC,
                       &evpl_inproc_datagram);

    /* Block I/O over blocking pread()/pwrite() on a per-device thread.  Needs
     * no kernel async facility, so like the socket protocols it is always
     * present rather than gated on a build option -- it is the only block
     * backend on platforms without io_uring or libaio. */
    if (config->pread_enabled) {
        evpl_block_protocol_init(evpl_shared, EVPL_BLOCK_PROTOCOL_PREAD,
                                 &evpl_block_protocol_pread);
    }



#ifdef HAVE_IO_URING
    if (config->io_uring_enabled) {
        evpl_framework_init(evpl_shared, EVPL_FRAMEWORK_IO_URING, &
                            evpl_framework_io_uring);

        evpl_block_protocol_init(evpl_shared, EVPL_BLOCK_PROTOCOL_IO_URING,
                                 &evpl_block_protocol_io_uring);

#ifdef HAVE_IO_URING_NVME
        evpl_block_protocol_init(evpl_shared, EVPL_BLOCK_PROTOCOL_IO_URING_NVME,
                                 &evpl_block_protocol_io_uring_nvme);
#endif /* ifdef HAVE_IO_URING_NVME */

        evpl_protocol_init(evpl_shared, EVPL_STREAM_IO_URING_TCP,
                           &evpl_io_uring_tcp);
    }
#endif /* ifdef HAVE_IO_URING */

#ifdef HAVE_RDMACM
    if (config->rdmacm_enabled) {
        evpl_framework_init(evpl_shared, EVPL_FRAMEWORK_RDMACM, &
                            evpl_framework_rdmacm);
        evpl_protocol_init(evpl_shared, EVPL_DATAGRAM_RDMACM_RC,
                           &evpl_rdmacm_rc_datagram);
        evpl_protocol_init(evpl_shared, EVPL_STREAM_RDMACM_RC,
                           &evpl_rdmacm_rc_stream);
        evpl_protocol_init(evpl_shared, EVPL_DATAGRAM_RDMACM_UD,
                           &evpl_rdmacm_ud_datagram);
    }
#endif /* ifdef HAVE_RDMACM */

#ifdef HAVE_LIBFABRIC
    if (config->libfabric_enabled) {
        evpl_framework_init(evpl_shared, EVPL_FRAMEWORK_LIBFABRIC,
                            &evpl_framework_libfabric);
        evpl_protocol_init(evpl_shared, EVPL_STREAM_LIBFABRIC_MSG,
                           &evpl_libfabric_msg_stream);
        evpl_protocol_init(evpl_shared, EVPL_DATAGRAM_LIBFABRIC_MSG,
                           &evpl_libfabric_msg_datagram);
        evpl_protocol_init(evpl_shared, EVPL_DATAGRAM_LIBFABRIC_RDM,
                           &evpl_libfabric_rdm_datagram);
    }
#endif /* ifdef HAVE_LIBFABRIC */

#ifdef HAVE_VFIO
    if (config->vfio_enabled) {
        evpl_framework_init(evpl_shared, EVPL_FRAMEWORK_VFIO, &
                            evpl_framework_vfio);
        evpl_block_protocol_init(evpl_shared, EVPL_BLOCK_PROTOCOL_VFIO, &
                                 evpl_block_protocol_vfio);
    }
#endif /* ifdef HAVE_VFIO */

#ifdef HAVE_LIBAIO
    if (config->libaio_enabled) {
        evpl_framework_init(evpl_shared, EVPL_FRAMEWORK_LIBAIO, &
                            evpl_framework_libaio);

        evpl_block_protocol_init(evpl_shared, EVPL_BLOCK_PROTOCOL_LIBAIO,
                                 &evpl_block_protocol_libaio);
    }
#endif /* ifdef HAVE_LIBAIO */

#ifdef HAVE_XLIO

    if (config->xlio_enabled) {
        evpl_framework_init(evpl_shared, EVPL_FRAMEWORK_XLIO, &
                            evpl_framework_xlio);
        evpl_protocol_init(evpl_shared, EVPL_STREAM_XLIO_TCP, &evpl_xlio_tcp);
    }

#endif /* ifdef HAVE_XLIO */

#ifdef HAVE_SPDK
    if (config->spdk_enabled) {
        evpl_framework_init(evpl_shared, EVPL_FRAMEWORK_SPDK,
                            &evpl_framework_spdk);

        /* Registered whenever SPDK support is enabled; both fail loudly at
         * open/connect/listen when the evpl is not running under
         * EVPL_CORE_MECH_SPDK, rather than being invisible here. */
        evpl_protocol_init(evpl_shared, EVPL_STREAM_SPDK_TCP,
                           &evpl_spdk_tcp);

        /* io_uring spdk_sock variant; usable when SPDK was built --with-uring
         * and the running kernel supports io_uring. */
        evpl_protocol_init(evpl_shared, EVPL_STREAM_SPDK_TCP_URING,
                           &evpl_spdk_tcp_uring);

        evpl_block_protocol_init(evpl_shared, EVPL_BLOCK_PROTOCOL_SPDK_BDEV,
                                 &evpl_block_protocol_spdk_bdev);
    }
#endif /* ifdef HAVE_SPDK */

} /* evpl_shared_init */

SYMBOL_EXPORT void
evpl_cleanup(void)
{
    struct evpl_endpoint *endpoint;
    unsigned int          i;

    if (!evpl_shared) {
        return;
    }
    evpl_core_abort_if(atomic_load(&evpl_shared->contexts),
                       "evpl_cleanup requires all contexts to be destroyed");

    while (evpl_shared->endpoints) {
        endpoint = evpl_shared->endpoints;
        evpl_endpoint_close(endpoint);
    }

    evpl_allocator_destroy(evpl_shared->allocator);

    /* Destroyed after the allocator so any teardown-time gauge updates
     * still target live instances.  Cascades free of all counters,
     * gauges, series and instances registered on it.
     */
    prometheus_metrics_destroy(evpl_shared->metrics);

    for (i = 0; i < EVPL_NUM_FRAMEWORK; ++i) {
        if (evpl_shared->framework_private[i]) {
            evpl_shared->framework[i]->cleanup(evpl_shared->framework_private[i]
                                               );
        }
    }

#ifdef HAVE_SPDK
    /* After framework cleanup (which still touches SPDK) and once all worker
     * spdk_threads have exited: release the env libevpl owns in managed mode. */
    evpl_spdk_managed_fini();
#endif /* ifdef HAVE_SPDK */

    evpl_numa_config_release(evpl_shared->numa_config);

    evpl_global_config_release(evpl_shared->config);

    evpl_free(evpl_shared);
    evpl_shared = NULL;
} /* evpl_cleanup */

SYMBOL_EXPORT void
evpl_init(struct evpl_global_config *config)
{
    evpl_core_abort_if(evpl_shared, "evpl_init: evpl_shared already initialized");

    evpl_shared_init(config);
    /* A Windows DLL's atexit runs under loader teardown, too late for CNG
     * and RPC. Windows applications must call evpl_cleanup before exiting. */
#ifndef _WIN32
    atexit(evpl_cleanup);
#endif /* ifndef _WIN32 */
} /* evpl_init_auto */

static void
evpl_init_once(void)
{
    if (!evpl_shared) {
        /*
         *  User has not called evpl_init() before evpl_create(),
         * so initialize automatically. Windows callers own final cleanup.
         */

        evpl_shared_init(NULL);
#ifndef _WIN32
        atexit(evpl_cleanup);
#endif /* ifndef _WIN32 */
    }
} /* evpl_init_once */

void
__evpl_init(void)
{
    evpl_once(&evpl_shared_once, evpl_init_once);
} /* __evpl_init */

SYMBOL_EXPORT int
evpl_metrics_scrape(
    char *buffer,
    int   buffer_size)
{
    __evpl_init();

    return prometheus_metrics_scrape(evpl_shared->metrics, buffer, buffer_size);
} /* evpl_metrics_scrape */

/* One series per (metric, label, thread), however many rpc2 contexts the
 * thread runs.  Each context keeps its own instance and the scrape sums the
 * instances of a series, so contexts on one thread can share the series but
 * must not each create it, or the exposition would carry the same label set
 * twice.  The series is refcounted here and destroyed with its last user.
 */
struct evpl_rpc2_series_entry {
    void                          *metric;
    void                          *series;
    int                            is_counter;
    char                           label[16];
    char                           thread[80];
    int                            refcnt;
    struct evpl_rpc2_series_entry *next;
};

static struct evpl_rpc2_series_entry *evpl_rpc2_series_entries;

static void *
evpl_rpc2_series_acquire(
    void       *metric,
    int         is_counter,
    const char *label_name,
    const char *label,
    const char *thread)
{
    struct evpl_rpc2_series_entry *entry;
    void                          *series;

    __evpl_init();

    evpl_mutex_lock(&evpl_shared->lock);

    for (entry = evpl_rpc2_series_entries; entry; entry = entry->next) {
        if (entry->metric == metric && !strcmp(entry->label, label) &&
            !strcmp(entry->thread, thread)) {
            entry->refcnt++;
            series = entry->series;
            evpl_mutex_unlock(&evpl_shared->lock);
            return series;
        }
    }

    entry = evpl_zalloc(sizeof(*entry));

    entry->metric     = metric;
    entry->is_counter = is_counter;
    entry->refcnt     = 1;
    snprintf(entry->label, sizeof(entry->label), "%s", label);
    snprintf(entry->thread, sizeof(entry->thread), "%s", thread);

    if (is_counter) {
        entry->series = prometheus_counter_create_series(
            metric,
            (const char *[]) { label_name, "thread" },
            (const char *[]) { entry->label, entry->thread }, 2);
    } else {
        entry->series = prometheus_gauge_create_series(
            metric,
            (const char *[]) { label_name, "thread" },
            (const char *[]) { entry->label, entry->thread }, 2);
    }

    entry->next              = evpl_rpc2_series_entries;
    evpl_rpc2_series_entries = entry;

    series = entry->series;

    evpl_mutex_unlock(&evpl_shared->lock);

    return series;
} /* evpl_rpc2_series_acquire */

static void
evpl_rpc2_series_release(void *series)
{
    struct evpl_rpc2_series_entry **link, *entry;

    evpl_mutex_lock(&evpl_shared->lock);

    for (link = &evpl_rpc2_series_entries; (entry = *link); link = &entry->next) {
        if (entry->series != series) {
            continue;
        }

        if (--entry->refcnt == 0) {
            *link = entry->next;
            if (entry->is_counter) {
                prometheus_counter_destroy_series(entry->metric, series);
            } else {
                prometheus_gauge_destroy_series(entry->metric, series);
            }
            evpl_free(entry);
        }
        break;
    }

    evpl_mutex_unlock(&evpl_shared->lock);
} /* evpl_rpc2_series_release */

SYMBOL_EXPORT struct prometheus_gauge_series *
evpl_rpc2_queue_depth_create_series(
    const char *role,
    const char *thread)
{
    __evpl_init();

    return evpl_rpc2_series_acquire(evpl_shared->rpc2_queue_depth, 0,
                                    "role", role, thread);
} /* evpl_rpc2_queue_depth_create_series */

SYMBOL_EXPORT void
evpl_rpc2_queue_depth_destroy_series(struct prometheus_gauge_series *series)
{
    evpl_rpc2_series_release(series);
} /* evpl_rpc2_queue_depth_destroy_series */

SYMBOL_EXPORT struct prometheus_counter_series *
evpl_rpc2_requests_create_series(
    const char *role,
    const char *thread)
{
    __evpl_init();

    return evpl_rpc2_series_acquire(evpl_shared->rpc2_requests, 1,
                                    "role", role, thread);
} /* evpl_rpc2_requests_create_series */

SYMBOL_EXPORT void
evpl_rpc2_requests_destroy_series(struct prometheus_counter_series *series)
{
    evpl_rpc2_series_release(series);
} /* evpl_rpc2_requests_destroy_series */

static inline struct evpl_global_config *
evpl_get_config(void)
{
    struct evpl_global_config *config;

    evpl_mutex_lock(&evpl_shared->lock);
    evpl_shared->config->refcnt++;
    config = evpl_shared->config;
    evpl_mutex_unlock(&evpl_shared->lock);

    return config;
} /* evpl_get_config */

static void
evpl_ipc_callback(
    struct evpl          *evpl,
    struct evpl_doorbell *doorbell)
{
    struct evpl_connect_request *request;
    struct evpl_bind            *new_bind;

    (void) doorbell;

    for (;;) {
        evpl_mutex_lock(&evpl->lock);
        request = evpl->connect_requests;
        if (request) {
            DL_DELETE(evpl->connect_requests, request);
        }
        evpl_mutex_unlock(&evpl->lock);
        if (!request) {
            break;
        }

        if (request->binding->enabled) {
            new_bind = evpl_bind_prepare(evpl, request->protocol,
                                         request->local_address, request->remote_address);
            new_bind->listen_id = request->listen_id;
            memcpy(new_bind->label, request->label, sizeof(new_bind->label));
            /* Before any callback, which may close the bind. */
            new_bind->placement_token = request->placement_token;
            request->binding->attach_callback(evpl, new_bind,
                                              &new_bind->notify_callback,
                                              &new_bind->segment_callback,
                                              &new_bind->private_data,
                                              request->binding->private_data);
            request->protocol->attach(evpl, new_bind, request->accepted);
        } else {
            if (request->placement_token) {
                evpl_placement_token_release(request->placement_token);
            }
            evpl_listener_discard(evpl, request->protocol,
                                  request->remote_address, request->accepted);
        }
        evpl_listener_binding_release(request->binding);
        evpl_free(request);
    }

    /* Drain distributed-listen requests posted to this worker. The
     * protocol's listen() runs HERE on the worker thread (its own
     * io_uring ring) so that things like ZCRX ifq registration happen
     * on the ring that will also do the recvs. The originating listener
     * thread is waiting on lreq->cond and will only return from its
     * listen_distributed call once we signal each one.
     */
    for (;;) {
        struct evpl_listen_distributed_request *lreq;
        struct evpl_protocol                   *proto;
        struct evpl_bind                       *bind;
        int                                     status;

        evpl_mutex_lock(&evpl->lock);
        lreq = evpl->listen_distributed_requests;
        if (lreq) {
            DL_DELETE(evpl->listen_distributed_requests, lreq);
        }
        evpl_mutex_unlock(&evpl->lock);
        if (!lreq) {
            break;
        }

        proto = evpl_shared->protocol[lreq->protocol_id];

        /* Make the assigned rxq visible to framework->create(), which
         * runs from evpl_bind_prepare() below if io_uring isn't yet
         * attached to this evpl.
         */
        evpl->zcrx_rxq_override = lreq->rxq;

        bind = evpl_bind_prepare(evpl, proto, lreq->address, NULL);

        evpl_core_abort_if(!bind->protocol->listen,
                           "listen_distributed_request: protocol has no listen");

        /* Accept callback runs on THIS worker thread (no cross-thread
         * handoff). It invokes the user-provided attach_callback
         * directly from the listener_binding the worker registered.
         */
        bind->accept_callback = evpl_listener_accept_local;
        bind->private_data    = lreq->listener_binding;

        status = bind->protocol->listen(evpl, bind);

        if (status) {
            evpl_bind_abort(evpl, bind);
        }

        /* Once listen has returned and the multishot-accept SQE is
         * deferred for submission, the override is no longer needed.
         */
        evpl->zcrx_rxq_override = 0;

        evpl_mutex_lock(&lreq->lock);
        lreq->status   = status;
        lreq->complete = 1;
        evpl_cond_signal(&lreq->cond);
        evpl_mutex_unlock(&lreq->lock);
    }

} /* evpl_stop_callback */

SYMBOL_EXPORT struct evpl *
evpl_create(struct evpl_thread_config *config)
{
    struct evpl *evpl;

    __evpl_init();

    evpl = evpl_zalloc(sizeof(*evpl));

    evpl_mutex_init(&evpl->lock, NULL);

    evpl->poll     = evpl_calloc(256, sizeof(struct evpl_poll *));
    evpl->max_poll = 256;

    evpl->active_events     = evpl_calloc(256, sizeof(struct evpl_event *));
    evpl->max_active_events = 256;

    evpl->active_deferrals = evpl_calloc(256, sizeof(struct
                                                     evpl_deferral *));
    evpl->max_active_deferrals = 256;

    evpl->max_timers = 256;
    evpl->num_timers = 0;
    evpl->timers     = evpl_calloc(evpl->max_timers, sizeof(struct evpl_timer *));

    if (config) {
        evpl->config = *config;
        evpl_thread_config_release(config);
    } else {
        evpl->config = evpl_shared->config->thread_default;
    }

    if (evpl->config.core_mech == EVPL_CORE_MECH_INHERIT) {
        evpl->config.core_mech = evpl_shared->config->core_mech;
    }
    evpl->identity.pool_index = -1;
    snprintf(evpl->identity.name, sizeof(evpl->identity.name), "%s", evpl->config.name);
    snprintf(evpl->identity.executor, sizeof(evpl->identity.executor), "%s",
             evpl->config.core_mech == EVPL_CORE_MECH_SPDK ? "spdk" : "native");
    evpl_check_core_mech(evpl->config.core_mech);
    atomic_fetch_add(&evpl_shared->contexts, 1);

    /* Precompute the poll-mode spin grace period in ticks so the event loop
     * compares it without converting on every iteration. */
    evpl->spin_ticks = evpl_ns_to_ticks(evpl->config.spin_ns);

    /* Start the spin grace period now rather than at the epoch.  Left at zero
     * the loop measures inactivity from process init, so a thread created
     * more than spin_ns after that never enters poll mode at all until
     * something calls evpl_activity() -- which makes poll_mode a setting that
     * silently does nothing on any thread but the first. */
    evpl->last_activity_ticks = evpl_now_ticks();
#ifdef HAVE_SPDK
    /* Lazy attach: the first SPDK-mode evpl_create is the earliest point the
     * guest-mode contract guarantees a live host env.  Attaching registers
     * every existing slab with spdk_mem_register (and future slabs register
     * as they are built), making evpl buffers DMA-safe for host SPDK I/O. */
    if (evpl->config.core_mech == EVPL_CORE_MECH_SPDK &&
        evpl_shared->framework[EVPL_FRAMEWORK_SPDK]) {
        evpl_attach_framework_shared(EVPL_FRAMEWORK_SPDK);
    }
#endif /* ifdef HAVE_SPDK */

    evpl_core_init(&evpl->core, 64);

    evpl->running = 1;

    evpl_add_doorbell(evpl, &evpl->run_doorbell, evpl_ipc_callback);

    return evpl;
} /* evpl_init */

SYMBOL_EXPORT FORCE_INLINE int
evpl_continue(struct evpl *evpl)
{
    struct evpl_event    *event;
    struct evpl_bind     *bind;
    struct evpl_deferral *deferral;
    struct evpl_poll     *poll;
    struct evpl_timer    *timer;
    int                   i, n;
    int                   msecs = evpl->config.wait_ms;
    int                   work  = 0;
    uint64_t              elapsed;
    int64_t               remain;
    uint64_t              now_ticks;
    uint64_t              poll_activity;

    if (evpl->poll_mode && evpl->poll_iterations < evpl->config.poll_iterations) {

        poll_activity = evpl->activity;

        for (i = 0; i < evpl->num_poll; ++i) {
            poll = evpl->poll[i];
            if (poll->callback) {
                poll->callback(evpl, poll->private_data);
            }
        }

        if (evpl->core.ops->dispatch) {
            for (i = 0; i < evpl->num_poll; ++i) {
                poll = evpl->poll[i];
                if (poll->prepare_callback) {
                    poll->prepare_callback(evpl, poll->private_data);
                }
            }
            if (evpl->loop_hooks.pre_wait) {
                evpl->loop_hooks.pre_wait(evpl, evpl->loop_hooks.private_data);
            }
            n = evpl_core_wait(&evpl->core, 0);
            if (n > 0) {
                work += n;
            }
            if (evpl->loop_hooks.post_wait) {
                evpl->loop_hooks.post_wait(evpl, evpl->loop_hooks.private_data);
            }
        }
        evpl->poll_iterations++;

        work += (int) (evpl->activity - poll_activity);

    } else {

        now_ticks = evpl_now_ticks();

        if (evpl->num_timers) {

            do {
                timer = evpl->timers[0];

                remain = (int64_t) (timer->deadline - now_ticks);

                if (remain > 0) {
                    /* Timer not yet due; convert the remaining ticks to the
                     * millisecond wait only here, off the busy path.
                     *
                     * The break is unconditional: the timers are a min-heap,
                     * so the head not being due means none of them is, and
                     * falling through would fire a timer before its deadline.
                     * Only the wait is conditional -- a caller that asked for
                     * a shorter wait_ms than this timer's remaining time
                     * still gets the shorter wait, and the timer fires on a
                     * later pass once it is genuinely due. */
                    remain = (int64_t) (evpl_ticks_to_ns((uint64_t) remain) / 1000000);

                    if (remain < msecs || msecs == -1) {
                        msecs = remain;
                    }

                    break;
                }

                if (timer->oneshot) {
                    /* Remove before the callback: a one-shot fires once and
                     * the callback is permitted to free or re-arm the timer. */
                    evpl_pop_timer(evpl);
                    timer->callback(evpl, timer);
                } else {
                    timer->callback(evpl, timer);
                    evpl_pop_timer(evpl);
                    evpl_timer_insert(evpl, timer);
                }

                work++;

            } while (evpl->num_timers &&
                     (!(evpl->core.ops->flags & EVPL_CORE_OPS_EXTERNAL_LOOP) || work < 256));
        }

        if (evpl->config.poll_mode && evpl->num_poll) {

            if (evpl->activity != evpl->last_activity) {
                evpl->last_activity       = evpl->activity;
                evpl->last_activity_ticks = now_ticks;
                elapsed                   = 0;
            } else {
                elapsed = now_ticks - evpl->last_activity_ticks;
            }
        } else {
            elapsed = 0;
        }

        if (!evpl->force_poll_mode && !evpl->poll_pin_count &&
            elapsed > evpl->spin_ticks) {
            if (evpl->poll_mode) {
                for (i = 0; i < evpl->num_poll; ++i) {
                    poll = evpl->poll[i];
                    if (poll->exit_callback) {
                        poll->exit_callback(evpl, poll->private_data);
                    }
                }

                evpl->poll_mode = 0;
            }
        } else {

            if (evpl->config.poll_mode && evpl->num_poll && !evpl->poll_mode) {
                for (i = 0; i < evpl->num_poll; ++i) {
                    poll = evpl->poll[i];
                    if (poll->enter_callback) {
                        poll->enter_callback(evpl, poll->private_data);
                    }
                }

                evpl->poll_mode       = 1;
                evpl->poll_iterations = 0;
            }
        }

        if (evpl->poll_mode || (evpl->config.poll_mode && evpl->activity != evpl->last_activity) ||
            evpl->num_active_events || evpl->num_active_deferrals) {
            msecs = 0;
        }

        /* A completion callback can retire another bind after its place in
         * this dispatch's close sweep. Do not block before the next sweep;
         * binds still waiting on kernel operations do not force a busy loop. */
        DL_FOREACH(evpl->pending_close_binds, bind)
        {
            if (!bind->outstanding && !(bind->flags & EVPL_BIND_CLOSE_DEFERRED)) {
                msecs = 0;
                break;
            }
        }

        /* On the virtual clock, nothing but the application moves time, so a
         * wait for a deadline would be a wait for something that cannot
         * happen while we are in it.  Poll instead and let the caller decide
         * when to advance. */
        if (unlikely(evpl_shared->virtual_clock)) {
            msecs = 0;
        }

        /* Arm framework wakeups before every kernel wait, including zero
         * timeout waits that consume a previous wakeup.  Run every callback
         * even if an earlier one vetoes sleep, before application wait hooks. */
        for (i = 0; i < evpl->num_poll; ++i) {
            poll = evpl->poll[i];
            if (poll->prepare_callback &&
                poll->prepare_callback(evpl, poll->private_data)) {
                msecs = 0;
            }
        }
        if (evpl->num_active_events || evpl->num_active_deferrals) {
            msecs = 0;
        }

        if (evpl->loop_hooks.pre_wait) {
            evpl->loop_hooks.pre_wait(evpl, evpl->loop_hooks.private_data);
        }

        n = evpl_core_wait(&evpl->core, msecs);
        if (n > 0) {
            work += n;
        }

        if (evpl->loop_hooks.post_wait) {
            evpl->loop_hooks.post_wait(evpl, evpl->loop_hooks.private_data);
        }

        evpl->poll_iterations = 0;
    } /* evpl_continue */

    if (evpl->core.ops->dispatch) {
        evpl->core.ops->dispatch(&evpl->core);
    }

    for (i = 0; i < evpl->num_active_events;) {
        event = evpl->active_events[i];

        /* Vacated by evpl_remove_event() -- either earlier in this pass, or
         * from a callback this loop has just made.  Compacting happens here
         * rather than there because this is the one place that knows where the
         * cursor is. */
        if (unlikely(!event)) {
            if (i + 1 < evpl->num_active_events) {
                evpl->active_events[i] =
                    evpl->active_events[evpl->num_active_events - 1];
            }
            --evpl->num_active_events;
            continue;
        }

        /*
         * A callback is allowed to remove the very event being dispatched, and
         * to free whatever that event is embedded in along with it.
         * evpl_remove_event() vacates the slot, so a slot that no longer holds
         * this event means `event` is gone and must not be touched again --
         * including by the next readiness test.  Hence the check after every
         * callback rather than once at the end.
         */
        if ((event->flags & EVPL_READ_READY) == EVPL_READ_READY) {
            event->read_callback(evpl, event);
            work++;
            if (unlikely(evpl->active_events[i] != event)) {
                continue;
            }
        }

        if ((event->flags & EVPL_WRITE_READY) ==
            EVPL_WRITE_READY) {
            event->write_callback(evpl, event);
            work++;
            if (unlikely(evpl->active_events[i] != event)) {
                continue;
            }
        }

        if ((event->flags & EVPL_ERROR) == EVPL_ERROR) {
            event->error_callback(evpl, event);
            work++;
            if (unlikely(evpl->active_events[i] != event)) {
                continue;
            }
        }

        if ((event->flags & EVPL_READ_READY) != EVPL_READ_READY &&
            (event->flags & EVPL_WRITE_READY) != EVPL_WRITE_READY) {

            event->flags &= ~EVPL_ACTIVE;

            if (i + 1 < evpl->num_active_events) {
                evpl->active_events[i] =
                    evpl->active_events[evpl->num_active_events - 1];
            }
            --evpl->num_active_events;
        } else {
            i++;
        }
    }

    int deferral_budget = (evpl->core.ops->flags & EVPL_CORE_OPS_EXTERNAL_LOOP) ?
        256 : INT_MAX;
    while (evpl->num_active_deferrals && deferral_budget--) {
        deferral = evpl->active_deferrals[0];
        --evpl->num_active_deferrals;
        if (evpl->num_active_deferrals > 0) {
            evpl->active_deferrals[0] =
                evpl->active_deferrals[evpl->num_active_deferrals];
        }

        deferral->armed = 0;

        deferral->callback(evpl, deferral->private_data);

        work++;
    }

    /* Backends unregister readiness before closing, and retain every live
     * asynchronous operation. Reclamation therefore needs no empty poll batch. */
    {
        struct evpl_bind *next;
        bind = evpl->pending_close_binds;
        while (bind) {
            next = bind->next;
            if (!bind->outstanding && !(bind->flags & EVPL_BIND_CLOSE_DEFERRED)) {
                bind->protocol->close(evpl, bind);
                evpl_bind_destroy(evpl, bind);
            }
            bind = next;
        }
    }

    if (evpl->loop_hooks.iteration_end) {
        evpl->loop_hooks.iteration_end(evpl, evpl->loop_hooks.private_data);
    }

    return work;
} /* evpl_continue */

SYMBOL_EXPORT void
evpl_virtual_clock_advance(uint64_t ns)
{
    evpl_core_abort_if(!evpl_shared,
                       "evpl_virtual_clock_advance: evpl is not initialized");
    evpl_core_abort_if(!evpl_shared->virtual_clock,
                       "evpl_virtual_clock_advance: this process is not on the "
                       "virtual clock; enable it with "
                       "evpl_global_config_set_virtual_clock() before evpl_init()");

    evpl_shared->virtual_ticks += ns;
} /* evpl_virtual_clock_advance */

SYMBOL_EXPORT uint64_t
evpl_virtual_clock_now(void)
{
    evpl_core_abort_if(!evpl_shared,
                       "evpl_virtual_clock_now: evpl is not initialized");
    evpl_core_abort_if(!evpl_shared->virtual_clock,
                       "evpl_virtual_clock_now: this process is not on the "
                       "virtual clock");

    return evpl_shared->virtual_ticks;
} /* evpl_virtual_clock_now */

SYMBOL_EXPORT void
evpl_get_hf_monotonic_time(
    struct evpl     *evpl,
    struct timespec *ts)
{
    (void) evpl;

    /* Back the high-frequency clock with the shared stopwatch: absolute
     * monotonic time = wall-clock anchor + elapsed ticks since the base
     * stopwatch was started at init. Falls back to clock_gettime when the
     * stopwatch could not use the TSC or hf_time_mode is disabled.
     */
    if (evpl_shared->config->hf_time_mode > 0 &&
        evpl_shared->hf_stopwatch.use_tsc) {
        uint64_t delta_ns = stopwatch_elapsed_ns(&evpl_shared->hf_stopwatch,
                                                 &evpl_shared->hf_base_sw);

        uint64_t nsec = evpl_shared->hf_base_time.tv_nsec + (delta_ns % NS_PER_S);

        ts->tv_sec = evpl_shared->hf_base_time.tv_sec + (delta_ns / NS_PER_S);

        if (nsec >= NS_PER_S) {
            ts->tv_sec++;
            nsec -= NS_PER_S;
        }

        ts->tv_nsec = nsec;
    } else {
        evpl_clock_gettime(CLOCK_MONOTONIC, ts);
    }
} /* evpl_get_hf_monotonic_time */


SYMBOL_EXPORT void
evpl_run(struct evpl *evpl)
{
    evpl_core_abort_if(evpl->core.ops->flags & EVPL_CORE_OPS_EXTERNAL_LOOP,
                       "evpl_run: core mechanism '%s' is pumped by an external "
                       "loop; evpl_run() must not be called",
                       evpl->core.ops->name);

    while (evpl->running) {
        evpl_continue(evpl);
    }
} /* evpl_run */

SYMBOL_EXPORT void
evpl_set_loop_hooks(
    struct evpl                  *evpl,
    const struct evpl_loop_hooks *hooks)
{
    if (hooks) {
        evpl->loop_hooks = *hooks;
    } else {
        memset(&evpl->loop_hooks, 0, sizeof(evpl->loop_hooks));
    }
} /* evpl_set_loop_hooks */

SYMBOL_EXPORT void
evpl_stop(struct evpl *evpl)
{
    evpl_core_abort_if(evpl->core.ops->flags & EVPL_CORE_OPS_EXTERNAL_LOOP,
                       "evpl_stop: externally driven loop cannot be stopped");
    evpl->running = 0;
    evpl_ring_doorbell(&evpl->run_doorbell);
} /* evpl_stop */

/*
 * Wake this evpl so its next pump re-evaluates pending work.  Required when
 * code sharing the thread outside of an evpl callback (e.g. another SPDK
 * poller on the same spdk_thread) mutates evpl state such as queuing a send:
 * under an external-loop mechanism the host loop may otherwise sleep without
 * knowing the evpl has work.  Safe from any thread; idempotent.
 */
void
evpl_external_wake(struct evpl *evpl)
{
#ifdef HAVE_SPDK
    if (evpl->config.core_mech == EVPL_CORE_MECH_SPDK &&
        evpl->core.u.spdk.interrupt_mode && !evpl->core.u.spdk.in_pump) {
        evpl_kick(evpl);
    }
#endif /* ifdef HAVE_SPDK */
} /* evpl_external_wake */

SYMBOL_EXPORT void
evpl_kick(struct evpl *evpl)
{
    evpl_ring_doorbell(&evpl->run_doorbell);
} /* evpl_kick */


void
evpl_close_all_binds(struct evpl *evpl)
{
    struct evpl_bind *bind;

    /* Push any open binds into pending close state */
    DL_FOREACH(evpl->binds, bind)
    {
        evpl_close(evpl, bind);
    }
} /* evpl_close_all_binds */

int
evpl_has_pending_binds(struct evpl *evpl)
{
    return evpl->binds != NULL || evpl->pending_close_binds != NULL;
} /* evpl_has_pending_binds */

void
evpl_destroy_close_bind(struct evpl *evpl)
{
    evpl_close_all_binds(evpl);

    /* Pump events until we have no pending close binds */
    while (evpl_has_pending_binds(evpl) || evpl->block_pending ||
           evpl->num_active_deferrals) {
        evpl_continue(evpl);
    }

} /* evpl_destroy_close_bind */

SYMBOL_EXPORT void
evpl_destroy_async(
    struct evpl      *evpl,
    evpl_completion_t callback,
    void             *private_data)
{
#ifdef HAVE_SPDK
    if (evpl->config.core_mech == EVPL_CORE_MECH_SPDK) {
        evpl_core_abort_if(evpl_current_spdk_thread() != evpl->core.u.spdk.thread ||
                           evpl->destroying, "destroy must be requested once on the owner thread");
        while (evpl->listener_bindings) {
            evpl_listener_detach(evpl, evpl->listener_bindings);
        }
        evpl_ipc_callback(evpl, NULL);
        evpl_spdk_destroy_async(evpl, callback, private_data);
        return;
    }
#endif /* ifdef HAVE_SPDK */
    evpl_destroy(evpl);
    if (callback) {
        callback(private_data);
    }
} /* evpl_destroy_async */

SYMBOL_EXPORT void
evpl_destroy(struct evpl *evpl)
{
    struct evpl_framework *framework;
    struct evpl_bind      *bind;
    struct evpl_buffer    *buffer;
    int                    i;

#ifdef HAVE_SPDK
    if (evpl->config.core_mech == EVPL_CORE_MECH_SPDK) {
        evpl_core_abort_if(evpl_current_spdk_thread() != evpl->core.u.spdk.thread ||
                           evpl->core.u.spdk.in_pump ||
                           evpl_has_pending_binds(evpl) || evpl->block_pending ||
                           evpl->num_active_deferrals,
                           "use evpl_destroy_async for a live SPDK context");
    }
#endif /* ifdef HAVE_SPDK */
    while (evpl->listener_bindings) {
        evpl_listener_detach(evpl, evpl->listener_bindings);
    }
    evpl_ipc_callback(evpl, NULL);
    evpl_destroy_close_bind(evpl);

    while (evpl->free_binds) {
        bind = evpl->free_binds;
        DL_DELETE(evpl->free_binds, bind);

        evpl_iovec_ring_free(&bind->iovec_send);
        evpl_iovec_ring_free(&bind->iovec_recv);
        evpl_iovec_ring_free(&bind->iovec_rdma_read);
        evpl_iovec_ring_free(&bind->iovec_send_framed);
        evpl_dgram_ring_free(&bind->dgram_read);
        evpl_dgram_ring_free(&bind->dgram_send);
        evpl_free(bind);
    }

    for (i = 0; i < EVPL_NUM_FRAMEWORK; ++i) {
        framework = evpl_shared->framework[i];

        if (!framework || !framework->destroy || !evpl->framework_private[i]) {
            continue;
        }

        framework->destroy(evpl, evpl->framework_private[i]);
    }

    if (evpl->current_buffer) {
        evpl_buffer_release(evpl, evpl->current_buffer);
    }

    if (evpl->shared_buffer) {
        evpl_buffer_release(evpl, evpl->shared_buffer);
    }

    if (evpl->datagram_buffer) {
        evpl_buffer_release(evpl, evpl->datagram_buffer);
    }

    /* Return all thread-local free buffers to the global allocator */
    while (evpl->free_local_buffers) {
        buffer = evpl->free_local_buffers;
        LL_DELETE(evpl->free_local_buffers, buffer);
        evpl_allocator_free(evpl_shared->allocator, buffer);
    }

    if (evpl->free_shared_buffers) {
        evpl_allocator_free_list(evpl_shared->allocator,
                                 evpl->free_shared_buffers,
                                 evpl->free_shared_buffers_tail,
                                 evpl->free_shared_buffer_count);
        evpl->free_shared_buffers          = NULL;
        evpl->free_shared_buffers_tail     = NULL;
        evpl->free_shared_buffers_low_prev = NULL;
        evpl->free_shared_buffers_low_head = NULL;
        evpl->free_shared_buffer_count     = 0;
    }

    evpl_doorbell_destroy_all(evpl);

    evpl_core_destroy(&evpl->core);


    evpl_free(evpl->active_events);
    evpl_free(evpl->active_deferrals);
    evpl_free(evpl->timers);

    for (i = 0; i < evpl->max_poll; ++i) {
        evpl_free(evpl->poll[i]);
    }
    evpl_free(evpl->poll);

    atomic_fetch_sub(&evpl_shared->contexts, 1);
    evpl_free(evpl);
} /* evpl_destroy */

void
evpl_attach_framework(
    struct evpl           *evpl,
    enum evpl_framework_id framework_id)
{
    struct evpl_framework *framework = evpl_shared->framework[framework_id];

    evpl_attach_framework_shared(framework_id);

    if (evpl_shared->framework_private[framework->id] && !evpl->framework_private[framework->id]) {
        evpl->framework_private[framework->id] =
            framework->create(evpl, evpl_shared->framework_private[framework->id
                              ]);
    }
} /* evpl_attach_framework */

void *
evpl_framework_private(
    struct evpl *evpl,
    int          id)
{
    return evpl->framework_private[id];
} /* evpl_framework_private */

void
evpl_add_event_flags(
    struct evpl                *evpl,
    struct evpl_event          *event,
    int                         fd,
    unsigned int                flags,
    evpl_event_read_callback_t  read_callback,
    evpl_event_write_callback_t write_callback,
    evpl_event_error_callback_t error_callback)
{
    event->owner          = evpl;
    event->fd             = fd;
    event->flags          = flags;
    event->read_callback  = read_callback;
    event->write_callback = write_callback;
    event->error_callback = error_callback;

    evpl_core_add(&evpl->core, event);

    evpl->num_events++;
} /* evpl_add_event_flags */

void
evpl_add_event(
    struct evpl                *evpl,
    struct evpl_event          *event,
    int                         fd,
    evpl_event_read_callback_t  read_callback,
    evpl_event_write_callback_t write_callback,
    evpl_event_error_callback_t error_callback)
{
    evpl_add_event_flags(evpl, event, fd, 0, read_callback, write_callback, error_callback);
} /* evpl_add_event */

void
evpl_event_update_callbacks(
    struct evpl                *evpl,
    struct evpl_event          *event,
    evpl_event_read_callback_t  read_callback,
    evpl_event_write_callback_t write_callback,
    evpl_event_error_callback_t error_callback)
{
    int changed = !!event->read_callback != !!read_callback ||
        !!event->write_callback != !!write_callback;

    if (changed) {
        evpl_core_remove(&evpl->core, event);
    }
    event->read_callback  = read_callback;
    event->write_callback = write_callback;
    event->error_callback = error_callback;
    if (changed) {
        evpl_core_add(&evpl->core, event);
    }
} /* evpl_event_update_callbacks */
void
evpl_remove_event(
    struct evpl       *evpl,
    struct evpl_event *event)
{
    int i;

    evpl_core_assert(evpl == event->owner);

    /*
     * Drop any reference the dispatch loop still holds.  An event that became
     * active earlier in this same evpl_continue() pass is still listed in
     * active_events, and the loop dereferences it again once the callbacks
     * return -- harmless while every event lives in storage the library
     * recycles rather than frees (a bind's private area, which goes on a
     * freelist), but a use-after-free for anything else.  That includes a
     * caller-allocated doorbell retired through the public
     * evpl_remove_doorbell(), where the caller reasonably expects the struct to
     * be theirs again afterwards.
     *
     * The slot is nulled rather than compacted away.  The loop vacates a slot
     * by swapping its last entry down into it without advancing the cursor, so
     * shifting anything from above the cursor to below it here would make the
     * loop skip that entry -- and a skipped entry keeps EVPL_ACTIVE set, which
     * stops evpl_event_mark_readable() and friends from ever queueing it
     * again.  A NULL is index-stable; the loop compacts it away at its own
     * cursor.
     */
    if (event->flags & EVPL_ACTIVE) {
        for (i = 0; i < evpl->num_active_events; ++i) {
            if (evpl->active_events[i] == event) {
                evpl->active_events[i] = NULL;
            }
        }

        event->flags &= ~EVPL_ACTIVE;
    }

    evpl_core_remove(&evpl->core, event);
    evpl->num_events--;
} /* evpl_remove_event */

SYMBOL_EXPORT int
evpl_protocol_lookup(
    enum evpl_protocol_id *id,
    const char            *name)
{
    struct evpl_protocol *proto;
    int                   i;

    evpl_init_once();

    for (i = 0; i < EVPL_NUM_PROTO; ++i) {
        proto = evpl_shared->protocol[i];

        if (proto && strcmp(proto->name, name) == 0) {
            *id = proto->id;
            return 0;
        }
    }

    return -1;
} /* evpl_protocol_lookup */

SYMBOL_EXPORT uint64_t
evpl_get_slab_size(void)
{
    __evpl_init();
    return evpl_shared->config->slab_size;
} /* evpl_get_slab_size */

SYMBOL_EXPORT void *
evpl_slab_alloc(void **slab_private)
{
    __evpl_init();

    return evpl_allocator_alloc_slab(evpl_shared->allocator, slab_private);
}      /* evpl_slab_alloc */
