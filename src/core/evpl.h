// SPDX-FileCopyrightText: 2024 - 2025 Ben Jarvis
//
// SPDX-License-Identifier: LGPL-2.1-only

#pragma once
#include <stdint.h>
#include <stddef.h>
#include "evpl/evpl_platform.h"

#define EVPL_INTERNAL 1
#include "event.h"
#include "doorbell.h"
#include "evpl/evpl.h"


#include "core/core.h"
#include "core/netns.h"

struct evpl_thread_config {
    unsigned int core_mech;
    int          poll_mode;
    int          poll_iterations;
    unsigned int spin_ns;
    int          wait_ms;
    char         name[32];
    char         spdk_cpumask[40];
};

/* Whether a thread created with this config (NULL for the defaults) runs as
 * an spdk_thread rather than a native thread. */
int evpl_thread_config_is_spdk(
    const struct evpl_thread_config *config);

/*
 * Headroom an RPC2 message must leave inside one iovec buffer: the RPC and
 * record-marking headers, the GSS credential and verifier, and the framing a
 * krb5p seal adds around the plaintext.  Proportional below 256 KiB so that a
 * deliberately tiny buffer -- the core conformance test uses 32 KiB to force
 * multi-iovec paths -- yields a sane ceiling rather than underflowing.
 */
#define EVPL_MESSAGE_BUFFER_MARGIN(bufsz) \
        ((bufsz) >= (256U * 1024U) ? (64U * 1024U) : ((bufsz) / 4U))

#define EVPL_DEFAULT_RPC2_MAX_MESSAGE_SIZE(bufsz) ((bufsz) - EVPL_MESSAGE_BUFFER_MARGIN(bufsz))

/*
 * Read the configured RPC2 message ceiling.
 *
 * rpc2 builds as its own shared object and so cannot reach the evpl_shared
 * global directly; this is the exported accessor it uses.  Internal rather
 * than public API: the value is set through
 * evpl_global_config_set_rpc2_max_message_size() like every other knob.
 */
EVPL_API unsigned int
evpl_config_rpc2_max_message_size(
    void);

struct evpl_global_config {

    struct evpl_thread_config thread_default;

    unsigned int              core_mech;

    unsigned int              hf_time_mode;
    unsigned int              virtual_clock;
    unsigned int              max_pending;
    unsigned int              max_poll_fd;
    unsigned int              max_num_iovec;
    unsigned int              buffer_size;
    unsigned int              huge_pages;
    uint64_t                  huge_page_size;
    uint64_t                  slab_size;
    unsigned int              page_size;
    unsigned int              max_datagram_size;
    unsigned int              max_datagram_batch;
    unsigned int              refcnt;
    unsigned int              iovec_ring_size;
    unsigned int              rdma_request_ring_size;
    unsigned int              dgram_ring_size;
    unsigned int              resolve_timeout_ms;
    /* Bounds the SYN wait of an evpl_connect on the kernel socket TCP
    * transport; 0 leaves the kernel's own retry schedule in place. */
    unsigned int              tcp_connect_timeout_ms;

    unsigned int              io_uring_enabled;
    unsigned int              io_uring_entries;
    unsigned int              io_uring_sqpoll;
    unsigned int              io_uring_zerocopy_rx;
    char                     *io_uring_zcrx_interface;
    unsigned int              io_uring_zcrx_rxq;
    unsigned int              io_uring_zcrx_rxq_count;
    unsigned int              io_uring_zcrx_ifq_count;
    unsigned int              xlio_socket_buffer_size;
    size_t                    io_uring_zcrx_area_size;
    unsigned int              io_uring_zcrx_rq_entries;
    unsigned int              io_uring_zcrx_rx_buf_len;
    unsigned int              io_uring_zcrx_area_import;
    unsigned int              io_uring_registered_buffers;
    unsigned int              io_uring_registered_files;
    unsigned int              io_uring_send_zc;
    /* Sends of at least this many bytes use zero-copy (when send_zc is
     * enabled); smaller sends fall back to a copying send, whose lower
     * per-op overhead wins below the crossover. 0 = always zero-copy. */
    unsigned int              io_uring_send_zc_threshold;
    unsigned int              io_uring_recv_bundle;

    unsigned int              rdmacm_enabled;
    unsigned int              rdmacm_tos;
    unsigned int              rdmacm_max_sge;
    unsigned int              rdmacm_cq_size;
    unsigned int              rdmacm_sq_size;
    /* Max sends posted to a QP per flush call; the flush yields (holding poll
     * mode via evpl_activity) and posts the next batch on the next poll
     * iteration instead of draining the whole ring in one pass. 0 = unbounded. */
    unsigned int              rdmacm_flush_batch;
    unsigned int              rdmacm_datagram_size_override;
    unsigned int              rdmacm_srq_size;
    unsigned int              rdmacm_srq_min;
    unsigned int              rdmacm_max_inline;
    unsigned int              rdmacm_srq_batch;
    unsigned int              rdmacm_srq_prefill;
    unsigned int              rdmacm_retry_count;
    unsigned int              rdmacm_rnr_retry_count;

    unsigned int              xlio_enabled;

    unsigned int              libfabric_enabled;
    unsigned int              libfabric_srq_enabled;
    char                     *libfabric_provider;
    unsigned int              libfabric_cq_size;
    unsigned int              libfabric_tx_size;
    unsigned int              libfabric_rq_size;
    unsigned int              libfabric_rq_batch;
    unsigned int              libfabric_inject_max;
    unsigned int              libfabric_datagram_size_override;
    /* externally provided libfabric objects (see evpl/evpl_libfabric.h);
     * opaque here so this header carries no libfabric dependency */
    void                     *libfabric_external_fabric;
    void                     *libfabric_external_domain;
    const void               *libfabric_external_info;

    unsigned int              vfio_enabled;
    unsigned int              vfio_sgl_enabled;

    unsigned int              libaio_enabled;
    unsigned int              libaio_max_pending;

    unsigned int              pread_enabled;
    unsigned int              spdk_enabled;
    unsigned int              spdk_managed;

    /* spdk_sock implementation name for STREAM_SPDK_TCP ("posix", "uring",
     * ...); NULL selects SPDK's default implementation. */
    char                     *spdk_sock_impl;

    /* Native page alignment also satisfies supported SPDK releases. */
    unsigned int              slab_alignment;

    unsigned int              preallocate_slabs;
    unsigned int              preallocate_threads;

    unsigned int              rpc2_max_message_size;

    char                     *tls_cert_file;
    char                     *tls_key_file;
    char                     *tls_ca_file;
    char                     *tls_cipher_list;
    int                       tls_verify_peer;
    int                       tls_ktls_enabled;

    unsigned int              http_max_header_size;
};

/* Read the configured HTTP header block limit from the live global config.
 * Exported so the http module (a separate library that cannot see the
 * hidden evpl_shared symbol) can fetch it at agent init. */
EVPL_API unsigned int
evpl_global_config_get_http_max_header_size(
    void);

typedef void (*evpl_accept_callback_t)(
    struct evpl         *evpl,
    struct evpl_bind    *bind,
    struct evpl_address *remote_addr,
    void                *accepted,
    void                *private_data);

struct evpl {
    struct evpl_core              core;           /* must be first */

    struct evpl_thread_identity   identity;
    uint64_t                      next_bind_serial;
    uint64_t                      poll_iters;

    uint64_t                      last_activity_ticks;
    uint64_t                      spin_ticks;
    uint64_t                      activity;
    uint64_t                      last_activity;
    uint64_t                      poll_iterations;

    struct evpl_poll            **poll;     /* slots never move: each is a handle */
    int                           num_poll;
    int                           max_poll;

    struct evpl_doorbell          run_doorbell;
    atomic_int                    running;

    evpl_mutex_t                  lock;
    struct evpl_connect_request  *connect_requests;
    struct evpl_listen_distributed_request
                                 *listen_distributed_requests;

    /* Per-evpl override consumed by framework->create() for protocols
     * that distribute listen across workers. io_uring's create reads
     * this to know which rxq to register its ZCRX ifq on for THIS
     * worker. 0 (default) means "no override / not assigned". The
     * listener-thread side of listen_distributed sets this on the
     * target worker's evpl just before posting the listen request.
     */
    unsigned int                  zcrx_rxq_override;

    struct evpl_event           **active_events;
    int                           num_active_events;
    int                           max_active_events;
    int                           num_events;
    int                           num_enabled_events;
    int                           poll_mode;
    int                           force_poll_mode;
    int                           poll_pin_count;

    struct evpl_doorbell_sender  *doorbells;


    struct evpl_timer           **timers;
    int                           num_timers;
    int                           max_timers;

    struct evpl_deferral        **active_deferrals;
    int                           num_active_deferrals;
    int                           max_active_deferrals;

    struct evpl_buffer           *current_buffer;
    struct evpl_buffer           *shared_buffer;
    struct evpl_buffer           *datagram_buffer;
    struct evpl_buffer           *free_local_buffers;
    struct evpl_buffer           *free_shared_buffers;
    struct evpl_buffer           *free_shared_buffers_tail;
    struct evpl_buffer           *free_shared_buffers_low_prev;
    struct evpl_buffer           *free_shared_buffers_low_head;
    int                           free_shared_buffer_count;
    struct evpl_bind             *free_binds;
    struct evpl_bind             *binds;
    struct evpl_bind             *pending_close_binds;

    struct evpl_listener_binding *listener_bindings;

    struct evpl_thread_config     config;

    struct evpl_loop_hooks        loop_hooks;
    uint64_t                      block_pending;
    unsigned int                  destroying;


    void                         *protocol_private[EVPL_NUM_PROTO];
    void                         *framework_private[EVPL_NUM_FRAMEWORK];
};

struct evpl_listen_request {
    enum evpl_protocol_id       protocol_id;
    evpl_mutex_t                lock;
    evpl_cond_t                 cond;
    int                         complete;
    void                        (*callback)(
        int   status,
        void *private_data);
    void                       *private_data;
    /* Result of the protocol's listen callback, carried back to the thread
     * blocked in evpl_listen().  The bind happens on the listener thread, so
     * this is the only channel a backend failure has. */
    int                         status;
    struct evpl_address        *address;
    /* Set by evpl_listen_ns(): the /run/netns path to listen in ("" for the
     * listener thread's own), and the label and id given to the bind. */
    char                        netns_path[EVPL_NETNS_PATH_MAX];
    char                        label[EVPL_LABEL_MAX];
    uint64_t                    listen_id;
    /* An evpl_unlisten() request for listen_id rather than a listen. */
    int                         unlisten;
    struct evpl_listen_request *prev;
    struct evpl_listen_request *next;
};

struct evpl_listener_binding {
    struct evpl                  *evpl;
    struct evpl_listener         *listener;
    evpl_attach_callback_t        attach_callback;
    void                         *private_data;
    int                           enabled;
    /* Slot in listener->placement, if the listener counts connections. */
    int                           placement_slot;
    atomic_uint                   refs;
    struct evpl_listener_binding *prev;
    struct evpl_listener_binding *next;
};

struct evpl_connect_request {
    struct evpl_address          *local_address;
    struct evpl_address          *remote_address;
    struct evpl_protocol         *protocol;
    struct evpl_listener_binding *binding;
    void                         *accepted;
    /* NULL unless the listener counts connections; moves to the accepted bind,
     * or is released if the connection is discarded. */
    struct evpl_placement_token  *placement_token;
    /* Copied by value from the listening bind: evpl_unlisten() may free that
     * bind before the worker runs this request. */
    uint64_t                      listen_id;
    char                          label[EVPL_LABEL_MAX];
    struct evpl_connect_request  *prev;
    struct evpl_connect_request  *next;
};

/* Accept callback used by distributedly-listened binds (see
 * listen_distributed). Replaces evpl_listener_accept on per-worker
 * listen sockets: handles the accept inline on the worker thread
 * rather than going through the listener-dispatcher doorbell.
 */
void evpl_listener_accept_local(
    struct evpl         *evpl,
    struct evpl_bind    *listen_bind,
    struct evpl_address *remote_address,
    void                *accepted,
    void                *private_data);

/* Cross-thread request from the listener thread asking a specific
 * worker to set up its own listen socket / ring / ifq for a
 * distributed-listen protocol (e.g. io_uring_tcp + ZCRX).
 *
 * Posted by a protocol's listen_distributed implementation; processed
 * on the worker side in evpl_ipc_callback. The originating listener
 * thread blocks on the cond until the worker signals completion.
 */
struct evpl_listen_distributed_request {
    unsigned int                            protocol_id;
    struct evpl_address                    *address;
    unsigned int                            rxq;

    /* The worker's listener_binding (set by evpl_listener_attach); the
     * worker passes attach_callback / private_data from this to each
     * accepted bind without going through the listener dispatcher.
     */
    struct evpl_listener_binding           *listener_binding;

    evpl_mutex_t                            lock;
    evpl_cond_t                             cond;
    int                                     complete;
    int                                     status;

    struct evpl_listen_distributed_request *prev;
    struct evpl_listen_distributed_request *next;
};

struct evpl_listener {
    struct evpl_thread                 *thread;
    struct evpl_doorbell                doorbell;
    struct evpl_bind                  **binds;
    int                                 num_binds;
    int                                 max_binds;
    struct evpl_listen_request         *requests;
    /* evpl_unlisten() requests waiting for their listening bind to close;
     * touched only on the listener thread. */
    struct evpl_listen_request         *unlistening;
    struct evpl_listener_binding      **attached;
    int                                 num_attached;
    int                                 max_attached;
    int                                 rotor;
    /* Protected by EvplListenerLock.  placement is NULL unless the policy
     * needs connection counts.  placement_fixed is set by the first attach or
     * listen, after which the policy cannot change. */
    const struct evpl_placement_policy *policy;
    struct evpl_placement              *placement;
    int                                 placement_fixed;
    /* Listener thread only. */
    int                                 placement_bypass_warned;
    int                                 closing;
    evpl_completion_t                   completion;
    void                               *completion_private;
};

EVPL_API void * evpl_malloc(
    unsigned int size);
EVPL_API void * evpl_zalloc(
    unsigned int size);
EVPL_API void * evpl_calloc(
    unsigned int n,
    unsigned int size);
EVPL_API void * evpl_realloc(
    void  *p,
    size_t size);
EVPL_API void * evpl_valloc(
    unsigned int size,
    unsigned int alignment);
EVPL_API char * evpl_strdup(
    const char *str);
EVPL_API void evpl_free(
    void *p);

void
__evpl_init(
    void);



void
evpl_destroy_close_bind(
    struct evpl *evpl);

/* Push every open bind into pending-close state without pumping the loop. */
void
evpl_close_all_binds(
    struct evpl *evpl);

/* True while any bind is still open or draining its close. */
int
evpl_has_pending_binds(
    struct evpl *evpl);

/* Exported (defined in poll.c); also declared in the public evpl/evpl_poll.h so
 * out-of-tree consumers can use them.  See evpl_poll.h for semantics. */
EVPL_API void
evpl_activity(
    struct evpl *evpl);

EVPL_API void
evpl_poll_pin(
    struct evpl *evpl);

EVPL_API void
evpl_poll_unpin(
    struct evpl *evpl);


void evpl_external_wake(
    struct evpl *evpl);

/* Internal accepted-connection ownership helpers. */
void evpl_listener_binding_release(
    struct evpl_listener_binding *binding);
void evpl_listener_discard(
    struct evpl          *evpl,
    struct evpl_protocol *protocol,
    struct evpl_address  *remote,
    void                 *accepted);
