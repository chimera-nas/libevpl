// SPDX-FileCopyrightText: 2025-2026 Ben Jarvis
//
// SPDX-License-Identifier: LGPL-2.1-only

#pragma once
#include "evpl/evpl_export.h"

/*
 * RPCSEC_GSS provider interface (RFC 2203 / RFC 5403).
 *
 * libevpl's rpc2 layer implements the RPCSEC_GSS wire framing and state
 * machine (the rpc_gss_cred_t credential, the context-establishment
 * handshake over the program NULL procedure, the per-request verifier and
 * sequence window, and integrity/privacy wrapping of the argument and
 * result streams).  It deliberately does NOT link a GSS mechanism such as
 * Kerberos -- libevpl is a generic networking library.
 *
 * Instead, a host application (e.g. the chimera NFS server) registers a
 * provider: a small vtable wrapping the GSSAPI primitives.  libevpl calls
 * into it to accept security contexts and to sign/verify/seal individual
 * messages, while owning all of the RPC-level framing itself.
 *
 * All callbacks return 0 on success and -1 on failure.  Buffers returned
 * through the `out`/`out_len` out-parameters are allocated by the provider
 * with malloc(); libevpl frees them with free() after use.
 */

#include <stdint.h>
#include <stddef.h>

struct evpl_rpc2_thread;
struct evpl_iovec;

/* RPCSEC_GSS services (rpc_gss_service_t, RFC 2203 sec 5). */
#define EVPL_RPC2_GSS_SVC_NONE        1 /* krb5  -- authentication only      */
#define EVPL_RPC2_GSS_SVC_INTEGRITY   2 /* krb5i -- per-message MIC          */
#define EVPL_RPC2_GSS_SVC_PRIVACY     3 /* krb5p -- per-message wrap/encrypt */

/*
 * Upper bound on what sealing adds to a message: the mechanism's token header,
 * confounder, any block padding and the trailing checksum.  RFC 4121 tokens
 * over the AES enctypes sit far inside this; it is deliberately loose because
 * it is only used to size a buffer, and a provider whose framing does not fit
 * fails cleanly rather than truncating.
 */
#define EVPL_RPC2_GSS_SEAL_MAX        512

/* Context lifetime reported by a provider whose contexts never expire. */
#define EVPL_RPC2_GSS_INDEFINITE      0xFFFFFFFFu

/* Defaults for the limits below. */
#define EVPL_RPC2_GSS_DEFAULT_IDLE_S  3600u
#define EVPL_RPC2_GSS_DEFAULT_MAX     65536u
#define EVPL_RPC2_GSS_DEFAULT_EVICT_S 60u

/* Maximum length of a textual principal name we surface to the host. */
#define EVPL_RPC2_GSS_PRINCIPAL_MAX   256

struct evpl_rpc2_gss_provider {
    /*
     * Feed one leg of the context-establishment token exchange into
     * gss_accept_sec_context().  *gss_ctx is an opaque per-context cookie:
     * NULL on the first call (the provider allocates one), and the value
     * the provider stored on prior calls thereafter.
     *
     * On a successful but incomplete exchange, sets *complete=0 and returns
     * an output token to relay to the client.  On completion, sets
     * *complete=1, fills `principal` with the authenticated source name
     * (NUL-terminated), and may still return a final output token.
     *
     * Returns 0 on success (continue or complete), -1 on a GSS error.
     */
    int (*accept)(
        void       *provider_arg,
        void      **gss_ctx,
        const void *in_token,
        size_t      in_len,
        void      **out_token,
        size_t     *out_len,
        int        *complete,
        char       *principal,
        size_t      principal_sz);

    /*
     * Initiator half of context establishment (gss_init_sec_context), the
     * mirror of accept() above.  A provider that only ever answers calls
     * leaves this NULL; one that also makes them supplies it.
     *
     * target names the service to authenticate to ("nfs@host" style).
     * in_token is the acceptor's last output, NULL on the first leg.  On
     * return *complete is 1 when the context is ready and 0 when another leg
     * is needed, and *out_token is the token to send (freed by the caller).
     */
    int (*init)(
        void       *provider_arg,
        void      **gss_ctx,
        const char *target,
        const void *in_token,
        size_t      in_len,
        void      **out_token,
        size_t     *out_len,
        int        *complete);

    /* Compute a MIC (gss_get_mic) over msg; used for reply verifiers. */
    int (*get_mic)(
        void       *provider_arg,
        void       *gss_ctx,
        const void *msg,
        size_t      msg_len,
        void      **mic,
        size_t     *mic_len);

    /* Verify a MIC (gss_verify_mic); used for call verifiers / krb5i. */
    int (*verify_mic)(
        void       *provider_arg,
        void       *gss_ctx,
        const void *msg,
        size_t      msg_len,
        const void *mic,
        size_t      mic_len);

    /*
     * Seal and unseal a message (gss_wrap with conf_req=1, gss_unwrap);
     * krb5p only.
     *
     * The output buffer belongs to the CALLER, which is what keeps the copy
     * count honest.  A mechanism hands its result back in storage it owns
     * (gss_buffer_desc, released with gss_release_buffer), so an interface
     * shaped as `void **out` forces the provider to copy into something the
     * caller may free, and then the caller to copy again into whatever it
     * actually wanted -- two gratuitous copies of a whole NFS payload, plus a
     * malloc/free pair on the data path, before anything useful happens.
     *
     * Writing straight into the caller's buffer collapses that to the one
     * copy the mechanism's own output buffer makes unavoidable.  Removing
     * even that needs gss_wrap_iov/gss_unwrap_iov, whose scatter support is
     * asymmetric (unwrap's STREAM mode wants one contiguous token) and which
     * nothing in this tree can exercise against a real mechanism yet.
     *
     * out_cap is what the caller has room for; a mechanism whose result does
     * not fit must fail rather than truncate.  Sizing it is the caller's
     * problem: a plaintext is never larger than the token it came from, and a
     * token is never larger than its plaintext plus EVPL_RPC2_GSS_SEAL_MAX.
     *
     * Returns 0 on success, non-zero on failure.
     */
    int (*wrap)(
        void       *provider_arg,
        void       *gss_ctx,
        const void *in,
        size_t      in_len,
        void       *out,
        size_t      out_cap,
        size_t     *r_out_len);

    int (*unwrap)(
        void       *provider_arg,
        void       *gss_ctx,
        const void *in,
        size_t      in_len,
        void       *out,
        size_t      out_cap,
        size_t     *r_out_len);

    /* Optional: verify a MIC over a scattered message (gss_verify_mic_iov).
     *
     * Present so krb5i can check the integrity databody where it already
     * lies in the receive buffers.  The databody covers the whole call
     * arguments -- an NFS WRITE payload included -- so gathering it into one
     * contiguous block to satisfy verify_mic() means copying the entire
     * payload on every request.  A provider that leaves this NULL still
     * works; rpc2 falls back to gathering.
     *
     * Returns 0 when the MIC verifies, non-zero otherwise.
     */
    int (*verify_mic_iov)(
        void                    *provider_arg,
        void                    *gss_ctx,
        const struct evpl_iovec *iov,
        int                      niov,
        const void              *mic,
        size_t                   mic_len);

    /* Optional: the remaining lifetime of an established context.
     *
     * Called once, when accept() reports completion, so that rpc2 can reap
     * the context when it expires.  Set *lifetime_s to the seconds the
     * context remains valid (gss_context_time, or the time_rec that
     * gss_accept_sec_context returned) or to EVPL_RPC2_GSS_INDEFINITE.
     * *lifetime_s is preset to EVPL_RPC2_GSS_INDEFINITE and is read only when
     * this returns 0.  A lifetime of 0 expires the context at once: the next
     * call on it is reaped on contact.  A provider that leaves this NULL, or
     * whose call fails, gets contexts that never expire; the idle timeout
     * and the table cap still apply.
     *
     * Returns 0 on success, non-zero on failure.
     */
    int  (*context_time)(
        void     *provider_arg,
        void     *gss_ctx,
        uint32_t *lifetime_s);

    /* Destroy a context (gss_delete_sec_context). */
    void (*destroy)(
        void *provider_arg,
        void *gss_ctx);

    /* Optional: the name of the accepting side of an established context.
     *
     * Called once, when accept() reports completion.  Fill `acceptor`
     * (NUL-terminated) with the name the mechanism reports for the accepting
     * side; for Kerberos that is the principal of the keytab entry whose key
     * decrypted the ticket, which may differ from the name the ticket carries
     * in the clear.  rpc2 keeps it on the context and hands it to the program
     * in every request's credential, so a server that holds keys for several
     * principals can tell which one a client authenticated to.  A provider
     * that leaves this NULL gets an empty acceptor.  When the call fails the
     * context is refused, as if accept() had failed: a provider that cannot
     * report the whole name (it does not fit, or the mechanism will not say)
     * must not leave the server with a context it cannot bind.
     *
     * Returns 0 on success, non-zero on failure.
     */
    int  (*acceptor_name)(
        void   *provider_arg,
        void   *gss_ctx,
        char   *acceptor,
        size_t  acceptor_sz);
};

/*
 * A client-side RPCSEC_GSS context.
 *
 * Opaque and owned by rpc2.  Created by establishing a context with a peer --
 * an RPC exchange in its own right, hence the callback -- and then named in an
 * evpl_rpc2_cred so that ordinary calls travel under it.  One context serves
 * any number of calls on the connection it was established over; the sequence
 * number RFC 2203 requires is maintained inside it.
 */
struct evpl_rpc2_gss_client;
struct evpl_rpc2_program;
struct evpl_rpc2_conn;

typedef void (*evpl_rpc2_gss_client_callback_t)(
    struct evpl_rpc2_gss_client *client,
    int                          status,
    void                        *private_data);

/*
 * Establish a context against `conn`, then hand it back through `callback`.
 *
 * service is one of EVPL_RPC2_GSS_SVC_*: none authenticates each call,
 * integrity signs its arguments and results, privacy seals them.  target names
 * the peer service the provider should authenticate to.
 *
 * The handshake is carried on the program's NULL procedure, as RFC 2203
 * section 5.2 requires, so the program must be one the peer serves.  status is
 * 0 on success; on failure the client is NULL and nothing needs freeing.
 * Integrity and privacy are not carried over RPC-over-RDMA: on an RDMA
 * connection only EVPL_RPC2_GSS_SVC_NONE is accepted, and any other service
 * is refused before anything is sent -- the callback runs, with a NULL client
 * and a non-zero status, before this function returns.
 *
 * Call it on the thread that owns the connection the context belongs to; any
 * other thread aborts the process.
 */
EVPL_RPC2_API void
evpl_rpc2_gss_client_create(
    struct evpl                         *evpl,
    struct evpl_rpc2_program            *program,
    struct evpl_rpc2_conn               *conn,
    const struct evpl_rpc2_gss_provider *provider,
    void                                *provider_arg,
    uint32_t                             service,
    const char                          *target,
    evpl_rpc2_gss_client_callback_t      callback,
    void                                *private_data);

/*
 * Retire a context.  Sends RPCSEC_GSS_DESTROY so the peer can drop its half
 * (RFC 2203 section 5.4) and releases the local one.  Best effort: the peer
 * expires contexts on its own schedule, so a destroy that never arrives costs
 * the peer a timeout rather than correctness.
 *
 * Call it on the thread that owns the connection the context belongs to; any
 * other thread aborts the process.
 */
EVPL_RPC2_API void
evpl_rpc2_gss_client_destroy(
    struct evpl                 *evpl,
    struct evpl_rpc2_gss_client *client);

/*
 * Register a GSS provider on an rpc2 thread.  Must be called before the
 * thread begins servicing RPCSEC_GSS traffic (typically at server start,
 * once per rpc2 thread).  Passing NULL disables RPCSEC_GSS on the thread:
 * flavor-6 calls are then rejected with AUTH_REJECTEDCRED.
 *
 * The provider vtable and provider_arg must outlive the thread and every
 * context accepted through them.  Contexts stay in a process-wide table after
 * the thread is gone, and destroying one calls the provider that accepted it,
 * so in practice keep both valid for the life of the process.
 *
 * Threading.  rpc2 never runs two callbacks on one gss_ctx at the same time,
 * but successive calls on it can come from different threads.  Callbacks for
 * different contexts overlap:
 *
 *   - get_mic, verify_mic, verify_mic_iov, wrap and unwrap overlap every
 *     callback of other contexts;
 *   - accept, acceptor_name and context_time run with rpc2's context table
 *     lock held, so they never overlap themselves or each other, but they
 *     do overlap the per-message calls and destroy of other contexts;
 *   - destroy runs once, after the last provider call on the context has
 *     returned, on any rpc2 thread or on the thread that called
 *     evpl_rpc2_gss_revoke_acceptor.  It overlaps every callback of other
 *     contexts, another destroy included.
 *
 * State that callbacks share, in provider_arg or in statics, therefore needs
 * its own synchronization.  A provider with none, over a mechanism that is
 * thread-safe for distinct contexts (MIT krb5 is), needs nothing more.
 *
 * A request whose handler is running does not hold its context: if the
 * context is reaped meanwhile it is destroyed, and a krb5i or krb5p reply is
 * dropped.
 *
 * Contexts are shared by every rpc2 thread and outlive the thread that made
 * them.  A context is destroyed through the provider that accepted it, but
 * calls on it can arrive on any rpc2 thread and use that thread's provider,
 * so every rpc2 thread must register the same provider, or an equivalent one
 * with interchangeable provider_arg.
 */
EVPL_RPC2_API void
evpl_rpc2_set_gss_provider(
    struct evpl_rpc2_thread             *thread,
    const struct evpl_rpc2_gss_provider *provider,
    void                                *provider_arg);

/*
 * Bounds on the server-side context table.  The table is process-global, so
 * these apply to every rpc2 thread.  A zero field selects its default, and
 * evpl_rpc2_gss_set_limits(NULL) restores all three defaults; to turn idle
 * reaping or the cap off, set the field to EVPL_RPC2_GSS_INDEFINITE.
 *
 * The cap bounds growth; it does not shrink an existing table.  Lowering it
 * below the live count takes effect as contexts leave.
 *
 * Reaping is lazy.  idle_s is a lower bound: a context unused at least that
 * long is reaped when a sweep reaches it, which can be much later.  Each INIT
 * examines 16 contexts, and each rpc2 thread examines up to 1024 every 60 s,
 * so at the default cap one thread needs about an hour to cover a full table.
 * A call that arrives on a context past its expiry is reaped at once.
 */
struct evpl_rpc2_gss_limits {
    uint32_t idle_s;            /* reap a context unused at least this long */
    uint32_t max_contexts;      /* table cap */
    uint32_t evict_min_idle_s;  /* at the cap, evict only a context idle this long */
};

/* Counters for the server-side context table (process-global). */
struct evpl_rpc2_gss_stats {
    uint64_t live;              /* contexts in the table now */
    uint64_t reaped_expired;
    uint64_t reaped_idle;
    uint64_t evicted;
    uint64_t refused;           /* INITs refused at the cap */
    uint64_t replies_dropped;   /* krb5i/krb5p replies not sent: wrap failed */
};

EVPL_RPC2_API void
evpl_rpc2_gss_set_limits(
    const struct evpl_rpc2_gss_limits *limits);

/* The limits in effect now, so one field can be changed without resetting
 * the other two. */
EVPL_RPC2_API void
evpl_rpc2_gss_get_limits(
    struct evpl_rpc2_gss_limits *limits);

/*
 * For tests only.  Moves the clock that expiry and idle times are measured
 * against forward by `ns`, so a test can let a lifetime or an idle timeout
 * lapse without sleeping.  The clock never moves back.  Not part of the
 * supported interface; applications must not call it.
 */
EVPL_RPC2_API void
evpl_rpc2_gss_test_advance_clock(
    uint64_t ns);

EVPL_RPC2_API void
evpl_rpc2_gss_get_stats(
    struct evpl_rpc2_gss_stats *stats);

/*
 * End every established server-side context whose acceptor -- the service
 * principal whose key accepted it -- is `acceptor`.  Use it after removing
 * that principal's keys, so that contexts accepted under them end at once: a
 * client presenting such a handle gets RPCSEC_GSS_CTXPROBLEM and must
 * establish a new context.  A context a call is still using is destroyed
 * when that call is done, and a krb5i or krb5p reply to it is dropped, as
 * for a reaped context.  Connections are not closed.  Safe to call from any
 * thread.  Returns the number of contexts ended.
 */
EVPL_RPC2_API int
evpl_rpc2_gss_revoke_acceptor(
    const char *acceptor);
