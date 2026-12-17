/*
 * SPDX-FileCopyrightText: 2026 Ben Jarvis
 *
 * SPDX-License-Identifier: LGPL-2.1-only
 *
 * Deterministic RPCSEC_GSS provider for the conformance test.  See gss_stub.h
 * for why this exists in place of a real mechanism.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdatomic.h>
#include <time.h>

#ifndef _WIN32
#include <pthread.h>
#include <unistd.h>
#endif /* ifndef _WIN32 */

#include "evpl/evpl.h"
#include "evpl/evpl_rpc2_gss.h"

#include "gss_stub.h"

static int      gss_stub_accept_mode = GSS_STUB_ACCEPT_COMPLETE;
static int      gss_stub_verify_mode = GSS_STUB_VERIFY_HONEST;
static int      gss_stub_mic_mode    = GSS_STUB_MIC_HONEST;
static int      gss_stub_wrap_mode   = GSS_STUB_WRAP_HONEST;
static uint32_t gss_stub_lifetime    = EVPL_RPC2_GSS_INDEFINITE;

void
gss_stub_set_lifetime(uint32_t seconds)
{
    gss_stub_lifetime = seconds;
} /* gss_stub_set_lifetime */

void
gss_stub_set_behaviour(
    int accept_mode,
    int verify_mode,
    int mic_mode)
{
    gss_stub_accept_mode = accept_mode;
    gss_stub_verify_mode = verify_mode;
    gss_stub_mic_mode    = mic_mode;
} /* gss_stub_set_behaviour */

void
gss_stub_set_wrap_mode(int wrap_mode)
{
    gss_stub_wrap_mode = wrap_mode;
} /* gss_stub_set_wrap_mode */

/*
 * FNV-1a over the message, emitted big-endian.  The point is not
 * cryptographic strength -- it is that the driver can compute the identical
 * value and so present a verifier the server will accept, which is what makes
 * the success paths reachable rather than only the rejections.
 */
void
gss_stub_mic(
    const void *msg,
    size_t      msg_len,
    uint8_t     out[GSS_STUB_MIC_LEN])
{
    const uint8_t *p = msg;
    uint64_t       h = 1469598103934665603ULL;
    size_t         i;

    for (i = 0; i < msg_len; i++) {
        h ^= p[i];
        h *= 1099511628211ULL;
    }

    for (i = 0; i < GSS_STUB_MIC_LEN; i++) {
        out[i] = (uint8_t) (h >> (56 - 8 * i));
    }
} /* gss_stub_mic */

/*
 * Keystream for the toy seal: FNV over a fixed key and the byte offset, so it
 * is position-dependent (a token is not a repeating XOR of one byte) and
 * reproducible from nothing but the offset, which is what lets the driver and
 * the provider agree without sharing state.
 */
static inline uint8_t
gss_stub_keystream(size_t off)
{
    uint64_t h = 1469598103934665603ULL ^ 0x6b726235u; /* "krb5" */
    size_t   i;

    for (i = 0; i < sizeof(off); i++) {
        h ^= (uint8_t) (off >> (8 * i));
        h *= 1099511628211ULL;
    }

    return (uint8_t) (h >> 24);
} /* gss_stub_keystream */

size_t
gss_stub_seal(
    const void *plain,
    size_t      plain_len,
    void       *out,
    size_t      out_cap)
{
    const uint8_t *in = plain;
    uint8_t       *o  = out;
    size_t         i;

    if (out_cap < plain_len + GSS_STUB_SEAL_OVERHEAD) {
        return 0;
    }

    o[0] = (uint8_t) (plain_len >> 24);
    o[1] = (uint8_t) (plain_len >> 16);
    o[2] = (uint8_t) (plain_len >> 8);
    o[3] = (uint8_t) plain_len;

    for (i = 0; i < plain_len; i++) {
        o[4 + i] = in[i] ^ gss_stub_keystream(i);
    }

    gss_stub_mic(plain, plain_len, o + 4 + plain_len);

    return plain_len + GSS_STUB_SEAL_OVERHEAD;
} /* gss_stub_seal */

int
gss_stub_unseal(
    const void *token,
    size_t      token_len,
    void       *out)
{
    const uint8_t *tok   = token;
    uint8_t       *plain = out;
    uint8_t        mic[GSS_STUB_MIC_LEN];
    uint32_t       plain_len;
    size_t         i;

    if (token_len < GSS_STUB_SEAL_OVERHEAD) {
        return -1;
    }

    plain_len = ((uint32_t) tok[0] << 24) | ((uint32_t) tok[1] << 16) |
        ((uint32_t) tok[2] << 8) | tok[3];

    if ((size_t) plain_len + GSS_STUB_SEAL_OVERHEAD != token_len) {
        return -1;
    }

    for (i = 0; i < plain_len; i++) {
        plain[i] = tok[4 + i] ^ gss_stub_keystream(i);
    }

    gss_stub_mic(plain, plain_len, mic);
    return memcmp(mic, tok + 4 + plain_len, GSS_STUB_MIC_LEN) == 0 ? 0 : -1;
} /* gss_stub_unseal */

/* Per-context cookie.  Only its existence matters to libevpl, which treats it
 * as opaque; the stub keeps a marker so destroy() can assert it owns it. */
struct gss_stub_ctx {
    uint32_t    magic;
    int         legs;
    /* Per-message calls inside the provider on this context right now. */
    _Atomic int in_use;
};

/*
 * Concurrency bookkeeping for the per-message calls (get_mic, verify_mic,
 * wrap, unwrap).  rpc2 promises that one context is never used from two
 * threads at once and that a context is not destroyed while a call is inside
 * it; the counters below let a test hold a call open and watch both.
 */
static _Atomic uint64_t gss_stub_same_ctx_overlap;
static _Atomic uint64_t gss_stub_destroyed_busy;
static _Atomic int      gss_stub_gate_closed;
static _Atomic int      gss_stub_gate_waiting;
static void
gss_stub_enter(void *gss_ctx)
{
    struct gss_stub_ctx *ctx = gss_ctx;

    if (ctx && atomic_fetch_add(&ctx->in_use, 1) != 0) {
        atomic_fetch_add(&gss_stub_same_ctx_overlap, 1);
    }
} /* gss_stub_enter */

static void
gss_stub_leave(void *gss_ctx)
{
    struct gss_stub_ctx *ctx = gss_ctx;

    if (ctx) {
        atomic_fetch_sub(&ctx->in_use, 1);
    }
} /* gss_stub_leave */

#ifndef _WIN32
static pthread_mutex_t  gss_stub_gate_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_t        gss_stub_gate_threads[32];
static int              gss_stub_gate_nthreads;
static _Atomic unsigned gss_stub_gate_ops;     /* which calls park */
static _Atomic int      gss_stub_gate_nth;     /* from which one on */
static _Atomic int      gss_stub_gate_seen;    /* matching calls so far */

/* While the gate is closed, a call to one of the gated operations parks here,
 * inside the provider, for at most ten seconds (so a broken test cannot hang
 * the suite).  Only the nth and later matching calls since the gate was closed
 * park, which lets a test hold a request at one particular step. */
static void
gss_stub_gate_wait(unsigned op)
{
    struct timespec t0, now;
    pthread_t       self = pthread_self();
    int             seen = 0;

    if (!atomic_load(&gss_stub_gate_closed) ||
        !(atomic_load(&gss_stub_gate_ops) & op)) {
        return;
    }
    if (atomic_fetch_add(&gss_stub_gate_seen, 1) + 1 <
        atomic_load(&gss_stub_gate_nth)) {
        return;
    }

    /* Record the thread before counting the call as parked, so a reader that
     * sees the count never sees fewer threads than calls. */
    pthread_mutex_lock(&gss_stub_gate_lock);
    for (int i = 0; i < gss_stub_gate_nthreads; i++) {
        if (pthread_equal(gss_stub_gate_threads[i], self)) {
            seen = 1;
        }
    }
    if (!seen && gss_stub_gate_nthreads < 32) {
        gss_stub_gate_threads[gss_stub_gate_nthreads++] = self;
    }
    pthread_mutex_unlock(&gss_stub_gate_lock);
    atomic_fetch_add(&gss_stub_gate_waiting, 1);

    clock_gettime(CLOCK_MONOTONIC, &t0);
    while (atomic_load(&gss_stub_gate_closed)) {
        clock_gettime(CLOCK_MONOTONIC, &now);
        if (now.tv_sec - t0.tv_sec >= 10) {
            break;
        }
        usleep(500);
    }
    atomic_fetch_sub(&gss_stub_gate_waiting, 1);
}     /* gss_stub_gate_wait */

void
gss_stub_crypto_gate_at(
    unsigned ops,
    int      nth)
{
    if (ops) {
        pthread_mutex_lock(&gss_stub_gate_lock);
        gss_stub_gate_nthreads = 0;
        pthread_mutex_unlock(&gss_stub_gate_lock);
        atomic_store(&gss_stub_gate_seen, 0);
        atomic_store(&gss_stub_gate_nth, nth);
    }
    atomic_store(&gss_stub_gate_ops, ops);
    atomic_store(&gss_stub_gate_closed, ops != 0);
} /* gss_stub_crypto_gate_at */

void
gss_stub_crypto_gate(int closed)
{
    gss_stub_crypto_gate_at(closed ? GSS_STUB_OP_VERIFY_MIC : 0, 1);
} /* gss_stub_crypto_gate */

int
gss_stub_crypto_waiting(void)
{
    return atomic_load(&gss_stub_gate_waiting);
} /* gss_stub_crypto_waiting */

int
gss_stub_crypto_waiting_threads(void)
{
    int n;

    pthread_mutex_lock(&gss_stub_gate_lock);
    n = gss_stub_gate_nthreads;
    pthread_mutex_unlock(&gss_stub_gate_lock);
    return n;
} /* gss_stub_crypto_waiting_threads */

#else  /* ifndef _WIN32 */
/* The gate needs POSIX threads; its only user, server_gss_narrow, is not built
 * on Windows.  These keep the shared stub linking there. */
static void
gss_stub_gate_wait(unsigned op)
{
    (void) op;
} /* gss_stub_gate_wait */

void
gss_stub_crypto_gate_at(
    unsigned ops,
    int      nth)
{
    (void) ops;
    (void) nth;
} /* gss_stub_crypto_gate_at */

void
gss_stub_crypto_gate(int closed)
{
    atomic_store(&gss_stub_gate_closed, closed);
} /* gss_stub_crypto_gate */

int
gss_stub_crypto_waiting(void)
{
    return atomic_load(&gss_stub_gate_waiting);
} /* gss_stub_crypto_waiting */

int
gss_stub_crypto_waiting_threads(void)
{
    return 0;
} /* gss_stub_crypto_waiting_threads */
#endif /* ifndef _WIN32 */

uint64_t
gss_stub_same_context_overlaps(void)
{
    return atomic_load(&gss_stub_same_ctx_overlap);
} /* gss_stub_same_context_overlaps */

uint64_t
gss_stub_destroyed_while_busy(void)
{
    return atomic_load(&gss_stub_destroyed_busy);
} /* gss_stub_destroyed_while_busy */

#define GSS_STUB_MAGIC 0x5f475353u

static int
gss_stub_accept(
    void       *provider_arg,
    void      **gss_ctx,
    const void *in_token,
    size_t      in_len,
    void      **out_token,
    size_t     *out_len,
    int        *complete,
    char       *principal,
    size_t      principal_sz)
{
    struct gss_stub_ctx *ctx = *gss_ctx;
    uint8_t             *tok;

    if (!ctx) {
        ctx = calloc(1, sizeof(*ctx));
        if (!ctx) {
            return -1;
        }
        ctx->magic = GSS_STUB_MAGIC;
        *gss_ctx   = ctx;
    }

    ctx->legs++;

    if (gss_stub_accept_mode == GSS_STUB_ACCEPT_FAIL) {
        return -1;
    }

    /* Every leg returns a token to relay, which is what a real mechanism does
     * and what keeps the reply-construction path exercised.  Its length is
     * deliberately not a multiple of four: GSS tokens are arbitrary octet
     * strings, so the server has to pad the opaque it marshals them into, and
     * an aligned token would leave that padding untested. */
    tok = malloc(GSS_STUB_TOKEN_LEN);
    if (!tok) {
        return -1;
    }
    memcpy(tok, "STUB!", GSS_STUB_TOKEN_LEN);
    *out_token = tok;
    *out_len   = GSS_STUB_TOKEN_LEN;

    /* A failure that still emits a token: the server must not send it, and
     * must not leak it either. */
    if (gss_stub_accept_mode == GSS_STUB_ACCEPT_FAIL_TOK) {
        return -1;
    }

    if (gss_stub_accept_mode == GSS_STUB_ACCEPT_CONTINUE && ctx->legs < 2) {
        *complete = 0;
        return 0;
    }

    *complete = 1;
    snprintf(principal, principal_sz, "stub@LIBEVPL.TEST");
    return 0;
} /* gss_stub_accept */

/* Successful get_mic and wrap calls, so a test can tell whether the server
 * signed or sealed a reply it was never going to send. */
static _Atomic uint64_t gss_stub_mics;
static _Atomic uint64_t gss_stub_wraps;

uint64_t
gss_stub_mic_count(void)
{
    return atomic_load(&gss_stub_mics);
} /* gss_stub_mic_count */

uint64_t
gss_stub_wrap_count(void)
{
    return atomic_load(&gss_stub_wraps);
} /* gss_stub_wrap_count */

static int              gss_stub_acceptor_name_failing;
static _Atomic uint64_t gss_stub_acceptor_name_calls;

uint64_t
gss_stub_acceptor_name_count(void)
{
    return atomic_load(&gss_stub_acceptor_name_calls);
} /* gss_stub_acceptor_name_count */

void
gss_stub_set_acceptor_name_fails(int fails)
{
    gss_stub_acceptor_name_failing = fails;
} /* gss_stub_set_acceptor_name_fails */

static int
gss_stub_acceptor_name(
    void  *provider_arg,
    void  *gss_ctx,
    char  *acceptor,
    size_t acceptor_sz)
{
    (void) provider_arg;
    (void) gss_ctx;

    atomic_fetch_add(&gss_stub_acceptor_name_calls, 1);
    if (gss_stub_acceptor_name_failing) {
        return -1;
    }
    snprintf(acceptor, acceptor_sz, "stub-acceptor@LIBEVPL.TEST");
    return 0;
} /* gss_stub_acceptor_name */

static int
gss_stub_get_mic_impl(
    void       *provider_arg,
    void       *gss_ctx,
    const void *msg,
    size_t      msg_len,
    void      **mic,
    size_t     *mic_len)
{
    uint8_t *out;

    /* Only the integrity databody is signed with anything other than a
     * four-byte message; see gss_stub.h. */
    if (msg_len != sizeof(uint32_t)) {
        if (gss_stub_mic_mode == GSS_STUB_MIC_FAIL_BODY) {
            return -1;
        }
        if (gss_stub_mic_mode == GSS_STUB_MIC_HUGE_BODY) {
            out = malloc(GSS_STUB_MIC_HUGE_LEN);
            if (!out) {
                return -1;
            }
            memset(out, 0xa5, GSS_STUB_MIC_HUGE_LEN);
            *mic     = out;
            *mic_len = GSS_STUB_MIC_HUGE_LEN;
            atomic_fetch_add(&gss_stub_mics, 1);
            return 0;
        }
    }

    out = malloc(GSS_STUB_MIC_LEN);

    if (!out) {
        return -1;
    }

    gss_stub_mic(msg, msg_len, out);
    *mic     = out;
    *mic_len = GSS_STUB_MIC_LEN;
    atomic_fetch_add(&gss_stub_mics, 1);
    return 0;
} /* gss_stub_get_mic */

static int
gss_stub_verify_mic_impl(
    void       *provider_arg,
    void       *gss_ctx,
    const void *msg,
    size_t      msg_len,
    const void *mic,
    size_t      mic_len)
{
    uint8_t expect[GSS_STUB_MIC_LEN];

    if (gss_stub_verify_mode == GSS_STUB_VERIFY_REJECT) {
        return -1;
    }

    if (mic_len != GSS_STUB_MIC_LEN) {
        return -1;
    }

    gss_stub_mic(msg, msg_len, expect);
    return memcmp(expect, mic, GSS_STUB_MIC_LEN) == 0 ? 0 : -1;
} /* gss_stub_verify_mic */

/*
 * Privacy (krb5p).  gss_stub_seal() is the whole mechanism; see its comment in
 * gss_stub.h for why a reversible toy is the right shape here and what it has
 * to guarantee.  Both directions allocate with malloc(), matching the
 * ownership the vtable specifies: the caller frees what it is handed.
 */
static int
gss_stub_wrap_impl(
    void       *provider_arg,
    void       *gss_ctx,
    const void *in,
    size_t      in_len,
    void       *out,
    size_t      out_cap,
    size_t     *r_out_len)
{
    size_t len;

    if (gss_stub_wrap_mode == GSS_STUB_WRAP_FAIL) {
        return -1;
    }

    len = gss_stub_seal(in, in_len, out, out_cap);
    if (len == 0) {
        return -1;
    }

    *r_out_len = len;
    atomic_fetch_add(&gss_stub_wraps, 1);
    return 0;
} /* gss_stub_wrap */

static int
gss_stub_unwrap_impl(
    void       *provider_arg,
    void       *gss_ctx,
    const void *in,
    size_t      in_len,
    void       *out,
    size_t      out_cap,
    size_t     *r_out_len)
{
    size_t plain_len;

    if (in_len < GSS_STUB_SEAL_OVERHEAD) {
        return -1;
    }

    plain_len = in_len - GSS_STUB_SEAL_OVERHEAD;

    /* A plaintext is never larger than its token, so a caller that sized the
     * buffer from the token always has room; refuse rather than truncate if
     * one did not. */
    if (plain_len > out_cap) {
        return -1;
    }

    if (gss_stub_unseal(in, in_len, out)) {
        return -1;
    }

    *r_out_len = plain_len;
    return 0;
} /* gss_stub_unwrap */

/* The vtable entries: the implementations above, wrapped in the bookkeeping
 * that watches how rpc2 calls them. */
static int
gss_stub_get_mic(
    void       *provider_arg,
    void       *gss_ctx,
    const void *msg,
    size_t      msg_len,
    void      **mic,
    size_t     *mic_len)
{
    int rc;

    gss_stub_enter(gss_ctx);
    gss_stub_gate_wait(GSS_STUB_OP_GET_MIC);
    rc = gss_stub_get_mic_impl(provider_arg, gss_ctx, msg, msg_len, mic, mic_len);
    gss_stub_leave(gss_ctx);
    return rc;
} /* gss_stub_get_mic */

static int
gss_stub_verify_mic(
    void       *provider_arg,
    void       *gss_ctx,
    const void *msg,
    size_t      msg_len,
    const void *mic,
    size_t      mic_len)
{
    int rc;

    gss_stub_enter(gss_ctx);
    gss_stub_gate_wait(GSS_STUB_OP_VERIFY_MIC);
    rc = gss_stub_verify_mic_impl(provider_arg, gss_ctx, msg, msg_len, mic,
                                  mic_len);
    gss_stub_leave(gss_ctx);
    return rc;
} /* gss_stub_verify_mic */

static int
gss_stub_wrap(
    void       *provider_arg,
    void       *gss_ctx,
    const void *in,
    size_t      in_len,
    void       *out,
    size_t      out_cap,
    size_t     *r_out_len)
{
    int rc;

    gss_stub_enter(gss_ctx);
    gss_stub_gate_wait(GSS_STUB_OP_WRAP);
    rc = gss_stub_wrap_impl(provider_arg, gss_ctx, in, in_len, out, out_cap,
                            r_out_len);
    gss_stub_leave(gss_ctx);
    return rc;
} /* gss_stub_wrap */

static int
gss_stub_unwrap(
    void       *provider_arg,
    void       *gss_ctx,
    const void *in,
    size_t      in_len,
    void       *out,
    size_t      out_cap,
    size_t     *r_out_len)
{
    int rc;

    gss_stub_enter(gss_ctx);
    gss_stub_gate_wait(GSS_STUB_OP_UNWRAP);
    rc = gss_stub_unwrap_impl(provider_arg, gss_ctx, in, in_len, out, out_cap,
                              r_out_len);
    gss_stub_leave(gss_ctx);
    return rc;
} /* gss_stub_unwrap */

static _Atomic uint64_t gss_stub_destroys;

uint64_t
gss_stub_destroy_count(void)
{
    return atomic_load(&gss_stub_destroys);
} /* gss_stub_destroy_count */

static int              gss_stub_context_time_failing;

void
gss_stub_set_context_time_fails(int fails)
{
    gss_stub_context_time_failing = fails;
} /* gss_stub_set_context_time_fails */

static int
gss_stub_context_time(
    void     *provider_arg,
    void     *gss_ctx,
    uint32_t *lifetime_s)
{
    (void) provider_arg;
    (void) gss_ctx;
    if (gss_stub_context_time_failing) {
        *lifetime_s = 0; /* a failing provider's output must be ignored */
        return -1;
    }
    *lifetime_s = gss_stub_lifetime;
    return 0;
} /* gss_stub_context_time */

static void
gss_stub_destroy(
    void *provider_arg,
    void *gss_ctx)
{
    struct gss_stub_ctx *ctx = gss_ctx;

    atomic_fetch_add(&gss_stub_destroys, 1);

    if (ctx && atomic_load(&ctx->in_use)) {
        atomic_fetch_add(&gss_stub_destroyed_busy, 1);
    }

    if (ctx && ctx->magic == GSS_STUB_MAGIC) {
        ctx->magic = 0;
        free(ctx);
    }
} /* gss_stub_destroy */

static const struct evpl_rpc2_gss_provider gss_stub_vtable = {
    .accept        = gss_stub_accept,
    .get_mic       = gss_stub_get_mic,
    .verify_mic    = gss_stub_verify_mic,
    .wrap          = gss_stub_wrap,
    .unwrap        = gss_stub_unwrap,
    .context_time  = gss_stub_context_time,
    .destroy       = gss_stub_destroy,
    .acceptor_name = gss_stub_acceptor_name,
};

/* The same provider without the optional context_time callback. */
static const struct evpl_rpc2_gss_provider gss_stub_vtable_nolife = {
    .accept     = gss_stub_accept,
    .get_mic    = gss_stub_get_mic,
    .verify_mic = gss_stub_verify_mic,
    .wrap       = gss_stub_wrap,
    .unwrap     = gss_stub_unwrap,
    .destroy    = gss_stub_destroy,
};

const struct evpl_rpc2_gss_provider *
gss_stub_provider_without_lifetime(void)
{
    return &gss_stub_vtable_nolife;
} /* gss_stub_provider_without_lifetime */

/* The same provider without the optional acceptor_name callback. */
static const struct evpl_rpc2_gss_provider gss_stub_vtable_noacceptor = {
    .accept       = gss_stub_accept,
    .get_mic      = gss_stub_get_mic,
    .verify_mic   = gss_stub_verify_mic,
    .wrap         = gss_stub_wrap,
    .unwrap       = gss_stub_unwrap,
    .context_time = gss_stub_context_time,
    .destroy      = gss_stub_destroy,
};

const struct evpl_rpc2_gss_provider *
gss_stub_provider_without_acceptor_name(void)
{
    return &gss_stub_vtable_noacceptor;
} /* gss_stub_provider_without_acceptor_name */

const struct evpl_rpc2_gss_provider *
gss_stub_provider(void)
{
    return &gss_stub_vtable;
} /* gss_stub_provider */
