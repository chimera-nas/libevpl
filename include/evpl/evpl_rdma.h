// SPDX-FileCopyrightText: 2025 Ben Jarvis
//
// SPDX-License-Identifier: LGPL-2.1-only

#pragma once
#include "evpl/evpl_export.h"

#ifndef EVPL_INCLUDED
#error "Do not include evpl_rdma.h directly, include evpl/evpl.h instead"
#endif // ifndef EVPL_INCLUDED

#define EVPL_RDMA_FLAG_TAKE_REF 0x01

/* Export only after EVPL_NOTIFY_CONNECTED for this bind: the remote key
 * belongs to the connection's memory-registration domain. */
EVPL_API void evpl_rdma_get_address(
    struct evpl       *evpl,
    struct evpl_bind  *bind,
    struct evpl_iovec *iovec,
    uint32_t          *r_key,
    uint64_t          *r_address);

/*
 * Queue a one-sided RDMA read or write on a connected bind.  callback runs
 * exactly once for every operation, on the bind's thread, also when the
 * connection closes first: with 0 when the operation completed, otherwise
 * with a non-zero errno.  An operation still queued when the close completes
 * the operations gets ECONNRESET.  One the transport had already started
 * gets the transport's error: EIO on RDMA CM, for any work completion that
 * failed, flushed or not, and ECONNRESET elsewhere.  Every callback runs
 * before the bind's EVPL_NOTIFY_DISCONNECTED, never after it, so state the
 * application frees at DISCONNECTED is never called into.  By DISCONNECTED
 * the library has dropped its references to iov.
 *
 * Queuing an operation from inside DISCONNECTED, or after it, is a
 * use-after-close and aborts the process, whatever the bind's protocol; the
 * abort catches it only until libevpl reuses the bind.  An operation queued
 * from a completion callback while the close is still completing operations
 * is itself completed with ECONNRESET, so a callback that queues its
 * operation again on that status never lets the close finish.
 *
 * On a bind whose protocol has no RDMA, callback runs at once with ENOTSUP,
 * from inside the call; that case still completes exactly once.
 * evpl_rdma_write with niov == 0 queues nothing and does not call callback.
 */
EVPL_API void evpl_rdma_read(
    struct evpl       *evpl,
    struct evpl_bind  *bind,
    uint32_t           remote_key,
    uint64_t           remote_address,
    struct evpl_iovec *iov,
    int                niov,
    void (            *callback )(
        int   status,
        void *private_data),
    void              *private_data);

EVPL_API void evpl_rdma_write(
    struct evpl       *evpl,
    struct evpl_bind  *bind,
    uint32_t           remote_key,
    uint64_t           remote_address,
    struct evpl_iovec *iov,
    int                niov,
    unsigned int       flags,
    void (            *callback )(
        int   status,
        void *private_data),
    void              *private_data);