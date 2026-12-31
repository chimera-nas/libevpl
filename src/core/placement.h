// SPDX-FileCopyrightText: 2026 Chimera-NAS Project Contributors
//
// SPDX-License-Identifier: LGPL-2.1-only

#pragma once

#include <stdint.h>

#include "evpl/evpl_export.h"

/*
 * Choice of the attached worker that takes a listener's next accepted
 * connection.
 *
 * A policy is a registry entry in placement.c: a name, whether it needs live
 * connection counts, and a choose function.  Everything else -- client
 * identity, counts, tokens, slots, locking and lifetime -- is shared, so a new
 * policy is one function and one entry.
 *
 * The declarations are exported only for the tests; nothing here is public API.
 */

struct evpl_address;
struct evpl_placement;
struct evpl_placement_token;

/* Live connections of one attached worker. */
struct evpl_placement_load {
    uint32_t client; /* from the client being placed; 0 if it has no key */
    uint32_t total;  /* on this listener */
};

struct evpl_placement_policy {
    const char *name;
    int         needs_counts;
    /*
     * Return the index of the chosen worker.  Workers are in attach order,
     * num_workers is at least 1 and 0 <= rotor < num_workers.  load has
     * num_workers entries, or is NULL when needs_counts is 0.
     */
    int         (*choose)(
        const struct evpl_placement_load *load,
        int                               num_workers,
        int                               rotor);
};

/* The policy of a listener that was never given one: round_robin. */
const struct evpl_placement_policy *
evpl_placement_policy_default(
    void);

/* NULL for an unknown or NULL name. */
const struct evpl_placement_policy *
evpl_placement_policy_find(
    const char *name);

/*
 * The counting state of one listener, needed only by a policy with
 * needs_counts.  It is reference counted: the listener holds one reference and
 * every token holds one, so a connection may be closed after its listener and
 * its worker's binding are gone.
 */
EVPL_API struct evpl_placement *
evpl_placement_create(
    const char *policy_name);

/* Drop the listener's reference. */
EVPL_API void
evpl_placement_destroy(
    struct evpl_placement *placement);

/* Add a worker after the others and return its slot, which never moves while
 * the worker is attached. */
EVPL_API int
evpl_placement_attach(
    struct evpl_placement *placement);

/* The worker in slot takes no more connections.  The slot is reused once the
 * connections already counted on it have been released. */
EVPL_API void
evpl_placement_detach(
    struct evpl_placement *placement,
    int                    slot);

/*
 * Place a connection from remote (may be NULL) and count it.  At least one
 * worker must be attached.  *index is set to the chosen worker's position in
 * attach order.
 */
EVPL_API struct evpl_placement_token *
evpl_placement_acquire(
    struct evpl_placement     *placement,
    const struct evpl_address *remote,
    int                        rotor,
    int                       *index);

/* Uncount the connection.  Call it exactly once per token. */
EVPL_API void
evpl_placement_token_release(
    struct evpl_placement_token *token);

/* Live connections, live client keys and slots allocated. */
EVPL_API void
evpl_placement_stats(
    struct evpl_placement *placement,
    uint32_t              *connections,
    uint32_t              *clients,
    int                   *slots);
