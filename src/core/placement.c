// SPDX-FileCopyrightText: 2026 Chimera-NAS Project Contributors
//
// SPDX-License-Identifier: LGPL-2.1-only

#include "core/os.h"
#include "evpl/evpl_platform.h"

#include <string.h>
#include <stdatomic.h>
#include <uthash.h>

#include "core/evpl.h"
#include "core/address.h"
#include "core/logging.h"
#include "core/macros.h"
#include "core/placement.h"

/* Initial number of slots; the arrays grow as workers attach. */
#define EVPL_PLACEMENT_INITIAL_SLOTS 8

/*
 * Identity of a client: its IP address, never its port.  Hashed as bytes, so
 * every byte including the padding must be set.
 */
struct evpl_placement_key {
    uint8_t  family; /* 4 or 6 */
    uint8_t  pad[3];
    uint32_t scope_id; /* IPv6 link-local only */
    uint8_t  addr[16];
};

/* A client with at least one live connection. */
struct evpl_placement_client {
    struct evpl_placement_key key;
    uint32_t                  total;
    int                       num_counts;
    uint32_t                 *counts; /* indexed by slot, 0 beyond num_counts */
    UT_hash_handle            hh;
};

struct evpl_placement_slot {
    int      attached;
    uint32_t total;
};

struct evpl_placement {
    const struct evpl_placement_policy *policy;
    atomic_uint                         refs;
    evpl_mutex_t                        lock;

    /* Everything below is protected by lock. */
    struct evpl_placement_client       *clients;
    struct evpl_placement_slot         *slots;
    int                                *order; /* attached slots, attach order */
    struct evpl_placement_load         *load;  /* scratch for choose() */
    int                                 num_slots;
    int                                 max_slots; /* size of the three arrays */
    int                                 num_attached;
    uint32_t                            total;
};

struct evpl_placement_token {
    struct evpl_placement        *placement;
    struct evpl_placement_client *client; /* NULL if the peer has no key */
    int                           slot;
};

static int
evpl_placement_round_robin(
    const struct evpl_placement_load *load,
    int                               num_workers,
    int                               rotor)
{
    (void) load;
    (void) num_workers;

    return rotor;
} /* evpl_placement_round_robin */

/* Fewest connections from this client, then fewest connections, then the
 * first such worker at or after the rotor. */
static int
evpl_placement_client_balanced(
    const struct evpl_placement_load *load,
    int                               num_workers,
    int                               rotor)
{
    int best = rotor;

    for (int i = 1; i < num_workers; i++) {
        int candidate = (rotor + i) % num_workers;

        if (load[candidate].client < load[best].client ||
            (load[candidate].client == load[best].client &&
             load[candidate].total < load[best].total)) {
            best = candidate;
        }
    }

    return best;
} /* evpl_placement_client_balanced */

/* The registry.  The first entry is the default. */
static const struct evpl_placement_policy evpl_placement_policies[] = {
    {
        .name         = "round_robin",
        .needs_counts = 0,
        .choose       = evpl_placement_round_robin,
    },
    {
        .name         = "client_balanced",
        .needs_counts = 1,
        .choose       = evpl_placement_client_balanced,
    },
};

#define EVPL_PLACEMENT_NUM_POLICIES \
        (sizeof(evpl_placement_policies) / sizeof(evpl_placement_policies[0]))

const struct evpl_placement_policy *
evpl_placement_policy_default(void)
{
    return &evpl_placement_policies[0];
} /* evpl_placement_policy_default */

const struct evpl_placement_policy *
evpl_placement_policy_find(const char *name)
{
    if (!name) {
        return NULL;
    }

    for (size_t i = 0; i < EVPL_PLACEMENT_NUM_POLICIES; i++) {
        if (strcmp(evpl_placement_policies[i].name, name) == 0) {
            return &evpl_placement_policies[i];
        }
    }

    return NULL;
} /* evpl_placement_policy_find */

SYMBOL_EXPORT const char *
evpl_listener_placement_name(unsigned int index)
{
    return index < EVPL_PLACEMENT_NUM_POLICIES ?
           evpl_placement_policies[index].name : NULL;
} /* evpl_listener_placement_name */

SYMBOL_EXPORT int
evpl_listener_placement_is_valid(const char *name)
{
    return evpl_placement_policy_find(name) != NULL;
} /* evpl_listener_placement_is_valid */

/* Fill key from address.  Returns 0 if the address identifies no client. */
static int
evpl_placement_key_init(
    struct evpl_placement_key *key,
    const struct evpl_address *address)
{
    const struct sockaddr_in  *sin;
    const struct sockaddr_in6 *sin6;

    memset(key, 0, sizeof(*key));

    if (!address || !address->addr) {
        return 0;
    }

    switch (address->addr->sa_family) {
        case AF_INET:
            if (address->addrlen < sizeof(*sin)) {
                return 0;
            }
            sin         = (const struct sockaddr_in *) address->addr;
            key->family = 4;
            memcpy(key->addr, &sin->sin_addr, 4);
            return 1;

        case AF_INET6:
            if (address->addrlen < sizeof(*sin6)) {
                return 0;
            }
            sin6 = (const struct sockaddr_in6 *) address->addr;

            if (IN6_IS_ADDR_V4MAPPED(&sin6->sin6_addr)) {
                key->family = 4;
                memcpy(key->addr, (const uint8_t *) &sin6->sin6_addr + 12, 4);
                return 1;
            }

            key->family = 6;
            memcpy(key->addr, &sin6->sin6_addr, 16);

            if (IN6_IS_ADDR_LINKLOCAL(&sin6->sin6_addr)) {
                key->scope_id = sin6->sin6_scope_id;
            }
            return 1;

        default:
            return 0;
    } /* switch */
} /* evpl_placement_key_init */

SYMBOL_EXPORT struct evpl_placement *
evpl_placement_create(const char *policy_name)
{
    const struct evpl_placement_policy *policy;
    struct evpl_placement              *placement;

    policy = evpl_placement_policy_find(policy_name);

    if (!policy) {
        return NULL;
    }

    placement         = evpl_zalloc(sizeof(*placement));
    placement->policy = policy;
    atomic_init(&placement->refs, 1);
    evpl_mutex_init(&placement->lock, NULL);

    placement->max_slots = EVPL_PLACEMENT_INITIAL_SLOTS;
    placement->slots     = evpl_calloc(placement->max_slots, sizeof(*placement->slots));
    placement->order     = evpl_calloc(placement->max_slots, sizeof(*placement->order));
    placement->load      = evpl_calloc(placement->max_slots, sizeof(*placement->load));

    return placement;
} /* evpl_placement_create */

static void
evpl_placement_unref(struct evpl_placement *placement)
{
    if (atomic_fetch_sub_explicit(&placement->refs, 1, memory_order_acq_rel) != 1) {
        return;
    }

    /* Clients go with their last token, so none can be left. */
    evpl_core_assert(!placement->clients && !placement->total);

    evpl_mutex_destroy(&placement->lock);
    evpl_free(placement->slots);
    evpl_free(placement->order);
    evpl_free(placement->load);
    evpl_free(placement);
} /* evpl_placement_unref */

SYMBOL_EXPORT void
evpl_placement_destroy(struct evpl_placement *placement)
{
    evpl_placement_unref(placement);
} /* evpl_placement_destroy */

SYMBOL_EXPORT int
evpl_placement_attach(struct evpl_placement *placement)
{
    int slot;

    evpl_mutex_lock(&placement->lock);

    for (slot = 0; slot < placement->num_slots; slot++) {
        if (!placement->slots[slot].attached && !placement->slots[slot].total) {
            break;
        }
    }

    if (slot == placement->num_slots) {
        if (slot == placement->max_slots) {
            placement->max_slots *= 2;
            placement->slots      = evpl_realloc(placement->slots,
                                                 placement->max_slots * sizeof(*placement->slots));
            placement->order = evpl_realloc(placement->order,
                                            placement->max_slots * sizeof(*placement->order));
            placement->load = evpl_realloc(placement->load,
                                           placement->max_slots * sizeof(*placement->load));
        }
        placement->num_slots++;
    }

    placement->slots[slot].attached = 1;
    placement->slots[slot].total    = 0;

    placement->order[placement->num_attached++] = slot;

    evpl_mutex_unlock(&placement->lock);

    return slot;
} /* evpl_placement_attach */

SYMBOL_EXPORT void
evpl_placement_detach(
    struct evpl_placement *placement,
    int                    slot)
{
    evpl_mutex_lock(&placement->lock);

    for (int i = 0; i < placement->num_attached; i++) {
        if (placement->order[i] == slot) {
            memmove(&placement->order[i], &placement->order[i + 1],
                    (placement->num_attached - i - 1) * sizeof(*placement->order));
            placement->num_attached--;
            placement->slots[slot].attached = 0;
            break;
        }
    }

    evpl_mutex_unlock(&placement->lock);
} /* evpl_placement_detach */

SYMBOL_EXPORT struct evpl_placement_token *
evpl_placement_acquire(
    struct evpl_placement     *placement,
    const struct evpl_address *remote,
    int                        rotor,
    int                       *index)
{
    struct evpl_placement_client *client = NULL;
    struct evpl_placement_token  *token;
    struct evpl_placement_key     key;
    int                           have_key, chosen, slot;

    have_key = evpl_placement_key_init(&key, remote);

    token            = evpl_zalloc(sizeof(*token));
    token->placement = placement;

    evpl_mutex_lock(&placement->lock);

    evpl_core_assert(rotor >= 0 && rotor < placement->num_attached);

    if (have_key) {
        HASH_FIND(hh, placement->clients, &key, sizeof(key), client);

        if (!client) {
            client      = evpl_zalloc(sizeof(*client));
            client->key = key;
            HASH_ADD(hh, placement->clients, key, sizeof(client->key), client);
        }
    }

    for (int i = 0; i < placement->num_attached; i++) {
        slot                      = placement->order[i];
        placement->load[i].total  = placement->slots[slot].total;
        placement->load[i].client =
            client && client->counts && slot < client->num_counts ?
            client->counts[slot] : 0;
    }

    chosen = placement->policy->choose(placement->load, placement->num_attached, rotor);
    slot   = placement->order[chosen];

    if (client) {
        if (!client->counts || slot >= client->num_counts) {
            client->counts = evpl_realloc(client->counts,
                                          placement->max_slots * sizeof(*client->counts));
            memset(client->counts + client->num_counts, 0,
                   (placement->max_slots - client->num_counts) * sizeof(*client->counts));
            client->num_counts = placement->max_slots;
        }
        client->counts[slot]++;
        client->total++;
    }

    placement->slots[slot].total++;
    placement->total++;

    atomic_fetch_add_explicit(&placement->refs, 1, memory_order_relaxed);

    token->client = client;
    token->slot   = slot;

    evpl_mutex_unlock(&placement->lock);

    *index = chosen;

    return token;
} /* evpl_placement_acquire */

SYMBOL_EXPORT void
evpl_placement_token_release(struct evpl_placement_token *token)
{
    struct evpl_placement        *placement = token->placement;
    struct evpl_placement_client *client    = token->client;

    evpl_mutex_lock(&placement->lock);

    placement->slots[token->slot].total--;
    placement->total--;

    if (client) {
        client->counts[token->slot]--;

        if (--client->total == 0) {
            HASH_DEL(placement->clients, client);
            evpl_free(client->counts);
            evpl_free(client);
        }
    }

    evpl_mutex_unlock(&placement->lock);

    evpl_free(token);
    evpl_placement_unref(placement);
} /* evpl_placement_token_release */

SYMBOL_EXPORT void
evpl_placement_stats(
    struct evpl_placement *placement,
    uint32_t              *connections,
    uint32_t              *clients,
    int                   *slots)
{
    evpl_mutex_lock(&placement->lock);
    *connections = placement->total;
    *clients     = HASH_COUNT(placement->clients);
    *slots       = placement->num_slots;
    evpl_mutex_unlock(&placement->lock);
} /* evpl_placement_stats */
