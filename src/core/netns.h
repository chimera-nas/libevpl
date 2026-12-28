// SPDX-FileCopyrightText: 2026 Ben Jarvis
//
// SPDX-License-Identifier: LGPL-2.1-only

#pragma once

#include <stddef.h>

/* Room for "/run/netns/" plus a name of at most NAME_MAX bytes. */
#define EVPL_NETNS_PATH_MAX 272

/*
 * Build the path of the named network namespace, /run/netns/<name>, into
 * path.  The name must be non-empty, must not be "." or "..", and must not
 * contain '/', so the path cannot leave /run/netns.  Returns 0, EINVAL for
 * a refused name, or ENAMETOOLONG.
 */
int
evpl_netns_path(
    char       *path,
    size_t      len,
    const char *name);

/* A thread's stay in another network namespace. */
struct evpl_netns_scope {
    int orig_fd;
};

/*
 * Move the calling thread, and only it, into the network namespace at path
 * (from evpl_netns_path).  NULL or "" leaves the thread where it is.
 * Returns 0 or an errno value; on error the thread is still in its own
 * namespace and nothing is left open.  Every successful enter must be
 * followed by evpl_netns_scope_leave on the same thread.
 */
int
evpl_netns_scope_enter(
    struct evpl_netns_scope *scope,
    const char              *path);

/*
 * Return the calling thread to the namespace it was in before the enter.
 * Aborts the process if that fails: the thread would otherwise create every
 * later socket in the wrong namespace.
 */
void
evpl_netns_scope_leave(
    struct evpl_netns_scope *scope);
