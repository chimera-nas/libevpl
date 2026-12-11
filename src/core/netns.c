// SPDX-FileCopyrightText: 2026 Ben Jarvis
//
// SPDX-License-Identifier: LGPL-2.1-only

#ifdef __linux__
#ifndef _GNU_SOURCE
#define _GNU_SOURCE 1
#endif /* ifndef _GNU_SOURCE */
#include <fcntl.h>
#include <limits.h>
#include <sched.h>
#include <unistd.h>
#endif /* ifdef __linux__ */

#include <errno.h>
#include <stdio.h>
#include <string.h>

#include "core/logging.h"
#include "core/netns.h"

#ifndef NAME_MAX
#define NAME_MAX 255
#endif /* ifndef NAME_MAX */

int
evpl_netns_path(
    char       *path,
    size_t      len,
    const char *name)
{
    int n;

    if (!name || !name[0] || strchr(name, '/') ||
        strcmp(name, ".") == 0 || strcmp(name, "..") == 0) {
        return EINVAL;
    }

    if (strlen(name) > NAME_MAX) {
        return ENAMETOOLONG;
    }

    n = snprintf(path, len, "/run/netns/%s", name);

    if (n < 0 || (size_t) n >= len) {
        return ENAMETOOLONG;
    }

    return 0;
} /* evpl_netns_path */

#ifdef __linux__

/*
 * setns(2) with CLONE_NEWNET moves the calling thread only.  A socket keeps
 * the namespace it was created in, and an accepted socket inherits its
 * listening socket's, so the scope is needed only around socket().
 */
int
evpl_netns_scope_enter(
    struct evpl_netns_scope *scope,
    const char              *path)
{
    int fd, rc, err;

    scope->orig_fd = -1;

    if (!path || !path[0]) {
        return 0;
    }

    scope->orig_fd = open("/proc/thread-self/ns/net", O_RDONLY | O_CLOEXEC);

    if (scope->orig_fd < 0) {
        return errno;
    }

    fd = open(path, O_RDONLY | O_CLOEXEC);

    if (fd < 0) {
        err = errno;
        close(scope->orig_fd);
        scope->orig_fd = -1;
        return err;
    }

    rc  = setns(fd, CLONE_NEWNET);
    err = errno;
    close(fd);

    if (rc) {
        /* A failed setns leaves the thread where it was. */
        close(scope->orig_fd);
        scope->orig_fd = -1;
        return err;
    }

    return 0;
} /* evpl_netns_scope_enter */

void
evpl_netns_scope_leave(struct evpl_netns_scope *scope)
{
    if (scope->orig_fd < 0) {
        return;
    }

    /* Going back to the namespace we came from fails only on a kernel or
     * descriptor bug.  A thread left in the other namespace would create
     * every later socket there, so stop rather than carry on. */
    evpl_core_abort_if(setns(scope->orig_fd, CLONE_NEWNET) != 0,
                       "setns back to the original network namespace failed: %s",
                       strerror(errno));

    close(scope->orig_fd);
    scope->orig_fd = -1;
} /* evpl_netns_scope_leave */

#else  /* ifdef __linux__ */

int
evpl_netns_scope_enter(
    struct evpl_netns_scope *scope,
    const char              *path)
{
    scope->orig_fd = -1;

    return (path && path[0]) ? ENOTSUP : 0;
} /* evpl_netns_scope_enter */

void
evpl_netns_scope_leave(struct evpl_netns_scope *scope)
{
    (void) scope;
} /* evpl_netns_scope_leave */

#endif /* ifdef __linux__ */
