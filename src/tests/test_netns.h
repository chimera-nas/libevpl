// SPDX-FileCopyrightText: 2026 Ben Jarvis
//
// SPDX-License-Identifier: LGPL-2.1-only

/*
 * Helpers for tests that create named network namespaces under /run/netns.
 *
 * test_netns_isolate() moves the test into a network and a mount namespace of
 * its own, with lo up and a private tmpfs on /run, so its fixed ports touch no
 * other network and every namespace it creates under /run/netns vanishes
 * with the process however it ends, abort and kill included.  Call it first
 * in main(), before anything creates a thread.
 */

#pragma once

#ifndef _GNU_SOURCE
#define _GNU_SOURCE 1
#endif /* ifndef _GNU_SOURCE */
#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netinet/in.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

/*
 * Give the process its own network namespace, with lo up, and its own mount
 * namespace with a private tmpfs on /run.  unshare() moves only the calling
 * thread, and a thread that already exists would stay in the old namespaces,
 * so the process must still be single-threaded.
 *
 * Returns 0; 77, with the reason on stderr, when the test cannot run here
 * (not root, no ip tool, the kernel refuses the unshare with EPERM); 1 on
 * any other failure.  main() returns a non-zero value as its exit code.
 */
static inline int
test_netns_isolate(void)
{
    DIR           *d;
    struct dirent *e;
    int            threads = 0;

    if (geteuid() != 0) {
        fprintf(stderr, "skipped: needs root to create network namespaces\n");
        return 77;
    }

    if (system("ip -V >/dev/null 2>&1") != 0) {
        fprintf(stderr, "skipped: the ip tool is missing\n");
        return 77;
    }

    d = opendir("/proc/self/task");
    if (!d) {
        fprintf(stderr, "opendir /proc/self/task: %s\n", strerror(errno));
        return 1;
    }
    while ((e = readdir(d))) {
        if (e->d_name[0] != '.') {
            threads++;
        }
    }
    closedir(d);
    if (threads != 1) {
        fprintf(stderr, "test_netns_isolate: %d threads before unshare, want 1\n", threads);
        return 1;
    }

    if (unshare(CLONE_NEWNS | CLONE_NEWNET) != 0) {
        int err = errno;

        fprintf(stderr, "unshare(CLONE_NEWNS | CLONE_NEWNET): %s\n", strerror(err));
        if (err == EPERM) {
            fprintf(stderr, "skipped: cannot create a mount namespace\n");
            return 77;
        }
        return 1;
    }
    if (system("ip link set lo up") != 0) {
        fprintf(stderr, "ip link set lo up failed\n");
        return 1;
    }
    if (mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) != 0 ||
        mount("none", "/run", "tmpfs", 0, "mode=0755") != 0 ||
        mkdir("/run/netns", 0755) != 0) {
        fprintf(stderr, "private /run: %s\n", strerror(errno));
        return 1;
    }
    return 0;
} /* test_netns_isolate */

/* Create the named namespace with lo up.  Returns 0, or non-zero on failure,
 * which after test_netns_isolate() is a test failure, not a skip. */
static inline int
test_netns_add(const char *name)
{
    char cmd[256];

    snprintf(cmd, sizeof(cmd), "ip netns add %s && ip -n %s link set lo up", name, name);
    return system(cmd);
} /* test_netns_add */

/*
 * Connect a plain blocking TCP socket to 127.0.0.1:port from the named
 * namespace (NULL: the test's own).  Returns the socket, or -errno of the
 * connect.  Failing to enter or leave the namespace exits the test with 1.
 */
static inline int
test_netns_connect(
    const char *ns,
    int         port)
{
    struct sockaddr_in sin;
    char               path[PATH_MAX];
    int                orig = -1, fd, s, err;

    if (ns) {
        orig = open("/proc/thread-self/ns/net", O_RDONLY | O_CLOEXEC);
        snprintf(path, sizeof(path), "/run/netns/%s", ns);
        fd = open(path, O_RDONLY | O_CLOEXEC);
        if (orig < 0 || fd < 0 || setns(fd, CLONE_NEWNET) != 0) {
            fprintf(stderr, "test_netns_connect: cannot enter %s: %s\n", ns, strerror(errno));
            exit(1);
        }
        close(fd);
    }

    s   = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    err = errno;

    if (ns) {
        if (setns(orig, CLONE_NEWNET) != 0) {
            fprintf(stderr, "test_netns_connect: cannot leave %s: %s\n", ns, strerror(errno));
            exit(1);
        }
        close(orig);
    }

    if (s < 0) {
        fprintf(stderr, "test_netns_connect: socket: %s\n", strerror(err));
        exit(1);
    }

    memset(&sin, 0, sizeof(sin));
    sin.sin_family      = AF_INET;
    sin.sin_port        = htons(port);
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    if (connect(s, (struct sockaddr *) &sin, sizeof(sin)) != 0) {
        err = errno;
        close(s);
        return -err;
    }
    return s;
} /* test_netns_connect */
