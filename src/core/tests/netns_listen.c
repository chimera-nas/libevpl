// SPDX-FileCopyrightText: 2026 Ben Jarvis
//
// SPDX-License-Identifier: LGPL-2.1-only

/*
 * Listening and connecting inside a named network namespace.
 *
 * Two namespaces, A and B, are created under /run/netns.  A listener opened
 * in A with a label is reachable from A only, not from the namespace the
 * test runs in and not from B, and a connection it accepts carries the label
 * and the listen id.  A plain evpl_listen still lands in the caller's own
 * namespace and its connections carry no label.  evpl_unlisten closes one
 * listening socket only, leaves accepted connections alone and leaks no file
 * descriptor.  evpl_connect_ns reaches a listener that exists only inside the
 * named namespace.  Bad names, a missing namespace, a protocol other than
 * socket TCP (UDP included) and a caller without CAP_SYS_ADMIN all get an
 * error, not a crash, and a listen that fails after the namespace was
 * entered returns the errno of the failing call (EADDRINUSE,
 * EADDRNOTAVAIL).  None of these paths, successful or not, leaks a
 * descriptor.
 *
 * The test first moves into a network and a mount namespace of its own,
 * with a private tmpfs on /run, so its fixed ports touch no other network
 * and the namespaces it creates under /run/netns vanish with the process
 * however it ends, abort and kill included.  "The test's own namespace"
 * below is that private network namespace.
 *
 * Needs root, the ip tool and permission to unshare, and is skipped (exit
 * 77) without them; as root, a failure to create a namespace fails the
 * test.
 */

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
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <linux/capability.h>

#include "tests/test_common.h"

#define CHECK(c) do { if (!(c)) { \
                          fprintf(stderr, "%s:%d: failed: %s\n", __FILE__, __LINE__, #c); \
                          exit(1); } \
} while (0)

#define PORT_A     18049
#define PORT_HOST  18050
#define PORT_OWN   18051
#define MAX_ACCEPT 128

struct accepted {
    struct evpl_bind *bind;
    char              label[EVPL_LABEL_MAX];
    uint64_t          listen_id;
    int               disconnected;
};

static struct accepted accepted[MAX_ACCEPT];
static int             num_accepted;
static int             client_connected;

static char            ns_a[64], ns_b[64];

static void
on_notify(
    struct evpl        *evpl,
    struct evpl_bind   *bind,
    struct evpl_notify *notify,
    void               *private_data)
{
    struct accepted *a = private_data;

    (void) evpl; (void) bind;

    if (notify->notify_type == EVPL_NOTIFY_DISCONNECTED && a) {
        a->disconnected = 1;
    }
} /* on_notify */

static void
on_client_notify(
    struct evpl        *evpl,
    struct evpl_bind   *bind,
    struct evpl_notify *notify,
    void               *private_data)
{
    (void) evpl; (void) bind; (void) private_data;

    if (notify->notify_type == EVPL_NOTIFY_CONNECTED) {
        client_connected = 1;
    }
} /* on_client_notify */

static void
on_accept(
    struct evpl             *evpl,
    struct evpl_bind        *bind,
    evpl_notify_callback_t  *notify,
    evpl_segment_callback_t *segment,
    void                   **conn_private,
    void                    *private_data)
{
    struct accepted *a;

    (void) evpl; (void) private_data;

    CHECK(num_accepted < MAX_ACCEPT);
    a            = &accepted[num_accepted++];
    a->bind      = bind;
    a->listen_id = evpl_bind_get_listen_id(bind);
    snprintf(a->label, sizeof(a->label), "%s", evpl_bind_get_label(bind));
    *notify       = on_notify;
    *segment      = NULL;
    *conn_private = a;
} /* on_accept */

static uint64_t
now_ms(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t) ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
} /* now_ms */

/* Run the loop until *flag reaches want or two seconds pass. */
static int
pump_until(
    struct evpl *evpl,
    int         *flag,
    int          want)
{
    uint64_t deadline = now_ms() + 2000;

    while (*flag < want && now_ms() < deadline) {
        evpl_continue(evpl);
    }
    return *flag >= want;
} /* pump_until */

static void
pump_for(
    struct evpl *evpl,
    int          ms)
{
    uint64_t deadline = now_ms() + ms;

    while (now_ms() < deadline) {
        evpl_continue(evpl);
    }
} /* pump_for */

/*
 * Connect a plain blocking TCP socket to 127.0.0.1:port from the named
 * namespace (NULL: the test's own).  Returns the socket, or -errno.
 */
static int
raw_connect(
    const char *ns,
    int         port)
{
    struct sockaddr_in sin;
    char               path[PATH_MAX];
    int                orig = -1, fd, s, err;

    if (ns) {
        orig = open("/proc/thread-self/ns/net", O_RDONLY | O_CLOEXEC);
        CHECK(orig >= 0);
        snprintf(path, sizeof(path), "/run/netns/%s", ns);
        fd = open(path, O_RDONLY | O_CLOEXEC);
        CHECK(fd >= 0);
        CHECK(setns(fd, CLONE_NEWNET) == 0);
        close(fd);
    }

    s = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    CHECK(s >= 0);

    if (ns) {
        CHECK(setns(orig, CLONE_NEWNET) == 0);
        close(orig);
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
} /* raw_connect */

static int
count_fds(void)
{
    DIR           *d = opendir("/proc/self/fd");
    struct dirent *e;
    int            n = 0;

    CHECK(d);
    while ((e = readdir(d))) {
        if (e->d_name[0] != '.') {
            n++;
        }
    }
    closedir(d);
    return n;
} /* count_fds */

/*
 * Give the process its own network namespace, with lo up, and its own mount
 * namespace with a private tmpfs on /run, so that /run/netns and every
 * namespace bind-mounted there go away when the process exits, whatever the
 * cause.  Must run before any thread exists: unshare() moves only the
 * calling thread, and a thread that already exists would stay in the old
 * namespaces, so the test checks it is still single-threaded.  Returns 0,
 * 77 when the kernel refuses (EPERM), or 1.
 */
static int
private_run(void)
{
    DIR           *d = opendir("/proc/self/task");
    struct dirent *e;
    int            threads = 0;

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
        fprintf(stderr, "private_run: %d threads before unshare, want 1\n", threads);
        return 1;
    }

    if (unshare(CLONE_NEWNS | CLONE_NEWNET) != 0) {
        int err = errno;

        fprintf(stderr, "unshare(CLONE_NEWNS | CLONE_NEWNET): %s\n", strerror(err));
        return err == EPERM ? 77 : 1;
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
} /* private_run */

/* Poll the loop until the descriptor count equals want, or two seconds pass;
 * want < 0 waits until the count holds still for 100 ms.  Returns the last
 * count. */
static int
settle_fds(
    struct evpl *evpl,
    int          want)
{
    uint64_t deadline = now_ms() + 2000, still_since = now_ms();
    int      n        = count_fds(), m;

    while (now_ms() < deadline) {
        if (want >= 0 && n == want) {
            break;
        }
        pump_for(evpl, 10);
        m = count_fds();
        if (m != n) {
            n           = m;
            still_since = now_ms();
        } else if (want < 0 && now_ms() - still_since >= 100) {
            break;
        }
    }
    return n;
} /* settle_fds */

static int
make_netns(const char *name)
{
    char cmd[256];

    snprintf(cmd, sizeof(cmd), "ip netns add %s && ip -n %s link set lo up", name, name);
    return system(cmd);
} /* make_netns */

/*
 * In a child with CAP_SYS_ADMIN dropped from its effective set, a listen in
 * a namespace must fail with EPERM and the child must not crash.  Runs before
 * the parent creates any evpl thread, so the fork is clean.
 */
static void
check_no_cap_sys_admin(void)
{
    pid_t pid = fork();
    int   status;

    CHECK(pid >= 0);

    if (pid == 0) {
        struct __user_cap_header_struct hdr = { _LINUX_CAPABILITY_VERSION_3, 0 };
        struct __user_cap_data_struct   data[2];
        struct evpl_listener           *listener;
        struct evpl                    *evpl;
        struct evpl_endpoint           *ep;
        uint64_t                        id = 0;
        int                             rc, fds;

        if (syscall(SYS_capget, &hdr, data) != 0) {
            _exit(2);
        }
        data[CAP_SYS_ADMIN / 32].effective &= ~(1u << (CAP_SYS_ADMIN % 32));
        if (syscall(SYS_capset, &hdr, data) != 0) {
            _exit(3);
        }

        listener = evpl_listener_create();
        evpl     = evpl_create(NULL);
        ep       = evpl_endpoint_create("127.0.0.1", PORT_A);
        rc       = evpl_listen_ns(listener, EVPL_STREAM_SOCKET_TCP, ep, ns_a, "label-a", &id);
        if (rc != EPERM || id != 0) {
            _exit(4);
        }

        /* The EPERM paths of listen and connect leave no descriptor. */
        fds = count_fds();
        for (int i = 0; i < 20; i++) {
            if (evpl_listen_ns(listener, EVPL_STREAM_SOCKET_TCP, ep, ns_a, "label-a", &id) != EPERM ||
                evpl_connect_ns(evpl, EVPL_STREAM_SOCKET_TCP, NULL, ep, ns_a,
                                on_client_notify, NULL, NULL) != NULL) {
                _exit(5);
            }
        }
        if (count_fds() != fds) {
            _exit(6);
        }

        evpl_listener_destroy(listener);
        evpl_destroy(evpl);
        _exit(0);
    }

    CHECK(waitpid(pid, &status, 0) == pid);
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        fprintf(stderr, "no-CAP_SYS_ADMIN child: status 0x%x\n", status);
        exit(1);
    }
} /* check_no_cap_sys_admin */

int
main(void)
{
    struct evpl          *evpl;
    struct evpl_listener *listener;
    struct evpl_endpoint *ep_a, *ep_host, *ep_absent, *ep_udp;
    struct evpl_bind     *client;
    char                  longname[300];
    uint64_t              id_a = 0, id_b = 0, id_x = 0;
    int                   s, s_b, fds_before, fds_after, rc;

    if (geteuid() != 0) {
        fprintf(stderr, "skipped: needs root to create network namespaces\n");
        return 77;
    }

    if (system("ip -V >/dev/null 2>&1") != 0) {
        fprintf(stderr, "skipped: the ip tool is missing\n");
        return 77;
    }

    rc = private_run();
    if (rc) {
        if (rc == 77) {
            fprintf(stderr, "skipped: cannot create a mount namespace\n");
        }
        return rc;
    }

    snprintf(ns_a, sizeof(ns_a), "evplnsl-a-%d", getpid());
    snprintf(ns_b, sizeof(ns_b), "evplnsl-b-%d", getpid());

    /* Root with a private /run: failing here is a failure, not a skip. */
    if (make_netns(ns_a) != 0 || make_netns(ns_b) != 0) {
        fprintf(stderr, "ip netns add failed\n");
        return 1;
    }

    check_no_cap_sys_admin();

    test_evpl_config();

    {
        /* evpl_continue must return when idle so the loops below can time out. */
        struct evpl_thread_config *config = evpl_thread_config_init();

        evpl_thread_config_set_wait_ms(config, 10);
        evpl = evpl_create(config);
    }
    listener = evpl_listener_create();
    ep_a     = evpl_endpoint_create("127.0.0.1", PORT_A);
    ep_host  = evpl_endpoint_create("127.0.0.1", PORT_HOST);
    /* No interface in any namespace here has this address. */
    ep_absent = evpl_endpoint_create("192.0.2.77", PORT_A);
    ep_udp    = evpl_endpoint_create("127.0.0.1", PORT_A);

    evpl_listener_attach(evpl, listener, on_accept, NULL);

    /* Names that would leave /run/netns, or are empty, are refused. */
    CHECK(evpl_listen_ns(listener, EVPL_STREAM_SOCKET_TCP, ep_a, "", "x", &id_x) == EINVAL);
    CHECK(evpl_listen_ns(listener, EVPL_STREAM_SOCKET_TCP, ep_a, ".", "x", &id_x) == EINVAL);
    CHECK(evpl_listen_ns(listener, EVPL_STREAM_SOCKET_TCP, ep_a, "..", "x", &id_x) == EINVAL);
    CHECK(evpl_listen_ns(listener, EVPL_STREAM_SOCKET_TCP, ep_a, "../a", "x", &id_x) == EINVAL);
    CHECK(evpl_listen_ns(listener, EVPL_STREAM_SOCKET_TCP, ep_a, "/proc/1/ns/net", "x", &id_x) == EINVAL);
    memset(longname, 'n', sizeof(longname) - 1);
    longname[sizeof(longname) - 1] = '\0';
    CHECK(evpl_listen_ns(listener, EVPL_STREAM_SOCKET_TCP, ep_a, longname, "x", &id_x) == ENAMETOOLONG);

    /* A label that does not fit is refused, not truncated. */
    memset(longname, 'l', EVPL_LABEL_MAX);
    longname[EVPL_LABEL_MAX] = '\0';
    CHECK(evpl_listen_ns(listener, EVPL_STREAM_SOCKET_TCP, ep_a, ns_a, longname, &id_x) == EINVAL);

    /* Only socket TCP listens in a namespace. */
    CHECK(evpl_listen_ns(listener, EVPL_DATAGRAM_SOCKET_UDP, ep_udp, ns_a, "x", &id_x) == ENOTSUP);
    CHECK(evpl_listen_ns(listener, EVPL_STREAM_INPROC, evpl_endpoint_create_inproc("nsl"),
                         ns_a, "x", &id_x) == ENOTSUP);

    /* A namespace that does not exist. */
    CHECK(evpl_listen_ns(listener, EVPL_STREAM_SOCKET_TCP, ep_a, "evplnsl-missing", "x", &id_x) == ENOENT);
    CHECK(id_x == 0);

    /* Listen in A with a label; then in B on the same port. */
    CHECK(evpl_listen_ns(listener, EVPL_STREAM_SOCKET_TCP, ep_a, ns_a, "label-a", &id_a) == 0);
    CHECK(id_a != 0);
    CHECK(raw_connect(ns_b, PORT_A) == -ECONNREFUSED);
    CHECK(raw_connect(NULL, PORT_A) == -ECONNREFUSED);

    /* The namespace is entered but the listen itself fails: the cause comes
     * back as an errno and the id is not written. */
    id_x = 12345;
    CHECK(evpl_listen_ns(listener, EVPL_STREAM_SOCKET_TCP, ep_a, ns_a, "dup", &id_x) == EADDRINUSE);
    CHECK(evpl_listen_ns(listener, EVPL_STREAM_SOCKET_TCP, ep_absent, ns_a, "absent", &id_x) ==
          EADDRNOTAVAIL);
    CHECK(id_x == 12345);
    /* A plain evpl_listen keeps its -1. */
    CHECK(evpl_listen(listener, EVPL_STREAM_SOCKET_TCP, ep_absent) == -1);
    CHECK(evpl_listen_ns(listener, EVPL_STREAM_SOCKET_TCP, ep_a, ns_b, "label-b", &id_b) == 0);
    CHECK(id_b != 0 && id_b != id_a);

    /* A plain listen afterwards lands in our own namespace again, which also
     * shows the listener thread left A and B behind. */
    CHECK(evpl_listen(listener, EVPL_STREAM_SOCKET_TCP, ep_host) == 0);

    /* PORT_A is reachable from A and B, each through its own listener, and
     * not from here. */
    CHECK(raw_connect(NULL, PORT_A) == -ECONNREFUSED);

    s = raw_connect(ns_a, PORT_A);
    CHECK(s >= 0);
    CHECK(pump_until(evpl, &num_accepted, 1));
    CHECK(strcmp(accepted[0].label, "label-a") == 0);
    CHECK(accepted[0].listen_id == id_a);

    s_b = raw_connect(ns_b, PORT_A);
    CHECK(s_b >= 0);
    CHECK(pump_until(evpl, &num_accepted, 2));
    CHECK(strcmp(accepted[1].label, "label-b") == 0);
    CHECK(accepted[1].listen_id == id_b);
    close(s_b);

    /* PORT_HOST is reachable from here only; its connections carry nothing. */
    CHECK(raw_connect(ns_a, PORT_HOST) == -ECONNREFUSED);
    CHECK(raw_connect(ns_b, PORT_HOST) == -ECONNREFUSED);
    {
        int h = raw_connect(NULL, PORT_HOST);

        CHECK(h >= 0);
        CHECK(pump_until(evpl, &num_accepted, 3));
        CHECK(accepted[2].label[0] == '\0');
        CHECK(accepted[2].listen_id == 0);
        close(h);
    }

    /* evpl_connect_ns reaches B's listener, which exists only in B. */
    CHECK(evpl_connect_ns(evpl, EVPL_STREAM_INPROC, NULL, evpl_endpoint_create_inproc("nsl"),
                          ns_b, on_client_notify, NULL, NULL) == NULL);
    CHECK(evpl_connect_ns(evpl, EVPL_DATAGRAM_SOCKET_UDP, NULL, ep_udp, ns_b,
                          on_client_notify, NULL, NULL) == NULL);
    CHECK(evpl_connect_ns(evpl, EVPL_STREAM_SOCKET_TCP, NULL, ep_a, "..",
                          on_client_notify, NULL, NULL) == NULL);
    CHECK(evpl_connect_ns(evpl, EVPL_STREAM_SOCKET_TCP, NULL, ep_a, "evplnsl-missing",
                          on_client_notify, NULL, NULL) == NULL);
    client = evpl_connect_ns(evpl, EVPL_STREAM_SOCKET_TCP, NULL, ep_a, ns_b,
                             on_client_notify, NULL, NULL);
    CHECK(client);
    CHECK(pump_until(evpl, &num_accepted, 4));
    CHECK(pump_until(evpl, &client_connected, 1));
    CHECK(strcmp(accepted[3].label, "label-b") == 0);
    CHECK(accepted[3].listen_id == id_b);
    evpl_close(evpl, client);

    /* A label and an id with no namespace: the listen lands in the
     * listener thread's own namespace and its connections carry both. */
    {
        struct evpl_endpoint *ep_own = evpl_endpoint_create("127.0.0.1", PORT_OWN);
        uint64_t              id_own = 0;
        int                   n      = num_accepted, h;

        CHECK(evpl_listen_ns(listener, EVPL_STREAM_SOCKET_TCP, ep_own, NULL, "label-own",
                             &id_own) == 0);
        CHECK(id_own != 0 && id_own != id_a && id_own != id_b);
        CHECK(raw_connect(ns_a, PORT_OWN) == -ECONNREFUSED);
        h = raw_connect(NULL, PORT_OWN);
        CHECK(h >= 0);
        CHECK(pump_until(evpl, &num_accepted, n + 1));
        CHECK(strcmp(accepted[n].label, "label-own") == 0);
        CHECK(accepted[n].listen_id == id_own);
        close(h);
        CHECK(pump_until(evpl, &accepted[n].disconnected, 1));
        CHECK(evpl_unlisten(listener, id_own) == 0);
        CHECK(raw_connect(NULL, PORT_OWN) == -ECONNREFUSED);
        CHECK(evpl_unlisten(listener, id_own) == ENOENT);
        evpl_endpoint_close(ep_own);
    }

    /* Unlisten A: the listening socket is closed by the time the call
     * returns, and the connection it accepted stays. */
    CHECK(evpl_unlisten(listener, id_a) == 0);
    CHECK(raw_connect(ns_a, PORT_A) == -ECONNREFUSED);
    CHECK(evpl_unlisten(listener, id_a) == ENOENT);
    CHECK(evpl_unlisten(listener, 0) == ENOENT);
    pump_for(evpl, 100);
    CHECK(!accepted[0].disconnected);
    close(s);
    CHECK(pump_until(evpl, &accepted[0].disconnected, 1));

    /* B's listener is untouched by the unlisten of A. */
    {
        int n = num_accepted;

        s_b = raw_connect(ns_b, PORT_A);
        CHECK(s_b >= 0);
        CHECK(pump_until(evpl, &num_accepted, n + 1));
        CHECK(accepted[n].listen_id == id_b);
        close(s_b);
        CHECK(pump_until(evpl, &accepted[n].disconnected, 1));
    }

    /* listen_ns and unlisten in a loop, on the same address each time, leave
     * no descriptor behind. */
    CHECK(evpl_listen_ns(listener, EVPL_STREAM_SOCKET_TCP, ep_a, ns_a, "warm", &id_x) == 0);
    CHECK(evpl_unlisten(listener, id_x) == 0);
    /* Let binds closed earlier finish closing before the first count. */
    fds_before = settle_fds(evpl, -1);
    for (int i = 0; i < 50; i++) {
        struct evpl_bind *c;
        int               n = num_accepted;

        CHECK(evpl_listen_ns(listener, EVPL_STREAM_SOCKET_TCP, ep_a, ns_a, "loop", &id_x) == 0);
        CHECK(evpl_listen_ns(listener, EVPL_STREAM_SOCKET_TCP, ep_a, ns_a, "loop", &id_x) == EADDRINUSE);
        CHECK(evpl_unlisten(listener, id_x) == 0);
        CHECK(evpl_listen_ns(listener, EVPL_STREAM_SOCKET_TCP, ep_a, "evplnsl-missing", "loop",
                             &id_x) == ENOENT);
        CHECK(evpl_listen_ns(listener, EVPL_STREAM_SOCKET_TCP, ep_absent, ns_a, "loop",
                             &id_x) == EADDRNOTAVAIL);

        /* connect_ns: failures, then one connection to B's listener, closed. */
        CHECK(evpl_connect_ns(evpl, EVPL_STREAM_SOCKET_TCP, NULL, ep_a, "evplnsl-missing",
                              on_client_notify, NULL, NULL) == NULL);
        CHECK(evpl_connect_ns(evpl, EVPL_DATAGRAM_SOCKET_UDP, NULL, ep_udp, ns_b,
                              on_client_notify, NULL, NULL) == NULL);
        c = evpl_connect_ns(evpl, EVPL_STREAM_SOCKET_TCP, NULL, ep_a, ns_b,
                            on_client_notify, NULL, NULL);
        CHECK(c);
        CHECK(pump_until(evpl, &num_accepted, n + 1));
        CHECK(accepted[n].listen_id == id_b);
        evpl_close(evpl, c);
        CHECK(pump_until(evpl, &accepted[n].disconnected, 1));
    }
    fds_after = settle_fds(evpl, fds_before);
    if (fds_after != fds_before) {
        fprintf(stderr, "fd leak: %d before, %d after\n", fds_before, fds_after);
        return 1;
    }

    /* Close what is left before tearing down. */
    for (int i = 0; i < num_accepted; i++) {
        if (!accepted[i].disconnected) {
            evpl_close(evpl, accepted[i].bind);
        }
    }
    pump_for(evpl, 50);

    /* Binds are recycled: outbound binds made now reuse the binds closed
     * above, most of them labelled, and must not keep a label or an id. */
    {
        struct evpl_bind *c[4];
        int               n = num_accepted;

        for (int i = 0; i < 4; i++) {
            c[i] = evpl_connect(evpl, EVPL_STREAM_SOCKET_TCP, NULL, ep_host,
                                on_client_notify, NULL, NULL);
            CHECK(c[i]);
            CHECK(evpl_bind_get_label(c[i])[0] == '\0');
            CHECK(evpl_bind_get_listen_id(c[i]) == 0);
        }
        CHECK(pump_until(evpl, &num_accepted, n + 4));
        for (int i = 0; i < 4; i++) {
            evpl_close(evpl, c[i]);
            CHECK(pump_until(evpl, &accepted[n + i].disconnected, 1));
        }
    }

    evpl_listener_destroy(listener);
    evpl_endpoint_close(ep_a);
    evpl_endpoint_close(ep_host);
    evpl_endpoint_close(ep_absent);
    evpl_endpoint_close(ep_udp);
    evpl_destroy(evpl);

    fprintf(stderr, "netns_listen: ok\n");
    return 0;
} /* main */
