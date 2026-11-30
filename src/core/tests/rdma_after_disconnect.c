// SPDX-FileCopyrightText: 2026 Ben Jarvis
//
// SPDX-License-Identifier: LGPL-2.1-only

#include "core/os.h"
/*
 * An RDMA operation queued on a bind from inside its DISCONNECTED
 * notification, or on the bind after it, could only complete after that
 * notification, which the contract forbids, so libevpl aborts and names the
 * call.  ctest passes this test when the abort message appears
 * (PASS_REGULAR_EXPRESSION); "no abort" or "callback ran" means the rule was
 * not enforced.
 *
 * The argument picks the scenario: "read" and "write" queue that operation
 * from inside DISCONNECTED, which the DISCONNECTING flag catches; "stale"
 * queues a read on the bind pointer after the bind was destroyed, which the
 * flags destroy leaves set catch (best effort: libevpl may have reused the
 * bind by then, and reuse resets them).  "plain" queues a read from inside
 * DISCONNECTED on a bind whose protocol has no RDMA: it aborts too, instead
 * of completing with ENOTSUP.
 *
 * ctest fails any test killed by a signal, whatever its output, so the
 * scenario runs in a child process that is expected to abort.  The child
 * inherits stderr, so its abort message reaches ctest's output.
 */

#include <stdio.h>
#include <string.h>
#include <signal.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>

#include "evpl/evpl.h"
#include "tests/test_common.h"

static struct evpl_iovec local;
static int               use_write, stale;

static void
completed(
    int   status,
    void *arg)
{
    (void) arg;
    fprintf(stderr, "callback ran with %d\n", status);
} /* completed */

static void
notify(
    struct evpl        *evpl,
    struct evpl_bind   *bind,
    struct evpl_notify *event,
    void               *arg)
{
    struct evpl_iovec iov;

    (void) arg;

    if (event->notify_type != EVPL_NOTIFY_DISCONNECTED) {
        return;
    }

    if (stale) {
        return;
    }

    evpl_iovec_clone(&iov, &local);
    if (use_write) {
        evpl_rdma_write(evpl, bind, 1, 4096, &iov, 1, 0, completed, NULL);
    } else {
        evpl_rdma_read(evpl, bind, 1, 4096, &iov, 1, completed, NULL);
    }
    evpl_iovec_release(evpl, &iov);
} /* notify */

static int
run(const char *mode)
{
    struct evpl_bind          *bind;
    struct evpl_iovec          iov;
    struct evpl_global_config *config = evpl_global_config_init();
    struct evpl_thread_config *thread_config;
    struct evpl               *evpl;
    struct evpl_endpoint      *endpoint;
    int                        n;

    evpl_global_config_set_buffer_size(config, 4096);
    test_evpl_set_core_mech(config);
    evpl_init(config);

    /* Never block: once the bind is gone nothing would wake the loop. */
    thread_config = evpl_thread_config_init();
    evpl_thread_config_set_wait_ms(thread_config, 0);
    evpl = evpl_create(thread_config);
    if (evpl_iovec_alloc(evpl, 4096, 1, 1, 0, &local) != 1) {
        fprintf(stderr, "allocation failed\n");
        return 1;
    }

    /* Nobody listens on this name, so the bind closes itself at once. */
    endpoint  = evpl_endpoint_create("inproc://rdma-after-disconnect-nobody", 0);
    use_write = !strcmp(mode, "write");
    stale     = !strcmp(mode, "stale");

    /* "plain" uses a protocol with no RDMA: the abort comes before ENOTSUP. */
    bind = evpl_connect(evpl, !strcmp(mode, "plain") ? EVPL_STREAM_INPROC :
                        EVPL_DATAGRAM_INPROC, NULL, endpoint, notify, NULL, NULL);
    if (!bind) {
        fprintf(stderr, "connect failed\n");
        return 1;
    }

    for (n = 0; n < 1000; n++) {
        evpl_continue(evpl);
    }

    if (stale) {
        /* The bind was destroyed by now. */
        evpl_iovec_clone(&iov, &local);
        evpl_rdma_read(evpl, bind, 1, 4096, &iov, 1, completed, NULL);
    }

    fprintf(stderr, "no abort\n");
    return 0;
} /* run */

int
main(
    int   argc,
    char *argv[])
{
    const char   *mode    = argc > 1 ? argv[1] : "read";
    struct rlimit no_core = { 0, 0 };
    pid_t         child;
    int           status;

    fflush(NULL);
    child = fork();
    if (child < 0) {
        perror("fork");
        return 1;
    }

    if (child == 0) {
        /* The abort is expected; do not leave a core file behind. */
        setrlimit(RLIMIT_CORE, &no_core);
        _exit(run(mode));
    }

    if (waitpid(child, &status, 0) != child) {
        perror("waitpid");
        return 1;
    }

    if (WIFSIGNALED(status) && WTERMSIG(status) == SIGABRT) {
        fprintf(stderr, "child aborted\n");
        return 0;
    }

    fprintf(stderr, "child did not abort (status %d)\n", status);
    return 1;
} /* main */
