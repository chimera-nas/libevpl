// SPDX-FileCopyrightText: 2026 Ben Jarvis
//
// SPDX-License-Identifier: LGPL-2.1-only

/*
 * The event loop keeps four per-thread arrays that start with 256 entries.
 * Each used to be appended to without a bounds check, so going past 256 wrote
 * off the end of the heap allocation (heap-buffer-overflow under
 * AddressSanitizer).  They must grow instead:
 *
 *   - deferrals armed before the loop next runs: 1000, each delivered once;
 *   - timers: 1000 armed, and a short one-shot added on top of them still
 *     comes due and fires once; then all removed;
 *   - active events: 300 readable pipes whose callbacks return without
 *     draining, as evpl_fd_event.h allows, so they stay on the active list
 *     and it holds all 300 at once.  Not on Windows, which has no pipes as fd
 *     events;
 *   - pollers: 1000 registered.  A poller's handle is its slot, so growth must
 *     not move it: the loop reaches each one through its handle, and removing
 *     them out of order leaves none behind.
 *
 * The fd events run before the pollers on purpose.  Once a thread has a
 * poller it may enter poll mode, and a thread in poll mode skips the kernel
 * wait on epoll, kqueue and select, so the pipes would never be reported.
 *
 * The mechanism comes from EVPL_TEST_CORE_MECH, so ctest runs this against
 * every mechanism compiled in.
 */

#include "core/os.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef _WIN32
#include <errno.h>
#include <fcntl.h>
#include <sys/resource.h>
#include <unistd.h>
#endif /* ifndef _WIN32 */

#include "evpl/evpl.h"
#include "tests/test_common.h"

#define N   1000
#define NFD 300

static int failures;

#define CHECK(cond, ...) \
        do { \
            if (!(cond)) { \
                printf("FAIL: " __VA_ARGS__); printf("\n"); failures++; \
            } else { \
                printf("ok:   " __VA_ARGS__); printf("\n"); \
            } \
        } while (0)

static int deferral_fired[N];
static int oneshot_fired;
static int poll_seen[N];

static void
deferral_cb(
    struct evpl *evpl,
    void        *arg)
{
    (void) evpl;
    deferral_fired[(int) (intptr_t) arg]++;
} /* deferral_cb */

static void
noop_deferral_cb(
    struct evpl *evpl,
    void        *arg)
{
    (void) evpl;
    (void) arg;
} /* noop_deferral_cb */

static void
timer_cb(
    struct evpl       *evpl,
    struct evpl_timer *timer)
{
    (void) evpl;
    (void) timer;
} /* timer_cb */

static void
oneshot_cb(
    struct evpl       *evpl,
    struct evpl_timer *timer)
{
    (void) evpl;
    (void) timer;
    oneshot_fired++;
} /* oneshot_cb */

/* The loop calls poll_prepare_cb() through each slot before it waits.  If the
 * thread enters poll mode it calls poll_cb() instead; either one counts. */
static void
poll_cb(
    struct evpl *evpl,
    void        *arg)
{
    (void) evpl;
    poll_seen[(int) (intptr_t) arg]++;
} /* poll_cb */

static int
poll_prepare_cb(
    struct evpl *evpl,
    void        *arg)
{
    (void) evpl;
    poll_seen[(int) (intptr_t) arg]++;
    return 1;   /* keep the loop from sleeping */
} /* poll_prepare_cb */

static int
ptr_cmp(
    const void *a,
    const void *b)
{
    uintptr_t x = (uintptr_t) *(void * const *) a;
    uintptr_t y = (uintptr_t) *(void * const *) b;

    return x < y ? -1 : x > y;
} /* ptr_cmp */

static int
count_zero(
    const int *a,
    int        n)
{
    int i, zero = 0;

    for (i = 0; i < n; i++) {
        if (a[i] == 0) {
            zero++;
        }
    }
    return zero;
} /* count_zero */

#ifndef _WIN32
static struct evpl_fd_event fd_events[NFD];
static int                  fd_fired[NFD];

static void
fd_read_cb(
    struct evpl          *evpl,
    struct evpl_fd_event *event)
{
    (void) evpl;
    /* Deliberately not drained: the event stays on the active list. */
    fd_fired[event - fd_events]++;
} /* fd_read_cb */
#endif /* ifndef _WIN32 */

int
main(
    int   argc,
    char *argv[])
{
    static struct evpl_deferral deferrals[N];
    static struct evpl_timer    timers[N];
    static struct evpl_timer    oneshot;
    static struct evpl_poll    *polls[N];
    static struct evpl_poll    *sorted[N];
    static struct evpl_deferral nudge;
    struct evpl                *evpl;
    int                         i, pass, dup = 0;

    (void) argc;
    (void) argv;

    test_evpl_config();

    evpl = evpl_create(NULL);

    /* --- deferrals --- */

    for (i = 0; i < N; i++) {
        evpl_deferral_init(&deferrals[i], deferral_cb, (void *) (intptr_t) i);
        evpl_defer(evpl, &deferrals[i]);
    }

    for (pass = 0; pass < 100 && count_zero(deferral_fired, N); pass++) {
        evpl_continue(evpl);
    }

    for (i = 0; i < N; i++) {
        if (deferral_fired[i] != 1) {
            dup++;
        }
    }
    CHECK(dup == 0, "%d deferrals armed before the loop ran each fired once", N);

    /* --- timers: a long interval so none of these comes due --- */

    for (i = 0; i < N; i++) {
        evpl_add_timer(evpl, &timers[i], timer_cb, 3600ULL * 1000000ULL);
    }

    /* The heap must still put a short one-shot on top of all of them.  Sleep
     * past its deadline first, and keep a deferral armed on every pass: after
     * running a due timer the loop waits for the next one, an hour away. */
    evpl_add_oneshot_timer(evpl, &oneshot, oneshot_cb, 1000);
    evpl_sleep_us(2000);
    evpl_deferral_init(&nudge, noop_deferral_cb, NULL);
    for (pass = 0; pass < 10 && !oneshot_fired; pass++) {
        evpl_defer(evpl, &nudge);
        evpl_continue(evpl);
    }
    CHECK(oneshot_fired == 1, "a 1ms one-shot fired once with %d timers armed", N);

    for (i = N - 1; i >= 0; i--) {
        evpl_remove_timer(evpl, &timers[i]);
    }

#ifndef _WIN32
    /* --- active events: undrained, so all 300 stay listed at once --- */
    {
        static int    rfd[NFD], wfd[NFD];
        struct rlimit rl;
        int           p[2], opened = 0;

        /* 2 fds per pipe; macOS starts with a soft limit of 256. */
        if (getrlimit(RLIMIT_NOFILE, &rl) == 0 && rl.rlim_cur < 4 * NFD) {
            rl.rlim_cur = rl.rlim_max < 4 * NFD ? rl.rlim_max : 4 * NFD;
            setrlimit(RLIMIT_NOFILE, &rl);
        }

        for (i = 0; i < NFD; i++) {
            if (pipe(p) != 0) {
                printf("FAIL: pipe %d: %s\n", i, strerror(errno));
                failures++;
                break;
            }
            rfd[i] = p[0];
            wfd[i] = p[1];
            fcntl(rfd[i], F_SETFL, fcntl(rfd[i], F_GETFL) | O_NONBLOCK);
            evpl_add_fd_event(evpl, &fd_events[i], rfd[i], fd_read_cb, NULL, NULL);
            evpl_fd_event_read_interest(evpl, &fd_events[i]);
            opened++;
        }

        for (i = 0; i < opened; i++) {
            if (write(wfd[i], "x", 1) != 1) {
                printf("FAIL: write %d: %s\n", i, strerror(errno));
                failures++;
            }
        }

        for (pass = 0; pass < 100 && count_zero(fd_fired, opened); pass++) {
            evpl_continue(evpl);
        }
        CHECK(opened == NFD && count_zero(fd_fired, opened) == 0,
              "%d undrained fd events were all delivered", NFD);

        for (i = 0; i < opened; i++) {
            evpl_remove_fd_event(evpl, &fd_events[i]);
            close(rfd[i]);
            close(wfd[i]);
        }
    }
#endif /* ifndef _WIN32 */

    /* --- pollers --- */

    for (i = 0; i < N; i++) {
        polls[i] = evpl_add_poll(evpl, NULL, NULL, poll_cb, (void *) (intptr_t) i);
        evpl_poll_set_prepare_callback(polls[i], poll_prepare_cb);
    }

    memcpy(sorted, polls, sizeof(sorted));
    qsort(sorted, N, sizeof(sorted[0]), ptr_cmp);
    dup = 0;
    for (i = 1; i < N; i++) {
        if (sorted[i] == sorted[i - 1]) {
            dup++;
        }
    }
    CHECK(dup == 0, "%d pollers got distinct handles", N);

    for (pass = 0; pass < 100 && count_zero(poll_seen, N); pass++) {
        evpl_continue(evpl);
    }
    CHECK(count_zero(poll_seen, N) == 0,
          "the loop reached every one of %d pollers through its handle", N);

    /* Out of order: every even poller, then every odd one.  A handle that
     * growth had moved would unregister the wrong slot here. */
    for (i = 0; i < N; i += 2) {
        evpl_remove_poll(evpl, polls[i]);
    }
    for (i = 1; i < N; i += 2) {
        evpl_remove_poll(evpl, polls[i]);
    }

    memset(poll_seen, 0, sizeof(poll_seen));
    evpl_defer(evpl, &nudge);   /* so this pass does not sleep */
    evpl_continue(evpl);
    CHECK(count_zero(poll_seen, N) == N, "no poller runs after all %d are removed", N);

    evpl_destroy(evpl);

    if (failures) {
        printf("%d check(s) failed\n", failures);
        return 1;
    }
    return 0;
} /* main */
